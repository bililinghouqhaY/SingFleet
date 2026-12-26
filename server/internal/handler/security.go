package handler

import (
	"bytes"
	"container/list"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"singplane/server/internal/auth"
	"singplane/server/internal/db"
	"singplane/server/internal/service"
)

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
		host := r.URL.Hostname()
		if host == "" {
			host = (&url.URL{Host: r.Host}).Hostname()
		}
		if r.TLS != nil || (host != "localhost" && host != "127.0.0.1" && host != "::1") {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

func checkOrigin(allowed []string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
				origin := r.Header.Get("Origin")
				referer := false
				if origin == "" {
					origin = r.Referer()
					referer = true
				}
				_, admin := r.Cookie(auth.CookieName(r, auth.SessionCookie))
				_, user := r.Cookie(auth.CookieName(r, auth.UserCookie))
				if origin != "" || admin == nil || user == nil {
					u, err := url.Parse(origin)
					if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") ||
						(!referer && (u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "")) || !slices.Contains(allowed, u.Scheme+"://"+u.Host) {
						if g := requestSecGuard(r); g != nil {
							_ = g.RecordEvent(r.Context(), service.SecurityEventInput{
								Category: service.SecCatOriginViolation,
								Severity: "warn",
								ClientIP: service.ExtractClientIP(r),
								Path:     r.URL.Path,
							}, time.Now())
						}
						write(w, 403, db.Record{"error": "untrusted origin"})
						return
					}
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

type bucket struct {
	ip     string
	tokens float64
	seen   time.Time
}
type limiter struct {
	mu          sync.Mutex
	entries     map[string]*list.Element
	recent      list.List
	rate, burst float64
}

func newLimiter(perMinute, burst int) *limiter {
	return &limiter{entries: make(map[string]*list.Element), rate: float64(perMinute) / 60, burst: float64(burst)}
}
func (l *limiter) allow(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	element := l.entries[ip]
	if element == nil {
		if l.recent.Len() >= 4096 {
			oldest := l.recent.Back()
			delete(l.entries, oldest.Value.(*bucket).ip)
			l.recent.Remove(oldest)
		}
		element = l.recent.PushFront(&bucket{ip: ip, tokens: l.burst, seen: now})
		l.entries[ip] = element
	}
	b := element.Value.(*bucket)
	l.recent.MoveToFront(element)
	b.tokens = min(l.burst, b.tokens+now.Sub(b.seen).Seconds()*l.rate)
	b.seen = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
func clientIP(r *http.Request) string {
	return service.ExtractClientIP(r)
}

func rateLimitIP(r *http.Request) string {
	raw := service.ExtractClientIP(r)
	if ip, err := netip.ParseAddr(raw); err == nil {
		ip = ip.Unmap()
		if ip.Is6() {
			return netip.PrefixFrom(ip, 64).Masked().String()
		}
		return ip.String()
	}
	return raw
}

const (
	maxAuthJSONBodyBytes = 16 << 10
	maxWebAuthnBodyBytes = 64 << 10
)

func capAuthBody(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.Body == nil {
		return
	}
	var limit int64
	switch {
	case strings.HasSuffix(r.URL.Path, "/init-login"), strings.HasSuffix(r.URL.Path, "/recovery/login"), strings.HasSuffix(r.URL.Path, "/passkey/login/begin"):
		limit = maxAuthJSONBodyBytes
	case strings.HasSuffix(r.URL.Path, "/passkey/login/finish"), strings.HasSuffix(r.URL.Path, "/passkey/register/finish"):
		limit = maxWebAuthnBodyBytes
	default:
		return
	}
	r.Body = &limitedRequestBody{ReadCloser: http.MaxBytesReader(w, r.Body, limit)}
}

func (a *API) authRateKey(r *http.Request, member bool) (string, error) {
	identity := ""
	if sid := a.auth.SessionID(r, member); sid != "" {
		identity = "session:" + sid
	} else if r.Method == http.MethodPost {
		switch {
		case strings.HasSuffix(r.URL.Path, "/passkey/login/finish"):
			identity = a.auth.LoginChallengeName(r, member)
		case strings.HasSuffix(r.URL.Path, "/init-login"), strings.HasSuffix(r.URL.Path, "/recovery/login"), strings.HasSuffix(r.URL.Path, "/passkey/login/begin"):
			if r.Body != nil {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					return "", bodyDecodeError(err, "invalid authentication body")
				}
				r.Body = io.NopCloser(bytes.NewReader(body))
				var login struct{ Username string }
				if json.Unmarshal(body, &login) == nil {
					identity = auth.UsernameRateKey(login.Username)
				}
			}
		}
	}
	hash := sha256.Sum256([]byte(identity))
	return rateLimitIP(r) + "|" + hex.EncodeToString(hash[:]), nil
}

const nodeTokenCacheTTL = 30 * time.Second

// nodeTokenCache maps sha256(node_token) -> node_id purely in memory so
// unauthenticated or forged Bearer probes never trigger per-request SQLite reads.
type nodeTokenCache struct {
	mu          sync.RWMutex
	refreshMu   sync.Mutex
	loadedAt    time.Time
	invalidated bool
	tokens      map[[32]byte]int64
}

func (c *nodeTokenCache) invalidate() {
	c.mu.Lock()
	c.invalidated = true
	c.mu.Unlock()
}

func (c *nodeTokenCache) isFreshLocked(now time.Time) bool {
	return !c.loadedAt.IsZero() && !c.invalidated && now.Before(c.loadedAt.Add(nodeTokenCacheTTL))
}

func (c *nodeTokenCache) refresh(ctx context.Context, d *sql.DB, now time.Time) {
	if d == nil {
		return
	}
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()
	c.mu.RLock()
	fresh := c.isFreshLocked(now)
	c.mu.RUnlock()
	if fresh {
		return
	}
	rows, err := d.QueryContext(ctx, "SELECT id, node_token FROM nodes WHERE node_token <> ''")
	if err != nil {
		return
	}
	defer rows.Close()
	next := make(map[[32]byte]int64)
	for rows.Next() {
		var id int64
		var token string
		if err := rows.Scan(&id, &token); err != nil {
			return
		}
		if token != "" {
			next[sha256.Sum256([]byte(token))] = id
		}
	}
	if rows.Err() != nil {
		return
	}
	c.mu.Lock()
	c.tokens = next
	c.loadedAt = now
	c.invalidated = false
	c.mu.Unlock()
}

func (c *nodeTokenCache) lookup(ctx context.Context, d *sql.DB, token string, now time.Time) (int64, bool) {
	if token == "" {
		return 0, false
	}
	c.mu.RLock()
	fresh := c.isFreshLocked(now)
	c.mu.RUnlock()
	if !fresh {
		c.refresh(ctx, d, now)
	}
	sum := sha256.Sum256([]byte(token))
	c.mu.RLock()
	id, ok := c.tokens[sum]
	c.mu.RUnlock()
	return id, ok && id > 0
}

func extractBearerToken(r *http.Request) string {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return token
}

type secGuardKey struct{}
type authenticatedNodeIDKey struct{}

func requestSecGuard(r *http.Request) *service.SecurityGuard {
	g, _ := r.Context().Value(secGuardKey{}).(*service.SecurityGuard)
	return g
}

func authenticatedNodeID(r *http.Request) (int64, bool) {
	id, ok := r.Context().Value(authenticatedNodeIDKey{}).(int64)
	return id, ok && id > 0
}

func (a *API) lookupNodeToken(ctx context.Context, token string, now time.Time) (int64, bool) {
	return a.nodeTokens.lookup(ctx, a.db, token, now)
}

func (a *API) invalidateNodeTokenCache() {
	a.nodeTokens.invalidate()
}

func (a *API) ipBanFilter(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g := a.secGuard()
		ctx := context.WithValue(r.Context(), secGuardKey{}, g)
		r = r.WithContext(ctx)
		if r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}
		// Legitimate agent heartbeats must never be locked out when a proxy client
		// using the same egress IP triggers ip_bans on /sub/ or /mrs/.
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/agent/sync" {
			if token := extractBearerToken(r); token != "" {
				if nodeID, ok := a.lookupNodeToken(r.Context(), token, time.Now()); ok {
					r = r.WithContext(context.WithValue(r.Context(), authenticatedNodeIDKey{}, nodeID))
					next.ServeHTTP(w, r)
					return
				}
			}
			r = r.WithContext(context.WithValue(r.Context(), authenticatedNodeIDKey{}, int64(0)))
		}
		ip := service.ExtractClientIP(r)
		if banned, retryAfter := g.IsBanned(r.Context(), ip, time.Now()); banned {
			if retryAfter > 0 {
				w.Header().Set("Retry-After", strconv.FormatInt(retryAfter, 10))
			}
			write(w, http.StatusForbidden, db.Record{"error": "access temporarily blocked"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *API) rateLimits(next http.Handler) http.Handler {
	admin, member, sub := newLimiter(20, 10), newLimiter(20, 10), newLimiter(60, 20)
	adminIP, memberIP, agentSync := newLimiter(60, 25), newLimiter(60, 25), newLimiter(240, 60)
	portalLimiter, portalRotate := newLimiter(60, 20), newLimiter(6, 6)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var l, ipLimiter *limiter
		ipKey := rateLimitIP(r)
		key := ipKey
		isAuthenticatedNode := false
		now := time.Now()
		switch p := r.URL.Path; {
		case strings.HasPrefix(p, "/api/v1/auth/"):
			l, ipLimiter = admin, adminIP
		case strings.HasPrefix(p, "/api/v1/user-auth/"):
			l, ipLimiter = member, memberIP
		case p == "/api/v1/portal/rotate-token":
			l, ipLimiter = portalRotate, portalLimiter
		case strings.HasPrefix(p, "/api/v1/portal/"):
			l = portalLimiter
		case strings.HasPrefix(p, "/sub/"), strings.HasPrefix(p, "/mrs/"), p == "/" && r.URL.Query().Has("token"):
			l = sub
		case p == "/api/v1/agent/sync":
			l = agentSync
			nodeID, matched := authenticatedNodeID(r)
			if !matched && r.Context().Value(authenticatedNodeIDKey{}) == nil && r.Method == http.MethodPost {
				if token := extractBearerToken(r); token != "" {
					nodeID, matched = a.lookupNodeToken(r.Context(), token, now)
				}
			}
			if matched {
				key = "node:" + strconv.FormatInt(nodeID, 10)
				isAuthenticatedNode = true
			}
		}
		rejectRateLimit := func() {
			if !isAuthenticatedNode {
				_ = a.secGuard().RecordEvent(r.Context(), service.SecurityEventInput{
					Category: service.SecCatRateLimit,
					Severity: "warn",
					ClientIP: service.ExtractClientIP(r),
					Path:     r.URL.Path,
				}, now)
			}
			write(w, 429, db.Record{"error": "rate limit exceeded"})
		}
		if ipLimiter != nil && !ipLimiter.allow(ipKey, now) {
			rejectRateLimit()
			return
		}
		if l == member || l == admin {
			capAuthBody(w, r)
			var err error
			key, err = a.authRateKey(r, l == member)
			if err != nil {
				writeAPIError(w, r, err)
				return
			}
		}
		if l != nil && !l.allow(key, now) {
			rejectRateLimit()
			return
		}
		next.ServeHTTP(w, r)
	})
}
