package handler

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"github.com/go-chi/chi/v5"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"singplane/server/internal/auth"
	"singplane/server/internal/db"
	"singplane/server/internal/service"
	"strconv"
	"sync"
	"time"
)

func (a *API) userStatus(_ http.ResponseWriter, r *http.Request) (any, error) {
	u, err := a.auth.UserSession(r, a.db)
	if err != nil && !errors.Is(err, auth.ErrCredentials) {
		return nil, err
	}
	return db.Record{"authenticated": u != nil, "must_enroll_passkey": u != nil && u.Scope == auth.OnboardingScope, "user": u}, nil
}
func (a *API) initLogin(w http.ResponseWriter, r *http.Request) (any, error) {
	var body struct {
		Username string
		Password string
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	return db.Record{"ok": true, "must_enroll_passkey": true}, a.auth.InitLogin(w, r, body.Username, body.Password)
}

type portalAction func(*http.Request, *sql.Tx, *auth.Member) (any, error)

const (
	maxPortalBodyBytes        = 64 << 10
	portalProxyRotateCooldown = 60 * time.Second
)

type proxyRotateCooldown struct {
	mu   sync.Mutex
	last map[int64]time.Time
}

var proxyRotateCooldowns sync.Map // *sql.DB -> *proxyRotateCooldown

func (a *API) proxyCooldown() *proxyRotateCooldown {
	if c, ok := proxyRotateCooldowns.Load(a.db); ok {
		return c.(*proxyRotateCooldown)
	}
	c, _ := proxyRotateCooldowns.LoadOrStore(a.db, &proxyRotateCooldown{last: make(map[int64]time.Time)})
	return c.(*proxyRotateCooldown)
}

func (c *proxyRotateCooldown) acquire(userID int64, now time.Time) (prev time.Time, hadPrev bool, retryAfter time.Duration, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.last) > 1024 {
		for id, ts := range c.last {
			if now.Sub(ts) >= portalProxyRotateCooldown {
				delete(c.last, id)
			}
		}
	}
	if ts, exists := c.last[userID]; exists {
		if elapsed := now.Sub(ts); elapsed < portalProxyRotateCooldown {
			return ts, true, portalProxyRotateCooldown - elapsed, false
		}
		prev, hadPrev = ts, true
	}
	c.last[userID] = now
	return prev, hadPrev, 0, true
}

func (c *proxyRotateCooldown) restore(userID int64, attemptedAt, prev time.Time, hadPrev bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if cur, exists := c.last[userID]; exists && cur.Equal(attemptedAt) {
		if hadPrev {
			c.last[userID] = prev
		} else {
			delete(c.last, userID)
		}
	}
}

type retryAfterError struct {
	err        error
	retryAfter int
}

func (e retryAfterError) Error() string { return e.err.Error() }
func (e retryAfterError) Unwrap() error { return e.err }

type portalHooks struct {
	onRollback func()
}
type portalHooksKey struct{}

func (a *API) portal(action portalAction) http.HandlerFunc {
	return wrap(func(w http.ResponseWriter, r *http.Request) (any, error) {
		if a.auth.SessionID(r, true) == "" {
			return nil, auth.ErrCredentials
		}
		if r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead {
			r.Body = &limitedRequestBody{ReadCloser: http.MaxBytesReader(w, r.Body, maxPortalBodyBytes)}
			body, err := io.ReadAll(r.Body)
			if err != nil {
				return nil, bodyDecodeError(err, "invalid request body")
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		tx, err := a.db.BeginTx(r.Context(), nil)
		if err != nil {
			return nil, err
		}
		defer tx.Rollback()
		member, err := a.auth.UserSession(r, tx)
		if err != nil {
			return nil, err
		}
		if member.Scope != auth.UserScope {
			return nil, apiError{403, "passkey enrollment required"}
		}
		hooks := &portalHooks{}
		result, err := action(r.WithContext(context.WithValue(r.Context(), portalHooksKey{}, hooks)), tx, member)
		if err != nil {
			if hooks.onRollback != nil {
				hooks.onRollback()
			}
			var ra retryAfterError
			if errors.As(err, &ra) && ra.retryAfter > 0 {
				w.Header().Set("Retry-After", strconv.Itoa(ra.retryAfter))
			}
			return nil, err
		}
		if err := tx.Commit(); err != nil {
			if hooks.onRollback != nil {
				hooks.onRollback()
			}
			return nil, err
		}
		return result, nil
	})
}

func subscriptionHost(subDomain, subBaseURL, reqHost string) string {
	if subDomain != "" {
		return subDomain
	}
	h := reqHost
	if hostOnly, _, err := net.SplitHostPort(reqHost); err == nil {
		h = hostOnly
	}
	if h != "localhost" && h != "127.0.0.1" && h != "::1" {
		if u, err := url.Parse(subBaseURL); err == nil && u.Host != "" {
			return u.Host
		}
	}
	return reqHost
}

func subscriptionURLs(r *http.Request, q db.Querier, userID any, expectedUID string) (db.Record, error) {
	links, err := memberSubscriptionLinks(r, q, userID, expectedUID)
	if err != nil {
		return nil, err
	}
	return db.Record{"sub_url": links["sub_url"], "sub_enabled": links["sub_enabled"], "mrs_url": links["mrs_url"], "mrs_enabled": links["mrs_enabled"]}, nil
}

func memberSubscriptionLinks(r *http.Request, q db.Querier, userID any, expectedUID string) (db.Record, error) {
	var uid, subToken, mrsToken, host, baseURL string
	var subEnabled, mrsEnabled bool
	err := q.QueryRowContext(r.Context(), `SELECT u.uid,u.sub_token,u.mrs_token,COALESCE(s.enabled,1),COALESCE(m.enabled,1),
	COALESCE((SELECT value FROM system_settings WHERE key='sub_domain'),''),
	COALESCE((SELECT value FROM system_settings WHERE key='sub_base_url'),'')
	FROM users u
	LEFT JOIN user_sub_configs s ON u.id=s.user_id
	LEFT JOIN user_mrs_configs m ON u.id=m.user_id
	WHERE u.id=?`, userID).Scan(&uid, &subToken, &mrsToken, &subEnabled, &mrsEnabled, &host, &baseURL)
	if err != nil {
		return nil, err
	}
	if expectedUID != "" && uid != expectedUID {
		return nil, apiError{409, "user identity has changed"}
	}
	host = subscriptionHost(host, baseURL, r.Host)
	mrs := mrsURL(host, mrsToken, mrsEnabled)
	links := db.Record{"sub_enabled": subEnabled, "mrs_url": mrs, "mrs_enabled": mrsEnabled, "mrs_clash_import_url": ""}
	if mrs != "" {
		links["mrs_clash_import_url"] = "clash://install-config?url=" + url.QueryEscape(mrs)
	}
	for key, value := range service.BuildSubscriptionLinks("https://"+host, subToken) {
		if subEnabled {
			links[key] = value
		} else {
			links[key] = ""
		}
	}
	return links, nil
}

func subURL(domain, token string) string {
	return "https://" + domain + "/sub/" + url.PathEscape(token)
}
func (a *API) me(r *http.Request, tx *sql.Tx, u *auth.Member) (any, error) {
	ctx := r.Context()
	users, err := db.Rows(ctx, tx, `SELECT username,tier,upload_bytes,download_bytes,traffic_limit_bytes,reset_day,expire_at FROM users WHERE id=?`, u.ID)
	if err != nil {
		return nil, err
	}
	member := users[0]
	result, err := memberSubscriptionLinks(r, tx, u.ID, r.URL.Query().Get("expected_uid"))
	if err != nil {
		return nil, err
	}
	result["user"] = member
	endpoints, err := db.Rows(ctx, tx, `SELECT e.name,e.protocol,p.region,e.rate_multiplier,
        p.id AS physical,COALESCE(relay.id,0) AS relay
        FROM endpoints e JOIN nodes p ON p.id=e.physical_node_id LEFT JOIN nodes relay ON relay.id=e.relay_node_id
        WHERE e.enabled=1 AND p.status='active' AND (relay.id IS NULL OR relay.status='active') AND
        CASE ? WHEN 'gold' THEN e.allow_gold WHEN 'silver' THEN e.allow_silver WHEN 'normal' THEN e.allow_normal END=1
        ORDER BY e.sort_order,e.id`, u.Tier)
	if err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	cache := map[[2]int64]service.Uptime{}
	online := 0
	var hours, days float64
	for _, ep := range endpoints {
		key := [2]int64{ep["physical"].(int64), ep["relay"].(int64)}
		up, ok := cache[key]
		if !ok {
			up, err = service.EndpointUptime(ctx, tx, key[0], key[1], now)
			if err != nil {
				return nil, err
			}
			cache[key] = up
		}
		delete(ep, "physical")
		delete(ep, "relay")
		ep["online"] = up.Online
		ep["uptime_60h"], ep["uptime_30d"] = up.Uptime60h, up.Uptime30d
		ep["bars_60h"], ep["bars_30d"] = up.Bars60h, up.Bars30d
		if up.Online {
			online++
		}
		hours += up.Uptime60h
		days += up.Uptime30d
	}
	state := "operational"
	if online == 0 {
		state = "outage"
	} else if online < len(endpoints) {
		state = "degraded"
	}
	if len(endpoints) > 0 {
		hours /= float64(len(endpoints))
		days /= float64(len(endpoints))
	}
	result["status_summary"] = db.Record{"state": state, "online_count": online, "total_count": len(endpoints), "overall_uptime_60h": hours, "overall_uptime_30d": days}
	result["endpoints"] = endpoints
	result["passkeys"], err = db.Rows(ctx, tx, "SELECT id,name,created_at,last_used_at FROM user_passkey_credentials WHERE user_id=? ORDER BY created_at,id", u.ID)
	return result, err
}
func (a *API) rotateMemberToken(r *http.Request, tx *sql.Tx, u *auth.Member) (any, error) {
	req, err := decodeRotateTokensRequest(r)
	if err != nil {
		return nil, err
	}
	if req.ExpectedUID != "" && req.ExpectedUID != u.UID {
		return nil, apiError{409, "user identity has changed"}
	}
	if req.Scope == "proxy" || req.Scope == "all" {
		now := time.Now()
		prev, hadPrev, retryAfter, ok := a.proxyCooldown().acquire(u.ID, now)
		if !ok {
			secs := int(math.Ceil(retryAfter.Seconds()))
			if secs < 1 {
				secs = 1
			}
			return nil, retryAfterError{
				err:        apiError{http.StatusTooManyRequests, "proxy credential rotation is on cooldown; please retry later"},
				retryAfter: secs,
			}
		}
		if hooks, _ := r.Context().Value(portalHooksKey{}).(*portalHooks); hooks != nil {
			hooks.onRollback = func() {
				a.proxyCooldown().restore(u.ID, now, prev, hadPrev)
			}
		}
	}
	tokens, err := rotateTokensBody(r.Context(), tx, u.ID, u.UID, req)
	if err != nil {
		return nil, err
	}
	links, err := memberSubscriptionLinks(r, tx, u.ID, u.UID)
	if err != nil {
		return nil, err
	}
	if rotated, ok := tokens["proxy_credentials_rotated"].(bool); ok && rotated {
		links["proxy_credentials_rotated"] = true
	}
	return links, nil
}
func (a *API) removeMemberPasskey(r *http.Request, tx *sql.Tx, u *auth.Member) (any, error) {
	return db.Record{"ok": true}, deletePasskey(r, tx, "user_passkey_credentials", "user_id", u.ID)
}
func deletePasskey(r *http.Request, tx *sql.Tx, table, owner string, id int64) error {
	key := chi.URLParam(r, "id")
	var count, matched int
	err := tx.QueryRowContext(r.Context(), "SELECT count(*),count(CASE WHEN id=? THEN 1 END) FROM "+table+" WHERE "+owner+"=?", key, id).Scan(&count, &matched)
	if err != nil {
		return err
	}
	if matched == 0 {
		return sql.ErrNoRows
	}
	if count <= 1 {
		return apiError{409, "cannot delete the last passkey; enroll another device first"}
	}
	_, err = tx.ExecContext(r.Context(), "DELETE FROM "+table+" WHERE "+owner+"=? AND id=?", id, key)
	return err
}
