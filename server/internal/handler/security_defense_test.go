package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"singplane/server/internal/service"
)

func TestSecurityDefenseAdminHandlers(t *testing.T) {
	ctx := context.Background()
	a := auditAPI(t)
	if err := service.EnsureSecurityDefenseSchema(ctx, a.db); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { securityGuards.Delete(a.db) })
	r := chi.NewRouter()
	r.Route("/api/v1/admin/security", func(r chi.Router) {
		r.Get("/overview", wrap(a.securityOverview))
		r.Get("/bans", wrap(a.listSecurityBans))
		r.Post("/bans", wrap(a.createSecurityBan))
		r.Delete("/bans/{id}", wrap(a.deleteSecurityBan))
	})
	request := func(method, path, body string, status int) []byte {
		t.Helper()
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(method, "/api/v1/admin/security/"+path, strings.NewReader(body)))
		if w.Code != status {
			t.Fatalf("%s %s returned %d: %s", method, path, w.Code, w.Body)
		}
		if strings.Contains(w.Body.String(), "192.0.2.77") || strings.Contains(w.Body.String(), "private-token") || strings.Contains(w.Body.String(), "ip_hash") {
			t.Fatal("sensitive data in HTTP response")
		}
		return w.Body.Bytes()
	}
	request("GET", "overview?hours=0", "", 400)
	request("GET", "overview?hours=721", "", 400)
	request("GET", "overview?category=invalid", "", 400)
	request("GET", "overview?severity=invalid", "", 400)
	for _, body := range []string{`{"ip":"invalid","duration_minutes":0}`, `{"ip":"::1","duration_minutes":0}`, `{"ip":"192.0.2.77","duration_minutes":-1}`, `{"ip":"192.0.2.77"}`} {
		request("POST", "bans", body, 400)
	}
	var ban service.IPBanRecord
	if err := json.Unmarshal(request("POST", "bans", `{"ip":"192.0.2.77","reason":"probe /sub/private-token","duration_minutes":60}`, 200), &ban); err != nil {
		t.Fatal(err)
	}
	if ban.ID < 1 || ban.IPMasked != "192.0.2.*" || ban.ExpiresAt-ban.CreatedAt != 3600 {
		t.Fatal(ban)
	}
	var bans []service.IPBanRecord
	if err := json.Unmarshal(request("GET", "bans", "", 200), &bans); err != nil || len(bans) != 1 {
		t.Fatal(bans, err)
	}
	ev := service.SecurityEventInput{Category: service.SecCatRateLimit, ClientIP: "192.0.2.77", Path: "/mrs/private-token", Severity: "high"}
	if err := a.secGuard().RecordEvent(ctx, ev, time.Now()); err != nil {
		t.Fatal(err)
	}
	var result service.SecurityOverview
	if err := json.Unmarshal(request(http.MethodGet, "overview?category=rate_limit&severity=high", "", 200), &result); err != nil {
		t.Fatal(err)
	}
	if result.Hours != 24 || result.Summary.ActiveBans != 1 || result.Summary.RateLimitEvents != 1 || len(result.ByCategory) != 1 ||
		len(result.Events) != 1 || result.Events[0].Path != "/mrs/[redacted]" || result.Events[0].UserID != nil {
		t.Fatal(result)
	}
	var empty map[string]any
	if err := json.Unmarshal(request("GET", "overview?hours=720&severity=critical", "", 200), &empty); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"events", "by_category"} {
		v, ok := empty[k].([]any)
		if !ok || len(v) != 0 {
			t.Fatalf("unexpected %s: %v", k, empty[k])
		}
	}
	request("DELETE", "bans/invalid", "", 400)
	id := strconv.FormatInt(ban.ID, 10)
	if len(ban.Version) != len(strconv.FormatInt(ban.CreatedAt, 10))+13 || bans[0].Version != ban.Version {
		t.Fatal("invalid ban version", ban.Version)
	}
	request("DELETE", "bans/"+id+"?expected_version=stale", "", 409)
	request("DELETE", "bans/"+id+"?expected_version=", "", 409)
	request("DELETE", "bans/"+id+"?expected_version="+ban.Version, "", 200)
	request("DELETE", "bans/"+id, "", 404)
	if ok, _ := a.secGuard().IsBanned(ctx, ev.ClientIP, time.Now()); ok {
		t.Fatal("stale ban after DELETE")
	}
}

func TestInactiveSubscriptionTokenAttribution(t *testing.T) {
	a := auditAPI(t)
	if _, err := a.db.Exec(`INSERT INTO users(uid,username,sub_token,mrs_token,proxy_uuid,hy2_password,status)
		VALUES('a','Account','sub-a','mrs-a','uuid-a','pass-a','disabled')`); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		token string
		mrs   bool
		want  int
	}{
		{"sub-a", false, 0}, {"mrs-a", true, 0}, {"sub-a", true, 0}, {"mrs-a", false, 0}, {"unknown-sub", false, 1}, {"unknown-mrs", true, 2},
	} {
		path := "/sub/"
		if tc.mrs {
			path = "/mrs/"
		}
		r := httptest.NewRequest("GET", path+tc.token, nil)
		w := httptest.NewRecorder()
		a.subscription(w, r, tc.token, tc.mrs)
		var count int
		if err := a.db.QueryRow("SELECT count(*) FROM security_events WHERE category='token_bruteforce'").Scan(&count); err != nil || count != tc.want || w.Code != 404 {
			t.Fatal(tc, w.Code, count, err)
		}
	}
}

func TestOversizedBodyEvent(t *testing.T) {
	a := auditAPI(t)
	r := chi.NewRouter()
	r.Use(a.ipBanFilter, requestBodyLimit)
	r.Post("/ordinary", wrap(func(_ http.ResponseWriter, r *http.Request) (any, error) {
		var body map[string]string
		return nil, decode(r, &body)
	}))
	r.Post("/api/v1/admin/backups/inspect", wrap(a.inspectBackup))
	for i, tc := range []struct{ path, body string }{
		{"/ordinary", `{"x":"` + strings.Repeat("a", 4<<20) + `"}`},
		{"/ordinary", `{}` + strings.Repeat(" ", 4<<20)},
		{"/api/v1/admin/backups/inspect", `{"data_base64":"` + strings.Repeat("A", 15<<20) + `"}`},
	} {
		req := httptest.NewRequest("POST", tc.path, strings.NewReader(tc.body))
		req.ContentLength = -1
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		var count int
		if err := a.db.QueryRow("SELECT count(*) FROM security_events WHERE category='oversized_body'").Scan(&count); err != nil || count != i+1 || w.Code != 413 {
			t.Fatal(w.Code, count, err)
		}
	}
}

func TestStrikeWindowSettingsUpdate(t *testing.T) {
	a := auditAPI(t)
	for _, tc := range []struct {
		body   string
		status int
	}{
		{`{"token_bruteforce_threshold":"200","token_bruteforce_window_minutes":"2"}`, 200},
		{`{"token_bruteforce_window_minutes":"1"}`, 400},
		{`{"token_bruteforce_threshold":"25","token_bruteforce_window_minutes":"10"}`, 200},
	} {
		r := httptest.NewRequest("PUT", "/settings", strings.NewReader(tc.body))
		w := httptest.NewRecorder()
		wrap(a.updateSettings)(w, r)
		if w.Code != tc.status {
			t.Fatal(w.Code, w.Body.String())
		}
	}
}

func TestIPv6SubscriptionBruteforceAutoBanAndRateLimit(t *testing.T) {
	ctx := context.Background()
	a := auditAPI(t)
	if err := service.EnsureSecurityDefenseSchema(ctx, a.db); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { securityGuards.Delete(a.db) })
	if _, err := a.db.ExecContext(ctx, `UPDATE system_settings SET value='5' WHERE key='token_bruteforce_threshold'`); err != nil {
		t.Fatal(err)
	}

	r := chi.NewRouter()
	r.Use(a.ipBanFilter, requestBodyLimit, a.rateLimits)
	r.Get("/sub/{token}", func(w http.ResponseWriter, r *http.Request) {
		a.subscription(w, r, chi.URLParam(r, "token"), false)
	})
	r.Post("/ordinary", wrap(func(_ http.ResponseWriter, r *http.Request) (any, error) {
		var body map[string]string
		return nil, decode(r, &body)
	}))

	send := func(method, path, realIP, body string) *httptest.ResponseRecorder {
		t.Helper()
		var req *http.Request
		if body != "" {
			req = httptest.NewRequest(method, path, strings.NewReader(body))
			req.ContentLength = -1
		} else {
			req = httptest.NewRequest(method, path, nil)
		}
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("X-Real-IP", realIP)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}

	// 5 failed /sub/ probes from distinct hosts in the same IPv6 /64 should record valid masked IPv6 and auto-ban the /64.
	for i := 1; i <= 5; i++ {
		w := send(http.MethodGet, "/sub/invalid-token", fmt.Sprintf("2001:db8:42:99::%d", i), "")
		if w.Code != http.StatusNotFound {
			t.Fatalf("probe %d returned %d, want 404: %s", i, w.Code, w.Body.String())
		}
	}

	wantMasked, wantPrefix := service.MaskAndPrefixIP("2001:db8:42:99::1")
	rows, err := a.db.QueryContext(ctx, `SELECT ip_masked, ip_prefix FROM security_events WHERE category='token_bruteforce'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	eventCount := 0
	for rows.Next() {
		var masked, prefix string
		if err := rows.Scan(&masked, &prefix); err != nil {
			t.Fatal(err)
		}
		if masked == "" || masked == "unknown" || prefix == "" || prefix == "unknown" || masked != wantMasked || prefix != wantPrefix {
			t.Fatalf("unexpected token_bruteforce IP fields: masked=%q prefix=%q (want %q, %q)", masked, prefix, wantMasked, wantPrefix)
		}
		eventCount++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if eventCount != 5 {
		t.Fatalf("expected 5 token_bruteforce events, got %d", eventCount)
	}

	var banCount int
	var banMasked, banPrefix string
	if err := a.db.QueryRowContext(ctx, `SELECT count(*), coalesce(min(ip_masked),''), coalesce(min(ip_prefix),'') FROM ip_bans WHERE source='auto'`).Scan(&banCount, &banMasked, &banPrefix); err != nil {
		t.Fatal(err)
	}
	if banCount != 1 || banMasked != wantMasked || banPrefix != wantPrefix {
		t.Fatalf("unexpected auto ban row: count=%d masked=%q prefix=%q", banCount, banMasked, banPrefix)
	}

	// Different host in the same banned /64 must be blocked with 403.
	blocked := send(http.MethodGet, "/sub/invalid-token", "2001:db8:42:99::ffff", "")
	if blocked.Code != http.StatusForbidden {
		t.Fatalf("same /64 host returned %d, want 403: %s", blocked.Code, blocked.Body.String())
	}

	// Host in a different /64 must not be banned.
	allowed := send(http.MethodGet, "/sub/invalid-token", "2001:db8:42:88::1", "")
	if allowed.Code != http.StatusNotFound {
		t.Fatalf("different /64 host returned %d, want 404: %s", allowed.Code, allowed.Body.String())
	}

	// Oversized body over IPv6 must also record valid masked IPv6 (not "unknown").
	over := send(http.MethodPost, "/ordinary", "2001:db8:42:66::1", `{"x":"`+strings.Repeat("a", 4<<20)+`"}`)
	if over.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized IPv6 body returned %d, want 413", over.Code)
	}
	var overMasked, overPrefix string
	if err := a.db.QueryRowContext(ctx, `SELECT ip_masked, ip_prefix FROM security_events WHERE category='oversized_body'`).Scan(&overMasked, &overPrefix); err != nil {
		t.Fatal(err)
	}
	wantOverMasked, wantOverPrefix := service.MaskAndPrefixIP("2001:db8:42:66::1")
	if overMasked != wantOverMasked || overPrefix != wantOverPrefix || overMasked == "unknown" {
		t.Fatalf("unexpected oversized_body IP fields: masked=%q prefix=%q", overMasked, overPrefix)
	}

	// Rate limiting must still aggregate IPv6 addresses by /64.
	if _, err := a.db.ExecContext(ctx, `UPDATE system_settings SET value='25' WHERE key='token_bruteforce_threshold'`); err != nil {
		t.Fatal(err)
	}
	a.secGuard().InvalidateCache()
	for i := 1; i <= 20; i++ {
		w := send(http.MethodGet, "/sub/invalid-token", fmt.Sprintf("2001:db8:42:77::%d", i), "")
		if w.Code != http.StatusNotFound {
			t.Fatalf("rate-limit warmup %d returned %d, want 404", i, w.Code)
		}
	}
	limited := send(http.MethodGet, "/sub/invalid-token", "2001:db8:42:77::ffff", "")
	if limited.Code != http.StatusTooManyRequests {
		t.Fatalf("same /64 after 20 requests returned %d, want 429", limited.Code)
	}
}

func TestSecurityCenterRevealFullIPOptIn(t *testing.T) {
	ctx := context.Background()
	a := auditAPI(t)
	if err := service.EnsureSecurityDefenseSchema(ctx, a.db); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { securityGuards.Delete(a.db) })
	if _, err := a.db.ExecContext(ctx, `UPDATE system_settings SET value='3' WHERE key='token_bruteforce_threshold'`); err != nil {
		t.Fatal(err)
	}

	r := chi.NewRouter()
	r.Route("/api/v1/admin/security", func(r chi.Router) {
		r.Get("/overview", wrap(a.securityOverview))
		r.Get("/bans", wrap(a.listSecurityBans))
		r.Post("/bans", wrap(a.createSecurityBan))
	})

	doReq := func(method, path, body string, wantStatus int) string {
		t.Helper()
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(method, "/api/v1/admin/security/"+path, strings.NewReader(body)))
		if w.Code != wantStatus {
			t.Fatalf("%s %s returned %d, want %d: %s", method, path, w.Code, wantStatus, w.Body.String())
		}
		return w.Body.String()
	}

	const (
		ipv4     = "198.51.100.42"
		ipv6     = "2001:db8:abcd:1234::99"
		cidr     = "203.0.113.0/24"
		cidrHost = "203.0.113.77/24"
	)
	now := time.Now()
	for range 3 {
		if err := a.secGuard().RecordEvent(ctx, service.SecurityEventInput{
			Category: service.SecCatTokenBruteforce,
			Severity: "high",
			ClientIP: ipv4,
			Path:     "/sub/secret-v4",
		}, now); err != nil {
			t.Fatal(err)
		}
		if err := a.secGuard().RecordEvent(ctx, service.SecurityEventInput{
			Category: service.SecCatTokenBruteforce,
			Severity: "high",
			ClientIP: ipv6,
			Path:     "/sub/secret-v6",
		}, now); err != nil {
			t.Fatal(err)
		}
	}

	// Manual CIDR ban should normalize to canonical masked prefix (203.0.113.0/24) and keep ip_raw hidden in response.
	manualResp := doReq(http.MethodPost, "bans", fmt.Sprintf(`{"ip":%q,"reason":"manual cidr block","duration_minutes":60}`, cidrHost), 200)
	if strings.Contains(manualResp, `"ip_raw"`) {
		t.Fatalf("POST bans leaked ip_raw: %s", manualResp)
	}
	var manualBan service.IPBanRecord
	if err := json.Unmarshal([]byte(manualResp), &manualBan); err != nil {
		t.Fatal(err)
	}
	if !manualBan.HasFullIP || manualBan.IPRaw != "" {
		t.Fatalf("unexpected manual ban record: %+v", manualBan)
	}

	wantV4Mask, _ := service.MaskAndPrefixIP(ipv4)
	wantV6Mask, _ := service.MaskAndPrefixIP(ipv6)
	wantCIDRMask, _ := service.MaskAndPrefixIP("203.0.113.0")
	wantCIDRMask += "/24"

	// Default GET overview and GET bans MUST NOT leak raw IPs or ip_raw key, while reporting has_full_ip: true.
	defaultOverviewRaw := doReq(http.MethodGet, "overview", "", 200)
	for _, forbidden := range []string{ipv4, ipv6, `"ip_raw"`} {
		if strings.Contains(defaultOverviewRaw, forbidden) {
			t.Fatalf("default overview leaked %q: %s", forbidden, defaultOverviewRaw)
		}
	}
	var defaultOverview service.SecurityOverview
	if err := json.Unmarshal([]byte(defaultOverviewRaw), &defaultOverview); err != nil {
		t.Fatal(err)
	}
	if len(defaultOverview.Events) != 6 || len(defaultOverview.Bans) != 3 {
		t.Fatalf("unexpected default overview counts: events=%d bans=%d", len(defaultOverview.Events), len(defaultOverview.Bans))
	}
	for _, ev := range defaultOverview.Events {
		if !ev.HasFullIP || ev.IPRaw != "" || (ev.IPMasked != wantV4Mask && ev.IPMasked != wantV6Mask) {
			t.Fatalf("unexpected default event: %+v", ev)
		}
	}
	for _, ban := range defaultOverview.Bans {
		if !ban.HasFullIP || ban.IPRaw != "" || (ban.IPMasked != wantV4Mask && ban.IPMasked != wantV6Mask && ban.IPMasked != wantCIDRMask) {
			t.Fatalf("unexpected default overview ban: %+v", ban)
		}
	}

	defaultBansRaw := doReq(http.MethodGet, "bans", "", 200)
	for _, forbidden := range []string{ipv4, ipv6, `"ip_raw"`} {
		if strings.Contains(defaultBansRaw, forbidden) {
			t.Fatalf("default bans leaked %q: %s", forbidden, defaultBansRaw)
		}
	}
	var defaultBans []service.IPBanRecord
	if err := json.Unmarshal([]byte(defaultBansRaw), &defaultBans); err != nil {
		t.Fatal(err)
	}
	if len(defaultBans) != 3 {
		t.Fatalf("expected 3 bans, got %d", len(defaultBans))
	}
	for _, ban := range defaultBans {
		if !ban.HasFullIP || ban.IPRaw != "" {
			t.Fatalf("unexpected default ban: %+v", ban)
		}
	}

	// Simulate legacy rows with empty ip_raw in both security_events and ip_bans.
	if _, err := a.db.ExecContext(ctx, `INSERT INTO security_events
		(category,severity,ip_hash,ip_masked,ip_prefix,ip_raw,path,detail,action_taken,created_at)
		VALUES ('auth_failure','warn','legacy-ev-hash','192.0.2.*','192.0.2.0/24','','/login','authentication failed','',?)`, now.Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.ExecContext(ctx, `INSERT INTO ip_bans
		(ip_hash,ip_masked,ip_prefix,ip_raw,reason,source,hit_count,expires_at,created_at)
		VALUES ('legacy-ban-hash','192.0.2.*','192.0.2.0/24','','legacy ban','manual',1,0,?)`, now.Unix()); err != nil {
		t.Fatal(err)
	}

	// Opt-in reveal_ip=1 and reveal_ip=true on overview and bans.
	for _, qParam := range []string{"reveal_ip=1", "reveal_ip=true"} {
		overviewRaw := doReq(http.MethodGet, "overview?"+qParam, "", 200)
		var overview service.SecurityOverview
		if err := json.Unmarshal([]byte(overviewRaw), &overview); err != nil {
			t.Fatal(err)
		}
		seenEventRaw := map[string]int{}
		legacyEventFound := false
		for _, ev := range overview.Events {
			if ev.IPMasked == "192.0.2.*" {
				legacyEventFound = true
				if ev.HasFullIP || ev.IPRaw != "" {
					t.Fatalf("legacy event should not have full IP (%s): %+v", qParam, ev)
				}
				continue
			}
			if !ev.HasFullIP || ev.IPRaw == "" {
				t.Fatalf("expected revealed event IP (%s): %+v", qParam, ev)
			}
			seenEventRaw[ev.IPRaw]++
		}
		if !legacyEventFound || seenEventRaw[ipv4] != 3 || seenEventRaw[ipv6] != 3 {
			t.Fatalf("unexpected revealed events (%s): legacy=%t counts=%v", qParam, legacyEventFound, seenEventRaw)
		}

		// Verify raw JSON omits ip_raw on legacy event and legacy ban objects.
		var rawOverviewObj struct {
			Events []map[string]any `json:"events"`
			Bans   []map[string]any `json:"bans"`
		}
		if err := json.Unmarshal([]byte(overviewRaw), &rawOverviewObj); err != nil {
			t.Fatal(err)
		}
		for _, ev := range rawOverviewObj.Events {
			if ev["ip_masked"] == "192.0.2.*" {
				if _, exists := ev["ip_raw"]; exists {
					t.Fatalf("legacy event JSON must omit ip_raw (%s): %v", qParam, ev)
				}
				if has, ok := ev["has_full_ip"].(bool); !ok || has {
					t.Fatalf("legacy event JSON must have has_full_ip=false (%s): %v", qParam, ev)
				}
			}
		}
		for _, ban := range rawOverviewObj.Bans {
			if ban["ip_masked"] == "192.0.2.*" {
				if _, exists := ban["ip_raw"]; exists {
					t.Fatalf("legacy ban JSON must omit ip_raw (%s): %v", qParam, ban)
				}
				if has, ok := ban["has_full_ip"].(bool); !ok || has {
					t.Fatalf("legacy ban JSON must have has_full_ip=false (%s): %v", qParam, ban)
				}
			}
		}

		bansRaw := doReq(http.MethodGet, "bans?"+qParam, "", 200)
		var bans []service.IPBanRecord
		if err := json.Unmarshal([]byte(bansRaw), &bans); err != nil {
			t.Fatal(err)
		}
		seenBanRaw := map[string]bool{}
		legacyBanFound := false
		for _, ban := range bans {
			if ban.IPMasked == "192.0.2.*" {
				legacyBanFound = true
				if ban.HasFullIP || ban.IPRaw != "" {
					t.Fatalf("legacy ban should not have full IP (%s): %+v", qParam, ban)
				}
				continue
			}
			if !ban.HasFullIP || ban.IPRaw == "" {
				t.Fatalf("expected revealed ban IP (%s): %+v", qParam, ban)
			}
			seenBanRaw[ban.IPRaw] = true
		}
		if !legacyBanFound || !seenBanRaw[ipv4] || !seenBanRaw[ipv6] || !seenBanRaw[cidr] {
			t.Fatalf("unexpected revealed bans (%s): legacy=%t seen=%v", qParam, legacyBanFound, seenBanRaw)
		}

		var rawBanList []map[string]any
		if err := json.Unmarshal([]byte(bansRaw), &rawBanList); err != nil {
			t.Fatal(err)
		}
		for _, ban := range rawBanList {
			if ban["ip_masked"] == "192.0.2.*" {
				if _, exists := ban["ip_raw"]; exists {
					t.Fatalf("legacy ban list JSON must omit ip_raw (%s): %v", qParam, ban)
				}
			}
		}
	}
}

func TestAgentSyncBypassesIPBanAndUsesDedicatedNodeBucket(t *testing.T) {
	ctx := context.Background()
	a := auditAPI(t)
	a.billing = service.Billing{DB: a.db}
	if err := service.EnsureSecurityDefenseSchema(ctx, a.db); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { securityGuards.Delete(a.db) })

	if _, err := a.db.ExecContext(ctx, `INSERT INTO nodes(id,code,name,node_token) VALUES(1,'edge1','Edge1','edge1-real-token')`); err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.ExecContext(ctx, `INSERT INTO users(id,uid,username,sub_token,proxy_uuid,hy2_password,tier)
		VALUES(1,'u-alice','Alice','sub-alice','11111111-1111-4111-8111-111111111111','hy2pass','gold')`); err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.ExecContext(ctx, `INSERT INTO endpoints(id,name,protocol,physical_node_id,inbound_tag,tag_suffix,listen_port,client_host,client_port,tls_sni,reality_public_key,reality_private_key,reality_short_id,reality_handshake_server)
		VALUES(1,'Edge1','vless',1,'in-edge1','edge1',443,'edge1.example',443,'cdn.example','pub','priv','a1b2','cdn.example')`); err != nil {
		t.Fatal(err)
	}

	r := chi.NewRouter()
	r.Use(a.ipBanFilter, requestBodyLimit, a.rateLimits)
	r.Get("/sub/{token}", func(w http.ResponseWriter, r *http.Request) {
		a.subscription(w, r, chi.URLParam(r, "token"), false)
	})
	r.Post("/api/v1/agent/sync", wrap(a.sync))

	const nodeEgressIP = "198.51.100.55"

	// Trigger 25 invalid /sub/ probes from the proxy node's egress IP to auto-ban it in ip_bans.
	for i := range 25 {
		req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/sub/bad-token-%d", i), nil)
		req.RemoteAddr = "127.0.0.1:20000"
		req.Header.Set("X-Real-IP", nodeEgressIP)
		w := httptest.NewRecorder()
		a.subscription(w, req, fmt.Sprintf("bad-token-%d", i), false)
		if w.Code != http.StatusNotFound {
			t.Fatalf("probe %d returned %d, want 404", i, w.Code)
		}
	}
	if banned, _ := a.secGuard().IsBanned(ctx, nodeEgressIP, time.Now()); !banned {
		t.Fatal("expected node egress IP to be auto-banned after 25 invalid /sub/ probes")
	}

	doSync := func(ip, authHeader, reportID, hash string) *httptest.ResponseRecorder {
		t.Helper()
		payload := fmt.Sprintf(`{"report_id":%q,"current_config_hash":%q}`, reportID, hash)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/sync", strings.NewReader(payload))
		req.RemoteAddr = "127.0.0.1:20001"
		req.Header.Set("X-Real-IP", ip)
		if authHeader != "" {
			req.Header.Set("Authorization", authHeader)
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}

	// 1. Ordinary /sub/ request from banned IP returns 403.
	subReq := httptest.NewRequest(http.MethodGet, "/sub/sub-alice", nil)
	subReq.RemoteAddr = "127.0.0.1:20002"
	subReq.Header.Set("X-Real-IP", nodeEgressIP)
	subW := httptest.NewRecorder()
	r.ServeHTTP(subW, subReq)
	if subW.Code != http.StatusForbidden {
		t.Fatalf("ordinary /sub/ from banned IP returned %d, want 403", subW.Code)
	}

	// 2. Warm up node token cache, then verify forged Bearer token gets 403 without querying SQLite.
	first := doSync(nodeEgressIP, "Bearer edge1-real-token", "rep-1", "")
	if first.Code != http.StatusOK {
		t.Fatalf("valid agent sync from banned IP returned %d, want 200: %s", first.Code, first.Body.String())
	}
	var firstResp service.Reply
	if err := json.Unmarshal(first.Body.Bytes(), &firstResp); err != nil {
		t.Fatal(err)
	}
	if firstResp.State == nil || len(firstResp.State.Inbounds) != 1 {
		t.Fatalf("expected 1 active inbound on initial sync, got %+v", firstResp)
	}

	// Hold the sole SQLite connection so any per-request DB lookup on a forged token would block/fail.
	conn, err := a.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	forgedReq := httptest.NewRequest(http.MethodPost, "/api/v1/agent/sync", strings.NewReader(`{"report_id":"forged"}`))
	forgedReq.RemoteAddr = "127.0.0.1:20003"
	forgedReq.Header.Set("X-Real-IP", nodeEgressIP)
	forgedReq.Header.Set("Authorization", "Bearer forged-random-token")
	deadlineCtx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	forgedW := httptest.NewRecorder()
	r.ServeHTTP(forgedW, forgedReq.WithContext(deadlineCtx))
	cancel()
	conn.Close()
	if forgedW.Code != http.StatusForbidden {
		t.Fatalf("forged agent token from banned IP returned %d, want 403: %s", forgedW.Code, forgedW.Body.String())
	}

	// 3. Revoke user and verify the legitimate agent STILL receives desired_state revocation despite IP ban.
	if _, err := a.db.ExecContext(ctx, `UPDATE users SET status='disabled' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	revoked := doSync(nodeEgressIP, "Bearer edge1-real-token", "rep-2", firstResp.Hash)
	if revoked.Code != http.StatusOK {
		t.Fatalf("valid agent revocation sync returned %d, want 200: %s", revoked.Code, revoked.Body.String())
	}
	var revokedResp service.Reply
	if err := json.Unmarshal(revoked.Body.Bytes(), &revokedResp); err != nil {
		t.Fatal(err)
	}
	if !revokedResp.NeedSync || revokedResp.State == nil || len(revokedResp.State.Inbounds) != 0 {
		t.Fatalf("expected revocation desired_state with 0 inbounds, got %+v", revokedResp)
	}

	// 4. Exhaust the anonymous ipKey bucket on /api/v1/agent/sync from another IP; valid node must still use node:<id> bucket.
	const sharedIP = "203.0.113.88"
	if _, err := a.db.ExecContext(ctx, `UPDATE system_settings SET value='200' WHERE key='token_bruteforce_threshold'`); err != nil {
		t.Fatal(err)
	}
	a.secGuard().InvalidateCache()
	hit429 := false
	for i := range 65 {
		w := doSync(sharedIP, "Bearer bad-probe", fmt.Sprintf("anon-%d", i), "")
		if w.Code == http.StatusTooManyRequests {
			hit429 = true
			break
		}
	}
	if !hit429 {
		t.Fatal("expected anonymous probes to exhaust shared ipKey agentSync bucket")
	}
	validOnSharedIP := doSync(sharedIP, "Bearer edge1-real-token", "rep-3", revokedResp.Hash)
	if validOnSharedIP.Code != http.StatusOK {
		t.Fatalf("valid node on shared IP with exhausted ipKey bucket returned %d, want 200: %s", validOnSharedIP.Code, validOnSharedIP.Body.String())
	}

	// 5. Invalidating node token cache after node removal immediately revokes bypass.
	if _, err := a.db.ExecContext(ctx, `DELETE FROM endpoints; DELETE FROM nodes WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	a.invalidateNodeTokenCache()
	afterDelete := doSync(nodeEgressIP, "Bearer edge1-real-token", "rep-4", "")
	if afterDelete.Code != http.StatusForbidden {
		t.Fatalf("deleted node token from banned IP returned %d, want 403", afterDelete.Code)
	}
}
