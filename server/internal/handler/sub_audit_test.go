package handler

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"singfleet/server/internal/db"
	"singfleet/server/internal/service"
)

func auditAPI(t *testing.T) *API {
	t.Helper()
	d, err := db.Open(filepath.Join(t.TempDir(), "audit.db"), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	if err := service.EnsureSubAuditSchema(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	return &API{db: d}
}

func TestSubAuditHandlers(t *testing.T) {
	a := auditAPI(t)
	if _, err := a.db.Exec(`INSERT INTO users(id,uid,username,sub_token,proxy_uuid,hy2_password)
		VALUES(1,'a','Alice','x','ax','ah'),(2,'b','Bob','y','bx','bh')`); err != nil {
		t.Fatal(err)
	}
	for id := int64(1); id <= 2; id++ {
		err := service.RecordSubAccess(context.Background(), a.db, nil, service.SubAccessEvent{UserID: id, Kind: "sub", ClientIP: "192.0.2.29", UserAgent: "curl"})
		if err != nil {
			t.Fatal(err)
		}
	}
	router := chi.NewRouter()
	router.Get("/sub-audit", wrap(a.subAudit))
	router.Get("/users/{id}/sub-audit", wrap(a.userSubAudit))
	for _, tc := range []struct {
		path          string
		status, users int
	}{
		{"/sub-audit", 200, 2}, {"/sub-audit?user_id=1&kind=sub&hours=168", 200, 1},
		{"/users/2/sub-audit?hours=720", 200, 1}, {"/sub-audit?anomaly_only=true", 200, 0},
		{"/sub-audit?user_id=0", 400, 0}, {"/sub-audit?kind=invalid", 400, 0}, {"/sub-audit?anomaly_only=maybe", 400, 0},
		{"/sub-audit?hours=-1", 400, 0}, {"/users/1/sub-audit?hours=721", 400, 0}, {"/users/no/sub-audit", 400, 0},
	} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if w.Code != tc.status {
			t.Fatalf("%s: %d %s", tc.path, w.Code, w.Body)
		}
		if tc.status != 200 {
			continue
		}
		var res service.SubAuditResult
		if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil || len(res.Users) != tc.users || res.Summary.TotalPulls != int64(tc.users) {
			t.Fatal(tc.path, res, err)
		}
		if strings.HasPrefix(tc.path, "/users/2/") && (res.Users[0].Username != "Bob" || res.Hours != 720) {
			t.Fatal(res)
		}
	}
}

func TestSettingsSubAudit(t *testing.T) {
	a := auditAPI(t)
	put := func(values map[string]string, status int) {
		t.Helper()
		b, err := json.Marshal(values)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		wrap(a.putSettings)(w, httptest.NewRequest(http.MethodPut, "/settings", strings.NewReader(string(b))))
		if w.Code != status {
			t.Fatalf("%v: %d %s", values, w.Code, w.Body)
		}
	}
	for _, v := range []map[string]string{
		{"sub_audit_enabled": "true", "sub_leak_window_minutes": "5", "sub_leak_ip_threshold": "2", "sub_leak_req_threshold": "5"},
		{"sub_audit_enabled": "false", "sub_leak_window_minutes": "1440", "sub_leak_ip_threshold": "100", "sub_leak_req_threshold": "1000"},
	} {
		put(v, 200)
	}
	for k, vals := range map[string][]string{
		"sub_audit_enabled": {"True", "1"}, "sub_leak_window_minutes": {"4", "1441", "60.5"},
		"sub_leak_ip_threshold": {"1", "101", " 5"}, "sub_leak_req_threshold": {"4", "1001", "1e2"}, "_sub_audit_key": {"fake"},
	} {
		for _, v := range vals {
			put(map[string]string{k: v}, 400)
		}
	}
	for _, suffix := range []string{"", "?fields=sub_audit_enabled,sub_leak_window_minutes,sub_leak_ip_threshold,sub_leak_req_threshold,_sub_audit_key"} {
		w := httptest.NewRecorder()
		wrap(a.getSettings)(w, httptest.NewRequest(http.MethodGet, "/settings"+suffix, nil))
		var values map[string]string
		if err := json.Unmarshal(w.Body.Bytes(), &values); err != nil || w.Code != 200 {
			t.Fatal(w.Body, err)
		}
		if _, ok := values["_sub_audit_key"]; ok {
			t.Fatal("private key exposed")
		}
		if values["sub_audit_enabled"] != "false" || values["sub_leak_window_minutes"] != "1440" || values["sub_leak_ip_threshold"] != "100" || values["sub_leak_req_threshold"] != "1000" {
			t.Fatal(values)
		}
	}
}

func TestSubAuditRevealFullIPOptIn(t *testing.T) {
	ctx := context.Background()
	a := auditAPI(t)
	if _, err := a.db.ExecContext(ctx, `INSERT INTO users(id,uid,username,sub_token,proxy_uuid,hy2_password)
		VALUES(1,'u1','Alice','sub1','uuid1','hy1'),
		      (2,'u2','Bob','sub2','uuid2','hy2'),
		      (3,'u3','Charlie','sub3','uuid3','hy3')`); err != nil {
		t.Fatal(err)
	}

	const (
		ipv4 = "198.51.100.77"
		ipv6 = "2001:db8:abcd:1234::88"
	)
	if err := service.RecordSubAccess(ctx, a.db, nil, service.SubAccessEvent{
		UserID: 1, Kind: "sub", ClientIP: ipv4, UserAgent: "Mihomo/1.18",
	}); err != nil {
		t.Fatal(err)
	}
	if err := service.RecordSubAccess(ctx, a.db, nil, service.SubAccessEvent{
		UserID: 2, Kind: "mrs", ClientIP: ipv6, UserAgent: "sing-box/1.9",
	}); err != nil {
		t.Fatal(err)
	}

	wantV4Mask, _ := service.MaskAndPrefixIP(ipv4)
	wantV6Mask, _ := service.MaskAndPrefixIP(ipv6)

	router := chi.NewRouter()
	router.Get("/api/v1/admin/sub-audit", wrap(a.subAudit))
	router.Get("/api/v1/admin/users/{id}/sub-audit", wrap(a.userSubAudit))

	doGet := func(path string) string {
		t.Helper()
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s returned %d: %s", path, w.Code, w.Body.String())
		}
		return w.Body.String()
	}

	// Default endpoints MUST NOT leak raw IPs or ip_raw / last_ip_raw keys, while returning has_full_ip: true and masked IPs.
	for _, tc := range []struct {
		path      string
		wantUsers int
		wantLogs  int
		wantMasks map[int64]string
	}{
		{"/api/v1/admin/sub-audit", 2, 2, map[int64]string{1: wantV4Mask, 2: wantV6Mask}},
		{"/api/v1/admin/users/1/sub-audit", 1, 1, map[int64]string{1: wantV4Mask}},
		{"/api/v1/admin/users/2/sub-audit", 1, 1, map[int64]string{2: wantV6Mask}},
	} {
		raw := doGet(tc.path)
		for _, forbidden := range []string{ipv4, ipv6, `"ip_raw"`, `"last_ip_raw"`} {
			if strings.Contains(raw, forbidden) {
				t.Fatalf("GET %s leaked %q: %s", tc.path, forbidden, raw)
			}
		}
		var res service.SubAuditResult
		if err := json.Unmarshal([]byte(raw), &res); err != nil {
			t.Fatal(tc.path, err)
		}
		if len(res.Users) != tc.wantUsers || len(res.Logs) != tc.wantLogs {
			t.Fatalf("GET %s unexpected counts: users=%d logs=%d", tc.path, len(res.Users), len(res.Logs))
		}
		for _, u := range res.Users {
			if !u.HasFullIP || u.LastIPRaw != "" || u.LastIPMasked != tc.wantMasks[u.UserID] {
				t.Fatalf("GET %s unexpected user risk: %+v", tc.path, u)
			}
		}
		for _, l := range res.Logs {
			if !l.HasFullIP || l.IPRaw != "" || l.IPMasked != tc.wantMasks[l.UserID] {
				t.Fatalf("GET %s unexpected log entry: %+v", tc.path, l)
			}
		}
	}

	// Insert a legacy row with ip_raw='' for user 3.
	if _, err := a.db.ExecContext(ctx, `INSERT INTO subscription_access_logs
		(user_id,kind,format,client_ip_hash,ip_masked,ip_prefix,ip_raw,user_agent,client_family,status_code)
		VALUES(3,'sub','mihomo','legacy-hash','192.0.2.*','192.0.2.0/24','','curl/8','curl',200)`); err != nil {
		t.Fatal(err)
	}

	// Opt-in reveal_ip=1 and reveal_ip=true on both list and per-user endpoints.
	for _, qParam := range []string{"reveal_ip=1", "reveal_ip=true"} {
		// 1. Global /api/v1/admin/sub-audit
		rawAll := doGet("/api/v1/admin/sub-audit?" + qParam)
		var resAll service.SubAuditResult
		if err := json.Unmarshal([]byte(rawAll), &resAll); err != nil {
			t.Fatal(err)
		}
		if len(resAll.Users) != 3 || len(resAll.Logs) != 3 {
			t.Fatalf("GET sub-audit?%s unexpected counts: users=%d logs=%d", qParam, len(resAll.Users), len(resAll.Logs))
		}
		wantRawByUser := map[int64]string{1: ipv4, 2: ipv6, 3: ""}
		wantMaskByUser := map[int64]string{1: wantV4Mask, 2: wantV6Mask, 3: "192.0.2.*"}
		for _, u := range resAll.Users {
			wantRaw := wantRawByUser[u.UserID]
			wantHas := wantRaw != ""
			if u.HasFullIP != wantHas || u.LastIPRaw != wantRaw || u.LastIPMasked != wantMaskByUser[u.UserID] {
				t.Fatalf("GET sub-audit?%s unexpected user %d: %+v", qParam, u.UserID, u)
			}
		}
		for _, l := range resAll.Logs {
			wantRaw := wantRawByUser[l.UserID]
			wantHas := wantRaw != ""
			if l.HasFullIP != wantHas || l.IPRaw != wantRaw || l.IPMasked != wantMaskByUser[l.UserID] {
				t.Fatalf("GET sub-audit?%s unexpected log for user %d: %+v", qParam, l.UserID, l)
			}
		}

		// Verify raw JSON omits ip_raw and last_ip_raw for legacy row even when reveal_ip is enabled.
		var rawObj struct {
			Users []map[string]any `json:"users"`
			Logs  []map[string]any `json:"logs"`
		}
		if err := json.Unmarshal([]byte(rawAll), &rawObj); err != nil {
			t.Fatal(err)
		}
		for _, u := range rawObj.Users {
			if u["username"] == "Charlie" {
				if _, exists := u["last_ip_raw"]; exists {
					t.Fatalf("legacy user JSON must omit last_ip_raw (%s): %v", qParam, u)
				}
				if has, ok := u["has_full_ip"].(bool); !ok || has {
					t.Fatalf("legacy user JSON must have has_full_ip=false (%s): %v", qParam, u)
				}
			}
		}
		for _, l := range rawObj.Logs {
			if l["username"] == "Charlie" {
				if _, exists := l["ip_raw"]; exists {
					t.Fatalf("legacy log JSON must omit ip_raw (%s): %v", qParam, l)
				}
				if has, ok := l["has_full_ip"].(bool); !ok || has {
					t.Fatalf("legacy log JSON must have has_full_ip=false (%s): %v", qParam, l)
				}
			}
		}

		// 2. Per-user /api/v1/admin/users/{id}/sub-audit
		for _, tc := range []struct {
			path     string
			wantRaw  string
			wantMask string
			wantHas  bool
		}{
			{"/api/v1/admin/users/1/sub-audit?" + qParam, ipv4, wantV4Mask, true},
			{"/api/v1/admin/users/2/sub-audit?" + qParam, ipv6, wantV6Mask, true},
			{"/api/v1/admin/users/3/sub-audit?" + qParam, "", "192.0.2.*", false},
		} {
			rawUser := doGet(tc.path)
			if !tc.wantHas {
				for _, forbidden := range []string{`"ip_raw"`, `"last_ip_raw"`} {
					if strings.Contains(rawUser, forbidden) {
						t.Fatalf("GET %s must omit %s for legacy row: %s", tc.path, forbidden, rawUser)
					}
				}
			}
			var resUser service.SubAuditResult
			if err := json.Unmarshal([]byte(rawUser), &resUser); err != nil {
				t.Fatal(tc.path, err)
			}
			if len(resUser.Users) != 1 || len(resUser.Logs) != 1 {
				t.Fatalf("GET %s unexpected counts: %+v", tc.path, resUser)
			}
			u, l := resUser.Users[0], resUser.Logs[0]
			if u.HasFullIP != tc.wantHas || u.LastIPRaw != tc.wantRaw || u.LastIPMasked != tc.wantMask {
				t.Fatalf("GET %s unexpected user: %+v", tc.path, u)
			}
			if l.HasFullIP != tc.wantHas || l.IPRaw != tc.wantRaw || l.IPMasked != tc.wantMask {
				t.Fatalf("GET %s unexpected log: %+v", tc.path, l)
			}
		}
	}
}
