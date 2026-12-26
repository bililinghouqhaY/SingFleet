package handler_test

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestDashboardNodeTrafficPool(t *testing.T) {
	c, d, token := setup(t)
	login(c, token)

	// Empty fleet returns zeroed pool and non-nil empty top_nodes array.
	empty := getAnalytics(t, c, dashboardURL)
	emptyPool, ok := empty["node_traffic_pool"].(map[string]any)
	if !ok {
		t.Fatalf("node_traffic_pool missing or wrong type: %T", empty["node_traffic_pool"])
	}
	checkFields(t, emptyPool, map[string]any{
		"used_bytes":           0,
		"total_quota_bytes":    0,
		"remaining_bytes":      0,
		"used_percent":         0,
		"all_nodes_used_bytes": 0,
		"quota_nodes":          0,
		"unlimited_nodes":      0,
		"warning_nodes":        0,
		"critical_nodes":       0,
	})
	analyticsRows(t, emptyPool, "top_nodes", 0)

	// Populate 8 quota nodes, 2 unlimited nodes, and 2 retiring nodes (which must be excluded).
	analyticsExec(t, d, `INSERT INTO nodes(id,code,name,region,node_token,status,traffic_used_bytes,traffic_quota_bytes,retiring_at) VALUES
		(1,'n1','Node 1','JP','tok1','active',1050,1000,0),
		(2,'n2','Node 2','US','tok2','active',980,1000,0),
		(3,'n3','Node 3','SG','tok3','active',900,1000,0),
		(4,'n4','Node 4','DE','tok4','paused_quota',850,1000,0),
		(5,'n5','Node 5','HK','tok5','active',800,1000,0),
		(6,'n6','Node 6','UK','tok6','active',500,1000,0),
		(7,'n7','Node 7','FR','tok7','active',200,1000,0),
		(8,'n8','Node 8','NL','tok8','active',0,1000,0),
		(9,'u1','Unlim 1','JP','tok9','active',3000,0,0),
		(10,'u2','Unlim 2','US','tok10','active',500,0,0),
		(11,'r1','Retire Quota','SG','tok11','paused_quota',9999,10000,1700000000),
		(12,'r2','Retire Unlim','DE','tok12','active',8888,0,1700000000)`)

	data := getAnalytics(t, c, dashboardURL)
	pool, ok := data["node_traffic_pool"].(map[string]any)
	if !ok {
		t.Fatalf("node_traffic_pool missing or wrong type: %T", data["node_traffic_pool"])
	}
	// Quota nodes: used = 1050+980+900+850+800+500+200+0 = 5280, quota = 8000, remaining = 2720, used_percent = 66.0
	// All non-retiring nodes used = 5280 + 3000 + 500 = 8780
	// Critical: n1 (105% >= 98), n2 (98% >= 98), n4 (paused_quota even though 85%) => 3
	// Warning: n3 (90%), n5 (80%) => 2 (n4 excluded from warning because paused_quota)
	checkFields(t, pool, map[string]any{
		"used_bytes":           5280,
		"total_quota_bytes":    8000,
		"remaining_bytes":      2720,
		"used_percent":         66.0,
		"all_nodes_used_bytes": 8780,
		"quota_nodes":          8,
		"unlimited_nodes":      2,
		"warning_nodes":        2,
		"critical_nodes":       3,
	})

	top := analyticsRows(t, pool, "top_nodes", 6)
	wantOrder := []struct {
		id      int
		code    string
		name    string
		region  string
		status  string
		used    int
		quota   int
		percent float64
	}{
		{1, "n1", "Node 1", "JP", "active", 1050, 1000, 105},
		{2, "n2", "Node 2", "US", "active", 980, 1000, 98},
		{3, "n3", "Node 3", "SG", "active", 900, 1000, 90},
		{4, "n4", "Node 4", "DE", "paused_quota", 850, 1000, 85},
		{5, "n5", "Node 5", "HK", "active", 800, 1000, 80},
		{6, "n6", "Node 6", "UK", "active", 500, 1000, 50},
	}
	for i, w := range wantOrder {
		checkFields(t, top[i], map[string]any{
			"id":           w.id,
			"code":         w.code,
			"name":         w.name,
			"region":       w.region,
			"status":       w.status,
			"used_bytes":   w.used,
			"quota_bytes":  w.quota,
			"used_percent": w.percent,
		})
	}

	// Over-quota pool clamps remaining_bytes to 0.
	analyticsExec(t, d, `UPDATE nodes SET traffic_used_bytes=2000 WHERE id IN (1,2,3,4,5)`)
	over := getAnalytics(t, c, dashboardURL)["node_traffic_pool"].(map[string]any)
	checkFields(t, over, map[string]any{
		"used_bytes":        10700,
		"total_quota_bytes": 8000,
		"remaining_bytes":   0,
		"used_percent":      133.75,
	})
}

func TestUIAppearanceSettingsValidation(t *testing.T) {
	c, _, token := setup(t)
	login(c, token)

	put := func(payload map[string]string, status int) {
		t.Helper()
		b, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		c.call("PUT", "/api/v1/admin/settings", string(b), status)
	}

	// Valid presets and formats.
	validPNG := "data:image/png;base64," + base64.StdEncoding.EncodeToString([]byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A})
	validWebP := "data:image/webp;base64," + base64.StdEncoding.EncodeToString([]byte("RIFFxxxxWEBP"))
	validJPEG := "data:image/jpeg;base64," + base64.StdEncoding.EncodeToString([]byte{0xFF, 0xD8, 0xFF, 0xD9})
	validICO := "data:image/x-icon;base64," + base64.StdEncoding.EncodeToString([]byte{0x00, 0x00, 0x01, 0x00})

	for _, preset := range []string{"", "lavender", "ocean", "emerald", "indigo", "rose", "amber", "crimson", "graphite", "#00ffaa", "#Ab12EF"} {
		put(map[string]string{"ui_theme_accent": preset}, 200)
	}
	for _, icon := range []string{"", "layers", "globe", "shield", "cpu", "sparkles", "compass", "zap", "orbit", validPNG, validWebP, validJPEG, validICO} {
		put(map[string]string{"ui_site_icon": icon}, 200)
	}
	put(map[string]string{
		"ui_site_name":        "  " + strings.Repeat("云", 32) + "  ",
		"ui_site_subtitle":    strings.Repeat("控", 40),
		"ui_dashboard_layout": `{"order":["pool","traffic"],"hidden":["alerts"]}`,
	}, 200)
	put(map[string]string{
		"ui_site_name":        "",
		"ui_site_subtitle":    "",
		"ui_dashboard_layout": "",
	}, 200)
	put(map[string]string{
		"ui_dashboard_layout": `{}`,
	}, 200)

	// Invalid cases that must be rejected with 400.
	oversizedIcon := "data:image/png;base64," + base64.StdEncoding.EncodeToString(make([]byte, 50000))
	if len(oversizedIcon) <= 65536 {
		t.Fatalf("test bug: expected oversized icon > 65536 bytes, got %d", len(oversizedIcon))
	}
	oversizedLayout := `{"pad":"` + strings.Repeat("a", 16384) + `"}`

	invalidCases := []struct {
		name    string
		payload map[string]string
	}{
		{"site_name_too_long", map[string]string{"ui_site_name": strings.Repeat("a", 33)}},
		{"site_name_control_newline", map[string]string{"ui_site_name": "SP\nNet"}},
		{"site_name_control_nul", map[string]string{"ui_site_name": "SP\x00Net"}},
		{"site_subtitle_too_long", map[string]string{"ui_site_subtitle": strings.Repeat("b", 41)}},
		{"site_subtitle_control_tab", map[string]string{"ui_site_subtitle": "sub\ttitle"}},
		{"accent_short_hex", map[string]string{"ui_theme_accent": "#fff"}},
		{"accent_css_injection", map[string]string{"ui_theme_accent": "#fff; background:url(javascript:alert(1))"}},
		{"accent_bad_hex_char", map[string]string{"ui_theme_accent": "#12345g"}},
		{"accent_unknown_preset", map[string]string{"ui_theme_accent": "neon"}},
		{"accent_uppercase_preset", map[string]string{"ui_theme_accent": "Ocean"}},
		{"icon_svg_xss", map[string]string{"ui_site_icon": "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(`<svg onload="alert(1)"/>`))}},
		{"icon_html_xss", map[string]string{"ui_site_icon": "data:text/html;base64," + base64.StdEncoding.EncodeToString([]byte(`<script>alert(1)</script>`))}},
		{"icon_javascript_url", map[string]string{"ui_site_icon": "javascript:alert(1)"}},
		{"icon_remote_url", map[string]string{"ui_site_icon": "https://evil.example/icon.png"}},
		{"icon_unknown_preset", map[string]string{"ui_site_icon": "rocket"}},
		{"icon_empty_base64", map[string]string{"ui_site_icon": "data:image/png;base64,"}},
		{"icon_broken_base64", map[string]string{"ui_site_icon": "data:image/png;base64,!!!not-valid-base64!!!"}},
		{"icon_newline_in_base64", map[string]string{"ui_site_icon": "data:image/png;base64,aGVs\nbG8="}},
		{"icon_oversized", map[string]string{"ui_site_icon": oversizedIcon}},
		{"layout_invalid_json", map[string]string{"ui_dashboard_layout": "{invalid"}},
		{"layout_array", map[string]string{"ui_dashboard_layout": `["a","b"]`}},
		{"layout_null", map[string]string{"ui_dashboard_layout": `null`}},
		{"layout_string", map[string]string{"ui_dashboard_layout": `"hello"`}},
		{"layout_number", map[string]string{"ui_dashboard_layout": `123`}},
		{"layout_bool", map[string]string{"ui_dashboard_layout": `true`}},
		{"layout_oversized", map[string]string{"ui_dashboard_layout": oversizedLayout}},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			put(tc.payload, 400)
		})
	}
}

func TestUIAppearancePublicEndpoint(t *testing.T) {
	c, d, token := setup(t)

	// Unauthenticated client reads default appearance.
	anon := &client{t: t, app: c.app, cookies: map[string]*http.Cookie{}}
	got := jsonObject(t, anon.call("GET", "/api/v1/ui-appearance", "", 200))
	if len(got) != 4 {
		t.Fatalf("expected exactly 4 appearance keys, got %d: %v", len(got), got)
	}
	checkFields(t, got, map[string]any{
		"ui_site_name":     "SingPlane",
		"ui_site_subtitle": "网络控制台",
		"ui_theme_accent":  "",
		"ui_site_icon":     "layers",
	})

	// Admin updates appearance, dashboard layout, and secret bot token.
	login(c, token)
	validPNG := "data:image/png;base64," + base64.StdEncoding.EncodeToString([]byte{0x89, 0x50, 0x4E, 0x47})
	layout := `{"cards":["traffic_pool","hot_nodes"],"compact":true}`
	body, err := json.Marshal(map[string]string{
		"ui_site_name":        "  My Cloud  ",
		"ui_site_subtitle":    "Edge Panel",
		"ui_theme_accent":     "#3B82F6",
		"ui_site_icon":        validPNG,
		"ui_dashboard_layout": layout,
		"tg_bot_token":        "super-secret-tg-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	c.call("PUT", "/api/v1/admin/settings", string(body), 200)

	// Unauthenticated endpoint reflects updated 4 appearance keys and leaks nothing else.
	resp := anon.call("GET", "/api/v1/ui-appearance", "", 200)
	raw := resp.Body.String()
	for _, forbidden := range []string{"ui_dashboard_layout", "traffic_pool", "tg_bot_token", "super-secret", "_member_descriptor_key", "_sub_audit_key", "legacy_tier_tokens"} {
		if strings.Contains(raw, forbidden) {
			t.Fatalf("/api/v1/ui-appearance leaked %q in body: %s", forbidden, raw)
		}
	}
	updated := jsonObject(t, resp)
	if len(updated) != 4 {
		t.Fatalf("expected exactly 4 appearance keys, got %d: %v", len(updated), updated)
	}
	checkFields(t, updated, map[string]any{
		"ui_site_name":     "My Cloud",
		"ui_site_subtitle": "Edge Panel",
		"ui_theme_accent":  "#3B82F6",
		"ui_site_icon":     validPNG,
	})

	// Admin can read ui_dashboard_layout via authenticated settings endpoint.
	adminLayout := jsonObject(t, c.call("GET", "/api/v1/admin/settings?fields=ui_dashboard_layout", "", 200))
	checkFields(t, adminLayout, map[string]any{"ui_dashboard_layout": layout})

	// If appearance rows are missing in DB, defaults from db.Defaults are returned.
	analyticsExec(t, d, `DELETE FROM system_settings WHERE key IN ('ui_site_name','ui_site_subtitle','ui_theme_accent','ui_site_icon')`)
	fallback := jsonObject(t, anon.call("GET", "/api/v1/ui-appearance", "", 200))
	checkFields(t, fallback, map[string]any{
		"ui_site_name":     "SingPlane",
		"ui_site_subtitle": "网络控制台",
		"ui_theme_accent":  "",
		"ui_site_icon":     "layers",
	})
}
