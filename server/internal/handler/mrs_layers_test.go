package handler_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
	"singfleet/server/internal/service"
)

func TestMRSLayersCRUDRealtimePropagationAndBackup(t *testing.T) {
	c, d, recovery := setup(t)
	login(c, recovery)
	c.call("PUT", "/api/v1/admin/settings", `{"sub_domain":"sub.example"}`, 200)

	u1 := jsonObject(t, c.call("POST", "/api/v1/admin/users", `{"username":"owner"}`, 200))
	u2 := jsonObject(t, c.call("POST", "/api/v1/admin/users", `{"username":"member"}`, 200))
	u3 := jsonObject(t, c.call("POST", "/api/v1/admin/users", `{"username":"guest"}`, 200))
	id1 := int64(u1["id"].(float64))
	id2 := int64(u2["id"].(float64))
	id3 := int64(u3["id"].(float64))
	mrs1 := u1["mrs_token"].(string)
	mrs2 := u2["mrs_token"].(string)
	mrs3 := u3["mrs_token"].(string)

	fetchSub := func(path string) string {
		t.Helper()
		req := httptest.NewRequest("GET", path, nil)
		w := httptest.NewRecorder()
		c.app.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s = %d: %s", path, w.Code, w.Body.String())
		}
		return w.Body.String()
	}

	// 1. Create a reusable overlay layer bound to owner + member.
	layerBody := map[string]any{
		"name":        "OfficeMesh 内网",
		"description": "办公内网叠加层",
		"enabled":     true,
		"sort_order":  10,
		"user_ids":    []int64{id1, id2},
		"override": map[string]any{
			"custom_proxies": []map[string]any{
				{
					"name":    "OfficeMesh-GW",
					"enabled": true,
					"yaml":    "name: OfficeMesh-GW\ntype: direct",
				},
			},
			"extra_groups": []map[string]any{
				{
					"name":        "OfficeMesh",
					"category":    "custom",
					"enabled":     true,
					"type":        "select",
					"proxies":     []string{"OfficeMesh-GW", "DIRECT"},
					"include_all": false,
					"use":         []string{},
				},
			},
			"group_order": []string{"默认", "OfficeMesh", "自动选择"},
			"extra_rules": []map[string]any{
				{"enabled": true, "category": "direct", "rule": "DOMAIN,vpn.example.org,DIRECT"},
				{"enabled": true, "category": "custom", "rule": "IP-CIDR,192.168.10.0/24,OfficeMesh,no-resolve"},
			},
			"extra_nameserver_policy": []map[string]any{
				{"key": "+.example.org", "servers": []string{"udp://192.168.10.1:53#OfficeMesh"}},
				{"key": "vpn.example.org", "servers": []string{"https://223.5.5.5/dns-query#DIRECT"}},
			},
			"extra_fake_ip_filter": []string{"DOMAIN-SUFFIX,example.org,real-ip"},
		},
	}
	created := jsonObject(t, c.call("POST", "/api/v1/admin/mrs/layers", string(encodeJSON(t, layerBody)), 200))
	layerID := int64(created["id"].(float64))
	updatedAt := int64(created["updated_at"].(float64))

	// Duplicate name conflicts with 409.
	c.call("POST", "/api/v1/admin/mrs/layers", string(encodeJSON(t, layerBody)), 409)

	// List layers reports bound users & counts.
	listResp := jsonObject(t, c.call("GET", "/api/v1/admin/mrs/layers", "", 200))
	items := listResp["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("expected 1 layer, got %d", len(items))
	}
	row0 := items[0].(map[string]any)
	if len(row0["user_ids"].([]any)) != 2 {
		t.Fatalf("expected 2 bound users, got %v", row0["user_ids"])
	}

	// 2. Both owner and member immediately receive OfficeMesh group (at index 1), node, rules, and ordered DNS policy; guest does not.
	for _, token := range []string{mrs1, mrs2} {
		y := fetchSub("/mrs/" + token)
		if !strings.Contains(y, "OfficeMesh-GW") || !strings.Contains(y, "IP-CIDR,192.168.10.0/24,OfficeMesh,no-resolve") {
			t.Fatalf("bound user missing overlay layer content:\n%s", y)
		}
		var doc map[string]any
		if err := yaml.Unmarshal([]byte(y), &doc); err != nil {
			t.Fatal(err)
		}
		groups := doc["proxy-groups"].([]any)
		if groups[0].(map[string]any)["name"] != "默认" || groups[1].(map[string]any)["name"] != "OfficeMesh" {
			t.Fatalf("layer group_order not applied: [0]=%v [1]=%v", groups[0].(map[string]any)["name"], groups[1].(map[string]any)["name"])
		}
		// Exact vpn.example.org must appear before +.example.org in raw YAML.
		if strings.Index(y, "vpn.example.org:") > strings.Index(y, "+.example.org:") {
			t.Fatalf("vpn.example.org must precede +.example.org in rendered YAML")
		}
	}
	guestYAML := fetchSub("/mrs/" + mrs3)
	if strings.Contains(guestYAML, "OfficeMesh-GW") || strings.Contains(guestYAML, "192.168.10.0/24") {
		t.Fatalf("unbound guest unexpectedly received overlay layer")
	}

	// 3. Editing the layer ONCE propagates immediately to bound users; unbinding member removes it cleanly.
	layerBody["expected_updated_at"] = updatedAt - 1
	c.call("PUT", fmt.Sprintf("/api/v1/admin/mrs/layers/%d", layerID), string(encodeJSON(t, layerBody)), 409)

	layerBody["expected_updated_at"] = updatedAt
	layerBody["user_ids"] = []int64{id1}
	layerBody["override"].(map[string]any)["extra_rules"] = []map[string]any{
		{"enabled": true, "category": "custom", "rule": "IP-CIDR,192.168.99.0/24,OfficeMesh,no-resolve"},
	}
	c.call("PUT", fmt.Sprintf("/api/v1/admin/mrs/layers/%d", layerID), string(encodeJSON(t, layerBody)), 200)

	if y1 := fetchSub("/mrs/" + mrs1); !strings.Contains(y1, "192.168.99.0/24") || strings.Contains(y1, "192.168.10.0/24") {
		t.Fatalf("owner did not receive updated overlay rule")
	}
	if y2 := fetchSub("/mrs/" + mrs2); strings.Contains(y2, "OfficeMesh-GW") || strings.Contains(y2, "192.168.99.0/24") {
		t.Fatalf("unbound member still had stale overlay layer")
	}

	// 4. Binding from the user endpoint (PUT /users/{id} with layer_ids) re-attaches the layer for guest.
	c.call("PUT", fmt.Sprintf("/api/v1/admin/mrs/users/%d", id3), fmt.Sprintf(`{"enabled":true,"mode":"inherit","node_prefix":"SingFleet","layer_ids":[%d],"override":{}}`, layerID), 200)
	if y3 := fetchSub("/mrs/" + mrs3); !strings.Contains(y3, "192.168.99.0/24") {
		t.Fatalf("guest did not receive layer bound via user PUT")
	}

	// 5. Previewing a layer draft works without saving.
	prev := jsonObject(t, c.call("POST", "/api/v1/admin/mrs/preview", `{"layer_override":{"extra_rules":[{"enabled":true,"category":"direct","rule":"DOMAIN,preview-layer.test,DIRECT"}]}}`, 200))
	if !strings.Contains(prev["yaml"].(string), "preview-layer.test") {
		t.Fatalf("layer preview missing rule")
	}

	// 6. Backup & restore preserves mrs_layers and user_mrs_layers.
	gz, _, err := service.ExportBackup(context.Background(), d, 0, "mrs")
	if err != nil {
		t.Fatal(err)
	}
	c.call("DELETE", fmt.Sprintf("/api/v1/admin/mrs/layers/%d", layerID), "", 200)
	if y1AfterDel := fetchSub("/mrs/" + mrs1); strings.Contains(y1AfterDel, "OfficeMesh-GW") {
		t.Fatalf("deleted layer still present in owner MRS")
	}
	decoded, _, err := service.DecodeBackup(context.Background(), gz, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.RestoreBackup(context.Background(), d, decoded, "mrs", "admin"); err != nil {
		t.Fatal(err)
	}
	if y1Restored := fetchSub("/mrs/" + mrs1); !strings.Contains(y1Restored, "OfficeMesh-GW") || !strings.Contains(y1Restored, "192.168.99.0/24") {
		t.Fatalf("restored MRS backup did not restore overlay layer for owner")
	}

	// 7. Standard subscription (/sub-config/layers) also supports reusable layers.
	subLayerBody := map[string]any{
		"name":       "标准订阅叠加层",
		"enabled":    true,
		"sort_order": 10,
		"user_ids":   []int64{id1},
		"override": map[string]any{
			"extra_rules": []map[string]any{
				{"enabled": true, "category": "direct", "rule": "DOMAIN,sub-layer.test,DIRECT"},
			},
		},
	}
	c.call("POST", "/api/v1/admin/sub-config/layers", string(encodeJSON(t, subLayerBody)), 200)
	sub1 := u1["sub_token"].(string)
	if subY := fetchSub("/sub/" + sub1); !strings.Contains(subY, "sub-layer.test") {
		t.Fatalf("standard sub missing sub overlay layer")
	}
}
