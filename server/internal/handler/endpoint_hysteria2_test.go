package handler_test

import "testing"

func TestEndpointHysteria2OptionalSettings(t *testing.T) {
	c, d, token := setup(t)
	login(c, token)
	const endpoints = "/api/v1/admin/endpoints"
	c.call("POST", "/api/v1/admin/nodes", `{"name":"Test","code":"n"}`, 200)

	check := func(row map[string]any, obfs, password string, up, down int) {
		t.Helper()
		listed := jsonObject(t, c.call("GET", endpoints, "", 200))["items"].([]any)[0].(map[string]any)
		for _, record := range []map[string]any{row, listed} {
			if record["hy2_obfs"] != obfs || record["hy2_obfs_password"] != "" || record["has_hy2_obfs_password"] != (password != "") {
				t.Fatal("incorrect Hysteria2 obfuscation or password redaction in response")
			}
			if record["hy2_up_mbps"] != float64(up) || record["hy2_down_mbps"] != float64(down) {
				t.Fatalf("response bandwidth = %v/%v, want %d/%d", record["hy2_up_mbps"], record["hy2_down_mbps"], up, down)
			}
		}
		var storedObfs, storedPassword string
		var storedUp, storedDown int
		if err := d.QueryRow("SELECT hy2_obfs,hy2_obfs_password,hy2_up_mbps,hy2_down_mbps FROM endpoints WHERE id=1").
			Scan(&storedObfs, &storedPassword, &storedUp, &storedDown); err != nil {
			t.Fatal(err)
		}
		if storedObfs != obfs || storedPassword != password || storedUp != up || storedDown != down {
			t.Fatal("incorrect persisted Hysteria2 settings")
		}
	}
	update := func(body string) map[string]any {
		t.Helper()
		return jsonObject(t, c.call("PUT", endpoints+"/1", body, 200))
	}
	created := jsonObject(t, c.call("POST", endpoints, `{
		"name":"Line","protocol":"hysteria2","physical_node_id":1,"inbound_tag":"hy2","listen_port":443,
		"client_host":"n.example","client_port":443,"hy2_obfs":"salamander","hy2_obfs_password":"original",
		"clear_hy2_obfs_password":true,"hy2_up_mbps":20,"hy2_down_mbps":80
	}`, 200))
	check(created, "salamander", "original", 20, 80)
	check(update(`{"hy2_obfs_password":""}`), "salamander", "original", 20, 80)
	check(update(`{"hy2_obfs_password":"","clear_hy2_obfs_password":false}`), "salamander", "original", 20, 80)
	check(update(`{"clear_hy2_obfs_password":true,"hy2_obfs_password":"replacement"}`), "salamander", "replacement", 20, 80)
	check(update(`{"hy2_obfs":""}`), "", "", 20, 80)
	check(update(`{"hy2_obfs":"","hy2_obfs_password":"orphaned"}`), "", "orphaned", 20, 80)
	check(update(`{"clear_hy2_obfs_password":true}`), "", "", 20, 80)
	check(update(`{"hy2_obfs":"salamander","hy2_obfs_password":"new"}`), "salamander", "new", 20, 80)
	check(update(`{"hy2_obfs":" \t ","hy2_obfs_password":""}`), "", "", 20, 80)
	check(update(`{"hy2_up_mbps":0,"hy2_down_mbps":0}`), "", "", 0, 0)
	c.call("PUT", endpoints+"/1", `{"clear_hy2_obfs_password":"true"}`, 400)
}
