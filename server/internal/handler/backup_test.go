package handler_test

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"singplane/server/internal/service"
)

const backups = "/api/v1/admin/backups"

func backupExec(t *testing.T, d *sql.DB, stmt string, args ...any) {
	t.Helper()
	if _, err := d.Exec(stmt, args...); err != nil {
		t.Fatal(err)
	}
}

func backupValue(t *testing.T, d *sql.DB, stmt string, want string) {
	t.Helper()
	var v string
	if err := d.QueryRow(stmt).Scan(&v); err != nil || v != want {
		t.Fatalf("%s: got %q, want %q (%v)", stmt, v, want, err)
	}
}

func backupInput(t *testing.T, data []byte, pass string) string {
	return string(encodeJSON(t, map[string]any{"data_base64": data, "passphrase": pass}))
}

func backupImport(t *testing.T, data []byte, scope string) string {
	return string(encodeJSON(t, map[string]any{"data_base64": data, "confirm": true, "scope": scope}))
}

func gunzipBackup(t *testing.T, data []byte) []byte {
	t.Helper()
	z, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	plain, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	return plain
}

func TestBackupFullRoundTrip(t *testing.T) {
	c, d, token := setup(t)
	c.call("GET", backups+"/snapshots", "", 401)
	login(c, token)
	for _, name := range []string{"alice", "bob"} {
		c.call("POST", "/api/v1/admin/users", `{"username":"`+name+`"}`, 200)
	}
	c.call("POST", "/api/v1/admin/nodes", `{"code":"sg","name":"Singapore","sort_order":30}`, 200)
	c.call("POST", "/api/v1/admin/endpoints", `{"name":"SG","physical_node_id":1,"inbound_tag":"v-sg","protocol":"vless","listen_port":443,"client_port":443,"client_host":"sg.example"}`, 200)
	backupExec(t, d, `INSERT INTO singbox_releases(version,arch,sha256) VALUES('1.2.3','amd64','hash');
 INSERT INTO user_mrs_configs(user_id,node_prefix) VALUES(1,'saved');
 INSERT INTO admins(id,username,display_name,recovery_token_hash) VALUES(2,'other','Other','admin-only-secret');
 INSERT INTO passkey_credentials(id,admin_id,name,credential_json) VALUES('admin-key',2,'Admin','admin-key-secret');
 UPDATE users SET upload_bytes=9007199254740993 WHERE id=1`)
	s := jsonObject(t, c.call("POST", backups+"/snapshots", `{"label":"before"}`, 200))["snapshot"].(map[string]any)
	if s["kind"] != "manual" || s["scope"] != "full" || s["created_by"] != "admin" || s["label"] != "before" {
		t.Fatal(s)
	}
	list := jsonObject(t, c.call("GET", backups+"/snapshots", "", 200))["items"].([]any)
	if len(list) != 1 {
		t.Fatal(list)
	}
	// Plaintext external export of a full backup must be rejected.
	c.call("POST", backups+"/export", `{"snapshot_id":1}`, 400)
	c.call("POST", backups+"/export", `{}`, 400)
	file := c.call("POST", backups+"/export", `{"snapshot_id":1,"passphrase":"full-export-pass"}`, 200)
	if file.Header().Get("Content-Type") != "application/octet-stream" || !strings.Contains(file.Header().Get("Content-Disposition"), ".enc.json") {
		t.Fatal(file.Header())
	}
	enc := file.Body.Bytes()
	info := jsonObject(t, c.call("POST", backups+"/inspect", backupInput(t, enc, "full-export-pass"), 200))
	if info["sha256"] != s["sha256"] || info["valid"] != true || info["format_version"] != "singplane-backup-v1" || info["encrypted"] != true {
		t.Fatal(info)
	}
	// Mutate users, passkeys, admins, nodes, endpoints, and settings after snapshot #1.
	backupExec(t, d, `DELETE FROM user_mrs_configs;
 UPDATE users SET id=20,username='changed',upload_bytes=0 WHERE id=1;
 INSERT INTO user_passkey_credentials(id,user_id,name,credential_json) VALUES('user-key',20,'User','user-key-secret');
 DELETE FROM endpoints; DELETE FROM nodes; DELETE FROM singbox_releases;
 UPDATE admins SET display_name='Current' WHERE id=2;
 UPDATE passkey_credentials SET name='Current key' WHERE id='admin-key';
 INSERT INTO system_settings VALUES('after_snapshot','changed')`)
	c.call("POST", backups+"/snapshots/1/restore", `{}`, 400)
	result := jsonObject(t, c.call("POST", backups+"/snapshots/1/restore", `{"confirm":true}`, 200))
	pre := result["pre_restore_snapshot"].(map[string]any)
	if result["ok"] != true || pre["kind"] != "auto_pre_restore" || pre["scope"] != "full" {
		t.Fatal(result)
	}
	for stmt, want := range map[string]string{
		"SELECT id FROM users WHERE username='alice'":                                    "20",
		"SELECT upload_bytes FROM users WHERE id=20":                                     "9007199254740993",
		"SELECT node_prefix FROM user_mrs_configs WHERE user_id=20":                      "saved",
		"SELECT count(*) FROM user_passkey_credentials WHERE id='user-key'":              "0",
		"SELECT display_name||recovery_token_hash FROM admins WHERE id=2":                "Otheradmin-only-secret",
		"SELECT name||credential_json FROM passkey_credentials WHERE id='admin-key'":     "Adminadmin-key-secret",
		"SELECT e.name||n.code FROM endpoints e JOIN nodes n ON e.physical_node_id=n.id": "SGsg",
		"SELECT sha256 FROM singbox_releases":                                            "hash",
		"SELECT sort_order FROM nodes WHERE id=1":                                        "30",
		"SELECT count(*) FROM system_settings WHERE key='after_snapshot'":                "0",
	} {
		backupValue(t, d, stmt, want)
	}
	safety := c.call("POST", backups+"/export", `{"snapshot_id":2,"passphrase":"safety-pass"}`, 200)
	safetyB, _, err := service.DecodeBackup(t.Context(), safety.Body.Bytes(), "safety-pass")
	if err != nil || safetyB.Settings["after_snapshot"] != "changed" {
		t.Fatalf("pre-restore snapshot did not capture preceding state: %v", err)
	}
	encImport := string(encodeJSON(t, map[string]any{"data_base64": enc, "confirm": true, "scope": "full", "passphrase": "full-export-pass"}))
	c.call("POST", backups+"/import", encImport, 200)
	c.call("DELETE", backups+"/snapshots/1", "", 200)
	c.call("DELETE", backups+"/snapshots/1", "", 404)
}

func TestBackupLegacyNodeSortOrder(t *testing.T) {
	c, d, token := setup(t)
	login(c, token)
	c.call("POST", "/api/v1/admin/nodes", `{"code":"sg","name":"Singapore","sort_order":20}`, 200)
	gz, _, err := service.ExportBackup(t.Context(), d, 0, "full")
	if err != nil {
		t.Fatal(err)
	}
	plain := gunzipBackup(t, gz)
	var legacy service.Backup
	decoder := json.NewDecoder(bytes.NewReader(plain))
	decoder.UseNumber()
	if err := decoder.Decode(&legacy); err != nil {
		t.Fatal(err)
	}
	// Strip new full-scope fields to exercise legacy v1 compatibility.
	legacy.Admins = nil
	legacy.PasskeyCredentials = nil
	legacy.UserPasskeyCredentials = nil
	delete(legacy.Nodes[0], "sort_order")
	delete(legacy.Settings, "panel_group_hidden")
	legacy.Nodes[0]["last_tcp_conns"] = json.Number("9223372036854775807")
	legacy.Nodes[0]["last_udp_conns"] = json.Number("-1")
	legacy.Settings["_sub_audit_key"] = "source-audit-key"
	backupExec(t, d, "UPDATE system_settings SET value='destination-audit-key' WHERE key='_sub_audit_key'")
	backupExec(t, d, "UPDATE system_settings SET value='false' WHERE key='panel_group_hidden'")
	legacy.SHA256 = ""
	legacy.SHA256 = fmt.Sprintf("%x", sha256.Sum256(encodeJSON(t, legacy)))
	raw := encodeJSON(t, legacy)
	c.call("POST", backups+"/inspect", backupInput(t, raw, ""), 200)
	c.call("POST", backups+"/import", backupImport(t, raw, "full"), 200)
	backupValue(t, d, "SELECT sort_order FROM nodes WHERE code='sg'", "100")
	backupValue(t, d, "SELECT value FROM system_settings WHERE key='_sub_audit_key'", "destination-audit-key")
	backupValue(t, d, "SELECT value FROM system_settings WHERE key='panel_group_hidden'", "true")
	backupValue(t, d, "SELECT last_tcp_conns||':'||last_udp_conns FROM nodes WHERE code='sg'", "10000000:0")
}

func TestBackupEncryptedAndCorrupt(t *testing.T) {
	c, d, token := setup(t)
	login(c, token)
	c.call("POST", backups+"/export", `{}`, 400)
	c.call("POST", backups+"/export", `{"passphrase":"short"}`, 400)
	file := c.call("POST", backups+"/export", `{"passphrase":"test-password"}`, 200)
	if file.Header().Get("Content-Type") != "application/octet-stream" || !strings.Contains(file.Header().Get("Content-Disposition"), ".enc.json") {
		t.Fatal(file.Header())
	}
	encrypted := file.Body.Bytes()
	info := jsonObject(t, c.call("POST", backups+"/inspect", backupInput(t, encrypted, ""), 200))
	if info["valid"] != false || info["encrypted"] != true || info["needs_passphrase"] != true {
		t.Fatal(info)
	}
	c.call("POST", backups+"/inspect", backupInput(t, encrypted, "wrong-pass"), 400)
	info = jsonObject(t, c.call("POST", backups+"/inspect", backupInput(t, encrypted, "test-password"), 200))
	if info["valid"] != true || info["encrypted"] != true {
		t.Fatal(info)
	}
	c.call("POST", backups+"/import", backupImport(t, encrypted, ""), 400)
	gz := c.call("POST", backups+"/export", `{"scope":"mrs"}`, 200).Body.Bytes()
	corrupted := bytes.Replace(gunzipBackup(t, gz), []byte("singplane-backup-v1"), []byte("singplane-backup-v2"), 1)
	tampered := bytes.Replace(gunzipBackup(t, gz), []byte("panel_domain"), []byte("ppnel_domain"), 1)
	var oversized bytes.Buffer
	z := gzip.NewWriter(&oversized)
	block := make([]byte, 1<<20)
	for range 17 {
		if _, err := z.Write(block); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	for _, payload := range [][]byte{gz[:len(gz)-4], corrupted, tampered, oversized.Bytes(), []byte("garbage")} {
		c.call("POST", backups+"/inspect", backupInput(t, payload, ""), 400)
		c.call("POST", backups+"/import", backupImport(t, payload, ""), 400)
	}
	backupValue(t, d, "SELECT count(*) FROM config_snapshots", "0")
	encryptedImport := string(encodeJSON(t, map[string]any{"data_base64": encrypted, "confirm": true, "passphrase": "test-password"}))
	c.call("POST", backups+"/import", encryptedImport, 200)
}

func TestBackupMRSRestoreByUID(t *testing.T) {
	c, d, token := setup(t)
	login(c, token)
	for _, name := range []string{"alice", "bob"} {
		c.call("POST", "/api/v1/admin/users", `{"username":"`+name+`"}`, 200)
	}
	backupExec(t, d, `INSERT INTO user_mrs_configs(user_id,node_prefix) VALUES(1,'one'),(2,'two');
 UPDATE system_settings SET value='saved.example' WHERE key='panel_domain';
 UPDATE system_settings SET value='false' WHERE key='panel_group_hidden';
 UPDATE system_settings SET value='export-secret' WHERE key='tg_bot_token'`)
	gz := c.call("POST", backups+"/export", `{"scope":"mrs"}`, 200).Body.Bytes()
	if bytes.Contains(gunzipBackup(t, gz), []byte("export-secret")) {
		t.Fatal("full settings in MRS backup")
	}
	backupExec(t, d, `DELETE FROM user_mrs_configs;DELETE FROM users WHERE id=2;UPDATE users SET id=27,remark='keep' WHERE id=1;
 UPDATE system_settings SET value='current-secret' WHERE key='tg_bot_token';
 UPDATE system_settings SET value='true' WHERE key='panel_group_hidden';
 UPDATE system_settings SET value='' WHERE key='panel_domain'`)
	c.call("POST", backups+"/import", backupImport(t, gz, "full"), 400)
	r := jsonObject(t, c.call("POST", backups+"/import", backupImport(t, gz, ""), 200))
	if len(r["warnings"].([]any)) != 1 || r["restored_stats"].(map[string]any)["mrs_overrides"] != 1.0 {
		t.Fatal(r)
	}
	backupValue(t, d, "SELECT node_prefix FROM user_mrs_configs WHERE user_id=27", "one")
	backupValue(t, d, "SELECT value FROM system_settings WHERE key='tg_bot_token'", "current-secret")
	backupValue(t, d, "SELECT value FROM system_settings WHERE key='panel_domain'", "saved.example")
	backupValue(t, d, "SELECT value FROM system_settings WHERE key='panel_group_hidden'", "false")
	backupValue(t, d, "SELECT remark FROM users WHERE id=27", "keep")
}

func TestBackupProtectedUserRollsBack(t *testing.T) {
	c, d, token := setup(t)
	login(c, token)
	// Capture an authoritative full snapshot before any users exist.
	c.call("POST", backups+"/snapshots", `{"label":"empty"}`, 200)
	gz, _, err := service.ExportBackup(t.Context(), d, 0, "full")
	if err != nil {
		t.Fatal(err)
	}
	// Construct a legacy full backup (omitting user_passkey_credentials) which
	// must still refuse to silently drop a newer passkey-enrolled user.
	plain := gunzipBackup(t, gz)
	var legacy service.Backup
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.UseNumber()
	if err := dec.Decode(&legacy); err != nil {
		t.Fatal(err)
	}
	legacy.Admins = nil
	legacy.PasskeyCredentials = nil
	legacy.UserPasskeyCredentials = nil
	legacy.SHA256 = ""
	legacy.SHA256 = fmt.Sprintf("%x", sha256.Sum256(encodeJSON(t, legacy)))
	legacyRaw := encodeJSON(t, legacy)

	c.call("POST", "/api/v1/admin/users", `{"username":"protected"}`, 200)
	c.call("POST", "/api/v1/admin/nodes", `{"code":"live","name":"Current"}`, 200)
	backupExec(t, d, `INSERT INTO user_passkey_credentials(id,user_id,name,credential_json) VALUES('p',1,'key','{}')`)

	// Legacy backup without passkey tables still refuses to delete a passkey user.
	c.call("POST", backups+"/import", backupImport(t, legacyRaw, ""), 400)
	backupValue(t, d, "SELECT code FROM nodes", "live")
	backupValue(t, d, "SELECT user_id FROM user_passkey_credentials", "1")
	backupValue(t, d, "SELECT count(*) FROM config_snapshots WHERE kind='auto_pre_restore'", "1")

	// Authoritative full snapshot (containing passkey tables) rolls back cleanly without deadlock.
	c.call("POST", backups+"/snapshots/1/restore", `{"confirm":true}`, 200)
	backupValue(t, d, "SELECT count(*) FROM users", "0")
	backupValue(t, d, "SELECT count(*) FROM nodes", "0")
	backupValue(t, d, "SELECT count(*) FROM user_passkey_credentials", "0")
}

func TestBackupDailyRetention(t *testing.T) {
	_, d, _ := setup(t)
	for range 22 {
		backupExec(t, d, `INSERT INTO config_snapshots(label,kind,sha256,size_bytes,payload_gz) VALUES('before','auto_pre_restore','x',0,x'')`)
	}
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for day := 0; day < 23; day++ {
		now := start.AddDate(0, 0, day)
		for _, tick := range []time.Time{now, now.Add(time.Hour)} {
			if err := service.Maintenance(t.Context(), d, tick); err != nil {
				t.Fatal(err)
			}
		}
	}
	backupValue(t, d, "SELECT count(*) FROM config_snapshots WHERE kind='scheduled'", "14")
	backupValue(t, d, "SELECT count(DISTINCT date(created_at,'unixepoch')) FROM config_snapshots WHERE kind='scheduled'", "14")
	backupValue(t, d, "SELECT count(*) FROM config_snapshots WHERE kind='auto_pre_restore'", "20")
}

func TestBackupPreservesWebAuthnLogin(t *testing.T) {
	admin, d, token := setup(t)
	login(admin, token)
	admin.call("POST", "/api/v1/admin/users", `{"username":"member"}`, 200)
	password := jsonObject(t, admin.call("POST", "/api/v1/admin/users/1/init-password", "", 200))["init_password"]
	member := &client{t: t, app: admin.app, cookies: map[string]*http.Cookie{}, remote: "192.0.2.5:1000"}
	const pass = "/api/v1/user-auth/passkey/"
	member.call("POST", "/api/v1/user-auth/init-login", string(encodeJSON(t, map[string]any{"username": "member", "password": password})), 200)
	key := authenticator(t, "restore-member")
	member.call("POST", pass+"register/finish", key.register(challenge(t, member, pass, "register", "")), 200)
	// Export full encrypted backup AFTER enrollment, wipe member passkey, then restore.
	enc := admin.call("POST", backups+"/export", `{"passphrase":"restore-pass"}`, 200).Body.Bytes()
	backupExec(t, d, "DELETE FROM user_passkey_credentials")
	encImport := string(encodeJSON(t, map[string]any{"data_base64": enc, "confirm": true, "scope": "full", "passphrase": "restore-pass"}))
	admin.call("POST", backups+"/import", encImport, 200)
	// Existing member session is purged on full restore, and WebAuthn login succeeds with restored passkey.
	member.call("GET", "/api/v1/portal/me", "", 401)
	member.call("POST", pass+"login/finish", key.assert(challenge(t, member, pass, "login", "member"), 1), 200)
	member.call("GET", "/api/v1/portal/me", "", 200)
}

func TestBackupInspectValidatesContents(t *testing.T) {
	c, d, token := setup(t)
	login(c, token)
	plain := gunzipBackup(t, c.call("POST", backups+"/export", `{"scope":"mrs"}`, 200).Body.Bytes())
	// A legal plaintext backup can exceed the normal API's 4 MiB wire limit.
	padded := append(bytes.Repeat([]byte(" "), 5<<20), plain...)
	c.call("POST", backups+"/inspect", backupInput(t, padded, ""), 200)
	for _, yaml := range []string{"{oops", strings.Repeat("x", 512<<10+1)} {
		var b service.Backup
		if err := json.Unmarshal(plain, &b); err != nil {
			t.Fatal(err)
		}
		b.Settings["mrs_global_config"] = string(encodeJSON(t, map[string]any{
			"custom_proxies": []any{map[string]any{"name": "bad", "enabled": true, "yaml": yaml}},
		}))
		b.SHA256 = ""
		b.SHA256 = fmt.Sprintf("%x", sha256.Sum256(encodeJSON(t, b)))
		raw := encodeJSON(t, b)
		c.call("POST", backups+"/inspect", backupInput(t, raw, ""), 400)
		c.call("POST", backups+"/import", backupImport(t, raw, ""), 400)
	}
	backupValue(t, d, "SELECT count(*) FROM config_snapshots", "0")
}

func TestBackupRejectsInvalidOverrideAndForeignKey(t *testing.T) {
	c, d, token := setup(t)
	login(c, token)
	c.call("POST", "/api/v1/admin/users", `{"username":"user"}`, 200)
	c.call("POST", "/api/v1/admin/nodes", `{"code":"n","name":"node"}`, 200)
	c.call("POST", "/api/v1/admin/endpoints", `{"name":"e","protocol":"vless","physical_node_id":1,"inbound_tag":"v","listen_port":443,"client_port":443,"client_host":"n.example"}`, 200)
	backupExec(t, d, "INSERT INTO user_mrs_configs(user_id) VALUES(1)")
	gz, _, err := service.ExportBackup(t.Context(), d, 0, "full")
	if err != nil {
		t.Fatal(err)
	}
	plain := gunzipBackup(t, gz)
	for _, mutation := range []func(*service.Backup){
		func(b *service.Backup) { b.Endpoints[0]["physical_node_id"] = 12345 },
		func(b *service.Backup) {
			for uid, v := range b.Overrides {
				v.Config = `{"custom_proxies":[{"enabled":true,"name":"bad","yaml":"{"}]}`
				b.Overrides[uid] = v
			}
		},
	} {
		var b service.Backup
		d := json.NewDecoder(bytes.NewReader(plain))
		d.UseNumber()
		if err := d.Decode(&b); err != nil {
			t.Fatal(err)
		}
		mutation(&b)
		b.SHA256 = ""
		b.SHA256 = fmt.Sprintf("%x", sha256.Sum256(encodeJSON(t, b)))
		raw := encodeJSON(t, b)
		c.call("POST", backups+"/inspect", backupInput(t, raw, ""), 400)
		c.call("POST", backups+"/import", backupImport(t, raw, ""), 400)
	}
	backupValue(t, d, "SELECT count(*) FROM config_snapshots", "0")
}
