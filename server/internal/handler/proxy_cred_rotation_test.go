package handler_test

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"singfleet/server/internal/service"
)

type userCreds struct {
	subToken       string
	mrsToken       string
	proxyUUID      string
	hy2Password    string
	anytlsPassword string
	realityShortID string
}

func readUserCreds(t *testing.T, d *sql.DB, id int64) userCreds {
	t.Helper()
	var c userCreds
	if err := d.QueryRow(
		"SELECT sub_token, mrs_token, proxy_uuid, hy2_password, anytls_password, reality_short_id FROM users WHERE id=?",
		id,
	).Scan(&c.subToken, &c.mrsToken, &c.proxyUUID, &c.hy2Password, &c.anytlsPassword, &c.realityShortID); err != nil {
		t.Fatalf("readUserCreds(%d): %v", id, err)
	}
	return c
}

func assertValidRealityShortID(t *testing.T, sid string) {
	t.Helper()
	if len(sid) != 16 || strings.ToLower(sid) != sid {
		t.Fatalf("reality_short_id = %q, want 16 lowercase hex chars", sid)
	}
	if _, err := hex.DecodeString(sid); err != nil {
		t.Fatalf("reality_short_id = %q invalid hex: %v", sid, err)
	}
}

func assertNoProxySecretsLeaked(t *testing.T, body string, obj map[string]any, sets ...userCreds) {
	t.Helper()
	for _, key := range []string{"proxy_uuid", "hy2_password", "anytls_password", "reality_short_id"} {
		if _, exists := obj[key]; exists {
			t.Fatalf("response unexpectedly exposed key %q: %v", key, obj)
		}
	}
	for _, c := range sets {
		for name, secret := range map[string]string{
			"proxy_uuid":       c.proxyUUID,
			"hy2_password":     c.hy2Password,
			"anytls_password":  c.anytlsPassword,
			"reality_short_id": c.realityShortID,
		} {
			if secret != "" && strings.Contains(body, secret) {
				t.Fatalf("response body leaked %s (%q)", name, secret)
			}
		}
	}
}

func TestUserRealityShortIDCreateAndRedaction(t *testing.T) {
	c, d, recovery := setup(t)
	login(c, recovery)
	const users = "/api/v1/admin/users"

	// Client cannot inject arbitrary or invalid reality_short_id on create.
	c.call("POST", users, `{"username":"BadHex","reality_short_id":"not-hex"}`, 400)
	c.call("POST", users, `{"username":"SuppliedHex","reality_short_id":"0123456789abcdef"}`, 400)

	wAlice := c.call("POST", users, `{"username":"Alice","uid":"alice","tier":"gold"}`, 200)
	aliceResp := jsonObject(t, wAlice)
	wBob := c.call("POST", users, `{"username":"Bob","uid":"bob","tier":"normal"}`, 200)
	bobResp := jsonObject(t, wBob)

	aliceCreds := readUserCreds(t, d, 1)
	bobCreds := readUserCreds(t, d, 2)

	assertValidRealityShortID(t, aliceCreds.realityShortID)
	assertValidRealityShortID(t, bobCreds.realityShortID)
	if aliceCreds.realityShortID == bobCreds.realityShortID {
		t.Fatalf("two users received identical reality_short_id: %q", aliceCreds.realityShortID)
	}

	// Create response must never expose reality_short_id or anytls_password.
	for _, pair := range []struct {
		body  string
		obj   map[string]any
		creds userCreds
	}{
		{wAlice.Body.String(), aliceResp, aliceCreds},
		{wBob.Body.String(), bobResp, bobCreds},
	} {
		if _, exists := pair.obj["reality_short_id"]; exists || strings.Contains(pair.body, pair.creds.realityShortID) {
			t.Fatalf("POST /api/v1/admin/users leaked reality_short_id")
		}
		if _, exists := pair.obj["anytls_password"]; exists || strings.Contains(pair.body, pair.creds.anytlsPassword) {
			t.Fatalf("POST /api/v1/admin/users leaked anytls_password")
		}
	}

	// Update cannot overwrite reality_short_id and must redact all secrets in response.
	c.call("PUT", users+"/1", `{"reality_short_id":"fedcba9876543210"}`, 400)
	wPut := c.call("PUT", users+"/1", `{"remark":"updated"}`, 200)
	putObj := jsonObject(t, wPut)
	assertNoProxySecretsLeaked(t, wPut.Body.String(), putObj, aliceCreds)

	// Bulk lists must NEVER expose reality_short_id or any other user secret.
	for _, path := range []string{users, "/api/v1/admin/mrs/users"} {
		w := c.call("GET", path, "", 200)
		raw := w.Body.String()
		items := jsonObject(t, w)["items"].([]any)
		if len(items) != 2 {
			t.Fatalf("GET %s returned %d items, want 2", path, len(items))
		}
		for _, rawItem := range items {
			item := rawItem.(map[string]any)
			for _, k := range []string{"sub_token", "mrs_token", "proxy_uuid", "hy2_password", "anytls_password", "reality_short_id"} {
				if _, exists := item[k]; exists {
					t.Fatalf("GET %s exposed key %q", path, k)
				}
			}
		}
		for _, creds := range []userCreds{aliceCreds, bobCreds} {
			for name, secret := range map[string]string{
				"sub_token":        creds.subToken,
				"mrs_token":        creds.mrsToken,
				"proxy_uuid":       creds.proxyUUID,
				"hy2_password":     creds.hy2Password,
				"anytls_password":  creds.anytlsPassword,
				"reality_short_id": creds.realityShortID,
			} {
				if strings.Contains(raw, secret) {
					t.Fatalf("GET %s body leaked %s", path, name)
				}
			}
		}
	}
}

func TestAdminRotateProxyAndAllScopes(t *testing.T) {
	c, d, recovery := setup(t)
	login(c, recovery)
	c.call("PUT", "/api/v1/admin/settings", `{"sub_domain":"sub.example"}`, 200)
	c.call("POST", "/api/v1/admin/users", `{"username":"Alice","uid":"alice","tier":"gold"}`, 200)
	c.call("POST", "/api/v1/admin/users", `{"username":"Bob","uid":"bob","tier":"normal"}`, 200)

	const aliases = `{"a1":{"uid":"alice","tier":"gold"},"a2":{"uid":"alice","tier":"silver"},"b1":{"uid":"bob","tier":"normal"}}`
	if _, err := d.Exec("UPDATE system_settings SET value=? WHERE key='legacy_tier_tokens'", aliases); err != nil {
		t.Fatal(err)
	}

	const rotate = "/api/v1/admin/users/1/rotate-token"
	bobCreds := readUserCreds(t, d, 2)
	before := readUserCreds(t, d, 1)

	// Invalid scope and non-existent user checks.
	wBad := c.call("POST", rotate, `{"scope":"invalid"}`, 400)
	if !strings.Contains(wBad.Body.String(), "proxy") || !strings.Contains(wBad.Body.String(), "all") {
		t.Fatalf("unexpected 400 error message: %s", wBad.Body.String())
	}
	c.call("POST", "/api/v1/admin/users/999/rotate-token", `{"scope":"proxy"}`, 404)

	// Expected UID conflict guard on scope=proxy leaves everything untouched.
	c.call("POST", rotate, `{"scope":"proxy","expected_uid":"bob"}`, 409)
	if got := readUserCreds(t, d, 1); got != before {
		t.Fatalf("409 conflict on scope=proxy mutated credentials: %+v vs %+v", got, before)
	}

	// Scope="proxy": rotates proxy_uuid, hy2_password, anytls_password, reality_short_id ONLY.
	wProxy := c.call("POST", rotate, `{"scope":"proxy","expected_uid":"alice"}`, 200)
	resProxy := jsonObject(t, wProxy)
	afterProxy := readUserCreds(t, d, 1)

	if afterProxy.subToken != before.subToken || afterProxy.mrsToken != before.mrsToken {
		t.Fatalf("scope=proxy unexpectedly rotated sub/mrs tokens")
	}
	if afterProxy.proxyUUID == before.proxyUUID ||
		afterProxy.hy2Password == before.hy2Password ||
		afterProxy.anytlsPassword == before.anytlsPassword ||
		afterProxy.realityShortID == before.realityShortID {
		t.Fatalf("scope=proxy failed to rotate all 4 proxy credentials: before=%+v after=%+v", before, afterProxy)
	}
	assertValidRealityShortID(t, afterProxy.realityShortID)
	if afterProxy.realityShortID == bobCreds.realityShortID {
		t.Fatalf("rotated reality_short_id collided with another user")
	}

	if resProxy["ok"] != true ||
		resProxy["proxy_credentials_rotated"] != true ||
		resProxy["sub_token"] != nil ||
		resProxy["mrs_token"] != nil ||
		resProxy["sub_url"] != "https://sub.example/sub/"+before.subToken ||
		resProxy["mrs_url"] != "https://sub.example/mrs/"+before.mrsToken {
		t.Fatalf("unexpected scope=proxy response: %v", resProxy)
	}
	assertNoProxySecretsLeaked(t, wProxy.Body.String(), resProxy, before, afterProxy)

	// Legacy aliases must NOT be pruned by scope="proxy".
	var rawAliases string
	if err := d.QueryRow("SELECT value FROM system_settings WHERE key='legacy_tier_tokens'").Scan(&rawAliases); err != nil {
		t.Fatal(err)
	}
	if rawAliases != aliases {
		t.Fatalf("scope=proxy unexpectedly modified legacy aliases: %s", rawAliases)
	}

	// Expected UID conflict guard on scope="all" leaves everything untouched.
	c.call("POST", rotate, `{"scope":"all","expected_uid":"bob"}`, 409)
	if got := readUserCreds(t, d, 1); got != afterProxy {
		t.Fatalf("409 conflict on scope=all mutated credentials")
	}

	// Atomicity check: if legacy alias pruning fails during scope="all", transaction rolls back ALL 6 credentials.
	if _, err := d.Exec(`CREATE TRIGGER prevent_prune_all BEFORE UPDATE ON system_settings WHEN OLD.key='legacy_tier_tokens'
		BEGIN SELECT RAISE(ABORT,'simulated prune failure'); END`); err != nil {
		t.Fatal(err)
	}
	c.call("POST", rotate, `{"scope":"all","expected_uid":"alice"}`, 500)
	if got := readUserCreds(t, d, 1); got != afterProxy {
		t.Fatalf("failed scope=all was not atomic; credentials changed: %+v vs %+v", got, afterProxy)
	}
	if _, err := d.Exec("DROP TRIGGER prevent_prune_all"); err != nil {
		t.Fatal(err)
	}

	// Scope="all": atomically rotates ALL 6 credentials and prunes legacy aliases.
	wAll := c.call("POST", rotate, `{"scope":"all","expected_uid":"alice"}`, 200)
	resAll := jsonObject(t, wAll)
	afterAll := readUserCreds(t, d, 1)

	if afterAll.subToken == afterProxy.subToken ||
		afterAll.mrsToken == afterProxy.mrsToken ||
		afterAll.subToken == afterAll.mrsToken ||
		afterAll.proxyUUID == afterProxy.proxyUUID ||
		afterAll.hy2Password == afterProxy.hy2Password ||
		afterAll.anytlsPassword == afterProxy.anytlsPassword ||
		afterAll.realityShortID == afterProxy.realityShortID {
		t.Fatalf("scope=all did not rotate all 6 credentials: before=%+v after=%+v", afterProxy, afterAll)
	}
	assertValidRealityShortID(t, afterAll.realityShortID)

	if resAll["ok"] != true ||
		resAll["proxy_credentials_rotated"] != true ||
		resAll["sub_token"] != afterAll.subToken ||
		resAll["mrs_token"] != afterAll.mrsToken ||
		resAll["sub_url"] != "https://sub.example/sub/"+afterAll.subToken ||
		resAll["mrs_url"] != "https://sub.example/mrs/"+afterAll.mrsToken {
		t.Fatalf("unexpected scope=all response: %v", resAll)
	}
	assertNoProxySecretsLeaked(t, wAll.Body.String(), resAll, afterProxy, afterAll)

	// Verify Alice's legacy aliases were pruned while Bob's survived.
	if err := d.QueryRow("SELECT value FROM system_settings WHERE key='legacy_tier_tokens'").Scan(&rawAliases); err != nil {
		t.Fatal(err)
	}
	var surviving map[string]any
	if err := json.Unmarshal([]byte(rawAliases), &surviving); err != nil || len(surviving) != 1 || surviving["b1"] == nil {
		t.Fatalf("scope=all left unexpected aliases: %s (err=%v)", rawAliases, err)
	}

	// Verify Bob's credentials were completely untouched throughout.
	if gotBob := readUserCreds(t, d, 2); gotBob != bobCreds {
		t.Fatalf("rotating Alice mutated Bob's credentials")
	}
}

func TestPortalRotateProxyAndAllScopes(t *testing.T) {
	c, d, recovery := setup(t)
	login(c, recovery)
	c.call("PUT", "/api/v1/admin/settings", `{"sub_domain":"sub.example"}`, 200)
	c.call("POST", "/api/v1/admin/users", `{"username":"Alice","uid":"alice","tier":"gold"}`, 200)
	c.call("POST", "/api/v1/admin/users", `{"username":"Bob","uid":"bob","tier":"gold"}`, 200)

	const aliases = `{"old-alice":{"uid":"alice","tier":"gold"},"old-bob":{"uid":"bob","tier":"gold"},"other":{"uid":"charlie","tier":"gold"}}`
	if _, err := d.Exec("UPDATE system_settings SET value=? WHERE key='legacy_tier_tokens'", aliases); err != nil {
		t.Fatal(err)
	}

	enrollMember := func(userID int, username, remote string) *client {
		t.Helper()
		pw := jsonObject(t, c.call("POST", fmt.Sprintf("/api/v1/admin/users/%d/init-password", userID), "", 200))["init_password"]
		member := &client{t: t, app: c.app, cookies: map[string]*http.Cookie{}, remote: remote}
		const authBase = "/api/v1/user-auth/"
		member.call("POST", authBase+"init-login", fmt.Sprintf(`{"username":%q,"password":%q}`, username, pw), 200)
		key := authenticator(t, username)
		member.call("POST", authBase+"passkey/register/finish?name=Key", key.register(challenge(t, member, authBase+"passkey/", "register", "")), 200)
		return member
	}

	alice := enrollMember(1, "Alice", "192.0.2.20:1234")
	bob := enrollMember(2, "Bob", "192.0.2.30:1234")

	const portalRotate = "/api/v1/portal/rotate-token"
	before := readUserCreds(t, d, 1)

	// Default scope ("both") does NOT rotate proxy credentials and does NOT add proxy_credentials_rotated.
	wBoth := alice.call("POST", portalRotate, `{}`, 200)
	resBoth := jsonObject(t, wBoth)
	afterBoth := readUserCreds(t, d, 1)
	if _, exists := resBoth["proxy_credentials_rotated"]; exists {
		t.Fatalf("default portal rotate unexpectedly included proxy_credentials_rotated")
	}
	if len(resBoth) != 11 {
		t.Fatalf("default portal rotate returned %d keys, want 11", len(resBoth))
	}
	if afterBoth.subToken == before.subToken || afterBoth.mrsToken == before.mrsToken {
		t.Fatalf("default portal rotate failed to rotate sub/mrs tokens")
	}
	if afterBoth.proxyUUID != before.proxyUUID ||
		afterBoth.hy2Password != before.hy2Password ||
		afterBoth.anytlsPassword != before.anytlsPassword ||
		afterBoth.realityShortID != before.realityShortID {
		t.Fatalf("default portal rotate unexpectedly changed proxy credentials")
	}

	// Restore aliases to verify scope="proxy" does not prune them and scope="all" does.
	if _, err := d.Exec("UPDATE system_settings SET value=? WHERE key='legacy_tier_tokens'", aliases); err != nil {
		t.Fatal(err)
	}

	// Portal scope="proxy": failed 409/400 calls do NOT burn cooldown; valid call rotates proxy creds only.
	alice.call("POST", portalRotate, `{"scope":"proxy","expected_uid":"wrong"}`, 409)
	alice.call("POST", portalRotate, `{"scope":"invalid"}`, 400)
	wProxy := alice.call("POST", portalRotate, `{"scope":"proxy","expected_uid":"alice"}`, 200)
	resProxy := jsonObject(t, wProxy)
	afterProxy := readUserCreds(t, d, 1)

	if afterProxy.subToken != afterBoth.subToken || afterProxy.mrsToken != afterBoth.mrsToken {
		t.Fatalf("portal scope=proxy changed sub/mrs tokens")
	}
	if afterProxy.proxyUUID == afterBoth.proxyUUID ||
		afterProxy.hy2Password == afterBoth.hy2Password ||
		afterProxy.anytlsPassword == afterBoth.anytlsPassword ||
		afterProxy.realityShortID == afterBoth.realityShortID {
		t.Fatalf("portal scope=proxy failed to rotate all 4 proxy credentials")
	}
	assertValidRealityShortID(t, afterProxy.realityShortID)
	if resProxy["proxy_credentials_rotated"] != true ||
		resProxy["sub_url"] != "https://sub.example/sub/"+afterBoth.subToken ||
		resProxy["mrs_url"] != "https://sub.example/mrs/"+afterBoth.mrsToken {
		t.Fatalf("unexpected portal scope=proxy response: %v", resProxy)
	}
	assertNoProxySecretsLeaked(t, wProxy.Body.String(), resProxy, afterBoth, afterProxy)

	var rawAliases string
	if err := d.QueryRow("SELECT value FROM system_settings WHERE key='legacy_tier_tokens'").Scan(&rawAliases); err != nil {
		t.Fatal(err)
	}
	if rawAliases != aliases {
		t.Fatalf("portal scope=proxy unexpectedly pruned legacy aliases")
	}

	// High-1: second scope="proxy" or scope="all" within 60s cooldown returns 429 even from a DIFFERENT IP,
	// while normal scope="sub"/"mrs"/"both" rotations continue to work normally.
	alice.remote = "192.0.2.21:1234"
	wCooldownProxy := alice.call("POST", portalRotate, `{"scope":"proxy","expected_uid":"alice"}`, 429)
	if !strings.Contains(wCooldownProxy.Body.String(), "cooldown") {
		t.Fatalf("expected cooldown error message, got: %s", wCooldownProxy.Body.String())
	}
	if wCooldownProxy.Header().Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on cooldown 429 response")
	}
	alice.remote = "192.0.2.22:1234"
	alice.call("POST", portalRotate, `{"scope":"all","expected_uid":"alice"}`, 429)
	if got := readUserCreds(t, d, 1); got != afterProxy {
		t.Fatal("cooldown-rejected rotation unexpectedly mutated credentials")
	}
	// Normal sub/mrs/both rotations are NOT blocked by the proxy-rotation cooldown.
	alice.call("POST", portalRotate, `{"scope":"sub"}`, 200)
	alice.call("POST", portalRotate, `{"scope":"mrs"}`, 200)
	alice.call("POST", portalRotate, `{"scope":"both"}`, 200)

	// Portal scope="all" on Bob: rotates all 6 credentials, prunes Bob's legacy aliases, sets proxy_credentials_rotated=true,
	// and starts Bob's 60s per-member cooldown (independent of IP).
	bobBefore := readUserCreds(t, d, 2)
	bob.call("POST", portalRotate, `{"scope":"all","expected_uid":"wrong"}`, 409)
	wAll := bob.call("POST", portalRotate, `{"scope":"all","expected_uid":"bob"}`, 200)
	resAll := jsonObject(t, wAll)
	bobAfter := readUserCreds(t, d, 2)

	if bobAfter.subToken == bobBefore.subToken ||
		bobAfter.mrsToken == bobBefore.mrsToken ||
		bobAfter.proxyUUID == bobBefore.proxyUUID ||
		bobAfter.hy2Password == bobBefore.hy2Password ||
		bobAfter.anytlsPassword == bobBefore.anytlsPassword ||
		bobAfter.realityShortID == bobBefore.realityShortID {
		t.Fatalf("portal scope=all failed to rotate all 6 credentials")
	}
	assertValidRealityShortID(t, bobAfter.realityShortID)
	if resAll["proxy_credentials_rotated"] != true ||
		resAll["sub_url"] != "https://sub.example/sub/"+bobAfter.subToken ||
		resAll["mrs_url"] != "https://sub.example/mrs/"+bobAfter.mrsToken {
		t.Fatalf("unexpected portal scope=all response: %v", resAll)
	}
	assertNoProxySecretsLeaked(t, wAll.Body.String(), resAll, bobBefore, bobAfter)

	if err := d.QueryRow("SELECT value FROM system_settings WHERE key='legacy_tier_tokens'").Scan(&rawAliases); err != nil {
		t.Fatal(err)
	}
	var surviving map[string]any
	if err := json.Unmarshal([]byte(rawAliases), &surviving); err != nil || surviving["old-bob"] != nil || surviving["other"] == nil {
		t.Fatalf("portal scope=all left unexpected aliases: %s (err=%v)", rawAliases, err)
	}

	bob.remote = "192.0.2.31:1234"
	bob.call("POST", portalRotate, `{"scope":"proxy","expected_uid":"bob"}`, 429)

	// High-1: dedicated per-IP rate limit on /api/v1/portal/rotate-token and /api/v1/portal/me.
	bob.remote = "192.0.2.99:1234"
	for i := 0; i < 6; i++ {
		bob.call("POST", portalRotate, `{"scope":"sub"}`, 200)
	}
	bob.call("POST", portalRotate, `{"scope":"sub"}`, 429)

	bob.remote = "192.0.2.100:1234"
	for i := 0; i < 20; i++ {
		bob.call("GET", "/api/v1/portal/me", "", 200)
	}
	bob.call("GET", "/api/v1/portal/me", "", 429)
}

func TestRealityAllowLegacyShortIDSettingValidation(t *testing.T) {
	c, _, recovery := setup(t)
	login(c, recovery)
	const settings = "/api/v1/admin/settings"

	// Default value is "true".
	all := jsonObject(t, c.call("GET", settings, "", 200))
	if all["reality_allow_legacy_short_id"] != "true" {
		t.Fatalf("default reality_allow_legacy_short_id = %v, want true", all["reality_allow_legacy_short_id"])
	}
	projected := jsonObject(t, c.call("GET", settings+"?fields=reality_allow_legacy_short_id", "", 200))
	if projected["reality_allow_legacy_short_id"] != "true" {
		t.Fatalf("projected reality_allow_legacy_short_id = %v, want true", projected["reality_allow_legacy_short_id"])
	}

	// Reject invalid values.
	for _, invalid := range []string{"", "1", "0", "TRUE", "False", "yes", "no", "invalid"} {
		body := string(encodeJSON(t, map[string]string{"reality_allow_legacy_short_id": invalid}))
		c.call("PUT", settings, body, 400)
	}

	// Value remains "true" after rejected updates.
	if got := jsonObject(t, c.call("GET", settings+"?fields=reality_allow_legacy_short_id", "", 200))["reality_allow_legacy_short_id"]; got != "true" {
		t.Fatalf("rejected update changed reality_allow_legacy_short_id to %v", got)
	}

	// Accept "false" and "true".
	c.call("PUT", settings, `{"reality_allow_legacy_short_id":"false"}`, 200)
	if got := jsonObject(t, c.call("GET", settings+"?fields=reality_allow_legacy_short_id", "", 200))["reality_allow_legacy_short_id"]; got != "false" {
		t.Fatalf("reality_allow_legacy_short_id = %v, want false", got)
	}
	c.call("PUT", settings, `{"reality_allow_legacy_short_id":"true"}`, 200)
	if got := jsonObject(t, c.call("GET", settings+"?fields=reality_allow_legacy_short_id", "", 200))["reality_allow_legacy_short_id"]; got != "true" {
		t.Fatalf("reality_allow_legacy_short_id = %v, want true", got)
	}
}

func TestEndpointRealityShortIDValidation(t *testing.T) {
	c, d, recovery := setup(t)
	login(c, recovery)
	c.call("POST", "/api/v1/admin/nodes", `{"code":"n1","name":"Node 1"}`, 200)

	const eps = "/api/v1/admin/endpoints"
	for _, invalid := range []string{"a", "abc", "zzzz", "0123456789abcdef01", "a1 b2", "not-hex"} {
		body := string(encodeJSON(t, map[string]any{
			"name": "BadEP", "protocol": "vless", "physical_node_id": 1,
			"inbound_tag": "v-bad", "listen_port": 443, "client_host": "ep.example", "client_port": 443,
			"reality_short_id": invalid,
		}))
		w := c.call("POST", eps, body, 400)
		if !strings.Contains(w.Body.String(), "invalid reality_short_id") {
			t.Fatalf("POST invalid reality_short_id=%q unexpected error: %s", invalid, w.Body.String())
		}
	}

	// Valid uppercase + whitespace normalizes to lowercase on POST.
	wCreate := c.call("POST", eps, `{"name":"GoodEP","protocol":"vless","physical_node_id":1,"inbound_tag":"v-good","listen_port":443,"client_host":"ep.example","client_port":443,"reality_short_id":"  A1B2C3D4  "}`, 200)
	if got := jsonObject(t, wCreate)["reality_short_id"]; got != "a1b2c3d4" {
		t.Fatalf("POST normalized reality_short_id = %v, want a1b2c3d4", got)
	}
	var stored string
	if err := d.QueryRow("SELECT reality_short_id FROM endpoints WHERE id=1").Scan(&stored); err != nil || stored != "a1b2c3d4" {
		t.Fatalf("DB stored reality_short_id = %q, err=%v", stored, err)
	}

	// PUT rejects invalid short IDs and normalizes valid uppercase/whitespace.
	for _, invalid := range []string{"0", "abc", "g1", "0123456789abcdef00"} {
		c.call("PUT", eps+"/1", string(encodeJSON(t, map[string]any{"reality_short_id": invalid})), 400)
	}
	wUpdate := c.call("PUT", eps+"/1", `{"reality_short_id":"  DEADBEEF  "}`, 200)
	if got := jsonObject(t, wUpdate)["reality_short_id"]; got != "deadbeef" {
		t.Fatalf("PUT normalized reality_short_id = %v, want deadbeef", got)
	}
	// Empty / whitespace-only clears reality_short_id cleanly.
	wClear := c.call("PUT", eps+"/1", `{"reality_short_id":"   "}`, 200)
	if got := jsonObject(t, wClear)["reality_short_id"]; got != "" {
		t.Fatalf("PUT cleared reality_short_id = %v, want empty", got)
	}
}

func TestDisableLegacyShortIDBlockedByUnupgradedNodes(t *testing.T) {
	c, d, recovery := setup(t)
	login(c, recovery)

	c.call("POST", "/api/v1/admin/nodes", `{"code":"n-old","name":"Old Node"}`, 200)
	c.call("POST", "/api/v1/admin/nodes", `{"code":"n-new","name":"New Node"}`, 200)
	c.call("POST", "/api/v1/admin/nodes", `{"code":"n-disabled","name":"Disabled Node","status":"disabled"}`, 200)
	c.call("POST", "/api/v1/admin/nodes", `{"code":"n-hy2","name":"Hy2 Node"}`, 200)

	c.call("POST", "/api/v1/admin/endpoints", `{"name":"EP-Old","protocol":"vless","physical_node_id":1,"inbound_tag":"v1","listen_port":443,"client_host":"old.example","client_port":443,"reality_private_key":"priv1","reality_public_key":"pub1","reality_short_id":"a1b2"}`, 200)
	c.call("POST", "/api/v1/admin/endpoints", `{"name":"EP-New","protocol":"vless","physical_node_id":2,"inbound_tag":"v2","listen_port":443,"client_host":"new.example","client_port":443,"reality_private_key":"priv2","reality_public_key":"pub2","reality_short_id":"c3d4"}`, 200)
	c.call("POST", "/api/v1/admin/endpoints", `{"name":"EP-Dis","protocol":"vless","physical_node_id":3,"inbound_tag":"v3","listen_port":443,"client_host":"dis.example","client_port":443,"reality_private_key":"priv3","reality_public_key":"pub3","reality_short_id":"e5f6"}`, 200)
	c.call("POST", "/api/v1/admin/endpoints", `{"name":"EP-Hy2","protocol":"hysteria2","physical_node_id":4,"inbound_tag":"h4","listen_port":443,"client_host":"hy2.example","client_port":443}`, 200)

	if _, err := d.Exec("UPDATE nodes SET agent_version='1.2.1' WHERE id IN (1,3,4)"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec("UPDATE nodes SET agent_version='1.2.2' WHERE id=2"); err != nil {
		t.Fatal(err)
	}

	const settings = "/api/v1/admin/settings"
	// Active Reality node n-old is at 1.2.1 -> 409 Conflict naming n-old (NOT n-disabled or n-hy2).
	wConflict := c.call("PUT", settings, `{"reality_allow_legacy_short_id":"false"}`, 409)
	msg := wConflict.Body.String()
	if !strings.Contains(msg, "n-old") || strings.Contains(msg, "n-new") || strings.Contains(msg, "n-disabled") || strings.Contains(msg, "n-hy2") {
		t.Fatalf("unexpected 409 conflict message: %s", msg)
	}
	if got := jsonObject(t, c.call("GET", settings+"?fields=reality_allow_legacy_short_id", "", 200))["reality_allow_legacy_short_id"]; got != "true" {
		t.Fatalf("setting changed despite 409 conflict: %v", got)
	}

	// Upgrade n-old to 1.2.2 -> disabling legacy short_id now succeeds (200).
	if _, err := d.Exec("UPDATE nodes SET agent_version='1.2.2' WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	c.call("PUT", settings, `{"reality_allow_legacy_short_id":"false"}`, 200)
	if got := jsonObject(t, c.call("GET", settings+"?fields=reality_allow_legacy_short_id", "", 200))["reality_allow_legacy_short_id"]; got != "false" {
		t.Fatalf("reality_allow_legacy_short_id = %v, want false", got)
	}
}

func TestBackupHTTPRejectsInvalidDuplicateAndCollidingShortIDs(t *testing.T) {
	c, d, recovery := setup(t)
	login(c, recovery)

	c.call("POST", "/api/v1/admin/nodes", `{"code":"n1","name":"Node 1"}`, 200)
	c.call("POST", "/api/v1/admin/endpoints", `{"name":"EP1","protocol":"vless","physical_node_id":1,"inbound_tag":"v1","listen_port":443,"client_host":"ep.example","client_port":443,"reality_private_key":"priv","reality_public_key":"pub","reality_short_id":"a1b2"}`, 200)
	c.call("POST", "/api/v1/admin/users", `{"username":"Alice","uid":"alice"}`, 200)
	c.call("POST", "/api/v1/admin/users", `{"username":"Bob","uid":"bob"}`, 200)

	gz, _, err := service.ExportBackup(t.Context(), d, 0, "full")
	if err != nil {
		t.Fatal(err)
	}
	plain := gunzipBackup(t, gz)

	resign := func(t *testing.T, mutate func(*service.Backup)) []byte {
		t.Helper()
		dec := json.NewDecoder(bytes.NewReader(plain))
		dec.UseNumber()
		var b service.Backup
		if err := dec.Decode(&b); err != nil {
			t.Fatal(err)
		}
		mutate(&b)
		b.SHA256 = ""
		sum := sha256.Sum256(encodeJSON(t, b))
		b.SHA256 = hex.EncodeToString(sum[:])
		return encodeJSON(t, b)
	}

	cases := []struct {
		name       string
		mutate     func(*service.Backup)
		wantSubstr string
	}{
		{
			name: "invalid_user_short_id",
			mutate: func(b *service.Backup) {
				b.Users[0]["reality_short_id"] = "not-hex"
			},
			wantSubstr: "reality_short_id",
		},
		{
			name: "invalid_endpoint_short_id",
			mutate: func(b *service.Backup) {
				b.Endpoints[0]["reality_short_id"] = "abc"
			},
			wantSubstr: "reality_short_id",
		},
		{
			name: "duplicate_case_insensitive_user_short_id",
			mutate: func(b *service.Backup) {
				b.Users[0]["reality_short_id"] = "aabbccdd11223344"
				b.Users[1]["reality_short_id"] = "AABBCCDD11223344"
			},
			wantSubstr: "users",
		},
		{
			name: "user_endpoint_short_id_collision",
			mutate: func(b *service.Backup) {
				b.Endpoints[0]["reality_short_id"] = "DEADBEEF"
				b.Users[0]["reality_short_id"] = "deadbeef"
			},
			wantSubstr: "collides",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tampered := resign(t, tc.mutate)
			// Both inspect and import MUST reject cleanly with 400 (NOT 500 or checksum mismatch).
			wInspect := c.call("POST", backups+"/inspect", backupInput(t, tampered, ""), 400)
			if strings.Contains(wInspect.Body.String(), "checksum") || !strings.Contains(wInspect.Body.String(), tc.wantSubstr) {
				t.Fatalf("inspect(%s) unexpected 400 body: %s", tc.name, wInspect.Body.String())
			}
			wImport := c.call("POST", backups+"/import", backupImport(t, tampered, "full"), 400)
			if strings.Contains(wImport.Body.String(), "checksum") || !strings.Contains(wImport.Body.String(), tc.wantSubstr) {
				t.Fatalf("import(%s) unexpected 400 body: %s", tc.name, wImport.Body.String())
			}
		})
	}
}
