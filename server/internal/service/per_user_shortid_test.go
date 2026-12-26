package service_test

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
	"singfleet/server/internal/db"
	"singfleet/server/internal/service"
)

func TestRealityShortIDMigrationAndHelpers(t *testing.T) {
	// Validate helper functions.
	for _, valid := range []string{"00", "a1b2", "AABBCCDD", "0123456789abcdef"} {
		if !db.ValidRealityShortID(valid) {
			t.Fatalf("expected ValidRealityShortID(%q) == true", valid)
		}
	}
	for _, invalid := range []string{"", "0", "abc", "0123456789abcdef01", "zzzz", "a1 b2", "g1"} {
		if db.ValidRealityShortID(invalid) {
			t.Fatalf("expected ValidRealityShortID(%q) == false", invalid)
		}
	}
	sid := db.RealityShortID()
	if len(sid) != 16 || sid != strings.ToLower(sid) || !db.ValidRealityShortID(sid) {
		t.Fatalf("unexpected RealityShortID(): %q", sid)
	}
	uuidRe := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	if u := db.FreshUUID(); !uuidRe.MatchString(u) {
		t.Fatalf("FreshUUID() = %q did not match RFC 4122 v4", u)
	}

	// Simulate a legacy DB lacking users.reality_short_id and reality_allow_legacy_short_id.
	path := filepath.Join(t.TempDir(), "legacy-shortid.db")
	d, err := db.Open(path, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	execSQL(t, d, `DROP INDEX idx_users_reality_short_id_lower;
		ALTER TABLE users DROP COLUMN reality_short_id;
		DELETE FROM system_settings WHERE key='reality_allow_legacy_short_id';
		INSERT INTO nodes(id,code,name,node_token) VALUES(1,'n1','Node 1','tok1');
		INSERT INTO endpoints(id,name,protocol,physical_node_id,inbound_tag,tag_suffix,listen_port,client_host,client_port,reality_short_id)
		VALUES(1,'EP1','vless',1,'v1','s1',443,'ep.example',443,'deadbeef00112233');
		INSERT INTO users(uid,username,sub_token,proxy_uuid,hy2_password) VALUES
		('u1','User1','sub-1','11111111-1111-4111-8111-111111111111','hy-1'),
		('u2','User2','sub-2','22222222-2222-4222-8222-222222222222','hy-2'),
		('u3','User3','sub-3','33333333-3333-4333-8333-333333333333','hy-3')`)
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	firstPass := map[string]string{}
	for pass := 0; pass < 2; pass++ {
		d, err := db.Open(path, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		var allowLegacy string
		if err := d.QueryRow("SELECT value FROM system_settings WHERE key='reality_allow_legacy_short_id'").Scan(&allowLegacy); err != nil || allowLegacy != "true" {
			t.Fatalf("pass %d: reality_allow_legacy_short_id = %q, err=%v", pass, allowLegacy, err)
		}
		rows, err := db.Rows(context.Background(), d, "SELECT uid,reality_short_id FROM users ORDER BY uid")
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 3 {
			t.Fatalf("expected 3 users, got %d", len(rows))
		}
		seen := map[string]bool{}
		for _, r := range rows {
			uid := r["uid"].(string)
			got := r["reality_short_id"].(string)
			if len(got) != 16 || got != strings.ToLower(got) || !db.ValidRealityShortID(got) {
				t.Fatalf("pass %d: user %s got invalid short id %q", pass, uid, got)
			}
			if got == "deadbeef00112233" {
				t.Fatalf("pass %d: user %s collided with endpoint short id", pass, uid)
			}
			if seen[got] {
				t.Fatalf("pass %d: duplicate short id %q", pass, got)
			}
			seen[got] = true
			if pass == 0 {
				firstPass[uid] = got
			} else if firstPass[uid] != got {
				t.Fatalf("reopening DB mutated %s reality_short_id: %q -> %q", uid, firstPass[uid], got)
			}
		}
		if err := d.Close(); err != nil {
			t.Fatal(err)
		}
	}

	// Verify DB open normalizes mixed-case/whitespace reality_short_id on users and endpoints,
	// drops old case-sensitive index if present, and enforces case-insensitive uniqueness.
	dNorm, err := db.Open(path, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	execSQL(t, dNorm, `DROP INDEX idx_users_reality_short_id_lower;
		CREATE UNIQUE INDEX idx_users_reality_short_id ON users(reality_short_id) WHERE reality_short_id <> '';
		UPDATE users SET reality_short_id='  AaBbCcDd11223344  ' WHERE uid='u1';
		UPDATE endpoints SET reality_short_id='  DeAdBeEf  ' WHERE id=1`)
	if err := dNorm.Close(); err != nil {
		t.Fatal(err)
	}
	dNorm, err = db.Open(path, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer dNorm.Close()
	var u1SID, ep1SID string
	if err := dNorm.QueryRow("SELECT reality_short_id FROM users WHERE uid='u1'").Scan(&u1SID); err != nil || u1SID != "aabbccdd11223344" {
		t.Fatalf("normalized u1 reality_short_id = %q, err=%v", u1SID, err)
	}
	if err := dNorm.QueryRow("SELECT reality_short_id FROM endpoints WHERE id=1").Scan(&ep1SID); err != nil || ep1SID != "deadbeef" {
		t.Fatalf("normalized ep1 reality_short_id = %q, err=%v", ep1SID, err)
	}
	var oldIdxCount int
	if err := dNorm.QueryRow("SELECT count(*) FROM sqlite_master WHERE type='index' AND name='idx_users_reality_short_id'").Scan(&oldIdxCount); err != nil || oldIdxCount != 0 {
		t.Fatalf("old case-sensitive index still exists: count=%d err=%v", oldIdxCount, err)
	}
	if _, err := dNorm.Exec("UPDATE users SET reality_short_id='AABBCCDD11223344' WHERE uid='u2'"); err == nil {
		t.Fatal("expected case-insensitive unique index to reject duplicate users.reality_short_id")
	}
}

func TestAgentSupportsMultiShortIDPrefixAndConfigHashTransition(t *testing.T) {
	for _, tc := range []struct {
		v    string
		want bool
	}{
		{"", false},
		{"1.2.1", false},
		{"v1.2.1", false},
		{"V1.2.1", false},
		{"1.2.2", true},
		{"v1.2.2", true},
		{"V1.2.2", true},
		{"  v1.2.2-rc1  ", true},
		{"1.3.0", true},
		{"2.0.0", true},
		{"vV1.2.2", false},
		{"Vv1.2.2", false},
		{"vv1.2.2", false},
		{"VV1.2.2", false},
	} {
		if got := service.AgentSupportsMultiShortID(tc.v); got != tc.want {
			t.Fatalf("AgentSupportsMultiShortID(%q) = %v, want %v", tc.v, got, tc.want)
		}
	}

	d := fixture(t)
	ctx := context.Background()
	const now = 1000
	execSQL(t, d, "UPDATE users SET reality_short_id='1111222233334444' WHERE id=1")

	// Empty and v1.2.1 agent_version: MUST NOT emit reality_short_ids, preserving legacy config hash.
	execSQL(t, d, "UPDATE nodes SET agent_version='' WHERE id=1")
	stateEmpty, hashEmpty, err := service.Config(ctx, d, 1, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, has := stateEmpty.Inbounds[0]["reality_short_ids"]; has {
		t.Fatalf("empty agent_version unexpectedly emitted reality_short_ids: %+v", stateEmpty.Inbounds[0])
	}
	if stateEmpty.Inbounds[0]["reality_short_id"] != "a1b2" {
		t.Fatalf("empty agent_version reality_short_id = %v, want a1b2", stateEmpty.Inbounds[0]["reality_short_id"])
	}

	execSQL(t, d, "UPDATE nodes SET agent_version='1.2.1' WHERE id=1")
	state121, hash121, err := service.Config(ctx, d, 1, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, has := state121.Inbounds[0]["reality_short_ids"]; has {
		t.Fatalf("v1.2.1 node unexpectedly emitted reality_short_ids: %+v", state121.Inbounds[0])
	}
	if hash121 != hashEmpty {
		t.Fatalf("v1.2.1 hash %s != empty hash %s", hash121, hashEmpty)
	}

	// Once node OTA-upgrades and reports agent_version='1.2.2', hash MUST change and emit reality_short_ids.
	execSQL(t, d, "UPDATE nodes SET agent_version='1.2.2' WHERE id=1")
	state122, hash122, err := service.Config(ctx, d, 1, now)
	if err != nil {
		t.Fatal(err)
	}
	if hash122 == hash121 {
		t.Fatalf("config hash did not change on 1.2.1 -> 1.2.2 upgrade: %s", hash122)
	}
	gotSIDs, _ := state122.Inbounds[0]["reality_short_ids"].([]string)
	if !slices.Equal(gotSIDs, []string{"1111222233334444", "a1b2"}) {
		t.Fatalf("v1.2.2 reality_short_ids = %v, want [1111222233334444 a1b2]", gotSIDs)
	}
}

func TestConfigGenPerUserRealityShortIDsAndLifecycle(t *testing.T) {
	d := fixture(t)
	ctx := context.Background()
	const now = 1000

	// Fixture has user 1 ('user-z', gold) and endpoint 1 (vless reality, allow_gold=1, reality_short_id='a1b2').
	execSQL(t, d, "UPDATE nodes SET agent_version='1.2.2' WHERE id=1")
	execSQL(t, d, "UPDATE users SET reality_short_id='1111222233334444' WHERE id=1")
	execSQL(t, d, `INSERT INTO users(id,uid,username,sub_token,proxy_uuid,hy2_password,anytls_password,reality_short_id,tier,status,expire_at) VALUES
		(2,'user-b','Bob','sub-b','22222222-2222-4222-8222-222222222222','hy-b','any-b','AABBCCDD55667788','gold','active',0),
		(3,'user-c','Carol','sub-c','33333333-3333-4333-8333-333333333333','hy-c','any-c','9999aaaabbbbcccc','normal','active',0),
		(4,'user-d','Dave','sub-d','44444444-4444-4444-8444-444444444444','hy-d','any-d','dddd111122223333','gold','disabled',0),
		(5,'user-e','Eve','sub-e','55555555-5555-4555-8555-555555555555','hy-e','any-e','eeee111122223333','gold','active',1000)`)
	// Also add a non-Reality TLS VLESS endpoint and Hysteria2 endpoint to ensure they do NOT emit reality_short_ids.
	execSQL(t, d, `INSERT INTO endpoints(id,name,protocol,physical_node_id,inbound_tag,tag_suffix,listen_port,client_host,client_port,tls_sni,allow_gold)
		VALUES(2,'VLESS Plain TLS','vless',1,'v-tls','tls',10443,'tls.example',443,'tls.example',1)`)

	getRealityInbound := func(t *testing.T) db.Record {
		t.Helper()
		state, _, err := service.Config(ctx, d, 1, now)
		if err != nil {
			t.Fatal(err)
		}
		var found db.Record
		for _, in := range state.Inbounds {
			if in["tag"] == "v-relay" {
				found = in
			}
			if in["tag"] == "v-tls" {
				if _, has := in["reality_short_ids"]; has {
					t.Fatalf("plain TLS VLESS endpoint should not include reality_short_ids: %+v", in)
				}
			}
		}
		if found == nil {
			t.Fatalf("missing v-relay inbound in %+v", state.Inbounds)
		}
		return found
	}

	// Default reality_allow_legacy_short_id = true: includes active allowed users (lowercase) + legacy endpoint short_id.
	in := getRealityInbound(t)
	if in["reality_short_id"] != "a1b2" {
		t.Fatalf("legacy reality_short_id must be preserved for <=1.2.1 agents, got %v", in["reality_short_id"])
	}
	wantWithLegacy := []string{"aabbccdd55667788", "1111222233334444", "a1b2"} // ORDER BY uid: user-b, user-z, then legacy
	gotShortIDs, _ := in["reality_short_ids"].([]string)
	if !slices.Equal(gotShortIDs, wantWithLegacy) {
		t.Fatalf("reality_short_ids (legacy=true) = %v, want %v", gotShortIDs, wantWithLegacy)
	}

	// Turn off legacy short ID -> excludes "a1b2" while preserving active allowed users.
	execSQL(t, d, "UPDATE system_settings SET value='false' WHERE key='reality_allow_legacy_short_id'")
	in = getRealityInbound(t)
	wantNoLegacy := []string{"aabbccdd55667788", "1111222233334444"}
	gotShortIDs, _ = in["reality_short_ids"].([]string)
	if !slices.Equal(gotShortIDs, wantNoLegacy) {
		t.Fatalf("reality_short_ids (legacy=false) = %v, want %v", gotShortIDs, wantNoLegacy)
	}

	// Disable user-b -> immediately removes user-b's short ID and proxy_uuid while keeping user-z.
	execSQL(t, d, "UPDATE users SET status='disabled' WHERE id=2")
	in = getRealityInbound(t)
	gotShortIDs, _ = in["reality_short_ids"].([]string)
	if !slices.Equal(gotShortIDs, []string{"1111222233334444"}) {
		t.Fatalf("after disabling user-b: reality_short_ids = %v", gotShortIDs)
	}
	members := in["users"].([]db.Record)
	if len(members) != 1 || members[0]["uid"] != "user-z" || members[0]["uuid"] != "11111111-1111-4111-8111-111111111111" {
		t.Fatalf("after disabling user-b: unexpected members = %+v", members)
	}

	// Re-enable user-b then delete user-b -> immediately removes user-b's short ID and proxy_uuid while keeping user-z.
	execSQL(t, d, "UPDATE users SET status='active' WHERE id=2")
	execSQL(t, d, "DELETE FROM users WHERE id=2")
	in = getRealityInbound(t)
	gotShortIDs, _ = in["reality_short_ids"].([]string)
	if !slices.Equal(gotShortIDs, []string{"1111222233334444"}) {
		t.Fatalf("after deleting user-b: reality_short_ids = %v", gotShortIDs)
	}

	// Safety fallback: even with reality_allow_legacy_short_id=false, if NO active allowed user has a valid short ID,
	// fall back to valid normalized endpoint reality_short_id so sing-box doesn't get an empty list.
	execSQL(t, d, "UPDATE users SET reality_short_id='' WHERE id=1")
	in = getRealityInbound(t)
	gotShortIDs, _ = in["reality_short_ids"].([]string)
	if !slices.Equal(gotShortIDs, []string{"a1b2"}) {
		t.Fatalf("safety fallback reality_short_ids = %v, want [a1b2]", gotShortIDs)
	}

	// High-2: NEVER push invalid/unvalidated legacy reality_short_id into reality_short_ids.
	execSQL(t, d, "UPDATE endpoints SET reality_short_id='not-valid-hex!' WHERE id=1")
	in = getRealityInbound(t)
	if _, has := in["reality_short_ids"]; has {
		t.Fatalf("invalid rawLegacy must NOT be emitted in reality_short_ids, got %+v", in["reality_short_ids"])
	}
	execSQL(t, d, "UPDATE system_settings SET value='true' WHERE key='reality_allow_legacy_short_id'")
	execSQL(t, d, "UPDATE users SET reality_short_id='1111222233334444' WHERE id=1")
	in = getRealityInbound(t)
	gotShortIDs, _ = in["reality_short_ids"].([]string)
	if !slices.Equal(gotShortIDs, []string{"1111222233334444"}) {
		t.Fatalf("invalid rawLegacy leaked into reality_short_ids: %v", gotShortIDs)
	}
}

func TestRotateProxyCredentials(t *testing.T) {
	d := fixture(t)
	addHy2(t, d)
	ctx := context.Background()
	const now = 1000

	execSQL(t, d, "UPDATE nodes SET agent_version='1.2.2' WHERE id=1")
	execSQL(t, d, "UPDATE users SET anytls_password='old-anytls', reality_short_id='1111222233334444' WHERE id=1")
	execSQL(t, d, "UPDATE system_settings SET value='false' WHERE key='reality_allow_legacy_short_id'")

	var oldUUID, oldHy2, oldAnyTLS, oldShortID string
	if err := d.QueryRow("SELECT proxy_uuid,hy2_password,anytls_password,reality_short_id FROM users WHERE id=1").Scan(&oldUUID, &oldHy2, &oldAnyTLS, &oldShortID); err != nil {
		t.Fatal(err)
	}
	_, hashBefore, err := service.Config(ctx, d, 1, now)
	if err != nil {
		t.Fatal(err)
	}

	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.RotateProxyCredentials(ctx, tx, 9999); !errors.Is(err, sql.ErrNoRows) {
		tx.Rollback()
		t.Fatalf("expected sql.ErrNoRows for unknown user, got %v", err)
	}
	if err := db.RotateProxyCredentials(ctx, tx, 1); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	var newUUID, newHy2, newAnyTLS, newShortID string
	if err := d.QueryRow("SELECT proxy_uuid,hy2_password,anytls_password,reality_short_id FROM users WHERE id=1").Scan(&newUUID, &newHy2, &newAnyTLS, &newShortID); err != nil {
		t.Fatal(err)
	}
	if newUUID == oldUUID || newHy2 == oldHy2 || newAnyTLS == oldAnyTLS || newShortID == oldShortID {
		t.Fatalf("RotateProxyCredentials did not rotate all credentials: uuid=%q/%q hy2=%q/%q anytls=%q/%q sid=%q/%q",
			oldUUID, newUUID, oldHy2, newHy2, oldAnyTLS, newAnyTLS, oldShortID, newShortID)
	}
	if !db.ValidRealityShortID(newShortID) || len(newShortID) != 16 {
		t.Fatalf("invalid rotated reality_short_id: %q", newShortID)
	}

	state, hashAfter, err := service.Config(ctx, d, 1, now)
	if err != nil {
		t.Fatal(err)
	}
	if hashAfter == hashBefore {
		t.Fatal("config hash did not change after RotateProxyCredentials")
	}
	for _, in := range state.Inbounds {
		if in["protocol"] == "vless" {
			sids := in["reality_short_ids"].([]string)
			if !slices.Equal(sids, []string{newShortID}) || slices.Contains(sids, oldShortID) {
				t.Fatalf("vless reality_short_ids = %v, want [%s]", sids, newShortID)
			}
			members := in["users"].([]db.Record)
			if len(members) != 1 || members[0]["uuid"] != newUUID {
				t.Fatalf("vless users = %+v, want uuid=%s", members, newUUID)
			}
		} else if in["protocol"] == "hysteria2" {
			members := in["users"].([]db.Record)
			if len(members) != 1 || members[0]["password"] != newHy2 {
				t.Fatalf("hy2 users = %+v, want password=%s", members, newHy2)
			}
		}
	}
}

func TestSubscriptionShortIDVersionGatingAcrossAllFormats(t *testing.T) {
	d := fixture(t)
	ctx := context.Background()
	const now = 1000
	const personalSID = "a1b2c3d4e5f60718"
	const legacySID = "a1b2"

	execSQL(t, d, "UPDATE users SET reality_short_id=? WHERE id=1", strings.ToUpper(personalSID))

	assertAllFormats := func(t *testing.T, wantSID string) {
		t.Helper()

		// 1. Legacy clash template path (mihomo without sub_global_config/user_sub_configs)
		mihomoSub, err := service.SubscriptionFormatted(ctx, d, "sub1", "mihomo", now)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Proxies []map[string]any `yaml:"proxies"`
		}
		if err := yaml.Unmarshal(mihomoSub.Body, &doc); err != nil {
			t.Fatal(err)
		}
		if len(doc.Proxies) != 1 {
			t.Fatalf("mihomo proxies = %+v", doc.Proxies)
		}
		ropts, _ := doc.Proxies[0]["reality-opts"].(map[string]any)
		if ropts["short-id"] != wantSID {
			t.Fatalf("mihomo short-id = %v, want %q", ropts["short-id"], wantSID)
		}

		// 2. singbox format
		sbSub, err := service.SubscriptionFormatted(ctx, d, "sub1", "singbox", now)
		if err != nil {
			t.Fatal(err)
		}
		var sb struct {
			Outbounds []struct {
				Type string `json:"type"`
				TLS  struct {
					Reality struct {
						ShortID string `json:"short_id"`
					} `json:"reality"`
				} `json:"tls"`
			} `json:"outbounds"`
		}
		if err := json.Unmarshal(sbSub.Body, &sb); err != nil {
			t.Fatal(err)
		}
		foundVLESS := false
		for _, ob := range sb.Outbounds {
			if ob.Type == "vless" {
				foundVLESS = true
				if ob.TLS.Reality.ShortID != wantSID {
					t.Fatalf("singbox short_id = %q, want %q", ob.TLS.Reality.ShortID, wantSID)
				}
			}
		}
		if !foundVLESS {
			t.Fatal("missing vless outbound in singbox profile")
		}

		// 3. uri format
		uriSub, err := service.SubscriptionFormatted(ctx, d, "sub1", "uri", now)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := url.Parse(strings.TrimSpace(string(uriSub.Body)))
		if err != nil {
			t.Fatal(err)
		}
		if got := parsed.Query().Get("sid"); got != wantSID {
			t.Fatalf("uri sid = %q, want %q", got, wantSID)
		}

		// 4. base64 format
		b64Sub, err := service.SubscriptionFormatted(ctx, d, "sub1", "base64", now)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := base64.StdEncoding.DecodeString(string(b64Sub.Body))
		if err != nil {
			t.Fatal(err)
		}
		parsedB64, err := url.Parse(strings.TrimSpace(string(decoded)))
		if err != nil {
			t.Fatal(err)
		}
		if got := parsedB64.Query().Get("sid"); got != wantSID {
			t.Fatalf("base64 sid = %q, want %q", got, wantSID)
		}

		// 5. Standard Sub Studio (RenderSubPreview with RedactToken=false)
		reveal := false
		preview, err := service.RenderSubPreview(ctx, d, service.MRSPreviewRequest{
			UserID:      1,
			RedactToken: &reveal,
		})
		if err != nil {
			t.Fatal(err)
		}
		var studioDoc struct {
			Proxies []map[string]any `yaml:"proxies"`
		}
		if err := yaml.Unmarshal([]byte(preview.YAML), &studioDoc); err != nil {
			t.Fatal(err)
		}
		if len(studioDoc.Proxies) != 1 {
			t.Fatalf("studio preview proxies = %+v", studioDoc.Proxies)
		}
		sropts, _ := studioDoc.Proxies[0]["reality-opts"].(map[string]any)
		if sropts["short-id"] != wantSID {
			t.Fatalf("studio preview short-id = %v, want %q", sropts["short-id"], wantSID)
		}
	}

	for _, tc := range []struct {
		version string
		want    string
	}{
		{"", legacySID},
		{"1.2.1", legacySID},
		{"v1.2.1", legacySID},
		{"1.2.1-rc1", legacySID},
		{"1.1.9", legacySID},
		{"1.2.2", personalSID},
		{"v1.2.2", personalSID},
		{"1.2.2-rc1", personalSID},
		{"1.3.0", personalSID},
		{"2.0.0", personalSID},
	} {
		t.Run("agent_"+tc.version, func(t *testing.T) {
			execSQL(t, d, "UPDATE nodes SET agent_version=? WHERE id=1", tc.version)
			assertAllFormats(t, tc.want)
		})
	}

	// Standard Sub Studio live subscription path (when user_sub_configs row exists).
	execSQL(t, d, "INSERT INTO user_sub_configs(user_id,enabled,mode,node_prefix,config_json) VALUES(1,1,'inherit','','{}')")
	execSQL(t, d, "UPDATE nodes SET agent_version='1.2.2' WHERE id=1")
	assertAllFormats(t, personalSID)
	execSQL(t, d, "UPDATE nodes SET agent_version='1.2.1' WHERE id=1")
	assertAllFormats(t, legacySID)

	// Global preview (UserID == 0, RedactToken=false) gracefully falls back to endpoint reality_short_id.
	execSQL(t, d, "UPDATE nodes SET agent_version='1.2.2' WHERE id=1")
	reveal := false
	globalPreview, err := service.RenderSubPreview(ctx, d, service.MRSPreviewRequest{
		UserID:      0,
		RedactToken: &reveal,
	})
	if err != nil {
		t.Fatal(err)
	}
	var gDoc struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal([]byte(globalPreview.YAML), &gDoc); err != nil {
		t.Fatal(err)
	}
	if len(gDoc.Proxies) != 1 {
		t.Fatalf("global preview proxies = %+v", gDoc.Proxies)
	}
	if gDoc.Proxies[0]["reality-opts"].(map[string]any)["short-id"] != legacySID {
		t.Fatalf("global preview should fall back to endpoint short-id %q, got %+v", legacySID, gDoc.Proxies[0]["reality-opts"])
	}

	// When user has empty reality_short_id even on agent 1.2.2, fall back to endpoint reality_short_id.
	execSQL(t, d, "UPDATE users SET reality_short_id='' WHERE id=1")
	assertAllFormats(t, legacySID)
}

func TestLegacyBackupRestoreBackfillsRealityShortID(t *testing.T) {
	d := fixture(t)
	ctx := context.Background()

	execSQL(t, d, `INSERT INTO users(id,uid,username,sub_token,proxy_uuid,hy2_password,anytls_password,reality_short_id,tier)
		VALUES(2,'user-2','Bob','sub-2','22222222-2222-4222-8222-222222222222','hy-2','any-2','2222333344445555','normal')`)
	execSQL(t, d, "UPDATE users SET reality_short_id='1111222233334444' WHERE id=1")

	gz, _, err := service.ExportBackup(ctx, d, 0, "full")
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := service.DecodeBackup(ctx, gz, "")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Round-trip with reality_short_id preserved.
	if _, err := service.RestoreBackup(ctx, d, b, "full", "admin"); err != nil {
		t.Fatal(err)
	}
	var sid1, sid2 string
	if err := d.QueryRow("SELECT reality_short_id FROM users WHERE id=1").Scan(&sid1); err != nil || sid1 != "1111222233334444" {
		t.Fatalf("user 1 short_id not preserved on restore: %q, %v", sid1, err)
	}
	if err := d.QueryRow("SELECT reality_short_id FROM users WHERE id=2").Scan(&sid2); err != nil || sid2 != "2222333344445555" {
		t.Fatalf("user 2 short_id not preserved on restore: %q, %v", sid2, err)
	}

	// 2. Simulate legacy backup created before users.reality_short_id column existed.
	for i := range b.Users {
		delete(b.Users[i], "reality_short_id")
	}
	delete(b.Settings, "reality_allow_legacy_short_id")
	legacyRaw := resignBackup(t, b)
	legacyBackup, _, err := service.DecodeBackup(ctx, legacyRaw, "")
	if err != nil {
		t.Fatalf("DecodeBackup(legacy without reality_short_id) failed: %v", err)
	}
	if _, err := service.RestoreBackup(ctx, d, legacyBackup, "full", "admin"); err != nil {
		t.Fatalf("RestoreBackup(legacy without reality_short_id) failed: %v", err)
	}

	rows, err := db.Rows(ctx, d, "SELECT uid,reality_short_id FROM users ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("expected 2 restored users, got %d", len(rows))
	}
	seen := map[string]bool{}
	for _, r := range rows {
		sid := r["reality_short_id"].(string)
		if len(sid) != 16 || !db.ValidRealityShortID(sid) {
			t.Fatalf("restored legacy user %v has invalid backfilled reality_short_id %q", r["uid"], sid)
		}
		if sid == "a1b2" || seen[sid] {
			t.Fatalf("restored legacy user %v has duplicate/colliding reality_short_id %q", r["uid"], sid)
		}
		seen[sid] = true
	}
	var allowLegacy string
	if err := d.QueryRow("SELECT value FROM system_settings WHERE key='reality_allow_legacy_short_id'").Scan(&allowLegacy); err != nil || allowLegacy != "true" {
		t.Fatalf("restored legacy backup did not populate reality_allow_legacy_short_id default: %q, %v", allowLegacy, err)
	}
}

func TestBackupRejectsInvalidDuplicateAndCollidingRealityShortIDs(t *testing.T) {
	d := fixture(t)
	ctx := context.Background()

	execSQL(t, d, `INSERT INTO users(id,uid,username,sub_token,proxy_uuid,hy2_password,anytls_password,reality_short_id,tier)
		VALUES(2,'user-2','Bob','sub-2','22222222-2222-4222-8222-222222222222','hy-2','any-2','2222333344445555','normal')`)
	execSQL(t, d, "UPDATE users SET reality_short_id='1111222233334444' WHERE id=1")

	exportFresh := func(t *testing.T) *service.Backup {
		t.Helper()
		gz, _, err := service.ExportBackup(ctx, d, 0, "full")
		if err != nil {
			t.Fatal(err)
		}
		b, _, err := service.DecodeBackup(ctx, gz, "")
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	assertRejected := func(t *testing.T, name string, mutate func(*service.Backup), wantSubstr string) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			b := exportFresh(t)
			mutate(b)
			raw := resignBackup(t, b)
			_, _, err := service.DecodeBackup(ctx, raw, "")
			if !errors.Is(err, service.ErrBackup) {
				t.Fatalf("DecodeBackup(%s) err = %v, want wrapped service.ErrBackup", name, err)
			}
			if wantSubstr != "" && !strings.Contains(err.Error(), wantSubstr) {
				t.Fatalf("DecodeBackup(%s) err = %q, want substring %q", name, err.Error(), wantSubstr)
			}
		})
	}

	assertRejected(t, "invalid_user_short_id", func(b *service.Backup) {
		b.Users[0]["reality_short_id"] = "xyz123"
	}, "reality_short_id")

	assertRejected(t, "odd_length_user_short_id", func(b *service.Backup) {
		b.Users[0]["reality_short_id"] = "abc"
	}, "reality_short_id")

	assertRejected(t, "invalid_endpoint_short_id", func(b *service.Backup) {
		b.Endpoints[0]["reality_short_id"] = "not-hex!"
	}, "reality_short_id")

	assertRejected(t, "case_insensitive_duplicate_user_short_id", func(b *service.Backup) {
		b.Users[0]["reality_short_id"] = "aabbccdd11223344"
		b.Users[1]["reality_short_id"] = "AABBCCDD11223344"
	}, "users")

	assertRejected(t, "user_endpoint_short_id_collision", func(b *service.Backup) {
		b.Endpoints[0]["reality_short_id"] = "A1B2C3D4"
		b.Users[0]["reality_short_id"] = "a1b2c3d4"
	}, "collides")

	// Valid uppercase + whitespace short IDs normalize cleanly to lowercase on restore.
	bNorm := exportFresh(t)
	bNorm.Users[0]["reality_short_id"] = "  AA11BB22CC33DD44  "
	bNorm.Endpoints[0]["reality_short_id"] = "  C0FFEE  "
	decoded, _, err := service.DecodeBackup(ctx, resignBackup(t, bNorm), "")
	if err != nil {
		t.Fatalf("expected valid uppercase/whitespace short IDs to decode, got %v", err)
	}
	if _, err := service.RestoreBackup(ctx, d, decoded, "full", "admin"); err != nil {
		t.Fatalf("RestoreBackup failed: %v", err)
	}
	var gotUserSID, gotEpSID string
	if err := d.QueryRow("SELECT reality_short_id FROM users WHERE id=1").Scan(&gotUserSID); err != nil || gotUserSID != "aa11bb22cc33dd44" {
		t.Fatalf("restored user reality_short_id = %q, err=%v", gotUserSID, err)
	}
	if err := d.QueryRow("SELECT reality_short_id FROM endpoints WHERE id=1").Scan(&gotEpSID); err != nil || gotEpSID != "c0ffee" {
		t.Fatalf("restored endpoint reality_short_id = %q, err=%v", gotEpSID, err)
	}
}
