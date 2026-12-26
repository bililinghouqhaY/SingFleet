package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"singfleet/server/internal/db"
	"slices"
	"strconv"
	"strings"
)

var ErrSubscription = errors.New("unknown or inactive subscription")

type Subscription struct {
	YAML    []byte
	Headers http.Header
}
type legacyUser struct {
	Tier string `json:"tier"`
	UID  string `json:"uid"`
}

func RotateSubToken(ctx context.Context, tx *sql.Tx, id any) (string, error) {
	token, err := db.FreshUserToken(ctx, tx)
	if err != nil {
		return "", err
	}
	var uid string
	if err := tx.QueryRowContext(ctx, "UPDATE users SET sub_token=?,updated_at=unixepoch() WHERE id=? RETURNING uid", token, id).Scan(&uid); err != nil {
		return "", err
	}
	return token, PruneLegacyTokens(ctx, tx, uid)
}

func PruneLegacyTokens(ctx context.Context, tx *sql.Tx, uid string) error {
	var raw string
	if err := tx.QueryRowContext(ctx, "SELECT value FROM system_settings WHERE key='legacy_tier_tokens'").Scan(&raw); err != nil {
		return err
	}
	var entries map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &entries); err != nil {
		return err
	}
	before := len(entries)
	for key, entry := range entries {
		var u legacyUser
		if err := json.Unmarshal(entry, &u); err != nil {
			return err
		}
		if u.UID == uid {
			delete(entries, key)
		}
	}
	if len(entries) != before {
		data, err := json.Marshal(entries)
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "UPDATE system_settings SET value=? WHERE key='legacy_tier_tokens'", string(data)); err != nil {
			return err
		}
	}
	return nil
}

type standardSubSnapshot struct {
	user          db.Record
	member        subMember
	endpoints     []db.Record
	settings      map[string]string
	isLegacyToken bool
	layers        []MRSLayer
}

// Select the whole user row so older databases can omit the AnyTLS password column.
func authorizeStandardSubUser(ctx context.Context, tx *sql.Tx, token string, now int64) (db.Record, subMember, bool, error) {
	var subRow subMember
	isLegacy := false
	users, err := db.Rows(ctx, tx, "SELECT * FROM users WHERE sub_token=?", token)
	if err != nil {
		return nil, subRow, false, err
	}
	if len(users) == 0 {
		var mappings string
		if err := tx.QueryRowContext(ctx, "SELECT value FROM system_settings WHERE key='legacy_tier_tokens'").Scan(&mappings); err != nil {
			return nil, subRow, false, err
		}
		var legacy map[string]legacyUser
		if err = json.Unmarshal([]byte(mappings), &legacy); err != nil {
			return nil, subRow, false, err
		}
		l, ok := legacy[token]
		if !ok {
			return nil, subRow, false, ErrSubscription
		}
		isLegacy = true
		users, err = db.Rows(ctx, tx, "SELECT * FROM users WHERE uid=? AND tier=? AND NOT EXISTS(SELECT 1 FROM users WHERE mrs_token<>'' AND mrs_token=?)", l.UID, l.Tier, token)
		if err != nil {
			return nil, subRow, false, err
		}
	}
	if len(users) == 0 {
		return nil, subRow, false, ErrSubscription
	}
	u := users[0]
	expiry := u["expire_at"].(int64)
	if u["status"] != "active" || (expiry > 0 && expiry <= now) {
		return nil, subRow, false, ErrSubscription
	}
	subRow, err = readSubMember(tx.QueryRowContext(ctx, subMemberQuery+"u.id=?", u["id"]))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, subRow, false, ErrSubscription
		}
		return nil, subRow, false, err
	}
	if subRow.HasConfigRow && !subRow.Enabled {
		return nil, subRow, false, ErrSubscription
	}
	return u, subRow, isLegacy, nil
}

func AgentSupportsMultiShortID(version string) bool {
	v := strings.TrimSpace(version)
	if strings.HasPrefix(v, "v") || strings.HasPrefix(v, "V") {
		v = v[1:]
	}
	if idx := strings.IndexAny(v, "-+"); idx >= 0 {
		v = v[:idx]
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return false
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	patch, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || major < 0 || minor < 0 || patch < 0 {
		return false
	}
	if major != 1 {
		return major > 1
	}
	if minor != 2 {
		return minor > 2
	}
	return patch >= 2
}

func effectiveRealityShortID(user, endpoint db.Record) string {
	agentVersion, _ := endpoint["physical_agent_version"].(string)
	if AgentSupportsMultiShortID(agentVersion) && user != nil {
		if raw, _ := user["reality_short_id"].(string); raw != "" {
			if sid := strings.ToLower(strings.TrimSpace(raw)); db.ValidRealityShortID(sid) {
				return sid
			}
		}
	}
	fallback, _ := endpoint["reality_short_id"].(string)
	return fallback
}

const subEndpointSelectCols = "e.*,p.agent_version AS physical_agent_version,COALESCE((SELECT c.cert_pem FROM tls_certificates c WHERE c.id=e.tls_cert_id AND c.source='manual' AND c.status='active'),'') AS managed_manual_cert_pem"

// hydrateManagedSelfSignedCerts populates tls_cert_pem for endpoints bound to a
// self-signed manual certificate in tls_certificates so clients receive SHA-256
// leaf fingerprint pinning. CA-signed manual certs and ACME certs remain unpinned
// so standard public CA trust and 60-day ACME renewals work without client re-sync.
func hydrateManagedSelfSignedCerts(endpoints []db.Record) {
	for _, e := range endpoints {
		if raw, _ := e["tls_cert_pem"].(string); strings.TrimSpace(raw) != "" {
			continue
		}
		managedPEM, _ := e["managed_manual_cert_pem"].(string)
		if strings.TrimSpace(managedPEM) == "" {
			continue
		}
		block, _ := pem.Decode([]byte(managedPEM))
		if block == nil || block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		if bytes.Equal(cert.RawIssuer, cert.RawSubject) {
			e["tls_cert_pem"] = managedPEM
		}
	}
}

func loadStandardSubscription(ctx context.Context, d *sql.DB, token string, now int64) (standardSubSnapshot, error) {
	var snap standardSubSnapshot
	if token == "" {
		return snap, ErrSubscription
	}
	tx, err := d.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return snap, err
	}
	defer tx.Rollback()
	u, subRow, isLegacy, err := authorizeStandardSubUser(ctx, tx, token, now)
	if err != nil {
		return snap, err
	}
	settings, err := Settings(ctx, tx)
	if err != nil {
		return snap, err
	}
	tier := u["tier"].(string)
	endpoints, err := db.Rows(ctx, tx, "SELECT "+subEndpointSelectCols+activeEndpoints+" AND e.allow_"+tier+"=1 ORDER BY e.sort_order,e.id")
	if err != nil {
		return snap, err
	}
	hydrateManagedSelfSignedCerts(endpoints)
	var layers []MRSLayer
	if !isLegacy {
		layers, err = LoadUserActiveMRSLayers(ctx, tx, "sub", u["id"].(int64))
		if err != nil {
			return snap, err
		}
	}
	if err = tx.Commit(); err != nil {
		return snap, err
	}
	return standardSubSnapshot{
		user:          u,
		member:        subRow,
		endpoints:     endpoints,
		settings:      settings,
		isLegacyToken: isLegacy,
		layers:        layers,
	}, nil
}

func SubscriptionFor(ctx context.Context, d *sql.DB, token string, now int64) (Subscription, error) {
	var result Subscription
	snap, err := loadStandardSubscription(ctx, d, token, now)
	if err != nil {
		return result, err
	}
	u, subRow, endpoints, settings := snap.user, snap.member, snap.endpoints, snap.settings
	tier := u["tier"].(string)
	expiry := u["expire_at"].(int64)
	if settings["sub_global_config"] != "" || subRow.HasConfigRow || len(snap.layers) > 0 {
		result.YAML, err = RenderStandardSubscription(settings, u, endpoints, subRow, snap.layers)
		if err != nil {
			return result, err
		}
		result.Headers = subscriptionHeaders("SingFleet-"+tier, u["upload_bytes"].(int64), u["download_bytes"].(int64), u["traffic_limit_bytes"].(int64), expiry)
		return result, nil
	}
	proxies := []db.Record{}
	names := []string{}
	for _, e := range endpoints {
		if e["protocol"] == "anytls" {
			pw, _ := u["anytls_password"].(string)
			if pw == "" {
				pw, _ = u["hy2_password"].(string)
			}
			proxies = append(proxies, BuildAnyTLSMihomoProxy(e, pw))
			names = append(names, e["name"].(string))
			continue
		}
		p := db.Record{"name": e["name"], "type": e["protocol"], "server": e["client_host"], "port": e["client_port"]}
		if e["protocol"] == "vless" {
			p["uuid"] = u["proxy_uuid"]
			p["tls"] = true
			p["udp"] = true
			p["servername"] = e["tls_sni"]
			p["client-fingerprint"] = "chrome"
			p["flow"] = e["vless_flow"]
			p["network"] = "tcp"
			if e["reality_public_key"] != "" {
				p["reality-opts"] = db.Record{"public-key": e["reality_public_key"], "short-id": effectiveRealityShortID(u, e)}
			}
		} else {
			p["password"] = u["hy2_password"]
			p["sni"] = e["tls_sni"]
			p["skip-cert-verify"] = e["skip_cert_verify"] == int64(1)
			if block, _ := pem.Decode([]byte(e["tls_cert_pem"].(string))); block != nil && block.Type == "CERTIFICATE" {
				if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
					digest := sha256.Sum256(cert.Raw)
					p["fingerprint"] = hex.EncodeToString(digest[:])
					p["skip-cert-verify"] = false
				}
			}
			p["alpn"] = alpn(e["tls_alpn"].(string))
			if e["hy2_obfs"] != "" {
				p["obfs"] = e["hy2_obfs"]
				p["obfs-password"] = e["hy2_obfs_password"]
			}
			if e["hy2_up_mbps"].(int64) > 0 {
				p["up"] = e["hy2_up_mbps"]
			}
			if e["hy2_down_mbps"].(int64) > 0 {
				p["down"] = e["hy2_down_mbps"]
			}
		}
		proxies = append(proxies, p)
		names = append(names, e["name"].(string))
	}
	document, err := ParseClashTemplate(settings["clash_template_yaml"])
	if err != nil {
		return result, err
	}
	document["proxies"] = proxies
	ipv6, _ := strconv.ParseBool(settings["sub_enable_ipv6"])
	document["ipv6"] = ipv6
	dns, ok := document["dns"].(map[string]any)
	if !ok {
		dns = map[string]any{}
		document["dns"] = dns
	}
	dns["ipv6"] = ipv6
	if settings["sub_enable_fakeip"] == "true" {
		dns["enhanced-mode"] = "fake-ip"
	} else {
		dns["enhanced-mode"] = "redir-host"
		delete(dns, "fake-ip-range")
	}
	if err = mergeGroups(document, names); err != nil {
		return result, err
	}
	if err = injectPanelRoute(document, settings, names, ""); err != nil {
		return result, err
	}
	result.YAML, err = marshalMihomoYAML(document)
	if err != nil {
		return result, err
	}
	result.Headers = subscriptionHeaders("SingFleet-"+tier, u["upload_bytes"].(int64), u["download_bytes"].(int64), u["traffic_limit_bytes"].(int64), expiry)
	return result, nil
}

func subscriptionUserinfo(upload, download, limit, expiry int64) string {
	if limit <= 0 {
		limit = 100 << 40
	}
	return fmt.Sprintf("upload=%d; download=%d; total=%d; expire=%d", upload, download, limit, expiry)
}

func subscriptionHeaders(filename string, upload, download, limit, expiry int64) http.Header {
	h := http.Header{}
	h.Set("Content-Type", "text/yaml; charset=utf-8")
	h.Set("Cache-Control", "no-store, no-cache, must-revalidate")
	h.Set("Profile-Update-Interval", "12")
	h.Set("Content-Disposition", "attachment; filename*=UTF-8''"+filename+".yaml")
	h.Set("Subscription-Userinfo", subscriptionUserinfo(upload, download, limit, expiry))
	return h
}

func panelSetting(settings map[string]string, key string) string {
	if settings[key] != "" {
		return settings[key]
	}
	return db.Defaults[key]
}

func prependRules(original []any, first []string) []any {
	result := make([]any, 0, len(original)+len(first))
	seen := map[string]bool{}
	for _, s := range first {
		if !seen[s] {
			result = append(result, s)
			seen[s] = true
		}
	}
	for _, v := range original {
		s, _ := v.(string)
		if !seen[s] {
			result = append(result, v)
		}
	}
	return result
}

func injectPanelRoute(doc map[string]any, settings map[string]string, names []string, provider string) error {
	panel := settings["panel_domain"]
	var first []string
	if panel != "" {
		first = append(first, "DOMAIN,"+panel+","+panelSetting(settings, "panel_proxy_group"))
	}
	if host := settings["sub_domain"]; host != "" {
		first = append(first, "DOMAIN,"+host+",DIRECT")
	}
	rules, ok := doc["rules"].([]any)
	if !ok && doc["rules"] != nil {
		return errors.New("rules must be a list")
	}
	// Previously exported profiles may still contain the retired host's injected rule.
	if !strings.EqualFold(settings["sub_domain"], "mrs.example.com") {
		rules = slices.DeleteFunc(rules, func(item any) bool {
			rule, _ := item.(string)
			return strings.EqualFold(rule, "DOMAIN,mrs.example.com,DIRECT")
		})
	}
	if len(first) > 0 || doc["rules"] != nil {
		doc["rules"] = prependRules(rules, first)
	}
	if panel == "" {
		return nil
	}
	groupName, filter := panelSetting(settings, "panel_proxy_group"), panelSetting(settings, "panel_node_filter")
	expr, err := regexp.Compile(filter)
	if err != nil {
		return err
	}
	group := map[string]any{"name": groupName, "type": "fallback", "url": healthCheckURL, "interval": 300}
	hidePanelGroup := settings["panel_group_hidden"] != "false"
	members := []string{}
	for _, name := range names {
		if name == groupName {
			return fmt.Errorf("panel group conflicts with proxy %q", name)
		}
		if expr.MatchString(name) {
			members = append(members, name)
		}
	}
	if provider != "" {
		group["use"] = []string{provider}
		if len(members) > 0 || names == nil {
			group["filter"] = filter
		}
	} else {
		if len(members) == 0 {
			members = names
		}
		if len(members) == 0 {
			members = []string{"REJECT"}
		}
		group["proxies"] = members
	}
	groups, _ := doc["proxy-groups"].([]any)
	filtered := make([]any, 0, len(groups)+1)
	found := false
	for _, g := range groups {
		existing, _ := g.(map[string]any)
		if existing["name"] == groupName {
			if found {
				return errors.New("duplicate panel proxy group")
			}
			found = true
			if h, ok := existing["hidden"].(bool); ok {
				hidePanelGroup = h
			}
			continue
		}
		filtered = append(filtered, g)
	}
	group["hidden"] = hidePanelGroup
	filtered = append(filtered, group)
	doc["proxy-groups"] = filtered
	dns, _ := doc["dns"].(map[string]any)
	if dns == nil {
		dns = map[string]any{}
		doc["dns"] = dns
	}
	mode, _ := dns["fake-ip-filter-mode"].(string)
	cfg := MRSDnsConfig{FakeIPFilterMode: mode}
	if entries, ok := dns["fake-ip-filter"].([]any); ok {
		for _, entry := range entries {
			pattern, ok := entry.(string)
			if !ok {
				return errors.New("invalid DNS fake-ip-filter entry")
			}
			cfg.FakeIPFilter = append(cfg.FakeIPFilter, pattern)
		}
	}
	panelDNSRules(&cfg, panel)
	dns["enable"] = cfg.Enable
	dns["enhanced-mode"] = cfg.EnhancedMode
	dns["fake-ip-filter-mode"] = cfg.FakeIPFilterMode
	dns["fake-ip-filter"] = cfg.FakeIPFilter
	if hosts, ok := doc["hosts"].(map[string]any); ok {
		panelLower := strings.ToLower(panel)
		for key := range hosts {
			k := strings.ToLower(strings.TrimSpace(key))
			if k == panelLower || (strings.HasPrefix(k, "+.") && (panelLower == k[2:] || strings.HasSuffix(panelLower, k[1:]))) ||
				(strings.HasPrefix(k, "*.") && strings.HasSuffix(panelLower, k[1:])) ||
				(strings.HasPrefix(k, ".") && strings.HasSuffix(panelLower, k)) {
				delete(hosts, key)
			}
		}
	}
	return nil
}
func mergeGroups(doc map[string]any, names []string) error {
	groups, ok := doc["proxy-groups"].([]any)
	if !ok && doc["proxy-groups"] != nil {
		return errors.New("proxy-groups must be a list")
	}
	valid := map[string]bool{"DIRECT": true, "REJECT": true, "REJECT-DROP": true, "PASS": true, "COMPATIBLE": true}
	for _, n := range names {
		if valid[n] {
			return fmt.Errorf("duplicate proxy name %q", n)
		}
		valid[n] = true
	}
	for _, raw := range groups {
		g, ok := raw.(map[string]any)
		if !ok {
			return errors.New("invalid proxy group")
		}
		n, _ := g["name"].(string)
		if n == "" || valid[n] {
			return fmt.Errorf("invalid or duplicate group name %q", n)
		}
		valid[n] = true
	}
	curated, _ := doc["x-singfleet-curated"].(bool)
	delete(doc, "x-singfleet-curated")
	proxySet := map[string]bool{}
	for _, n := range names {
		proxySet[n] = true
	}
	for _, raw := range groups {
		g := raw.(map[string]any)
		members := []string{}
		seen := map[string]bool{}
		expandAll := false
		matchedActiveProxy := false
		if old, ok := g["proxies"].([]any); ok {
			for _, v := range old {
				n, ok := v.(string)
				if !ok {
					continue
				}
				if n == "__ALL_PROXIES__" {
					expandAll = true
					continue
				}
				if valid[n] && !seen[n] && n != g["name"] {
					members = append(members, n)
					seen[n] = true
					if proxySet[n] {
						matchedActiveProxy = true
					}
				}
			}
		}
		if expandAll || (!curated && !matchedActiveProxy) {
			for _, n := range names {
				if !seen[n] {
					members = append(members, n)
					seen[n] = true
				}
			}
		}
		if len(members) == 0 && g["use"] == nil {
			if g["type"] == "url-test" || g["type"] == "fallback" || g["type"] == "load-balance" {
				if len(names) > 0 {
					members = append(members, names...)
				} else {
					members = append(members, "DIRECT")
				}
			} else {
				members = append(members, "DIRECT")
			}
		}
		g["proxies"] = members
	}
	return nil
}
func Settings(ctx context.Context, q db.Querier) (map[string]string, error) {
	rows, err := q.QueryContext(ctx, "SELECT key,value FROM system_settings")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := map[string]string{}
	for rows.Next() {
		var k, v string
		if err = rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		m[k] = v
	}
	return m, rows.Err()
}
