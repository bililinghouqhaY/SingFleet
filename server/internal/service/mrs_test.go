package service_test

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
	"singplane/server/internal/service"
)

func TestMRSStudioSparseCollections(t *testing.T) {
	sparse := `{"custom_proxies":null,"proxy_groups":[{"name":"g"}],"dns":{"nameserver_policy":[{"key":"example.com"}]}}`
	global, err := service.GlobalMRSConfig(map[string]string{"mrs_global_config": sparse})
	if err != nil {
		t.Fatal(err)
	}
	imported, _, err := service.ParseMRSYAML("proxy-groups: [{name: g, type: select}]")
	if err != nil {
		t.Fatal(err)
	}
	var override service.UserMRSOverride
	if err := json.Unmarshal([]byte(`{"extra_groups":[{"name":"g"}],"extra_nameserver_policy":[{}],"custom_config":`+sparse+`}`), &override); err != nil {
		t.Fatal(err)
	}
	override.Normalize()
	for _, model := range []any{global, imported, override} {
		data, err := json.Marshal(model)
		if err != nil || strings.Contains(string(data), ":null") {
			t.Fatalf("unexpected null in editor response: %s (%v)", data, err)
		}
	}
}

func TestParseMRSYAMLAnchors(t *testing.T) {
	const raw = `mixed-port: 7891
allow-lan: true
rule-anchor:
  domain: &domain {type: http, interval: 1200, behavior: domain, format: mrs}
rule-providers:
  imported: {<<: *domain, url: https://example.test/import.mrs}
proxy-providers:
  singplane_nodes: {type: http, url: https://example.test/sub/old-token, proxy: Remote, override: {additional-prefix: DEMO}}
  private: {type: http, url: https://example.test/private, health-check: {enable: true, interval: 60}}
proxies: [{name: LAN, type: direct, interface-name: tun0}]
proxy-groups: [{name: All, type: select, use: [private], proxies: [LAN]}]
rules: ['RULE-SET,imported,All', 'MATCH,DIRECT']
hosts: {internal.test: 192.0.2.1}
dns:
  fake-ip-filter-mode: rule
  fake-ip-filter: ['MATCH,real-ip']
  nameserver-policy: {'geosite:cn': https://dns.example/dns-query, '+.example': [1.1.1.1]}
ntp: {enable: true, port: 123, server: ntp.example}
profile: {store-selected: true}
sniffer: {enable: true, skip-domain: ['+.apple.com']}
`
	c, w, err := service.ParseMRSYAML(raw)
	if err != nil {
		t.Fatal(err)
	}
	if c.Basic.MixedPort != 7891 || c.Basic.NTPServer != "ntp.example" || !c.Basic.StoreSelected || !c.Basic.SnifferEnable || c.BuiltinProvider.Prefix != "DEMO" || c.BuiltinProvider.Proxy != "DIRECT" || len(c.ProxyProviders) != 1 || c.ProxyProviders[0].Name != "private" || len(c.CustomProxies) != 1 || !strings.Contains(c.CustomProxies[0].YAML, "interface-name: tun0") {
		t.Fatal(c)
	}
	if len(c.RuleProviders) != 1 || c.RuleProviders[0].Format != "mrs" || c.RuleProviders[0].Behavior != "domain" || c.RuleProviders[0].Interval != 1200 || len(c.DNS.NameserverPolicy) != 2 || len(c.DNS.Hosts) != 1 {
		t.Fatal(c.RuleProviders, c.DNS, w)
	}
	preview, err := service.RenderMRSPreview(context.Background(), fixture(t), service.MRSPreviewRequest{GlobalConfig: &c})
	if err != nil || strings.Contains(preview.YAML, "old-token") || !strings.Contains(preview.YAML, "<USER_SUB_TOKEN>") || preview.Stats.Providers != 2 || preview.Stats.Groups != 1 || preview.Stats.RuleProviders != 1 {
		t.Fatal(preview, err)
	}
	if _, _, err = service.ParseMRSYAML("rule-providers: [*absent]"); err == nil {
		t.Fatal("invalid YAML accepted")
	}
}

func TestMRSPanelLegacyDNSFilter(t *testing.T) {
	d := fixture(t)
	execSQL(t, d, "UPDATE system_settings SET value='panel.example' WHERE key='panel_domain'")
	config := service.DefaultGlobalMRSConfig()
	config.DNS.Enable = false
	config.DNS.EnhancedMode = "redir-host"
	config.DNS.FakeIPFilter = []string{"geosite:cn", "+.lan", "*.example", "localhost"}
	for _, mode := range []string{"blacklist", "whitelist", ""} {
		config.DNS.FakeIPFilterMode = mode
		result, err := service.RenderMRSPreview(context.Background(), d, service.MRSPreviewRequest{GlobalConfig: &config})
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			DNS struct {
				Enable   bool
				Enhanced string   `yaml:"enhanced-mode"`
				Mode     string   `yaml:"fake-ip-filter-mode"`
				Filter   []string `yaml:"fake-ip-filter"`
			}
		}
		if err = yaml.Unmarshal([]byte(result.YAML), &doc); err != nil {
			t.Fatal(err)
		}
		match, otherwise := "real-ip", "fake-ip"
		if mode == "whitelist" {
			match, otherwise = otherwise, match
		}
		want := []string{"DOMAIN,panel.example,fake-ip", "GEOSITE,cn," + match, "DOMAIN-SUFFIX,lan," + match, `DOMAIN-REGEX,(?i)^[^.]+\.example$,` + match, "DOMAIN,localhost," + match, "MATCH," + otherwise}
		if !doc.DNS.Enable || doc.DNS.Enhanced != "fake-ip" || doc.DNS.Mode != "rule" || !reflect.DeepEqual(doc.DNS.Filter, want) {
			t.Fatal(mode, doc)
		}
	}
}

func TestMRSInheritanceIsolationPanelAndCustomMode(t *testing.T) {
	ctx := context.Background()
	d := fixture(t)
	execSQL(t, d, "UPDATE users SET mrs_token='mrs1' WHERE sub_token='sub1'")
	execSQL(t, d, "INSERT INTO users(uid,username,sub_token,mrs_token,proxy_uuid,hy2_password,tier) VALUES('user-b','Bob','sub2','mrs2','uuid2','pw2','gold')")
	for k, v := range map[string]string{"sub_domain": "sub.example", "panel_domain": "panel.example", "mrs_domain": "mrs.example", "panel_node_filter": "Japan"} {
		execSQL(t, d, "UPDATE system_settings SET value=? WHERE key=?", v, k)
	}
	override := service.UserMRSOverride{
		ProxyProviders: []service.MRSProxyProvider{{Name: "jf", Enabled: true, URL: "https://private.example/secret", Proxy: "DIRECT"}},
		CustomProxies:  []service.MRSCustomProxy{{Name: "EasyTier", Enabled: true, YAML: "type: direct\ninterface-name: private-interface"}},
		ExtraGroups:    []service.MRSProxyGroup{{Name: "Private", Enabled: true, Type: "select", Use: []string{"jf"}, Proxies: []string{"EasyTier"}}},
		ExtraRules:     []service.MRSRuleItem{{Enabled: true, Rule: "DOMAIN,private.example,Private"}},
		DisabledGroups: []string{"香港"}, DisabledRules: []string{"RULE-SET,cn_domain,DIRECT"},
		ExtraRuleProviders: []service.MRSRuleProvider{{Name: "private_rules", Enabled: true, URL: "https://private.example/list.mrs", Behavior: "domain", Format: "mrs"}},
		ExtraFakeIPFilter:  []string{"DOMAIN,private.example,real-ip"}, ExtraNameserverPolicy: []service.MRSDnsPolicy{{Key: "private.example", Servers: []string{"192.0.2.1"}}},
		ExtraHosts: []service.MRSHostEntry{{Domain: "private.example", Value: "192.0.2.7"}},
	}
	save := func(mode string) {
		data, err := json.Marshal(override)
		if err != nil {
			t.Fatal(err)
		}
		execSQL(t, d, "INSERT OR REPLACE INTO user_mrs_configs(user_id,node_prefix,mode,config_json) VALUES(1,'ALICE',?,?)", mode, string(data))
	}
	save("inherit")
	type group struct {
		Name, Type, Filter string
		Hidden             bool
		Use                []string
		Proxies            []string
	}
	type doc struct {
		Providers map[string]struct {
			URL, Proxy string
			Override   map[string]string
		} `yaml:"proxy-providers"`
		Groups []group `yaml:"proxy-groups"`
		Rules  []string
		DNS    struct {
			Filter []string `yaml:"fake-ip-filter"`
		}
	}
	read := func(token, total string) (doc, string) {
		t.Helper()
		result, err := service.MRSFor(ctx, d, token, 12345)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(result.Headers.Get("Subscription-Userinfo"), "total="+total+";") {
			t.Fatal(result.Headers)
		}
		var x doc
		if err = yaml.Unmarshal(result.YAML, &x); err != nil {
			t.Fatal(err)
		}
		return x, string(result.YAML)
	}
	a, raw := read("mrs1", "200")
	b, public := read("mrs2", "109951162777600")
	for _, secret := range []string{"EasyTier", "private.example", "private-interface", "private_rules", "192.0.2.7", "jf", "sub1", "ALICE"} {
		if !strings.Contains(raw, secret) || strings.Contains(public, secret) {
			t.Fatalf("private field %q isolation failed", secret)
		}
	}
	if b.Providers["singplane_nodes"].URL != "https://sub.example/sub/sub2" || a.Providers["singplane_nodes"].URL != "https://sub.example/sub/sub1" || a.Providers["singplane_nodes"].Proxy != "DIRECT" || a.Providers["singplane_nodes"].Override["additional-prefix"] != "ALICE" {
		t.Fatal(a.Providers, b.Providers)
	}
	if !reflect.DeepEqual(a.Rules[:3], []string{"DOMAIN,panel.example,SingPlane 面板专线", "DOMAIN,sub.example,DIRECT", "DOMAIN,private.example,Private"}) || slices.Contains(a.Rules, "RULE-SET,cn_domain,DIRECT") || !reflect.DeepEqual(a.DNS.Filter[:2], []string{"DOMAIN,panel.example,fake-ip", "DOMAIN,private.example,real-ip"}) {
		t.Fatal(a.Rules, a.DNS)
	}
	panel := a.Groups[len(a.Groups)-1]
	if panel.Name != "SingPlane 面板专线" || !panel.Hidden || panel.Type != "fallback" || panel.Filter != "Japan" || !reflect.DeepEqual(panel.Use, []string{"singplane_nodes"}) {
		t.Fatal(panel)
	}
	for _, g := range a.Groups {
		if g.Name == "香港" || slices.Contains(g.Proxies, "香港") {
			t.Fatal("disabled group", g)
		}
	}
	override.CustomConfig = &service.MRSConfig{BuiltinProvider: service.MRSBuiltinProvider{Name: "personal", Enabled: true, Proxy: "BAD"}, Rules: []service.MRSRuleItem{{Enabled: true, Rule: "MATCH,DIRECT"}}}
	save("custom")
	a, raw = read("mrs1", "200")
	if len(a.Providers) != 1 || a.Providers["personal"].URL != "https://sub.example/sub/sub1" || a.Providers["personal"].Proxy != "DIRECT" || strings.Contains(raw, "private-interface") {
		t.Fatal(a.Providers)
	}
	execSQL(t, d, "UPDATE user_mrs_configs SET enabled=0 WHERE user_id=1")
	if _, err := service.MRSFor(ctx, d, "mrs1", 12345); !errors.Is(err, service.ErrSubscription) {
		t.Fatal(err)
	}
	execSQL(t, d, "UPDATE users SET expire_at=12345 WHERE id=2")
	if _, err := service.MRSFor(ctx, d, "mrs2", 12345); !errors.Is(err, service.ErrSubscription) {
		t.Fatal(err)
	}
}

func TestMRSImportListenerRestrictions(t *testing.T) {
	if service.DefaultGlobalMRSConfig().Basic.AllowLAN {
		t.Fatal("LAN enabled by default")
	}
	for _, field := range []string{"authentication: []", "lan-allowed-ips: null", "lan-disallowed-ips: []", "<<: {bind-address: 127.0.0.1}", "bind-address: null", "<<: {authentication: [test]}"} {
		cfg, warnings, err := service.ParseMRSYAML("allow-lan: true\n" + field)
		if err != nil || cfg.Basic.AllowLAN || !slices.Contains(warnings, "allow-lan disabled on import because listener authentication/IP restrictions are not represented") {
			t.Fatal(field, warnings, err)
		}
	}
	for _, field := range []string{"", "bind-address: '*'", "bind-address: ''"} {
		cfg, _, err := service.ParseMRSYAML("allow-lan: true\n" + field)
		if err != nil || !cfg.Basic.AllowLAN {
			t.Fatal("explicit unrestricted LAN flag lost", field, err)
		}
	}
}

func TestMRSPreviewSecretsAndPanelIsolation(t *testing.T) {
	d := fixture(t)
	panel, filter := "panel.test", "no-such-node"
	cfg := service.DefaultGlobalMRSConfig()
	cfg.ProxyProviders = []service.MRSProxyProvider{{Name: "airport", Enabled: true, URL: "https://external.test/path-secret?key=query-secret", HealthCheckURL: "https://external.test/ping?health-secret"}}
	cfg.RuleProviders = []service.MRSRuleProvider{{Name: "rules", Enabled: true, URL: "https://rule-login@rules.test/path?rule-secret"}}
	cfg.BuiltinProvider.HealthCheckURL = "https://health-login@health.test/?singplane-secret"
	keys := []string{"password", "obfs-password", "uuid", "private-key", "psk", "token", "auth", "Authorization", "Cookie", "Proxy-Authorization", "X-Api-Key"}
	lines := []string{"type: direct", "nested:", "  - headers:"}
	for _, k := range keys {
		lines = append(lines, "      "+k+": secret-"+k+"-value")
	}
	cfg.CustomProxies = []service.MRSCustomProxy{{Name: "external", Enabled: true, YAML: strings.Join(lines, "\n")}}
	req := service.MRSPreviewRequest{GlobalConfig: &cfg, UserID: 1, PanelDomain: &panel, PanelNodeFilter: &filter}
	preview := func() string {
		t.Helper()
		p, err := service.RenderMRSPreview(context.Background(), d, req)
		if err != nil {
			t.Fatal(err)
		}
		return p.YAML
	}
	masked := preview()
	reveal := false
	req.RedactToken = &reveal
	raw := preview()
	secrets := []string{"path-secret", "query-secret", "rule-login", "rule-secret", "health-secret", "health-login", "singplane-secret"}
	for _, k := range keys {
		secrets = append(secrets, "secret-"+k+"-value")
	}
	for _, secret := range secrets {
		if strings.Contains(masked, secret) || !strings.Contains(raw, secret) {
			t.Fatal("preview redaction failed", secret)
		}
	}
	if strings.Count(masked, "<REDACTED>") != 4+len(keys) {
		t.Fatal("incorrect placeholder count")
	}
	cfg.Rules = append(cfg.Rules, service.MRSRuleItem{Enabled: true, Rule: "DOMAIN,mrs.example.com,DIRECT"})
	if strings.Contains(preview(), "DOMAIN,mrs.example.com,DIRECT") {
		t.Fatal("retired route survived an imported config")
	}
	for _, enabled := range []bool{true, false} {
		cfg.BuiltinProvider.Enabled = enabled
		var doc struct {
			Groups []struct {
				Name         string
				Use, Proxies []string
				IncludeAll   bool `yaml:"include-all"`
			} `yaml:"proxy-groups"`
		}
		if err := yaml.Unmarshal([]byte(preview()), &doc); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, g := range doc.Groups {
			if g.Name != "SingPlane 面板专线" {
				continue
			}
			found = true
			if g.IncludeAll || (enabled && (!slices.Equal(g.Use, []string{cfg.BuiltinProvider.Name}) || len(g.Proxies) != 0)) || (!enabled && (!slices.Equal(g.Proxies, []string{"REJECT"}) || len(g.Use) != 0)) {
				t.Fatal(g)
			}
		}
		if !found {
			t.Fatal("panel group missing")
		}
	}
}

func TestPanelGroupExplicitVisibility(t *testing.T) {
	d := fixture(t)
	execSQL(t, d, `INSERT OR REPLACE INTO system_settings VALUES('panel_domain','panel.example'),('panel_proxy_group','Tunnel'),('panel_group_hidden','true')`)
	config, _, err := service.ParseMRSYAML(`proxy-groups: [{name: Tunnel, type: select, proxies: [DIRECT], hidden: false}]
rules: ['MATCH,DIRECT']`)
	if err != nil {
		t.Fatal(err)
	}
	result, err := service.RenderMRSPreview(t.Context(), d, service.MRSPreviewRequest{GlobalConfig: &config})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Groups []service.MRSProxyGroup `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal([]byte(result.YAML), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Groups) != 1 || doc.Groups[0].Name != "Tunnel" || doc.Groups[0].Hidden == nil || *doc.Groups[0].Hidden {
		t.Fatal(doc.Groups)
	}
}

func TestMRSInheritOrdering(t *testing.T) {
	d := fixture(t)
	global := service.DefaultGlobalMRSConfig()
	global.CustomProxies = []service.MRSCustomProxy{
		{Name: "GlobalA", Enabled: true, YAML: "type: direct"},
		{Name: "GlobalB", Enabled: true, YAML: "type: direct"},
	}
	override := service.EmptyMRSOverride()
	override.CustomProxies = []service.MRSCustomProxy{
		{Name: "PrivateTW", Enabled: true, YAML: "type: direct"},
	}
	override.CustomProxyOrder = []string{"PrivateTW", "StaleMissing", "PrivateTW", "GlobalB"}
	override.ExtraGroups = []service.MRSProxyGroup{
		{Name: "私有家宽", Enabled: true, Type: "select", Proxies: []string{"PrivateTW", "DIRECT"}},
	}
	override.GroupOrder = []string{"私有家宽", "日本", "StaleGroup", "默认", "日本"}
	result, err := service.RenderMRSPreview(t.Context(), d, service.MRSPreviewRequest{
		GlobalConfig: &global,
		UserOverride: &override,
		Mode:         "inherit",
	})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Proxies []struct{ Name string } `yaml:"proxies"`
		Groups  []struct{ Name string } `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal([]byte(result.YAML), &doc); err != nil {
		t.Fatal(err)
	}
	proxyNames := make([]string, 0, len(doc.Proxies))
	for _, p := range doc.Proxies {
		proxyNames = append(proxyNames, p.Name)
	}
	if !slices.Equal(proxyNames, []string{"PrivateTW", "GlobalB", "GlobalA"}) {
		t.Fatalf("unexpected proxy order: %v", proxyNames)
	}
	groupNames := make([]string, 0, len(doc.Groups))
	for _, g := range doc.Groups {
		groupNames = append(groupNames, g.Name)
	}
	if len(groupNames) < 4 || !slices.Equal(groupNames[:3], []string{"私有家宽", "日本", "默认"}) {
		t.Fatalf("unexpected group order prefix: %v", groupNames)
	}
	if !slices.Contains(groupNames[3:], "香港") || !slices.Contains(groupNames[3:], "OpenAI") {
		t.Fatalf("unlisted global groups should be preserved after ordered items: %v", groupNames)
	}
}

func TestMRSInheritDisableProvidersCustomProxiesAndRuleProviders(t *testing.T) {
	d := fixture(t)
	global := service.DefaultGlobalMRSConfig()
	global.ProxyProviders = []service.MRSProxyProvider{
		{Name: "ext_a", Enabled: true, URL: "https://a.example/sub", Interval: 3600, Proxy: "DIRECT"},
		{Name: "ext_b", Enabled: true, URL: "https://b.example/sub", Interval: 3600, Proxy: "DIRECT"},
	}
	global.CustomProxies = []service.MRSCustomProxy{
		{Name: "StaticA", Enabled: true, YAML: "type: direct"},
		{Name: "StaticB", Enabled: true, YAML: "type: direct"},
	}
	global.ProxyGroups = append(global.ProxyGroups, service.MRSProxyGroup{
		Name: "MixGroup", Enabled: true, Type: "select", Use: []string{"ext_a", "ext_b"}, Proxies: []string{"StaticA", "StaticB", "DIRECT"},
	})
	override := service.EmptyMRSOverride()
	override.DisabledProviders = []string{"ext_a"}
	override.DisabledCustomProxies = []string{"StaticA"}
	override.DisabledRuleProviders = []string{"openai"}

	res, err := service.RenderMRSPreview(t.Context(), d, service.MRSPreviewRequest{
		GlobalConfig: &global,
		UserOverride: &override,
		Mode:         "inherit",
	})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Providers     map[string]any `yaml:"proxy-providers"`
		RuleProviders map[string]any `yaml:"rule-providers"`
		Proxies       []struct{ Name string }
		Groups        []struct {
			Name    string
			Use     []string
			Proxies []string
		} `yaml:"proxy-groups"`
		Rules []string
	}
	if err := yaml.Unmarshal([]byte(res.YAML), &doc); err != nil {
		t.Fatal(err)
	}
	if _, ok := doc.Providers["ext_a"]; ok {
		t.Fatal("disabled global external provider ext_a should be omitted")
	}
	if _, ok := doc.Providers["ext_b"]; !ok {
		t.Fatal("enabled global external provider ext_b should remain")
	}
	if _, ok := doc.RuleProviders["openai"]; ok {
		t.Fatal("disabled global rule provider openai should be omitted")
	}
	for _, r := range doc.Rules {
		if strings.HasPrefix(r, "RULE-SET,openai,") {
			t.Fatalf("RULE-SET referencing disabled provider should be omitted: %s", r)
		}
	}
	for _, p := range doc.Proxies {
		if p.Name == "StaticA" {
			t.Fatal("disabled global static proxy StaticA should be omitted")
		}
	}
	for _, g := range doc.Groups {
		if g.Name == "MixGroup" {
			if slices.Contains(g.Use, "ext_a") || !slices.Contains(g.Use, "ext_b") {
				t.Fatalf("unexpected MixGroup use: %v", g.Use)
			}
			if slices.Contains(g.Proxies, "StaticA") || !slices.Contains(g.Proxies, "StaticB") {
				t.Fatalf("unexpected MixGroup proxies: %v", g.Proxies)
			}
		}
	}
}

func TestMRSSecurityHardeningURLsRedactionAndHosts(t *testing.T) {
	d := fixture(t)
	if err := service.ValidateMRSSetting("panel_proxy_group", "DIRECT"); err == nil {
		t.Fatal("expected reserved panel_proxy_group DIRECT to be rejected")
	}
	if err := service.ValidateMRSSetting("panel_proxy_group", "REJECT"); err == nil {
		t.Fatal("expected reserved panel_proxy_group REJECT to be rejected")
	}
	global := service.DefaultGlobalMRSConfig()
	global.Basic.GeoxMMDB = "http://insecure.example/Country.mmdb"
	if _, err := service.RenderMRSPreview(t.Context(), d, service.MRSPreviewRequest{GlobalConfig: &global}); err == nil {
		t.Fatal("expected plaintext http geox_mmdb to be rejected")
	}
	global = service.DefaultGlobalMRSConfig()
	global.ProxyProviders = []service.MRSProxyProvider{
		{Name: "bad", Enabled: true, URL: "https://127.0.0.1/sub", Proxy: "DIRECT"},
	}
	if _, err := service.RenderMRSPreview(t.Context(), d, service.MRSPreviewRequest{GlobalConfig: &global}); err == nil {
		t.Fatal("expected loopback provider URL to be rejected")
	}
	// Verify WireGuard pre-shared-key redaction and panel_domain hosts stripping
	execSQL(t, d, "UPDATE system_settings SET value='panel.example' WHERE key='panel_domain'")
	global = service.DefaultGlobalMRSConfig()
	global.CustomProxies = []service.MRSCustomProxy{
		{Name: "WG", Enabled: true, YAML: "type: wireguard\npre-shared-key: super-secret-psk\nauth-str: hy1-secret"},
	}
	global.DNS.Hosts = []service.MRSHostEntry{
		{Domain: "panel.example", Value: "192.0.2.99"},
		{Domain: "+.example", Value: "192.0.2.88"},
		{Domain: "keep.internal", Value: "192.0.2.10"},
	}
	res, err := service.RenderMRSPreview(t.Context(), d, service.MRSPreviewRequest{GlobalConfig: &global})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.YAML, "super-secret-psk") || strings.Contains(res.YAML, "hy1-secret") {
		t.Fatalf("expected sensitive proxy secrets to be redacted: %s", res.YAML)
	}
	var doc struct {
		Hosts map[string]any `yaml:"hosts"`
	}
	if err := yaml.Unmarshal([]byte(res.YAML), &doc); err != nil {
		t.Fatal(err)
	}
	if _, exists := doc.Hosts["panel.example"]; exists {
		t.Fatal("hosts entry matching panel_domain must be stripped")
	}
	if _, exists := doc.Hosts["+.example"]; exists {
		t.Fatal("wildcard hosts entry matching panel_domain must be stripped")
	}
	if doc.Hosts["keep.internal"] != "192.0.2.10" {
		t.Fatalf("unrelated hosts entry should remain: %v", doc.Hosts)
	}
}

func TestProxyGroupURLAllowsPrivateButBlocksLoopbackAndMetadata(t *testing.T) {
	d := fixture(t)
	for _, goodURL := range []string{
		"http://10.126.126.1/generate_204",
		"http://192.168.1.1:8080/health",
		"https://172.16.0.5/ping",
		"http://[fd00::1]/ok",
	} {
		cfg := service.DefaultGlobalMRSConfig()
		cfg.ProxyGroups = append(cfg.ProxyGroups, service.MRSProxyGroup{
			Name: "PrivateMesh", Type: "url-test", URL: goodURL, Interval: 300, Enabled: true, Proxies: []string{"DIRECT"},
		})
		if _, err := service.RenderMRSPreview(t.Context(), d, service.MRSPreviewRequest{GlobalConfig: &cfg}); err != nil {
			t.Fatalf("expected private probe url %q to be allowed for proxy group, got: %v", goodURL, err)
		}
	}
	for _, badURL := range []string{
		"http://127.0.0.1/health",
		"http://[::1]/health",
		"http://169.254.169.254/latest/meta-data/",
		"http://localhost:8080/",
		"http://metadata.google.internal/",
	} {
		cfg := service.DefaultGlobalMRSConfig()
		cfg.ProxyGroups = append(cfg.ProxyGroups, service.MRSProxyGroup{
			Name: "PrivateMesh", Type: "url-test", URL: badURL, Interval: 300, Enabled: true, Proxies: []string{"DIRECT"},
		})
		if _, err := service.RenderMRSPreview(t.Context(), d, service.MRSPreviewRequest{GlobalConfig: &cfg}); err == nil {
			t.Fatalf("expected loopback/link-local/metadata probe url %q to be rejected", badURL)
		}
	}
	// Providers must still reject private IP targets.
	cfg := service.DefaultGlobalMRSConfig()
	cfg.ProxyProviders = []service.MRSProxyProvider{
		{Name: "lan-sub", URL: "https://10.0.0.2/sub.yaml", Enabled: true},
	}
	if _, err := service.RenderMRSPreview(t.Context(), d, service.MRSPreviewRequest{GlobalConfig: &cfg}); err == nil {
		t.Fatal("expected proxy provider private IP URL to remain rejected")
	}
}

func TestDNSPolicySpecificityKeyOrdering(t *testing.T) {
	d := fixture(t)
	extractPolicyKeys := func(t *testing.T, rawYAML string, field string) []string {
		t.Helper()
		var root yaml.Node
		if err := yaml.Unmarshal([]byte(rawYAML), &root); err != nil {
			t.Fatalf("unmarshal YAML AST: %v", err)
		}
		findKey := func(m *yaml.Node, key string) *yaml.Node {
			for i := 0; i+1 < len(m.Content); i += 2 {
				if m.Content[i].Value == key {
					return m.Content[i+1]
				}
			}
			return nil
		}
		dnsNode := findKey(root.Content[0], "dns")
		if dnsNode == nil {
			t.Fatal("missing dns mapping")
		}
		policyNode := findKey(dnsNode, field)
		if policyNode == nil || policyNode.Kind != yaml.MappingNode {
			t.Fatalf("missing dns.%s mapping", field)
		}
		keys := make([]string, 0, len(policyNode.Content)/2)
		for i := 0; i+1 < len(policyNode.Content); i += 2 {
			keys = append(keys, policyNode.Content[i].Value)
		}
		return keys
	}
	assertOrder := func(t *testing.T, label string, keys []string, want ...string) {
		t.Helper()
		pos := func(target string) int {
			for i, k := range keys {
				if k == target {
					return i
				}
			}
			t.Fatalf("%s: key %q missing from %v", label, target, keys)
			return -1
		}
		for i := 0; i+1 < len(want); i++ {
			if pos(want[i]) >= pos(want[i+1]) {
				t.Fatalf("%s: expected %q before %q in %v", label, want[i], want[i+1], keys)
			}
		}
	}

	// Intentionally supply keys in reverse specificity order (broadest first, exact host last).
	policies := []service.MRSDnsPolicy{
		{Key: "geosite:cn", Servers: []string{"https://223.5.5.5/dns-query"}},
		{Key: "+.example.org", Servers: []string{"https://1.1.1.1/dns-query"}},
		{Key: "+.sub.example.org", Servers: []string{"https://8.8.8.8/dns-query"}},
		{Key: "*.sub.example.org", Servers: []string{"https://8.8.8.8/dns-query"}},
		{Key: "sub.example.com", Servers: []string{"https://223.5.5.5/dns-query"}},
		{Key: "example.com", Servers: []string{"https://223.5.5.5/dns-query"}},
	}

	// 1. MRS preview
	mrsCfg := service.DefaultGlobalMRSConfig()
	mrsCfg.DNS.NameserverPolicy = policies
	mrsPrev, err := service.RenderMRSPreview(t.Context(), d, service.MRSPreviewRequest{GlobalConfig: &mrsCfg})
	if err != nil {
		t.Fatal(err)
	}
	assertOrder(t, "MRS",
		extractPolicyKeys(t, mrsPrev.YAML, "nameserver-policy"),
		"example.com", "sub.example.com", "*.sub.example.org", "+.sub.example.org", "+.example.org", "geosite:cn",
	)

	// 2. Structured standard subscription preview
	subCfg := service.DefaultGlobalSubConfig()
	subCfg.DNS.NameserverPolicy = policies
	subPrev, err := service.RenderSubPreview(t.Context(), d, service.MRSPreviewRequest{GlobalConfig: &subCfg})
	if err != nil {
		t.Fatal(err)
	}
	assertOrder(t, "SubPreview",
		extractPolicyKeys(t, subPrev.YAML, "nameserver-policy"),
		"example.com", "sub.example.com", "*.sub.example.org", "+.sub.example.org", "+.example.org", "geosite:cn",
	)

	// 3. Legacy Clash template subscription (including proxy-server-nameserver-policy)
	legacyTpl := `
mixed-port: 7890
mode: rule
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver:
    - https://1.1.1.1/dns-query
  nameserver-policy:
    'geosite:cn':
      - https://223.5.5.5/dns-query
    '+.example.org':
      - https://1.1.1.1/dns-query
    'sub.example.com':
      - https://223.5.5.5/dns-query
  proxy-server-nameserver-policy:
    'geosite:cn':
      - https://223.5.5.5/dns-query
    '+.example.org':
      - https://1.1.1.1/dns-query
    'sub.example.com':
      - https://223.5.5.5/dns-query
proxy-groups:
  - name: Proxy
    type: select
    proxies: [__ALL_PROXIES__]
rules:
  - MATCH,Proxy
`
	execSQL(t, d, "INSERT OR REPLACE INTO system_settings(key,value) VALUES('clash_template_yaml',?)", legacyTpl)
	legacySub, err := service.SubscriptionFor(t.Context(), d, "sub1", 1000)
	if err != nil {
		t.Fatal(err)
	}
	assertOrder(t, "LegacyTemplate nameserver-policy",
		extractPolicyKeys(t, string(legacySub.YAML), "nameserver-policy"),
		"sub.example.com", "+.example.org", "geosite:cn",
	)
	assertOrder(t, "LegacyTemplate proxy-server-nameserver-policy",
		extractPolicyKeys(t, string(legacySub.YAML), "proxy-server-nameserver-policy"),
		"sub.example.com", "+.example.org", "geosite:cn",
	)
}

func TestMihomoYAMLHumanReadableLayout(t *testing.T) {
	d := fixture(t)
	cfg := service.DefaultGlobalMRSConfig()
	cfg.CustomProxies = []service.MRSCustomProxy{
		{Name: "直连", Enabled: true, YAML: "name: 直连\ntype: direct\nudp: true"},
		{Name: "🇭🇰 香港直连-1", Enabled: true, YAML: "name: 🇭🇰 香港直连-1\ntype: direct\nudp: true"},
	}
	res, err := service.RenderMRSPreview(t.Context(), d, service.MRSPreviewRequest{GlobalConfig: &cfg})
	if err != nil {
		t.Fatal(err)
	}
	var root yaml.Node
	if err := yaml.Unmarshal([]byte(res.YAML), &root); err != nil {
		t.Fatalf("rendered YAML failed to parse: %v\n%s", err, res.YAML)
	}
	m := root.Content[0]
	topKeys := make([]string, 0, len(m.Content)/2)
	findKey := func(node *yaml.Node, key string) *yaml.Node {
		for i := 0; i+1 < len(node.Content); i += 2 {
			if node.Content[i].Value == key {
				return node.Content[i+1]
			}
		}
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		topKeys = append(topKeys, m.Content[i].Value)
	}
	posOf := func(keys []string, target string) int {
		for i, k := range keys {
			if k == target {
				return i
			}
		}
		t.Fatalf("key %q not found in %v", target, keys)
		return -1
	}
	// Verify clean Mihomo top-level section ordering.
	wantOrder := []string{
		"proxy-providers", "proxies", "mixed-port", "geox-url", "ntp",
		"profile", "sniffer", "dns", "proxy-groups", "rules", "rule-providers",
	}
	for i := 0; i+1 < len(wantOrder); i++ {
		if posOf(topKeys, wantOrder[i]) >= posOf(topKeys, wantOrder[i+1]) {
			t.Fatalf("expected %q before %q in top-level keys: %v", wantOrder[i], wantOrder[i+1], topKeys)
		}
	}
	// Verify 2-space indentation (not 4-space).
	if !strings.Contains(res.YAML, "\n  enable: true\n") {
		t.Fatalf("expected 2-space indentation in dns/ntp/profile blocks:\n%s", res.YAML[:min(len(res.YAML), 800)])
	}
	// Verify DNS internal ordering: enable -> ipv6 -> listen -> enhanced-mode -> fake-ip-filter -> default-nameserver -> nameserver.
	dnsNode := findKey(m, "dns")
	dnsKeys := make([]string, 0, len(dnsNode.Content)/2)
	for i := 0; i+1 < len(dnsNode.Content); i += 2 {
		dnsKeys = append(dnsKeys, dnsNode.Content[i].Value)
	}
	wantDNS := []string{"enable", "ipv6", "listen", "enhanced-mode", "fake-ip-filter", "default-nameserver", "nameserver"}
	for i := 0; i+1 < len(wantDNS); i++ {
		if posOf(dnsKeys, wantDNS[i]) >= posOf(dnsKeys, wantDNS[i+1]) {
			t.Fatalf("expected dns.%s before dns.%s in %v", wantDNS[i], wantDNS[i+1], dnsKeys)
		}
	}
	// Verify proxy and proxy-group keys start with name, type.
	proxiesNode := findKey(m, "proxies")
	if p0 := proxiesNode.Content[0]; p0.Content[0].Value != "name" || p0.Content[2].Value != "type" {
		t.Fatalf("expected proxy keys to start with name, type; got %s, %s", p0.Content[0].Value, p0.Content[2].Value)
	}
	groupsNode := findKey(m, "proxy-groups")
	if g0 := groupsNode.Content[0]; g0.Content[0].Value != "name" || g0.Content[2].Value != "type" {
		t.Fatalf("expected proxy-group keys to start with name, type; got %s, %s", g0.Content[0].Value, g0.Content[2].Value)
	}
	// Verify blank line separates consecutive proxy-groups.
	if !strings.Contains(res.YAML, "\n\n  - name: ") {
		t.Fatalf("expected blank line separating proxy-groups")
	}
	// Verify empty hosts mapping is omitted.
	if strings.Contains(res.YAML, "\nhosts: {}\n") {
		t.Fatalf("expected empty hosts mapping to be omitted")
	}
	// Verify raw UTF-8 emoji/flags are preserved (not escaped as \U0001XXXX).
	if !strings.Contains(res.YAML, "🇭🇰 香港直连-1") || strings.Contains(res.YAML, `\U0001`) {
		t.Fatalf("expected raw UTF-8 emoji without \\U0001 escapes:\n%s", res.YAML[:min(len(res.YAML), 800)])
	}
	// Verify round-trip ParseMRSYAML still succeeds cleanly.
	if _, _, err := service.ParseMRSYAML(res.YAML); err != nil {
		t.Fatalf("ParseMRSYAML round-trip failed: %v", err)
	}
}
