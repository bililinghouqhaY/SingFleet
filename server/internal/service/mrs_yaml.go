package service

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

type providerHealth struct {
	Enable   bool   `yaml:"enable"`
	URL      string `yaml:"url,omitempty"`
	Interval int    `yaml:"interval,omitempty"`
}
type providerOverride struct {
	Prefix string `yaml:"additional-prefix,omitempty"`
}
type yamlProvider struct {
	Type     string           `yaml:"type"`
	URL      string           `yaml:"url"`
	Interval int              `yaml:"interval,omitempty"`
	Proxy    string           `yaml:"proxy,omitempty"`
	Health   providerHealth   `yaml:"health-check"`
	Override providerOverride `yaml:"override,omitempty"`
}
type yamlRuleProvider struct {
	Type            string `yaml:"type"`
	MRSRuleProvider `yaml:",inline"`
}
type yamlDNS struct {
	MRSDnsConfig `yaml:",inline"`
	Policy       map[string]any `yaml:"nameserver-policy,omitempty"`
}
type yamlProfile struct {
	Selected bool `yaml:"store-selected"`
	FakeIP   bool `yaml:"store-fake-ip"`
}
type yamlSniffer struct {
	Enable bool           `yaml:"enable"`
	Skip   []string       `yaml:"skip-domain,omitempty"`
	Sniff  map[string]any `yaml:"sniff,omitempty"`
}
type yamlGeo struct {
	MMDB    string `yaml:"mmdb,omitempty"`
	Geosite string `yaml:"geosite,omitempty"`
}
type yamlNTP struct {
	Enable   bool
	Server   string
	Port     int
	Interval int
}
type yamlMRS struct {
	MRSBasicConfig `yaml:",inline"`
	Mode           string                      `yaml:"mode"`
	Geo            yamlGeo                     `yaml:"geox-url,omitempty"`
	NTP            yamlNTP                     `yaml:"ntp"`
	Profile        yamlProfile                 `yaml:"profile"`
	Sniffer        yamlSniffer                 `yaml:"sniffer"`
	DNS            yamlDNS                     `yaml:"dns"`
	Hosts          map[string]any              `yaml:"hosts,omitempty"`
	Providers      map[string]yamlProvider     `yaml:"proxy-providers"`
	Proxies        []map[string]any            `yaml:"proxies"`
	Groups         []MRSProxyGroup             `yaml:"proxy-groups"`
	Rules          []string                    `yaml:"rules"`
	RuleProviders  map[string]yamlRuleProvider `yaml:"rule-providers"`
}

func serverList(v any) ([]string, bool) {
	switch v := v.(type) {
	case string:
		return []string{v}, true
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	}
	return nil, false
}

func ParseMRSYAML(raw string) (MRSConfig, []string, error) {
	c := emptyMRS()
	warnings := []string{}
	var budget yamlBudget
	root, err := budget.parse(raw)
	if err != nil {
		return c, warnings, err
	}
	if len(root.Content) != 1 || root.Content[0].Kind != yaml.MappingNode {
		return c, warnings, errors.New("expected a Mihomo YAML mapping")
	}
	var w yamlMRS
	w.DNS.MRSDnsConfig = c.DNS
	if err := root.Decode(&w); err != nil {
		return c, warnings, err
	}
	b := w.MRSBasicConfig
	b.GeoxMMDB = w.Geo.MMDB
	b.GeoxGeosite = w.Geo.Geosite
	b.NTPEnable = w.NTP.Enable
	b.NTPServer = w.NTP.Server
	b.NTPPort = w.NTP.Port
	b.NTPInterval = w.NTP.Interval
	b.StoreSelected = w.Profile.Selected
	b.StoreFakeIP = w.Profile.FakeIP
	b.SnifferEnable = w.Sniffer.Enable
	b.SnifferSkipDomains = append([]string{}, w.Sniffer.Skip...)
	c.Basic = b
	c.DNS = w.DNS.MRSDnsConfig
	c.DNS.Hosts = []MRSHostEntry{}
	c.DNS.NameserverPolicy = []MRSDnsPolicy{}
	for _, k := range slices.Sorted(maps.Keys(w.Hosts)) {
		if s, ok := w.Hosts[k].(string); ok {
			c.DNS.Hosts = append(c.DNS.Hosts, MRSHostEntry{k, s})
		} else {
			warnings = append(warnings, "Skipped non-scalar host: "+k)
		}
	}
	for _, k := range slices.Sorted(maps.Keys(w.DNS.Policy)) {
		if s, ok := serverList(w.DNS.Policy[k]); ok {
			c.DNS.NameserverPolicy = append(c.DNS.NameserverPolicy, MRSDnsPolicy{k, s})
		} else {
			warnings = append(warnings, "Skipped unsupported DNS policy: "+k)
		}
	}
	defaults := DefaultGlobalMRSConfig()
	c.BuiltinProvider = defaults.BuiltinProvider
	boundBuiltin := false
	for _, name := range slices.Sorted(maps.Keys(w.Providers)) {
		p := w.Providers[name]
		if strings.HasPrefix(strings.ToLower(name), "singplane") {
			if boundBuiltin {
				warnings = append(warnings, "Additional SingPlane provider omitted: "+name)
				continue
			}
			boundBuiltin = true
			c.BuiltinProvider = MRSBuiltinProvider{true, name, p.Override.Prefix, p.Interval, p.Health.URL, p.Health.Interval, "DIRECT"}
			continue
		}
		if p.Type != "http" || p.URL == "" {
			warnings = append(warnings, "Skipped non-HTTP proxy provider: "+name)
			continue
		}
		c.ProxyProviders = append(c.ProxyProviders, MRSProxyProvider{Name: name, Enabled: true, URL: p.URL, Interval: p.Interval, Proxy: p.Proxy, Prefix: p.Override.Prefix, HealthCheckEnable: p.Health.Enable, HealthCheckURL: p.Health.URL, HealthCheckInterval: p.Health.Interval})
	}
	for _, p := range w.Proxies {
		name, _ := p["name"].(string)
		if name == "" {
			return c, warnings, errors.New("custom proxy has no name")
		}
		y, err := yaml.Marshal(p)
		if err != nil {
			return c, warnings, err
		}
		c.CustomProxies = append(c.CustomProxies, MRSCustomProxy{name, true, string(y)})
	}
	groupCategories := map[string]string{}
	for _, group := range defaults.ProxyGroups {
		groupCategories[group.Name] = group.Category
	}
	for _, g := range w.Groups {
		g.Enabled = true
		g.Category = "custom"
		if category, known := groupCategories[g.Name]; known {
			g.Category = category
		} else if g.Filter != "" {
			g.Category = "region"
		} else if g.Type == "url-test" || len(c.ProxyGroups) == 0 {
			g.Category = "base"
		}
		c.ProxyGroups = append(c.ProxyGroups, g)
	}
	for _, line := range w.Rules {
		category := "custom"
		switch {
		case strings.HasPrefix(line, "MATCH,"):
			category = "fallback"
		case ruleTarget(line) == "DIRECT":
			category = "direct"
		case strings.HasPrefix(ruleTarget(line), "REJECT"):
			category = "reject"
		case strings.EqualFold(ruleTarget(line), "OpenAI"):
			category = "ai"
		case ruleTarget(line) == "YouTube" || ruleTarget(line) == "Netflix":
			category = "media"
		}
		c.Rules = append(c.Rules, MRSRuleItem{true, category, line})
	}
	hasGitHubRule, hasJSDelivrRule := false, false
	for _, name := range slices.Sorted(maps.Keys(w.RuleProviders)) {
		p := w.RuleProviders[name]
		if p.Type != "http" || p.URL == "" {
			warnings = append(warnings, "Skipped non-HTTP rule provider: "+name)
			continue
		}
		if strings.HasPrefix(p.URL, "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/") {
			hasGitHubRule = true
		} else if strings.HasPrefix(p.URL, "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/") {
			hasJSDelivrRule = true
		}
		item := p.MRSRuleProvider
		item.Name = name
		item.Enabled = true
		c.RuleProviders = append(c.RuleProviders, item)
	}
	if hasGitHubRule && !hasJSDelivrRule {
		c.CDNMirror = "github"
	}
	// The editor exposes a subset of Mihomo. Warn on fields that cannot round-trip.
	var represented map[string]any
	var original map[string]any
	data, err := yaml.Marshal(w)
	if err != nil {
		return c, warnings, err
	}
	if err = yaml.Unmarshal(data, &represented); err != nil {
		return c, warnings, err
	}
	if err = root.Decode(&original); err != nil {
		return c, warnings, err
	}
	_, hasAuth := original["authentication"]
	_, hasACL := original["lan-allowed-ips"]
	_, hasDeny := original["lan-disallowed-ips"]
	bind, hasBind := original["bind-address"]
	if c.Basic.AllowLAN && (hasAuth || hasACL || hasDeny || (hasBind && bind != "" && bind != "*")) {
		c.Basic.AllowLAN = false
		warnings = append(warnings, "allow-lan disabled on import because listener authentication/IP restrictions are not represented")
	}
	// YAML merges have already expanded these anchor definitions.
	delete(original, "rule-anchor")
	delete(original, "x-singplane-curated")
	warnings = append(warnings, unrepresented(original, represented, "")...)
	if w.Mode != "" && w.Mode != "rule" {
		warnings = append(warnings, "Imported profiles use rule mode")
	}
	if len(w.Sniffer.Sniff) > 0 {
		warnings = append(warnings, "The editor uses its default sniff protocol settings")
	}
	c.normalizeArrays()
	return c, warnings, nil
}

func unrepresented(original, modeled map[string]any, path string) []string {
	var warnings []string
	for _, k := range slices.Sorted(maps.Keys(original)) {
		next := path + k
		if original[k] == nil {
			continue
		}
		v, exists := modeled[k]
		if !exists {
			warnings = append(warnings, "Unmodeled YAML field omitted: "+next)
			continue
		}
		a, aok := original[k].(map[string]any)
		b, bok := v.(map[string]any)
		if aok && bok {
			warnings = append(warnings, unrepresented(a, b, next+".")...)
		}
		items, list := original[k].([]any)
		modeledItems, _ := v.([]any)
		if list {
			for i := 0; i < min(len(items), len(modeledItems)); i++ {
				a, aok := items[i].(map[string]any)
				b, bok := modeledItems[i].(map[string]any)
				if aok && bok {
					warnings = append(warnings, unrepresented(a, b, fmt.Sprintf("%s[%d].", next, i))...)
				}
			}
		}
	}
	return warnings
}

func ruleTarget(line string) string {
	fields := strings.Split(line, ",")
	i := len(fields) - 1
	if strings.TrimSpace(fields[i]) == "no-resolve" && i > 0 {
		i--
	}
	return strings.TrimSpace(fields[i])
}

var publicMRSPath = regexp.MustCompile(`(?i)^geo/(geosite|geoip)/[a-z0-9_@-][a-z0-9._@!-]*\.mrs$`)

func ruleMirror(raw, mirror string) string {
	const github = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/"
	jsdelivr := strings.TrimSuffix(ruleBase, "geo/")
	var source, target string
	switch mirror {
	case "github":
		source, target = jsdelivr, github
	case "jsdelivr":
		source, target = github, jsdelivr
	default:
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "#") {
		return raw
	}
	path, ok := strings.CutPrefix(raw, source)
	if !ok || !publicMRSPath.MatchString(path) {
		return raw
	}
	return target + path
}

const maxMRSYAMLBytes = 512 << 10

type yamlBudget struct{ raw, nodes, aliases, expandedBytes int }

// Inspect the tree before decoding any mapping. Count expanded references too,
// so a small alias graph cannot make the decoder allocate an oversized value.
func (b *yamlBudget) parse(raw string) (*yaml.Node, error) {
	b.raw += len(raw)
	if b.raw > maxMRSYAMLBytes {
		return nil, errors.New("YAML exceeds 512 KiB")
	}
	decoder := yaml.NewDecoder(strings.NewReader(raw))
	var root yaml.Node
	if err := decoder.Decode(&root); err != nil {
		return nil, err
	}
	if err := b.walk(&root, 0); err != nil {
		return nil, err
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, errors.New("expected one YAML document")
	}
	return &root, nil
}
func (b *yamlBudget) walk(n *yaml.Node, depth int) error {
	b.nodes++
	b.expandedBytes += len(n.Value)
	if b.nodes > 20000 || depth > 24 || b.expandedBytes > maxMRSYAMLBytes {
		return errors.New("YAML structure exceeds resource limits")
	}
	if n.Kind == yaml.AliasNode {
		b.aliases++
		if b.aliases > 64 || n.Alias == nil {
			return errors.New("YAML alias limit exceeded")
		}
		return b.walk(n.Alias, depth+1)
	}
	if n.Kind == yaml.MappingNode {
		if len(n.Content) > 2048 {
			return errors.New("YAML mapping too wide")
		}
		seen := make(map[string]bool, len(n.Content)/2)
		for i := 0; i < len(n.Content); i += 2 {
			key := n.Content[i]
			if key.Kind != yaml.ScalarNode || seen[key.Value] {
				return errors.New("invalid or duplicate YAML mapping key")
			}
			seen[key.Value] = true
		}
	}
	for _, child := range n.Content {
		if err := b.walk(child, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// ParseClashTemplate checks the expanded document budget before decoding mappings.
func ParseClashTemplate(raw string) (map[string]any, error) {
	var budget yamlBudget
	root, err := budget.parse(raw)
	if err != nil {
		return nil, err
	}
	if len(root.Content) != 1 || root.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("expected a subscription template mapping")
	}
	var doc map[string]any
	err = root.Decode(&doc)
	return doc, err
}

func validateClientURL(raw string, allowEmpty, allowHTTP, allowPrivate bool) error {
	if raw == "" {
		if allowEmpty {
			return nil
		}
		return errors.New("requires an HTTPS URL")
	}
	u, err := url.Parse(raw)
	schemeOK := err == nil && (u.Scheme == "https" || (allowHTTP && u.Scheme == "http"))
	if !schemeOK || u.Hostname() == "" {
		if allowHTTP {
			return errors.New("requires an HTTP or HTTPS URL")
		}
		return errors.New("requires an HTTPS URL")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return errors.New("invalid URL port")
		}
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || host == "metadata.google.internal" {
		return errors.New("cannot target localhost or metadata hosts")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
			if allowPrivate {
				return errors.New("cannot target loopback or link-local IP addresses")
			}
			return errors.New("cannot target private, loopback or link-local IP addresses")
		}
		if !allowPrivate && ip.IsPrivate() {
			return errors.New("cannot target private, loopback or link-local IP addresses")
		}
	}
	return nil
}

func validateClientHTTPSURL(raw string, allowEmpty bool) error {
	return validateClientURL(raw, allowEmpty, false, false)
}

func validateClientProbeURL(raw string, allowEmpty bool) error {
	return validateClientURL(raw, allowEmpty, true, false)
}

func validateGroupProbeURL(raw string, allowEmpty bool) error {
	return validateClientURL(raw, allowEmpty, true, true)
}

func validateProviders(proxy []MRSProxyProvider, rules []MRSRuleProvider) error {
	for _, p := range proxy {
		if err := validateClientHTTPSURL(p.URL, false); err != nil {
			return fmt.Errorf("provider %q %w", p.Name, err)
		}
		if err := validateClientProbeURL(p.HealthCheckURL, true); err != nil {
			return fmt.Errorf("provider %q health_check_url %w", p.Name, err)
		}
	}
	for _, p := range rules {
		if err := validateClientHTTPSURL(p.URL, false); err != nil {
			return fmt.Errorf("rule provider %q %w", p.Name, err)
		}
	}
	return nil
}

func validateGroupURLs(groups []MRSProxyGroup) error {
	for _, g := range groups {
		if err := validateGroupProbeURL(g.URL, true); err != nil {
			return fmt.Errorf("proxy group %q url %w", g.Name, err)
		}
	}
	return nil
}

func (r MRSPreviewRequest) validateDrafts() error {
	var budget yamlBudget
	check := func(p []MRSProxyProvider, rules []MRSRuleProvider, custom []MRSCustomProxy, groups []MRSProxyGroup) error {
		if err := validateProviders(p, rules); err != nil {
			return err
		}
		if err := validateGroupURLs(groups); err != nil {
			return err
		}
		for _, proxy := range custom {
			if !proxy.Enabled && proxy.YAML == "" {
				continue
			}
			root, err := budget.parse(proxy.YAML)
			if err != nil {
				return err
			}
			if proxy.Enabled {
				var fields map[string]any
				if err := root.Decode(&fields); err != nil || fields["type"] == nil || proxy.Name == "" {
					return fmt.Errorf("invalid custom proxy %q", proxy.Name)
				}
			}
		}
		return nil
	}
	configs := []*MRSConfig{r.GlobalConfig}
	if o := r.UserOverride; o != nil {
		if err := o.checkLimits(); err != nil {
			return err
		}
		if err := check(o.ProxyProviders, o.ExtraRuleProviders, o.CustomProxies, o.ExtraGroups); err != nil {
			return err
		}
		configs = append(configs, o.CustomConfig)
	}
	if o := r.LayerOverride; o != nil {
		if err := o.checkLimits(); err != nil {
			return err
		}
		if err := check(o.ProxyProviders, o.ExtraRuleProviders, o.CustomProxies, o.ExtraGroups); err != nil {
			return err
		}
	}
	for _, c := range configs {
		if c != nil {
			if err := c.checkLimits(); err != nil {
				return err
			}
			if err := validateClientProbeURL(c.BuiltinProvider.HealthCheckURL, true); err != nil {
				return fmt.Errorf("builtin provider health_check_url %w", err)
			}
			if err := validateClientHTTPSURL(c.Basic.GeoxMMDB, true); err != nil {
				return fmt.Errorf("geox_mmdb %w", err)
			}
			if err := validateClientHTTPSURL(c.Basic.GeoxGeosite, true); err != nil {
				return fmt.Errorf("geox_geosite %w", err)
			}
			if err := check(c.ProxyProviders, c.RuleProviders, c.CustomProxies, c.ProxyGroups); err != nil {
				return err
			}
		}
	}
	return nil
}

func redactProxy(v any) {
	switch value := v.(type) {
	case map[string]any:
		for k, v := range value {
			if sensitiveProxyKey(k) {
				value[k] = "<REDACTED>"
			} else {
				redactProxy(v)
			}
		}
	case []any:
		for _, v := range value {
			redactProxy(v)
		}
	case map[any]any:
		for k, v := range value {
			if name, ok := k.(string); ok && sensitiveProxyKey(name) {
				value[k] = "<REDACTED>"
			} else {
				redactProxy(v)
			}
		}
	}
}
func sensitiveProxyKey(k string) bool {
	switch strings.ToLower(k) {
	case "password", "obfs-password", "uuid", "private-key", "private-key-passphrase",
		"psk", "pre-shared-key", "auth-str", "auth_str", "shadow-tls-password", "restls-password",
		"token", "access-token", "auth", "authorization", "proxy-authorization",
		"x-api-key", "api-key", "secret", "client-secret", "cookie":
		return true
	}
	return false
}

func previewURL(raw string, redact bool) string {
	if redact && raw != "" {
		return "<REDACTED>"
	}
	return raw
}

func redactSensitiveURL(raw string, redact bool) string {
	if !redact || raw == "" {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.RawQuery != "" {
		return "<REDACTED>"
	}
	return raw
}

func redactSensitiveDNS(servers []string, redact bool) []string {
	if !redact || len(servers) == 0 {
		return servers
	}
	out := make([]string, len(servers))
	for i, s := range servers {
		out[i] = redactSensitiveURL(s, true)
	}
	return out
}

func mrsDocument(c MRSConfig, providerURL string, redact bool) (map[string]any, error) {
	if err := validateProviders(c.ProxyProviders, c.RuleProviders); err != nil {
		return nil, err
	}
	if err := validateGroupURLs(c.ProxyGroups); err != nil {
		return nil, err
	}
	if err := validateClientProbeURL(c.BuiltinProvider.HealthCheckURL, true); err != nil {
		return nil, fmt.Errorf("builtin provider health_check_url %w", err)
	}
	if err := validateClientHTTPSURL(c.Basic.GeoxMMDB, true); err != nil {
		return nil, fmt.Errorf("geox_mmdb %w", err)
	}
	if err := validateClientHTTPSURL(c.Basic.GeoxGeosite, true); err != nil {
		return nil, fmt.Errorf("geox_geosite %w", err)
	}
	b := c.Basic
	dnsCfg := c.DNS
	if redact {
		dnsCfg.DefaultNameserver = redactSensitiveDNS(dnsCfg.DefaultNameserver, true)
		dnsCfg.ProxyServerNameserver = redactSensitiveDNS(dnsCfg.ProxyServerNameserver, true)
		dnsCfg.Nameserver = redactSensitiveDNS(dnsCfg.Nameserver, true)
		dnsCfg.DirectNameserver = redactSensitiveDNS(dnsCfg.DirectNameserver, true)
	}
	w := yamlMRS{MRSBasicConfig: b, Mode: "rule", Geo: yamlGeo{redactSensitiveURL(b.GeoxMMDB, redact), redactSensitiveURL(b.GeoxGeosite, redact)}, NTP: yamlNTP{b.NTPEnable, b.NTPServer, b.NTPPort, b.NTPInterval},
		Profile: yamlProfile{b.StoreSelected, b.StoreFakeIP}, Sniffer: yamlSniffer{Enable: b.SnifferEnable, Skip: b.SnifferSkipDomains},
		DNS: yamlDNS{dnsCfg, map[string]any{}}, Hosts: map[string]any{}, Providers: map[string]yamlProvider{}, RuleProviders: map[string]yamlRuleProvider{}}
	if b.SnifferEnable {
		w.Sniffer.Sniff = map[string]any{"HTTP": map[string]any{"ports": []any{80, "8080-8880"}}, "TLS": map[string]any{"ports": []int{443, 8443}}, "QUIC": map[string]any{"ports": []int{443, 8443}}}
	}
	for _, entry := range c.DNS.Hosts {
		w.Hosts[entry.Domain] = entry.Value
	}
	for _, entry := range c.DNS.NameserverPolicy {
		w.DNS.Policy[entry.Key] = redactSensitiveDNS(entry.Servers, redact)
	}
	for _, p := range c.ProxyProviders {
		if p.Enabled {
			if redact {
				p.URL = "<REDACTED>"
			}
			w.Providers[p.Name] = yamlProvider{"http", p.URL, p.Interval, p.Proxy, providerHealth{p.HealthCheckEnable, previewURL(p.HealthCheckURL, redact), p.HealthCheckInterval}, providerOverride{p.Prefix}}
		}
	}
	if p := c.BuiltinProvider; p.Enabled {
		if p.Name == "" {
			return nil, errors.New("missing SingPlane provider name")
		}
		w.Providers[p.Name] = yamlProvider{"http", providerURL, p.Interval, "DIRECT", providerHealth{true, previewURL(p.HealthCheckURL, redact), p.HealthCheckInterval}, providerOverride{p.Prefix}}
	}
	var budget yamlBudget
	for _, p := range c.CustomProxies {
		if !p.Enabled {
			continue
		}
		var proxy map[string]any
		root, err := budget.parse(p.YAML)
		if err != nil {
			return nil, err
		}
		if err := root.Decode(&proxy); err != nil || proxy == nil || proxy["type"] == nil || p.Name == "" {
			return nil, fmt.Errorf("invalid custom proxy %q", p.Name)
		}
		if redact {
			redactProxy(proxy)
		}
		proxy["name"] = p.Name
		w.Proxies = append(w.Proxies, proxy)
	}
	disabled := map[string]bool{}
	for _, p := range c.CustomProxies {
		if !p.Enabled {
			disabled[p.Name] = true
		}
	}
	for _, g := range c.ProxyGroups {
		if !g.Enabled {
			disabled[g.Name] = true
		}
	}
	for _, g := range c.ProxyGroups {
		if !g.Enabled {
			continue
		}
		g.URL = redactSensitiveURL(g.URL, redact)
		members := []string{}
		for _, n := range g.Proxies {
			if !disabled[n] {
				members = append(members, n)
			}
		}
		g.Proxies = members
		uses := []string{}
		for _, n := range g.Use {
			if _, ok := w.Providers[n]; ok {
				uses = append(uses, n)
			}
		}
		g.Use = uses
		if len(g.Proxies) == 0 && len(g.Use) == 0 && !g.IncludeAll {
			g.Proxies = []string{"REJECT"}
		}
		w.Groups = append(w.Groups, g)
	}
	for _, p := range c.RuleProviders {
		if p.Enabled {
			p.URL = previewURL(ruleMirror(p.URL, c.CDNMirror), redact)
			w.RuleProviders[p.Name] = yamlRuleProvider{"http", p}
		}
	}
	for _, r := range c.Rules {
		if !r.Enabled || disabled[ruleTarget(r.Rule)] {
			continue
		}
		parts := strings.SplitN(r.Rule, ",", 3)
		if len(parts) == 3 && parts[0] == "RULE-SET" {
			if _, present := w.RuleProviders[parts[1]]; !present {
				continue
			}
		}
		w.Rules = append(w.Rules, r.Rule)
	}
	var n yaml.Node
	if err := n.Encode(w); err != nil {
		return nil, err
	}
	var generated yamlBudget
	if err := generated.walk(&n, 0); err != nil {
		return nil, err
	}
	var doc map[string]any
	err := n.Decode(&doc)
	return doc, err
}

type dnsPolicyKeyRank struct {
	tier      int // 0 = exact hostname, 1 = domain wildcard, 2 = broad rule/geosite/catch-all
	labels    int // more labels = more specific (descending within tier 1)
	suffixLen int // longer suffix = more specific (descending within tier 1)
	subTier   int // within tier 1: 0 = internal wildcard, 1 = single-level (*.) , 2 = subdomain (.), 3 = root+subdomain (+.)
	lower     string
}

func classifySingleDNSPolicyAtom(raw string) dnsPolicyKeyRank {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || s == "*" || s == "+" || s == "." || s == "+." || s == "*." || s == "**" || strings.Contains(s, ":") {
		return dnsPolicyKeyRank{tier: 2, lower: s}
	}
	// Wildcard domain prefixes: "*." (single-level), "." (subdomain), "+." (domain + subdomains)
	for _, pref := range []struct {
		p       string
		subTier int
	}{
		{"*.", 1},
		{".", 2},
		{"+.", 3},
	} {
		if rest, ok := strings.CutPrefix(s, pref.p); ok {
			rest = strings.TrimSuffix(rest, ".")
			if rest == "" || rest == "*" || rest == "+" {
				return dnsPolicyKeyRank{tier: 2, lower: s}
			}
			return dnsPolicyKeyRank{
				tier:      1,
				labels:    strings.Count(rest, ".") + 1,
				suffixLen: len(rest),
				subTier:   pref.subTier,
				lower:     s,
			}
		}
	}
	if strings.ContainsAny(s, "*+") {
		trimmed := strings.TrimSuffix(s, ".")
		return dnsPolicyKeyRank{
			tier:      1,
			labels:    strings.Count(trimmed, ".") + 1,
			suffixLen: len(trimmed),
			subTier:   0,
			lower:     s,
		}
	}
	trimmed := strings.TrimSuffix(s, ".")
	return dnsPolicyKeyRank{
		tier:      0,
		labels:    strings.Count(trimmed, ".") + 1,
		suffixLen: len(trimmed),
		lower:     s,
	}
}

func classifyDNSPolicyKey(key string) dnsPolicyKeyRank {
	lower := strings.ToLower(strings.TrimSpace(key))
	// Keys containing ":" such as "GEOSITE:cn,apple-cn,microsoft,private" or "rule-set:a,b"
	// are always broad matcher expressions regardless of embedded commas.
	if strings.Contains(lower, ":") {
		return dnsPolicyKeyRank{tier: 2, lower: lower}
	}
	parts := strings.Split(lower, ",")
	rank := classifySingleDNSPolicyAtom(parts[0])
	for _, part := range parts[1:] {
		r := classifySingleDNSPolicyAtom(part)
		if r.tier > rank.tier {
			rank = r
		} else if r.tier == rank.tier && r.tier == 1 {
			if r.labels < rank.labels || (r.labels == rank.labels && r.subTier > rank.subTier) {
				rank = r
			}
		}
	}
	rank.lower = lower
	return rank
}

func compareDNSPolicyKey(a, b string) int {
	ra, rb := classifyDNSPolicyKey(a), classifyDNSPolicyKey(b)
	if c := cmp.Compare(ra.tier, rb.tier); c != 0 {
		return c
	}
	if ra.tier == 1 {
		if c := cmp.Compare(rb.labels, ra.labels); c != 0 {
			return c
		}
		if c := cmp.Compare(rb.suffixLen, ra.suffixLen); c != 0 {
			return c
		}
		if c := cmp.Compare(ra.subTier, rb.subTier); c != 0 {
			return c
		}
	}
	if c := cmp.Compare(ra.lower, rb.lower); c != 0 {
		return c
	}
	return cmp.Compare(a, b)
}

func sortDNSPolicyMappingNode(n *yaml.Node) {
	if n == nil || n.Kind != yaml.MappingNode || len(n.Content) <= 2 {
		return
	}
	type pair struct {
		k, v *yaml.Node
	}
	pairs := make([]pair, 0, len(n.Content)/2)
	for i := 0; i+1 < len(n.Content); i += 2 {
		pairs = append(pairs, pair{k: n.Content[i], v: n.Content[i+1]})
	}
	slices.SortStableFunc(pairs, func(a, b pair) int {
		return compareDNSPolicyKey(a.k.Value, b.k.Value)
	})
	for i, p := range pairs {
		n.Content[2*i] = p.k
		n.Content[2*i+1] = p.v
	}
}

func findMappingValue(m *yaml.Node, key string) *yaml.Node {
	if m == nil {
		return nil
	}
	if m.Kind == yaml.DocumentNode && len(m.Content) > 0 {
		m = m.Content[0]
	}
	if m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func sortMappingByOrder(m *yaml.Node, order []string) {
	if m == nil || m.Kind != yaml.MappingNode || len(m.Content) <= 2 {
		return
	}
	rank := make(map[string]int, len(order))
	for i, k := range order {
		rank[k] = i
	}
	type pair struct {
		k, v *yaml.Node
	}
	pairs := make([]pair, 0, len(m.Content)/2)
	for i := 0; i+1 < len(m.Content); i += 2 {
		pairs = append(pairs, pair{k: m.Content[i], v: m.Content[i+1]})
	}
	slices.SortStableFunc(pairs, func(a, b pair) int {
		ra, oka := rank[a.k.Value]
		rb, okb := rank[b.k.Value]
		if oka && okb {
			return cmp.Compare(ra, rb)
		}
		if oka {
			return -1
		}
		if okb {
			return 1
		}
		return cmp.Compare(a.k.Value, b.k.Value)
	})
	for i, p := range pairs {
		m.Content[2*i] = p.k
		m.Content[2*i+1] = p.v
	}
}

func dropEmptyMappingKeys(m *yaml.Node, keys ...string) {
	if m == nil || m.Kind != yaml.MappingNode {
		return
	}
	drop := make(map[string]bool, len(keys))
	for _, k := range keys {
		drop[k] = true
	}
	out := make([]*yaml.Node, 0, len(m.Content))
	for i := 0; i+1 < len(m.Content); i += 2 {
		k, v := m.Content[i], m.Content[i+1]
		if drop[k.Value] && v.Kind == yaml.MappingNode && len(v.Content) == 0 {
			continue
		}
		out = append(out, k, v)
	}
	m.Content = out
}

func setFlowStyleIfScalarList(seq *yaml.Node, maxItems, maxBytes int) {
	if seq == nil || seq.Kind != yaml.SequenceNode || len(seq.Content) == 0 || len(seq.Content) > maxItems {
		return
	}
	total := 2
	for _, item := range seq.Content {
		if item.Kind != yaml.ScalarNode {
			return
		}
		total += len(item.Value) + 2
		if total > maxBytes {
			return
		}
	}
	seq.Style = yaml.FlowStyle
}

var (
	mihomoTopLevelOrder = []string{
		"proxy-providers",
		"proxies",
		"mixed-port",
		"port",
		"socks-port",
		"allow-lan",
		"bind-address",
		"mode",
		"log-level",
		"ipv6",
		"unified-delay",
		"tcp-concurrent",
		"find-process-mode",
		"keep-alive-interval",
		"global-client-fingerprint",
		"external-controller",
		"secret",
		"geodata-mode",
		"geox-url",
		"ntp",
		"profile",
		"sniffer",
		"dns",
		"hosts",
		"proxy-groups",
		"rules",
		"rule-providers",
	}
	mihomoProxyProviderOrder = []string{
		"type", "url", "interval", "proxy", "health-check", "override",
	}
	mihomoHealthCheckOrder = []string{
		"enable", "url", "interval",
	}
	mihomoProxyOrder = []string{
		"name", "type", "server", "port",
		"uuid", "password", "alterId", "cipher",
		"udp", "tls", "sni", "servername", "alpn",
		"skip-cert-verify", "fingerprint", "client-fingerprint",
		"flow", "network", "ws-opts", "reality-opts",
		"obfs", "obfs-password", "up", "down",
		"ip-version", "bbr-profile",
	}
	mihomoGeoxOrder    = []string{"mmdb", "geosite", "geoip"}
	mihomoNTPOrder     = []string{"enable", "server", "port", "interval", "write-to-system"}
	mihomoProfileOrder = []string{"store-selected", "store-fake-ip"}
	mihomoSnifferOrder = []string{"enable", "sniff", "skip-domain"}
	mihomoSniffProto   = []string{"HTTP", "TLS", "QUIC"}
	mihomoDNSOrder     = []string{
		"enable",
		"ipv6",
		"listen",
		"enhanced-mode",
		"fake-ip-range",
		"fake-ip-range6",
		"fake-ip-filter-mode",
		"fake-ip-filter",
		"default-nameserver",
		"proxy-server-nameserver",
		"proxy-server-nameserver-policy",
		"nameserver-policy",
		"nameserver",
		"direct-nameserver",
	}
	mihomoProxyGroupOrder = []string{
		"name", "type", "hidden",
		"include-all", "include-all-proxies",
		"use", "proxies",
		"exclude-type", "filter", "exclude-filter",
		"url", "expected-status", "timeout", "interval", "tolerance",
	}
	mihomoRuleProviderOrder = []string{
		"type", "behavior", "format", "interval", "url",
	}
	mihomoBlankBeforeTopKey = map[string]bool{
		"proxies":        true,
		"mixed-port":     true,
		"geox-url":       true,
		"ntp":            true,
		"profile":        true,
		"sniffer":        true,
		"dns":            true,
		"hosts":          true,
		"proxy-groups":   true,
		"rules":          true,
		"rule-providers": true,
	}
	mihomoBasicScalarKeys = map[string]bool{
		"mixed-port":                true,
		"port":                      true,
		"socks-port":                true,
		"allow-lan":                 true,
		"bind-address":              true,
		"mode":                      true,
		"log-level":                 true,
		"ipv6":                      true,
		"unified-delay":             true,
		"tcp-concurrent":            true,
		"find-process-mode":         true,
		"keep-alive-interval":       true,
		"global-client-fingerprint": true,
		"external-controller":       true,
		"secret":                    true,
		"geodata-mode":              true,
	}
)

func formatMihomoYAMLNode(root *yaml.Node) {
	if root == nil {
		return
	}
	if root.Kind == yaml.DocumentNode && len(root.Content) > 0 {
		root = root.Content[0]
	}
	if root.Kind != yaml.MappingNode {
		return
	}
	dropEmptyMappingKeys(root, "proxy-providers", "hosts", "rule-providers")
	sortMappingByOrder(root, mihomoTopLevelOrder)

	if pp := findMappingValue(root, "proxy-providers"); pp != nil && pp.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(pp.Content); i += 2 {
			p := pp.Content[i+1]
			sortMappingByOrder(p, mihomoProxyProviderOrder)
			if hc := findMappingValue(p, "health-check"); hc != nil && hc.Kind == yaml.MappingNode {
				sortMappingByOrder(hc, mihomoHealthCheckOrder)
				hc.Style = yaml.FlowStyle
			}
		}
	}
	if proxies := findMappingValue(root, "proxies"); proxies != nil && proxies.Kind == yaml.SequenceNode {
		for _, p := range proxies.Content {
			sortMappingByOrder(p, mihomoProxyOrder)
			setFlowStyleIfScalarList(findMappingValue(p, "alpn"), 8, 64)
		}
	}
	if geox := findMappingValue(root, "geox-url"); geox != nil {
		sortMappingByOrder(geox, mihomoGeoxOrder)
	}
	if ntp := findMappingValue(root, "ntp"); ntp != nil {
		sortMappingByOrder(ntp, mihomoNTPOrder)
	}
	if prof := findMappingValue(root, "profile"); prof != nil {
		sortMappingByOrder(prof, mihomoProfileOrder)
	}
	if sniffer := findMappingValue(root, "sniffer"); sniffer != nil {
		sortMappingByOrder(sniffer, mihomoSnifferOrder)
		if sniff := findMappingValue(sniffer, "sniff"); sniff != nil && sniff.Kind == yaml.MappingNode {
			sortMappingByOrder(sniff, mihomoSniffProto)
			for i := 0; i+1 < len(sniff.Content); i += 2 {
				setFlowStyleIfScalarList(findMappingValue(sniff.Content[i+1], "ports"), 8, 64)
			}
		}
	}
	if dnsNode := findMappingValue(root, "dns"); dnsNode != nil {
		sortMappingByOrder(dnsNode, mihomoDNSOrder)
		sortDNSPolicyMappingNode(findMappingValue(dnsNode, "nameserver-policy"))
		sortDNSPolicyMappingNode(findMappingValue(dnsNode, "proxy-server-nameserver-policy"))
	}
	if groups := findMappingValue(root, "proxy-groups"); groups != nil && groups.Kind == yaml.SequenceNode {
		for _, g := range groups.Content {
			sortMappingByOrder(g, mihomoProxyGroupOrder)
			setFlowStyleIfScalarList(findMappingValue(g, "use"), 8, 72)
			setFlowStyleIfScalarList(findMappingValue(g, "proxies"), 24, 180)
		}
	}
	if rp := findMappingValue(root, "rule-providers"); rp != nil && rp.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(rp.Content); i += 2 {
			sortMappingByOrder(rp.Content[i+1], mihomoRuleProviderOrder)
		}
	}
}

func addReadableSectionSpacing(raw []byte) []byte {
	lines := strings.Split(string(raw), "\n")
	out := make([]string, 0, len(lines)+32)
	section := ""
	inBasicBlock := false
	seenGroupInSection := false
	for i, line := range lines {
		isTopKey := len(line) > 0 && line[0] != ' ' && line[0] != '-' && line[0] != '#'
		if isTopKey {
			key, _, _ := strings.Cut(line, ":")
			key = strings.Trim(key, `"'`)
			isBasic := mihomoBasicScalarKeys[key]
			if i > 0 {
				if mihomoBlankBeforeTopKey[key] || (isBasic && !inBasicBlock) {
					if len(out) > 0 && out[len(out)-1] != "" {
						out = append(out, "")
					}
				}
			}
			section = key
			inBasicBlock = isBasic
			seenGroupInSection = false
		} else if section == "proxy-groups" && strings.HasPrefix(line, "  - ") {
			if seenGroupInSection && len(out) > 0 && out[len(out)-1] != "" {
				out = append(out, "")
			}
			seenGroupInSection = true
		}
		out = append(out, line)
	}
	return []byte(strings.Join(out, "\n"))
}

// unescapeYAMLAstralUnicode restores raw UTF-8 emoji/flags (U+10000..U+10FFFF)
// that gopkg.in/yaml.v3 escapes as \U000XXXXX inside double-quoted strings.
func unescapeYAMLAstralUnicode(s string) string {
	if !strings.Contains(s, `\U000`) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '\\' && i+10 <= len(s) && s[i+1] == 'U' {
			// Skip escaped literal backslashes (odd count before this backslash).
			bs := 0
			for j := i - 1; j >= 0 && s[j] == '\\'; j-- {
				bs++
			}
			if bs%2 == 0 {
				if v, err := strconv.ParseUint(s[i+2:i+10], 16, 32); err == nil {
					r := rune(v)
					if r >= 0x10000 && r <= 0x10FFFF && utf8.ValidRune(r) {
						b.WriteRune(r)
						i += 10
						continue
					}
				}
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// marshalMihomoYAML serializes a Mihomo document in a clean, human-readable SingPlane layout
// (2-space indent, logical section & field ordering, compact inline lists, blank lines between sections
// and proxy-groups, raw UTF-8 emoji, and specificity-first key ordering in dns.*nameserver-policy so
// exact hosts like sub.example.com are always emitted before wildcard suffixes (+.) and broad rules).
func marshalMihomoYAML(doc map[string]any) ([]byte, error) {
	var node yaml.Node
	if err := node.Encode(doc); err != nil {
		return nil, err
	}
	formatMihomoYAMLNode(&node)
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&node); err != nil {
		enc.Close()
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return addReadableSectionSpacing([]byte(unescapeYAMLAstralUnicode(buf.String()))), nil
}
