package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// ErrMihomoValidation indicates the rendered subscription failed Mihomo kernel (-t) validation.
var ErrMihomoValidation = errors.New("Mihomo 内核校验失败")

// MihomoValidation reports the outcome of running `mihomo -t` on a rendered subscription.
type MihomoValidation struct {
	Enabled bool   `json:"enabled"`
	OK      bool   `json:"ok"`
	Version string `json:"version,omitempty"`
	Error   string `json:"error,omitempty"`
}

const (
	defaultMihomoBinPath     = "/usr/local/bin/mihomo"
	defaultMihomoGeodataDir  = "/var/lib/singfleet/mihomo-geodata"
	mihomoValidationTimeout  = 8 * time.Second
	mihomoVersionTimeout     = 3 * time.Second
	mihomoMaxConcurrentCheck = 4
)

var (
	mihomoCheckSem = make(chan struct{}, mihomoMaxConcurrentCheck)

	mihomoVersionMu    sync.Mutex
	mihomoVersionCache = map[string]string{}

	mihomoLogMsgRe   = regexp.MustCompile(`level=(error|fatal)\s+msg=("(?:[^"\\]|\\.)*"|\S+)`)
	mihomoANSIRe     = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)
	mihomoURLCredRe  = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s@]+)@`)
	mihomoURLQueryRe = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^\s?#]+)\?([^\s#"'` + "`" + `\]]+)`)
)

type mihomoRuntimeConfig struct {
	bin        string
	geodataDir string
	explicit   bool
	disabled   bool
}

func resolveMihomoRuntime() mihomoRuntimeConfig {
	for _, key := range []string{"SINGFLEET_MIHOMO_BIN", "MIHOMO_BIN"} {
		if raw, ok := os.LookupEnv(key); ok {
			v := strings.TrimSpace(raw)
			switch strings.ToLower(v) {
			case "", "off", "0", "false", "disabled", "none":
				return mihomoRuntimeConfig{disabled: true}
			}
			return mihomoRuntimeConfig{
				bin:        v,
				geodataDir: resolveMihomoGeodataDir(v),
				explicit:   true,
			}
		}
	}
	if isExecutableFile(defaultMihomoBinPath) {
		geo := resolveMihomoGeodataDir(defaultMihomoBinPath)
		if geo != "" {
			return mihomoRuntimeConfig{
				bin:        defaultMihomoBinPath,
				geodataDir: geo,
			}
		}
	}
	return mihomoRuntimeConfig{disabled: true}
}

func resolveMihomoGeodataDir(binPath string) string {
	if raw := strings.TrimSpace(os.Getenv("SINGFLEET_MIHOMO_GEODATA_DIR")); raw != "" {
		return raw
	}
	candidates := []string{
		defaultMihomoGeodataDir,
		filepath.Join(filepath.Dir(binPath), "geodata"),
	}
	for _, dir := range candidates {
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			return dir
		}
	}
	return ""
}

func isExecutableFile(path string) bool {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return false
	}
	return info.Mode()&0o111 != 0
}

func cachedMihomoVersion(bin string) string {
	mihomoVersionMu.Lock()
	if v, ok := mihomoVersionCache[bin]; ok {
		mihomoVersionMu.Unlock()
		return v
	}
	mihomoVersionMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), mihomoVersionTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "-v").CombinedOutput()
	ver := ""
	if err == nil {
		first := strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
		for _, tok := range strings.Fields(first) {
			if strings.HasPrefix(tok, "v") && len(tok) > 1 && tok[1] >= '0' && tok[1] <= '9' {
				ver = tok
				break
			}
		}
		if ver == "" {
			ver = first
		}
	}

	mihomoVersionMu.Lock()
	mihomoVersionCache[bin] = ver
	mihomoVersionMu.Unlock()
	return ver
}

// MihomoValidationEnabled reports whether a Mihomo validation binary is configured/available.
func MihomoValidationEnabled() bool {
	return !resolveMihomoRuntime().disabled
}

// ValidateMihomoYAML executes `mihomo -t` in an isolated temporary directory with
// local stub providers and pre-seeded geodata so validation never performs outbound network calls.
func ValidateMihomoYAML(ctx context.Context, rawYAML string) (MihomoValidation, error) {
	cfg := resolveMihomoRuntime()
	if cfg.disabled {
		return MihomoValidation{Enabled: false, OK: true}, nil
	}
	if !isExecutableFile(cfg.bin) {
		msg := fmt.Sprintf("Mihomo 校验内核不可用 (%s)", filepath.Base(cfg.bin))
		return MihomoValidation{Enabled: true, OK: false, Error: msg}, fmt.Errorf("%w: %s", ErrMihomoValidation, msg)
	}

	select {
	case mihomoCheckSem <- struct{}{}:
		defer func() { <-mihomoCheckSem }()
	case <-ctx.Done():
		return MihomoValidation{Enabled: true, OK: false, Error: ctx.Err().Error()}, ctx.Err()
	}

	ver := cachedMihomoVersion(cfg.bin)
	dir, err := os.MkdirTemp("", "singfleet-mihomo-check-*")
	if err != nil {
		return MihomoValidation{Enabled: true, OK: false, Version: ver, Error: "创建校验临时目录失败"}, fmt.Errorf("%w: create temp dir: %v", ErrMihomoValidation, err)
	}
	defer os.RemoveAll(dir)

	linkMihomoGeodata(cfg.geodataDir, dir)

	sanitized, err := prepareMihomoValidationYAML(rawYAML, dir)
	if err != nil {
		msg := sanitizeMihomoError(err.Error(), dir)
		return MihomoValidation{Enabled: true, OK: false, Version: ver, Error: msg}, fmt.Errorf("%w: %s", ErrMihomoValidation, msg)
	}
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, sanitized, 0o600); err != nil {
		return MihomoValidation{Enabled: true, OK: false, Version: ver, Error: "写入校验配置失败"}, fmt.Errorf("%w: write config: %v", ErrMihomoValidation, err)
	}

	runCtx, cancel := context.WithTimeout(ctx, mihomoValidationTimeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, cfg.bin, "-d", dir, "-t", "-f", cfgPath)
	cmd.Env = []string{
		"PATH=/usr/local/bin:/usr/bin:/bin",
		"HOME=" + dir,
	}
	var combined bytes.Buffer
	cmd.Stdout = &combined
	cmd.Stderr = &combined
	runErr := cmd.Run()
	if runErr == nil {
		return MihomoValidation{Enabled: true, OK: true, Version: ver}, nil
	}
	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		msg := "Mihomo 内核校验超时"
		return MihomoValidation{Enabled: true, OK: false, Version: ver, Error: msg}, fmt.Errorf("%w: %s", ErrMihomoValidation, msg)
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return MihomoValidation{Enabled: true, OK: false, Version: ver, Error: ctx.Err().Error()}, ctx.Err()
	}

	msg := extractMihomoError(combined.String(), dir)
	if msg == "" {
		msg = sanitizeMihomoError(runErr.Error(), dir)
	}
	return MihomoValidation{Enabled: true, OK: false, Version: ver, Error: msg}, fmt.Errorf("%w: %s", ErrMihomoValidation, msg)
}

// CheckMihomoYAMLForPreview runs Mihomo validation for preview responses without failing preview rendering.
func CheckMihomoYAMLForPreview(ctx context.Context, rawYAML string) *MihomoValidation {
	res, _ := ValidateMihomoYAML(ctx, rawYAML)
	return &res
}

func linkMihomoGeodata(srcDir, dstDir string) {
	if srcDir == "" {
		return
	}
	// Map both lowercase and canonical Mihomo filenames so Linux case-sensitive lookups always hit local cache.
	aliases := map[string][]string{
		"geosite.dat":  {"geosite.dat", "GeoSite.dat"},
		"GeoSite.dat":  {"geosite.dat", "GeoSite.dat"},
		"geoip.metadb": {"geoip.metadb"},
		"geoip.dat":    {"geoip.dat", "GeoIP.dat"},
		"GeoIP.dat":    {"geoip.dat", "GeoIP.dat"},
		"country.mmdb": {"country.mmdb", "Country.mmdb"},
		"Country.mmdb": {"country.mmdb", "Country.mmdb"},
		"asn.mmdb":     {"asn.mmdb", "ASN.mmdb"},
		"ASN.mmdb":     {"asn.mmdb", "ASN.mmdb"},
	}
	for srcName, dstNames := range aliases {
		src := filepath.Join(srcDir, srcName)
		if info, err := os.Stat(src); err != nil || info.IsDir() {
			continue
		}
		for _, dstName := range dstNames {
			dst := filepath.Join(dstDir, dstName)
			if _, err := os.Lstat(dst); err == nil {
				continue
			}
			_ = os.Symlink(src, dst)
		}
	}
}

func prepareMihomoValidationYAML(rawYAML, dir string) ([]byte, error) {
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(rawYAML), &doc); err != nil {
		return nil, fmt.Errorf("YAML 语法解析失败: %w", err)
	}
	if doc == nil {
		return nil, errors.New("配置内容为空")
	}

	// Prevent Mihomo from making any outbound downloads or binding UI/controller paths during -t.
	doc["geo-auto-update"] = false
	delete(doc, "geox-url")
	delete(doc, "external-ui")
	delete(doc, "external-ui-url")
	delete(doc, "external-controller")
	delete(doc, "external-controller-tls")
	delete(doc, "external-controller-unix")

	if rawPP, ok := doc["proxy-providers"]; ok {
		if ppMap, ok := rawPP.(map[string]any); ok && len(ppMap) > 0 {
			stubProxies := "proxies:\n  - {name: singfleet-validation-stub, type: direct}\n"
			if err := os.WriteFile(filepath.Join(dir, "stub-proxies.yaml"), []byte(stubProxies), 0o600); err != nil {
				return nil, err
			}
			rewritten := make(map[string]any, len(ppMap))
			for name, entry := range ppMap {
				src, ok := entry.(map[string]any)
				if !ok {
					rewritten[name] = entry
					continue
				}
				clone := map[string]any{
					"type": "file",
					"path": "./stub-proxies.yaml",
				}
				if ov, exists := src["override"]; exists {
					clone["override"] = ov
				}
				if flt, exists := src["filter"]; exists {
					clone["filter"] = flt
				}
				if ex, exists := src["exclude-filter"]; exists {
					clone["exclude-filter"] = ex
				}
				rewritten[name] = clone
			}
			doc["proxy-providers"] = rewritten
		}
	}

	if rawRP, ok := doc["rule-providers"]; ok {
		if rpMap, ok := rawRP.(map[string]any); ok && len(rpMap) > 0 {
			stubs := map[string]string{
				"domain":    "payload:\n  - '+.example.invalid'\n",
				"ipcidr":    "payload:\n  - '192.0.2.0/24'\n",
				"classical": "payload:\n  - 'DOMAIN,example.invalid'\n",
			}
			for b, body := range stubs {
				if err := os.WriteFile(filepath.Join(dir, "stub-"+b+".yaml"), []byte(body), 0o600); err != nil {
					return nil, err
				}
			}
			rewritten := make(map[string]any, len(rpMap))
			for name, entry := range rpMap {
				src, ok := entry.(map[string]any)
				if !ok {
					rewritten[name] = entry
					continue
				}
				behavior, _ := src["behavior"].(string)
				stubFile := "./stub-classical.yaml"
				switch strings.ToLower(strings.TrimSpace(behavior)) {
				case "domain":
					stubFile = "./stub-domain.yaml"
				case "ipcidr":
					stubFile = "./stub-ipcidr.yaml"
				}
				clone := map[string]any{
					"type":     "file",
					"behavior": behavior,
					"format":   "yaml",
					"path":     stubFile,
				}
				rewritten[name] = clone
			}
			doc["rule-providers"] = rewritten
		}
	}

	return yaml.Marshal(doc)
}

func extractMihomoError(output, dir string) string {
	clean := mihomoANSIRe.ReplaceAllString(output, "")
	var errs []string
	for _, line := range strings.Split(clean, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if m := mihomoLogMsgRe.FindStringSubmatch(line); len(m) == 3 {
			msg := m[2]
			if unq, err := strconv.Unquote(msg); err == nil {
				msg = unq
			}
			errs = append(errs, msg)
		}
	}
	if len(errs) == 0 {
		for _, line := range strings.Split(clean, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.Contains(line, "level=info") || strings.Contains(line, "test failed") {
				continue
			}
			errs = append(errs, line)
		}
	}
	return sanitizeMihomoError(strings.Join(errs, "; "), dir)
}

func sanitizeMihomoError(msg, dir string) string {
	msg = mihomoANSIRe.ReplaceAllString(msg, "")
	if dir != "" {
		msg = strings.ReplaceAll(msg, filepath.Join(dir, "config.yaml"), "config.yaml")
		msg = strings.ReplaceAll(msg, dir, "<tmp>")
	}
	msg = mihomoURLCredRe.ReplaceAllString(msg, "${1}<REDACTED>@")
	msg = mihomoURLQueryRe.ReplaceAllString(msg, "${1}?<REDACTED>")
	msg = strings.TrimSpace(msg)
	if len(msg) > 600 {
		msg = msg[:600] + "..."
	}
	return msg
}
