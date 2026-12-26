package handler

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"singfleet/server/internal/db"
	"singfleet/server/internal/service"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const upsertSetting = "INSERT INTO system_settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value"

// Both studios expose the same panel settings. Only a changed value invalidates
// a draft in the other studio.
func saveStudioSettings(ctx context.Context, tx *sql.Tx, values map[string]*string) (bool, error) {
	changed := false
	for k, v := range values {
		if v == nil {
			continue
		}
		if err := validateMRSSetting(k, *v); err != nil {
			return false, err
		}
		res, err := tx.ExecContext(ctx, upsertSetting+" WHERE value != excluded.value", k, *v)
		if err != nil {
			return false, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return false, err
		}
		changed = changed || n > 0
	}
	return changed, nil
}

var subAuditRanges = map[string][2]int{
	"sub_leak_window_minutes": {5, 1440},
	"sub_leak_ip_threshold":   {2, 100},
	"sub_leak_req_threshold":  {5, 1000},
	"probe_interval_minutes":  {5, 1440},
	"probe_timeout_secs":      {2, 15},
}

var uiAppearanceKeys = []string{
	"ui_site_name",
	"ui_site_subtitle",
	"ui_theme_accent",
	"ui_site_icon",
}

var uiThemeAccentPresets = map[string]bool{
	"lavender": true, "ocean": true, "emerald": true, "indigo": true,
	"rose": true, "amber": true, "crimson": true, "graphite": true,
}

var uiSiteIconPresets = map[string]bool{
	"layers": true, "globe": true, "shield": true, "cpu": true,
	"sparkles": true, "compass": true, "zap": true, "orbit": true,
}

var uiSiteIconDataPrefixes = []string{
	"data:image/png;base64,",
	"data:image/webp;base64,",
	"data:image/jpeg;base64,",
	"data:image/x-icon;base64,",
}

const (
	maxUISiteIconBytes        = 65536
	maxUIDashboardLayoutBytes = 16384
)

func hasControlRune(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func validHexColor(s string) bool {
	if len(s) != 7 || s[0] != '#' {
		return false
	}
	for i := 1; i < 7; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func validateUISiteIcon(v string) error {
	if v == "" || uiSiteIconPresets[v] {
		return nil
	}
	if len(v) > maxUISiteIconBytes {
		return bad("ui_site_icon must be at most 65536 bytes")
	}
	for _, prefix := range uiSiteIconDataPrefixes {
		if strings.HasPrefix(v, prefix) {
			payload := v[len(prefix):]
			if payload == "" || hasControlRune(payload) {
				return bad("invalid ui_site_icon data URL")
			}
			decoded, err := base64.StdEncoding.DecodeString(payload)
			if err != nil || len(decoded) == 0 {
				return bad("invalid ui_site_icon base64 data")
			}
			return nil
		}
	}
	return bad("invalid ui_site_icon")
}

func validateUIDashboardLayout(v string) error {
	if v == "" {
		return nil
	}
	if len(v) > maxUIDashboardLayoutBytes {
		return bad("ui_dashboard_layout must be at most 16384 bytes")
	}
	raw := []byte(v)
	if !json.Valid(raw) {
		return bad("ui_dashboard_layout must be valid JSON")
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return bad("ui_dashboard_layout must be a JSON object")
	}
	return nil
}

func (a *API) uiAppearance(_ http.ResponseWriter, r *http.Request) (any, error) {
	result := make(map[string]string, len(uiAppearanceKeys))
	for _, k := range uiAppearanceKeys {
		result[k] = db.Defaults[k]
	}
	rows, err := a.db.QueryContext(r.Context(),
		"SELECT key,value FROM system_settings WHERE key IN ('ui_site_name','ui_site_subtitle','ui_theme_accent','ui_site_icon')")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		result[k] = v
	}
	return result, rows.Err()
}

func knownPublicSetting(key string) bool {
	_, auditNumber := subAuditRanges[key]
	_, known := db.Defaults[key]
	_, security := service.SecurityPolicyDefaults[key]
	return !strings.HasPrefix(key, "_") && (known || security || auditNumber || key == "sub_audit_enabled")
}

func validBaseURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Hostname() != "" && (u.Scheme == "https" || (u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1"))) && u.User == nil && !u.ForceQuery && u.RawQuery == "" && u.Fragment == ""
}

func (a *API) getSettings(_ http.ResponseWriter, r *http.Request) (any, error) {
	if query := r.URL.Query(); query.Has("fields") {
		return a.selectedSettings(r, strings.Split(query.Get("fields"), ","))
	}
	settings, err := service.Settings(r.Context(), a.db)
	if err != nil {
		return nil, err
	}
	for key, def := range service.SecurityPolicyDefaults {
		if _, ok := settings[key]; !ok {
			settings[key] = def
		}
	}
	settings["tg_bot_token_configured"] = strconv.FormatBool(settings["tg_bot_token"] != "")
	settings["tg_bot_token"] = ""
	delete(settings, "mrs_global_config")
	delete(settings, "sub_global_config")
	for k := range settings {
		if strings.HasPrefix(k, "_") {
			delete(settings, k)
		}
	}
	delete(settings, "mrs_global_updated_at")
	delete(settings, "sub_global_updated_at")
	settings["legacy_tier_tokens"] = ""
	return settings, nil
}

func (a *API) selectedSettings(r *http.Request, fields []string) (map[string]string, error) {
	result := map[string]string{}
	keys := map[string]bool{}
	var args []any
	for _, field := range fields {
		key := strings.TrimSpace(field)
		switch key {
		case "mrs_global_config", "sub_global_config", "tg_bot_token", "legacy_tier_tokens", "clash_template_yaml":
			continue
		case "tg_bot_token_configured":
			key = "tg_bot_token"
		default:
			if !knownPublicSetting(key) {
				continue
			}
		}
		if !keys[key] {
			keys[key] = true
			args = append(args, key)
			if def, ok := service.SecurityPolicyDefaults[key]; ok {
				result[key] = def
			}
		}
	}
	if len(args) == 0 {
		return result, nil
	}
	marks := strings.TrimSuffix(strings.Repeat("?,", len(args)), ",")
	rows, err := a.db.QueryContext(r.Context(), `SELECT key,CASE WHEN key='tg_bot_token' THEN
		CASE WHEN value='' THEN 'false' ELSE 'true' END ELSE value END FROM system_settings WHERE key IN (`+marks+")", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var key, v string
		if err := rows.Scan(&key, &v); err != nil {
			return nil, err
		}
		if key == "tg_bot_token" {
			key = "tg_bot_token_configured"
		}
		result[key] = v
	}
	return result, rows.Err()
}

func (a *API) putSettings(w http.ResponseWriter, r *http.Request) (any, error) {
	var values map[string]string
	if err := decode(r, &values); err != nil {
		return nil, err
	}
	if template, ok := values["clash_template_yaml"]; ok {
		if _, err := service.ParseClashTemplate(template); err != nil {
			return nil, bad("invalid YAML template: " + err.Error())
		}
	}
	tx, err := a.db.BeginTx(r.Context(), nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	panelChanged := false
	subBaselineChanged := false
	for k, v := range values {
		if !knownPublicSetting(k) {
			return nil, bad("unknown setting: " + k)
		}
		if _, ok := service.SecurityPolicyDefaults[k]; ok {
			if err := service.ValidateSecurityPolicySetting(k, v); err != nil {
				return nil, bad(err.Error())
			}
		}
		if bounds, ok := subAuditRanges[k]; ok {
			n, err := strconv.Atoi(v)
			if err != nil || n < bounds[0] || n > bounds[1] || strconv.Itoa(n) != v {
				return nil, bad(k + " must be an integer between " + strconv.Itoa(bounds[0]) + " and " + strconv.Itoa(bounds[1]))
			}
		}
		switch k {
		case "mrs_global_config", "sub_global_config", "legacy_tier_tokens", "agent_target_version", "agent_sha256_amd64", "agent_sha256_arm64", "singbox_target_version":
			return nil, bad("protected setting: " + k)
		case "panel_domain", "mrs_domain", "sub_domain", "panel_proxy_group", "panel_node_filter":
			if err := validateMRSSetting(k, v); err != nil {
				return nil, err
			}
		case "tg_bot_token":
			if v == "" {
				continue
			}
		case "tg_enabled", "tg_notify_user_quota", "tg_notify_node_quota", "tg_notify_security_ban", "tg_notify_account_sharing", "tg_notify_traffic_spike", "tg_notify_sub_leak", "tg_notify_cert_acme", "tg_notify_egress_proxy", "tg_notify_agent_error", "sub_enable_ipv6", "sub_enable_fakeip", "sub_audit_enabled", "probe_enabled", "panel_group_hidden", "reality_allow_legacy_short_id":
			if v != "true" && v != "false" {
				return nil, bad(k + " must be true or false")
			}
			if k == "reality_allow_legacy_short_id" && v == "false" {
				rows, err := tx.QueryContext(r.Context(), `SELECT DISTINCT n.code, n.agent_version
					FROM endpoints e JOIN nodes n ON n.id=e.physical_node_id
					WHERE e.enabled=1 AND e.protocol='vless' AND e.reality_private_key<>'' AND n.status='active' AND n.retiring_at=0
					ORDER BY n.code`)
				if err != nil {
					return nil, err
				}
				var unupgraded []string
				for rows.Next() {
					var code, agentVersion string
					if err := rows.Scan(&code, &agentVersion); err != nil {
						rows.Close()
						return nil, err
					}
					if !service.AgentSupportsMultiShortID(agentVersion) {
						unupgraded = append(unupgraded, code)
					}
				}
				if err := rows.Close(); err != nil {
					return nil, err
				}
				if err := rows.Err(); err != nil {
					return nil, err
				}
				if len(unupgraded) > 0 {
					return nil, apiError{http.StatusConflict, "cannot disable legacy Reality short_id while active nodes are below Agent v1.2.2: " + strings.Join(unupgraded, ", ")}
				}
			}
		case "singbox_sha256_amd64", "singbox_sha256_arm64":
			if v != "" && !service.ValidSHA256(v) {
				return nil, bad(k + " must be 64 hex characters")
			}
		case "agent_release_base":
			if v != "" && !service.ValidAgentReleaseBase(v) {
				return nil, bad("invalid agent_release_base URL")
			}
		case "singbox_release_base", "sub_base_url", "panel_base_url":
			if !validBaseURL(v) {
				return nil, bad("invalid base URL")
			}
		case "ui_site_name":
			if hasControlRune(v) {
				return nil, bad("ui_site_name must not contain control characters")
			}
			v = strings.TrimSpace(v)
			if utf8.RuneCountInString(v) > 32 {
				return nil, bad("ui_site_name must be at most 32 characters")
			}
		case "ui_site_subtitle":
			if hasControlRune(v) {
				return nil, bad("ui_site_subtitle must not contain control characters")
			}
			v = strings.TrimSpace(v)
			if utf8.RuneCountInString(v) > 40 {
				return nil, bad("ui_site_subtitle must be at most 40 characters")
			}
		case "ui_theme_accent":
			if v != "" && !uiThemeAccentPresets[v] && !validHexColor(v) {
				return nil, bad("invalid ui_theme_accent")
			}
		case "ui_site_icon":
			if err := validateUISiteIcon(v); err != nil {
				return nil, err
			}
		case "ui_dashboard_layout":
			if err := validateUIDashboardLayout(v); err != nil {
				return nil, err
			}
		}
		if strings.HasPrefix(k, "singbox_sha256_") {
			continue
		}
		res, err := tx.ExecContext(r.Context(), upsertSetting+" WHERE value != excluded.value", k, v)
		if err != nil {
			return nil, err
		}
		switch k {
		case "clash_template_yaml", "sub_enable_ipv6", "sub_enable_fakeip":
			n, err := res.RowsAffected()
			if err != nil {
				return nil, err
			}
			subBaselineChanged = subBaselineChanged || n > 0
		case "panel_domain", "panel_proxy_group", "panel_node_filter", "mrs_domain", "sub_domain", "panel_group_hidden":
			n, err := res.RowsAffected()
			if err != nil {
				return nil, err
			}
			panelChanged = panelChanged || n != 0
		}
	}
	if panelChanged {
		if err := service.ValidateMRSPublication(r.Context(), tx, service.MRSPreviewRequest{}); err != nil {
			return nil, previewError(err)
		}
		if _, err := advanceGlobalMRSRevision(r.Context(), tx); err != nil {
			return nil, err
		}
		if err := service.ValidateSubPublication(r.Context(), tx, service.MRSPreviewRequest{}); err != nil {
			return nil, previewError(err)
		}
	}
	if panelChanged || subBaselineChanged {
		if _, err := advanceGlobalSubRevision(r.Context(), tx); err != nil {
			return nil, err
		}
	}
	var version string
	if err := tx.QueryRowContext(r.Context(), "SELECT value FROM system_settings WHERE key='singbox_target_version'").Scan(&version); err != nil {
		return nil, err
	}
	if err := saveManifest(r.Context(), tx, version, values, true); err != nil {
		return nil, err
	}
	return db.Record{"ok": true}, tx.Commit()
}
