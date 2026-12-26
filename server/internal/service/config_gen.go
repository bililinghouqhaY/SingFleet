package service

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"singfleet/server/internal/db"
	"slices"
	"strings"
)

type RelayForward struct {
	ListenAddr string `json:"listen_addr"`
	ListenPort int    `json:"listen_port"`
	Network    string `json:"network"`
	Tag        string `json:"tag"`
	TargetHost string `json:"target_host"`
	TargetPort int    `json:"target_port"`
}

type State struct {
	CoreType        string             `json:"core_type"`
	EgressOutbounds []EgressOutbound   `json:"egress_outbounds,omitempty"`
	Inbounds        []db.Record        `json:"inbounds"`
	LogLevel        string             `json:"log_level"`
	Relays          []RelayForward     `json:"relays,omitempty"`
	SecurityPolicy  NodeSecurityPolicy `json:"security_policy"`
	StatsListen     string             `json:"stats_listen"`
}

// AgentSupportsEgressOutbounds reports whether the node agent understands
// fail-closed third-party SOCKS5/HTTP egress_outbounds (>= 1.3.2).
func AgentSupportsEgressOutbounds(version string) bool {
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
	var nums [3]int
	for i, part := range parts {
		var n int
		if _, err := fmt.Sscanf(part, "%d", &n); err != nil || fmt.Sprintf("%d", n) != part || n < 0 {
			return false
		}
		nums[i] = n
	}
	if nums[0] != 1 {
		return nums[0] > 1
	}
	if nums[1] != 3 {
		return nums[1] > 3
	}
	return nums[2] >= 2
}

const activeEndpoints = ` FROM endpoints e JOIN nodes p ON p.id=e.physical_node_id LEFT JOIN nodes r ON r.id=e.relay_node_id
 WHERE e.enabled=1 AND p.status='active' AND p.retiring_at=0 AND (e.relay_node_id IS NULL OR (r.status='active' AND r.retiring_at=0)) `

func alpn(s string) []string {
	var items []string
	if json.Unmarshal([]byte(s), &items) != nil {
		items = strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })
	}
	if len(items) == 0 {
		return []string{"h3"}
	}
	return items
}

func emptyState(ctx context.Context, q db.Querier) (State, error) {
	state := State{CoreType: "singbox", StatsListen: "127.0.0.1:10085", LogLevel: "warn", Inbounds: []db.Record{}}
	secPol, err := CurrentSecurityPolicy(ctx, q)
	if err != nil {
		return state, err
	}
	state.SecurityPolicy = secPol.NodeSecurityPolicy
	return state, nil
}

// EmptyConfigHash returns the config hash produced for a disabled or retiring node.
func EmptyConfigHash(ctx context.Context, q db.Querier) (string, error) {
	state, err := emptyState(ctx, q)
	if err != nil {
		return "", err
	}
	_, hash, err := hashState(state)
	return hash, err
}

func Config(ctx context.Context, q db.Querier, node, now int64) (State, string, error) {
	state, err := emptyState(ctx, q)
	if err != nil {
		return state, "", err
	}
	var config, status, agentVersion string
	var retiringAt int64
	if err := q.QueryRowContext(ctx, "SELECT base_config_json,status,retiring_at,agent_version FROM nodes WHERE id=?", node).Scan(&config, &status, &retiringAt, &agentVersion); err != nil {
		return state, "", err
	}
	if status != "active" || retiringAt > 0 {
		return hashState(state)
	}
	supportsMultiShortID := AgentSupportsMultiShortID(agentVersion)
	supportsEgressOutbounds := AgentSupportsEgressOutbounds(agentVersion)
	var base struct {
		LogLevel string `json:"log_level"`
		Log      struct {
			Level string `json:"level"`
		} `json:"log"`
	}
	if err := json.Unmarshal([]byte(config), &base); err != nil {
		return state, "", err
	}
	if base.LogLevel != "" {
		state.LogLevel = base.LogLevel
	} else if base.Log.Level != "" {
		state.LogLevel = base.Log.Level
	}
	allowLegacyShortID := true
	var allowLegacyVal string
	if err := q.QueryRowContext(ctx, "SELECT value FROM system_settings WHERE key='reality_allow_legacy_short_id'").Scan(&allowLegacyVal); err == nil {
		allowLegacyShortID = !strings.EqualFold(strings.TrimSpace(allowLegacyVal), "false")
	} else if !errors.Is(err, sql.ErrNoRows) {
		return state, "", err
	}
	endpoints, err := db.Rows(ctx, q, "SELECT e.*"+activeEndpoints+" AND p.id=? ORDER BY e.inbound_tag", node)
	if err != nil {
		return state, "", err
	}
	users, err := db.Rows(ctx, q, `SELECT uid,tier,proxy_uuid,hy2_password,anytls_password,reality_short_id FROM users WHERE status='active' AND (expire_at=0 OR expire_at>?) ORDER BY uid`, now)
	if err != nil {
		return state, "", err
	}
	egressMap := map[int64]EgressOutbound{}
	egressOrder := []int64{}
	attachEgress := func(e db.Record, in db.Record) (skip bool, err error) {
		rawID, ok := e["egress_proxy_id"]
		if !ok || rawID == nil {
			return false, nil
		}
		proxyID, ok := rawID.(int64)
		if !ok || proxyID <= 0 {
			return false, nil
		}
		// Fail-closed: never emit an egress-pinned inbound onto an older agent (<1.3.2)
		// that does not support egress_outbounds and would silently fall back to direct.
		if !supportsEgressOutbounds {
			return true, nil
		}
		out, active, err := LoadEgressOutbound(ctx, q, proxyID)
		if err != nil {
			// Fault-isolate vault decryption failures: keep strict fail-closed on this
			// inbound without aborting config sync or credential revocations for the node.
			log.Printf("config_gen: egress proxy #%d vault error on node %d (forcing fail-closed): %v", proxyID, node, err)
			in["egress_blocked"] = true
			return false, nil
		}
		if !active {
			// Proxy is disabled or missing: keep fail-closed by instructing sing-box to reject.
			in["egress_blocked"] = true
			return false, nil
		}
		if _, exists := egressMap[proxyID]; !exists {
			egressMap[proxyID] = out
			egressOrder = append(egressOrder, proxyID)
		}
		in["egress_tag"] = out.Tag
		return false, nil
	}
	resolveManagedCert := func(e db.Record) (skip bool, err error) {
		rawCertID, ok := e["tls_cert_id"]
		if !ok || rawCertID == nil {
			return false, nil
		}
		certID, ok := rawCertID.(int64)
		if !ok || certID <= 0 {
			return false, nil
		}
		certPEM, keyPEM, active, err := LoadTLSCertificateKeyPair(ctx, q, certID)
		if err != nil {
			// Fault-isolate vault decryption failures so a single broken certificate row
			// does not block sync/revocation for healthy endpoints on the same node.
			log.Printf("config_gen: managed cert #%d vault error on node %d (skipping inbound): %v", certID, node, err)
			return true, nil
		}
		if !active || strings.TrimSpace(certPEM) == "" || strings.TrimSpace(keyPEM) == "" {
			// Certificate is not yet active/issued; skip this inbound rather than breaking sing-box.
			return true, nil
		}
		e["tls_cert_pem"] = certPEM
		e["tls_key_pem"] = keyPEM
		return false, nil
	}
	for _, e := range endpoints {
		skipCert, err := resolveManagedCert(e)
		if err != nil {
			return state, "", err
		}
		if skipCert {
			continue
		}
		if e["protocol"] == "anytls" {
			in, err := BuildAnyTLSInboundRecord(e, users)
			if err != nil {
				return state, "", err
			}
			skipEgress, err := attachEgress(e, in)
			if err != nil {
				return state, "", err
			}
			if skipEgress {
				continue
			}
			if members, _ := in["users"].([]db.Record); len(members) > 0 {
				state.Inbounds = append(state.Inbounds, in)
			}
			continue
		}
		in := db.Record{"protocol": e["protocol"], "tag": e["inbound_tag"], "tag_suffix": e["tag_suffix"], "listen": e["listen_addr"], "listen_port": e["listen_port"], "tls_sni": e["tls_sni"]}
		var keys []string
		if e["protocol"] == "vless" {
			in["flow"] = e["vless_flow"]
			keys = []string{"reality_private_key", "reality_short_id", "reality_handshake_server", "reality_handshake_port"}
			if rawHandshake, _ := e["reality_handshake_server"].(string); strings.TrimSpace(rawHandshake) != "" {
				if _, err := NormalizeRealityHandshakeServer(rawHandshake); err != nil {
					return state, "", err
				}
			}
			if cert, _ := e["tls_cert_pem"].(string); cert != "" {
				in["tls_cert_pem"] = cert
			}
			if key, _ := e["tls_key_pem"].(string); key != "" {
				in["tls_key_pem"] = key
			}
		} else {
			in["tls_alpn"] = alpn(e["tls_alpn"].(string))
			keys = []string{"tls_cert_pem", "tls_key_pem", "hy2_obfs", "hy2_obfs_password", "hy2_up_mbps", "hy2_down_mbps"}
		}
		for _, k := range keys {
			in[k] = e[k]
		}
		isReality := e["protocol"] == "vless" && e["reality_private_key"] != ""
		members := []db.Record{}
		shortIDs := []string{}
		seenShortIDs := map[string]bool{}
		for _, u := range users {
			if e["allow_"+u["tier"].(string)] != int64(1) {
				continue
			}
			m := db.Record{"uid": u["uid"]}
			if e["protocol"] == "vless" {
				m["uuid"] = u["proxy_uuid"]
				if isReality && supportsMultiShortID {
					rawSID, _ := u["reality_short_id"].(string)
					if sid := strings.ToLower(strings.TrimSpace(rawSID)); db.ValidRealityShortID(sid) && !seenShortIDs[sid] {
						shortIDs = append(shortIDs, sid)
						seenShortIDs[sid] = true
					}
				}
			} else {
				m["password"] = u["hy2_password"]
			}
			members = append(members, m)
		}
		if len(members) > 0 {
			skipEgress, err := attachEgress(e, in)
			if err != nil {
				return state, "", err
			}
			if skipEgress {
				continue
			}
			if isReality && supportsMultiShortID {
				rawLegacy, _ := e["reality_short_id"].(string)
				legacy := strings.ToLower(strings.TrimSpace(rawLegacy))
				if allowLegacyShortID && db.ValidRealityShortID(legacy) && !seenShortIDs[legacy] {
					shortIDs = append(shortIDs, legacy)
					seenShortIDs[legacy] = true
				}
				if len(shortIDs) == 0 && db.ValidRealityShortID(legacy) {
					shortIDs = append(shortIDs, legacy)
				}
				if len(shortIDs) > 0 {
					in["reality_short_ids"] = shortIDs
				}
			}
			in["users"] = members
			state.Inbounds = append(state.Inbounds, in)
		}
	}
	if len(egressOrder) > 0 {
		slices.Sort(egressOrder)
		state.EgressOutbounds = make([]EgressOutbound, 0, len(egressOrder))
		for _, id := range egressOrder {
			state.EgressOutbounds = append(state.EgressOutbounds, egressMap[id])
		}
	}
	relays, err := db.Rows(ctx, q, "SELECT e.*"+activeEndpoints+" AND e.relay_managed=1 AND e.relay_node_id=? ORDER BY e.id", node)
	if err != nil {
		return state, "", err
	}
	for _, e := range relays {
		rawHost := strings.TrimSpace(e["relay_target_host"].(string))
		if rawHost == "" || !slices.ContainsFunc(users, func(u db.Record) bool {
			return e["allow_"+u["tier"].(string)] == int64(1)
		}) {
			continue
		}
		host, err := NormalizeRelayTargetHost(rawHost)
		if err != nil {
			continue
		}
		listenPort := e["relay_listen_port"].(int64)
		if listenPort == 0 {
			listenPort = e["client_port"].(int64)
		}
		targetPort := e["relay_target_port"].(int64)
		if targetPort == 0 {
			targetPort = e["listen_port"].(int64)
		}
		network := "tcp"
		if e["protocol"] == "hysteria2" {
			network = "udp"
		}
		state.Relays = append(state.Relays, RelayForward{
			ListenAddr: "::", ListenPort: int(listenPort), Network: network,
			Tag: fmt.Sprintf("singfleet-relay-%d", e["id"]), TargetHost: host, TargetPort: int(targetPort),
		})
	}
	return hashState(state)
}

func hashState(state State) (State, string, error) {
	encoded, err := json.Marshal(state)
	if err != nil {
		return state, "", err
	}
	h := sha256.Sum256(encoded)
	return state, hex.EncodeToString(h[:]), nil
}
