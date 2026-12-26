package service

import (
	"bufio"
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"

	"singfleet/server/internal/db"
)

const vaultPurposeEgressPass = "egress_proxy_password"

var (
	ErrEgressInput    = errors.New("invalid egress proxy parameters")
	ErrEgressConflict = errors.New("egress proxy conflict")
)

func egressInputErr(msg string) error    { return fmt.Errorf("%w: %s", ErrEgressInput, msg) }
func egressConflictErr(msg string) error { return fmt.Errorf("%w: %s", ErrEgressConflict, msg) }

type EgressProxy struct {
	ID            int64  `json:"id"`
	Name          string `json:"name"`
	Protocol      string `json:"protocol"`
	Server        string `json:"server"`
	Port          int    `json:"port"`
	Username      string `json:"username"`
	HasPassword   bool   `json:"has_password"`
	TLSEnabled    bool   `json:"tls_enabled"`
	TLSSNI        string `json:"tls_sni"`
	Region        string `json:"region"`
	Remark        string `json:"remark"`
	Enabled       bool   `json:"enabled"`
	EndpointCount int    `json:"endpoint_count"`
	CreatedAt     int64  `json:"created_at"`
	UpdatedAt     int64  `json:"updated_at"`
}

type EgressProxyInput struct {
	Name          string `json:"name"`
	Protocol      string `json:"protocol"`
	Server        string `json:"server"`
	Port          int    `json:"port"`
	Username      string `json:"username"`
	Password      string `json:"password"`
	ClearPassword bool   `json:"clear_password"`
	TLSEnabled    bool   `json:"tls_enabled"`
	TLSSNI        string `json:"tls_sni"`
	Region        string `json:"region"`
	Remark        string `json:"remark"`
	Enabled       *bool  `json:"enabled"`
}

type EgressProxyTestResult struct {
	OK        bool   `json:"ok"`
	LatencyMs int64  `json:"latency_ms"`
	Detail    string `json:"detail"`
}

const egressProxySelectSQL = `SELECT p.id, p.name, p.protocol, p.server, p.port,
 p.username, p.password_enc<>'' AS has_password, p.tls_enabled, p.tls_sni,
 p.region, p.remark, p.enabled,
 (SELECT count(*) FROM endpoints e WHERE e.egress_proxy_id=p.id) AS endpoint_count,
 p.created_at, p.updated_at
FROM egress_proxies p`

func scanEgressProxy(row interface{ Scan(...any) error }) (EgressProxy, error) {
	var p EgressProxy
	var hasPass, tlsEnabled, enabled int
	err := row.Scan(
		&p.ID, &p.Name, &p.Protocol, &p.Server, &p.Port,
		&p.Username, &hasPass, &tlsEnabled, &p.TLSSNI,
		&p.Region, &p.Remark, &enabled, &p.EndpointCount,
		&p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		return p, err
	}
	p.HasPassword = hasPass != 0
	p.TLSEnabled = tlsEnabled != 0
	p.Enabled = enabled != 0
	return p, nil
}

func validateEgressProxyInput(in EgressProxyInput) (EgressProxyInput, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 128 || strings.IndexFunc(in.Name, unicode.IsControl) >= 0 {
		return in, egressInputErr("name must be 1..128 non-control characters")
	}
	in.Protocol = strings.ToLower(strings.TrimSpace(in.Protocol))
	if in.Protocol != "socks5" && in.Protocol != "http" {
		return in, egressInputErr("protocol must be socks5 or http")
	}
	normalizedServer, err := NormalizeRelayTargetHost(in.Server)
	if err != nil {
		return in, egressInputErr("invalid proxy server: " + err.Error())
	}
	if ip, err := netip.ParseAddr(normalizedServer); err == nil && isForbiddenProbeAddr(ip) {
		return in, egressInputErr("proxy server IP must be a public routable address")
	}
	in.Server = normalizedServer
	if in.Port < 1 || in.Port > 65535 {
		return in, egressInputErr("port must be between 1 and 65535")
	}
	in.Username = strings.TrimSpace(in.Username)
	if len(in.Username) > 255 || strings.IndexFunc(in.Username, unicode.IsControl) >= 0 {
		return in, egressInputErr("invalid username")
	}
	if len(in.Password) > 255 || strings.IndexFunc(in.Password, unicode.IsControl) >= 0 {
		return in, egressInputErr("invalid password")
	}
	if in.Protocol == "socks5" && in.TLSEnabled {
		return in, egressInputErr("TLS transport is only supported for HTTP egress proxies")
	}
	in.TLSSNI = strings.TrimSpace(in.TLSSNI)
	if in.TLSSNI != "" {
		if !in.TLSEnabled {
			in.TLSSNI = ""
		} else if len(in.TLSSNI) > 253 || strings.IndexFunc(in.TLSSNI, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
			return in, egressInputErr("invalid TLS SNI")
		}
	}
	in.Region = strings.TrimSpace(in.Region)
	if len(in.Region) > 64 || strings.IndexFunc(in.Region, unicode.IsControl) >= 0 {
		return in, egressInputErr("invalid region")
	}
	in.Remark = strings.TrimSpace(in.Remark)
	if len(in.Remark) > 256 || strings.IndexFunc(in.Remark, unicode.IsControl) >= 0 {
		return in, egressInputErr("invalid remark")
	}
	return in, nil
}

func ListEgressProxies(ctx context.Context, q db.Querier) ([]EgressProxy, error) {
	rows, err := q.QueryContext(ctx, egressProxySelectSQL+" ORDER BY p.id DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []EgressProxy{}
	for rows.Next() {
		item, err := scanEgressProxy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func GetEgressProxy(ctx context.Context, q db.Querier, id int64) (EgressProxy, error) {
	return scanEgressProxy(q.QueryRowContext(ctx, egressProxySelectSQL+" WHERE p.id=?", id))
}

func CreateEgressProxy(ctx context.Context, d *sql.DB, in EgressProxyInput) (EgressProxy, error) {
	in, err := validateEgressProxyInput(in)
	if err != nil {
		return EgressProxy{}, err
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return EgressProxy{}, err
	}
	defer tx.Rollback()

	passEnc := ""
	if in.Password != "" {
		passEnc, err = EncryptVaultSecret(ctx, tx, vaultPurposeEgressPass, in.Password)
		if err != nil {
			return EgressProxy{}, err
		}
	}
	enabled := 1
	if in.Enabled != nil && !*in.Enabled {
		enabled = 0
	}
	tlsEnabled := 0
	if in.TLSEnabled {
		tlsEnabled = 1
	}
	var id int64
	err = tx.QueryRowContext(ctx, `INSERT INTO egress_proxies
		(name,protocol,server,port,username,password_enc,tls_enabled,tls_sni,region,remark,enabled)
		VALUES(?,?,?,?,?,?,?,?,?,?,?) RETURNING id`,
		in.Name, in.Protocol, in.Server, in.Port, in.Username, passEnc, tlsEnabled, in.TLSSNI, in.Region, in.Remark, enabled,
	).Scan(&id)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return EgressProxy{}, egressConflictErr("an egress proxy with this name already exists")
		}
		return EgressProxy{}, err
	}
	proxy, err := GetEgressProxy(ctx, tx, id)
	if err != nil {
		return EgressProxy{}, err
	}
	return proxy, tx.Commit()
}

func UpdateEgressProxy(ctx context.Context, d *sql.DB, id int64, in EgressProxyInput) (EgressProxy, error) {
	in, err := validateEgressProxyInput(in)
	if err != nil {
		return EgressProxy{}, err
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return EgressProxy{}, err
	}
	defer tx.Rollback()

	var currentPassEnc string
	var currentEnabled int
	err = tx.QueryRowContext(ctx, "SELECT password_enc, enabled FROM egress_proxies WHERE id=?", id).Scan(&currentPassEnc, &currentEnabled)
	if err != nil {
		return EgressProxy{}, err
	}
	passEnc := currentPassEnc
	if in.ClearPassword {
		passEnc = ""
	} else if in.Password != "" {
		passEnc, err = EncryptVaultSecret(ctx, tx, vaultPurposeEgressPass, in.Password)
		if err != nil {
			return EgressProxy{}, err
		}
	}
	enabled := currentEnabled
	if in.Enabled != nil {
		if *in.Enabled {
			enabled = 1
		} else {
			enabled = 0
		}
	}
	tlsEnabled := 0
	if in.TLSEnabled {
		tlsEnabled = 1
	}
	_, err = tx.ExecContext(ctx, `UPDATE egress_proxies
		SET name=?, protocol=?, server=?, port=?, username=?, password_enc=?,
		    tls_enabled=?, tls_sni=?, region=?, remark=?, enabled=?, updated_at=unixepoch()
		WHERE id=?`,
		in.Name, in.Protocol, in.Server, in.Port, in.Username, passEnc, tlsEnabled, in.TLSSNI, in.Region, in.Remark, enabled, id,
	)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return EgressProxy{}, egressConflictErr("an egress proxy with this name already exists")
		}
		return EgressProxy{}, err
	}
	proxy, err := GetEgressProxy(ctx, tx, id)
	if err != nil {
		return EgressProxy{}, err
	}
	return proxy, tx.Commit()
}

func DeleteEgressProxy(ctx context.Context, d *sql.DB, id int64) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var refs int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM endpoints WHERE egress_proxy_id=?", id).Scan(&refs); err != nil {
		return err
	}
	if refs > 0 {
		return egressConflictErr("egress proxy is still referenced by one or more endpoints")
	}
	res, err := tx.ExecContext(ctx, "DELETE FROM egress_proxies WHERE id=?", id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return sql.ErrNoRows
	}
	return tx.Commit()
}

type EgressOutbound struct {
	Tag        string `json:"tag"`
	Protocol   string `json:"protocol"`
	Server     string `json:"server"`
	ServerPort int    `json:"server_port"`
	Username   string `json:"username,omitempty"`
	Password   string `json:"password,omitempty"`
	TLSEnabled bool   `json:"tls_enabled,omitempty"`
	TLSSNI     string `json:"tls_sni,omitempty"`
}

func LoadEgressOutbound(ctx context.Context, q db.Querier, proxyID int64) (EgressOutbound, bool, error) {
	var out EgressOutbound
	var passEnc string
	var tlsEnabled, enabled int
	err := q.QueryRowContext(ctx, `SELECT protocol, server, port, username, password_enc, tls_enabled, tls_sni, enabled
		FROM egress_proxies WHERE id=?`, proxyID).Scan(
		&out.Protocol, &out.Server, &out.ServerPort, &out.Username, &passEnc, &tlsEnabled, &out.TLSSNI, &enabled,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return out, false, nil
	}
	if err != nil {
		return out, false, err
	}
	if enabled == 0 {
		return out, false, nil
	}
	out.Tag = fmt.Sprintf("singfleet-egress-%d", proxyID)
	out.TLSEnabled = tlsEnabled != 0
	if passEnc != "" {
		pass, err := DecryptVaultSecret(ctx, q, vaultPurposeEgressPass, passEnc)
		if err != nil {
			return out, false, err
		}
		out.Password = pass
	}
	return out, true, nil
}

var forbiddenEgressCIDRs = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("100.100.100.200/32"),
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("fd00:ec2::254/128"),
}

func isForbiddenProbeAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return true
	}
	for _, pfx := range forbiddenEgressCIDRs {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

// TestEgressProxy verifies TCP + SOCKS5/HTTP handshake reachability from the
// control plane with strict anti-SSRF resolved-IP verification and a 5s timeout.
func TestEgressProxy(ctx context.Context, d *sql.DB, id int64) (EgressProxyTestResult, error) {
	var protocol, server, username, passEnc, tlsSNI string
	var port, tlsEnabled int
	err := d.QueryRowContext(ctx, `SELECT protocol, server, port, username, password_enc, tls_enabled, tls_sni
		FROM egress_proxies WHERE id=?`, id).Scan(&protocol, &server, &port, &username, &passEnc, &tlsEnabled, &tlsSNI)
	if err != nil {
		return EgressProxyTestResult{}, err
	}
	password := ""
	if passEnc != "" {
		password, err = DecryptVaultSecret(ctx, d, vaultPurposeEgressPass, passEnc)
		if err != nil {
			return EgressProxyTestResult{}, err
		}
	}

	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	start := time.Now()

	ips, err := net.DefaultResolver.LookupNetIP(probeCtx, "ip", server)
	if err != nil || len(ips) == 0 {
		return EgressProxyTestResult{OK: false, LatencyMs: time.Since(start).Milliseconds(), Detail: "DNS lookup failed"}, nil
	}
	// Strict anti-SSRF: reject if ANY resolved IP falls into a forbidden range.
	for _, candidate := range ips {
		if isForbiddenProbeAddr(candidate) {
			return EgressProxyTestResult{OK: false, LatencyMs: time.Since(start).Milliseconds(), Detail: "resolved IP is blocked by anti-SSRF policy"}, nil
		}
	}
	dialIP := ips[0].Unmap()

	addr := net.JoinHostPort(dialIP.String(), strconv.Itoa(port))
	rawConn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(probeCtx, "tcp", addr)
	if err != nil {
		return EgressProxyTestResult{OK: false, LatencyMs: time.Since(start).Milliseconds(), Detail: "TCP dial failed: " + err.Error()}, nil
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(5 * time.Second))

	if protocol == "socks5" {
		methods := []byte{0x00}
		if username != "" || password != "" {
			methods = []byte{0x02, 0x00}
		}
		greeting := append([]byte{0x05, byte(len(methods))}, methods...)
		if _, err := rawConn.Write(greeting); err != nil {
			return EgressProxyTestResult{OK: false, LatencyMs: time.Since(start).Milliseconds(), Detail: "SOCKS5 greeting failed"}, nil
		}
		var reply [2]byte
		if _, err := io.ReadFull(rawConn, reply[:]); err != nil || reply[0] != 0x05 {
			return EgressProxyTestResult{OK: false, LatencyMs: time.Since(start).Milliseconds(), Detail: "invalid SOCKS5 server response"}, nil
		}
		switch reply[1] {
		case 0x00:
			return EgressProxyTestResult{OK: true, LatencyMs: time.Since(start).Milliseconds(), Detail: "SOCKS5 handshake OK (no-auth)"}, nil
		case 0x02:
			if len(username) > 255 || len(password) > 255 {
				return EgressProxyTestResult{OK: false, LatencyMs: time.Since(start).Milliseconds(), Detail: "SOCKS5 credentials exceed 255 bytes"}, nil
			}
			authReq := make([]byte, 0, 3+len(username)+len(password))
			authReq = append(authReq, 0x01, byte(len(username)))
			authReq = append(authReq, username...)
			authReq = append(authReq, byte(len(password)))
			authReq = append(authReq, password...)
			if _, err := rawConn.Write(authReq); err != nil {
				return EgressProxyTestResult{OK: false, LatencyMs: time.Since(start).Milliseconds(), Detail: "SOCKS5 auth write failed"}, nil
			}
			var authReply [2]byte
			if _, err := io.ReadFull(rawConn, authReply[:]); err != nil || authReply[1] != 0x00 {
				return EgressProxyTestResult{OK: false, LatencyMs: time.Since(start).Milliseconds(), Detail: "SOCKS5 username/password authentication rejected"}, nil
			}
			return EgressProxyTestResult{OK: true, LatencyMs: time.Since(start).Milliseconds(), Detail: "SOCKS5 handshake & auth OK"}, nil
		default:
			return EgressProxyTestResult{OK: false, LatencyMs: time.Since(start).Milliseconds(), Detail: fmt.Sprintf("SOCKS5 rejected auth methods (0x%02x)", reply[1])}, nil
		}
	}

	// HTTP / HTTPS proxy probe
	conn := rawConn
	if tlsEnabled != 0 {
		sni := tlsSNI
		if sni == "" {
			sni = server
		}
		tlsConn := tls.Client(rawConn, &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12})
		if err := tlsConn.HandshakeContext(probeCtx); err != nil {
			return EgressProxyTestResult{OK: false, LatencyMs: time.Since(start).Milliseconds(), Detail: "HTTPS proxy TLS handshake failed: " + err.Error()}, nil
		}
		conn = tlsConn
	}
	var reqBuf strings.Builder
	reqBuf.WriteString("OPTIONS * HTTP/1.1\r\n")
	reqBuf.WriteString("Host: ")
	reqBuf.WriteString(net.JoinHostPort(server, strconv.Itoa(port)))
	reqBuf.WriteString("\r\n")
	if username != "" || password != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
		reqBuf.WriteString("Proxy-Authorization: Basic ")
		reqBuf.WriteString(cred)
		reqBuf.WriteString("\r\n")
	}
	reqBuf.WriteString("Connection: close\r\n\r\n")
	if _, err := io.WriteString(conn, reqBuf.String()); err != nil {
		return EgressProxyTestResult{OK: false, LatencyMs: time.Since(start).Milliseconds(), Detail: "HTTP proxy write failed"}, nil
	}
	// Cap response read at 64 KiB to prevent unbounded header memory allocation.
	resp, err := http.ReadResponse(bufio.NewReader(io.LimitReader(conn, 64<<10)), &http.Request{Method: http.MethodOptions})
	if err != nil {
		return EgressProxyTestResult{OK: false, LatencyMs: time.Since(start).Milliseconds(), Detail: "HTTP proxy response failed: " + err.Error()}, nil
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusProxyAuthRequired || resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return EgressProxyTestResult{OK: false, LatencyMs: time.Since(start).Milliseconds(), Detail: fmt.Sprintf("HTTP proxy authentication/access rejected (HTTP %d)", resp.StatusCode)}, nil
	}
	if resp.StatusCode >= 500 {
		return EgressProxyTestResult{OK: false, LatencyMs: time.Since(start).Milliseconds(), Detail: fmt.Sprintf("HTTP proxy error (HTTP %d)", resp.StatusCode)}, nil
	}
	return EgressProxyTestResult{OK: true, LatencyMs: time.Since(start).Milliseconds(), Detail: fmt.Sprintf("HTTP proxy reachable (HTTP %d)", resp.StatusCode)}, nil
}
