package service_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"singfleet/server/internal/db"
	"singfleet/server/internal/service"
)

func selfSignedCertPEM(t *testing.T, dnsNames ...string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		DNSNames:     dnsNames,
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
}

func TestVaultEncryptDecryptAndPurposeIsolation(t *testing.T) {
	ctx := context.Background()
	d := fixture(t)

	enc, err := service.EncryptVaultSecret(ctx, d, "purpose_a", "super-secret-value")
	if err != nil || !strings.HasPrefix(enc, "v1:") || strings.Contains(enc, "super-secret-value") {
		t.Fatalf("EncryptVaultSecret = %q, %v", enc, err)
	}
	plain, err := service.DecryptVaultSecret(ctx, d, "purpose_a", enc)
	if err != nil || plain != "super-secret-value" {
		t.Fatalf("DecryptVaultSecret = %q, %v", plain, err)
	}
	if _, err := service.DecryptVaultSecret(ctx, d, "purpose_b", enc); err == nil {
		t.Fatal("expected decryption under wrong AAD purpose to fail")
	}
}

func TestACMEDomainValidationAndConfigEncryption(t *testing.T) {
	ctx := context.Background()
	d := fixture(t)

	valid, err := service.ValidateACMEDomains([]string{"*.EXAMPLE.COM", "edge1.example.com.", "*.example.com"})
	if err != nil || len(valid) != 2 || valid[0] != "*.example.com" || valid[1] != "edge1.example.com" {
		t.Fatalf("ValidateACMEDomains = %v, %v", valid, err)
	}
	for _, bad := range [][]string{
		{},
		{"203.0.113.4"},
		{"*.*.example.com"},
		{"localhost"},
		{"bad domain.com"},
	} {
		if _, err := service.ValidateACMEDomains(bad); !errors.Is(err, service.ErrCertInput) {
			t.Fatalf("expected ErrCertInput for %v, got %v", bad, err)
		}
	}

	email := "ops@example.com"
	token := "cf_live_secret_token_12345"
	badDir := "https://evil.example/directory"
	if _, err := service.SaveACMEConfig(ctx, d, service.ACMEConfigUpdate{DirectoryURL: &badDir}); !errors.Is(err, service.ErrCertInput) {
		t.Fatalf("expected non-LE directory to be rejected, got %v", err)
	}
	cfg, err := service.SaveACMEConfig(ctx, d, service.ACMEConfigUpdate{
		Email:      &email,
		CFAPIToken: &token,
	})
	if err != nil || !cfg.HasCFAPIToken || cfg.Email != email {
		t.Fatalf("SaveACMEConfig = %+v, %v", cfg, err)
	}
	var stored string
	if err := d.QueryRow("SELECT value FROM system_settings WHERE key='_acme_cf_api_token_enc'").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored, token) || !strings.HasPrefix(stored, "v1:") {
		t.Fatalf("CF API token was not encrypted at rest: %q", stored)
	}
}

func TestACMECFDNS01MockIssuanceCleanupAndConfigPush(t *testing.T) {
	ctx := context.Background()
	d := fixture(t)

	// Prepare a mock CA key for signing the ACME CSR.
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "Mock LE R11"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	// Track Cloudflare TXT create & delete calls.
	var cfMu sync.Mutex
	txtRecords := map[string]string{}
	createdCount := 0
	deletedCount := 0
	cfServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer cf-test-token" {
			http.Error(w, `{"success":false,"errors":[{"message":"unauthorized"}]}`, 401)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			if r.URL.Query().Get("name") == "example.com" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true,
					"result":  []map[string]any{{"id": "zone-123", "name": "example.com"}},
				})
			} else {
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []any{}})
			}
		case r.Method == http.MethodPost && r.URL.Path == "/zones/zone-123/dns_records":
			var body struct {
				Type    string `json:"type"`
				Name    string `json:"name"`
				Content string `json:"content"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			cfMu.Lock()
			createdCount++
			txtRecords[body.Name] = body.Content
			cfMu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{"id": "rec-1"}})
		case r.Method == http.MethodDelete && r.URL.Path == "/zones/zone-123/dns_records/rec-1":
			cfMu.Lock()
			deletedCount++
			clear(txtRecords)
			cfMu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{"id": "rec-1"}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer cfServer.Close()

	// Minimal RFC 8555 ACME mock server.
	var issuedCertPEM []byte
	var acmeServer *httptest.Server
	acmeServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "mock-nonce-12345")
		switch r.URL.Path {
		case "/directory":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"newNonce":   acmeServer.URL + "/nonce",
				"newAccount": acmeServer.URL + "/acct",
				"newOrder":   acmeServer.URL + "/order",
			})
		case "/nonce":
			w.WriteHeader(http.StatusOK)
		case "/acct":
			w.Header().Set("Location", acmeServer.URL+"/acct/1")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "valid"})
		case "/order":
			w.Header().Set("Location", acmeServer.URL+"/order/1")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":         "pending",
				"identifiers":    []map[string]string{{"type": "dns", "value": "hy2.example.com"}},
				"authorizations": []string{acmeServer.URL + "/authz/1"},
				"finalize":       acmeServer.URL + "/finalize/1",
			})
		case "/authz/1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":     "pending",
				"identifier": map[string]string{"type": "dns", "value": "hy2.example.com"},
				"challenges": []map[string]any{{
					"type":   "dns-01",
					"url":    acmeServer.URL + "/chal/1",
					"token":  "mock-dns01-token-abcdef",
					"status": "pending",
				}},
			})
		case "/chal/1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"type":   "dns-01",
				"url":    acmeServer.URL + "/chal/1",
				"token":  "mock-dns01-token-abcdef",
				"status": "valid",
			})
		case "/order/1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":      "ready",
				"identifiers": []map[string]string{{"type": "dns", "value": "hy2.example.com"}},
				"finalize":    acmeServer.URL + "/finalize/1",
				"certificate": acmeServer.URL + "/cert/1",
			})
		case "/finalize/1":
			// Extract JWS payload -> CSR DER
			var jws struct{ Payload string }
			_ = json.NewDecoder(r.Body).Decode(&jws)
			rawPayload, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
			var req struct{ CSR string }
			_ = json.Unmarshal(rawPayload, &req)
			csrDER, _ := base64.RawURLEncoding.DecodeString(req.CSR)
			csr, err := x509.ParseCertificateRequest(csrDER)
			if err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			now := time.Now().UTC()
			leafTmpl := &x509.Certificate{
				SerialNumber: big.NewInt(202),
				Subject:      csr.Subject,
				DNSNames:     csr.DNSNames,
				NotBefore:    now.Add(-time.Minute),
				NotAfter:     now.Add(90 * 24 * time.Hour),
				KeyUsage:     x509.KeyUsageDigitalSignature,
				ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, csr.PublicKey, caKey)
			if err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
			var buf bytes.Buffer
			_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
			_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: caDER})
			issuedCertPEM = buf.Bytes()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":      "valid",
				"certificate": acmeServer.URL + "/cert/1",
			})
		case "/cert/1":
			w.Header().Set("Content-Type", "application/pem-certificate-chain")
			_, _ = w.Write(issuedCertPEM)
		default:
			http.NotFound(w, r)
		}
	}))
	defer acmeServer.Close()

	// Configure ACME CF token & create pending ACME cert.
	cfTok := "cf-test-token"
	if _, err := service.SaveACMEConfig(ctx, d, service.ACMEConfigUpdate{CFAPIToken: &cfTok}); err != nil {
		t.Fatal(err)
	}
	cert, err := service.CreateTLSCertificate(ctx, d, service.TLSCertificateInput{
		Name:    "HY2 ACME Cert",
		Source:  "acme_cf",
		Domains: []string{"hy2.example.com"},
	})
	if err != nil || cert.Status != "pending" {
		t.Fatalf("CreateTLSCertificate = %+v, %v", cert, err)
	}

	// Patch mock authz to return valid once challenge is accepted.
	authzAccepted := false
	acmeHandler := acmeServer.Config.Handler
	acmeServer.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/chal/1" && r.Method == http.MethodPost {
			authzAccepted = true
		}
		if r.URL.Path == "/authz/1" && authzAccepted {
			w.Header().Set("Replay-Nonce", "mock-nonce-12345")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":     "valid",
				"identifier": map[string]string{"type": "dns", "value": "hy2.example.com"},
			})
			return
		}
		acmeHandler.ServeHTTP(w, r)
	})

	issuer := &service.ACMEIssuer{
		HTTPClient:        acmeServer.Client(),
		CFAPIBase:         cfServer.URL,
		DirectoryOverride: acmeServer.URL + "/directory",
		PollInterval:      10 * time.Millisecond,
		PropagationWait:   2 * time.Second,
		LookupTXT: func(_ context.Context, name string) ([]string, error) {
			cfMu.Lock()
			defer cfMu.Unlock()
			if val, ok := txtRecords[name]; ok {
				return []string{val}, nil
			}
			return nil, errors.New("not propagated yet")
		},
	}

	issued, err := issuer.Issue(ctx, d, cert.ID)
	if err != nil {
		t.Fatalf("ACMEIssuer.Issue failed: %v", err)
	}
	if issued.Status != "active" || issued.Issuer != "Mock LE R11" || issued.NotAfter <= time.Now().Unix() {
		t.Fatalf("unexpected issued cert: %+v", issued)
	}
	cfMu.Lock()
	if createdCount != 1 || deletedCount != 1 {
		t.Fatalf("expected 1 TXT create and 1 cleanup delete, got create=%d delete=%d", createdCount, deletedCount)
	}
	cfMu.Unlock()

	// Bind the managed certificate to a Hysteria2 endpoint on node 1 and confirm Config() injects PEM.
	execSQL(t, d, `INSERT INTO endpoints(id,name,protocol,physical_node_id,tls_cert_id,inbound_tag,tag_suffix,listen_port,client_host,client_port,tls_sni,allow_gold)
		VALUES(2,'Edge HY2','hysteria2',1,?,'in-hy2','hy2',8443,'hy2.example.com',8443,'hy2.example.com',1)`, issued.ID)
	state, _, err := service.Config(ctx, d, 1, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	foundHY2 := false
	for _, in := range state.Inbounds {
		if in["tag"] == "in-hy2" {
			foundHY2 = true
			if !strings.Contains(in["tls_cert_pem"].(string), "BEGIN CERTIFICATE") || !strings.Contains(in["tls_key_pem"].(string), "BEGIN EC PRIVATE KEY") {
				t.Fatalf("managed ACME cert was not injected into desired_state: %+v", in)
			}
		}
	}
	if !foundHY2 {
		t.Fatal("in-hy2 inbound missing from desired_state")
	}

	// Cannot delete a certificate still referenced by an endpoint.
	if err := service.DeleteTLSCertificate(ctx, d, issued.ID); !errors.Is(err, service.ErrCertConflict) {
		t.Fatalf("expected ErrCertConflict when deleting bound cert, got %v", err)
	}
}

func TestEgressProxyFailClosedConfigGenAndBackupRoundTrip(t *testing.T) {
	ctx := context.Background()
	d := fixture(t)

	// Reject SSRF hosts (IMDS, RFC1918, CGNAT, NAT64) and TLS on SOCKS5.
	for _, badHost := range []string{"169.254.169.254", "10.0.0.5", "192.168.1.10", "100.64.10.2", "64:ff9b::169.254.169.254"} {
		if _, err := service.CreateEgressProxy(ctx, d, service.EgressProxyInput{
			Name: "bad-host", Protocol: "socks5", Server: badHost, Port: 1080,
		}); !errors.Is(err, service.ErrEgressInput) {
			t.Fatalf("expected ErrEgressInput for %s, got %v", badHost, err)
		}
	}
	if _, err := service.CreateEgressProxy(ctx, d, service.EgressProxyInput{
		Name: "bad-socks-tls", Protocol: "socks5", Server: "203.0.113.20", Port: 1080, TLSEnabled: true,
	}); !errors.Is(err, service.ErrEgressInput) {
		t.Fatalf("expected ErrEgressInput for TLS on socks5, got %v", err)
	}

	proxy, err := service.CreateEgressProxy(ctx, d, service.EgressProxyInput{
		Name:     "JP Residential",
		Protocol: "socks5",
		Server:   "203.0.113.20",
		Port:     1080,
		Username: "resuser",
		Password: "res-secret-password",
		Region:   "JP",
	})
	if err != nil || !proxy.HasPassword || !proxy.Enabled {
		t.Fatalf("CreateEgressProxy = %+v, %v", proxy, err)
	}

	// Verify password is encrypted at rest.
	var encPass string
	if err := d.QueryRow("SELECT password_enc FROM egress_proxies WHERE id=?", proxy.ID).Scan(&encPass); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(encPass, "res-secret-password") || !strings.HasPrefix(encPass, "v1:") {
		t.Fatalf("egress proxy password was not encrypted: %q", encPass)
	}

	// Bind endpoint 1 to the egress proxy.
	execSQL(t, d, "UPDATE endpoints SET egress_proxy_id=? WHERE id=1", proxy.ID)

	// 1. Old agent (< 1.3.2) MUST NOT receive the egress-pinned inbound (fail-closed!).
	execSQL(t, d, "UPDATE nodes SET agent_version='1.3.1' WHERE id=1")
	oldState, _, err := service.Config(ctx, d, 1, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	if len(oldState.Inbounds) != 0 || len(oldState.EgressOutbounds) != 0 {
		t.Fatalf("old agent < 1.3.2 should omit egress-pinned inbound fail-closed, got %+v", oldState)
	}

	// 2. Agent >= 1.3.2 receives egress_outbounds and egress_tag.
	execSQL(t, d, "UPDATE nodes SET agent_version='1.3.2' WHERE id=1")
	newState, _, err := service.Config(ctx, d, 1, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	if len(newState.Inbounds) != 1 || newState.Inbounds[0]["egress_tag"] != "singfleet-egress-1" ||
		len(newState.EgressOutbounds) != 1 || newState.EgressOutbounds[0].Password != "res-secret-password" {
		t.Fatalf("unexpected 1.3.2 egress state: %+v", newState)
	}

	// 3. Disabling the proxy keeps inbound pinned with egress_blocked=true (strict fail-closed).
	disabled := false
	if _, err := service.UpdateEgressProxy(ctx, d, proxy.ID, service.EgressProxyInput{
		Name: proxy.Name, Protocol: proxy.Protocol, Server: proxy.Server, Port: proxy.Port,
		Username: proxy.Username, Enabled: &disabled,
	}); err != nil {
		t.Fatal(err)
	}
	blockedState, _, err := service.Config(ctx, d, 1, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	if len(blockedState.Inbounds) != 1 || blockedState.Inbounds[0]["egress_blocked"] != true || len(blockedState.EgressOutbounds) != 0 {
		t.Fatalf("disabled proxy should emit egress_blocked=true fail-closed, got %+v", blockedState)
	}

	// Re-enable + add manual cert, then verify bare-metal encrypted full backup round-trip!
	enabled := true
	if _, err := service.UpdateEgressProxy(ctx, d, proxy.ID, service.EgressProxyInput{
		Name: proxy.Name, Protocol: proxy.Protocol, Server: proxy.Server, Port: proxy.Port,
		Username: proxy.Username, Enabled: &enabled,
	}); err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM := selfSignedCertPEM(t, "manual.example.com")
	manualCert, err := service.CreateTLSCertificate(ctx, d, service.TLSCertificateInput{
		Name: "Manual Wildcard", Source: "manual", CertPEM: certPEM, KeyPEM: keyPEM,
	})
	if err != nil {
		t.Fatal(err)
	}
	execSQL(t, d, `INSERT INTO endpoints(id,name,protocol,physical_node_id,tls_cert_id,inbound_tag,tag_suffix,listen_port,client_host,client_port,tls_sni,allow_gold)
		VALUES(3,'Manual AnyTLS','anytls',1,?,'in-any','any',8443,'manual.example.com',8443,'manual.example.com',1)`, manualCert.ID)

	// Manual cert update with cert_pem only reuses stored encrypted key_pem_enc.
	if _, err := service.UpdateTLSCertificate(ctx, d, manualCert.ID, service.TLSCertificateInput{
		Name: "Manual Wildcard", CertPEM: certPEM,
	}); err != nil {
		t.Fatalf("updating manual cert with stored key failed: %v", err)
	}
	// Self-signed managed manual cert receives SHA-256 fingerprint pinning in subscriptions.
	var subToken string
	if err := d.QueryRow("SELECT sub_token FROM users WHERE id=1").Scan(&subToken); err != nil {
		t.Fatal(err)
	}
	subRes, err := service.SubscriptionFormatted(ctx, d, subToken, "mihomo", time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(subRes.Body), "fingerprint:") {
		t.Fatalf("expected self-signed managed manual cert to emit fingerprint in subscription, got:\n%s", string(subRes.Body))
	}

	// Vault decryption fault isolation: corrupting egress password or cert key must not
	// abort config generation for healthy endpoints on the node (egress stays fail-closed).
	execSQL(t, d, "UPDATE egress_proxies SET password_enc='v1:corrupt' WHERE id=?", proxy.ID)
	execSQL(t, d, "UPDATE tls_certificates SET key_pem_enc='v1:corrupt' WHERE id=?", manualCert.ID)
	faultState, _, err := service.Config(ctx, d, 1, time.Now().Unix())
	if err != nil {
		t.Fatalf("vault corruption should be fault-isolated, got err: %v", err)
	}
	if len(faultState.Inbounds) != 1 || faultState.Inbounds[0]["egress_blocked"] != true {
		t.Fatalf("corrupted egress proxy should force egress_blocked=true and broken cert inbound should be skipped, got %+v", faultState.Inbounds)
	}
	// Restore valid encrypted values before backup round-trip test.
	if _, err := service.UpdateEgressProxy(ctx, d, proxy.ID, service.EgressProxyInput{
		Name: proxy.Name, Protocol: proxy.Protocol, Server: proxy.Server, Port: proxy.Port,
		Username: proxy.Username, Password: "res-secret-password", Enabled: &enabled,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.UpdateTLSCertificate(ctx, d, manualCert.ID, service.TLSCertificateInput{
		Name: "Manual Wildcard", CertPEM: certPEM, KeyPEM: keyPEM,
	}); err != nil {
		t.Fatal(err)
	}

	gz, _, err := service.ExportBackup(ctx, d, 0, "full")
	if err != nil {
		t.Fatal(err)
	}
	enc, err := service.EncryptBackup(gz, "vault-backup-pass")
	if err != nil {
		t.Fatal(err)
	}
	dst, err := db.Open(t.TempDir()+"/baremetal-vault.db", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	b, _, err := service.DecodeBackup(ctx, enc, "vault-backup-pass")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.RestoreBackup(ctx, dst, b, "full", "admin"); err != nil {
		t.Fatalf("RestoreBackup with certs & egress proxies failed: %v", err)
	}
	restoredState, _, err := service.Config(ctx, dst, 1, time.Now().Unix())
	if err != nil {
		t.Fatalf("Config after bare-metal restore failed: %v", err)
	}
	if len(restoredState.EgressOutbounds) != 1 || restoredState.EgressOutbounds[0].Password != "res-secret-password" {
		t.Fatalf("restored egress proxy password decryption failed: %+v", restoredState.EgressOutbounds)
	}
	if len(restoredState.Inbounds) != 2 {
		t.Fatalf("expected 2 restored inbounds, got %d", len(restoredState.Inbounds))
	}
}

func TestTelegramNotificationCategoryPreferences(t *testing.T) {
	d := fixture(t)
	execSQL(t, d, `UPDATE system_settings SET value=CASE key
		WHEN 'tg_bot_token' THEN '123:test-token'
		WHEN 'tg_chat_id' THEN '1234'
		WHEN 'tg_enabled' THEN 'true'
		WHEN 'tg_notify_cert_acme' THEN 'false'
		WHEN 'tg_notify_egress_proxy' THEN 'true'
		ELSE value END
		WHERE key IN ('tg_bot_token','tg_chat_id','tg_enabled','tg_notify_cert_acme','tg_notify_egress_proxy')`)

	messages := make(chan string, 4)
	mock := transport(func(r *http.Request) (*http.Response, error) {
		messages <- r.FormValue("text")
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"ok":true}`))}, nil
	})
	n := &service.Notifier{DB: d, Client: &http.Client{Transport: mock}}
	n.Notify(service.Alert{Key: "acme-renew-ok:1", Message: "suppressed acme alert"})
	n.Notify(service.Alert{Key: "egress-state:1", Message: "allowed egress alert"})

	select {
	case got := <-messages:
		if got != "SingFleet · allowed egress alert" {
			t.Fatalf("unexpected delivered message: %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("expected enabled egress alert to be delivered")
	}
	select {
	case extra := <-messages:
		t.Fatalf("disabled acme alert should have been suppressed, got %q", extra)
	case <-time.After(150 * time.Millisecond):
	}
}
