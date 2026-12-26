package service

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"

	"singfleet/server/internal/db"
	"golang.org/x/crypto/acme"
)

const (
	ACMEProductionDirectory = "https://acme-v02.api.letsencrypt.org/directory"
	ACMEStagingDirectory    = "https://acme-staging-v02.api.letsencrypt.org/directory"

	acmeEmailSetting      = "_acme_email"
	acmeDirectorySetting  = "_acme_directory_url"
	acmeCFTokenSetting    = "_acme_cf_api_token_enc"
	acmeAccountKeySetting = "_acme_account_key_enc"

	vaultPurposeCertKey   = "tls_cert_key"
	vaultPurposeCFToken   = "acme_cf_api_token"
	vaultPurposeACMEAcct  = "acme_account_key"
	defaultCFAPIBase      = "https://api.cloudflare.com/client/v4"
	acmeRenewWindowSecs   = 30 * 86400
	acmeRetryCooldownSecs = 6 * 3600
	acmeMaxSANs           = 10
)

var (
	ErrCertInput    = errors.New("invalid certificate parameters")
	ErrCertConflict = errors.New("certificate conflict")

	acmeLabelPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	acmeEmailPattern = regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]+$`)

	certOpMu      sync.Mutex
	certOpLocks   = map[int64]*sync.Mutex{}
	acmeAccountMu sync.Mutex
)

const (
	maxCertPEMBytes = 64 << 10
	maxKeyPEMBytes  = 16 << 10
)

func certInputErr(msg string) error    { return fmt.Errorf("%w: %s", ErrCertInput, msg) }
func certConflictErr(msg string) error { return fmt.Errorf("%w: %s", ErrCertConflict, msg) }

func lockCertOp(id int64) func() {
	certOpMu.Lock()
	m := certOpLocks[id]
	if m == nil {
		m = &sync.Mutex{}
		certOpLocks[id] = m
	}
	certOpMu.Unlock()
	m.Lock()
	return m.Unlock
}

type ACMEConfig struct {
	Email            string `json:"email"`
	DirectoryURL     string `json:"directory_url"`
	HasCFAPIToken    bool   `json:"has_cf_api_token"`
	HasAccountKey    bool   `json:"has_account_key"`
	ProductionURL    string `json:"production_url"`
	StagingURL       string `json:"staging_url"`
}

type ACMEConfigUpdate struct {
	Email           *string `json:"email"`
	DirectoryURL    *string `json:"directory_url"`
	CFAPIToken      *string `json:"cf_api_token"`
	ClearCFAPIToken bool    `json:"clear_cf_api_token"`
}

type TLSCertificate struct {
	ID            int64    `json:"id"`
	Name          string   `json:"name"`
	Source        string   `json:"source"`
	Domains       []string `json:"domains"`
	Issuer        string   `json:"issuer"`
	NotBefore     int64    `json:"not_before"`
	NotAfter      int64    `json:"not_after"`
	AutoRenew     bool     `json:"auto_renew"`
	Status        string   `json:"status"`
	LastError     string   `json:"last_error"`
	LastRenewedAt int64    `json:"last_renewed_at"`
	EndpointCount int      `json:"endpoint_count"`
	CreatedAt     int64    `json:"created_at"`
	UpdatedAt     int64    `json:"updated_at"`
}

type TLSCertificateInput struct {
	Name      string   `json:"name"`
	Source    string   `json:"source"`
	Domains   []string `json:"domains"`
	AutoRenew *bool    `json:"auto_renew"`
	CertPEM   string   `json:"cert_pem"`
	KeyPEM    string   `json:"key_pem"`
}

// ValidateACMEDomains validates 1..10 FQDN or single-level wildcard domains.
func ValidateACMEDomains(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, certInputErr("at least one domain is required")
	}
	if len(raw) > acmeMaxSANs {
		return nil, certInputErr(fmt.Sprintf("at most %d domains are allowed per certificate", acmeMaxSANs))
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		d := strings.ToLower(strings.TrimSpace(item))
		d = strings.TrimSuffix(d, ".")
		if d == "" || len(d) > 253 {
			return nil, certInputErr(fmt.Sprintf("invalid domain %q", item))
		}
		if strings.IndexFunc(d, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
			return nil, certInputErr(fmt.Sprintf("invalid domain %q", item))
		}
		check := d
		wildcard := false
		if strings.HasPrefix(d, "*.") {
			wildcard = true
			check = strings.TrimPrefix(d, "*.")
		}
		if strings.Contains(check, "*") {
			return nil, certInputErr(fmt.Sprintf("wildcard is only allowed as the leftmost label in %q", item))
		}
		if _, err := netip.ParseAddr(check); err == nil {
			return nil, certInputErr(fmt.Sprintf("IP addresses are not supported for ACME DNS-01: %q", item))
		}
		labels := strings.Split(check, ".")
		if len(labels) < 2 {
			return nil, certInputErr(fmt.Sprintf("domain must be a fully qualified domain name: %q", item))
		}
		if wildcard && len(labels) < 2 {
			return nil, certInputErr(fmt.Sprintf("invalid wildcard domain %q", item))
		}
		for _, label := range labels {
			if !acmeLabelPattern.MatchString(label) {
				return nil, certInputErr(fmt.Sprintf("invalid DNS label %q in domain %q", label, item))
			}
		}
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out, nil
}

func allowedACMEDirectory(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == ACMEProductionDirectory {
		return ACMEProductionDirectory, nil
	}
	if trimmed == ACMEStagingDirectory {
		return ACMEStagingDirectory, nil
	}
	return "", certInputErr("ACME directory URL must be Let's Encrypt production or staging")
}

func GetACMEConfig(ctx context.Context, q db.Querier) (ACMEConfig, error) {
	cfg := ACMEConfig{
		DirectoryURL:  ACMEProductionDirectory,
		ProductionURL: ACMEProductionDirectory,
		StagingURL:    ACMEStagingDirectory,
	}
	rows, err := q.QueryContext(ctx, "SELECT key,value FROM system_settings WHERE key IN (?,?,?,?)",
		acmeEmailSetting, acmeDirectorySetting, acmeCFTokenSetting, acmeAccountKeySetting)
	if err != nil {
		return cfg, err
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return cfg, err
		}
		switch k {
		case acmeEmailSetting:
			cfg.Email = v
		case acmeDirectorySetting:
			if v != "" {
				cfg.DirectoryURL = v
			}
		case acmeCFTokenSetting:
			cfg.HasCFAPIToken = v != ""
		case acmeAccountKeySetting:
			cfg.HasAccountKey = v != ""
		}
	}
	return cfg, rows.Err()
}

func SaveACMEConfig(ctx context.Context, d *sql.DB, in ACMEConfigUpdate) (ACMEConfig, error) {
	acmeAccountMu.Lock()
	defer acmeAccountMu.Unlock()
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return ACMEConfig{}, err
	}
	defer tx.Rollback()

	upsert := func(k, v string) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO system_settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", k, v)
		return err
	}

	if in.Email != nil {
		email := strings.TrimSpace(*in.Email)
		if email != "" && (len(email) > 254 || !acmeEmailPattern.MatchString(email)) {
			return ACMEConfig{}, certInputErr("invalid ACME contact email")
		}
		if err := upsert(acmeEmailSetting, email); err != nil {
			return ACMEConfig{}, err
		}
	}
	if in.DirectoryURL != nil {
		dirURL, err := allowedACMEDirectory(*in.DirectoryURL)
		if err != nil {
			return ACMEConfig{}, err
		}
		var prevDir string
		_ = tx.QueryRowContext(ctx, "SELECT value FROM system_settings WHERE key=?", acmeDirectorySetting).Scan(&prevDir)
		if prevDir == "" {
			prevDir = ACMEProductionDirectory
		}
		if err := upsert(acmeDirectorySetting, dirURL); err != nil {
			return ACMEConfig{}, err
		}
		if prevDir != dirURL {
			// Switching between staging and production requires a fresh ACME account registration.
			if err := upsert(acmeAccountKeySetting, ""); err != nil {
				return ACMEConfig{}, err
			}
		}
	}
	if in.ClearCFAPIToken {
		if err := upsert(acmeCFTokenSetting, ""); err != nil {
			return ACMEConfig{}, err
		}
	} else if in.CFAPIToken != nil {
		tok := strings.TrimSpace(*in.CFAPIToken)
		if tok != "" {
			if len(tok) > 512 || strings.IndexFunc(tok, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
				return ACMEConfig{}, certInputErr("invalid Cloudflare API token format")
			}
			enc, err := EncryptVaultSecret(ctx, tx, vaultPurposeCFToken, tok)
			if err != nil {
				return ACMEConfig{}, err
			}
			if err := upsert(acmeCFTokenSetting, enc); err != nil {
				return ACMEConfig{}, err
			}
		}
	}

	cfg, err := GetACMEConfig(ctx, tx)
	if err != nil {
		return ACMEConfig{}, err
	}
	return cfg, tx.Commit()
}

func scanTLSCertificate(row interface{ Scan(...any) error }) (TLSCertificate, error) {
	var c TLSCertificate
	var domainsJSON string
	var autoRenew int
	err := row.Scan(
		&c.ID, &c.Name, &c.Source, &domainsJSON, &c.Issuer,
		&c.NotBefore, &c.NotAfter, &autoRenew, &c.Status, &c.LastError,
		&c.LastRenewedAt, &c.EndpointCount, &c.CreatedAt, &c.UpdatedAt,
	)
	if err != nil {
		return c, err
	}
	c.AutoRenew = autoRenew != 0
	if err := json.Unmarshal([]byte(domainsJSON), &c.Domains); err != nil || c.Domains == nil {
		c.Domains = []string{}
	}
	return c, nil
}

const tlsCertSelectSQL = `SELECT c.id, c.name, c.source, c.domains_json, c.issuer,
 c.not_before, c.not_after, c.auto_renew, c.status, c.last_error,
 c.last_renewed_at, (SELECT count(*) FROM endpoints e WHERE e.tls_cert_id=c.id) AS endpoint_count,
 c.created_at, c.updated_at
FROM tls_certificates c`

func ListTLSCertificates(ctx context.Context, q db.Querier) ([]TLSCertificate, error) {
	rows, err := q.QueryContext(ctx, tlsCertSelectSQL+" ORDER BY c.id DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TLSCertificate{}
	for rows.Next() {
		item, err := scanTLSCertificate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func GetTLSCertificate(ctx context.Context, q db.Querier, id int64) (TLSCertificate, error) {
	return scanTLSCertificate(q.QueryRowContext(ctx, tlsCertSelectSQL+" WHERE c.id=?", id))
}

func parseCertificateKeyPair(certPEM, keyPEM string, rejectExpired bool) (*x509.Certificate, []string, error) {
	certPEM = strings.TrimSpace(certPEM)
	keyPEM = strings.TrimSpace(keyPEM)
	if certPEM == "" || keyPEM == "" {
		return nil, nil, certInputErr("both certificate PEM and private key PEM are required")
	}
	if len(certPEM) > maxCertPEMBytes {
		return nil, nil, certInputErr("certificate PEM exceeds 64 KiB limit")
	}
	if len(keyPEM) > maxKeyPEMBytes {
		return nil, nil, certInputErr("private key PEM exceeds 16 KiB limit")
	}
	// Strictly validate that certPEM consists exclusively of CERTIFICATE PEM blocks.
	rest := []byte(certPEM)
	certBlocks := 0
	for len(bytes.TrimSpace(rest)) > 0 {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			return nil, nil, certInputErr("certificate PEM contains invalid or trailing non-PEM data")
		}
		if blk.Type != "CERTIFICATE" {
			return nil, nil, certInputErr("certificate PEM must only contain CERTIFICATE blocks")
		}
		certBlocks++
	}
	if certBlocks == 0 {
		return nil, nil, certInputErr("certificate PEM contains no CERTIFICATE blocks")
	}
	// Strictly validate that keyPEM contains exactly one private key PEM block with no trailing garbage.
	keyBlk, keyRest := pem.Decode([]byte(keyPEM))
	if keyBlk == nil || len(bytes.TrimSpace(keyRest)) > 0 || !strings.Contains(keyBlk.Type, "PRIVATE KEY") {
		return nil, nil, certInputErr("private key PEM must contain a single valid PRIVATE KEY block")
	}
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return nil, nil, certInputErr("certificate and private key do not form a valid key pair: " + err.Error())
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, nil, certInputErr("invalid leaf X.509 certificate: " + err.Error())
	}
	if rejectExpired && leaf.NotAfter.Before(time.Now()) {
		return nil, nil, certInputErr("certificate is already expired")
	}
	seen := map[string]bool{}
	domains := make([]string, 0, len(leaf.DNSNames)+1)
	for _, san := range leaf.DNSNames {
		s := strings.ToLower(strings.TrimSpace(san))
		if s != "" && !seen[s] {
			seen[s] = true
			domains = append(domains, s)
		}
	}
	if len(domains) == 0 && strings.TrimSpace(leaf.Subject.CommonName) != "" {
		domains = append(domains, strings.ToLower(strings.TrimSpace(leaf.Subject.CommonName)))
	}
	return leaf, domains, nil
}

func CreateTLSCertificate(ctx context.Context, d *sql.DB, in TLSCertificateInput) (TLSCertificate, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" || len(name) > 128 || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return TLSCertificate{}, certInputErr("certificate name must be 1..128 non-control characters")
	}
	source := strings.TrimSpace(in.Source)
	if source == "" {
		source = "acme_cf"
	}
	if source != "acme_cf" && source != "manual" {
		return TLSCertificate{}, certInputErr("source must be acme_cf or manual")
	}

	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return TLSCertificate{}, err
	}
	defer tx.Rollback()

	var (
		domains       []string
		certPEM       string
		keyPEMEnc     string
		issuer        string
		notBefore     int64
		notAfter      int64
		autoRenew     int
		status        string
		lastRenewedAt int64
	)
	if source == "manual" {
		leaf, parsedDomains, err := parseCertificateKeyPair(in.CertPEM, in.KeyPEM, true)
		if err != nil {
			return TLSCertificate{}, err
		}
		domains = parsedDomains
		certPEM = strings.TrimSpace(in.CertPEM) + "\n"
		keyPEMEnc, err = EncryptVaultSecret(ctx, tx, vaultPurposeCertKey, strings.TrimSpace(in.KeyPEM)+"\n")
		if err != nil {
			return TLSCertificate{}, err
		}
		issuer = leaf.Issuer.CommonName
		if issuer == "" && len(leaf.Issuer.Organization) > 0 {
			issuer = leaf.Issuer.Organization[0]
		}
		notBefore = leaf.NotBefore.Unix()
		notAfter = leaf.NotAfter.Unix()
		autoRenew = 0
		status = "active"
		lastRenewedAt = time.Now().Unix()
	} else {
		var err error
		domains, err = ValidateACMEDomains(in.Domains)
		if err != nil {
			return TLSCertificate{}, err
		}
		autoRenew = 1
		if in.AutoRenew != nil && !*in.AutoRenew {
			autoRenew = 0
		}
		status = "pending"
	}

	domainsJSON, err := json.Marshal(domains)
	if err != nil {
		return TLSCertificate{}, err
	}
	var id int64
	err = tx.QueryRowContext(ctx, `INSERT INTO tls_certificates
		(name,source,domains_json,cert_pem,key_pem_enc,issuer,not_before,not_after,auto_renew,status,last_renewed_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?) RETURNING id`,
		name, source, string(domainsJSON), certPEM, keyPEMEnc, issuer, notBefore, notAfter, autoRenew, status, lastRenewedAt,
	).Scan(&id)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return TLSCertificate{}, certConflictErr("a certificate with this name already exists")
		}
		return TLSCertificate{}, err
	}
	cert, err := GetTLSCertificate(ctx, tx, id)
	if err != nil {
		return TLSCertificate{}, err
	}
	return cert, tx.Commit()
}

func UpdateTLSCertificate(ctx context.Context, d *sql.DB, id int64, in TLSCertificateInput) (TLSCertificate, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return TLSCertificate{}, err
	}
	defer tx.Rollback()

	cur, err := GetTLSCertificate(ctx, tx, id)
	if err != nil {
		return TLSCertificate{}, err
	}
	name := cur.Name
	if strings.TrimSpace(in.Name) != "" {
		name = strings.TrimSpace(in.Name)
		if len(name) > 128 || strings.IndexFunc(name, unicode.IsControl) >= 0 {
			return TLSCertificate{}, certInputErr("certificate name must be 1..128 non-control characters")
		}
	}
	autoRenew := cur.AutoRenew
	if cur.Source == "acme_cf" && in.AutoRenew != nil {
		autoRenew = *in.AutoRenew
	}
	domainsChanged := false
	domains := cur.Domains
	if cur.Source == "acme_cf" && len(in.Domains) > 0 {
		newDomains, err := ValidateACMEDomains(in.Domains)
		if err != nil {
			return TLSCertificate{}, err
		}
		if strings.Join(newDomains, ",") != strings.Join(cur.Domains, ",") {
			domainsChanged = true
		}
		domains = newDomains
	}

	if cur.Source == "manual" && (strings.TrimSpace(in.CertPEM) != "" || strings.TrimSpace(in.KeyPEM) != "") {
		certPEM := strings.TrimSpace(in.CertPEM)
		keyPEM := strings.TrimSpace(in.KeyPEM)
		if certPEM == "" || keyPEM == "" {
			var curCertPEM, curKeyEnc string
			if err := tx.QueryRowContext(ctx, "SELECT cert_pem, key_pem_enc FROM tls_certificates WHERE id=?", id).Scan(&curCertPEM, &curKeyEnc); err != nil {
				return TLSCertificate{}, err
			}
			if certPEM == "" {
				certPEM = strings.TrimSpace(curCertPEM)
			}
			if keyPEM == "" && curKeyEnc != "" {
				decryptedKey, err := DecryptVaultSecret(ctx, tx, vaultPurposeCertKey, curKeyEnc)
				if err != nil {
					return TLSCertificate{}, err
				}
				keyPEM = strings.TrimSpace(decryptedKey)
			}
		}
		leaf, parsedDomains, err := parseCertificateKeyPair(certPEM, keyPEM, true)
		if err != nil {
			return TLSCertificate{}, err
		}
		domainsJSON, err := json.Marshal(parsedDomains)
		if err != nil {
			return TLSCertificate{}, err
		}
		keyEnc, err := EncryptVaultSecret(ctx, tx, vaultPurposeCertKey, keyPEM+"\n")
		if err != nil {
			return TLSCertificate{}, err
		}
		issuer := leaf.Issuer.CommonName
		if issuer == "" && len(leaf.Issuer.Organization) > 0 {
			issuer = leaf.Issuer.Organization[0]
		}
		if _, err := tx.ExecContext(ctx, `UPDATE tls_certificates SET name=?, domains_json=?, cert_pem=?, key_pem_enc=?,
			issuer=?, not_before=?, not_after=?, status='active', last_error='', last_renewed_at=unixepoch(), updated_at=unixepoch()
			WHERE id=?`,
			name, string(domainsJSON), certPEM+"\n", keyEnc, issuer, leaf.NotBefore.Unix(), leaf.NotAfter.Unix(), id,
		); err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return TLSCertificate{}, certConflictErr("a certificate with this name already exists")
			}
			return TLSCertificate{}, err
		}
	} else {
		domainsJSON, err := json.Marshal(domains)
		if err != nil {
			return TLSCertificate{}, err
		}
		autoRenewInt := 0
		if autoRenew {
			autoRenewInt = 1
		}
		query := `UPDATE tls_certificates SET name=?, domains_json=?, auto_renew=?, updated_at=unixepoch() WHERE id=?`
		if domainsChanged {
			// Clear stale error/cooldown when domains change so renewal can run immediately.
			query = `UPDATE tls_certificates SET name=?, domains_json=?, auto_renew=?,
				status=CASE WHEN status='error' THEN 'pending' ELSE status END,
				last_error='', updated_at=unixepoch() WHERE id=?`
		}
		if _, err := tx.ExecContext(ctx, query,
			name, string(domainsJSON), autoRenewInt, id,
		); err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return TLSCertificate{}, certConflictErr("a certificate with this name already exists")
			}
			return TLSCertificate{}, err
		}
	}

	updated, err := GetTLSCertificate(ctx, tx, id)
	if err != nil {
		return TLSCertificate{}, err
	}
	return updated, tx.Commit()
}

func DeleteTLSCertificate(ctx context.Context, d *sql.DB, id int64) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var refs int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM endpoints WHERE tls_cert_id=?", id).Scan(&refs); err != nil {
		return err
	}
	if refs > 0 {
		return certConflictErr("certificate is still referenced by one or more endpoints")
	}
	res, err := tx.ExecContext(ctx, "DELETE FROM tls_certificates WHERE id=?", id)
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
	if err := tx.Commit(); err != nil {
		return err
	}
	certOpMu.Lock()
	delete(certOpLocks, id)
	certOpMu.Unlock()
	return nil
}

// LoadTLSCertificateKeyPair returns the decrypted certificate & key PEM for an active managed cert.
func LoadTLSCertificateKeyPair(ctx context.Context, q db.Querier, certID int64) (certPEM, keyPEM string, active bool, err error) {
	var keyEnc, status string
	err = q.QueryRowContext(ctx, "SELECT cert_pem, key_pem_enc, status FROM tls_certificates WHERE id=?", certID).Scan(&certPEM, &keyEnc, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	if strings.TrimSpace(certPEM) == "" || strings.TrimSpace(keyEnc) == "" {
		return "", "", false, nil
	}
	keyPEM, err = DecryptVaultSecret(ctx, q, vaultPurposeCertKey, keyEnc)
	if err != nil {
		return "", "", false, err
	}
	return certPEM, keyPEM, status == "active", nil
}

// ACMEIssuer encapsulates RFC 8555 ACME + Cloudflare DNS-01 issuance so unit tests
// can inject local ACME/CF mock servers and deterministic DNS lookup hooks.
type ACMEIssuer struct {
	HTTPClient        *http.Client
	CFAPIBase         string
	DirectoryOverride string
	LookupTXT         func(ctx context.Context, name string) ([]string, error)
	PollInterval      time.Duration
	PropagationWait   time.Duration
}

func defaultACMEIssuer() *ACMEIssuer {
	return &ACMEIssuer{
		HTTPClient:      &http.Client{Timeout: 30 * time.Second},
		CFAPIBase:       defaultCFAPIBase,
		LookupTXT:       net.DefaultResolver.LookupTXT,
		PollInterval:    3 * time.Second,
		PropagationWait: 90 * time.Second,
	}
}

func IssueACMECertificate(ctx context.Context, d *sql.DB, certID int64) (TLSCertificate, error) {
	return defaultACMEIssuer().Issue(ctx, d, certID)
}

type cfAPIResponse struct {
	Success bool            `json:"success"`
	Errors  []struct{ Message string `json:"message"` } `json:"errors"`
	Result  json.RawMessage `json:"result"`
}

func (m *ACMEIssuer) cfRequest(ctx context.Context, token, method, path string, body any) (json.RawMessage, error) {
	base := strings.TrimRight(m.CFAPIBase, "/")
	if base == "" {
		base = defaultCFAPIBase
	}
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	client := m.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var parsed cfAPIResponse
	if err := json.Unmarshal(rawResp, &parsed); err != nil {
		return nil, fmt.Errorf("cloudflare API HTTP %d: invalid JSON response", resp.StatusCode)
	}
	if resp.StatusCode >= 400 || !parsed.Success {
		msg := fmt.Sprintf("HTTP %d", resp.StatusCode)
		if len(parsed.Errors) > 0 && parsed.Errors[0].Message != "" {
			msg = parsed.Errors[0].Message
		}
		return nil, fmt.Errorf("cloudflare DNS API error: %s", msg)
	}
	return parsed.Result, nil
}

func (m *ACMEIssuer) cfFindZoneID(ctx context.Context, token, domain string) (string, error) {
	host := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(domain)), "*.")
	labels := strings.Split(host, ".")
	for i := 0; i <= len(labels)-2; i++ {
		candidate := strings.Join(labels[i:], ".")
		res, err := m.cfRequest(ctx, token, http.MethodGet, "/zones?status=active&name="+url.QueryEscape(candidate), nil)
		if err != nil {
			return "", err
		}
		var zones []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}
		if err := json.Unmarshal(res, &zones); err != nil {
			return "", err
		}
		for _, z := range zones {
			if strings.EqualFold(z.Name, candidate) && z.ID != "" {
				return z.ID, nil
			}
		}
	}
	return "", fmt.Errorf("no active Cloudflare zone found for %s", domain)
}

func (m *ACMEIssuer) cfCreateTXT(ctx context.Context, token, zoneID, name, content string) (string, error) {
	res, err := m.cfRequest(ctx, token, http.MethodPost, "/zones/"+url.PathEscape(zoneID)+"/dns_records", map[string]any{
		"type":    "TXT",
		"name":    name,
		"content": content,
		"ttl":     60,
	})
	if err != nil {
		return "", err
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(res, &created); err != nil || created.ID == "" {
		return "", errors.New("cloudflare API did not return created TXT record ID")
	}
	return created.ID, nil
}

func (m *ACMEIssuer) cfDeleteTXT(ctx context.Context, token, zoneID, recordID string) error {
	_, err := m.cfRequest(ctx, token, http.MethodDelete, "/zones/"+url.PathEscape(zoneID)+"/dns_records/"+url.PathEscape(recordID), nil)
	return err
}

func (m *ACMEIssuer) waitForAllTXTs(ctx context.Context, expectedByFQDN map[string][]string) error {
	lookup := m.LookupTXT
	if lookup == nil {
		lookup = net.DefaultResolver.LookupTXT
	}
	wait := m.PropagationWait
	if wait <= 0 {
		wait = 90 * time.Second
	}
	interval := m.PollInterval
	if interval <= 0 {
		interval = 3 * time.Second
	}
	deadline := time.Now().Add(wait)
	for {
		missingFQDN := ""
		for fqdn, expectedVals := range expectedByFQDN {
			txts, err := lookup(ctx, fqdn)
			if err != nil {
				missingFQDN = fqdn
				break
			}
			found := map[string]bool{}
			for _, v := range txts {
				found[strings.Trim(v, `"`)] = true
			}
			for _, want := range expectedVals {
				if !found[want] {
					missingFQDN = fqdn
					break
				}
			}
			if missingFQDN != "" {
				break
			}
		}
		if missingFQDN == "" {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("DNS-01 TXT record %s did not propagate within %s", missingFQDN, wait)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
	}
}

func loadOrCreateACMEAccountKey(ctx context.Context, d *sql.DB) (crypto.Signer, error) {
	acmeAccountMu.Lock()
	defer acmeAccountMu.Unlock()
	var enc string
	err := d.QueryRowContext(ctx, "SELECT value FROM system_settings WHERE key=?", acmeAccountKeySetting).Scan(&enc)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if enc != "" {
		pemStr, err := DecryptVaultSecret(ctx, d, vaultPurposeACMEAcct, enc)
		if err != nil {
			return nil, err
		}
		block, _ := pem.Decode([]byte(pemStr))
		if block == nil {
			return nil, errors.New("corrupt stored ACME account key PEM")
		}
		return x509.ParseECPrivateKey(block.Bytes)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	encrypted, err := EncryptVaultSecret(ctx, d, vaultPurposeACMEAcct, string(pemBytes))
	if err != nil {
		return nil, err
	}
	if _, err := d.ExecContext(ctx, "INSERT INTO system_settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", acmeAccountKeySetting, encrypted); err != nil {
		return nil, err
	}
	return key, nil
}

func SanitizeACMEError(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.TrimSpace(err.Error())
	if len(msg) > 512 {
		msg = msg[:512]
	}
	return msg
}

func recordCertIssueError(ctx context.Context, d *sql.DB, certID int64, issueErr error) {
	msg := SanitizeACMEError(issueErr)
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	// Keep status='active' when an already-valid certificate fails an early renewal
	// attempt so nodes never lose a working certificate; only mark 'error' if never active.
	_, _ = d.ExecContext(saveCtx, `UPDATE tls_certificates
		SET status=CASE WHEN cert_pem<>'' AND status='active' THEN 'active' ELSE 'error' END,
		    last_error=?, updated_at=unixepoch()
		WHERE id=?`, msg, certID)
}

// Issue executes an RFC 8555 ACME DNS-01 order against Cloudflare for certID.
// Network I/O runs entirely outside SQLite write transactions.
func (m *ACMEIssuer) Issue(ctx context.Context, d *sql.DB, certID int64) (TLSCertificate, error) {
	unlock := lockCertOp(certID)
	defer unlock()

	cert, err := GetTLSCertificate(ctx, d, certID)
	if err != nil {
		return TLSCertificate{}, err
	}
	if cert.Source != "acme_cf" {
		return TLSCertificate{}, certInputErr("only acme_cf certificates can be issued via ACME")
	}
	domains, err := ValidateACMEDomains(cert.Domains)
	if err != nil {
		return TLSCertificate{}, err
	}

	var cfTokenEnc, email, dirURL string
	_ = d.QueryRowContext(ctx, "SELECT value FROM system_settings WHERE key=?", acmeCFTokenSetting).Scan(&cfTokenEnc)
	_ = d.QueryRowContext(ctx, "SELECT value FROM system_settings WHERE key=?", acmeEmailSetting).Scan(&email)
	_ = d.QueryRowContext(ctx, "SELECT value FROM system_settings WHERE key=?", acmeDirectorySetting).Scan(&dirURL)
	if cfTokenEnc == "" {
		return TLSCertificate{}, certInputErr("Cloudflare API token is not configured")
	}
	cfToken, err := DecryptVaultSecret(ctx, d, vaultPurposeCFToken, cfTokenEnc)
	if err != nil {
		return TLSCertificate{}, err
	}
	if m.DirectoryOverride != "" {
		dirURL = m.DirectoryOverride
	} else {
		dirURL, err = allowedACMEDirectory(dirURL)
		if err != nil {
			return TLSCertificate{}, err
		}
	}

	issueCtx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()

	accountKey, err := loadOrCreateACMEAccountKey(issueCtx, d)
	if err != nil {
		recordCertIssueError(ctx, d, certID, err)
		return TLSCertificate{}, err
	}

	client := &acme.Client{
		Key:          accountKey,
		DirectoryURL: dirURL,
		HTTPClient:   m.HTTPClient,
	}
	acct := &acme.Account{}
	if strings.TrimSpace(email) != "" {
		acct.Contact = []string{"mailto:" + strings.TrimSpace(email)}
	}
	if _, err := client.Register(issueCtx, acct, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		recordCertIssueError(ctx, d, certID, err)
		return TLSCertificate{}, fmt.Errorf("ACME account registration: %w", err)
	}

	order, err := client.AuthorizeOrder(issueCtx, acme.DomainIDs(domains...))
	if err != nil {
		recordCertIssueError(ctx, d, certID, err)
		return TLSCertificate{}, fmt.Errorf("ACME authorize order: %w", err)
	}

	type txtCleanup struct{ zoneID, recordID string }
	var createdRecords []txtCleanup
	defer func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanupCancel()
		for _, rec := range createdRecords {
			if delErr := m.cfDeleteTXT(cleanupCtx, cfToken, rec.zoneID, rec.recordID); delErr != nil {
				log.Printf("acme cleanup TXT %s/%s: %v", rec.zoneID, rec.recordID, delErr)
			}
		}
	}()

	type pendingAuthz struct {
		authzURI   string
		identifier string
		chal       *acme.Challenge
	}
	var pending []pendingAuthz
	expectedByFQDN := map[string][]string{}
	zoneCache := map[string]string{}

	// Batch-create all pending DNS-01 TXT records before polling propagation so
	// apex + wildcard orders (e.g. example.com + *.example.com sharing the same
	// _acme-challenge FQDN) never stall on single-record recursive DNS caching.
	for _, authzURL := range order.AuthzURLs {
		authz, err := client.GetAuthorization(issueCtx, authzURL)
		if err != nil {
			recordCertIssueError(ctx, d, certID, err)
			return TLSCertificate{}, fmt.Errorf("ACME get authorization: %w", err)
		}
		if authz.Status == acme.StatusValid {
			continue
		}
		var dnsChal *acme.Challenge
		for _, ch := range authz.Challenges {
			if ch.Type == "dns-01" {
				dnsChal = ch
				break
			}
		}
		if dnsChal == nil {
			err := fmt.Errorf("ACME server did not offer dns-01 challenge for %s", authz.Identifier.Value)
			recordCertIssueError(ctx, d, certID, err)
			return TLSCertificate{}, err
		}
		txtValue, err := client.DNS01ChallengeRecord(dnsChal.Token)
		if err != nil {
			recordCertIssueError(ctx, d, certID, err)
			return TLSCertificate{}, err
		}
		baseDomain := strings.TrimPrefix(strings.ToLower(authz.Identifier.Value), "*.")
		zoneID, ok := zoneCache[baseDomain]
		if !ok {
			zoneID, err = m.cfFindZoneID(issueCtx, cfToken, baseDomain)
			if err != nil {
				recordCertIssueError(ctx, d, certID, err)
				return TLSCertificate{}, err
			}
			zoneCache[baseDomain] = zoneID
		}
		fqdn := "_acme-challenge." + baseDomain
		recID, err := m.cfCreateTXT(issueCtx, cfToken, zoneID, fqdn, txtValue)
		if err != nil {
			recordCertIssueError(ctx, d, certID, err)
			return TLSCertificate{}, err
		}
		createdRecords = append(createdRecords, txtCleanup{zoneID: zoneID, recordID: recID})
		expectedByFQDN[fqdn] = append(expectedByFQDN[fqdn], txtValue)
		pending = append(pending, pendingAuthz{
			authzURI:   authz.URI,
			identifier: authz.Identifier.Value,
			chal:       dnsChal,
		})
	}

	if len(expectedByFQDN) > 0 {
		if err := m.waitForAllTXTs(issueCtx, expectedByFQDN); err != nil {
			recordCertIssueError(ctx, d, certID, err)
			return TLSCertificate{}, err
		}
	}
	for _, p := range pending {
		if _, err := client.Accept(issueCtx, p.chal); err != nil {
			recordCertIssueError(ctx, d, certID, err)
			return TLSCertificate{}, fmt.Errorf("ACME accept dns-01: %w", err)
		}
		if _, err := client.WaitAuthorization(issueCtx, p.authzURI); err != nil {
			recordCertIssueError(ctx, d, certID, err)
			return TLSCertificate{}, fmt.Errorf("ACME wait authorization for %s: %w", p.identifier, err)
		}
	}

	if _, err := client.WaitOrder(issueCtx, order.URI); err != nil {
		recordCertIssueError(ctx, d, certID, err)
		return TLSCertificate{}, fmt.Errorf("ACME wait order: %w", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		recordCertIssueError(ctx, d, certID, err)
		return TLSCertificate{}, err
	}
	csrTemplate := &x509.CertificateRequest{
		DNSNames: domains,
	}
	if len(domains[0]) <= 64 {
		csrTemplate.Subject = pkix.Name{CommonName: domains[0]}
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, csrTemplate, leafKey)
	if err != nil {
		recordCertIssueError(ctx, d, certID, err)
		return TLSCertificate{}, err
	}
	derChain, _, err := client.CreateOrderCert(issueCtx, order.FinalizeURL, csrDER, true)
	if err != nil {
		recordCertIssueError(ctx, d, certID, err)
		return TLSCertificate{}, fmt.Errorf("ACME finalize order: %w", err)
	}
	if len(derChain) == 0 {
		err := errors.New("ACME returned empty certificate chain")
		recordCertIssueError(ctx, d, certID, err)
		return TLSCertificate{}, err
	}

	var certBuf bytes.Buffer
	for _, der := range derChain {
		if err := pem.Encode(&certBuf, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
			recordCertIssueError(ctx, d, certID, err)
			return TLSCertificate{}, err
		}
	}
	leafKeyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		recordCertIssueError(ctx, d, certID, err)
		return TLSCertificate{}, err
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDER}))
	certPEM := certBuf.String()

	leaf, _, err := parseCertificateKeyPair(certPEM, keyPEM, false)
	if err != nil {
		recordCertIssueError(ctx, d, certID, err)
		return TLSCertificate{}, err
	}
	issuer := leaf.Issuer.CommonName
	if issuer == "" && len(leaf.Issuer.Organization) > 0 {
		issuer = leaf.Issuer.Organization[0]
	}

	// Detach final DB persistence from HTTP request cancellation so an already-issued
	// certificate is never discarded after Let's Encrypt finalization succeeds.
	saveCtx, saveCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer saveCancel()

	tx, err := d.BeginTx(saveCtx, nil)
	if err != nil {
		return TLSCertificate{}, err
	}
	defer tx.Rollback()

	keyEnc, err := EncryptVaultSecret(saveCtx, tx, vaultPurposeCertKey, keyPEM)
	if err != nil {
		return TLSCertificate{}, err
	}
	if _, err := tx.ExecContext(saveCtx, `UPDATE tls_certificates
		SET cert_pem=?, key_pem_enc=?, issuer=?, not_before=?, not_after=?,
		    status='active', last_error='', last_renewed_at=unixepoch(), updated_at=unixepoch()
		WHERE id=?`,
		certPEM, keyEnc, issuer, leaf.NotBefore.Unix(), leaf.NotAfter.Unix(), certID,
	); err != nil {
		return TLSCertificate{}, err
	}
	updated, err := GetTLSCertificate(saveCtx, tx, certID)
	if err != nil {
		return TLSCertificate{}, err
	}
	return updated, tx.Commit()
}

// RenewExpiringCertificates checks active/pending auto-renew ACME certificates
// expiring within 30 days and renews them outside any SQLite write lock.
func RenewExpiringCertificates(ctx context.Context, d *sql.DB, notifier *Notifier, now time.Time) {
	cfg, err := GetACMEConfig(ctx, d)
	if err != nil || !cfg.HasCFAPIToken {
		return
	}
	cutoff := now.Unix() + acmeRenewWindowSecs
	retryCutoff := now.Unix() - acmeRetryCooldownSecs
	rows, err := d.QueryContext(ctx, `SELECT id, name FROM tls_certificates
		WHERE source='acme_cf' AND auto_renew=1
		  AND (not_after=0 OR not_after<=?)
		  AND (last_error='' OR updated_at<=?)
		ORDER BY not_after ASC, id ASC`, cutoff, retryCutoff)
	if err != nil {
		log.Printf("acme renewal scan: %v", err)
		return
	}
	type target struct {
		id   int64
		name string
	}
	var due []target
	for rows.Next() {
		var t target
		if err := rows.Scan(&t.id, &t.name); err == nil {
			due = append(due, t)
		}
	}
	rows.Close()

	issuer := defaultACMEIssuer()
	for _, t := range due {
		if ctx.Err() != nil {
			return
		}
		updated, err := issuer.Issue(ctx, d, t.id)
		if err != nil {
			log.Printf("acme auto-renew %q (#%d) failed: %v", t.name, t.id, err)
			if notifier != nil {
				notifier.Notify(Alert{
					Key:     fmt.Sprintf("acme-renew-fail:%d", t.id),
					Message: fmt.Sprintf("ACME 证书自动续期失败：%s（#%d）— %s", t.name, t.id, SanitizeACMEError(err)),
				})
			}
			continue
		}
		if notifier != nil {
			notifier.Notify(Alert{
				Key:     fmt.Sprintf("acme-renew-ok:%d:%d", t.id, updated.NotAfter),
				Message: fmt.Sprintf("ACME 证书自动续期成功：%s（到期 %s），关联节点将在下次心跳自动热加载", t.name, time.Unix(updated.NotAfter, 0).UTC().Format("2006-01-02")),
			})
		}
	}
}
