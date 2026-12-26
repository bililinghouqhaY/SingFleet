package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"singfleet/server/internal/db"
)

var mrsBackupKeys = []string{"mrs_global_config", "panel_domain", "sub_domain", "panel_proxy_group", "panel_node_filter", "panel_group_hidden", "mrs_global_updated_at"}

var subBackupKeys = []string{"sub_global_config", "sub_global_updated_at", "clash_template_yaml", "sub_enable_ipv6", "sub_enable_fakeip", "panel_domain", "sub_domain", "panel_proxy_group", "panel_node_filter", "panel_group_hidden"}

func mrsBackupKey(k string) bool {
	return slices.Contains(mrsBackupKeys, k)
}

func subBackupKey(k string) bool {
	return slices.Contains(subBackupKeys, k)
}

func scopeIncludesSetting(scope, k string) bool {
	switch scope {
	case "full":
		return true
	case "mrs":
		return mrsBackupKey(k)
	case "sub":
		return subBackupKey(k)
	default:
		return false
	}
}

func backupScope(scope string) (string, error) {
	switch scope {
	case "", "full":
		return "full", nil
	case "mrs":
		return "mrs", nil
	case "sub":
		return "sub", nil
	default:
		return "", invalidBackup("unknown backup scope")
	}
}

type backupTable struct {
	name  string
	rows  *[]db.Record
	order string
}

func (b *Backup) tables() []backupTable {
	return []backupTable{{"nodes", &b.Nodes, "id"}, {"endpoints", &b.Endpoints, "id"}, {"users", &b.Users, "id"}, {"singbox_releases", &b.Releases, "version,arch"}, {"agent_releases", &b.AgentReleases, "version,arch"}}
}

func (b *Backup) extendedFullTables() []struct {
	table   backupTable
	present bool
} {
	return []struct {
		table   backupTable
		present bool
	}{
		{backupTable{"admins", &b.Admins, "id"}, b.hasAdmins || len(b.Admins) > 0},
		{backupTable{"passkey_credentials", &b.PasskeyCredentials, "id"}, b.hasPasskeyCredentials || len(b.PasskeyCredentials) > 0},
		{backupTable{"user_passkey_credentials", &b.UserPasskeyCredentials, "id"}, b.hasUserPasskeyCredentials || len(b.UserPasskeyCredentials) > 0},
		{backupTable{"tls_certificates", &b.TLSCertificates, "id"}, b.hasTLSCertificates || len(b.TLSCertificates) > 0},
		{backupTable{"egress_proxies", &b.EgressProxies, "id"}, b.hasEgressProxies || len(b.EgressProxies) > 0},
	}
}

func captureBackup(ctx context.Context, tx *sql.Tx, scope string, now time.Time) (*Backup, error) {
	scope, err := backupScope(scope)
	if err != nil {
		return nil, err
	}
	b := &Backup{Format: backupFormat, Scope: scope, CreatedAt: now.Unix(), Settings: map[string]string{}, Overrides: map[string]backupOverride{}}
	if scope == "full" || scope == "sub" {
		b.SubOverrides = map[string]backupOverride{}
		b.hasSubOverrides = true
	}
	settings, err := db.Rows(ctx, tx, "SELECT key,value FROM system_settings")
	if err != nil {
		return nil, err
	}
	for _, row := range settings {
		k := row["key"].(string)
		if k == "_sub_audit_key" {
			continue
		}
		if scopeIncludesSetting(scope, k) {
			b.Settings[k] = row["value"].(string)
		}
	}
	for _, table := range b.tables() {
		*table.rows = []db.Record{}
		if scope == "full" {
			*table.rows, err = db.Rows(ctx, tx, "SELECT * FROM "+table.name+" ORDER BY "+table.order)
			if err != nil {
				return nil, err
			}
		}
	}
	if scope == "full" {
		b.hasAdmins = true
		b.hasPasskeyCredentials = true
		b.hasUserPasskeyCredentials = true
		b.hasTLSCertificates = true
		b.hasEgressProxies = true
		for _, ext := range b.extendedFullTables() {
			*ext.table.rows = []db.Record{}
			*ext.table.rows, err = db.Rows(ctx, tx, "SELECT * FROM "+ext.table.name+" ORDER BY "+ext.table.order)
			if err != nil {
				return nil, err
			}
		}
	}
	if scope == "full" || scope == "mrs" {
		rows, err := tx.QueryContext(ctx, `SELECT u.uid,m.enabled,m.mode,m.node_prefix,m.config_json,m.updated_at
 FROM user_mrs_configs m JOIN users u ON m.user_id=u.id`)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var uid string
			var v backupOverride
			if err = rows.Scan(&uid, &v.Enabled, &v.Mode, &v.Prefix, &v.Config, &v.UpdatedAt); err != nil {
				return nil, err
			}
			b.Overrides[uid] = v
		}
		if err = rows.Err(); err != nil {
			return nil, err
		}
	}
	if scope == "full" || scope == "sub" {
		subRows, err := tx.QueryContext(ctx, `SELECT u.uid,m.enabled,m.mode,m.node_prefix,m.config_json,m.updated_at
 FROM user_sub_configs m JOIN users u ON m.user_id=u.id`)
		if err != nil {
			return nil, err
		}
		defer subRows.Close()
		for subRows.Next() {
			var uid string
			var v backupOverride
			if err = subRows.Scan(&uid, &v.Enabled, &v.Mode, &v.Prefix, &v.Config, &v.UpdatedAt); err != nil {
				return nil, err
			}
			b.SubOverrides[uid] = v
		}
		if err = subRows.Err(); err != nil {
			return nil, err
		}
	}
	layerScopes := []string{}
	if scope == "full" || scope == "mrs" {
		layerScopes = append(layerScopes, "mrs")
	}
	if scope == "full" || scope == "sub" {
		layerScopes = append(layerScopes, "sub")
	}
	for _, ls := range layerScopes {
		lRows, err := tx.QueryContext(ctx, `SELECT id,scope,name,description,enabled,sort_order,config_json,updated_at
 FROM mrs_layers WHERE scope=? ORDER BY sort_order ASC, id ASC`, ls)
		if err != nil {
			return nil, err
		}
		type rawLayer struct {
			id int64
			bl backupLayer
		}
		var captured []rawLayer
		for lRows.Next() {
			var rl rawLayer
			if err = lRows.Scan(&rl.id, &rl.bl.Scope, &rl.bl.Name, &rl.bl.Description, &rl.bl.Enabled, &rl.bl.SortOrder, &rl.bl.Config, &rl.bl.UpdatedAt); err != nil {
				lRows.Close()
				return nil, err
			}
			rl.bl.UserUIDs = []string{}
			captured = append(captured, rl)
		}
		if err = lRows.Err(); err != nil {
			lRows.Close()
			return nil, err
		}
		lRows.Close()
		for i := range captured {
			uRows, err := tx.QueryContext(ctx, `SELECT u.uid FROM user_mrs_layers ul JOIN users u ON u.id=ul.user_id WHERE ul.layer_id=? ORDER BY u.uid ASC`, captured[i].id)
			if err != nil {
				return nil, err
			}
			for uRows.Next() {
				var uid string
				if err = uRows.Scan(&uid); err != nil {
					uRows.Close()
					return nil, err
				}
				captured[i].bl.UserUIDs = append(captured[i].bl.UserUIDs, uid)
			}
			if err = uRows.Err(); err != nil {
				uRows.Close()
				return nil, err
			}
			uRows.Close()
			b.MRSLayers = append(b.MRSLayers, captured[i].bl)
		}
	}
	return b, nil
}

type BackupSnapshot struct {
	ID        int64       `json:"id"`
	Label     string      `json:"label"`
	Kind      string      `json:"kind"`
	Scope     string      `json:"scope"`
	SHA256    string      `json:"sha256"`
	Size      int         `json:"size_bytes"`
	Stats     BackupStats `json:"stats"`
	CreatedBy string      `json:"created_by"`
	CreatedAt int64       `json:"created_at"`
}

func createSnapshot(ctx context.Context, tx *sql.Tx, label, kind, scope, by string, now time.Time) (BackupSnapshot, error) {
	var s BackupSnapshot
	b, err := captureBackup(ctx, tx, scope, now)
	if err != nil {
		return s, err
	}
	gz, err := b.compress()
	if err != nil {
		return s, err
	}
	if strings.TrimSpace(label) == "" {
		label = b.Scope + " " + now.UTC().Format(time.RFC3339)
	}
	s = BackupSnapshot{Label: label, Kind: kind, Scope: b.Scope, SHA256: b.SHA256, Size: len(gz), Stats: b.Stats(), CreatedBy: by, CreatedAt: now.Unix()}
	stats, err := json.Marshal(s.Stats)
	if err != nil {
		return s, err
	}
	err = tx.QueryRowContext(ctx, `INSERT INTO config_snapshots(label,kind,scope,sha256,size_bytes,stats_json,payload_gz,created_by,created_at)
 VALUES(?,?,?,?,?,?,?,?,?) RETURNING id`, s.Label, s.Kind, s.Scope, s.SHA256, s.Size, string(stats), gz, s.CreatedBy, s.CreatedAt).Scan(&s.ID)
	if err == nil && kind != "manual" {
		err = pruneSnapshotCount(ctx, tx, kind)
	}
	return s, err
}

func pruneSnapshotCount(ctx context.Context, tx *sql.Tx, kind string) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM config_snapshots WHERE id IN (SELECT id FROM config_snapshots
 WHERE kind=? ORDER BY created_at DESC,id DESC LIMIT -1 OFFSET 20)`, kind)
	return err
}

func CreateBackupSnapshot(ctx context.Context, d *sql.DB, label, scope, by string) (BackupSnapshot, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return BackupSnapshot{}, err
	}
	defer tx.Rollback()
	s, err := createSnapshot(ctx, tx, label, "manual", scope, by, time.Now())
	if err != nil {
		return s, err
	}
	return s, tx.Commit()
}

func ListBackupSnapshots(ctx context.Context, d *sql.DB) ([]BackupSnapshot, error) {
	rows, err := d.QueryContext(ctx, `SELECT id,label,kind,scope,sha256,size_bytes,stats_json,created_by,created_at
 FROM config_snapshots ORDER BY created_at DESC,id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BackupSnapshot{}
	for rows.Next() {
		var s BackupSnapshot
		var stats string
		if err = rows.Scan(&s.ID, &s.Label, &s.Kind, &s.Scope, &s.SHA256, &s.Size, &stats, &s.CreatedBy, &s.CreatedAt); err != nil {
			return nil, err
		}
		if err = json.Unmarshal([]byte(stats), &s.Stats); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func ExportBackup(ctx context.Context, d *sql.DB, id int64, scope string) ([]byte, string, error) {
	if id > 0 {
		var gz []byte
		err := d.QueryRowContext(ctx, "SELECT payload_gz,scope FROM config_snapshots WHERE id=?", id).Scan(&gz, &scope)
		return gz, scope, err
	}
	tx, err := d.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, "", err
	}
	defer tx.Rollback()
	b, err := captureBackup(ctx, tx, scope, time.Now())
	if err != nil {
		return nil, "", err
	}
	gz, err := b.compress()
	return gz, b.Scope, err
}

func scheduledBackup(ctx context.Context, tx *sql.Tx, now time.Time) error {
	day := now.UTC().Truncate(24 * time.Hour)
	var exists bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM config_snapshots WHERE kind='scheduled' AND created_at>=? AND created_at<?)", day.Unix(), day.Add(24*time.Hour).Unix()).Scan(&exists); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM config_snapshots WHERE kind='scheduled' AND created_at<?", now.AddDate(0, 0, -14).Unix()); err != nil {
		return err
	}
	if err := pruneSnapshotCount(ctx, tx, "auto_pre_restore"); err != nil {
		return err
	}
	if exists {
		return pruneSnapshotCount(ctx, tx, "scheduled")
	}
	_, err := createSnapshot(ctx, tx, "Daily snapshot "+day.Format("2006-01-02"), "scheduled", "full", "scheduler", now)
	return err
}

// Column names come exclusively from the application schema. No backup key
// can select a table, column or SQL expression. Bind integers without a
// float64 round trip so counters and IDs retain all 64 bits.
func writeBackupTable(ctx context.Context, tx *sql.Tx, table backupTable, upsert, preserveLocalPasskeyState bool) error {
	rows, err := tx.QueryContext(ctx, "SELECT * FROM "+table.name+" LIMIT 0")
	if err != nil {
		return err
	}
	columns, err := rows.ColumnTypes()
	rows.Close()
	if err != nil {
		return err
	}
	names := make([]string, len(columns))
	marks := make([]string, len(columns))
	var updates []string
	for i, c := range columns {
		names[i] = c.Name()
		marks[i] = "?" + strconv.Itoa(i+1)
		if names[i] != "id" {
			value := "excluded." + names[i]
			if preserveLocalPasskeyState && table.name == "users" && slices.Contains([]string{"must_enroll_passkey", "init_password_hash", "init_password_expires_at"}, names[i]) {
				// Legacy backups omit user_passkey_credentials: keep local enrollment
				// state for matching UIDs that already have registered passkeys.
				value = "CASE WHEN EXISTS(SELECT 1 FROM user_passkey_credentials WHERE user_id=users.id) THEN users." + names[i] + " ELSE " + value + " END"
			}
			updates = append(updates, names[i]+"="+value)
		}
	}
	if upsert && table.name == "users" {
		// Keep a matching UID's local ID. For a new UID use the source ID
		// when available, otherwise let SQLite allocate a free primary key.
		idIndex := slices.Index(names, "id")
		id, uid := marks[idIndex], marks[slices.Index(names, "uid")]
		marks[idIndex] = "coalesce((SELECT id FROM users WHERE uid=" + uid + "), (SELECT " + id + " WHERE NOT EXISTS(SELECT 1 FROM users WHERE id=" + id + ")))"
	}
	stmt := "INSERT INTO " + table.name + "(" + strings.Join(names, ",") + ") VALUES(" + strings.Join(marks, ",") + ")"
	if upsert && (table.name == "nodes" || table.name == "endpoints" || table.name == "users") {
		stmt += " ON CONFLICT(id) DO UPDATE SET " + strings.Join(updates, ",")
	}
	prepared, err := tx.PrepareContext(ctx, stmt)
	if err != nil {
		return err
	}
	defer prepared.Close()
	for _, row := range *table.rows {
		if row != nil {
			// Supply legacy defaults for newer columns without mutating the checksummed snapshot.
			cloned := false
			cloneRow := func() {
				if !cloned {
					row = maps.Clone(row)
					cloned = true
				}
			}
			setDefault := func(k string, v any) {
				if _, ok := row[k]; !ok {
					cloneRow()
					row[k] = v
				}
			}
			normalizeShortID := func(tableName string) error {
				rawVal, exists := row["reality_short_id"]
				if !exists || rawVal == nil {
					return nil
				}
				rawSID, ok := rawVal.(string)
				if !ok {
					return invalidBackup("expected text in " + tableName + ".reality_short_id")
				}
				trimmed := strings.TrimSpace(rawSID)
				if trimmed == "" {
					if rawSID != "" {
						cloneRow()
						row["reality_short_id"] = ""
					}
					return nil
				}
				if !db.ValidRealityShortID(trimmed) {
					return invalidBackup("invalid " + tableName + " reality_short_id")
				}
				normalized := strings.ToLower(trimmed)
				if normalized != rawSID {
					cloneRow()
					row["reality_short_id"] = normalized
				}
				return nil
			}
			switch table.name {
			case "admins":
				setDefault("auth_revision", json.Number("0"))
			case "nodes":
				setDefault("sort_order", json.Number("100"))
				setDefault("desired_agent_version", "")
				setDefault("probe_requested_at", json.Number("0"))
				setDefault("last_tcp_conns", json.Number("0"))
				setDefault("last_udp_conns", json.Number("0"))
			case "endpoints":
				setDefault("anytls_padding_scheme", "")
				setDefault("relay_managed", json.Number("0"))
				setDefault("relay_listen_port", json.Number("0"))
				setDefault("relay_target_host", "")
				setDefault("relay_target_port", json.Number("0"))
				setDefault("tls_cert_id", nil)
				setDefault("egress_proxy_id", nil)
				if err := normalizeShortID("endpoints"); err != nil {
					return err
				}
				if row["relay_managed"] == json.Number("1") {
					host, _ := row["relay_target_host"].(string)
					normalized, err := NormalizeRelayTargetHost(host)
					if err != nil || row["relay_node_id"] == nil {
						return invalidBackup("invalid managed relay destination")
					}
					if normalized != host {
						cloneRow()
						row["relay_target_host"] = normalized
					}
				}
			case "users":
				setDefault("anytls_password", "")
				setDefault("reality_short_id", "")
				if err := normalizeShortID("users"); err != nil {
					return err
				}
			}
		}
		if len(row) != len(names) {
			return invalidBackup("incorrect columns in " + table.name)
		}
		args := make([]any, len(columns))
		for i, col := range columns {
			value, ok := row[names[i]]
			if !ok {
				return invalidBackup("missing column in " + table.name)
			}
			if value == nil && (names[i] == "relay_node_id" || names[i] == "tls_cert_id" || names[i] == "egress_proxy_id") {
				continue
			}
			switch col.DatabaseTypeName() {
			case "TEXT":
				s, ok := value.(string)
				if !ok {
					return invalidBackup("expected text in " + table.name + "." + names[i])
				}
				args[i] = s
			case "INTEGER", "REAL":
				n, ok := value.(json.Number)
				if !ok {
					return invalidBackup("expected number in " + table.name + "." + names[i])
				}
				if col.DatabaseTypeName() == "INTEGER" {
					var integer int64
					integer, err = n.Int64()
					if table.name == "nodes" && (names[i] == "last_tcp_conns" || names[i] == "last_udp_conns") {
						integer = clampConnectionCount(integer)
					}
					args[i] = integer
				} else {
					args[i], err = n.Float64()
				}
				if err != nil {
					return invalidBackup("invalid number in " + table.name)
				}
			default:
				return fmt.Errorf("unsupported backup column type %q", col.DatabaseTypeName())
			}
		}
		if _, err = prepared.ExecContext(ctx, args...); err != nil {
			return err
		}
	}
	return nil
}

func (b *Backup) validateFull(ctx context.Context) error {
	d, err := db.BackupValidationDB(ctx)
	if err != nil {
		return err
	}
	defer d.Close()
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Validate tls_certificates and egress_proxies before endpoints so FKs resolve cleanly.
	if b.hasTLSCertificates || len(b.TLSCertificates) > 0 {
		if err = writeBackupTable(ctx, tx, backupTable{"tls_certificates", &b.TLSCertificates, "id"}, false, false); err != nil {
			if errors.Is(err, ErrBackup) {
				return err
			}
			return invalidBackup("invalid or conflicting tls_certificates row")
		}
	}
	if b.hasEgressProxies || len(b.EgressProxies) > 0 {
		if err = writeBackupTable(ctx, tx, backupTable{"egress_proxies", &b.EgressProxies, "id"}, false, false); err != nil {
			if errors.Is(err, ErrBackup) {
				return err
			}
			return invalidBackup("invalid or conflicting egress_proxies row")
		}
	}
	for _, table := range b.tables() {
		if err = writeBackupTable(ctx, tx, table, false, false); err != nil {
			if errors.Is(err, ErrBackup) {
				return err
			}
			return invalidBackup("invalid or conflicting " + table.name + " row")
		}
	}
	for _, ext := range b.extendedFullTables() {
		if !ext.present || ext.table.name == "tls_certificates" || ext.table.name == "egress_proxies" {
			continue
		}
		if err = writeBackupTable(ctx, tx, ext.table, false, false); err != nil {
			if errors.Is(err, ErrBackup) {
				return err
			}
			return invalidBackup("invalid or conflicting " + ext.table.name + " row")
		}
	}
	var sidCollision bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1 FROM users u JOIN endpoints e
		ON u.reality_short_id<>'' AND e.reality_short_id<>'' AND lower(u.reality_short_id)=lower(e.reality_short_id)
	)`).Scan(&sidCollision)
	if err != nil {
		return err
	}
	if sidCollision {
		return invalidBackup("user reality_short_id collides with endpoint reality_short_id")
	}
	var conflict bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM
 (SELECT sub_token AS token FROM users UNION ALL SELECT mrs_token FROM users WHERE mrs_token!=''
 UNION ALL SELECT key FROM json_each(?)) GROUP BY token HAVING count(*)>1)`, b.Settings["legacy_tier_tokens"]).Scan(&conflict)
	if err != nil || conflict {
		return invalidBackup("invalid or conflicting subscription tokens")
	}
	for uid := range b.Overrides {
		var id int64
		if err = tx.QueryRowContext(ctx, "SELECT id FROM users WHERE uid=?", uid).Scan(&id); err != nil {
			return invalidBackup("MRS override has unknown UID")
		}
	}
	for uid := range b.SubOverrides {
		var id int64
		if err = tx.QueryRowContext(ctx, "SELECT id FROM users WHERE uid=?", uid).Scan(&id); err != nil {
			return invalidBackup("standard subscription override has unknown UID")
		}
	}
	return nil
}

// Free unique values before assigning restored values so swaps between
// existing rows work. Keep the original rows (and their dependent history)
// for identities present on both sides of the restore.
func (b *Backup) prepareFullRestore(ctx context.Context, tx *sql.Tx) error {
	hasAuthPasskeys := b.hasUserPasskeyCredentials || len(b.UserPasskeyCredentials) > 0
	for _, entry := range []struct {
		table, key string
		rows       []db.Record
	}{
		{"endpoints", "id", b.Endpoints}, {"nodes", "id", b.Nodes}, {"users", "uid", b.Users},
	} {
		keys := make([]any, 0, len(entry.rows))
		for _, row := range entry.rows {
			keys = append(keys, row[entry.key])
		}
		encoded, err := json.Marshal(keys)
		if err != nil {
			return err
		}
		absent := entry.key + " NOT IN (SELECT value FROM json_each(?))"
		if entry.table == "users" {
			// Authoritative full backups (which carry user_passkey_credentials and
			// are guarded by an auto_pre_restore snapshot) must be able to roll back
			// cleanly even if newer users enrolled passkeys since the snapshot was taken.
			if !hasAuthPasskeys {
				var protected bool
				if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM users WHERE "+absent+" AND id IN (SELECT user_id FROM user_passkey_credentials))", string(encoded)).Scan(&protected); err != nil {
					return err
				}
				if protected {
					return invalidBackup("full restore would remove a user with a registered passkey")
				}
			}
		}
		if _, err = tx.ExecContext(ctx, "DELETE FROM "+entry.table+" WHERE "+absent, string(encoded)); err != nil {
			return err
		}
	}
	for _, stmt := range []string{
		"UPDATE nodes SET code=hex(randomblob(24)),node_token=hex(randomblob(24))",
		"UPDATE endpoints SET name=hex(randomblob(24)),inbound_tag=hex(randomblob(24)),tag_suffix=hex(randomblob(24))",
		"UPDATE users SET username=hex(randomblob(24)),sub_token=hex(randomblob(24)),mrs_token='',proxy_uuid=hex(randomblob(24)),hy2_password=hex(randomblob(24)),anytls_password='',reality_short_id=''",
		"DELETE FROM singbox_releases",
		"DELETE FROM agent_releases",
	} {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

func remapUserIDRows(rows []db.Record, idMap map[int64]int64, allowNil bool) ([]db.Record, error) {
	if len(rows) == 0 {
		return []db.Record{}, nil
	}
	out := make([]db.Record, len(rows))
	for i, row := range rows {
		cloned := maps.Clone(row)
		rawID, exists := cloned["user_id"]
		if !exists || rawID == nil {
			if !allowNil {
				return nil, invalidBackup("missing user_id in backup row")
			}
			out[i] = cloned
			continue
		}
		n, ok := rawID.(json.Number)
		if !ok {
			return nil, invalidBackup("invalid user_id in backup row")
		}
		oldID, err := n.Int64()
		if err != nil {
			return nil, invalidBackup("invalid user_id in backup row")
		}
		if mappedID, found := idMap[oldID]; found {
			cloned["user_id"] = json.Number(strconv.FormatInt(mappedID, 10))
		}
		out[i] = cloned
	}
	return out, nil
}

func (b *Backup) apply(ctx context.Context, tx *sql.Tx, scope string) (BackupStats, []string, error) {
	stats := BackupStats{}
	warnings := []string{}
	hasAuthPasskeys := b.hasUserPasskeyCredentials || len(b.UserPasskeyCredentials) > 0
	hasAdmins := b.hasAdmins || len(b.Admins) > 0
	hasAdminPasskeys := b.hasPasskeyCredentials || len(b.PasskeyCredentials) > 0
	hasTLSCerts := b.hasTLSCertificates || len(b.TLSCertificates) > 0
	hasEgressProxies := b.hasEgressProxies || len(b.EgressProxies) > 0
	hasVaultKey := b.Settings["_vault_key"] != ""
	switch scope {
	case "full":
		if err := b.prepareFullRestore(ctx, tx); err != nil {
			return stats, nil, err
		}
		if hasTLSCerts {
			if _, err := tx.ExecContext(ctx, "DELETE FROM tls_certificates"); err != nil {
				return stats, nil, err
			}
			if err := writeBackupTable(ctx, tx, backupTable{"tls_certificates", &b.TLSCertificates, "id"}, false, false); err != nil {
				return stats, nil, err
			}
		}
		if hasEgressProxies {
			if _, err := tx.ExecContext(ctx, "DELETE FROM egress_proxies"); err != nil {
				return stats, nil, err
			}
			if err := writeBackupTable(ctx, tx, backupTable{"egress_proxies", &b.EgressProxies, "id"}, false, false); err != nil {
				return stats, nil, err
			}
		}
		for _, table := range b.tables() {
			if err := writeBackupTable(ctx, tx, table, true, !hasAuthPasskeys); err != nil {
				return stats, nil, err
			}
		}
		// Build source user_id -> restored local user_id map by UID so child tables
		// remain FK-consistent even when matching UIDs retained local primary keys.
		userIDMap := make(map[int64]int64, len(b.Users))
		for _, row := range b.Users {
			uid, _ := row["uid"].(string)
			n, ok := row["id"].(json.Number)
			if !ok || uid == "" {
				continue
			}
			oldID, err := n.Int64()
			if err != nil {
				continue
			}
			var newID int64
			if err := tx.QueryRowContext(ctx, "SELECT id FROM users WHERE uid=?", uid).Scan(&newID); err != nil {
				return stats, nil, err
			}
			userIDMap[oldID] = newID
		}
		if hasAdmins {
			if hasAdminPasskeys {
				if _, err := tx.ExecContext(ctx, "DELETE FROM passkey_credentials"); err != nil {
					return stats, nil, err
				}
			}
			if _, err := tx.ExecContext(ctx, "DELETE FROM admins"); err != nil {
				return stats, nil, err
			}
			if err := writeBackupTable(ctx, tx, backupTable{"admins", &b.Admins, "id"}, false, false); err != nil {
				return stats, nil, err
			}
			if hasAdminPasskeys {
				if err := writeBackupTable(ctx, tx, backupTable{"passkey_credentials", &b.PasskeyCredentials, "id"}, false, false); err != nil {
					return stats, nil, err
				}
				// Re-apply the exact captured auth_revision after passkey_credentials
				// insert triggers run, so restored revision state matches the backup.
				for _, adminRow := range b.Admins {
					idNum, okID := adminRow["id"].(json.Number)
					if !okID {
						continue
					}
					adminID, err := idNum.Int64()
					if err != nil {
						continue
					}
					var rev int64
					if revNum, okRev := adminRow["auth_revision"].(json.Number); okRev {
						rev, _ = revNum.Int64()
					}
					if _, err := tx.ExecContext(ctx, "UPDATE admins SET auth_revision=? WHERE id=?", rev, adminID); err != nil {
						return stats, nil, err
					}
				}
			}
		}
		if hasAuthPasskeys {
			if _, err := tx.ExecContext(ctx, "DELETE FROM user_passkey_credentials"); err != nil {
				return stats, nil, err
			}
			remapped, err := remapUserIDRows(b.UserPasskeyCredentials, userIDMap, false)
			if err != nil {
				return stats, nil, err
			}
			if err := writeBackupTable(ctx, tx, backupTable{"user_passkey_credentials", &remapped, "id"}, false, false); err != nil {
				return stats, nil, err
			}
		} else {
			// Legacy full backup omits user_passkey_credentials. Detect any restored user
			// who would otherwise be locked out (must_enroll_passkey=0, no init password,
			// and zero local passkeys) and mark them for initial-password re-issuance.
			lockedRows, err := db.Rows(ctx, tx, `SELECT id, username FROM users
				WHERE must_enroll_passkey=0 AND init_password_hash=''
				AND NOT EXISTS(SELECT 1 FROM user_passkey_credentials WHERE user_id=users.id)
				ORDER BY id`)
			if err != nil {
				return stats, nil, err
			}
			if len(lockedRows) > 0 {
				var names []string
				for _, row := range lockedRows {
					if _, err := tx.ExecContext(ctx, "UPDATE users SET must_enroll_passkey=1 WHERE id=?", row["id"]); err != nil {
						return stats, nil, err
					}
					if name, ok := row["username"].(string); ok && name != "" {
						names = append(names, name)
					}
				}
				warnings = append(warnings, "Legacy backup omits user_passkey_credentials; re-issue initial passwords for users without passkeys: "+strings.Join(names, ", "))
			}
		}
		missingAnyTLS, err := db.Rows(ctx, tx, "SELECT id FROM users WHERE anytls_password=''")
		if err != nil {
			return stats, nil, err
		}
		for _, row := range missingAnyTLS {
			if _, err := tx.ExecContext(ctx, "UPDATE users SET anytls_password=? WHERE id=?", db.Token(), row["id"]); err != nil {
				return stats, nil, err
			}
		}
		missingShortID, err := db.Rows(ctx, tx, "SELECT id FROM users WHERE reality_short_id=''")
		if err != nil {
			return stats, nil, err
		}
		for _, row := range missingShortID {
			sid, err := db.FreshRealityShortID(ctx, tx)
			if err != nil {
				return stats, nil, err
			}
			if _, err := tx.ExecContext(ctx, "UPDATE users SET reality_short_id=? WHERE id=?", sid, row["id"]); err != nil {
				return stats, nil, err
			}
		}
		stats.Nodes, stats.Endpoints, stats.Users = len(b.Nodes), len(b.Endpoints), len(b.Users)
		preserveKeys := []string{"'_sub_audit_key'"}
		if !hasVaultKey {
			preserveKeys = append(preserveKeys, "'_vault_key'")
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM system_settings WHERE key NOT IN ("+strings.Join(preserveKeys, ",")+")"); err != nil {
			return stats, nil, err
		}
	case "mrs":
		for _, key := range mrsBackupKeys {
			if _, err := tx.ExecContext(ctx, "DELETE FROM system_settings WHERE key=?", key); err != nil {
				return stats, nil, err
			}
		}
	case "sub":
		for _, key := range subBackupKeys {
			if _, err := tx.ExecContext(ctx, "DELETE FROM system_settings WHERE key=?", key); err != nil {
				return stats, nil, err
			}
		}
	}
	for key, value := range b.Settings {
		if key == "_sub_audit_key" || (key == "_vault_key" && !hasVaultKey) || !scopeIncludesSetting(scope, key) {
			continue
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO system_settings(key,value) VALUES(?,?)", key, value); err != nil {
			return stats, nil, err
		}
		stats.Settings++
	}
	if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO system_settings(key,value) VALUES('panel_group_hidden','true')"); err != nil {
		return stats, nil, err
	}
	if scope == "full" {
		for k, v := range db.Defaults {
			if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO system_settings(key,value) VALUES(?,?)", k, v); err != nil {
				return stats, nil, err
			}
		}
		for _, secretKey := range []string{"_member_descriptor_key", "_sub_audit_key", "_vault_key"} {
			if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO system_settings(key,value) VALUES(?,?)", secretKey, db.Token()); err != nil {
				return stats, nil, err
			}
		}
	}
	if scope == "full" || scope == "mrs" {
		if _, err := tx.ExecContext(ctx, "DELETE FROM user_mrs_configs"); err != nil {
			return stats, nil, err
		}
		for uid, v := range b.Overrides {
			result, err := tx.ExecContext(ctx, `INSERT INTO user_mrs_configs(user_id,enabled,mode,node_prefix,config_json,updated_at)
 SELECT id,?,?,?,?,? FROM users WHERE uid=?`, v.Enabled, v.Mode, v.Prefix, v.Config, v.UpdatedAt, uid)
			if err != nil {
				return stats, nil, err
			}
			n, err := result.RowsAffected()
			if err != nil {
				return stats, nil, err
			}
			if n == 0 {
				warnings = append(warnings, "Skipped unknown user UID "+uid)
			}
			stats.Overrides += int(n)
		}
	}
	if scope == "full" || scope == "sub" {
		if b.hasSubOverrides || len(b.SubOverrides) > 0 {
			if _, err := tx.ExecContext(ctx, "DELETE FROM user_sub_configs"); err != nil {
				return stats, nil, err
			}
			for uid, v := range b.SubOverrides {
				result, err := tx.ExecContext(ctx, `INSERT INTO user_sub_configs(user_id,enabled,mode,node_prefix,config_json,updated_at)
 SELECT id,?,?,?,?,? FROM users WHERE uid=?`, v.Enabled, v.Mode, v.Prefix, v.Config, v.UpdatedAt, uid)
				if err != nil {
					return stats, nil, err
				}
				n, err := result.RowsAffected()
				if err != nil {
					return stats, nil, err
				}
				if n == 0 {
					warnings = append(warnings, "Skipped unknown user UID "+uid)
				}
				stats.SubOverrides += int(n)
			}
		} else {
			warnings = append(warnings, "Backup omits user_sub_configs; preserved existing standard subscription overrides")
		}
	}
	if len(b.MRSLayers) > 0 {
		scopesToRestore := map[string]bool{}
		if scope == "full" || scope == "mrs" {
			scopesToRestore["mrs"] = true
		}
		if scope == "full" || scope == "sub" {
			scopesToRestore["sub"] = true
		}
		for s := range scopesToRestore {
			if _, err := tx.ExecContext(ctx, "DELETE FROM mrs_layers WHERE scope=?", s); err != nil {
				return stats, nil, err
			}
		}
		for _, layer := range b.MRSLayers {
			if !scopesToRestore[layer.Scope] {
				continue
			}
			var layerID int64
			if err := tx.QueryRowContext(ctx, `INSERT INTO mrs_layers(scope,name,description,enabled,sort_order,config_json,updated_at)
 VALUES(?,?,?,?,?,?,?) RETURNING id`,
				layer.Scope, layer.Name, layer.Description, layer.Enabled, layer.SortOrder, layer.Config, layer.UpdatedAt,
			).Scan(&layerID); err != nil {
				return stats, nil, err
			}
			for _, uid := range layer.UserUIDs {
				if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO user_mrs_layers(user_id,layer_id) SELECT id,? FROM users WHERE uid=?`, layerID, uid); err != nil {
					return stats, nil, err
				}
			}
		}
	}
	return stats, warnings, nil
}

type RestoreResult struct {
	OK         bool           `json:"ok"`
	PreRestore BackupSnapshot `json:"pre_restore_snapshot"`
	Stats      BackupStats    `json:"restored_stats"`
	Warnings   []string       `json:"warnings"`
}

func RestoreBackup(ctx context.Context, d *sql.DB, b *Backup, scope, by string) (RestoreResult, error) {
	var result RestoreResult
	if scope == "" {
		scope = b.Scope
	}
	scope, err := backupScope(scope)
	if err != nil {
		return result, err
	}
	if b.Scope == "mrs" && scope != "mrs" {
		return result, invalidBackup("MRS backup can only restore MRS scope")
	}
	if b.Scope == "sub" && scope != "sub" {
		return result, invalidBackup("standard subscription backup can only restore sub scope")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "PRAGMA defer_foreign_keys = ON"); err != nil {
		return result, err
	}
	result.PreRestore, err = createSnapshot(ctx, tx, "Before restore", "auto_pre_restore", "full", by, time.Now())
	if err != nil {
		return result, err
	}
	if _, err = tx.ExecContext(ctx, "SAVEPOINT apply_backup"); err != nil {
		return result, err
	}
	result.Stats, result.Warnings, err = b.apply(ctx, tx, scope)
	if err != nil {
		// Keep the safety snapshot even if the target conflicts with a local credential.
		if _, rollbackErr := tx.ExecContext(ctx, "ROLLBACK TO apply_backup"); rollbackErr != nil {
			return result, rollbackErr
		}
		if commitErr := tx.Commit(); commitErr != nil {
			return result, commitErr
		}
		return result, err
	}
	if err = tx.Commit(); err != nil {
		return result, err
	}
	syncResetDayCache.Delete(d)
	result.OK = true
	return result, nil
}
