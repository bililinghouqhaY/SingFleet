package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"singplane/server/internal/db"
)

var (
	ErrLayerInput    = errors.New("invalid overlay layer")
	ErrLayerConflict = errors.New("overlay layer conflict")
)

func isSQLiteConstraint(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "UNIQUE constraint failed") || strings.Contains(msg, "constraint failed")
}

type MRSLayerCounts struct {
	Providers     int `json:"providers"`
	Proxies       int `json:"proxies"`
	Groups        int `json:"groups"`
	Rules         int `json:"rules"`
	RuleProviders int `json:"rule_providers"`
	DNS           int `json:"dns"`
}

type MRSLayerSummary struct {
	ID          int64          `json:"id"`
	Scope       string         `json:"scope"`
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Enabled     bool           `json:"enabled"`
	SortOrder   int            `json:"sort_order"`
	UserIDs     []int64        `json:"user_ids"`
	Counts      MRSLayerCounts `json:"counts"`
	CreatedAt   int64          `json:"created_at"`
	UpdatedAt   int64          `json:"updated_at"`
}

type MRSLayer struct {
	ID          int64           `json:"id"`
	Scope       string          `json:"scope"`
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Enabled     bool            `json:"enabled"`
	SortOrder   int             `json:"sort_order"`
	Override    UserMRSOverride `json:"override"`
	UserIDs     []int64         `json:"user_ids"`
	CreatedAt   int64           `json:"created_at"`
	UpdatedAt   int64           `json:"updated_at"`
}

type MRSLayerInput struct {
	Name              string           `json:"name"`
	Description       string           `json:"description"`
	Enabled           bool             `json:"enabled"`
	SortOrder         int              `json:"sort_order"`
	Override          *UserMRSOverride `json:"override"`
	UserIDs           []int64          `json:"user_ids"`
	ExpectedUpdatedAt *int64           `json:"expected_updated_at"`
}

func validateLayerScope(scope string) (string, error) {
	switch scope {
	case "mrs", "sub":
		return scope, nil
	default:
		return "", fmt.Errorf("%w: invalid scope %q", ErrLayerInput, scope)
	}
}

func normalizeLayerInput(in MRSLayerInput) (MRSLayerInput, error) {
	in.Name = strings.TrimSpace(in.Name)
	in.Description = strings.TrimSpace(in.Description)
	if in.Name == "" || len([]rune(in.Name)) > 64 || len(in.Name) > 64 || strings.IndexFunc(in.Name, unicode.IsControl) >= 0 {
		return in, fmt.Errorf("%w: layer name must be 1..64 characters without control characters", ErrLayerInput)
	}
	if len(in.Description) > 256 || strings.IndexFunc(in.Description, unicode.IsControl) >= 0 {
		return in, fmt.Errorf("%w: layer description must be <= 256 bytes without control characters", ErrLayerInput)
	}
	if in.SortOrder < 0 || in.SortOrder > 100000 {
		in.SortOrder = 100
	}
	if in.Override == nil {
		o := EmptyMRSOverride()
		in.Override = &o
	}
	in.Override.CustomConfig = nil
	in.Override.Normalize()
	if err := in.Override.checkLimits(); err != nil {
		return in, fmt.Errorf("%w: %v", ErrLayerInput, err)
	}
	seen := make(map[int64]bool, len(in.UserIDs))
	dedup := make([]int64, 0, len(in.UserIDs))
	for _, uid := range in.UserIDs {
		if uid <= 0 || seen[uid] {
			continue
		}
		seen[uid] = true
		dedup = append(dedup, uid)
	}
	slices.Sort(dedup)
	in.UserIDs = dedup
	return in, nil
}

func layerCounts(o UserMRSOverride) MRSLayerCounts {
	return MRSLayerCounts{
		Providers:     len(o.ProxyProviders),
		Proxies:       len(o.CustomProxies),
		Groups:        len(o.ExtraGroups),
		Rules:         len(o.ExtraRules),
		RuleProviders: len(o.ExtraRuleProviders),
		DNS:           len(o.ExtraFakeIPFilter) + len(o.ExtraNameserverPolicy) + len(o.ExtraHosts),
	}
}

func loadLayerUserMap(ctx context.Context, q db.Querier, scope string) (map[int64][]int64, error) {
	rows, err := q.QueryContext(ctx, `SELECT ul.layer_id, ul.user_id
		FROM user_mrs_layers ul
		JOIN mrs_layers l ON l.id=ul.layer_id
		WHERE l.scope=?
		ORDER BY ul.layer_id ASC, ul.user_id ASC`, scope)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]int64{}
	for rows.Next() {
		var layerID, userID int64
		if err := rows.Scan(&layerID, &userID); err != nil {
			return nil, err
		}
		out[layerID] = append(out[layerID], userID)
	}
	return out, rows.Err()
}

// UserMRSLayerIDsMap returns assigned layer IDs (ordered by layer sort_order, id) per user for the given scope.
func UserMRSLayerIDsMap(ctx context.Context, q db.Querier, scope string) (map[int64][]int64, error) {
	if _, err := validateLayerScope(scope); err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT ul.user_id, ul.layer_id
		FROM user_mrs_layers ul
		JOIN mrs_layers l ON l.id=ul.layer_id
		WHERE l.scope=?
		ORDER BY ul.user_id ASC, l.sort_order ASC, l.id ASC`, scope)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]int64{}
	for rows.Next() {
		var userID, layerID int64
		if err := rows.Scan(&userID, &layerID); err != nil {
			return nil, err
		}
		out[userID] = append(out[userID], layerID)
	}
	return out, rows.Err()
}

// ListMRSLayers returns all overlay layers for scope ordered by sort_order and id.
func ListMRSLayers(ctx context.Context, q db.Querier, scope string) ([]MRSLayerSummary, error) {
	if _, err := validateLayerScope(scope); err != nil {
		return nil, err
	}
	userMap, err := loadLayerUserMap(ctx, q, scope)
	if err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT id,scope,name,description,enabled,sort_order,config_json,created_at,updated_at
		FROM mrs_layers WHERE scope=? ORDER BY sort_order ASC, id ASC`, scope)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []MRSLayerSummary{}
	for rows.Next() {
		var s MRSLayerSummary
		var enabled int
		var raw string
		if err := rows.Scan(&s.ID, &s.Scope, &s.Name, &s.Description, &enabled, &s.SortOrder, &raw, &s.CreatedAt, &s.UpdatedAt); err != nil {
			return nil, err
		}
		s.Enabled = enabled != 0
		o := EmptyMRSOverride()
		if raw != "" {
			if err := json.Unmarshal([]byte(raw), &o); err != nil {
				return nil, err
			}
		}
		o.Normalize()
		s.Counts = layerCounts(o)
		s.UserIDs = userMap[s.ID]
		if s.UserIDs == nil {
			s.UserIDs = []int64{}
		}
		items = append(items, s)
	}
	return items, rows.Err()
}

// GetMRSLayer fetches a single overlay layer with full override config and bound user IDs.
func GetMRSLayer(ctx context.Context, q db.Querier, scope string, id int64) (MRSLayer, error) {
	if _, err := validateLayerScope(scope); err != nil {
		return MRSLayer{}, err
	}
	var layer MRSLayer
	var enabled int
	var raw string
	err := q.QueryRowContext(ctx, `SELECT id,scope,name,description,enabled,sort_order,config_json,created_at,updated_at
		FROM mrs_layers WHERE scope=? AND id=?`, scope, id).Scan(
		&layer.ID, &layer.Scope, &layer.Name, &layer.Description, &enabled, &layer.SortOrder, &raw, &layer.CreatedAt, &layer.UpdatedAt,
	)
	if err != nil {
		return MRSLayer{}, err
	}
	layer.Enabled = enabled != 0
	layer.Override = EmptyMRSOverride()
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &layer.Override); err != nil {
			return MRSLayer{}, err
		}
	}
	layer.Override.CustomConfig = nil
	layer.Override.Normalize()

	rows, err := q.QueryContext(ctx, "SELECT user_id FROM user_mrs_layers WHERE layer_id=? ORDER BY user_id ASC", id)
	if err != nil {
		return MRSLayer{}, err
	}
	defer rows.Close()
	layer.UserIDs = []int64{}
	for rows.Next() {
		var uid int64
		if err := rows.Scan(&uid); err != nil {
			return MRSLayer{}, err
		}
		layer.UserIDs = append(layer.UserIDs, uid)
	}
	return layer, rows.Err()
}

// LoadUserActiveMRSLayers returns enabled layers bound to userID for scope, ordered by sort_order and id.
func LoadUserActiveMRSLayers(ctx context.Context, q db.Querier, scope string, userID int64) ([]MRSLayer, error) {
	if userID <= 0 {
		return nil, nil
	}
	if _, err := validateLayerScope(scope); err != nil {
		return nil, err
	}
	query := `SELECT l.id,l.scope,l.name,l.description,l.enabled,l.sort_order,l.config_json,l.created_at,l.updated_at
		FROM user_mrs_layers ul
		JOIN mrs_layers l ON l.id=ul.layer_id
		WHERE ul.user_id=? AND l.scope=? AND l.enabled=1
		ORDER BY l.sort_order ASC, l.id ASC`
	return scanMRSLayers(ctx, q, query, userID, scope)
}

// LoadMRSLayersByIDs returns enabled layers matching ids for scope, ordered by sort_order and id.
func LoadMRSLayersByIDs(ctx context.Context, q db.Querier, scope string, ids []int64) ([]MRSLayer, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	if _, err := validateLayerScope(scope); err != nil {
		return nil, err
	}
	args := make([]any, 0, len(ids)+1)
	args = append(args, scope)
	placeholders := make([]string, 0, len(ids))
	seen := map[int64]bool{}
	for _, id := range ids {
		if id <= 0 || seen[id] {
			continue
		}
		seen[id] = true
		placeholders = append(placeholders, "?")
		args = append(args, id)
	}
	if len(placeholders) == 0 {
		return nil, nil
	}
	query := `SELECT id,scope,name,description,enabled,sort_order,config_json,created_at,updated_at
		FROM mrs_layers WHERE scope=? AND enabled=1 AND id IN (` + strings.Join(placeholders, ",") + `)
		ORDER BY sort_order ASC, id ASC`
	return scanMRSLayers(ctx, q, query, args...)
}

func scanMRSLayers(ctx context.Context, q db.Querier, query string, args ...any) ([]MRSLayer, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MRSLayer{}
	for rows.Next() {
		var layer MRSLayer
		var enabled int
		var raw string
		if err := rows.Scan(&layer.ID, &layer.Scope, &layer.Name, &layer.Description, &enabled, &layer.SortOrder, &raw, &layer.CreatedAt, &layer.UpdatedAt); err != nil {
			return nil, err
		}
		layer.Enabled = enabled != 0
		layer.Override = EmptyMRSOverride()
		if raw != "" {
			if err := json.Unmarshal([]byte(raw), &layer.Override); err != nil {
				return nil, err
			}
		}
		layer.Override.CustomConfig = nil
		layer.Override.Normalize()
		out = append(out, layer)
	}
	return out, rows.Err()
}

// ReplaceUserMRSLayers updates a user's assigned overlay layers within scope inside an active transaction.
func ReplaceUserMRSLayers(ctx context.Context, tx *sql.Tx, scope string, userID int64, layerIDs []int64) error {
	if _, err := validateLayerScope(scope); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_mrs_layers WHERE user_id=? AND layer_id IN (SELECT id FROM mrs_layers WHERE scope=?)`, userID, scope); err != nil {
		return err
	}
	seen := map[int64]bool{}
	for _, lid := range layerIDs {
		if lid <= 0 || seen[lid] {
			continue
		}
		seen[lid] = true
		var exists bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM mrs_layers WHERE id=? AND scope=?)", lid, scope).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return fmt.Errorf("%w: overlay layer %d not found in scope %s", ErrLayerInput, lid, scope)
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO user_mrs_layers(user_id,layer_id) VALUES(?,?)", userID, lid); err != nil {
			return err
		}
	}
	return nil
}

// SaveMRSLayer creates (when id==0) or updates (when id>0) an overlay layer and its bound users atomically.
func SaveMRSLayer(ctx context.Context, d *sql.DB, scope string, id int64, in MRSLayerInput) (MRSLayer, error) {
	if _, err := validateLayerScope(scope); err != nil {
		return MRSLayer{}, err
	}
	norm, err := normalizeLayerInput(in)
	if err != nil {
		return MRSLayer{}, err
	}

	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return MRSLayer{}, err
	}
	defer tx.Rollback()

	// Validate the layer draft on top of the current global config before persisting.
	previewReq := MRSPreviewRequest{LayerOverride: norm.Override}
	if scope == "sub" {
		if err := ValidateSubPublication(ctx, tx, previewReq); err != nil {
			return MRSLayer{}, err
		}
	} else {
		if err := ValidateMRSPublication(ctx, tx, previewReq); err != nil {
			return MRSLayer{}, err
		}
	}

	data, err := json.Marshal(norm.Override)
	if err != nil {
		return MRSLayer{}, err
	}
	enabledInt := 0
	if norm.Enabled {
		enabledInt = 1
	}

	var layerID, createdAt, updatedAt int64
	if id == 0 {
		err = tx.QueryRowContext(ctx, `INSERT INTO mrs_layers(scope,name,description,enabled,sort_order,config_json)
			VALUES(?,?,?,?,?,?) RETURNING id,created_at,updated_at`,
			scope, norm.Name, norm.Description, enabledInt, norm.SortOrder, string(data),
		).Scan(&layerID, &createdAt, &updatedAt)
		if err != nil {
			if isSQLiteConstraint(err) {
				return MRSLayer{}, fmt.Errorf("%w: overlay layer name %q already exists", ErrLayerConflict, norm.Name)
			}
			return MRSLayer{}, err
		}
	} else {
		var currentUpdated int64
		if err := tx.QueryRowContext(ctx, "SELECT updated_at FROM mrs_layers WHERE id=? AND scope=?", id, scope).Scan(&currentUpdated); err != nil {
			return MRSLayer{}, err
		}
		if norm.ExpectedUpdatedAt != nil && *norm.ExpectedUpdatedAt != currentUpdated {
			return MRSLayer{}, fmt.Errorf("%w: overlay layer has changed", ErrLayerConflict)
		}
		err = tx.QueryRowContext(ctx, `UPDATE mrs_layers SET
			name=?,description=?,enabled=?,sort_order=?,config_json=?,
			updated_at=max(unixepoch(),updated_at+1)
			WHERE id=? AND scope=? RETURNING id,created_at,updated_at`,
			norm.Name, norm.Description, enabledInt, norm.SortOrder, string(data), id, scope,
		).Scan(&layerID, &createdAt, &updatedAt)
		if err != nil {
			if isSQLiteConstraint(err) {
				return MRSLayer{}, fmt.Errorf("%w: overlay layer name %q already exists", ErrLayerConflict, norm.Name)
			}
			return MRSLayer{}, err
		}
	}

	if _, err := tx.ExecContext(ctx, "DELETE FROM user_mrs_layers WHERE layer_id=?", layerID); err != nil {
		return MRSLayer{}, err
	}
	for _, uid := range norm.UserIDs {
		var exists bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM users WHERE id=?)", uid).Scan(&exists); err != nil {
			return MRSLayer{}, err
		}
		if !exists {
			continue
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO user_mrs_layers(user_id,layer_id) VALUES(?,?)", uid, layerID); err != nil {
			return MRSLayer{}, err
		}
	}

	if err := tx.Commit(); err != nil {
		return MRSLayer{}, err
	}
	return GetMRSLayer(ctx, d, scope, layerID)
}

// DeleteMRSLayer removes an overlay layer and cascades its user assignments.
func DeleteMRSLayer(ctx context.Context, d *sql.DB, scope string, id int64) error {
	if _, err := validateLayerScope(scope); err != nil {
		return err
	}
	res, err := d.ExecContext(ctx, "DELETE FROM mrs_layers WHERE id=? AND scope=?", id, scope)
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
	return nil
}
