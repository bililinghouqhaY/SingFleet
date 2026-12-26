package service

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"sync"
	"time"
)

// Cache the last UTC calendar day on which quota resets were verified per *sql.DB
// so high-frequency agent heartbeats on the same UTC day avoid redundant reads/writes
// to _last_maintenance while still honoring virtual-time jumps across days.
var syncResetDayCache sync.Map // *sql.DB -> int64 (UTC day unix timestamp)

func Maintenance(ctx context.Context, d *sql.DB, now time.Time) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = maintainQuotaAndExpiry(ctx, tx, now, true); err != nil {
		return err
	}
	if err = pruneHistoricalTablesIfNewDay(ctx, tx, now); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	syncResetDayCache.Store(d, now.UTC().Truncate(24*time.Hour).Unix())
	// A failed snapshot must not roll back quota resets or expirations.
	backupTx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer backupTx.Rollback()
	if err = scheduledBackup(ctx, backupTx, now); err != nil {
		return err
	}
	return backupTx.Commit()
}

// maintainSyncHotPath runs only lightweight quota rollover and user expiration
// inside Billing.Sync, keeping expensive multi-table historical DELETE pruning
// strictly on the background Maintenance schedule.
func maintainSyncHotPath(ctx context.Context, d *sql.DB, tx *sql.Tx, now time.Time) (int64, error) {
	day := now.UTC().Truncate(24 * time.Hour).Unix()
	needQuotaCheck := true
	if cached, ok := syncResetDayCache.Load(d); ok && cached.(int64) == day {
		needQuotaCheck = false
	}
	if err := maintainQuotaAndExpiry(ctx, tx, now, needQuotaCheck); err != nil {
		return 0, err
	}
	return day, nil
}

// Compare the last completed sweep with each row's most recent UTC reset date.
// Days 29–31 clamp to the last calendar day in shorter months.
func maintainQuotaAndExpiry(ctx context.Context, tx *sql.Tx, now time.Time, checkQuotas bool) error {
	if checkQuotas {
		var previous int64
		if err := tx.QueryRowContext(ctx, "SELECT value FROM system_settings WHERE key='_last_maintenance'").Scan(&previous); err != nil {
			return err
		}
		if previous > now.Unix() {
			return nil
		}
		if !time.Unix(previous, 0).UTC().Truncate(24 * time.Hour).Equal(now.UTC().Truncate(24 * time.Hour)) {
			for _, r := range []struct{ table, day, assign string }{
				{"users", "reset_day", "upload_bytes=0, download_bytes=0, alert_80_sent=0, alert_100_sent=0, status=CASE status WHEN 'exceeded' THEN 'active' ELSE status END"},
				{"nodes", "CASE WHEN traffic_reset_day>0 THEN traffic_reset_day ELSE billing_reset_day END", "traffic_used_bytes=0, alert_80_sent=0, alert_98_sent=0, status=CASE status WHEN 'paused_quota' THEN 'active' ELSE status END"},
			} {
				for i := 0; i < 2; i++ {
					month := time.Date(now.UTC().Year(), now.UTC().Month()-time.Month(i), 1, 0, 0, 0, 0, time.UTC)
					lastDay := month.AddDate(0, 1, -1).Day()
					boundary := "(? + (min(" + r.day + ",?)-1)*86400)"
					stmt := "UPDATE " + r.table + " SET " + r.assign + " WHERE " + boundary + " > max(?,created_at) AND " + boundary + " <= ?"
					if _, err := tx.ExecContext(ctx, stmt, month.Unix(), lastDay, previous, month.Unix(), lastDay, now.Unix()); err != nil {
						return err
					}
				}
			}
			if _, err := tx.ExecContext(ctx, "UPDATE system_settings SET value=? WHERE key='_last_maintenance'", now.Unix()); err != nil {
				return err
			}
		}
	}
	_, err := tx.ExecContext(ctx, "UPDATE users SET status='expired', updated_at=? WHERE expire_at>0 AND expire_at<=? AND status IN ('active','exceeded')", now.Unix(), now.Unix())
	return err
}

func pruneHistoricalTablesIfNewDay(ctx context.Context, tx *sql.Tx, now time.Time) error {
	var lastPrune int64
	err := tx.QueryRowContext(ctx, "SELECT value FROM system_settings WHERE key='_last_history_prune'").Scan(&lastPrune)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if lastPrune > now.Unix() {
		return nil
	}
	if lastPrune > 0 && time.Unix(lastPrune, 0).UTC().Truncate(24*time.Hour).Equal(now.UTC().Truncate(24*time.Hour)) {
		return nil
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM traffic_hourly WHERE hour_ts<?", now.Add(-90*24*time.Hour).Unix()); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM agent_reports WHERE received_at<?", now.AddDate(0, 0, -7).Unix()); err != nil {
		return err
	}
	if err := PruneSubAudit(ctx, tx, now); err != nil {
		return err
	}
	if err := PruneSecurityDefense(ctx, tx, now); err != nil {
		return err
	}
	if err := PruneActiveSessions(ctx, tx, now); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "INSERT OR REPLACE INTO system_settings(key,value) VALUES('_last_history_prune',?)", now.Unix())
	return err
}

func Schedule(ctx context.Context, d *sql.DB) {
	tick := time.NewTicker(time.Hour)
	defer tick.Stop()
	notifier := &Notifier{DB: d}
	for {
		now := time.Now()
		if err := Maintenance(ctx, d, now); err != nil && ctx.Err() == nil {
			log.Printf("billing maintenance: %v", err)
		}
		// Run ACME auto-renewal outside any SQLite write transaction.
		RenewExpiringCertificates(ctx, d, notifier, now)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
