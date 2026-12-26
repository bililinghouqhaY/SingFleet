mod activation;
mod activity;
mod agent_ota;
mod client;
mod config;
mod ota;
mod probe;
mod singbox;
mod storage;
mod store;
mod watchdog;

use activity::ActivityTracker;
use agent_ota::AgentUpdater;
use anyhow::{Context, Result};
use client::Panel;
use config::Config;
use ota::Core;
use probe::ProbeScheduler;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use storage::Store;
use watchdog::{CoreHealth, CoreWatchdog, WatchdogAction};

enum CycleOutcome {
    Continue,
    RestartAgent(PathBuf),
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
async fn cycle(config: &Config, panel: &Panel, store: &mut Store, core: &mut Core) -> Result<()> {
    let mut agent_updater = AgentUpdater::new();
    let mut probes = ProbeScheduler::new(false, 21600, 6);
    let mut activity = ActivityTracker::load(store);
    let mut watchdog = CoreWatchdog::new();
    let mut probe_requested_at = 0;
    let mut policy_synced = true;
    let _ = cycle_with(
        config,
        panel,
        store,
        core,
        &mut agent_updater,
        &mut probes,
        &mut activity,
        &mut watchdog,
        &mut probe_requested_at,
        &mut policy_synced,
    )
    .await?;
    Ok(())
}

async fn maybe_recover_core(
    config: &Config,
    store: &Store,
    activity: &mut ActivityTracker,
    watchdog: &mut CoreWatchdog,
    poll_error: &mut String,
    now: Instant,
) {
    if poll_error.is_empty() {
        let _ = watchdog.evaluate(now, CoreHealth::Healthy);
        return;
    }
    let has_managed_config = store
        .text("current_hash")
        .ok()
        .is_some_and(|h| !h.trim().is_empty())
        && config.singbox_config_path.is_file();
    if !has_managed_config {
        return;
    }
    let health = if singbox::core_pids(config, true).is_ok_and(|pids| pids.is_empty()) {
        CoreHealth::Dead
    } else {
        CoreHealth::Wedged
    };
    let WatchdogAction::Recover { reason } = watchdog.evaluate(now, health) else {
        return;
    };
    eprintln!("singfleet-agent: {reason}; attempting sing-box self-recovery");
    match singbox::recover_core(config).await {
        Ok(()) => {
            watchdog.record_success(now);
            activity.set_path(singbox::installed_log_path(config));
            poll_error.clear();
            eprintln!("singfleet-agent: auto-healed sing-box ({reason})");
        }
        Err(err) => {
            watchdog.record_failure(now);
            let msg = format!("auto-heal sing-box ({reason}): {err:#}");
            eprintln!("singfleet-agent: {msg}");
            if !poll_error.is_empty() {
                poll_error.push('\n');
            }
            poll_error.push_str(&msg);
        }
    }
}

fn reported_config_hash(config: &Config, store: &Store, base_digest: &str) -> Result<String> {
    let applied_base = store.text("current_base_sha256")?;
    let applied_agent_version = store.applied_agent_version()?;
    if base_digest == applied_base
        && applied_agent_version == env!("CARGO_PKG_VERSION")
        && singbox::installed_matches(config, &store.text("current_config_sha256")?)
    {
        store.text("current_hash")
    } else {
        Ok(String::new())
    }
}

#[allow(clippy::too_many_arguments)]
async fn cycle_with(
    config: &Config,
    panel: &Panel,
    store: &mut Store,
    core: &mut Core,
    agent_updater: &mut AgentUpdater,
    probes: &mut ProbeScheduler,
    activity: &mut ActivityTracker,
    watchdog: &mut CoreWatchdog,
    probe_requested_at: &mut i64,
    policy_synced: &mut bool,
) -> Result<CycleOutcome> {
    // First retry any failed disk write, before another destructive stats read.
    store.flush()?;
    let mut poll_error = match singbox::collect(config).await {
        Ok(delta) => {
            store.merge(delta)?;
            String::new()
        }
        Err(error) => format!("query sing-box stats: {error:#}"),
    };
    let mut applied = 0;
    let sockets = client::tcp_udp_conns();
    let config_recovery = activation::Artifact::Config.recover(config, store).await;
    let core_recovery = activation::Artifact::Binary.recover(config, store).await;
    activity.set_path(singbox::installed_log_path(config));
    if config_recovery.is_ok() && core_recovery.is_ok() {
        maybe_recover_core(
            config,
            store,
            activity,
            watchdog,
            &mut poll_error,
            Instant::now(),
        )
        .await;
    }
    let recovery_errors = [&config_recovery, &core_recovery]
        .into_iter()
        .filter_map(|r| {
            r.as_ref()
                .err()
                .map(|e| format!("recover activation: {e:#}"))
        })
        .collect::<Vec<_>>()
        .join("\n");
    loop {
        let base = singbox::load_base(config);
        let base_error = base
            .as_ref()
            .err()
            .map(|e| format!("{e:#}"))
            .unwrap_or_default();
        let base_digest = base
            .as_ref()
            .map(|(_, sha)| sha.as_str())
            .unwrap_or(singbox::UNAVAILABLE_BASE);
        let hash = reported_config_hash(config, store, base_digest)?;
        let last_error = store.text("last_error")?;
        let activity_warning = store.text("activity_warning")?;
        let errors = [
            last_error.as_str(),
            activity_warning.as_str(),
            poll_error.as_str(),
            &base_error,
            &recovery_errors,
        ]
        .into_iter()
        .filter(|e| !e.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
        core.refresh(&config.singbox_bin).await;
        let now = unix_now();
        // Wait for at least one sync so panel probe_config (enabled/interval) is honored on boot.
        if *policy_synced && probes.should_run(now, *probe_requested_at) {
            probes.run_all(now, *probe_requested_at).await;
        }
        let pending_probes = probes.take_pending();
        let pending_activity = activity.poll(now);
        activity.checkpoint(store);
        let lookup = store.legacy_report_id().map(str::to_owned);
        let batch = store.seal()?;
        let reply = panel
            .sync(
                config,
                batch,
                lookup.as_deref(),
                hash.trim(),
                &errors,
                &core.local_version,
                &pending_probes,
                &pending_activity,
                sockets,
            )
            .await;
        let (response, traffic_deferred) = match reply {
            Ok(response) => {
                let id = batch.0.to_owned();
                store.acknowledge(&id, response.report_acknowledged)?;
                if !pending_probes.is_empty() {
                    let _ = store.set_text("probe_last_run_at", &probes.last_run_at.to_string());
                    let _ = store.set_text(
                        "probe_last_req_at",
                        &probes.last_handled_request.to_string(),
                    );
                }
                (response, false)
            }
            Err(e)
                if !batch.1.is_empty()
                    && e.downcast_ref::<reqwest::Error>()
                        .and_then(reqwest::Error::status)
                        .is_some_and(|s| {
                            matches!(
                                s,
                                reqwest::StatusCode::BAD_REQUEST
                                    | reqwest::StatusCode::PAYLOAD_TOO_LARGE
                            )
                        }) =>
            {
                probes.restore_pending(pending_probes);
                activity.restore_pending(pending_activity);
                let rejected = batch.0.to_owned();
                let diagnostic = format!("{errors}\ntraffic report {rejected} rejected: {e:#}");
                let id = uuid::Uuid::new_v4().to_string();
                let response = panel
                    .sync(
                        config,
                        (&id, &[]),
                        None,
                        hash.trim(),
                        &diagnostic,
                        &core.local_version,
                        &[],
                        &[],
                        sockets,
                    )
                    .await?;
                // Only quarantine after the same control request succeeds without traffic.
                store.quarantine(&rejected, &e.to_string())?;
                (response, true)
            }
            Err(e) => {
                probes.restore_pending(pending_probes);
                activity.restore_pending(pending_activity);
                if let Ok(agent_ota::TrialAction::Rollback { trial, reason }) =
                    agent_ota::record_trial_sync_failure(
                        &config.state_dir,
                        env!("CARGO_PKG_VERSION"),
                        unix_now(),
                        &format!("{e:#}"),
                    )
                {
                    if let Ok(exe) = std::env::current_exe() {
                        match agent_ota::rollback_trial(&config.state_dir, &exe, &trial, &reason) {
                            Ok(restored) => {
                                eprintln!(
                                    "singfleet-agent OTA rollback triggered ({reason}); restarting {}",
                                    restored.display()
                                );
                                return Ok(CycleOutcome::RestartAgent(restored));
                            }
                            Err(rb_err) => {
                                eprintln!("singfleet-agent OTA rollback failed: {rb_err:#}");
                            }
                        }
                    }
                }
                return Err(e);
            }
        };
        if let Err(err) =
            agent_ota::record_trial_sync_success(&config.state_dir, env!("CARGO_PKG_VERSION"))
        {
            eprintln!("singfleet-agent failed to clear OTA trial state: {err:#}");
        }
        *policy_synced = true;
        if response.probe_requested_at > *probe_requested_at {
            *probe_requested_at = response.probe_requested_at;
        }
        if let Some(ref cfg) = response.probe_config {
            probes.apply_config(cfg);
        }
        if let Some(desired) = &response.desired_state {
            activity.set_policy(desired.security_policy.track_active_ips);
            activity.checkpoint(store);
        }
        if core_recovery.is_ok() && config_recovery.is_ok() {
            core.reconcile(
                config,
                panel,
                store,
                response.core_update.as_ref(),
                &last_error,
            )
            .await?;
        }
        if let Err(e) = &config_recovery {
            anyhow::bail!("recover config: {e:#}");
        }
        // Apply desired state (including credential revocations) BEFORE downloading an agent OTA.
        if response.need_sync && response.config_hash != hash.trim() && applied < 4 {
            let result = async {
                let desired = response
                    .desired_state
                    .context("panel omitted desired_state")?;
                singbox::apply(config, store, &desired, &response.config_hash).await
            }
            .await;
            match result {
                Ok(start) => activity.activate(start),
                Err(error) => {
                    store.set_text("last_error", &format!("{error:#}"))?;
                    return Err(error);
                }
            }
            activity.checkpoint(store);
            watchdog.reset();
            applied += 1;
            poll_error.clear();
            if traffic_deferred {
                return Ok(CycleOutcome::Continue);
            }
            // Report the pre-restart tail immediately, even if it was empty.
            continue;
        }
        if let Some(agent_update) = response.agent_update.as_ref() {
            // Capture the pre-swap executable path before Linux rename unlinks /proc/self/exe.
            if let Ok(exe) = std::env::current_exe() {
                match agent_updater
                    .reconcile(config, panel, store, Some(agent_update), &exe)
                    .await
                {
                    Ok(true) => return Ok(CycleOutcome::RestartAgent(exe)),
                    Ok(false) => (),
                    Err(e) => {
                        eprintln!("singfleet-agent self-OTA failed: {e:#}");
                        let _ = store.set_text("last_error", &format!("agent OTA: {e:#}"));
                    }
                }
            }
        }
        if !store.has_traffic() || traffic_deferred {
            return Ok(CycleOutcome::Continue);
        }
    }
}

fn version_requested(mut args: impl Iterator<Item = std::ffi::OsString>) -> bool {
    args.next()
        .is_some_and(|arg| arg == "--version" || arg == "-V")
        && args.next().is_none()
}

fn exec_restart_agent(exe: &std::path::Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let err = std::process::Command::new(exe)
            .args(std::env::args_os().skip(1))
            .exec();
        anyhow::bail!(
            "singfleet-agent exec restart {} failed: {err}",
            exe.display()
        );
    }
    #[cfg(not(unix))]
    {
        let _ = exe;
        anyhow::bail!("singfleet-agent updated; exiting nonzero for supervisor restart");
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    if version_requested(std::env::args_os().skip(1)) {
        println!("singfleet-agent {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let config = Config::load()?;
    // Track OTA trial boot count before opening TLS/panel clients or entering the main loop
    // so repeated startup crashes automatically roll back to the verified .bak binary.
    match agent_ota::record_trial_boot(&config.state_dir, env!("CARGO_PKG_VERSION"), unix_now()) {
        Ok(agent_ota::TrialAction::Rollback { trial, reason }) => {
            let exe = std::env::current_exe()?;
            let restored = agent_ota::rollback_trial(&config.state_dir, &exe, &trial, &reason)?;
            eprintln!(
                "singfleet-agent OTA boot rollback triggered ({reason}); restarting {}",
                restored.display()
            );
            return exec_restart_agent(&restored);
        }
        Ok(agent_ota::TrialAction::None) => (),
        Err(err) => {
            eprintln!("singfleet-agent failed to evaluate OTA trial boot state: {err:#}");
        }
    }
    let mut store = Store::open(&config.state_dir)?;
    let panel = Panel::new(&config)?;
    let mut core = Core::new(&config.singbox_bin).await;
    let mut agent_updater = AgentUpdater::new();
    let mut probes = ProbeScheduler::new(
        config.probe_enabled,
        config.probe_interval_secs.max(300),
        config.probe_timeout_secs,
    );
    let mut activity = ActivityTracker::load(&store);
    let mut watchdog = CoreWatchdog::new();
    if let Ok(v) = store.text("probe_last_run_at") {
        if let Ok(ts) = v.trim().parse::<i64>() {
            probes.last_run_at = ts;
        }
    }
    if let Ok(v) = store.text("probe_last_req_at") {
        if let Ok(ts) = v.trim().parse::<i64>() {
            probes.last_handled_request = ts;
        }
    }
    let mut probe_requested_at: i64 = probes.last_handled_request;
    let mut policy_synced = false;
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    #[cfg(unix)]
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    loop {
        // Finish a destructive read and its durable write before honoring shutdown.
        match cycle_with(
            &config,
            &panel,
            &mut store,
            &mut core,
            &mut agent_updater,
            &mut probes,
            &mut activity,
            &mut watchdog,
            &mut probe_requested_at,
            &mut policy_synced,
        )
        .await
        {
            Ok(CycleOutcome::Continue) => (),
            Ok(CycleOutcome::RestartAgent(exe)) => {
                store.flush()?;
                drop(store);
                return exec_restart_agent(&exe);
            }
            Err(error) => {
                eprintln!("singfleet-agent: {error:#}");
            }
        }
        let sleep = tokio::time::sleep(Duration::from_secs(config.sync_interval_secs));
        #[cfg(unix)]
        tokio::select! {
            _ = terminate.recv() => break,
            _ = interrupt.recv() => break,
            _ = sleep => (),
        }
        #[cfg(not(unix))]
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = sleep => (),
        }
    }
    store.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn version_flags_must_stand_alone() {
        for (args, expected) in [
            (vec!["--version"], true),
            (vec!["-V"], true),
            (vec![], false),
            (vec!["--config", "-V"], false),
            (vec!["--version", "extra"], false),
        ] {
            assert_eq!(
                version_requested(args.into_iter().map(Into::into)),
                expected
            );
        }
    }

    #[test]
    fn older_or_empty_applied_agent_version_forces_empty_reported_hash() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path())?;
        let config_path = dir.path().join("config.json");
        let bytes = br#"{"inbounds":[]}"#;
        std::fs::write(&config_path, bytes)?;
        let config_sha = format!("{:x}", base16ct::HexDisplay(&Sha256::digest(bytes)));
        let config: Config = serde_json::from_value(serde_json::json!({
            "panel_url": "http://localhost",
            "node_token": "test",
            "singbox_config_path": config_path,
            "state_dir": dir.path(),
        }))?;

        store.set_text("current_hash", "stable-hash")?;
        store.set_text("current_base_sha256", "")?;
        store.set_text("current_config_sha256", &config_sha)?;

        // Legacy state directory without applied_agent_version forces a full re-sync.
        assert_eq!(store.applied_agent_version()?, "");
        assert_eq!(reported_config_hash(&config, &store, "")?, "");

        // An older recorded agent binary version also forces a full re-sync.
        store.set_applied_agent_version("1.2.0")?;
        assert_eq!(reported_config_hash(&config, &store, "")?, "");

        // Once the current agent version is recorded, the applied hash is reported again.
        store.set_applied_agent_version(env!("CARGO_PKG_VERSION"))?;
        assert_eq!(reported_config_hash(&config, &store, "")?, "stable-hash");
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn upgrade_from_legacy_version_forces_resync_and_apply_persists_current_version(
    ) -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut store = Store::open(dir.path())?;
        let config_path = dir.path().join("config.json");
        let bytes = br#"{"inbounds":[]}"#;
        std::fs::write(&config_path, bytes)?;
        let config_sha = format!("{:x}", base16ct::HexDisplay(&Sha256::digest(bytes)));
        let config: Config = serde_json::from_value(serde_json::json!({
            "panel_url": "http://localhost",
            "node_token": "test",
            "singbox_bin": "/bin/true",
            "singbox_config_path": config_path,
            "state_dir": dir.path(),
            "singbox_stats_addr": crate::ota::tests::mock_stats().await?,
            "reload_command": ["/bin/true"],
        }))?;

        store.set_text("current_hash", "pre-upgrade-hash")?;
        store.set_text("current_base_sha256", "")?;
        store.set_text("current_config_sha256", &config_sha)?;

        // Missing applied_agent_version (e.g. upgraded from v1.2.0) forces empty hash.
        assert_eq!(reported_config_hash(&config, &store, "")?, "");

        // Applying desired state persists env!("CARGO_PKG_VERSION") and restores normal hash reporting.
        let desired: singbox::Desired = serde_json::from_value(serde_json::json!({
            "core_type": "singbox",
            "log_level": "warn",
            "inbounds": [],
        }))?;
        singbox::apply(&config, &mut store, &desired, "post-upgrade-hash").await?;
        assert_eq!(store.applied_agent_version()?, env!("CARGO_PKG_VERSION"));
        assert_eq!(
            reported_config_hash(&config, &store, "")?,
            "post-upgrade-hash"
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn watchdog_recovers_dead_core_and_skips_corrupted_or_unmanaged_config() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path())?;
        let config_path = dir.path().join("config.json");
        std::fs::write(&config_path, br#"{"inbounds":[]}"#)?;

        let marker = dir.path().join("reloaded");
        let fake_sb = dir.path().join("fake-sb");
        std::fs::write(
            &fake_sb,
            "#!/bin/sh\nfor a in \"$@\"; do [ \"$a\" = \"check\" ] && exit 0; done\nexit 0\n",
        )?;
        std::fs::set_permissions(&fake_sb, std::fs::Permissions::from_mode(0o755))?;

        let reload_script = format!("echo ok >> {}", marker.display());
        let config: Config = serde_json::from_value(serde_json::json!({
            "panel_url": "http://localhost",
            "node_token": "test",
            "singbox_bin": fake_sb,
            "singbox_config_path": config_path,
            "state_dir": dir.path(),
            "singbox_stats_addr": crate::ota::tests::mock_stats().await?,
            "reload_command": reload_script,
        }))?;

        let mut activity = ActivityTracker::load(&store);
        let mut watchdog = CoreWatchdog::new();
        let t0 = Instant::now();

        // Unmanaged node (empty current_hash) must not trigger recovery.
        let mut poll_error = "query sing-box stats: refused".to_owned();
        maybe_recover_core(&config, &store, &mut activity, &mut watchdog, &mut poll_error, t0).await;
        assert!(!marker.exists());
        assert!(!poll_error.is_empty());

        // Managed node with dead sing-box recovers immediately and clears poll_error.
        store.set_text("current_hash", "active-hash")?;
        maybe_recover_core(&config, &store, &mut activity, &mut watchdog, &mut poll_error, t0).await;
        assert!(marker.exists());
        assert!(poll_error.is_empty());

        // Immediate second crash within 30s respects backoff (no second reload yet).
        let mut poll_error2 = "query sing-box stats: refused".to_owned();
        maybe_recover_core(
            &config,
            &store,
            &mut activity,
            &mut watchdog,
            &mut poll_error2,
            t0 + Duration::from_secs(10),
        )
        .await;
        assert_eq!(std::fs::read_to_string(&marker)?.lines().count(), 1);
        assert!(!poll_error2.is_empty());

        // Corrupted config fails `sing-box check` and refuses to run reload_command.
        std::fs::write(&fake_sb, "#!/bin/sh\necho bad config >&2\nexit 1\n")?;
        std::fs::set_permissions(&fake_sb, std::fs::Permissions::from_mode(0o755))?;
        let mut poll_error3 = "query sing-box stats: refused".to_owned();
        maybe_recover_core(
            &config,
            &store,
            &mut activity,
            &mut watchdog,
            &mut poll_error3,
            t0 + Duration::from_secs(31),
        )
        .await;
        assert_eq!(std::fs::read_to_string(&marker)?.lines().count(), 1);
        assert!(poll_error3.contains("validate installed sing-box config"));
        Ok(())
    }
}
