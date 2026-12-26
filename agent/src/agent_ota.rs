use crate::{
    client::{release_arch, Panel},
    config::Config,
    singbox::run,
    storage::{install_candidate, remove_if_present, sync_parent, write_candidate, Store},
};
use anyhow::{ensure, Context, Result};
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
    Engine,
};
use ed25519_dalek::{Signature, VerifyingKey};
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, ErrorKind, Read, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::process::Command;

const MAX_AGENT_BYTES: u64 = 64 * 1024 * 1024;
pub const OTA_TRIAL_FILE: &str = "agent-ota-trial.json";
pub const OTA_REJECTED_FILE: &str = "agent-ota-rejected.json";
pub const OTA_MAX_BOOT_COUNT: u32 = 3;
pub const OTA_MAX_SYNC_FAILURES: u32 = 3;
pub const OTA_TRIAL_TIMEOUT_SECS: i64 = 300;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct OtaTrial {
    pub from_version: String,
    pub to_version: String,
    pub target_sha256: String,
    pub backup_path: PathBuf,
    pub backup_sha256: String,
    pub started_at: i64,
    pub boot_count: u32,
    pub sync_failures: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct RejectedOta {
    pub to_version: String,
    pub target_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrialAction {
    None,
    Rollback { trial: OtaTrial, reason: String },
}

fn normalize_version(version: &str) -> &str {
    version.trim().strip_prefix('v').unwrap_or(version.trim())
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn file_sha256_hex(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 16 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count]);
    }
    Ok(format!("{:x}", base16ct::HexDisplay(&hash.finalize())))
}

fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    let tmp = write_candidate(path, &bytes)?;
    install_candidate(&tmp, path)
}

pub fn read_trial(state_dir: &Path) -> Result<Option<OtaTrial>> {
    let path = state_dir.join(OTA_TRIAL_FILE);
    match fs::read(&path) {
        Ok(bytes) => Ok(Some(
            serde_json::from_slice(&bytes).context("parse agent-ota-trial.json")?,
        )),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub fn clear_trial(state_dir: &Path) -> Result<()> {
    let path = state_dir.join(OTA_TRIAL_FILE);
    remove_if_present(&path)?;
    if state_dir.exists() {
        sync_parent(&path)?;
    }
    Ok(())
}

pub fn read_rejected(state_dir: &Path) -> Result<Option<RejectedOta>> {
    let path = state_dir.join(OTA_REJECTED_FILE);
    match fs::read(&path) {
        Ok(bytes) => Ok(Some(
            serde_json::from_slice(&bytes).context("parse agent-ota-rejected.json")?,
        )),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub fn is_rejected_offer(state_dir: &Path, version: &str, sha256: &str) -> bool {
    let Ok(Some(rejected)) = read_rejected(state_dir) else {
        return false;
    };
    normalize_version(&rejected.to_version) == normalize_version(version)
        && rejected.target_sha256.eq_ignore_ascii_case(sha256.trim())
}

pub fn record_trial_boot(
    state_dir: &Path,
    current_version: &str,
    now_unix: i64,
) -> Result<TrialAction> {
    let Some(mut trial) = read_trial(state_dir)? else {
        return Ok(TrialAction::None);
    };
    if normalize_version(&trial.to_version) != normalize_version(current_version) {
        return Ok(TrialAction::None);
    }
    trial.boot_count = trial.boot_count.saturating_add(1);
    write_json_atomic(&state_dir.join(OTA_TRIAL_FILE), &trial)?;
    if trial.boot_count > OTA_MAX_BOOT_COUNT {
        return Ok(TrialAction::Rollback {
            reason: format!(
                "repeated startup failure (boot_count={})",
                trial.boot_count
            ),
            trial,
        });
    }
    if now_unix.saturating_sub(trial.started_at) > OTA_TRIAL_TIMEOUT_SECS {
        return Ok(TrialAction::Rollback {
            reason: format!(
                "trial window expired ({}s without successful sync)",
                now_unix.saturating_sub(trial.started_at)
            ),
            trial,
        });
    }
    Ok(TrialAction::None)
}

pub fn record_trial_sync_success(state_dir: &Path, current_version: &str) -> Result<bool> {
    let Some(trial) = read_trial(state_dir)? else {
        return Ok(false);
    };
    if normalize_version(&trial.to_version) != normalize_version(current_version) {
        return Ok(false);
    }
    clear_trial(state_dir)?;
    Ok(true)
}

pub fn record_trial_sync_failure(
    state_dir: &Path,
    current_version: &str,
    now_unix: i64,
    err_summary: &str,
) -> Result<TrialAction> {
    let Some(mut trial) = read_trial(state_dir)? else {
        return Ok(TrialAction::None);
    };
    if normalize_version(&trial.to_version) != normalize_version(current_version) {
        return Ok(TrialAction::None);
    }
    trial.sync_failures = trial.sync_failures.saturating_add(1);
    write_json_atomic(&state_dir.join(OTA_TRIAL_FILE), &trial)?;
    if trial.sync_failures >= OTA_MAX_SYNC_FAILURES {
        return Ok(TrialAction::Rollback {
            reason: format!(
                "sync failure ({} consecutive): {}",
                trial.sync_failures, err_summary
            ),
            trial,
        });
    }
    if now_unix.saturating_sub(trial.started_at) > OTA_TRIAL_TIMEOUT_SECS {
        return Ok(TrialAction::Rollback {
            reason: format!(
                "trial window expired ({}s): {}",
                now_unix.saturating_sub(trial.started_at),
                err_summary
            ),
            trial,
        });
    }
    Ok(TrialAction::None)
}

pub fn rollback_trial(
    state_dir: &Path,
    target_exe: &Path,
    trial: &OtaTrial,
    reason: &str,
) -> Result<PathBuf> {
    let backup_meta = fs::symlink_metadata(&trial.backup_path).with_context(|| {
        format!(
            "inspect OTA backup {}",
            trial.backup_path.display()
        )
    })?;
    ensure!(
        !backup_meta.file_type().is_symlink()
            && backup_meta.is_file()
            && backup_meta.len() <= MAX_AGENT_BYTES,
        "refusing symlink or invalid OTA backup {}",
        trial.backup_path.display()
    );
    let target_meta = fs::symlink_metadata(target_exe)?;
    ensure!(
        !target_meta.file_type().is_symlink() && target_meta.is_file(),
        "refusing symlink or non-regular agent destination"
    );
    let actual_backup_sha = file_sha256_hex(&trial.backup_path)?;
    ensure!(
        actual_backup_sha.eq_ignore_ascii_case(&trial.backup_sha256),
        "OTA backup SHA-256 mismatch (expected {}, got {})",
        trial.backup_sha256,
        actual_backup_sha
    );
    let dir = parent(target_exe);
    let mut restored = tempfile::Builder::new()
        .prefix(".singfleet-agent.rollback.")
        .tempfile_in(dir)?;
    io::copy(&mut File::open(&trial.backup_path)?, restored.as_file_mut())?;
    restored.as_file().set_permissions(backup_meta.permissions())?;
    restored.as_file().sync_all()?;
    restored
        .persist(target_exe)
        .context("atomically restore singfleet-agent from backup")?;
    sync_parent(target_exe)?;

    let rejected = RejectedOta {
        to_version: normalize_version(&trial.to_version).to_owned(),
        target_sha256: trial.target_sha256.to_ascii_lowercase(),
    };
    write_json_atomic(&state_dir.join(OTA_REJECTED_FILE), &rejected)?;

    let message = format!(
        "agent OTA {} rolled back to {} after {}",
        trial.to_version, trial.from_version, reason
    );
    let tmp_err = write_candidate(&state_dir.join("last_error"), message.as_bytes())?;
    install_candidate(&tmp_err, &state_dir.join("last_error"))?;
    clear_trial(state_dir)?;
    Ok(target_exe.to_path_buf())
}

#[derive(Deserialize, Clone, Debug, PartialEq)]
pub struct AgentUpdate {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default, deserialize_with = "optional_signature")]
    pub signature: Option<String>,
}

fn optional_signature<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Ok(match serde_json::Value::deserialize(d)? {
        serde_json::Value::String(value) => Some(value),
        _ => None,
    })
}

fn decode_fixed<const N: usize>(value: &str) -> Option<[u8; N]> {
    let mut bytes = [0; N];
    if value.len() == 2 * N && base16ct::mixed::decode(value, &mut bytes).is_ok() {
        return Some(bytes);
    }
    STANDARD
        .decode(value)
        .or_else(|_| STANDARD_NO_PAD.decode(value))
        .ok()?
        .try_into()
        .ok()
}

fn parse_digest(value: &str) -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    ensure!(
        value.len() == 64 && base16ct::mixed::decode(value, &mut bytes).is_ok(),
        "invalid agent SHA-256"
    );
    Ok(bytes)
}

pub fn check_semver_upgrade(current: &str, target: &str) -> Result<bool> {
    let parse = |s: &str| Version::parse(s.strip_prefix('v').unwrap_or(s));
    let current = parse(current).context("invalid current agent version")?;
    let target = parse(target).context("invalid offered agent version")?;
    let order = target.cmp_precedence(&current);
    ensure!(
        !order.is_lt(),
        "refusing agent downgrade from {current} to {target}"
    );
    Ok(order.is_gt())
}

pub async fn probe_binary_version(path: &Path) -> Result<String> {
    let mut cmd = Command::new(path);
    cmd.arg("--version");
    // run bounds both subprocess lifetime and captured output.
    let stdout = run(cmd, "singfleet-agent --version").await?;
    let output = std::str::from_utf8(&stdout)?.trim_end_matches(['\r', '\n']);
    let version = output
        .strip_prefix("singfleet-agent ")
        .context("unexpected agent version output")?;
    Version::parse(version).context("invalid singfleet-agent version output")?;
    Ok(version.to_owned())
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

pub async fn stage_and_swap(
    target_exe: &Path,
    staged_bytes_path: &Path,
    expected_version: &str,
    expected_sha256: &str,
) -> Result<PathBuf> {
    stage_and_swap_with_trial(
        target_exe,
        staged_bytes_path,
        expected_version,
        expected_sha256,
        None,
        env!("CARGO_PKG_VERSION"),
        unix_now(),
    )
    .await
}

pub async fn stage_and_swap_with_trial(
    target_exe: &Path,
    staged_bytes_path: &Path,
    expected_version: &str,
    expected_sha256: &str,
    state_dir: Option<&Path>,
    from_version: &str,
    started_at: i64,
) -> Result<PathBuf> {
    let expected_version = normalize_version(expected_version);
    Version::parse(expected_version)?;
    let expected_digest = parse_digest(expected_sha256)?;
    ensure!(
        target_exe
            .file_name()
            .is_some_and(|name| name != "sing-box"),
        "invalid agent destination"
    );
    let original = fs::symlink_metadata(target_exe)?;
    ensure!(
        original.is_file(),
        "refusing symlink or non-regular agent destination"
    );
    let staged = fs::symlink_metadata(staged_bytes_path)?;
    ensure!(
        staged.is_file() && staged.len() <= MAX_AGENT_BYTES,
        "invalid staged agent file"
    );
    let dir = parent(target_exe);
    ensure!(
        fs::canonicalize(parent(staged_bytes_path))? == fs::canonicalize(dir)?,
        "stage the agent in its installation directory"
    );
    let mut backup_name = target_exe.as_os_str().to_owned();
    backup_name.push(".bak");
    let backup_path = PathBuf::from(backup_name);
    ensure!(
        staged_bytes_path.file_name() != backup_path.file_name()
            && staged_bytes_path.file_name() != target_exe.file_name(),
        "staged agent aliases installation or backup"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(staged.nlink() == 1, "refusing hard-linked staged agent");
    }
    let mut candidate = File::open(staged_bytes_path)?;
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 16 * 1024];
    loop {
        let count = candidate.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count]);
    }
    ensure!(
        hash.finalize().as_slice() == expected_digest,
        "agent SHA-256 mismatch"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        candidate.set_permissions(fs::Permissions::from_mode(0o755))?;
    }
    candidate.sync_all()?;
    ensure!(
        probe_binary_version(staged_bytes_path).await? == expected_version,
        "candidate version does not match {expected_version}"
    );
    // Copy into a fresh inode before publishing the backup, even if .bak already exists,
    // computing its SHA-256 in the same pass for rollback integrity verification.
    let mut backup = tempfile::NamedTempFile::new_in(dir)?;
    let mut orig_file = File::open(target_exe)?;
    let mut backup_hash = Sha256::new();
    loop {
        let count = orig_file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        backup.as_file_mut().write_all(&buffer[..count])?;
        backup_hash.update(&buffer[..count]);
    }
    let backup_sha256 = format!("{:x}", base16ct::HexDisplay(&backup_hash.finalize()));
    backup.as_file().set_permissions(original.permissions())?;
    backup.as_file().sync_all()?;
    backup.persist(&backup_path)?;
    #[cfg(unix)]
    let directory = File::open(dir)?;
    #[cfg(unix)]
    directory.sync_all()?;
    if let Some(dir_state) = state_dir {
        let trial = OtaTrial {
            from_version: normalize_version(from_version).to_owned(),
            to_version: expected_version.to_owned(),
            target_sha256: expected_sha256.trim().to_ascii_lowercase(),
            backup_path: backup_path.clone(),
            backup_sha256,
            started_at,
            boot_count: 0,
            sync_failures: 0,
        };
        write_json_atomic(&dir_state.join(OTA_TRIAL_FILE), &trial)?;
    }
    if let Err(e) = fs::rename(staged_bytes_path, target_exe).context("replace singfleet-agent") {
        if let Some(dir_state) = state_dir {
            let _ = clear_trial(dir_state);
        }
        return Err(e);
    }
    #[cfg(unix)]
    if let Err(e) = directory.sync_all() {
        // The swap is already visible. The caller must still restart the agent.
        eprintln!(
            "singfleet-agent was replaced, but syncing its installation directory failed: {e}"
        );
    }
    Ok(backup_path)
}

#[derive(Default)]
pub struct AgentUpdater {
    attempted: Option<(AgentUpdate, Instant)>,
}

impl AgentUpdater {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn verify_signature(&self, update: &AgentUpdate, config: &Config) -> Result<()> {
        let public = config
            .ota_public_key
            .as_deref()
            .filter(|s| !s.is_empty())
            .context("ota_public_key not configured")?;
        let key = decode_fixed(public)
            .and_then(|b| VerifyingKey::from_bytes(&b).ok())
            .context("invalid OTA public key")?;
        let signature = update
            .signature
            .as_deref()
            .and_then(decode_fixed)
            .context("missing or malformed agent signature")?;
        let message = format!(
            "singfleet-agent-ota-v1\n{}\n{}\n{}\n",
            release_arch(),
            update.version,
            update.sha256
        );
        key.verify_strict(message.as_bytes(), &Signature::from_bytes(&signature))
            .map_err(|_| anyhow::anyhow!("agent signature verification failed"))
    }

    pub async fn reconcile(
        &mut self,
        config: &Config,
        panel: &Panel,
        store: &mut Store,
        update: Option<&AgentUpdate>,
        current_exe: &Path,
    ) -> Result<bool> {
        let Some(update) = update else {
            return Ok(false);
        };
        if self.attempted.as_ref().is_some_and(|(previous, time)| {
            previous == update && time.elapsed() < Duration::from_secs(600)
        }) {
            return Ok(false);
        }
        self.attempted = Some((update.clone(), Instant::now()));
        if is_rejected_offer(&store.dir, &update.version, &update.sha256) {
            return Ok(false);
        }
        if !check_semver_upgrade(env!("CARGO_PKG_VERSION"), &update.version)? {
            return Ok(false);
        }
        self.verify_signature(update, config)?;
        parse_digest(&update.sha256)?;
        ensure!(
            fs::symlink_metadata(current_exe)?.is_file(),
            "invalid agent destination"
        );
        if let Ok(core_path) = fs::canonicalize(&config.singbox_bin) {
            ensure!(
                fs::canonicalize(current_exe)? != core_path,
                "agent destination is the configured core"
            );
        }
        let mut response = panel
            .download(&update.url)
            .await
            .context("download singfleet-agent")?;
        ensure!(
            response.content_length().unwrap_or(0) <= MAX_AGENT_BYTES,
            "agent download exceeds 64 MiB"
        );
        let mut file = tempfile::Builder::new()
            .prefix(".singfleet-agent.ota.")
            .tempfile_in(parent(current_exe))?;
        let mut remaining = MAX_AGENT_BYTES;
        while let Some(chunk) = response.chunk().await? {
            ensure!(
                chunk.len() as u64 <= remaining,
                "agent download exceeds 64 MiB"
            );
            remaining -= chunk.len() as u64;
            file.write_all(&chunk)?;
        }
        // Close the writable handle before probing the binary on Linux.
        let path = file.into_temp_path();
        store.flush()?;
        stage_and_swap_with_trial(
            current_exe,
            &path,
            &update.version,
            &update.sha256,
            Some(&store.dir),
            env!("CARGO_PKG_VERSION"),
            unix_now(),
        )
        .await?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    fn config() -> Config {
        serde_json::from_value(json!({
            "panel_url": "http://127.0.0.1",
            "node_token": "test",
            "ota_public_key": STANDARD.encode(SigningKey::from_bytes(&[5;32]).verifying_key().to_bytes())
        })).unwrap()
    }

    fn sign(update: &AgentUpdate, prefix: &str) -> String {
        let message = format!(
            "{prefix}\n{}\n{}\n{}\n",
            release_arch(),
            update.version,
            update.sha256
        );
        STANDARD.encode(
            SigningKey::from_bytes(&[5; 32])
                .sign(message.as_bytes())
                .to_bytes(),
        )
    }

    fn offer(bytes: &[u8]) -> AgentUpdate {
        let mut update = AgentUpdate {
            version: "9.0.0".into(),
            url: String::new(),
            sha256: format!("{:x}", base16ct::HexDisplay(&Sha256::digest(bytes))),
            signature: None,
        };
        update.signature = Some(sign(&update, "singfleet-agent-ota-v1"));
        update
    }

    #[test]
    fn authenticates_only_agent_manifests() {
        let updater = AgentUpdater::new();
        let mut cfg = config();
        let mut update = offer(b"agent");
        assert!(updater.verify_signature(&update, &cfg).is_ok());
        for key in [
            None,
            Some(String::new()),
            Some("invalid".into()),
            Some("ab".repeat(31)),
        ] {
            cfg.ota_public_key = key;
            assert!(updater.verify_signature(&update, &cfg).is_err());
        }
        let cfg = config();
        for sig in [
            Some(sign(&update, "singfleet-ota-v1")),
            None,
            Some("".into()),
            Some("bad".into()),
            Some("ff".repeat(64)),
        ] {
            update.signature = sig;
            assert!(updater.verify_signature(&update, &cfg).is_err());
        }
        update.signature = Some(sign(&update, "singfleet-agent-ota-v1"));
        update.sha256 = "00".repeat(32);
        assert!(updater.verify_signature(&update, &cfg).is_err());
        let malformed: AgentUpdate = serde_json::from_value(json!({"signature":17})).unwrap();
        assert!(malformed.signature.is_none());
    }

    #[test]
    fn compares_semantic_version_precedence() {
        assert!(check_semver_upgrade("v1.9.0", "1.10.0-rc.1").unwrap());
        assert!(check_semver_upgrade("1.2.0-rc.1", "1.2.0").unwrap());
        assert!(!check_semver_upgrade("1.2.0", "v1.2.0").unwrap());
        assert!(!check_semver_upgrade("1.2.0+1", "1.2.0+2").unwrap());
        assert!(check_semver_upgrade("1.2.0", "1.1.99").is_err());
        assert!(check_semver_upgrade("1.2.0", "1.2.0-beta").is_err());
        assert!(check_semver_upgrade("invalid", "1.2.0").is_err());
        assert!(check_semver_upgrade("1.2.0", "01.2.0").is_err());
    }

    #[cfg(target_os = "linux")]
    fn binary(output: &str) -> String {
        format!("#!/bin/sh\n[ \"$1\" = --version ] || exit 2\nprintf '%s\\n' '{output}'\n")
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn probe_and_atomic_swap_preserve_previous_executable() -> Result<()> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir()?;
        let target = dir.path().join("singfleet-agent");
        let staged = dir.path().join("staged");
        let bytes = binary("singfleet-agent 9.0.0");
        fs::write(&target, b"old agent")?;
        fs::set_permissions(&target, fs::Permissions::from_mode(0o751))?;
        let old = File::open(&target)?;
        fs::write(&staged, &bytes)?;
        let candidate_inode = fs::metadata(&staged)?.ino();
        let backup =
            stage_and_swap(&target, &staged, "9.0.0", &offer(bytes.as_bytes()).sha256).await?;
        assert_eq!(backup, dir.path().join("singfleet-agent.bak"));
        assert_eq!(fs::read(&backup)?, b"old agent");
        assert_eq!(fs::metadata(&backup)?.mode() & 0o777, 0o751);
        assert_eq!(fs::metadata(&target)?.mode() & 0o777, 0o755);
        assert_eq!(fs::metadata(&target)?.ino(), candidate_inode);
        assert_ne!(old.metadata()?.ino(), candidate_inode);
        assert_eq!(probe_binary_version(&target).await?, "9.0.0");
        assert!(!staged.exists());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn refuses_unsafe_paths_digest_and_bad_probe_without_changing_installation() -> Result<()>
    {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir()?;
        let target = dir.path().join("singfleet-agent");
        let staged = dir.path().join("stage");
        let linked = dir.path().join("linked-agent");
        let backup = dir.path().join("singfleet-agent.bak");
        fs::write(&target, "original")?;
        fs::write(&backup, "previous")?;
        symlink(&target, &linked)?;
        let bytes = binary("singfleet-agent 9.0.0");
        fs::write(&staged, &bytes)?;
        let hash = offer(bytes.as_bytes()).sha256;
        assert!(stage_and_swap(&linked, &staged, "9.0.0", &hash)
            .await
            .is_err());
        assert!(stage_and_swap(dir.path(), &staged, "9.0.0", &hash)
            .await
            .is_err());
        assert!(stage_and_swap(&target, &linked, "9.0.0", &hash)
            .await
            .is_err());
        assert!(stage_and_swap(&target, &staged, "9.0.0", &"aa".repeat(32))
            .await
            .is_err());
        for output in [
            "sing-box 9.0.0",
            "singfleet-agent bad",
            "singfleet-agent 9.0.1",
            "singfleet-agent 9.0.0 extra",
        ] {
            let bytes = binary(output);
            fs::write(&staged, &bytes)?;
            assert!(
                stage_and_swap(&target, &staged, "9.0.0", &offer(bytes.as_bytes()).sha256)
                    .await
                    .is_err()
            );
            assert_eq!(fs::read(&target)?, b"original");
            assert_eq!(fs::read(&backup)?, b"previous");
        }
        assert!(fs::symlink_metadata(&linked)?.is_symlink());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn reconcile_retries_corrected_offer_and_swaps_once() -> Result<()> {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };
        let dir = tempfile::tempdir()?;
        let target = dir.path().join("singfleet-agent");
        fs::write(&target, "installed agent")?;
        let mut cfg = config();
        cfg.singbox_bin = dir.path().join("sing-box");
        fs::write(&cfg.singbox_bin, "installed core")?;
        let socket = TcpListener::bind(("127.0.0.1", 0)).await?;
        cfg.panel_url = format!("http://{}", socket.local_addr()?).parse()?;
        let bytes = binary("singfleet-agent 9.0.0");
        let mut update = offer(bytes.as_bytes());
        update.url = cfg.panel_url.join("downloads/singfleet-agent")?.to_string();
        let panel = Panel::new(&cfg)?;
        let mut store = Store::open(dir.path())?;
        let mut updater = AgentUpdater::new();
        let mut wrong = update.clone();
        wrong.signature = None;
        assert!(
            !updater
                .reconcile(&cfg, &panel, &mut store, None, &target)
                .await?
        );
        assert!(updater
            .reconcile(&cfg, &panel, &mut store, Some(&wrong), &target)
            .await
            .is_err());
        assert!(
            !updater
                .reconcile(&cfg, &panel, &mut store, Some(&wrong), &target)
                .await?
        );
        let serve = tokio::spawn(async move {
            let (mut stream, _) = socket.accept().await?;
            let mut request = [0; 1024];
            stream.read(&mut request).await?;
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bytes}",
                        bytes.len()
                    )
                    .as_bytes(),
                )
                .await
        });
        assert!(
            updater
                .reconcile(&cfg, &panel, &mut store, Some(&update), &target)
                .await?
        );
        serve.await??;
        assert!(
            !updater
                .reconcile(&cfg, &panel, &mut store, Some(&update), &target)
                .await?
        );
        assert_eq!(probe_binary_version(&target).await?, "9.0.0");
        assert_eq!(fs::read(&cfg.singbox_bin)?, b"installed core");
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn trial_cleared_on_first_sync_success() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let state_dir = dir.path().join("state");
        fs::create_dir_all(&state_dir)?;
        let target = dir.path().join("singfleet-agent");
        let staged = dir.path().join("staged");
        let old_bytes = binary("singfleet-agent 1.3.0");
        let new_bytes = binary("singfleet-agent 9.0.0");
        fs::write(&target, &old_bytes)?;
        fs::write(&staged, &new_bytes)?;
        let new_hash = offer(new_bytes.as_bytes()).sha256;

        stage_and_swap_with_trial(
            &target,
            &staged,
            "9.0.0",
            &new_hash,
            Some(&state_dir),
            "1.3.0",
            1_000,
        )
        .await?;

        let trial = read_trial(&state_dir)?.expect("trial file should exist");
        assert_eq!(trial.from_version, "1.3.0");
        assert_eq!(trial.to_version, "9.0.0");
        assert_eq!(trial.target_sha256, new_hash);
        assert_eq!(trial.boot_count, 0);
        assert_eq!(trial.sync_failures, 0);

        assert_eq!(record_trial_boot(&state_dir, "9.0.0", 1_005)?, TrialAction::None);
        assert_eq!(read_trial(&state_dir)?.unwrap().boot_count, 1);

        assert!(record_trial_sync_success(&state_dir, "9.0.0")?);
        assert!(read_trial(&state_dir)?.is_none());
        assert!(!state_dir.join(OTA_TRIAL_FILE).exists());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn trial_sync_failures_rollback_and_blacklist_bad_release() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let state_dir = dir.path().join("state");
        fs::create_dir_all(&state_dir)?;
        let target = dir.path().join("singfleet-agent");
        let staged = dir.path().join("staged");
        let old_bytes = binary("singfleet-agent 1.3.0");
        let new_bytes = binary("singfleet-agent 9.0.0");
        fs::write(&target, &old_bytes)?;
        fs::write(&staged, &new_bytes)?;
        let update = offer(new_bytes.as_bytes());

        stage_and_swap_with_trial(
            &target,
            &staged,
            "9.0.0",
            &update.sha256,
            Some(&state_dir),
            "1.3.0",
            2_000,
        )
        .await?;

        assert_eq!(
            record_trial_sync_failure(&state_dir, "9.0.0", 2_030, "tls handshake failed")?,
            TrialAction::None
        );
        assert_eq!(
            record_trial_sync_failure(&state_dir, "9.0.0", 2_060, "tls handshake failed")?,
            TrialAction::None
        );
        let action =
            record_trial_sync_failure(&state_dir, "9.0.0", 2_090, "tls handshake failed")?;
        let TrialAction::Rollback { trial, reason } = action else {
            panic!("expected rollback on 3rd consecutive sync failure, got {action:?}");
        };
        assert!(reason.contains("3 consecutive"));

        rollback_trial(&state_dir, &target, &trial, &reason)?;
        assert_eq!(fs::read(&target)?, old_bytes.as_bytes());
        assert!(read_trial(&state_dir)?.is_none());
        assert!(is_rejected_offer(&state_dir, "9.0.0", &update.sha256));
        assert!(!is_rejected_offer(&state_dir, "9.0.1", &update.sha256));
        assert!(!is_rejected_offer(&state_dir, "9.0.0", &"aa".repeat(32)));
        let last_error = fs::read_to_string(state_dir.join("last_error"))?;
        assert!(last_error.contains("agent OTA 9.0.0 rolled back to 1.3.0"));

        // Verify AgentUpdater::reconcile refuses to re-download the rejected {version, sha256}.
        let mut cfg = config();
        cfg.state_dir = state_dir.clone();
        cfg.singbox_bin = dir.path().join("sing-box");
        fs::write(&cfg.singbox_bin, "core")?;
        let panel = Panel::new(&cfg)?;
        let mut store = Store::open(&state_dir)?;
        let mut updater = AgentUpdater::new();
        assert!(
            !updater
                .reconcile(&cfg, &panel, &mut store, Some(&update), &target)
                .await?
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn trial_boot_crash_loop_triggers_automatic_rollback() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let state_dir = dir.path().join("state");
        fs::create_dir_all(&state_dir)?;
        let target = dir.path().join("singfleet-agent");
        let staged = dir.path().join("staged");
        let old_bytes = binary("singfleet-agent 1.3.0");
        let new_bytes = binary("singfleet-agent 9.0.0");
        fs::write(&target, &old_bytes)?;
        fs::write(&staged, &new_bytes)?;
        let new_hash = offer(new_bytes.as_bytes()).sha256;

        stage_and_swap_with_trial(
            &target,
            &staged,
            "9.0.0",
            &new_hash,
            Some(&state_dir),
            "1.3.0",
            5_000,
        )
        .await?;

        for boot in 1..=3 {
            assert_eq!(
                record_trial_boot(&state_dir, "9.0.0", 5_000 + boot * 5)?,
                TrialAction::None
            );
        }
        let action = record_trial_boot(&state_dir, "9.0.0", 5_020)?;
        let TrialAction::Rollback { trial, reason } = action else {
            panic!("expected rollback when boot_count > 3, got {action:?}");
        };
        assert!(reason.contains("boot_count=4"));

        rollback_trial(&state_dir, &target, &trial, &reason)?;
        assert_eq!(fs::read(&target)?, old_bytes.as_bytes());
        assert!(read_trial(&state_dir)?.is_none());
        assert!(is_rejected_offer(&state_dir, "9.0.0", &new_hash));
        Ok(())
    }
}
