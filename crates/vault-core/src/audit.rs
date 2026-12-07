//! `audit.rs`: Persistent, sanitized, owner-only (`0600`) `.jsonl` security audit logger.
//!
//! Security Invariant:
//! Only `VaultEvent` values (which structurally carry zero raw secret bytes — only variable names,
//! masked canary previews, domains, relative paths, and decision reasons) are ever serialized here.

use crate::events::VaultEvent;
use rand::RngCore;
use serde::Serialize;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Rotate `audit.jsonl` -> `audit.jsonl.1` once it reaches 10 MiB.
pub const MAX_AUDIT_LOG_BYTES: u64 = 10 * 1024 * 1024;

#[derive(Serialize)]
struct AuditRecord<'a> {
    ts_ms: u64,
    iso_utc: String,
    session_id: &'a str,
    pid: u32,
    workspace: &'a str,
    event: &'a VaultEvent,
}

pub struct AuditLogger {
    file: Mutex<File>,
    path: PathBuf,
    session_id: String,
    pid: u32,
    workspace: String,
}

impl AuditLogger {
    /// Opens the default platform audit log (unless disabled via `AGENT_VAULT_AUDIT_LOG=off`
    /// or running inside `#[cfg(test)]` without an explicit path override).
    pub fn open_default(workspace_root: &Path) -> Option<Self> {
        #[cfg(test)]
        {
            // Keep unit tests hermetic unless `AGENT_VAULT_AUDIT_LOG` is explicitly set.
            let ov = std::env::var("AGENT_VAULT_AUDIT_LOG").ok()?;
            if is_disabled_env_value(&ov) || ov.trim().is_empty() {
                return None;
            }
            Self::open_at(Path::new(&ov), workspace_root).ok()
        }

        #[cfg(not(test))]
        {
            let path = resolve_audit_log_path()?;
            Self::open_at(&path, workspace_root).ok()
        }
    }

    pub fn open_at(path: &Path, workspace_root: &Path) -> std::io::Result<Self> {
        if let Some(parent) = path.parent() {
            create_private_dir_all(parent)?;
        }

        rotate_if_exceeds(path, MAX_AUDIT_LOG_BYTES);

        let file = open_private_append_file(path)?;

        let mut rnd = [0u8; 6];
        rand::rngs::OsRng.fill_bytes(&mut rnd);
        let session_id = format!(
            "s-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            rnd[0], rnd[1], rnd[2], rnd[3], rnd[4], rnd[5]
        );

        Ok(Self {
            file: Mutex::new(file),
            path: path.to_path_buf(),
            session_id,
            pid: std::process::id(),
            workspace: workspace_root.display().to_string(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn record(&self, event: &VaultEvent) {
        // Omit high-frequency internal FD lifecycle plumbing so `audit.jsonl` stays pure signal.
        if matches!(
            event,
            VaultEvent::VsockConnected { .. } | VaultEvent::VsockClosed { .. }
        ) {
            return;
        }

        let (ts_ms, iso_utc) = now_utc_timestamp();
        let rec = AuditRecord {
            ts_ms,
            iso_utc,
            session_id: &self.session_id,
            pid: self.pid,
            workspace: &self.workspace,
            event,
        };

        let Ok(mut buf) = serde_json::to_vec(&rec) else {
            return;
        };
        buf.push(b'\n');

        if let Ok(mut guard) = self.file.lock() {
            let _ = guard.write_all(&buf);
        }
    }
}

/// Resolves the canonical `audit.jsonl` path for the current OS & user environment:
/// - `AGENT_VAULT_AUDIT_LOG`: explicit file path (or `off`/`0`/`false`/`none` to disable)
/// - `AGENT_VAULT_AUDIT_DIR`: explicit directory (`<dir>/audit.jsonl`)
/// - `AGENT_VAULT_SHARED_DIR`: shared Mac App Store App Group / container directory (`<dir>/Logs/audit.jsonl`)
/// - **macOS:** `~/Library/Logs/AgentVault/audit.jsonl`
/// - **Linux:** `$XDG_STATE_HOME/agent-vault/audit.jsonl` (`~/.local/state/agent-vault/audit.jsonl`)
/// - **Windows:** `%LOCALAPPDATA%\AgentVault\Logs\audit.jsonl`
pub fn resolve_audit_log_path() -> Option<PathBuf> {
    if let Ok(explicit_file) = std::env::var("AGENT_VAULT_AUDIT_LOG") {
        let trimmed = explicit_file.trim();
        if is_disabled_env_value(trimmed) {
            return None;
        }
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }

    if let Ok(explicit_dir) = std::env::var("AGENT_VAULT_AUDIT_DIR") {
        let trimmed = explicit_dir.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed).join("audit.jsonl"));
        }
    }

    if let Ok(shared_dir) = std::env::var("AGENT_VAULT_SHARED_DIR") {
        let trimmed = shared_dir.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed).join("Logs").join("audit.jsonl"));
        }
    }

    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME")?;
        Some(
            PathBuf::from(home)
                .join("Library")
                .join("Logs")
                .join("AgentVault")
                .join("audit.jsonl"),
        )
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(state_home) = std::env::var_os("XDG_STATE_HOME") {
            if !state_home.is_empty() {
                return Some(
                    PathBuf::from(state_home)
                        .join("agent-vault")
                        .join("audit.jsonl"),
                );
            }
        }
        let home = std::env::var_os("HOME")?;
        Some(
            PathBuf::from(home)
                .join(".local")
                .join("state")
                .join("agent-vault")
                .join("audit.jsonl"),
        )
    }

    #[cfg(windows)]
    {
        let local_app_data =
            std::env::var_os("LOCALAPPDATA").or_else(|| std::env::var_os("APPDATA"))?;
        Some(
            PathBuf::from(local_app_data)
                .join("AgentVault")
                .join("Logs")
                .join("audit.jsonl"),
        )
    }
}

fn is_disabled_env_value(val: &str) -> bool {
    matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "0" | "off" | "false" | "no" | "none"
    )
}

fn rotate_if_exceeds(path: &Path, max_bytes: u64) {
    if let Ok(meta) = fs::metadata(path) {
        if meta.len() >= max_bytes {
            let rotated = PathBuf::from(format!("{}.1", path.display()));
            let _ = fs::rename(path, rotated);
        }
    }
}

#[cfg(unix)]
fn create_private_dir_all(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

#[cfg(windows)]
fn create_private_dir_all(dir: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dir)
}

#[cfg(unix)]
fn open_private_append_file(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)
}

#[cfg(windows)]
fn open_private_append_file(path: &Path) -> std::io::Result<File> {
    OpenOptions::new().create(true).append(true).open(path)
}

/// Formats `SystemTime::now()` into `(epoch_millis, "YYYY-MM-DDTHH:MM:SS.mmmZ")` using
/// Howard Hinnant's proleptic Gregorian `civil_from_days` algorithm (zero external crate bloat).
fn now_utc_timestamp() -> (u64, String) {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let total_ms = dur.as_millis() as u64;
    let total_secs = dur.as_secs();
    let millis = dur.subsec_millis();

    let days = (total_secs / 86_400) as i64;
    let rem_secs = total_secs % 86_400;
    let hour = rem_secs / 3600;
    let minute = (rem_secs % 3600) / 60;
    let second = rem_secs % 60;

    let (year, month, day) = civil_from_days(days);
    let iso =
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z");
    (total_ms, iso)
}

fn civil_from_days(days_since_1970: i64) -> (i64, u32, u32) {
    let z = days_since_1970 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canary::CanaryVault;

    #[test]
    fn writes_sanitized_jsonl_rotates_on_cap_and_never_logs_raw_secrets() {
        let tmp =
            std::env::temp_dir().join(format!("agent_vault_audit_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let real_secret = "sk-ant-api03-SUPER_SECRET_NEVER_ON_DISK_99887766";
        fs::write(
            tmp.join(".env"),
            format!("ANTHROPIC_API_KEY={real_secret}\n"),
        )
        .unwrap();

        let vault = CanaryVault::from_workspace(&tmp).unwrap();
        let manifest = vault.build_manifest(&tmp);

        let log_path = tmp.join("logs/audit.jsonl");
        let logger = AuditLogger::open_at(&log_path, &tmp).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&log_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "audit.jsonl must be owner-only 0600");
        }

        logger.record(&VaultEvent::SessionStarted {
            workspace_root: tmp.display().to_string(),
            secret_count: 1,
            ca_common_name: "Test CA".to_string(),
            manifest,
        });
        // Internal FD noise must be skipped
        logger.record(&VaultEvent::VsockConnected {
            port: 5001,
            conn_id: 1,
        });
        logger.record(&VaultEvent::SecretSwapped {
            env_key: "ANTHROPIC_API_KEY".to_string(),
            target_host: "api.anthropic.com".to_string(),
            location: "x-api-key".to_string(),
        });
        logger.record(&VaultEvent::SessionClosed);

        let contents = fs::read_to_string(&log_path).unwrap();
        assert!(
            !contents.contains(real_secret),
            "raw secret value must NEVER appear in audit.jsonl!"
        );

        let lines: Vec<&str> = contents.lines().collect();
        assert_eq!(
            lines.len(),
            3,
            "expected 3 high-signal JSONL lines (VsockConnected skipped)"
        );

        let parsed: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(parsed["event"]["type"], "secret_swapped");
        assert_eq!(parsed["event"]["env_key"], "ANTHROPIC_API_KEY");
        assert_eq!(parsed["event"]["target_host"], "api.anthropic.com");
        assert!(parsed["session_id"].as_str().unwrap().starts_with("s-"));
        assert!(parsed["iso_utc"].as_str().unwrap().ends_with('Z'));

        // Verify size-cap rotation (`audit.jsonl` -> `audit.jsonl.1`)
        rotate_if_exceeds(&log_path, 10);
        assert!(PathBuf::from(format!("{}.1", log_path.display())).exists());

        let _ = fs::remove_dir_all(&tmp);
    }
}
