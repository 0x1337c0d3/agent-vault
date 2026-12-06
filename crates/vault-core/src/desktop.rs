//! `desktop.rs`: Shared Desktop Control Plane helpers for `AgentVault.app` (SwiftUI) and Tauri.
//!
//! Provides:
//! 1. Structured read/write of per-repository `.agentvault.yaml` (egress allowlist/denylist) and
//!    `.agentvault` (locked secret globs + `[mcp.servers.<name>]` policies) for the Visual Policy Studio.
//! 2. Ready-to-use configuration generators and safe non-destructive 1-click installers for
//!    **Claude Desktop**, **Cursor**, **VS Code**, **Zed (ACP)**, and **Zero-NIC Remote-SSH** (`ssh-stdio`).

use crate::canary::{load_agentvault_patterns, HostRule};
use crate::mcp::{parse_mcp_toml_sections, McpSkillSpec, McpTransport};
use crate::proxy::{builtin_default_egress_allowlist, parse_egress_allowlist_yaml};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

// ---------------------------------------------------------------------------
// 1. Visual Policy Studio Model (`.agentvault.yaml` + `.agentvault`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct McpServerPolicyDto {
    pub name: String,
    pub transport: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub auth_env: String,
    #[serde(default)]
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub pass_env: Vec<String>,
    #[serde(default)]
    pub allow_tools: Vec<String>,
    #[serde(default)]
    pub jit_tools: Vec<String>,
    #[serde(default)]
    pub deny_tools: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkspacePolicyDocument {
    pub egress_mode: String,
    pub builtin_hosts: Vec<String>,
    pub custom_allow_hosts: Vec<String>,
    pub custom_deny_hosts: Vec<String>,
    pub blocked_file_patterns: Vec<String>,
    pub mcp_servers: Vec<McpServerPolicyDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspacePolicyUpdate {
    pub egress_mode: String,
    pub custom_allow_hosts: Vec<String>,
    pub custom_deny_hosts: Vec<String>,
    pub blocked_file_patterns: Vec<String>,
    pub mcp_servers: Vec<McpServerPolicyDto>,
}

pub fn read_workspace_policy_rust(workspace_root: &Path) -> Result<WorkspacePolicyDocument, String> {
    let builtin_hosts: Vec<String> = builtin_default_egress_allowlist()
        .into_iter()
        .map(|r| r.display_label())
        .collect();

    let yaml_path = if workspace_root.join(".agentvault.yaml").is_file() {
        Some(workspace_root.join(".agentvault.yaml"))
    } else if workspace_root.join(".agentvault.yml").is_file() {
        Some(workspace_root.join(".agentvault.yml"))
    } else {
        None
    };

    let (egress_mode, custom_allow_hosts, custom_deny_hosts) = if let Some(yp) = yaml_path {
        let text = std::fs::read_to_string(&yp)
            .map_err(|e| format!("failed reading {}: {e}", yp.display()))?;
        let parsed = parse_egress_allowlist_yaml(&text);
        let mode = if parsed.replace_defaults {
            "replace".to_string()
        } else {
            "extend".to_string()
        };
        let allow = parsed
            .allow_rules
            .into_iter()
            .map(|r| r.display_label())
            .collect();
        let deny = parsed
            .deny_rules
            .into_iter()
            .map(|r| r.display_label())
            .collect();
        (mode, allow, deny)
    } else {
        ("extend".to_string(), Vec::new(), Vec::new())
    };

    let blocked_file_patterns = load_agentvault_patterns(workspace_root);

    let mut mcp_map = BTreeMap::new();
    for fname in [".agentvault.toml", ".agentvault"] {
        let p = workspace_root.join(fname);
        if let Ok(text) = std::fs::read_to_string(&p) {
            for (k, v) in parse_mcp_toml_sections(&text, workspace_root) {
                mcp_map.insert(k, v);
            }
        }
    }

    let mcp_servers = mcp_map
        .into_values()
        .map(|srv| match srv.transport {
            McpTransport::Http { url, auth_env } => McpServerPolicyDto {
                name: srv.name,
                transport: "http".to_string(),
                url,
                auth_env: auth_env.unwrap_or_default(),
                command: String::new(),
                args: Vec::new(),
                pass_env: Vec::new(),
                allow_tools: srv.allow_tools,
                jit_tools: srv.jit_tools,
                deny_tools: srv.deny_tools,
            },
            McpTransport::Stdio {
                command,
                args,
                pass_env,
            } => McpServerPolicyDto {
                name: srv.name,
                transport: "stdio".to_string(),
                url: String::new(),
                auth_env: String::new(),
                command,
                args,
                pass_env,
                allow_tools: srv.allow_tools,
                jit_tools: srv.jit_tools,
                deny_tools: srv.deny_tools,
            },
        })
        .collect();

    Ok(WorkspacePolicyDocument {
        egress_mode,
        builtin_hosts,
        custom_allow_hosts,
        custom_deny_hosts,
        blocked_file_patterns,
        mcp_servers,
    })
}

pub fn save_workspace_policy_rust(
    workspace_root: &Path,
    update: &WorkspacePolicyUpdate,
) -> Result<(), String> {
    if !workspace_root.is_dir() {
        return Err(format!(
            "workspace directory does not exist: {}",
            workspace_root.display()
        ));
    }

    // 1. Write or clean up `.agentvault.yaml`
    let yaml_path = workspace_root.join(".agentvault.yaml");
    let clean_allow: Vec<String> = update
        .custom_allow_hosts
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let clean_deny: Vec<String> = update
        .custom_deny_hosts
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let mode = if update.egress_mode.eq_ignore_ascii_case("replace") {
        "replace"
    } else {
        "extend"
    };

    if mode == "extend" && clean_allow.is_empty() && clean_deny.is_empty() {
        if yaml_path.exists() {
            let _ = std::fs::remove_file(&yaml_path);
        }
    } else {
        let mut yaml = String::from(
            "# Agent Vault — Per-Repository Outbound HTTPS Egress Policy\n\
             # Managed via Policy Studio (write-locked inside the sandbox VM).\n\n",
        );
        yaml.push_str(&format!("mode: {mode}\n\n"));
        if clean_allow.is_empty() {
            yaml.push_str("hosts: []\n");
        } else {
            yaml.push_str("hosts:\n");
            for h in &clean_allow {
                if h.starts_with('*') {
                    yaml.push_str(&format!("  - \"{h}\"\n"));
                } else {
                    yaml.push_str(&format!("  - {h}\n"));
                }
            }
        }
        if !clean_deny.is_empty() {
            yaml.push_str("\ndeny_hosts:\n");
            for d in &clean_deny {
                if d.starts_with('*') {
                    yaml.push_str(&format!("  - \"{d}\"\n"));
                } else {
                    yaml.push_str(&format!("  - {d}\n"));
                }
            }
        }
        std::fs::write(&yaml_path, yaml)
            .map_err(|e| format!("failed writing {}: {e}", yaml_path.display()))?;
    }

    // 2. Preserve any existing `[mcp.servers.<name>.skills.<skill>]` blocks in `.agentvault`
    let av_path = workspace_root.join(".agentvault");
    let mut existing_skills: BTreeMap<String, BTreeMap<String, McpSkillSpec>> = BTreeMap::new();
    if let Ok(prev_text) = std::fs::read_to_string(&av_path) {
        for (srv_name, srv_cfg) in parse_mcp_toml_sections(&prev_text, workspace_root) {
            if !srv_cfg.skills.is_empty() {
                existing_skills.insert(srv_name, srv_cfg.skills);
            }
        }
    }

    let clean_patterns: Vec<String> = update
        .blocked_file_patterns
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.starts_with('#') && !s.starts_with('['))
        .collect();

    if clean_patterns.is_empty() && update.mcp_servers.is_empty() && existing_skills.is_empty() {
        if av_path.exists() {
            let _ = std::fs::remove_file(&av_path);
        }
    } else {
        let mut av = String::new();
        if !clean_patterns.is_empty() {
            av.push_str("# Vault-locked secret file patterns (EACCES on read & write inside VM)\n");
            for pat in &clean_patterns {
                av.push_str(pat);
                av.push('\n');
            }
            av.push('\n');
        }

        for srv in &update.mcp_servers {
            let name = sanitize_slug(&srv.name);
            if name.is_empty() {
                continue;
            }
            av.push_str(&format!("[mcp.servers.{name}]\n"));
            if srv.transport.eq_ignore_ascii_case("stdio") {
                av.push_str("transport = \"stdio\"\n");
                av.push_str(&format!(
                    "command = {}\n",
                    serde_json::to_string(srv.command.trim()).unwrap_or_else(|_| "\"\"".into())
                ));
                if !srv.args.is_empty() {
                    av.push_str(&format!(
                        "args = {}\n",
                        serde_json::to_string(&srv.args).unwrap_or_else(|_| "[]".into())
                    ));
                }
                if !srv.pass_env.is_empty() {
                    av.push_str(&format!(
                        "pass_env = {}\n",
                        serde_json::to_string(&srv.pass_env).unwrap_or_else(|_| "[]".into())
                    ));
                }
            } else {
                av.push_str("transport = \"http\"\n");
                av.push_str(&format!(
                    "url = {}\n",
                    serde_json::to_string(srv.url.trim()).unwrap_or_else(|_| "\"\"".into())
                ));
                if !srv.auth_env.trim().is_empty() {
                    av.push_str(&format!(
                        "auth_env = {}\n",
                        serde_json::to_string(srv.auth_env.trim()).unwrap_or_else(|_| "\"\"".into())
                    ));
                }
            }
            if !srv.allow_tools.is_empty() {
                av.push_str(&format!(
                    "allow_tools = {}\n",
                    serde_json::to_string(&srv.allow_tools).unwrap_or_else(|_| "[]".into())
                ));
            }
            if !srv.jit_tools.is_empty() {
                av.push_str(&format!(
                    "jit_tools = {}\n",
                    serde_json::to_string(&srv.jit_tools).unwrap_or_else(|_| "[]".into())
                ));
            }
            if !srv.deny_tools.is_empty() {
                av.push_str(&format!(
                    "deny_tools = {}\n",
                    serde_json::to_string(&srv.deny_tools).unwrap_or_else(|_| "[]".into())
                ));
            }
            av.push('\n');

            if let Some(skills) = existing_skills.remove(&name) {
                for (sk_name, sk) in skills {
                    av.push_str(&format!("[mcp.servers.{name}.skills.{sk_name}]\n"));
                    av.push_str(&format!(
                        "path = {}\n",
                        serde_json::to_string(&sk.path.to_string_lossy()).unwrap_or_default()
                    ));
                    if let Some(sha) = sk.sha256 {
                        av.push_str(&format!("sha256 = \"{sha}\"\n"));
                    }
                    av.push('\n');
                }
            }
        }

        std::fs::write(&av_path, av)
            .map_err(|e| format!("failed writing {}: {e}", av_path.display()))?;
    }

    let _ = HostRule::Exact; // keep import clean
    Ok(())
}

// ---------------------------------------------------------------------------
// 2. One-Click Desktop & IDE Connectors (Claude Desktop, Cursor, VS Code, Zed, SSH)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdeConnectorBundle {
    pub server_key: String,
    pub cli_binary_path: String,
    pub claude_desktop_config_path: String,
    pub claude_desktop_json: String,
    pub cursor_mcp_path: String,
    pub cursor_mcp_json: String,
    pub vscode_mcp_path: String,
    pub vscode_mcp_json: String,
    pub zed_acp_command: String,
    pub codex_stdio_command: String,
    pub ssh_host_alias: String,
    pub ssh_config_path: String,
    pub ssh_config_entry: String,
    pub cursor_remote_ssh_command: String,
    pub vscode_remote_ssh_command: String,
}

pub fn build_ide_connectors_rust(
    workspace_root: &Path,
    cli_binary_path: &str,
) -> IdeConnectorBundle {
    let repo_name = workspace_root
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "repo".to_string());
    let slug = {
        let s = sanitize_slug(&repo_name).to_ascii_lowercase();
        if s.is_empty() {
            "repo".to_string()
        } else {
            s
        }
    };

    let server_key = format!("agent-vault-{slug}");
    let ssh_host_alias = format!("vault-{slug}");
    let ws_str = workspace_root.display().to_string();
    let cli_str = if cli_binary_path.trim().is_empty() {
        "agent-vault"
    } else {
        cli_binary_path.trim()
    };

    let mcp_entry = json!({
        "command": cli_str,
        "args": ["mcp", "-C", ws_str]
    });
    let claude_json = serde_json::to_string_pretty(&json!({
        "mcpServers": {
            (&server_key): mcp_entry
        }
    }))
    .unwrap_or_default();

    let vscode_json = serde_json::to_string_pretty(&json!({
        "servers": {
            (&server_key): {
                "type": "stdio",
                "command": cli_str,
                "args": ["mcp", "-C", ws_str]
            }
        }
    }))
    .unwrap_or_default();

    let home = home_dir_path();
    let ssh_dir = home.join(".config/agent-vault/ssh");
    let ssh_key = ssh_dir.join("id_ed25519");
    let known_hosts = ssh_dir.join("known_hosts");
    let ssh_config_path = home.join(".ssh/config");

    let ssh_config_entry = format!(
        "# BEGIN agent-vault:{ssh_host_alias}\n\
         Host {ssh_host_alias}\n\
         \x20 HostName localhost\n\
         \x20 User root\n\
         \x20 IdentityFile \"{}\"\n\
         \x20 IdentitiesOnly yes\n\
         \x20 StrictHostKeyChecking accept-new\n\
         \x20 UserKnownHostsFile \"{}\"\n\
         \x20 ProxyCommand \"{}\" ssh-stdio -C \"{}\"\n\
         # END agent-vault:{ssh_host_alias}\n",
        ssh_key.display(),
        known_hosts.display(),
        cli_str,
        ws_str
    );

    IdeConnectorBundle {
        server_key,
        cli_binary_path: cli_str.to_string(),
        claude_desktop_config_path: claude_desktop_config_path()
            .display()
            .to_string(),
        claude_desktop_json: claude_json.clone(),
        cursor_mcp_path: workspace_root.join(".cursor/mcp.json").display().to_string(),
        cursor_mcp_json: claude_json,
        vscode_mcp_path: workspace_root.join(".vscode/mcp.json").display().to_string(),
        vscode_mcp_json: vscode_json,
        zed_acp_command: format!("\"{cli_str}\" exec --stdio -C \"{ws_str}\" -- claude"),
        codex_stdio_command: format!(
            "\"{cli_str}\" exec --stdio -C \"{ws_str}\" -- codex app-server"
        ),
        cursor_remote_ssh_command: format!(
            "cursor --folder-uri \"vscode-remote://ssh-remote+{ssh_host_alias}/work\""
        ),
        vscode_remote_ssh_command: format!(
            "code --folder-uri \"vscode-remote://ssh-remote+{ssh_host_alias}/work\""
        ),
        ssh_host_alias,
        ssh_config_path: ssh_config_path.display().to_string(),
        ssh_config_entry,
    }
}

/// Non-destructively installs an IDE connector (`"cursor_mcp"`, `"vscode_mcp"`,
/// `"claude_desktop"`, or `"ssh_config"`), returning the written target file path.
pub fn install_ide_connector_rust(
    target: &str,
    workspace_root: &Path,
    cli_binary_path: &str,
) -> Result<String, String> {
    let bundle = build_ide_connectors_rust(workspace_root, cli_binary_path);

    match target {
        "cursor_mcp" => {
            let path = workspace_root.join(".cursor/mcp.json");
            merge_mcp_json_file(
                &path,
                "mcpServers",
                &bundle.server_key,
                json!({
                    "command": bundle.cli_binary_path,
                    "args": ["mcp", "-C", workspace_root.display().to_string()]
                }),
            )?;
            Ok(path.display().to_string())
        }
        "vscode_mcp" => {
            let path = workspace_root.join(".vscode/mcp.json");
            merge_mcp_json_file(
                &path,
                "servers",
                &bundle.server_key,
                json!({
                    "type": "stdio",
                    "command": bundle.cli_binary_path,
                    "args": ["mcp", "-C", workspace_root.display().to_string()]
                }),
            )?;
            Ok(path.display().to_string())
        }
        "claude_desktop" => {
            let path = claude_desktop_config_path();
            merge_mcp_json_file(
                &path,
                "mcpServers",
                &bundle.server_key,
                json!({
                    "command": bundle.cli_binary_path,
                    "args": ["mcp", "-C", workspace_root.display().to_string()]
                }),
            )?;
            Ok(path.display().to_string())
        }
        "ssh_config" => {
            let _ = ensure_host_ssh_keypair_rust()?;
            let path = PathBuf::from(&bundle.ssh_config_path);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("failed creating {}: {e}", parent.display()))?;
                set_owner_only_dir_perms(parent);
            }
            let existing = std::fs::read_to_string(&path).unwrap_or_default();
            let begin_marker = format!("# BEGIN agent-vault:{}", bundle.ssh_host_alias);
            let end_marker = format!("# END agent-vault:{}", bundle.ssh_host_alias);

            let updated = if let (Some(start), Some(end_rel)) = (
                existing.find(&begin_marker),
                existing.find(&end_marker),
            ) {
                let after_end = existing[end_rel..]
                    .find('\n')
                    .map(|nl| end_rel + nl + 1)
                    .unwrap_or(existing.len());
                let mut s = String::with_capacity(existing.len() + bundle.ssh_config_entry.len());
                s.push_str(&existing[..start]);
                s.push_str(&bundle.ssh_config_entry);
                s.push_str(&existing[after_end..]);
                s
            } else {
                let mut s = existing;
                if !s.is_empty() && !s.ends_with('\n') {
                    s.push('\n');
                }
                if !s.is_empty() {
                    s.push('\n');
                }
                s.push_str(&bundle.ssh_config_entry);
                s
            };

            std::fs::write(&path, updated)
                .map_err(|e| format!("failed writing {}: {e}", path.display()))?;
            set_owner_only_file_perms(&path);
            Ok(path.display().to_string())
        }
        other => Err(format!("unknown connector target '{other}'")),
    }
}

/// Ensures `~/.config/agent-vault/ssh/id_ed25519` + `.pub` exist on the host for zero-NIC
/// `agent-vault ssh-stdio` Remote-SSH sessions, returning `(private_key_path, public_key_line)`.
pub fn ensure_host_ssh_keypair_rust() -> Result<(PathBuf, String), String> {
    let ssh_dir = home_dir_path().join(".config/agent-vault/ssh");
    std::fs::create_dir_all(&ssh_dir)
        .map_err(|e| format!("failed creating {}: {e}", ssh_dir.display()))?;
    set_owner_only_dir_perms(&ssh_dir);

    let priv_key = ssh_dir.join("id_ed25519");
    let pub_key = ssh_dir.join("id_ed25519.pub");

    if !priv_key.exists() || !pub_key.exists() {
        let _ = std::fs::remove_file(&priv_key);
        let _ = std::fs::remove_file(&pub_key);
        let status = Command::new("ssh-keygen")
            .args([
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                "agent-vault-local",
            ])
            .arg("-f")
            .arg(&priv_key)
            .status()
            .map_err(|e| format!("failed invoking ssh-keygen: {e}"))?;
        if !status.success() {
            return Err("ssh-keygen failed generating ~/.config/agent-vault/ssh/id_ed25519".into());
        }
        set_owner_only_file_perms(&priv_key);
    }

    let pub_line = std::fs::read_to_string(&pub_key)
        .map_err(|e| format!("failed reading {}: {e}", pub_key.display()))?
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    if pub_line.is_empty() {
        return Err("empty SSH public key".into());
    }
    Ok((priv_key, pub_line))
}

fn merge_mcp_json_file(
    path: &Path,
    top_key: &str,
    server_key: &str,
    entry_val: Value,
) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed creating {}: {e}", parent.display()))?;
    }

    let mut root_obj = if path.exists() {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
        if raw.trim().is_empty() {
            serde_json::Map::new()
        } else {
            serde_json::from_str::<Value>(&raw)
                .map_err(|e| format!("existing {} is invalid JSON: {e}", path.display()))?
                .as_object()
                .cloned()
                .ok_or_else(|| format!("existing {} root is not a JSON object", path.display()))?
        }
    } else {
        serde_json::Map::new()
    };

    let servers_val = root_obj
        .entry(top_key.to_string())
        .or_insert_with(|| Value::Object(serde_json::Map::new()));
    if !servers_val.is_object() {
        *servers_val = Value::Object(serde_json::Map::new());
    }
    if let Some(map) = servers_val.as_object_mut() {
        map.insert(server_key.to_string(), entry_val);
    }

    let mut formatted = serde_json::to_string_pretty(&Value::Object(root_obj))
        .map_err(|e| format!("failed serializing JSON: {e}"))?;
    formatted.push('\n');
    std::fs::write(path, formatted)
        .map_err(|e| format!("failed writing {}: {e}", path.display()))
}

fn claude_desktop_config_path() -> PathBuf {
    if cfg!(target_vendor = "apple") {
        home_dir_path().join("Library/Application Support/Claude/claude_desktop_config.json")
    } else if cfg!(windows) {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            PathBuf::from(appdata).join("Claude").join("claude_desktop_config.json")
        } else {
            home_dir_path().join("AppData/Roaming/Claude/claude_desktop_config.json")
        }
    } else {
        home_dir_path().join(".config/Claude/claude_desktop_config.json")
    }
}

fn home_dir_path() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn sanitize_slug(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
            out.push(c);
        } else if c.is_whitespace() || c == '.' {
            out.push('-');
        }
    }
    out.trim_matches('-').to_string()
}

#[cfg(unix)]
fn set_owner_only_dir_perms(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
fn set_owner_only_dir_perms(_path: &Path) {}

#[cfg(unix)]
fn set_owner_only_file_perms(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn set_owner_only_file_perms(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_studio_roundtrips_egress_yaml_and_mcp_servers_and_merges_ide_configs() {
        let tmp = std::env::temp_dir().join(format!("vault_desktop_ctrl_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join(".cursor")).unwrap();
        // Pre-seed `.cursor/mcp.json` with another server to verify non-destructive merge
        std::fs::write(
            tmp.join(".cursor/mcp.json"),
            r#"{"mcpServers":{"existing-srv":{"command":"node","args":["s.js"]}}}"#,
        )
        .unwrap();

        let update = WorkspacePolicyUpdate {
            egress_mode: "extend".to_string(),
            custom_allow_hosts: vec![
                "api.mycorp.internal".to_string(),
                "*.staging.mycorp.internal".to_string(),
            ],
            custom_deny_hosts: vec!["gitlab.com".to_string()],
            blocked_file_patterns: vec!["secrets/*".to_string()],
            mcp_servers: vec![McpServerPolicyDto {
                name: "linear".to_string(),
                transport: "http".to_string(),
                url: "https://mcp.linear.app/mcp".to_string(),
                auth_env: "LINEAR_API_KEY".to_string(),
                command: String::new(),
                args: Vec::new(),
                pass_env: Vec::new(),
                allow_tools: vec!["list_*".to_string()],
                jit_tools: vec!["create_*".to_string()],
                deny_tools: vec!["delete_*".to_string()],
            }],
        };

        save_workspace_policy_rust(&tmp, &update).unwrap();
        let loaded = read_workspace_policy_rust(&tmp).unwrap();
        assert_eq!(loaded.egress_mode, "extend");
        assert_eq!(
            loaded.custom_allow_hosts,
            vec!["api.mycorp.internal", "*.staging.mycorp.internal"]
        );
        assert_eq!(loaded.custom_deny_hosts, vec!["gitlab.com"]);
        assert_eq!(loaded.blocked_file_patterns, vec!["secrets/*"]);
        assert_eq!(loaded.mcp_servers.len(), 1);
        assert_eq!(loaded.mcp_servers[0].name, "linear");
        assert_eq!(loaded.mcp_servers[0].deny_tools, vec!["delete_*"]);

        // Install `.cursor/mcp.json` and `.vscode/mcp.json` and verify existing servers remain intact
        let cursor_written =
            install_ide_connector_rust("cursor_mcp", &tmp, "/usr/local/bin/agent-vault").unwrap();
        let cursor_val: Value =
            serde_json::from_str(&std::fs::read_to_string(cursor_written).unwrap()).unwrap();
        assert!(cursor_val["mcpServers"]["existing-srv"].is_object());
        let bundle = build_ide_connectors_rust(&tmp, "/usr/local/bin/agent-vault");
        assert_eq!(
            cursor_val["mcpServers"][&bundle.server_key]["command"],
            "/usr/local/bin/agent-vault"
        );
        assert!(bundle.zed_acp_command.contains("exec --stdio"));
        assert!(bundle.ssh_config_entry.contains("ssh-stdio"));

        let vscode_written =
            install_ide_connector_rust("vscode_mcp", &tmp, "/usr/local/bin/agent-vault").unwrap();
        let vscode_val: Value =
            serde_json::from_str(&std::fs::read_to_string(vscode_written).unwrap()).unwrap();
        assert_eq!(vscode_val["servers"][&bundle.server_key]["type"], "stdio");

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
