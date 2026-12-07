//! `desktop.rs`: Shared Desktop Control Plane helpers for `AgentVault.app` (SwiftUI) and Tauri.
//!
//! Provides:
//! 1. Structured read/write of per-repository `.agentvault.yaml` (egress allowlist/denylist) and
//!    `.agentvault` (locked secret globs + `[mcp.servers.<name>]` policies) for the Visual Policy Studio.
//! 2. Ready-to-use configuration generators and safe non-destructive 1-click installers for
//!    **Claude Desktop**, **Cursor**, **VS Code**, **Zed (ACP)**, and **Zero-NIC Remote-SSH** (`ssh-stdio`).

use crate::audit::AuditLogger;
use crate::canary::{
    is_pem_filename, is_shadowable_secret_filename, is_unconditionally_locked_secret_path,
    load_agentvault_patterns, pem_bytes_contain_private_key, HostRule,
};
use crate::events::VaultEvent;
use crate::fs_9p::is_write_protected_path;
use crate::mcp::{parse_mcp_toml_sections, McpSkillSpec, McpTransport};
use crate::proxy::{builtin_default_egress_allowlist, parse_egress_allowlist_yaml};
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use rand::RngCore;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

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

pub fn read_workspace_policy_rust(
    workspace_root: &Path,
) -> Result<WorkspacePolicyDocument, String> {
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
                        serde_json::to_string(srv.auth_env.trim())
                            .unwrap_or_else(|_| "\"\"".into())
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
    pub claude_code_settings_path: String,
    pub claude_code_settings_json: String,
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

    let real_home = real_user_home_dir();
    let ssh_dir = vault_ssh_dir();
    let ssh_key = ssh_dir.join("id_ed25519");
    let known_hosts = ssh_dir.join("known_hosts");
    let ssh_config_path = real_home.join(".ssh/config");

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

    let claude_code_preview = serde_json::to_string_pretty(&build_claude_code_guard_object(
        &server_key,
        cli_str,
        &ws_str,
    ))
    .unwrap_or_default();

    IdeConnectorBundle {
        server_key,
        cli_binary_path: cli_str.to_string(),
        claude_desktop_config_path: claude_desktop_config_path().display().to_string(),
        claude_desktop_json: claude_json.clone(),
        claude_code_settings_path: workspace_root
            .join(".claude/settings.local.json")
            .display()
            .to_string(),
        claude_code_settings_json: claude_code_preview,
        cursor_mcp_path: workspace_root
            .join(".cursor/mcp.json")
            .display()
            .to_string(),
        cursor_mcp_json: claude_json,
        vscode_mcp_path: workspace_root
            .join(".vscode/mcp.json")
            .display()
            .to_string(),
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
    install_ide_connector_at_path_rust(target, workspace_root, cli_binary_path, None)
}

/// Non-destructively installs an IDE connector into either its default target path or an
/// explicit user-authorized file path (e.g. granted via `NSOpenPanel` under Mac App Store App Sandbox).
pub fn install_ide_connector_at_path_rust(
    target: &str,
    workspace_root: &Path,
    cli_binary_path: &str,
    explicit_dest_path: Option<&Path>,
) -> Result<String, String> {
    let bundle = build_ide_connectors_rust(workspace_root, cli_binary_path);

    match target {
        "cursor_mcp" => {
            let path = explicit_dest_path
                .map(Path::to_path_buf)
                .unwrap_or_else(|| workspace_root.join(".cursor/mcp.json"));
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
            let path = explicit_dest_path
                .map(Path::to_path_buf)
                .unwrap_or_else(|| workspace_root.join(".vscode/mcp.json"));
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
        "claude_code" => {
            let (_mcp_path, settings_path) = install_claude_code_workspace_guard(
                workspace_root,
                &bundle.cli_binary_path,
                &bundle.server_key,
            )?;
            Ok(settings_path.display().to_string())
        }
        "claude_desktop" => {
            // Always guard `<repo>/.mcp.json` + `<repo>/.claude/settings.local.json` first so
            // Claude Code Desktop (`</>` "This computer" tab) cannot read raw `.env` or run
            // unsandboxed host Bash on the workspace!
            let _ = install_claude_code_workspace_guard(
                workspace_root,
                &bundle.cli_binary_path,
                &bundle.server_key,
            )?;
            let path = explicit_dest_path
                .map(Path::to_path_buf)
                .unwrap_or_else(claude_desktop_config_path);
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
            let path = explicit_dest_path
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from(&bundle.ssh_config_path));
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("failed creating {}: {e}", parent.display()))?;
                set_owner_only_dir_perms(parent);
            }
            let existing = std::fs::read_to_string(&path).unwrap_or_default();
            let begin_marker = format!("# BEGIN agent-vault:{}", bundle.ssh_host_alias);
            let end_marker = format!("# END agent-vault:{}", bundle.ssh_host_alias);

            let updated = if let (Some(start), Some(end_rel)) =
                (existing.find(&begin_marker), existing.find(&end_marker))
            {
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

/// Ensures the host Ed25519 SSH keypair (`id_ed25519` + `.pub`) exists inside Agent Vault's
/// shared SSH directory (`$AGENT_VAULT_SHARED_DIR/ssh` in MAS App Group builds, or
/// `~/.config/agent-vault/ssh` in standalone CLI builds) using in-process pure-Rust cryptography
/// so zero external subprocesses (`ssh-keygen`) are needed inside the macOS App Sandbox.
pub fn ensure_host_ssh_keypair_rust() -> Result<(PathBuf, String), String> {
    let ssh_dir = vault_ssh_dir();
    std::fs::create_dir_all(&ssh_dir)
        .map_err(|e| format!("failed creating {}: {e}", ssh_dir.display()))?;
    set_owner_only_dir_perms(&ssh_dir);

    let priv_key = ssh_dir.join("id_ed25519");
    let pub_key = ssh_dir.join("id_ed25519.pub");

    if !priv_key.exists() || !pub_key.exists() {
        let _ = std::fs::remove_file(&priv_key);
        let _ = std::fs::remove_file(&pub_key);

        let (mut pem_private, pub_line) = generate_openssh_ed25519_keypair("agent-vault-local")?;
        let write_res = write_private_key_file(&priv_key, pem_private.as_bytes());
        pem_private.zeroize();
        write_res?;

        std::fs::write(&pub_key, format!("{pub_line}\n"))
            .map_err(|e| format!("failed writing {}: {e}", pub_key.display()))?;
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

fn generate_openssh_ed25519_keypair(comment: &str) -> Result<(String, String), String> {
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let kp_res = Ed25519KeyPair::from_seed_unchecked(&seed);
    let kp = match kp_res {
        Ok(k) => k,
        Err(_) => {
            seed.zeroize();
            return Err("ring failed deriving Ed25519 keypair".into());
        }
    };
    let pub_bytes = kp.public_key().as_ref();

    let mut pub_blob = Vec::with_capacity(51);
    write_ssh_wire_bytes(&mut pub_blob, b"ssh-ed25519");
    write_ssh_wire_bytes(&mut pub_blob, pub_bytes);

    let mut check_bytes = [0u8; 4];
    rand::rngs::OsRng.fill_bytes(&mut check_bytes);

    let mut priv_section = Vec::with_capacity(160);
    priv_section.extend_from_slice(&check_bytes);
    priv_section.extend_from_slice(&check_bytes);
    write_ssh_wire_bytes(&mut priv_section, b"ssh-ed25519");
    write_ssh_wire_bytes(&mut priv_section, pub_bytes);

    let mut secret_64 = [0u8; 64];
    secret_64[..32].copy_from_slice(&seed);
    secret_64[32..].copy_from_slice(pub_bytes);
    seed.zeroize();
    write_ssh_wire_bytes(&mut priv_section, &secret_64);
    secret_64.zeroize();

    write_ssh_wire_bytes(&mut priv_section, comment.as_bytes());

    let mut pad: u8 = 1;
    while priv_section.len() % 8 != 0 {
        priv_section.push(pad);
        pad = pad.wrapping_add(1);
    }

    let mut outer = Vec::with_capacity(256);
    outer.extend_from_slice(b"openssh-key-v1\0");
    write_ssh_wire_bytes(&mut outer, b"none");
    write_ssh_wire_bytes(&mut outer, b"none");
    write_ssh_wire_bytes(&mut outer, b"");
    outer.extend_from_slice(&1u32.to_be_bytes());
    write_ssh_wire_bytes(&mut outer, &pub_blob);
    write_ssh_wire_bytes(&mut outer, &priv_section);
    priv_section.zeroize();

    let mut b64 = BASE64_STD.encode(&outer);
    outer.zeroize();

    let mut pem = String::with_capacity(b64.len() + 96);
    pem.push_str("-----BEGIN OPENSSH PRIVATE KEY-----\n");
    for chunk in b64.as_bytes().chunks(70) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            pem.push_str(line);
            pem.push('\n');
        }
    }
    pem.push_str("-----END OPENSSH PRIVATE KEY-----\n");
    b64.zeroize();

    let pub_line = format!("ssh-ed25519 {} {comment}", BASE64_STD.encode(&pub_blob));
    Ok((pem, pub_line))
}

fn write_ssh_wire_bytes(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}

#[cfg(unix)]
fn write_private_key_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("failed creating {}: {e}", path.display()))?;
    f.write_all(bytes)
        .map_err(|e| format!("failed writing {}: {e}", path.display()))?;
    set_owner_only_file_perms(path);
    Ok(())
}

#[cfg(not(unix))]
fn write_private_key_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    std::fs::write(path, bytes).map_err(|e| format!("failed writing {}: {e}", path.display()))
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
    std::fs::write(path, formatted).map_err(|e| format!("failed writing {}: {e}", path.display()))
}

fn claude_desktop_config_path() -> PathBuf {
    let home = real_user_home_dir();
    if cfg!(target_vendor = "apple") {
        home.join("Library/Application Support/Claude/claude_desktop_config.json")
    } else if cfg!(windows) {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            PathBuf::from(appdata)
                .join("Claude")
                .join("claude_desktop_config.json")
        } else {
            home.join("AppData/Roaming/Claude/claude_desktop_config.json")
        }
    } else {
        home.join(".config/Claude/claude_desktop_config.json")
    }
}

fn vault_ssh_dir() -> PathBuf {
    if let Ok(shared) = std::env::var("AGENT_VAULT_SHARED_DIR") {
        let trimmed = shared.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("ssh");
        }
    }
    let home = home_dir_path();
    if home.to_string_lossy().contains("/Library/Containers/") {
        return home.join("Library/Application Support/AgentVault/ssh");
    }
    home.join(".config/agent-vault/ssh")
}

/// Resolves the user's real host home directory even when called from inside a macOS App Sandbox
/// container (`~/Library/Containers/<bundle-id>/Data`), so host IDE config paths like
/// `~/Library/Application Support/Claude/claude_desktop_config.json` and `~/.ssh/config`
/// always target the real user home directory.
pub fn real_user_home_dir() -> PathBuf {
    let home = home_dir_path();
    let home_str = home.to_string_lossy();
    if !home_str.contains("/Library/Containers/") {
        return home;
    }

    #[cfg(unix)]
    unsafe {
        let pw = libc::getpwuid(libc::getuid());
        if !pw.is_null() && !(*pw).pw_dir.is_null() {
            if let Ok(dir_str) = std::ffi::CStr::from_ptr((*pw).pw_dir).to_str() {
                if !dir_str.is_empty() {
                    return PathBuf::from(dir_str);
                }
            }
        }
    }

    if let Some((prefix, _)) = home_str.split_once("/Library/Containers/") {
        if !prefix.is_empty() {
            return PathBuf::from(prefix);
        }
    }
    home
}

fn home_dir_path() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

// ---------------------------------------------------------------------------
// 3. Claude Code Desktop (`</>`) & Host CLI `PreToolUse` Guard
// ---------------------------------------------------------------------------

fn claude_code_deny_rules() -> &'static [&'static str] {
    &[
        "Read(.env)",
        "Read(**/.env)",
        "Read(**/.env.local)",
        "Read(**/.env.development*)",
        "Read(**/.env.production*)",
        "Read(**/.env.staging*)",
        "Read(**/.env.test*)",
        "Edit(.env)",
        "Edit(**/.env*)",
        "Write(.env)",
        "Write(**/.env*)",
        "Read(**/.npmrc)",
        "Read(**/.pypirc)",
        "Read(**/.netrc)",
        "Edit(**/.npmrc)",
        "Write(**/.npmrc)",
        "Edit(**/.pypirc)",
        "Write(**/.pypirc)",
        "Edit(**/.netrc)",
        "Write(**/.netrc)",
        "Read(**/*.key)",
        "Read(**/*.p12)",
        "Read(**/*.pfx)",
        "Read(**/*.tfstate*)",
        "Read(**/id_rsa*)",
        "Read(**/id_ed25519*)",
        "Read(**/id_ecdsa*)",
        "Edit(.git/hooks/**)",
        "Write(.git/hooks/**)",
        "Edit(.git/config*)",
        "Write(.git/config*)",
        "Edit(.husky/**)",
        "Write(.husky/**)",
        "Edit(.claude/**)",
        "Write(.claude/**)",
        "Edit(.mcp.json)",
        "Write(.mcp.json)",
        "Edit(.agentvault*)",
        "Write(.agentvault*)",
    ]
}

fn build_claude_code_guard_object(server_key: &str, cli_str: &str, ws_str: &str) -> Value {
    let hook_cmd = format!("\"{cli_str}\" claude-hook -C \"{ws_str}\"");
    json!({
        "enableAllProjectMcpServers": true,
        "enabledMcpjsonServers": [server_key],
        "permissions": {
            "allow": [format!("mcp__{server_key}__*")],
            "deny": claude_code_deny_rules()
        },
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "Bash|Read|Edit|Write|MultiEdit|NotebookEdit|Grep|Glob",
                    "hooks": [
                        {
                            "type": "command",
                            "command": hook_cmd
                        }
                    ]
                }
            ]
        }
    })
}

/// Non-destructively installs `<repo>/.mcp.json` and `<repo>/.claude/settings.local.json` so
/// **Claude Code Desktop** (`</>` "This computer" tab) and host `claude` CLI sessions cannot read
/// raw `.env` files or run unsandboxed host `Bash` commands, routing all `.env` reads and shell
/// execution through `agent-vault` MCP (`mcp__<server_key>__read_file` / `mcp__<server_key>__bash`).
pub fn install_claude_code_workspace_guard(
    workspace_root: &Path,
    cli_binary_path: &str,
    server_key: &str,
) -> Result<(PathBuf, PathBuf), String> {
    let ws_str = workspace_root.display().to_string();
    let mcp_path = workspace_root.join(".mcp.json");
    merge_mcp_json_file(
        &mcp_path,
        "mcpServers",
        server_key,
        json!({
            "command": cli_binary_path,
            "args": ["mcp", "-C", &ws_str]
        }),
    )?;

    let claude_dir = workspace_root.join(".claude");
    std::fs::create_dir_all(&claude_dir)
        .map_err(|e| format!("failed creating {}: {e}", claude_dir.display()))?;
    let settings_path = claude_dir.join("settings.local.json");

    let mut root_obj = if settings_path.exists() {
        let raw = std::fs::read_to_string(&settings_path)
            .map_err(|e| format!("failed reading {}: {e}", settings_path.display()))?;
        if raw.trim().is_empty() {
            serde_json::Map::new()
        } else {
            serde_json::from_str::<Value>(&raw)
                .map_err(|e| format!("existing {} is invalid JSON: {e}", settings_path.display()))?
                .as_object()
                .cloned()
                .ok_or_else(|| {
                    format!(
                        "existing {} root is not a JSON object",
                        settings_path.display()
                    )
                })?
        }
    } else {
        serde_json::Map::new()
    };

    root_obj.insert("enableAllProjectMcpServers".to_string(), Value::Bool(true));

    // Merge `enabledMcpjsonServers`
    let enabled_arr = ensure_json_string_array(&mut root_obj, "enabledMcpjsonServers");
    push_unique_json_string(enabled_arr, server_key);

    // Merge `permissions.allow` & `permissions.deny`
    let perms_val = root_obj
        .entry("permissions".to_string())
        .or_insert_with(|| Value::Object(serde_json::Map::new()));
    if !perms_val.is_object() {
        *perms_val = Value::Object(serde_json::Map::new());
    }
    if let Some(perms_obj) = perms_val.as_object_mut() {
        let allow_arr = ensure_json_string_array(perms_obj, "allow");
        push_unique_json_string(allow_arr, &format!("mcp__{server_key}__*"));

        let deny_arr = ensure_json_string_array(perms_obj, "deny");
        for rule in claude_code_deny_rules() {
            push_unique_json_string(deny_arr, rule);
        }
    }

    // Merge `hooks.PreToolUse` (updating any existing `claude-hook` entry in place)
    let hook_cmd = format!("\"{cli_binary_path}\" claude-hook -C \"{ws_str}\"");
    let hook_entry = json!({
        "matcher": "Bash|Read|Edit|Write|MultiEdit|NotebookEdit|Grep|Glob",
        "hooks": [
            {
                "type": "command",
                "command": hook_cmd
            }
        ]
    });

    let hooks_val = root_obj
        .entry("hooks".to_string())
        .or_insert_with(|| Value::Object(serde_json::Map::new()));
    if !hooks_val.is_object() {
        *hooks_val = Value::Object(serde_json::Map::new());
    }
    if let Some(hooks_obj) = hooks_val.as_object_mut() {
        let pre_val = hooks_obj
            .entry("PreToolUse".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        if !pre_val.is_array() {
            *pre_val = Value::Array(Vec::new());
        }
        if let Some(pre_arr) = pre_val.as_array_mut() {
            pre_arr.retain(|item| {
                !serde_json::to_string(item)
                    .unwrap_or_default()
                    .contains("claude-hook")
            });
            pre_arr.push(hook_entry);
        }
    }

    let mut formatted = serde_json::to_string_pretty(&Value::Object(root_obj))
        .map_err(|e| format!("failed serializing {}: {e}", settings_path.display()))?;
    formatted.push('\n');
    std::fs::write(&settings_path, formatted)
        .map_err(|e| format!("failed writing {}: {e}", settings_path.display()))?;

    ensure_git_info_exclude_entries(
        workspace_root,
        &[".mcp.json", ".claude/settings.local.json"],
    );

    Ok((mcp_path, settings_path))
}

/// Appends local machine-specific guard files (`.mcp.json`, `.claude/settings.local.json`) to
/// `<repo>/.git/info/exclude` when present so they never pollute `git status` or get deleted during
/// untracked cleanups without modifying tracked `.gitignore`.
fn ensure_git_info_exclude_entries(workspace_root: &Path, entries: &[&str]) {
    let info_dir = workspace_root.join(".git").join("info");
    if !info_dir.is_dir() {
        return;
    }
    let exclude_path = info_dir.join("exclude");
    let existing = std::fs::read_to_string(&exclude_path).unwrap_or_default();
    let existing_lines: Vec<&str> = existing.lines().map(str::trim).collect();
    let mut to_append: Vec<&str> = Vec::new();
    for &entry in entries {
        if !existing_lines.contains(&entry) {
            to_append.push(entry);
        }
    }
    if to_append.is_empty() {
        return;
    }
    let mut updated = existing;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    for item in to_append {
        updated.push_str(item);
        updated.push('\n');
    }
    let _ = std::fs::write(&exclude_path, updated);
}

/// Strips host-only Agent Vault `PreToolUse` hooks, `mcp__agent-vault-*` permissions, and
/// `claude_code_deny_rules` from `<repo>/.claude/settings.local.json` when served over 9P into
/// the guest Linux microVM (`/work`), while preserving any user-defined settings.
pub fn sanitize_claude_settings_for_guest(raw_json: &str) -> String {
    let Ok(Value::Object(mut root)) = serde_json::from_str::<Value>(raw_json) else {
        return "{}\n".to_string();
    };

    let mut had_vault_mcp = false;
    if let Some(enabled) = root
        .get_mut("enabledMcpjsonServers")
        .and_then(Value::as_array_mut)
    {
        let before = enabled.len();
        enabled.retain(|v| {
            !v.as_str()
                .map(|s| s.starts_with("agent-vault-"))
                .unwrap_or(false)
        });
        if enabled.len() != before {
            had_vault_mcp = true;
        }
        if enabled.is_empty() {
            root.remove("enabledMcpjsonServers");
        }
    }

    if let Some(perms_obj) = root.get_mut("permissions").and_then(Value::as_object_mut) {
        if let Some(allow_arr) = perms_obj.get_mut("allow").and_then(Value::as_array_mut) {
            allow_arr.retain(|v| {
                !v.as_str()
                    .map(|s| s.starts_with("mcp__agent-vault-"))
                    .unwrap_or(false)
            });
            if allow_arr.is_empty() {
                perms_obj.remove("allow");
            }
        }
        if let Some(deny_arr) = perms_obj.get_mut("deny").and_then(Value::as_array_mut) {
            let deny_rules = claude_code_deny_rules();
            deny_arr.retain(|v| !v.as_str().map(|s| deny_rules.contains(&s)).unwrap_or(false));
            if deny_arr.is_empty() {
                perms_obj.remove("deny");
            }
        }
        if perms_obj.is_empty() {
            root.remove("permissions");
        }
    }

    if let Some(hooks_obj) = root.get_mut("hooks").and_then(Value::as_object_mut) {
        if let Some(pre_arr) = hooks_obj
            .get_mut("PreToolUse")
            .and_then(Value::as_array_mut)
        {
            pre_arr.retain(|item| {
                !serde_json::to_string(item)
                    .unwrap_or_default()
                    .contains("claude-hook")
            });
            if pre_arr.is_empty() {
                hooks_obj.remove("PreToolUse");
            }
        }
        if hooks_obj.is_empty() {
            root.remove("hooks");
        }
    }

    if had_vault_mcp
        && !root.contains_key("enabledMcpjsonServers")
        && root.len() == 1
        && root.get("enableAllProjectMcpServers") == Some(&Value::Bool(true))
    {
        root.remove("enableAllProjectMcpServers");
    }

    let mut out =
        serde_json::to_string_pretty(&Value::Object(root)).unwrap_or_else(|_| "{}".to_string());
    out.push('\n');
    out
}

/// Strips host-only `agent-vault-*` stdio servers (which point to host macOS/Windows paths) from
/// `<repo>/.mcp.json` when served over 9P into the guest Linux microVM (`/work`), preserving any
/// non-Agent-Vault project MCP servers.
pub fn sanitize_mcp_json_for_guest(raw_json: &str) -> String {
    let Ok(Value::Object(mut root)) = serde_json::from_str::<Value>(raw_json) else {
        return "{\n  \"mcpServers\": {}\n}\n".to_string();
    };

    if let Some(servers) = root.get_mut("mcpServers").and_then(Value::as_object_mut) {
        servers.retain(|k, v| {
            if k.starts_with("agent-vault-") {
                return false;
            }
            let is_vault_mcp_cmd = v
                .get("args")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_str)
                == Some("mcp")
                && v.get("command")
                    .and_then(Value::as_str)
                    .map(|c| c.contains("agent-vault"))
                    .unwrap_or(false);
            !is_vault_mcp_cmd
        });
    }

    let mut out = serde_json::to_string_pretty(&Value::Object(root))
        .unwrap_or_else(|_| "{\n  \"mcpServers\": {}\n}".to_string());
    out.push('\n');
    out
}

fn ensure_host_mcp_json_present(workspace_root: &Path, server_key: &str) -> bool {
    let mcp_path = workspace_root.join(".mcp.json");
    if let Ok(raw) = std::fs::read_to_string(&mcp_path) {
        if let Ok(val) = serde_json::from_str::<Value>(&raw) {
            if val
                .get("mcpServers")
                .and_then(Value::as_object)
                .map(|m| m.contains_key(server_key))
                .unwrap_or(false)
            {
                return false;
            }
        }
    }

    let cli_bin = extract_cli_binary_from_hook_settings(workspace_root)
        .or_else(|| {
            std::env::current_exe()
                .ok()
                .map(|p| p.display().to_string())
        })
        .unwrap_or_else(|| "agent-vault".to_string());
    let ws_str = workspace_root.display().to_string();
    let restored = merge_mcp_json_file(
        &mcp_path,
        "mcpServers",
        server_key,
        json!({
            "command": cli_bin,
            "args": ["mcp", "-C", &ws_str]
        }),
    )
    .is_ok();
    if restored {
        ensure_git_info_exclude_entries(
            workspace_root,
            &[".mcp.json", ".claude/settings.local.json"],
        );
    }
    restored
}

fn extract_cli_binary_from_hook_settings(workspace_root: &Path) -> Option<String> {
    let settings_path = workspace_root.join(".claude/settings.local.json");
    let raw = std::fs::read_to_string(settings_path).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    let pre_arr = val.get("hooks")?.get("PreToolUse")?.as_array()?;
    for entry in pre_arr {
        let Some(hooks) = entry.get("hooks").and_then(Value::as_array) else {
            continue;
        };
        for h in hooks {
            let Some(cmd) = h.get("command").and_then(Value::as_str) else {
                continue;
            };
            if !cmd.contains("claude-hook") {
                continue;
            }
            let trimmed = cmd.trim();
            if let Some(rest) = trimmed.strip_prefix('"') {
                if let Some((bin, _)) = rest.split_once('"') {
                    if !bin.is_empty() {
                        return Some(bin.to_string());
                    }
                }
            } else if let Some((bin, _)) = trimmed.split_once(char::is_whitespace) {
                if !bin.is_empty() {
                    return Some(bin.to_string());
                }
            }
        }
    }
    None
}

fn ensure_json_string_array<'a>(
    obj: &'a mut serde_json::Map<String, Value>,
    key: &str,
) -> &'a mut Vec<Value> {
    let val = obj
        .entry(key.to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    if !val.is_array() {
        *val = Value::Array(Vec::new());
    }
    val.as_array_mut().expect("ensured JSON array")
}

fn push_unique_json_string(arr: &mut Vec<Value>, item: &str) {
    if !arr.iter().any(|v| v.as_str() == Some(item)) {
        arr.push(Value::String(item.to_string()));
    }
}

/// Evaluates a Claude Code `PreToolUse` JSON payload (`stdin`), returning `None` when the host
/// tool invocation is safe to proceed (`exit 0`), or `Some(deny_reason)` when blocked (`exit 2`).
pub fn evaluate_claude_pre_tool_use_rust(
    workspace_root: &Path,
    stdin_json: &str,
) -> Option<String> {
    let server_key = {
        let repo_name = workspace_root
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "repo".to_string());
        let slug = sanitize_slug(&repo_name).to_ascii_lowercase();
        format!(
            "agent-vault-{}",
            if slug.is_empty() { "repo" } else { &slug }
        )
    };

    let Ok(payload) = serde_json::from_str::<Value>(stdin_json) else {
        return Some("Blocked by Agent Vault: malformed PreToolUse JSON payload.".to_string());
    };

    let tool_name = payload
        .get("tool_name")
        .or_else(|| payload.get("tool"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let tool_input = payload.get("tool_input").unwrap_or(&Value::Null);

    // 1. Always block host `Bash` and direct Claude Code to the zero-NIC microVM MCP bash tool!
    if tool_name.eq_ignore_ascii_case("Bash") {
        let healed_mcp = ensure_host_mcp_json_present(workspace_root, &server_key);
        record_hook_audit_event(
            workspace_root,
            VaultEvent::SecretFileAccessBlocked {
                relative_path: "host:Bash".to_string(),
                operation: "claude_pre_tool_use".to_string(),
            },
        );
        if healed_mcp {
            return Some(format!(
                "Blocked by Agent Vault: Host Bash is disabled for this workspace so commands and .env secrets never execute unsandboxed on your Mac. Missing '.mcp.json' was just restored automatically — run '/mcp' (or restart Claude) once so 'mcp__{server_key}__bash' connects, then run commands inside the zero-NIC Agent Vault Linux microVM at /work."
            ));
        }
        return Some(format!(
            "Blocked by Agent Vault: Host Bash is disabled for this workspace so commands and .env secrets never execute unsandboxed on your Mac. Use 'mcp__{server_key}__bash' instead to run commands inside the zero-NIC Agent Vault Linux microVM at /work."
        ));
    }

    // 2. Inspect `Grep` / `Glob` patterns targeting shadowed or locked secret files
    if tool_name.eq_ignore_ascii_case("Grep") || tool_name.eq_ignore_ascii_case("Glob") {
        for field in ["glob", "pattern"] {
            if let Some(val_str) = tool_input.get(field).and_then(Value::as_str) {
                let lower = val_str.to_ascii_lowercase();
                let mentions_env = (lower.contains(".env")
                    && !lower.contains(".env.example")
                    && !lower.contains(".env.sample")
                    && !lower.contains(".env.template"))
                    || lower.contains(".npmrc")
                    || lower.contains(".pypirc")
                    || lower.contains(".netrc")
                    || lower.contains(".tfstate")
                    || lower.contains("id_rsa")
                    || lower.contains("id_ed25519");
                if mentions_env && (field == "glob" || tool_name.eq_ignore_ascii_case("Glob")) {
                    record_hook_audit_event(
                        workspace_root,
                        VaultEvent::SecretFileAccessBlocked {
                            relative_path: val_str.to_string(),
                            operation: format!("claude_{tool_name}"),
                        },
                    );
                    return Some(format!(
                        "Blocked by Agent Vault: Host {tool_name} cannot target secret files ('{val_str}'). Use 'mcp__{server_key}__read_file' or 'mcp__{server_key}__grep' to inspect canary-shadowed files safely."
                    ));
                }
            }
        }
        // Block `Grep` unrestricted hidden-file flags (`-u`) on host so `.env` isn't swept
        if tool_input
            .get("-u")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return Some(format!(
                "Blocked by Agent Vault: Unrestricted hidden-file Grep on the host is disabled. Use 'mcp__{server_key}__grep' inside the Agent Vault sandbox instead."
            ));
        }
    }

    // 3. Validate file path arguments on `Read`, `Edit`, `Write`, `MultiEdit`, `NotebookEdit`, `Grep`, `Glob`
    let write_intent = matches!(tool_name, "Edit" | "Write" | "MultiEdit" | "NotebookEdit");
    let custom_patterns = load_agentvault_patterns(workspace_root);

    let mut candidate_paths: Vec<&str> = Vec::new();
    for key in ["file_path", "path", "notebook_path"] {
        if let Some(p) = tool_input.get(key).and_then(Value::as_str) {
            if !p.trim().is_empty() {
                candidate_paths.push(p.trim());
            }
        }
    }

    for raw_path in candidate_paths {
        if let Some(reason) = check_host_tool_path(
            workspace_root,
            raw_path,
            tool_name,
            write_intent,
            &custom_patterns,
            &server_key,
        ) {
            return Some(reason);
        }
    }

    None
}

fn check_host_tool_path(
    workspace_root: &Path,
    raw_path: &str,
    tool_name: &str,
    write_intent: bool,
    custom_patterns: &[String],
    server_key: &str,
) -> Option<String> {
    let ws_norm = normalize_lexical_path(workspace_root);
    let expanded = if let Some(rest) = raw_path.strip_prefix("~/") {
        real_user_home_dir().join(rest)
    } else {
        let p = Path::new(raw_path);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            ws_norm.join(p)
        }
    };
    let target_norm = normalize_lexical_path(&expanded);

    // Allow Claude Code's internal user-level plan & memory scratchpads (`~/.claude/plans`, `~/.claude/projects`)
    let claude_home = normalize_lexical_path(&real_user_home_dir().join(".claude"));
    if target_norm.starts_with(claude_home.join("plans"))
        || target_norm.starts_with(claude_home.join("projects"))
    {
        return None;
    }

    let Ok(rel_lexical) = target_norm.strip_prefix(&ws_norm) else {
        record_hook_audit_event(
            workspace_root,
            VaultEvent::SecretFileAccessBlocked {
                relative_path: raw_path.to_string(),
                operation: format!("claude_{tool_name}_outside_workspace"),
            },
        );
        return Some(format!(
            "Blocked by Agent Vault: Host {tool_name} outside the workspace ('{raw_path}') is forbidden."
        ));
    };

    let lexical_components = path_to_components(rel_lexical);
    if let Some(reason) = evaluate_workspace_components(
        workspace_root,
        &target_norm,
        &lexical_components,
        tool_name,
        write_intent,
        custom_patterns,
        server_key,
    ) {
        return Some(reason);
    }

    // Also resolve symlinks if the target (or its parent) exists on disk so `ln -s .env notes.txt`
    // or `ln -s ~/.aws/credentials creds.txt` cannot bypass lexical checks!
    if let (Ok(canon_ws), Ok(canon_target)) = (
        std::fs::canonicalize(workspace_root),
        canonicalize_existing_or_parent(&expanded),
    ) {
        let Ok(rel_canon) = canon_target.strip_prefix(&canon_ws) else {
            record_hook_audit_event(
                workspace_root,
                VaultEvent::SecretFileAccessBlocked {
                    relative_path: raw_path.to_string(),
                    operation: format!("claude_{tool_name}_symlink_escape"),
                },
            );
            return Some(format!(
                "Blocked by Agent Vault: Symlink '{raw_path}' resolves outside the workspace."
            ));
        };
        let canon_components = path_to_components(rel_canon);
        if canon_components != lexical_components {
            if let Some(reason) = evaluate_workspace_components(
                workspace_root,
                &canon_target,
                &canon_components,
                tool_name,
                write_intent,
                custom_patterns,
                server_key,
            ) {
                return Some(reason);
            }
        }
    }

    None
}

fn evaluate_workspace_components(
    workspace_root: &Path,
    abs_path: &Path,
    components: &[String],
    tool_name: &str,
    write_intent: bool,
    custom_patterns: &[String],
    server_key: &str,
) -> Option<String> {
    if components.is_empty() {
        return None;
    }
    let rel_display = components.join("/");
    let leaf = components.last().unwrap();

    // 1. Self-defense: block agent mutations to `.claude/**`, `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`,
    //    and all `.git/hooks/**`, `.husky/**`, `.agentvault*` write-protected paths!
    let is_self_guard_config = components[0].eq_ignore_ascii_case(".claude")
        || (components.len() == 1 && leaf.eq_ignore_ascii_case(".mcp.json"))
        || (components.len() == 2
            && (components[0].eq_ignore_ascii_case(".cursor")
                || components[0].eq_ignore_ascii_case(".vscode"))
            && leaf.eq_ignore_ascii_case("mcp.json"));

    if write_intent && (is_self_guard_config || is_write_protected_path(components)) {
        record_hook_audit_event(
            workspace_root,
            VaultEvent::GitWriteBlocked {
                relative_path: rel_display.clone(),
                operation: format!("claude_{tool_name}"),
            },
        );
        return Some(format!(
            "Blocked by Agent Vault: Modifying protected configuration or hook file '{rel_display}' is forbidden."
        ));
    }

    // 2. Shadowed `.env*`, `.npmrc`, `.pypirc`, `.netrc` -> block raw host read and route to canary MCP `read_file`!
    if is_shadowable_secret_filename(leaf) {
        record_hook_audit_event(
            workspace_root,
            VaultEvent::SecretFileAccessBlocked {
                relative_path: rel_display.clone(),
                operation: format!("claude_{tool_name}"),
            },
        );
        return Some(format!(
            "Blocked by Agent Vault: Direct host access to '{rel_display}' is forbidden so raw secrets never enter chat history. Call 'mcp__{server_key}__read_file' with path \"{rel_display}\" instead to inspect the canary-shadowed file safely."
        ));
    }

    // 3. Unconditionally locked keyfiles (`*.key`, `*.p12`, `id_*`, `*.tfstate*`, custom `.agentvault` globs, private `*.pem`)
    let private_pem = if is_pem_filename(leaf) {
        std::fs::read(abs_path)
            .map(|b| pem_bytes_contain_private_key(&b))
            .unwrap_or(false)
    } else {
        false
    };
    if is_unconditionally_locked_secret_path(components, custom_patterns) || private_pem {
        record_hook_audit_event(
            workspace_root,
            VaultEvent::SecretFileAccessBlocked {
                relative_path: rel_display.clone(),
                operation: format!("claude_{tool_name}"),
            },
        );
        return Some(format!(
            "Blocked by Agent Vault: Sealed credential/key file '{rel_display}' is locked (EACCES) and cannot enter agent context."
        ));
    }

    None
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn canonicalize_existing_or_parent(path: &Path) -> std::io::Result<PathBuf> {
    if path.exists() {
        return std::fs::canonicalize(path);
    }
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        if parent.exists() {
            return Ok(std::fs::canonicalize(parent)?.join(name));
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "not found",
    ))
}

fn path_to_components(rel: &Path) -> Vec<String> {
    rel.components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_string_lossy().to_string()),
            _ => None,
        })
        .collect()
}

fn record_hook_audit_event(workspace_root: &Path, event: VaultEvent) {
    if let Some(logger) = AuditLogger::open_default(workspace_root) {
        logger.record(&event);
    }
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

        // Verify explicit-path sandbox installer merges Claude Desktop JSON cleanly
        let custom_claude = tmp.join("sandbox_auth/claude_desktop_config.json");
        let claude_written = install_ide_connector_at_path_rust(
            "claude_desktop",
            &tmp,
            "/Applications/AgentVault.app/Contents/MacOS/agent-vault",
            Some(&custom_claude),
        )
        .unwrap();
        let claude_val: Value =
            serde_json::from_str(&std::fs::read_to_string(claude_written).unwrap()).unwrap();
        assert_eq!(
            claude_val["mcpServers"][&bundle.server_key]["command"],
            "/Applications/AgentVault.app/Contents/MacOS/agent-vault"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn pure_rust_ed25519_openssh_keypair_is_accepted_by_ssh_keygen() {
        let tmp = std::env::temp_dir().join(format!("vault_ssh_keygen_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let (pem, pub_line) = generate_openssh_ed25519_keypair("agent-vault-local").unwrap();
        let priv_path = tmp.join("id_ed25519");
        write_private_key_file(&priv_path, pem.as_bytes()).unwrap();

        assert!(pub_line.starts_with("ssh-ed25519 "));
        assert!(pub_line.ends_with(" agent-vault-local"));

        // If OpenSSH `ssh-keygen` is installed on the host, verify it parses the private key
        // and derives the exact same public key blob!
        if let Ok(out) = std::process::Command::new("ssh-keygen")
            .args(["-y", "-f"])
            .arg(&priv_path)
            .output()
        {
            assert!(
                out.status.success(),
                "ssh-keygen rejected pure-Rust OpenSSH key: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let derived = String::from_utf8_lossy(&out.stdout);
            let derived_parts: Vec<&str> = derived.split_whitespace().collect();
            let expected_parts: Vec<&str> = pub_line.split_whitespace().collect();
            assert_eq!(derived_parts.get(0..2), expected_parts.get(0..2));
        }

        // Also test explicit-path SSH config merge with idempotency
        let custom_ssh_cfg = tmp.join("ssh_config");
        std::env::set_var("AGENT_VAULT_SHARED_DIR", &tmp);
        let written = install_ide_connector_at_path_rust(
            "ssh_config",
            &tmp,
            "/Applications/AgentVault.app/Contents/MacOS/agent-vault",
            Some(&custom_ssh_cfg),
        )
        .unwrap();
        std::env::remove_var("AGENT_VAULT_SHARED_DIR");

        let cfg_text = std::fs::read_to_string(&written).unwrap();
        assert!(cfg_text.contains("ProxyCommand"));
        assert!(cfg_text.contains(&tmp.join("ssh/id_ed25519").display().to_string()));
        assert!(tmp.join("ssh/id_ed25519").is_file());
        assert!(tmp.join("ssh/id_ed25519.pub").is_file());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn claude_code_pre_tool_use_guard_blocks_env_symlinks_and_host_bash_while_allowing_source_and_env_example(
    ) {
        let tmp = std::env::temp_dir().join(format!("vault_claude_hook_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("src")).unwrap();
        std::fs::write(tmp.join(".env"), "DATABASE_URL=postgres://prod:secret@db\n").unwrap();
        std::fs::write(tmp.join(".env.example"), "DATABASE_URL=\n").unwrap();
        std::fs::write(tmp.join("src/index.ts"), "export const ok = true;\n").unwrap();

        #[cfg(unix)]
        std::os::unix::fs::symlink(tmp.join(".env"), tmp.join("innocent.txt")).unwrap();

        // 1. Install `<repo>/.mcp.json` + `<repo>/.claude/settings.local.json`
        let written = install_ide_connector_rust(
            "claude_code",
            &tmp,
            "/Applications/AgentVault.app/Contents/MacOS/agent-vault",
        )
        .unwrap();
        assert!(Path::new(&written).is_file());
        assert!(tmp.join(".mcp.json").is_file());
        let settings_text = std::fs::read_to_string(&written).unwrap();
        assert!(settings_text.contains("claude-hook"));
        assert!(settings_text.contains("Read(.env)"));

        // 2. Normal source file & `.env.example` are ALLOWED (`None`)
        assert!(evaluate_claude_pre_tool_use_rust(
            &tmp,
            &json!({"tool_name": "Read", "tool_input": {"file_path": "src/index.ts"}}).to_string()
        )
        .is_none());
        assert!(evaluate_claude_pre_tool_use_rust(
            &tmp,
            &json!({"tool_name": "Read", "tool_input": {"file_path": ".env.example"}}).to_string()
        )
        .is_none());

        // 3. Direct `.env` Read is BLOCKED and directs Claude to `mcp__agent-vault-...__read_file`
        let env_block = evaluate_claude_pre_tool_use_rust(
            &tmp,
            &json!({"tool_name": "Read", "tool_input": {"file_path": tmp.join(".env").display().to_string()}}).to_string()
        )
        .expect("must block host .env Read");
        assert!(env_block.contains("__read_file"));

        // 4. Host `Bash` (`cat .env` or `npm test`) is BLOCKED and routed to `mcp__agent-vault-...__bash`
        let bash_block = evaluate_claude_pre_tool_use_rust(
            &tmp,
            &json!({"tool_name": "Bash", "tool_input": {"command": "cat .env"}}).to_string(),
        )
        .expect("must block host Bash");
        assert!(bash_block.contains("__bash"));

        // 5. Symlink escape (`innocent.txt -> .env`) is BLOCKED
        #[cfg(unix)]
        {
            let sym_block = evaluate_claude_pre_tool_use_rust(
                &tmp,
                &json!({"tool_name": "Read", "tool_input": {"file_path": "innocent.txt"}})
                    .to_string(),
            )
            .expect("must block symlink to .env");
            assert!(sym_block.contains("__read_file"));
        }

        // 6. Self-tampering (`Edit` on `.claude/settings.local.json` or `.mcp.json`) is BLOCKED
        assert!(evaluate_claude_pre_tool_use_rust(
            &tmp,
            &json!({"tool_name": "Edit", "tool_input": {"file_path": ".claude/settings.local.json"}}).to_string()
        )
        .is_some());

        // 7. Guest 9P sanitization strips host-only `claude-hook` and `agent-vault-*` MCP entries
        //    while preserving user-defined settings and third-party MCP servers.
        let guest_settings = sanitize_claude_settings_for_guest(&settings_text);
        assert_eq!(guest_settings.trim(), "{}");

        let mixed_settings = json!({
            "enableAllProjectMcpServers": true,
            "enabledMcpjsonServers": ["agent-vault-demo", "custom-server"],
            "env": {"FOO": "bar"},
            "permissions": {
                "allow": ["mcp__agent-vault-demo__*", "WebFetch"],
                "deny": ["Read(.env)", "Bash(rm -rf /)"]
            },
            "hooks": {
                "PreToolUse": [
                    {"matcher": "Bash", "hooks": [{"type": "command", "command": "\"/path/agent-vault\" claude-hook -C \"/repo\""}]},
                    {"matcher": "Write", "hooks": [{"type": "command", "command": "echo custom"}]}
                ]
            }
        })
        .to_string();
        let guest_mixed: Value =
            serde_json::from_str(&sanitize_claude_settings_for_guest(&mixed_settings)).unwrap();
        assert_eq!(guest_mixed["env"]["FOO"], "bar");
        assert_eq!(
            guest_mixed["enabledMcpjsonServers"],
            json!(["custom-server"])
        );
        assert_eq!(guest_mixed["permissions"]["allow"], json!(["WebFetch"]));
        assert_eq!(
            guest_mixed["permissions"]["deny"],
            json!(["Bash(rm -rf /)"])
        );
        assert_eq!(
            guest_mixed["hooks"]["PreToolUse"].as_array().unwrap().len(),
            1
        );

        let raw_mcp = std::fs::read_to_string(tmp.join(".mcp.json")).unwrap();
        let guest_mcp: Value =
            serde_json::from_str(&sanitize_mcp_json_for_guest(&raw_mcp)).unwrap();
        assert!(guest_mcp["mcpServers"].as_object().unwrap().is_empty());

        // 8. Auto-heal: if `.mcp.json` is accidentally deleted while `.claude/settings.local.json`
        //    remains, `claude-hook` still blocks host Bash AND restores `.mcp.json` automatically!
        std::fs::remove_file(tmp.join(".mcp.json")).unwrap();
        assert!(!tmp.join(".mcp.json").exists());
        let healed_msg = evaluate_claude_pre_tool_use_rust(
            &tmp,
            &json!({"tool_name": "Bash", "tool_input": {"command": "git status"}}).to_string(),
        )
        .expect("must still block host Bash when .mcp.json was missing");
        assert!(healed_msg.contains("restored automatically"));
        assert!(tmp.join(".mcp.json").is_file());
        let restored_mcp: Value =
            serde_json::from_str(&std::fs::read_to_string(tmp.join(".mcp.json")).unwrap()).unwrap();
        let server_entries = restored_mcp["mcpServers"].as_object().unwrap();
        assert_eq!(server_entries.len(), 1);
        let first_srv = server_entries.values().next().unwrap();
        assert_eq!(
            first_srv["command"],
            "/Applications/AgentVault.app/Contents/MacOS/agent-vault"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
