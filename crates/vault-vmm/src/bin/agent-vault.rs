//! Cross-platform `agent-vault` CLI for Linux (`/dev/kvm` + Firecracker) and Windows 11 (HCS / WHPX).
//!
//! Provides identical headless desktop-agent subcommands (`status`, `mcp`, `exec [--stdio]`,
//! `ssh-stdio`, `logs`) to macOS `AgentVaultCLI.swift` so Claude Desktop, Cursor, VS Code,
//! Windsurf, Zed, Codex, and Remote-SSH hook cleanly on every OS.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use vault_core::audit::resolve_audit_log_path;
use vault_core::desktop::ensure_host_ssh_keypair_rust;
use vault_core::events::VaultEvent;
use vault_core::{scan_workspace_manifest_rust, VaultSession};
use vault_vmm::{detect_host_backend, start_vm_or_loopback, VmLaunchSpec, VmmBackendKind};

fn print_help() {
    println!(
        "\
Agent Vault CLI (Linux KVM / Windows 11 HCS & WHPX)

USAGE:
  agent-vault status [-C <dir>]
  agent-vault mcp [-C <dir>]
  agent-vault exec [--stdio] [-C <dir>] [--] <command...>
  agent-vault ssh-stdio [-C <dir>]
  agent-vault logs [--path] [-n <lines>]

DESKTOP SETUP SCRIPTS:
  macOS / Linux: ./scripts/setup-desktop-agents.sh --repo <dir>
  Windows 11:    powershell -ExecutionPolicy Bypass -File .\\scripts\\setup-desktop-agents.ps1 -Repo <dir>"
    );
}

fn shell_quote_posix(s: &str) -> String {
    if !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':' | b'@')
        })
    {
        return s.to_string();
    }
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

fn resolve_guest_assets() -> Result<(PathBuf, PathBuf), String> {
    if let Ok(explicit) = std::env::var("AGENT_VAULT_GUEST_DIR") {
        let dir = PathBuf::from(explicit);
        let k = dir.join("vmlinuz");
        let i = dir.join("initramfs.cpio.gz");
        if k.is_file() && i.is_file() {
            return Ok((k, i));
        }
    }

    let mut search_dirs = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            search_dirs.push(parent.join("Guest"));
            search_dirs.push(parent.join("resources").join("Guest"));
            search_dirs.push(parent.join("../lib/Agent Vault/Guest"));
            search_dirs.push(parent.join("../../guest/out"));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        search_dirs.push(cwd.join("guest/out"));
    }

    for dir in search_dirs {
        let k = dir.join("vmlinuz");
        let i = dir.join("initramfs.cpio.gz");
        if k.is_file() && i.is_file() {
            return Ok((k, i));
        }
    }

    Err(
        "Guest Linux kernel/initramfs not found. Run `./guest/build-rootfs.sh x86_64` or set AGENT_VAULT_GUEST_DIR."
            .to_string(),
    )
}

fn ensure_tools_disk() -> Option<PathBuf> {
    let base = if cfg!(windows) {
        std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("AgentVault")
    } else if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
        PathBuf::from(xdg).join("agent-vault")
    } else {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join(".local/share/agent-vault")
    };
    let _ = std::fs::create_dir_all(&base);
    #[cfg(target_os = "windows")]
    {
        let vhdx = base.join("agent-tools.vhdx");
        if vhdx.exists() {
            return Some(vhdx);
        }
    }
    let img = base.join("agent-tools.img");
    if !img.exists() {
        if let Ok(f) = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&img)
        {
            let _ = f.set_len(4 * 1024 * 1024 * 1024);
        }
    }
    Some(img)
}

fn boot_headless_vm(workspace_root: &Path) -> Result<(Arc<VaultSession>, vault_vmm::RunningVm), String> {
    let (kernel_path, initramfs_path) = resolve_guest_assets()?;
    let session = Arc::new(VaultSession::new_rust(
        workspace_root.to_path_buf(),
        move |event: VaultEvent| {
            // Auto-deny unattended JIT prompts in headless mode if no UI is attached; audit trail still logs them
            if let VaultEvent::JitApprovalRequested { .. } | VaultEvent::McpToolJitRequested { .. } = event {
                eprintln!("[agent-vault] headless JIT request observed (open Agent Vault UI for interactive approval)");
            }
        },
        move |_pty: &[u8]| {},
    )?);
    session.set_initial_command(vec!["--mcp-idle".to_string()]);

    let spec = VmLaunchSpec {
        workspace_root: workspace_root.to_path_buf(),
        kernel_path,
        initramfs_path,
        tools_disk_path: ensure_tools_disk(),
        vcpu_count: 4,
        memory_mib: 4096,
    };

    let vm = start_vm_or_loopback(&spec, Arc::clone(&session), false, Arc::new(|_diag| {}))
        .map_err(|e| format!("failed to start zero-NIC microVM: {e}"))?;
    if vm.kind == VmmBackendKind::LoopbackPreview {
        vm.stop();
        return Err(
            "no hardware hypervisor backend available (requires /dev/kvm + firecracker on Linux, or HCS / WHPX on Windows 11)"
                .to_string(),
        );
    }
    Ok((session, vm))
}

fn parse_workspace_flag(args: &[String], start_idx: usize) -> (PathBuf, usize) {
    let mut workspace = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut i = start_idx;
    while i < args.len() {
        match args[i].as_str() {
            "-C" | "--dir" => {
                if i + 1 >= args.len() {
                    eprintln!("error: {} requires a directory path", args[i]);
                    std::process::exit(2);
                }
                workspace = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "-h" | "--help" => {
                print_help();
                std::process::exit(0);
            }
            _ => break,
        }
    }
    let canon = std::fs::canonicalize(&workspace).unwrap_or(workspace);
    (canon, i)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 || matches!(args[1].as_str(), "-h" | "--help" | "help") {
        print_help();
        return;
    }

    match args[1].as_str() {
        "status" => {
            let (ws, _) = parse_workspace_flag(&args, 2);
            let (vmm_kind, vmm_bin) = detect_host_backend();
            match scan_workspace_manifest_rust(&ws) {
                Ok(m) => {
                    println!("Workspace: {}", m.root_path);
                    println!(
                        "Hypervisor: {:?}{}",
                        vmm_kind,
                        vmm_bin
                            .map(|p| format!(" ({})", p.display()))
                            .unwrap_or_default()
                    );
                    println!("Shadowed secrets: {}", m.secrets.len());
                    for s in &m.secrets {
                        let scope = if s.requires_jit_approval {
                            "JIT on first use".to_string()
                        } else {
                            s.allowed_hosts.join(", ")
                        };
                        println!("  - {} -> {} [{}]", s.env_key, s.masked_canary, scope);
                    }
                    println!("Locked key files: {}", m.blocked_secret_files.len());
                }
                Err(e) => {
                    eprintln!("agent-vault status error: {e}");
                    std::process::exit(1);
                }
            }
        }
        "logs" => {
            let Some(path) = resolve_audit_log_path() else {
                eprintln!("agent-vault: audit logging disabled (AGENT_VAULT_AUDIT_LOG=off)");
                std::process::exit(1);
            };
            if args.iter().any(|a| a == "--path") {
                println!("{}", path.display());
                return;
            }
            let mut count: usize = 50;
            let mut i = 2;
            while i < args.len() {
                if args[i] == "-n" && i + 1 < args.len() {
                    count = args[i + 1].parse().unwrap_or(50);
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if let Ok(content) = std::fs::read_to_string(&path) {
                let lines: Vec<&str> = content.lines().collect();
                let start = lines.len().saturating_sub(count);
                for line in &lines[start..] {
                    println!("{line}");
                }
            }
        }
        "mcp" => {
            let (ws, _) = parse_workspace_flag(&args, 2);
            let (session, vm) = match boot_headless_vm(&ws) {
                Ok(pair) => pair,
                Err(e) => {
                    eprintln!("agent-vault mcp: {e}");
                    std::process::exit(1);
                }
            };
            let code = session.run_mcp_stdio();
            vm.stop();
            drop(session);
            std::process::exit(code);
        }
        "ssh-stdio" => {
            let (ws, _) = parse_workspace_flag(&args, 2);
            let (_priv_path, pub_key) = match ensure_host_ssh_keypair_rust() {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("agent-vault ssh-stdio: {e}");
                    std::process::exit(1);
                }
            };
            let (session, vm) = match boot_headless_vm(&ws) {
                Ok(pair) => pair,
                Err(e) => {
                    eprintln!("agent-vault ssh-stdio: {e}");
                    std::process::exit(1);
                }
            };
            let ssh_cmd = format!(
                "/usr/local/bin/agent-vault-sshd-inetd {}",
                shell_quote_posix(&pub_key)
            );
            let code = session.run_stdio_exec(&ssh_cmd, true);
            vm.stop();
            drop(session);
            std::process::exit(code);
        }
        "exec" => {
            let mut workspace = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            let mut cmd_args: Vec<String> = Vec::new();
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--" => {
                        cmd_args.extend_from_slice(&args[i + 1..]);
                        break;
                    }
                    "--stdio" => {
                        i += 1;
                    }
                    "-C" | "--dir" => {
                        if i + 1 >= args.len() {
                            eprintln!("error: {} requires a directory path", args[i]);
                            std::process::exit(2);
                        }
                        workspace = PathBuf::from(&args[i + 1]);
                        i += 2;
                    }
                    "-h" | "--help" => {
                        print_help();
                        return;
                    }
                    _ => {
                        cmd_args.extend_from_slice(&args[i..]);
                        break;
                    }
                }
            }
            if cmd_args.is_empty() {
                eprintln!("error: `agent-vault exec` requires a command to run inside /work");
                std::process::exit(2);
            }
            let ws = std::fs::canonicalize(&workspace).unwrap_or(workspace);
            let (session, vm) = match boot_headless_vm(&ws) {
                Ok(pair) => pair,
                Err(e) => {
                    eprintln!("agent-vault exec: {e}");
                    std::process::exit(1);
                }
            };
            let exec_cmd = if cmd_args.len() == 1
                && cmd_args[0]
                    .chars()
                    .any(|c| c.is_whitespace() || "|&;<>$*?()'\"`~=".contains(c))
            {
                cmd_args[0].clone()
            } else {
                cmd_args
                    .iter()
                    .map(|s| shell_quote_posix(s))
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            let code = session.run_stdio_exec(&exec_cmd, false);
            vm.stop();
            drop(session);
            std::process::exit(code);
        }
        other => {
            eprintln!("error: unknown subcommand '{other}'");
            print_help();
            std::process::exit(2);
        }
    }
}
