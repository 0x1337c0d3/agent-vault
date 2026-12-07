//! Cross-platform `agent-vault` CLI for Linux / WSL2 (`/dev/kvm` + Firecracker) and Windows 11 (HCS / WHPX).
//!
//! Provides both interactive raw-TTY microVM sessions (`agent-vault`, `agent-vault claude`,
//! `agent-vault -C <dir> codex`) and headless desktop-agent subcommands (`status`, `mcp`,
//! `exec [--stdio]`, `ssh-stdio`, `logs`) matching macOS `AgentVaultCLI.swift`.

use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;
use vault_core::audit::resolve_audit_log_path;
use vault_core::control::PORT_CONTROL_PTY;
use vault_core::desktop::{ensure_host_ssh_keypair_rust, evaluate_claude_pre_tool_use_rust};
use vault_core::events::VaultEvent;
use vault_core::{scan_workspace_manifest_rust, VaultSession};
use vault_vmm::{
    detect_host_backend, start_vm_or_loopback, RunningVm, VmLaunchSpec, VmmBackendKind,
};

fn print_help() {
    println!(
        "\
Agent Vault CLI — Zero-NIC microVM sandbox (Linux KVM / WSL2 / Windows 11 HCS & WHPX)

USAGE:
  agent-vault [options] [--] [command [args...]]
  agent-vault status [-C <dir>]
  agent-vault mcp [-C <dir>] [-v]
  agent-vault claude-hook [-C <dir>]
  agent-vault exec [--stdio | -t | -T] [-C <dir>] [-v] [--] <command...>
  agent-vault ssh-stdio [-C <dir>] [-v]
  agent-vault logs [-f] [-n <lines>] [--path]

EXAMPLES:
  agent-vault                                 Boot interactive sandbox login shell at /work ($PWD)
  agent-vault claude                          Run Claude Code inside /work (auto-installs on first run)
  agent-vault -C ~/dev/app codex              Mount ~/dev/app at /work and launch Codex CLI
  agent-vault exec -C ~/dev/app -- npm test   Run command inside /work (TTY when interactive, pipes when redirected)
  agent-vault exec --stdio -- claude          Pipe raw stdin/stdout JSON-RPC (Zed ACP / Codex App Server)
  agent-vault mcp -C ~/dev/app                Serve stdio MCP server backed by warm zero-NIC microVM
  agent-vault ssh-stdio -C ~/dev/app          Zero-NIC SSH ProxyCommand for Cursor / VS Code / Zed Remote-SSH
  agent-vault status                          Inspect shadowed .env canaries & locked key files
  agent-vault logs -f                         Tail sanitized security audit events

OPTIONS:
  -C, --dir <path>      Repository directory to mount at /work (default: $PWD)
  -q, --quiet           Suppress pre-boot and post-exit Vault status banners
  -v, --verbose-boot    Stream Linux kernel & hypervisor boot logs to stderr
  -h, --help            Show this help message

DESKTOP SETUP SCRIPTS:
  macOS / Linux: ./scripts/setup-desktop-agents.sh -C <dir>
  Windows 11:    powershell -ExecutionPolicy Bypass -File .\\scripts\\setup-desktop-agents.ps1 -Repo <dir>"
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExecPtyPolicy {
    Auto,
    ForceStdio,
    ForcePty,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CliAction {
    Help,
    Status {
        workspace: PathBuf,
    },
    ClaudeHook {
        workspace: PathBuf,
    },
    Logs {
        path_only: bool,
        follow: bool,
        count: usize,
    },
    Mcp {
        workspace: PathBuf,
        verbose_boot: bool,
    },
    SshStdio {
        workspace: PathBuf,
        verbose_boot: bool,
    },
    Exec {
        workspace: PathBuf,
        policy: ExecPtyPolicy,
        verbose_boot: bool,
        command_args: Vec<String>,
    },
    Interactive {
        workspace: PathBuf,
        quiet: bool,
        verbose_boot: bool,
        command_args: Vec<String>,
    },
}

fn parse_cli_args(raw_args: &[String], default_cwd: &Path) -> Result<CliAction, String> {
    if raw_args.is_empty() {
        return Ok(CliAction::Interactive {
            workspace: default_cwd.to_path_buf(),
            quiet: false,
            verbose_boot: false,
            command_args: Vec::new(),
        });
    }

    match raw_args[0].as_str() {
        "-h" | "--help" | "help" => Ok(CliAction::Help),
        "claude-hook" => {
            let mut workspace = default_cwd.to_path_buf();
            let mut i = 1;
            while i < raw_args.len() {
                match raw_args[i].as_str() {
                    "-h" | "--help" => return Ok(CliAction::Help),
                    "-C" | "--dir" => {
                        if i + 1 >= raw_args.len() {
                            return Err(format!("{} requires a directory path", raw_args[i]));
                        }
                        workspace = PathBuf::from(&raw_args[i + 1]);
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            Ok(CliAction::ClaudeHook { workspace })
        }
        "status" => {
            let mut workspace = default_cwd.to_path_buf();
            let mut i = 1;
            while i < raw_args.len() {
                match raw_args[i].as_str() {
                    "-h" | "--help" => return Ok(CliAction::Help),
                    "-C" | "--dir" => {
                        if i + 1 >= raw_args.len() {
                            return Err(format!("{} requires a directory path", raw_args[i]));
                        }
                        workspace = PathBuf::from(&raw_args[i + 1]);
                        i += 2;
                    }
                    other => return Err(format!("unknown `agent-vault status` flag: {other}")),
                }
            }
            Ok(CliAction::Status { workspace })
        }
        "logs" => {
            let mut path_only = false;
            let mut follow = false;
            let mut count: usize = 50;
            let mut i = 1;
            while i < raw_args.len() {
                match raw_args[i].as_str() {
                    "-h" | "--help" => return Ok(CliAction::Help),
                    "--path" => {
                        path_only = true;
                        i += 1;
                    }
                    "-f" | "--follow" => {
                        follow = true;
                        i += 1;
                    }
                    "-n" => {
                        if i + 1 >= raw_args.len() {
                            return Err("-n requires a line count".to_string());
                        }
                        count = raw_args[i + 1].parse().unwrap_or(50);
                        i += 2;
                    }
                    "-C" | "--dir" => {
                        if i + 1 >= raw_args.len() {
                            return Err(format!("{} requires a directory path", raw_args[i]));
                        }
                        i += 2;
                    }
                    "--here" | "--json" => {
                        i += 1;
                    }
                    other => return Err(format!("unknown `agent-vault logs` flag: {other}")),
                }
            }
            Ok(CliAction::Logs {
                path_only,
                follow,
                count,
            })
        }
        "mcp" => {
            let mut workspace = default_cwd.to_path_buf();
            let mut verbose_boot = false;
            let mut i = 1;
            while i < raw_args.len() {
                match raw_args[i].as_str() {
                    "-h" | "--help" => return Ok(CliAction::Help),
                    "-v" | "--verbose-boot" => {
                        verbose_boot = true;
                        i += 1;
                    }
                    "-C" | "--dir" => {
                        if i + 1 >= raw_args.len() {
                            return Err(format!("{} requires a directory path", raw_args[i]));
                        }
                        workspace = PathBuf::from(&raw_args[i + 1]);
                        i += 2;
                    }
                    other => return Err(format!("unknown `agent-vault mcp` flag: {other}")),
                }
            }
            Ok(CliAction::Mcp {
                workspace,
                verbose_boot,
            })
        }
        "ssh-stdio" => {
            let mut workspace = default_cwd.to_path_buf();
            let mut verbose_boot = false;
            let mut i = 1;
            while i < raw_args.len() {
                match raw_args[i].as_str() {
                    "-h" | "--help" => return Ok(CliAction::Help),
                    "-v" | "--verbose-boot" => {
                        verbose_boot = true;
                        i += 1;
                    }
                    "-C" | "--dir" => {
                        if i + 1 >= raw_args.len() {
                            return Err(format!("{} requires a directory path", raw_args[i]));
                        }
                        workspace = PathBuf::from(&raw_args[i + 1]);
                        i += 2;
                    }
                    other => return Err(format!("unknown `agent-vault ssh-stdio` flag: {other}")),
                }
            }
            Ok(CliAction::SshStdio {
                workspace,
                verbose_boot,
            })
        }
        "exec" => {
            let mut workspace = default_cwd.to_path_buf();
            let mut policy = ExecPtyPolicy::Auto;
            let mut verbose_boot = false;
            let mut command_args = Vec::new();
            let mut i = 1;
            while i < raw_args.len() {
                match raw_args[i].as_str() {
                    "--" => {
                        command_args.extend_from_slice(&raw_args[i + 1..]);
                        break;
                    }
                    "-h" | "--help" => return Ok(CliAction::Help),
                    "--stdio" | "-T" | "--no-tty" => {
                        policy = ExecPtyPolicy::ForceStdio;
                        i += 1;
                    }
                    "-t" | "--tty" => {
                        policy = ExecPtyPolicy::ForcePty;
                        i += 1;
                    }
                    "-q" | "--quiet" => {
                        i += 1;
                    }
                    "-v" | "--verbose-boot" => {
                        verbose_boot = true;
                        i += 1;
                    }
                    "-C" | "--dir" => {
                        if i + 1 >= raw_args.len() {
                            return Err(format!("{} requires a directory path", raw_args[i]));
                        }
                        workspace = PathBuf::from(&raw_args[i + 1]);
                        i += 2;
                    }
                    other if other.starts_with('-') => {
                        return Err(format!("unknown `agent-vault exec` flag: {other}"));
                    }
                    _ => {
                        command_args.extend_from_slice(&raw_args[i..]);
                        break;
                    }
                }
            }
            if command_args.is_empty() {
                return Err("`agent-vault exec` requires a command to run inside /work".to_string());
            }
            Ok(CliAction::Exec {
                workspace,
                policy,
                verbose_boot,
                command_args,
            })
        }
        _ => {
            let mut workspace = default_cwd.to_path_buf();
            let mut quiet = false;
            let mut verbose_boot = false;
            let mut command_args = Vec::new();
            let mut i = 0;
            while i < raw_args.len() {
                match raw_args[i].as_str() {
                    "--" => {
                        command_args.extend_from_slice(&raw_args[i + 1..]);
                        break;
                    }
                    "-h" | "--help" => return Ok(CliAction::Help),
                    "-q" | "--quiet" => {
                        quiet = true;
                        i += 1;
                    }
                    "-v" | "--verbose-boot" => {
                        verbose_boot = true;
                        i += 1;
                    }
                    "--status" => {
                        return Ok(CliAction::Status { workspace });
                    }
                    "-C" | "--dir" => {
                        if i + 1 >= raw_args.len() {
                            return Err(format!("{} requires a directory path", raw_args[i]));
                        }
                        workspace = PathBuf::from(&raw_args[i + 1]);
                        i += 2;
                    }
                    other if other.starts_with('-') => {
                        return Err(format!(
                            "unknown option '{other}' (use `--` before command flags)"
                        ));
                    }
                    _ => {
                        command_args.extend_from_slice(&raw_args[i..]);
                        break;
                    }
                }
            }
            Ok(CliAction::Interactive {
                workspace,
                quiet,
                verbose_boot,
                command_args,
            })
        }
    }
}

fn shell_quote_posix(s: &str) -> String {
    if !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':' | b'@' | b'+')
        })
    {
        return s.to_string();
    }
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

fn format_exec_command(cmd_args: &[String]) -> String {
    if cmd_args.len() == 1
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
    }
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

fn make_boot_logger(verbose_boot: bool) -> Arc<dyn Fn(String) + Send + Sync> {
    if verbose_boot {
        Arc::new(|line: String| {
            let _ = std::io::stderr().write_all(line.as_bytes());
            let _ = std::io::stderr().flush();
        })
    } else {
        Arc::new(|_line: String| {})
    }
}

fn boot_headless_vm(
    workspace_root: &Path,
    verbose_boot: bool,
) -> Result<(Arc<VaultSession>, RunningVm), String> {
    let (kernel_path, initramfs_path) = resolve_guest_assets()?;
    let pending_jit: Arc<std::sync::Mutex<Option<std::sync::Weak<VaultSession>>>> =
        Arc::new(std::sync::Mutex::new(None));
    let jit_ref = Arc::clone(&pending_jit);

    let session = Arc::new(VaultSession::new_rust(
        workspace_root.to_path_buf(),
        move |event: VaultEvent| match event {
            VaultEvent::JitApprovalRequested { request_id, .. }
            | VaultEvent::McpToolJitRequested { request_id, .. } => {
                eprintln!(
                    "[agent-vault] headless JIT request auto-denied (open Agent Vault UI for interactive approval)"
                );
                if let Some(sess) = jit_ref
                    .lock()
                    .ok()
                    .and_then(|g| g.as_ref().and_then(|w| w.upgrade()))
                {
                    let _ = sess.resolve_jit(request_id, false);
                }
            }
            _ => {}
        },
        move |_pty: &[u8]| {},
    )?);
    if let Ok(mut guard) = pending_jit.lock() {
        *guard = Some(Arc::downgrade(&session));
    }
    session.set_initial_command(vec!["--mcp-idle".to_string()]);

    let spec = VmLaunchSpec {
        workspace_root: workspace_root.to_path_buf(),
        kernel_path,
        initramfs_path,
        tools_disk_path: ensure_tools_disk(),
        vcpu_count: 4,
        memory_mib: 4096,
    };

    let vm = start_vm_or_loopback(
        &spec,
        Arc::clone(&session),
        false,
        make_boot_logger(verbose_boot),
    )
    .map_err(|e| format!("failed to start zero-NIC microVM: {e}"))?;
    if vm.kind == VmmBackendKind::LoopbackPreview {
        vm.stop();
        return Err(
            "no hardware hypervisor backend available (requires /dev/kvm + firecracker on Linux/WSL2, or HCS / WHPX on Windows 11)"
                .to_string(),
        );
    }
    Ok((session, vm))
}

// ---------------------------------------------------------------------------
// Cross-Platform Raw Host Terminal & Window Size Support
// ---------------------------------------------------------------------------

#[cfg(unix)]
mod host_tty {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;

    static WINCH_PENDING: AtomicBool = AtomicBool::new(false);
    static SAVED_TERMIOS: Mutex<Option<libc::termios>> = Mutex::new(None);

    extern "C" fn handle_sigwinch(_sig: libc::c_int) {
        WINCH_PENDING.store(true, Ordering::Relaxed);
    }

    extern "C" fn handle_fatal_signal(sig: libc::c_int) {
        restore_global_termios();
        unsafe {
            libc::signal(sig, libc::SIG_DFL);
            libc::raise(sig);
        }
    }

    #[allow(clippy::unnecessary_cast)]
    fn sanitize_cooked(t: &mut libc::termios) {
        t.c_iflag |= (libc::ICRNL | libc::IXON) as libc::tcflag_t;
        t.c_oflag |= (libc::OPOST | libc::ONLCR) as libc::tcflag_t;
        t.c_lflag |=
            (libc::ICANON | libc::ECHO | libc::ECHOE | libc::ECHOK | libc::ISIG | libc::IEXTEN)
                as libc::tcflag_t;
    }

    #[allow(clippy::unnecessary_cast)]
    pub fn heal_cooked_terminal_if_broken() {
        unsafe {
            let fd = if libc::isatty(libc::STDIN_FILENO) != 0 {
                libc::STDIN_FILENO
            } else if libc::isatty(libc::STDOUT_FILENO) != 0 {
                libc::STDOUT_FILENO
            } else {
                return;
            };
            let mut cur: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(fd, &mut cur) != 0 {
                return;
            }
            let cooked_o = (libc::OPOST | libc::ONLCR) as libc::tcflag_t;
            let cooked_l = (libc::ICANON | libc::ECHO | libc::ISIG) as libc::tcflag_t;
            if (cur.c_oflag & cooked_o) != cooked_o || (cur.c_lflag & cooked_l) != cooked_l {
                sanitize_cooked(&mut cur);
                let _ = libc::tcsetattr(fd, libc::TCSANOW, &cur);
            }
        }
    }

    fn restore_global_termios() {
        if let Ok(mut guard) = SAVED_TERMIOS.lock() {
            if let Some(saved) = guard.take() {
                unsafe {
                    let _ = libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &saved);
                }
            }
        }
    }

    pub struct RawTerminalGuard {
        active: bool,
    }

    impl RawTerminalGuard {
        pub fn enter() -> Self {
            unsafe {
                if libc::isatty(libc::STDIN_FILENO) == 0 {
                    return Self { active: false };
                }
                let mut orig: libc::termios = std::mem::zeroed();
                if libc::tcgetattr(libc::STDIN_FILENO, &mut orig) != 0 {
                    return Self { active: false };
                }
                sanitize_cooked(&mut orig);
                if let Ok(mut guard) = SAVED_TERMIOS.lock() {
                    *guard = Some(orig);
                }
                for sig in [libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT] {
                    libc::signal(sig, handle_fatal_signal as *const () as libc::sighandler_t);
                }
                libc::signal(
                    libc::SIGWINCH,
                    handle_sigwinch as *const () as libc::sighandler_t,
                );

                let mut raw = orig;
                libc::cfmakeraw(&mut raw);
                let _ = libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &raw);
                Self { active: true }
            }
        }
    }

    impl Drop for RawTerminalGuard {
        fn drop(&mut self) {
            if self.active {
                restore_global_termios();
                self.active = false;
            }
        }
    }

    pub fn query_terminal_size() -> (u16, u16) {
        unsafe {
            let mut ws: libc::winsize = std::mem::zeroed();
            for fd in [libc::STDOUT_FILENO, libc::STDIN_FILENO] {
                if libc::ioctl(fd, libc::TIOCGWINSZ, &mut ws) == 0 && ws.ws_col > 0 && ws.ws_row > 0
                {
                    return (ws.ws_col, ws.ws_row);
                }
            }
        }
        (120, 36)
    }

    pub fn take_winch_pending() -> bool {
        WINCH_PENDING.swap(false, Ordering::Relaxed)
    }

    pub fn read_stdin_chunk(buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            let n = unsafe {
                libc::read(
                    libc::STDIN_FILENO,
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                )
            };
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }
}

#[cfg(windows)]
mod host_tty {
    use std::io::Read;

    type Handle = *mut std::ffi::c_void;
    const STD_INPUT_HANDLE: u32 = (-10i32) as u32;
    const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
    const INVALID_HANDLE_VALUE: Handle = (-1isize) as Handle;

    const ENABLE_PROCESSED_INPUT: u32 = 0x0001;
    const ENABLE_LINE_INPUT: u32 = 0x0002;
    const ENABLE_ECHO_INPUT: u32 = 0x0004;
    const ENABLE_VIRTUAL_TERMINAL_INPUT: u32 = 0x0200;

    const ENABLE_PROCESSED_OUTPUT: u32 = 0x0001;
    const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;

    #[repr(C)]
    #[derive(Copy, Clone, Default)]
    #[allow(dead_code)]
    struct Coord {
        x: i16,
        y: i16,
    }

    #[repr(C)]
    #[derive(Copy, Clone, Default)]
    #[allow(dead_code)]
    struct SmallRect {
        left: i16,
        top: i16,
        right: i16,
        bottom: i16,
    }

    #[repr(C)]
    #[derive(Copy, Clone, Default)]
    #[allow(dead_code)]
    struct ConsoleScreenBufferInfo {
        size: Coord,
        cursor_position: Coord,
        attributes: u16,
        window: SmallRect,
        maximum_window_size: Coord,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(n_std_handle: u32) -> Handle;
        fn GetConsoleMode(h_console_handle: Handle, lp_mode: *mut u32) -> i32;
        fn SetConsoleMode(h_console_handle: Handle, dw_mode: u32) -> i32;
        fn GetConsoleScreenBufferInfo(
            h_console_output: Handle,
            lp_info: *mut ConsoleScreenBufferInfo,
        ) -> i32;
    }

    pub fn heal_cooked_terminal_if_broken() {}

    pub struct RawTerminalGuard {
        in_handle: Handle,
        out_handle: Handle,
        orig_in_mode: Option<u32>,
        orig_out_mode: Option<u32>,
    }

    unsafe impl Send for RawTerminalGuard {}

    impl RawTerminalGuard {
        pub fn enter() -> Self {
            unsafe {
                let in_handle = GetStdHandle(STD_INPUT_HANDLE);
                let out_handle = GetStdHandle(STD_OUTPUT_HANDLE);
                let mut in_mode = 0u32;
                let orig_in_mode = if !in_handle.is_null()
                    && in_handle != INVALID_HANDLE_VALUE
                    && GetConsoleMode(in_handle, &mut in_mode) != 0
                {
                    let raw_in = (in_mode
                        & !(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT))
                        | ENABLE_VIRTUAL_TERMINAL_INPUT;
                    let _ = SetConsoleMode(in_handle, raw_in);
                    Some(in_mode)
                } else {
                    None
                };

                let mut out_mode = 0u32;
                let orig_out_mode = if !out_handle.is_null()
                    && out_handle != INVALID_HANDLE_VALUE
                    && GetConsoleMode(out_handle, &mut out_mode) != 0
                {
                    let vt_out =
                        out_mode | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
                    let _ = SetConsoleMode(out_handle, vt_out);
                    Some(out_mode)
                } else {
                    None
                };

                Self {
                    in_handle,
                    out_handle,
                    orig_in_mode,
                    orig_out_mode,
                }
            }
        }
    }

    impl Drop for RawTerminalGuard {
        fn drop(&mut self) {
            unsafe {
                if let Some(m) = self.orig_in_mode.take() {
                    let _ = SetConsoleMode(self.in_handle, m);
                }
                if let Some(m) = self.orig_out_mode.take() {
                    let _ = SetConsoleMode(self.out_handle, m);
                }
            }
        }
    }

    pub fn query_terminal_size() -> (u16, u16) {
        unsafe {
            let out_handle = GetStdHandle(STD_OUTPUT_HANDLE);
            if !out_handle.is_null() && out_handle != INVALID_HANDLE_VALUE {
                let mut info = ConsoleScreenBufferInfo::default();
                if GetConsoleScreenBufferInfo(out_handle, &mut info) != 0 {
                    let cols = (info.window.right - info.window.left + 1).max(1) as u16;
                    let rows = (info.window.bottom - info.window.top + 1).max(1) as u16;
                    return (cols, rows);
                }
            }
        }
        (120, 36)
    }

    pub fn take_winch_pending() -> bool {
        true
    }

    pub fn read_stdin_chunk(buf: &mut [u8]) -> std::io::Result<usize> {
        std::io::stdin().read(buf)
    }
}

fn run_interactive_pty(
    workspace_root: &Path,
    command_args: &[String],
    quiet: bool,
    verbose_boot: bool,
) -> Result<i32, String> {
    host_tty::heal_cooked_terminal_if_broken();

    if !workspace_root.is_dir() {
        return Err(format!("directory not found: {}", workspace_root.display()));
    }
    let manifest = scan_workspace_manifest_rust(workspace_root)?;
    let (kernel_path, initramfs_path) = resolve_guest_assets()?;

    if !quiet {
        let ws_name = workspace_root
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| workspace_root.display().to_string());
        let cmd_desc = if command_args.is_empty() {
            "login shell".to_string()
        } else {
            command_args.join(" ")
        };
        eprintln!(
            "\x1b[38;2;52;211;153m● Agent Vault\x1b[0m · \x1b[1m{ws_name}\x1b[0m → /work · {} canaries armed · Zero NIC · [{cmd_desc}]",
            manifest.secrets.len()
        );
    }

    let swap_count = Arc::new(AtomicUsize::new(0));
    let blocked_count = Arc::new(AtomicUsize::new(0));
    let finished = Arc::new(AtomicBool::new(false));
    let (done_tx, done_rx) = mpsc::sync_channel::<i32>(1);

    let pending_jit: Arc<std::sync::Mutex<Option<std::sync::Weak<VaultSession>>>> =
        Arc::new(std::sync::Mutex::new(None));
    let jit_ref = Arc::clone(&pending_jit);

    let swap_ev = Arc::clone(&swap_count);
    let block_ev = Arc::clone(&blocked_count);
    let fin_ev = Arc::clone(&finished);
    let tx_ev = done_tx.clone();

    let session = Arc::new(VaultSession::new_rust(
        workspace_root.to_path_buf(),
        move |event: VaultEvent| match event {
            VaultEvent::SecretSwapped { .. } => {
                swap_ev.fetch_add(1, Ordering::Relaxed);
            }
            VaultEvent::ProxyConnectDenied { .. }
            | VaultEvent::GitWriteBlocked { .. }
            | VaultEvent::SecretFileAccessBlocked { .. } => {
                block_ev.fetch_add(1, Ordering::Relaxed);
            }
            VaultEvent::ExfiltrationBlocked { .. } => {
                block_ev.fetch_add(1, Ordering::Relaxed);
                let _ = std::io::stderr().write_all(b"\x07");
                let _ = std::io::stderr().flush();
            }
            VaultEvent::JitApprovalRequested { request_id, .. }
            | VaultEvent::McpToolJitRequested { request_id, .. } => {
                if let Some(sess) = jit_ref
                    .lock()
                    .ok()
                    .and_then(|g| g.as_ref().and_then(|w| w.upgrade()))
                {
                    let _ = sess.resolve_jit(request_id, false);
                }
            }
            VaultEvent::GuestExited { exit_code } if !fin_ev.swap(true, Ordering::SeqCst) => {
                let _ = tx_ev.try_send(exit_code);
            }
            VaultEvent::VsockClosed { port, .. }
                if port == PORT_CONTROL_PTY && !fin_ev.swap(true, Ordering::SeqCst) =>
            {
                let _ = tx_ev.try_send(1);
            }
            _ => {}
        },
        move |bytes: &[u8]| {
            let mut out = std::io::stdout().lock();
            let _ = out.write_all(bytes);
            let _ = out.flush();
        },
    )?);

    if let Ok(mut guard) = pending_jit.lock() {
        *guard = Some(Arc::downgrade(&session));
    }

    let (init_cols, init_rows) = host_tty::query_terminal_size();
    let _ = session.pty_resize(init_cols, init_rows);
    if !command_args.is_empty() {
        session.set_initial_command(command_args.to_vec());
    }

    let spec = VmLaunchSpec {
        workspace_root: workspace_root.to_path_buf(),
        kernel_path,
        initramfs_path,
        tools_disk_path: ensure_tools_disk(),
        vcpu_count: 4,
        memory_mib: 4096,
    };

    let vm = start_vm_or_loopback(
        &spec,
        Arc::clone(&session),
        false,
        make_boot_logger(verbose_boot),
    )
    .map_err(|e| format!("failed to start zero-NIC microVM: {e}"))?;
    if vm.kind == VmmBackendKind::LoopbackPreview {
        vm.stop();
        return Err(
            "no hardware hypervisor backend available (requires /dev/kvm + firecracker on Linux/WSL2, or HCS / WHPX on Windows 11)"
                .to_string(),
        );
    }

    let raw_guard = host_tty::RawTerminalGuard::enter();

    // Poll terminal resize events (`SIGWINCH` on Unix / console buffer changes on Windows)
    let sess_resize = Arc::clone(&session);
    let fin_resize = Arc::clone(&finished);
    let resize_thread = std::thread::spawn(move || {
        let mut last = (init_cols, init_rows);
        while !fin_resize.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(100));
            if fin_resize.load(Ordering::Relaxed) {
                break;
            }
            if host_tty::take_winch_pending() {
                let sz = host_tty::query_terminal_size();
                if sz != last {
                    last = sz;
                    let _ = sess_resize.pty_resize(sz.0, sz.1);
                }
            }
        }
    });

    // Forward raw host stdin bytes to guest PTY over `vsock:5002`
    let sess_stdin = Arc::clone(&session);
    let fin_stdin = Arc::clone(&finished);
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while !fin_stdin.load(Ordering::Relaxed) {
            match host_tty::read_stdin_chunk(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if !sess_stdin.pty_write(&buf[..n]) {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let exit_code = done_rx.recv().unwrap_or(0);
    finished.store(true, Ordering::SeqCst);

    // Restore cooked terminal mode BEFORE printing any post-session text or exiting
    drop(raw_guard);
    let _ = resize_thread.join();

    vm.shutdown(&session);
    drop(session);

    if !quiet {
        let swaps = swap_count.load(Ordering::Relaxed);
        let blocks = blocked_count.load(Ordering::Relaxed);
        if swaps > 0 || blocks > 0 {
            eprintln!(
                "\x1b[38;2;52;211;153m● Agent Vault closed\x1b[0m · {swaps} secret swaps · {blocks} blocked operations · RAM zeroized"
            );
        }
    }

    Ok(exit_code)
}

fn run_logs_command(path_only: bool, follow: bool, count: usize) {
    let Some(path) = resolve_audit_log_path() else {
        eprintln!("agent-vault: audit logging disabled (AGENT_VAULT_AUDIT_LOG=off)");
        std::process::exit(1);
    };
    if path_only {
        println!("{}", path.display());
        return;
    }
    let mut last_len = 0u64;
    if let Ok(content) = std::fs::read_to_string(&path) {
        last_len = content.len() as u64;
        let lines: Vec<&str> = content.lines().collect();
        let start = lines.len().saturating_sub(count);
        for line in &lines[start..] {
            println!("{line}");
        }
    }
    if follow {
        use std::io::{BufRead, BufReader, Seek, SeekFrom};
        loop {
            std::thread::sleep(Duration::from_millis(250));
            let Ok(mut file) = std::fs::File::open(&path) else {
                continue;
            };
            let Ok(meta) = file.metadata() else {
                continue;
            };
            if meta.len() < last_len {
                last_len = 0;
            }
            if meta.len() > last_len && file.seek(SeekFrom::Start(last_len)).is_ok() {
                let mut reader = BufReader::new(file);
                let mut line = String::new();
                while let Ok(n) = reader.read_line(&mut line) {
                    if n == 0 {
                        break;
                    }
                    last_len += n as u64;
                    print!("{line}");
                    let _ = std::io::stdout().flush();
                    line.clear();
                }
            }
        }
    }
}

fn canonicalize_or_keep(p: PathBuf) -> PathBuf {
    std::fs::canonicalize(&p).unwrap_or(p)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let default_cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));

    let action = match parse_cli_args(&args, &default_cwd) {
        Ok(act) => act,
        Err(msg) => {
            eprintln!("error: {msg}");
            print_help();
            std::process::exit(2);
        }
    };

    match action {
        CliAction::Help => {
            print_help();
        }
        CliAction::ClaudeHook { workspace } => {
            use std::io::Read;
            let ws = canonicalize_or_keep(workspace);
            let mut stdin_buf = String::new();
            let _ = std::io::stdin().read_to_string(&mut stdin_buf);
            if let Some(deny_reason) = evaluate_claude_pre_tool_use_rust(&ws, &stdin_buf) {
                eprintln!("{deny_reason}");
                std::process::exit(2);
            }
            std::process::exit(0);
        }
        CliAction::Status { workspace } => {
            let ws = canonicalize_or_keep(workspace);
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
        CliAction::Logs {
            path_only,
            follow,
            count,
        } => {
            run_logs_command(path_only, follow, count);
        }
        CliAction::Mcp {
            workspace,
            verbose_boot,
        } => {
            let ws = canonicalize_or_keep(workspace);
            let (session, vm) = match boot_headless_vm(&ws, verbose_boot) {
                Ok(pair) => pair,
                Err(e) => {
                    eprintln!("agent-vault mcp: {e}");
                    std::process::exit(1);
                }
            };
            let code = session.run_mcp_stdio();
            vm.shutdown(&session);
            drop(session);
            std::process::exit(code);
        }
        CliAction::SshStdio {
            workspace,
            verbose_boot,
        } => {
            let ws = canonicalize_or_keep(workspace);
            let (_priv_path, pub_key) = match ensure_host_ssh_keypair_rust() {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("agent-vault ssh-stdio: {e}");
                    std::process::exit(1);
                }
            };
            let (session, vm) = match boot_headless_vm(&ws, verbose_boot) {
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
            vm.shutdown(&session);
            drop(session);
            std::process::exit(code);
        }
        CliAction::Exec {
            workspace,
            policy,
            verbose_boot,
            command_args,
        } => {
            let ws = canonicalize_or_keep(workspace);
            let use_pty = match policy {
                ExecPtyPolicy::ForcePty => true,
                ExecPtyPolicy::ForceStdio => false,
                ExecPtyPolicy::Auto => {
                    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
                }
            };

            if use_pty {
                match run_interactive_pty(&ws, &command_args, true, verbose_boot) {
                    Ok(code) => std::process::exit(code),
                    Err(e) => {
                        eprintln!("agent-vault exec: {e}");
                        std::process::exit(1);
                    }
                }
            }

            let (session, vm) = match boot_headless_vm(&ws, verbose_boot) {
                Ok(pair) => pair,
                Err(e) => {
                    eprintln!("agent-vault exec: {e}");
                    std::process::exit(1);
                }
            };
            let exec_cmd = format_exec_command(&command_args);
            let code = session.run_stdio_exec(&exec_cmd, false);
            vm.shutdown(&session);
            drop(session);
            std::process::exit(code);
        }
        CliAction::Interactive {
            workspace,
            quiet,
            verbose_boot,
            command_args,
        } => {
            let ws = canonicalize_or_keep(workspace);
            match run_interactive_pty(&ws, &command_args, quiet, verbose_boot) {
                Ok(code) => std::process::exit(code),
                Err(e) => {
                    eprintln!("agent-vault: {e}");
                    std::process::exit(1);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn bare_invocation_launches_interactive_login_shell() {
        let cwd = Path::new("/repo");
        let act = parse_cli_args(&[], cwd).unwrap();
        assert_eq!(
            act,
            CliAction::Interactive {
                workspace: PathBuf::from("/repo"),
                quiet: false,
                verbose_boot: false,
                command_args: Vec::new(),
            }
        );
    }

    #[test]
    fn direct_agent_invocation_launches_interactive_pty() {
        let cwd = Path::new("/repo");
        let act = parse_cli_args(&s(&["-C", "/other", "claude", "--resume"]), cwd).unwrap();
        assert_eq!(
            act,
            CliAction::Interactive {
                workspace: PathBuf::from("/other"),
                quiet: false,
                verbose_boot: false,
                command_args: s(&["claude", "--resume"]),
            }
        );
    }

    #[test]
    fn exec_defaults_to_auto_tty_and_respects_stdio_flag() {
        let cwd = Path::new("/repo");
        let auto_act = parse_cli_args(&s(&["exec", "--", "claude"]), cwd).unwrap();
        assert_eq!(
            auto_act,
            CliAction::Exec {
                workspace: PathBuf::from("/repo"),
                policy: ExecPtyPolicy::Auto,
                verbose_boot: false,
                command_args: s(&["claude"]),
            }
        );

        let stdio_act =
            parse_cli_args(&s(&["exec", "--stdio", "-C", "/app", "--", "claude"]), cwd).unwrap();
        assert_eq!(
            stdio_act,
            CliAction::Exec {
                workspace: PathBuf::from("/app"),
                policy: ExecPtyPolicy::ForceStdio,
                verbose_boot: false,
                command_args: s(&["claude"]),
            }
        );
    }
}
