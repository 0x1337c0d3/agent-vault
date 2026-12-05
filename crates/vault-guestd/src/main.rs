//! `vault-guestd`: minimal static guest init/bridge daemon for Agent Vault.
//!
//! Responsibilities inside the zero-NIC Linux ARM64 guest:
//! 1. Connect to host `vsock:5002` (CID 2) and read the `HostBootstrap` frame carrying
//!    the ephemeral per-session Root CA PEM.
//! 2. Install the Root CA into `/etc/ssl/certs/agent-vault-ca.pem`, append to
//!    `/etc/ssl/certs/ca-certificates.crt`, write `/etc/gitconfig` rewriting SSH remotes
//!    (`git@github.com:`) to HTTPS, and prepare global trust + proxy environment vars.
//! 3. Start the local `127.0.0.1:8080` -> `vsock:5001` TCP-to-vsock forwarder.
//! 4. Connect to host `vsock:5000` and mount `/work` via Linux `9pnet_fd` (`trans=fd`).
//! 5. Allocate a real PTY (`openpty`), spawn the interactive shell / Claude Code session,
//!    stream I/O frames over `vsock:5002`, and apply live `TIOCSWINSZ` resize frames.

use std::io::{self, Read, Write};
use std::path::Path;

pub const HOST_CID: u32 = 2;
pub const PORT_FS_9P: u32 = 5000;
pub const PORT_PROXY: u32 = 5001;
pub const PORT_CONTROL_PTY: u32 = 5002;

pub const GUEST_CA_CERT_PATH: &str = "/etc/ssl/certs/agent-vault-ca.pem";
pub const GUEST_CA_BUNDLE_PATH: &str = "/etc/ssl/certs/ca-certificates.crt";
pub const GUEST_GITCONFIG_PATH: &str = "/etc/gitconfig";
pub const GUEST_PROXY_URL: &str = "http://127.0.0.1:8080";

pub const MAX_FRAME_LEN: usize = 1024 * 1024; // 1 MiB safety cap

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameType {
    HostBootstrap = 0x01,
    GuestReady = 0x02,
    PtyStdin = 0x10,
    PtyStdout = 0x11,
    PtyResize = 0x12,
    PtyExit = 0x13,
}

impl FrameType {
    pub fn from_u8(byte: u8) -> Option<Self> {
        match byte {
            0x01 => Some(Self::HostBootstrap),
            0x02 => Some(Self::GuestReady),
            0x10 => Some(Self::PtyStdin),
            0x11 => Some(Self::PtyStdout),
            0x12 => Some(Self::PtyResize),
            0x13 => Some(Self::PtyExit),
            _ => None,
        }
    }
}

pub fn write_frame<W: Write>(writer: &mut W, kind: FrameType, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "control frame exceeds MAX_FRAME_LEN",
        ));
    }
    let mut header = [0u8; 5];
    header[0] = kind as u8;
    header[1..5].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    writer.write_all(&header)?;
    if !payload.is_empty() {
        writer.write_all(payload)?;
    }
    writer.flush()
}

pub fn read_frame<R: Read>(reader: &mut R) -> io::Result<(FrameType, Vec<u8>)> {
    let mut header = [0u8; 5];
    reader.read_exact(&mut header)?;
    let kind = FrameType::from_u8(header[0]).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown control frame type: 0x{:02x}", header[0]),
        )
    })?;
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if len > MAX_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("control frame length {len} exceeds cap"),
        ));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut payload)?;
    }
    Ok((kind, payload))
}

pub fn decode_resize_payload(payload: &[u8]) -> Option<(u16, u16)> {
    if payload.len() != 4 {
        return None;
    }
    let cols = u16::from_be_bytes([payload[0], payload[1]]);
    let rows = u16::from_be_bytes([payload[2], payload[3]]);
    Some((cols.max(1), rows.max(1)))
}

/// Parses `HostBootstrap` payload, supporting an optional leading `#AV_CMD\0<arg1>\0...\n`
/// command header before `-----BEGIN CERTIFICATE-----` while staying 100% backwards-compatible
/// (including multi-line shell commands containing embedded `\n`).
pub fn parse_bootstrap_payload(raw: &[u8]) -> (Vec<String>, String) {
    const PREFIX: &[u8] = b"#AV_CMD\0";
    const PEM_BOUNDARY: &[u8] = b"\n-----BEGIN ";
    if raw.starts_with(PREFIX) {
        let body = &raw[PREFIX.len()..];
        let sep_offset = body
            .windows(PEM_BOUNDARY.len())
            .position(|w| w == PEM_BOUNDARY)
            .or_else(|| body.iter().position(|&b| b == b'\n'));

        if let Some(rel_nl) = sep_offset {
            let cmd_bytes = &body[..rel_nl];
            let args: Vec<String> = cmd_bytes
                .split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .collect();
            let pem = String::from_utf8_lossy(&body[rel_nl + 1..]).into_owned();
            return (args, pem);
        }
    }
    (Vec::new(), String::from_utf8_lossy(raw).into_owned())
}

/// Returns `true` when a single CLI command argument is a quoted shell command string
/// (such as `agent-vault "ls -l"` or `agent-vault "git status && pwd"`), so `vault-guestd`
/// evaluates it via `<shell> -c "<cmd>"` instead of treating `"ls -l"` as a literal filename.
pub fn should_eval_via_shell(exec_args: &[String]) -> bool {
    if exec_args.len() != 1 {
        return false;
    }
    exec_args[0].chars().any(|ch| {
        ch.is_whitespace()
            || matches!(
                ch,
                '|' | '&' | ';' | '<' | '>' | '$' | '*' | '?' | '(' | ')' | '\'' | '"' | '`' | '~' | '='
            )
    })
}

/// Renders `/etc/gitconfig` so SSH git URLs transparently route over HTTPS
/// through `vsock:5001` where `GITHUB_TOKEN` canary swapping operates.
pub fn render_gitconfig() -> String {
    [
        "[url \"https://github.com/\"]",
        "\tinsteadOf = git@github.com:",
        "\tinsteadOf = ssh://git@github.com/",
        "[url \"https://gitlab.com/\"]",
        "\tinsteadOf = git@gitlab.com:",
        "\tinsteadOf = ssh://git@gitlab.com/",
        "[http]",
        "\tproxy = http://127.0.0.1:8080",
        "",
    ]
    .join("\n")
}

/// Installs the ephemeral session Root CA PEM into both the standalone PEM path
/// (used by Node.js `NODE_EXTRA_CA_CERTS`) and appends it to the system CA bundle.
pub fn install_ca_trust_at(
    ca_pem: &str,
    cert_path: &Path,
    bundle_path: &Path,
) -> io::Result<()> {
    if let Some(parent) = cert_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if let Some(parent) = bundle_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let normalized = if ca_pem.ends_with('\n') {
        ca_pem.to_string()
    } else {
        format!("{ca_pem}\n")
    };
    std::fs::write(cert_path, &normalized)?;

    let mut existing = std::fs::read_to_string(bundle_path).unwrap_or_default();
    if !existing.contains(ca_pem.trim()) {
        if !existing.is_empty() && !existing.ends_with('\n') {
            existing.push('\n');
        }
        existing.push_str("# Agent Vault Ephemeral Session Root CA\n");
        existing.push_str(&normalized);
        std::fs::write(bundle_path, existing)?;
    }
    Ok(())
}

/// Standard environment variables exported to every guest child process so
/// OpenSSL, Node.js, Python `requests`, `curl`, and TUI tools work out-of-the-box.
pub fn standard_guest_env() -> Vec<(&'static str, &'static str)> {
    vec![
        ("HOME", "/root"),
        ("USER", "root"),
        ("LOGNAME", "root"),
        ("SHELL", "/bin/bash"),
        ("SSL_CERT_FILE", GUEST_CA_BUNDLE_PATH),
        ("NODE_EXTRA_CA_CERTS", GUEST_CA_CERT_PATH),
        ("REQUESTS_CA_BUNDLE", GUEST_CA_BUNDLE_PATH),
        ("CURL_CA_BUNDLE", GUEST_CA_BUNDLE_PATH),
        ("HTTP_PROXY", GUEST_PROXY_URL),
        ("HTTPS_PROXY", GUEST_PROXY_URL),
        ("http_proxy", GUEST_PROXY_URL),
        ("https_proxy", GUEST_PROXY_URL),
        ("NO_PROXY", "127.0.0.1,localhost"),
        ("no_proxy", "127.0.0.1,localhost"),
        ("NPM_CONFIG_PREFIX", "/opt/agent-tools"),
        ("PYTHONUSERBASE", "/opt/agent-tools"),
        ("NODE_COMPILE_CACHE", "/opt/agent-tools/root-state/node-compile-cache"),
        ("DISABLE_TELEMETRY", "1"),
        ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1"),
        ("PATH", "/opt/agent-tools/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
        ("TERM", "xterm-256color"),
        ("COLORTERM", "truecolor"),
    ]
}

#[cfg(target_os = "linux")]
mod linux_runtime {
    use super::*;
    use std::ffi::CString;
    use std::net::{TcpListener, TcpStream};
    use std::os::fd::{FromRawFd, IntoRawFd, RawFd};
    use std::process::Command;
    use std::os::unix::process::CommandExt;

    fn connect_vsock(cid: u32, port: u32) -> io::Result<std::fs::File> {
        let mut last_err = io::Error::other("vsock connect failed");
        for attempt in 0..120 {
            match try_connect_vsock_once(cid, port) {
                Ok(file) => return Ok(file),
                Err(e) => {
                    last_err = e;
                    // Fast initial poll (2ms) while virtio-vsock finishes probing, then gentle cap
                    if attempt < 119 {
                        let wait_ms = match attempt {
                            0..=4 => 2,
                            5..=14 => 5,
                            _ => 20,
                        };
                        std::thread::sleep(std::time::Duration::from_millis(wait_ms));
                    }
                }
            }
        }
        Err(last_err)
    }

    fn try_connect_vsock_once(cid: u32, port: u32) -> io::Result<std::fs::File> {
        unsafe {
            let fd = libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let addr = libc::sockaddr_vm {
                svm_family: libc::AF_VSOCK as libc::sa_family_t,
                svm_reserved1: 0,
                svm_port: port,
                svm_cid: cid,
                svm_zero: [0u8; 4],
            };
            let rc = libc::connect(
                fd,
                &addr as *const libc::sockaddr_vm as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
            );
            if rc < 0 {
                let err = io::Error::last_os_error();
                libc::close(fd);
                return Err(err);
            }
            Ok(std::fs::File::from_raw_fd(fd))
        }
    }

    fn mount_persistent_tools_volume() -> io::Result<()> {
        if !Path::new("/dev/vda").exists() {
            return Ok(());
        }
        std::fs::create_dir_all("/opt/agent-tools")?;
        let src = CString::new("/dev/vda").unwrap();
        let target = CString::new("/opt/agent-tools").unwrap();
        let fstype = CString::new("ext4").unwrap();

        let rc = unsafe {
            libc::mount(
                src.as_ptr(),
                target.as_ptr(),
                fstype.as_ptr(),
                libc::MS_NOATIME,
                std::ptr::null(),
            )
        };
        if rc == 0 {
            return Ok(());
        }
        // First boot on a freshly `ftruncate()`'d sparse disk: format ext4 and mount
        let status = Command::new("/sbin/mkfs.ext4")
            .args(["-F", "-q", "-L", "agent-tools", "/dev/vda"])
            .status();
        if status.map(|s| s.success()).unwrap_or(false) {
            unsafe {
                libc::mount(
                    src.as_ptr(),
                    target.as_ptr(),
                    fstype.as_ptr(),
                    libc::MS_NOATIME,
                    std::ptr::null(),
                );
            }
        }
        Ok(())
    }

    fn mount_workspace_9p() -> io::Result<RawFd> {
        std::fs::create_dir_all("/work")?;
        let sock = connect_vsock(HOST_CID, PORT_FS_9P)?;
        let raw_fd = sock.into_raw_fd();
        // Clear FD_CLOEXEC only for the mount syscall if needed; kernel 9pnet_fd grabs a file ref.
        let opts = format!(
            "trans=fd,rfdno={raw_fd},wfdno={raw_fd},version=9p2000.L,msize=524288,cache=none"
        );
        let src = CString::new("vault").unwrap();
        let target = CString::new("/work").unwrap();
        let fstype = CString::new("9p").unwrap();
        let data = CString::new(opts).unwrap();

        let rc = unsafe {
            libc::mount(
                src.as_ptr(),
                target.as_ptr(),
                fstype.as_ptr(),
                0,
                data.as_ptr() as *const libc::c_void,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(raw_fd) };
            return Err(err);
        }
        Ok(raw_fd)
    }

    fn start_proxy_forwarder() -> io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:8080")?;
        std::thread::spawn(move || {
            for incoming in listener.incoming().flatten() {
                std::thread::spawn(move || {
                    let _ = bridge_tcp_to_vsock(incoming);
                });
            }
        });
        Ok(())
    }

    fn bridge_tcp_to_vsock(mut tcp_in: TcpStream) -> io::Result<()> {
        let _ = tcp_in.set_nodelay(true);
        let mut tcp_out = tcp_in.try_clone()?;
        let mut vsock_out = connect_vsock(HOST_CID, PORT_PROXY)?;
        let mut vsock_in = vsock_out.try_clone()?;

        let t1 = std::thread::spawn(move || io::copy(&mut tcp_in, &mut vsock_out));
        let _ = io::copy(&mut vsock_in, &mut tcp_out);
        let _ = t1.join();
        Ok(())
    }

    fn set_pty_winsize(master_fd: RawFd, cols: u16, rows: u16) {
        let ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        unsafe {
            let _ = libc::ioctl(master_fd, libc::TIOCSWINSZ, &ws);
        }
    }

    /// Parses shadowed `/work/.env` (if present) so child processes like `claude` automatically
    /// receive `KEY=CNRY...` environment variables without manual `source .env` boilerplate.
    fn load_shadowed_work_dotenv() -> Vec<(String, String)> {
        let Ok(text) = std::fs::read_to_string("/work/.env") else {
            return Vec::new();
        };
        let mut pairs = Vec::new();
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let stripped = line.strip_prefix("export ").map(str::trim).unwrap_or(line);
            let Some((k, v)) = stripped.split_once('=') else {
                continue;
            };
            let key = k.trim();
            if key.is_empty() {
                continue;
            }
            let mut val = v.trim();
            if (val.starts_with('"') && val.ends_with('"') && val.len() >= 2)
                || (val.starts_with('\'') && val.ends_with('\'') && val.len() >= 2)
            {
                val = &val[1..val.len() - 1];
            }
            pairs.push((key.to_string(), val.to_string()));
        }
        pairs
    }

    /// Symlinks agent state & credential directories (`/root/.claude`, `/root/.gemini`,
    /// `/root/.codex`, `/root/.config/opencode`, `/root/.local/share/opencode`) onto the
    /// persistent `/opt/agent-tools` volume so logins & preferences survive across microVM sessions.
    fn persist_claude_state_on_tools_disk() {
        if !Path::new("/opt/agent-tools").exists() {
            return;
        }
        let _ = std::fs::create_dir_all("/opt/agent-tools/bin");
        let persistent_home = Path::new("/opt/agent-tools/root-state");
        let _ = std::fs::create_dir_all(persistent_home.join("node-compile-cache"));
        let _ = std::fs::create_dir_all("/root/.config");
        let _ = std::fs::create_dir_all("/root/.local/share");

        for rel_dir in [
            ".claude",
            ".gemini",
            ".codex",
            ".config/opencode",
            ".local/share/opencode",
        ] {
            let target = persistent_home.join(rel_dir);
            let _ = std::fs::create_dir_all(&target);
            let link_path = Path::new("/root").join(rel_dir);
            if !link_path.exists() && link_path.symlink_metadata().is_err() {
                let _ = std::os::unix::fs::symlink(&target, &link_path);
            }
        }

        let persistent_json = persistent_home.join(".claude.json");
        let root_json = Path::new("/root/.claude.json");
        if persistent_json.exists() && !root_json.exists() && root_json.symlink_metadata().is_err() {
            let _ = std::os::unix::fs::symlink(&persistent_json, root_json);
        } else if !persistent_json.exists() && !root_json.exists() {
            let _ = std::fs::write(&persistent_json, "{}\n");
            let _ = std::os::unix::fs::symlink(&persistent_json, root_json);
        }
    }

    pub fn run() -> io::Result<()> {
        let mut ctrl_read = connect_vsock(HOST_CID, PORT_CONTROL_PTY)?;
        let mut ctrl_write = ctrl_read.try_clone()?;

        // 1. Wait for HostBootstrap carrying optional command + ephemeral Root CA PEM
        let (kind, boot_bytes) = read_frame(&mut ctrl_read)?;
        if kind != FrameType::HostBootstrap {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected HostBootstrap frame on vsock:5002",
            ));
        }
        let (exec_args, ca_pem) = parse_bootstrap_payload(&boot_bytes);
        install_ca_trust_at(
            &ca_pem,
            Path::new(GUEST_CA_CERT_PATH),
            Path::new(GUEST_CA_BUNDLE_PATH),
        )?;
        let _ = std::fs::write(GUEST_GITCONFIG_PATH, render_gitconfig());

        // 2. Start 127.0.0.1:8080 -> vsock:5001 proxy bridge
        start_proxy_forwarder()?;

        // 3. Mount persistent `/opt/agent-tools` sparse disk (`/dev/vda`) and `/work` 9P share
        let _ = mount_persistent_tools_volume();
        persist_claude_state_on_tools_disk();
        if let Err(err) = mount_workspace_9p() {
            eprintln!("vault-guestd: /work 9p mount failed: {err}");
        }

        // 4. Open PTY and launch interactive shell in /work
        let mut master_fd: libc::c_int = -1;
        let mut slave_fd: libc::c_int = -1;
        let rc = unsafe {
            libc::openpty(
                &mut master_fd,
                &mut slave_fd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        set_pty_winsize(master_fd, 120, 36);

        let shell = if Path::new("/bin/bash").exists() {
            "/bin/bash"
        } else {
            "/bin/sh"
        };
        let work_dir = if Path::new("/work").exists() {
            "/work"
        } else {
            "/"
        };

        let mut cmd = if exec_args.is_empty() {
            let mut c = Command::new(shell);
            c.arg("-l");
            c
        } else if should_eval_via_shell(&exec_args) {
            let mut c = Command::new(shell);
            c.args(["-c", &exec_args[0]]);
            c
        } else {
            let mut c = Command::new(&exec_args[0]);
            if exec_args.len() > 1 {
                c.args(&exec_args[1..]);
            }
            c
        };
        cmd.current_dir(work_dir);
        for (k, v) in load_shadowed_work_dotenv() {
            cmd.env(k, v);
        }
        for (k, v) in standard_guest_env() {
            cmd.env(k, v);
        }

        unsafe {
            cmd.pre_exec(move || {
                libc::setsid();
                libc::ioctl(slave_fd, libc::TIOCSCTTY, 0);
                libc::dup2(slave_fd, 0);
                libc::dup2(slave_fd, 1);
                libc::dup2(slave_fd, 2);
                if slave_fd > 2 {
                    libc::close(slave_fd);
                }
                libc::close(master_fd);
                Ok(())
            });
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(err) => {
                unsafe {
                    libc::close(slave_fd);
                    libc::close(master_fd);
                }
                let prog = exec_args.first().map(String::as_str).unwrap_or(shell);
                let msg = format!("agent-vault: {prog}: {err}\r\n");
                let _ = write_frame(&mut ctrl_write, FrameType::GuestReady, b"ready");
                let _ = write_frame(&mut ctrl_write, FrameType::PtyStdout, msg.as_bytes());
                let _ = write_frame(&mut ctrl_write, FrameType::PtyExit, &127i32.to_be_bytes());
                drop(ctrl_write);
                shutdown_guest_if_pid1();
                return Ok(());
            }
        };
        unsafe { libc::close(slave_fd) };

        write_frame(&mut ctrl_write, FrameType::GuestReady, b"ready")?;

        let mut pty_reader = unsafe { std::fs::File::from_raw_fd(master_fd) };
        let mut pty_writer = pty_reader.try_clone()?;

        let mut ctrl_write_out = ctrl_write.try_clone()?;
        let out_thread = std::thread::spawn(move || {
            let mut buf = [0u8; 16 * 1024];
            while let Ok(n) = pty_reader.read(&mut buf) {
                if n == 0 {
                    break;
                }
                if write_frame(&mut ctrl_write_out, FrameType::PtyStdout, &buf[..n]).is_err() {
                    break;
                }
            }
        });

        let raw_master = pty_writer.try_clone()?.into_raw_fd();
        std::thread::spawn(move || {
            while let Ok((fkind, payload)) = read_frame(&mut ctrl_read) {
                match fkind {
                    FrameType::PtyStdin => {
                        if pty_writer.write_all(&payload).is_err() {
                            break;
                        }
                    }
                    FrameType::PtyResize => {
                        if let Some((cols, rows)) = decode_resize_payload(&payload) {
                            set_pty_winsize(raw_master, cols, rows);
                        }
                    }
                    _ => {}
                }
            }
        });

        let status = child.wait()?;
        let _ = out_thread.join();
        let code = status.code().unwrap_or(0);
        let _ = write_frame(&mut ctrl_write, FrameType::PtyExit, &code.to_be_bytes());
        drop(ctrl_write);

        shutdown_guest_if_pid1();
        Ok(())
    }

    pub fn shutdown_guest_if_pid1() {
        if std::process::id() == 1 {
            unsafe {
                libc::sync();
                let tools_c = CString::new("/opt/agent-tools").unwrap();
                if libc::umount2(tools_c.as_ptr(), 0) != 0 {
                    let _ = libc::umount2(tools_c.as_ptr(), libc::MNT_DETACH);
                }
                libc::reboot(libc::RB_POWER_OFF);
            }
        }
    }
}

fn main() {
    #[cfg(target_os = "linux")]
    {
        if let Err(err) = linux_runtime::run() {
            eprintln!("vault-guestd fatal error: {err}");
            linux_runtime::shutdown_guest_if_pid1();
            std::process::exit(1);
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("vault-guestd is designed to run inside the Linux ARM64 sandbox VM.");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn frame_roundtrip_and_resize_decode() {
        let mut wire = Vec::new();
        let resize_payload = [0u8, 132u8, 0u8, 42u8];
        write_frame(&mut wire, FrameType::PtyResize, &resize_payload).unwrap();

        let mut cursor = Cursor::new(wire);
        let (kind, decoded) = read_frame(&mut cursor).unwrap();
        assert_eq!(kind, FrameType::PtyResize);
        assert_eq!(decode_resize_payload(&decoded), Some((132, 42)));
    }

    #[test]
    fn gitconfig_rewrites_ssh_to_https_via_local_proxy() {
        let cfg = render_gitconfig();
        assert!(cfg.contains("[url \"https://github.com/\"]"));
        assert!(cfg.contains("insteadOf = git@github.com:"));
        assert!(cfg.contains("insteadOf = ssh://git@github.com/"));
        assert!(cfg.contains("proxy = http://127.0.0.1:8080"));
    }

    #[test]
    fn ca_trust_installs_standalone_and_appends_bundle_idempotently() {
        let dir = std::env::temp_dir().join(format!("vault_guestd_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cert_path = dir.join("certs/agent-vault-ca.pem");
        let bundle_path = dir.join("certs/ca-certificates.crt");
        std::fs::create_dir_all(cert_path.parent().unwrap()).unwrap();
        std::fs::write(&bundle_path, "-----BEGIN CERTIFICATE-----\nEXISTING\n-----END CERTIFICATE-----\n").unwrap();

        let pem = "-----BEGIN CERTIFICATE-----\nSESSIONCA123\n-----END CERTIFICATE-----";
        install_ca_trust_at(pem, &cert_path, &bundle_path).unwrap();
        install_ca_trust_at(pem, &cert_path, &bundle_path).unwrap();

        let standalone = std::fs::read_to_string(&cert_path).unwrap();
        let bundle = std::fs::read_to_string(&bundle_path).unwrap();
        assert!(standalone.contains("SESSIONCA123"));
        assert_eq!(bundle.matches("SESSIONCA123").count(), 1);
        assert!(bundle.contains("EXISTING"));

        let env_map: std::collections::HashMap<&str, &str> =
            standard_guest_env().into_iter().collect();
        for required in [
            "HOME",
            "USER",
            "SHELL",
            "PATH",
            "NPM_CONFIG_PREFIX",
            "PYTHONUSERBASE",
            "SSL_CERT_FILE",
            "NODE_EXTRA_CA_CERTS",
            "REQUESTS_CA_BUNDLE",
            "CURL_CA_BUNDLE",
            "HTTP_PROXY",
            "HTTPS_PROXY",
        ] {
            assert!(env_map.contains_key(required), "missing env var {required}");
        }
        assert_eq!(env_map.get("HOME"), Some(&"/root"));
        assert!(env_map["PATH"].starts_with("/opt/agent-tools/bin:"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bootstrap_payload_parses_optional_command_header() {
        let raw = b"#AV_CMD\0claude\0--version\n-----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----\n";
        let (args, pem) = parse_bootstrap_payload(raw);
        assert_eq!(args, vec!["claude", "--version"]);
        assert!(pem.starts_with("-----BEGIN CERTIFICATE-----"));

        let plain = b"-----BEGIN CERTIFICATE-----\nXYZ\n-----END CERTIFICATE-----\n";
        let (empty_args, plain_pem) = parse_bootstrap_payload(plain);
        assert!(empty_args.is_empty());
        assert!(plain_pem.contains("XYZ"));

        let multiline = b"#AV_CMD\0ls -la\npwd\n-----BEGIN CERTIFICATE-----\nMII\n-----END CERTIFICATE-----\n";
        let (ml_args, ml_pem) = parse_bootstrap_payload(multiline);
        assert_eq!(ml_args, vec!["ls -la\npwd"]);
        assert!(ml_pem.starts_with("-----BEGIN CERTIFICATE-----"));

        assert!(should_eval_via_shell(&["ls -l".to_string()]));
        assert!(should_eval_via_shell(&["git status && pwd".to_string()]));
        assert!(!should_eval_via_shell(&["claude".to_string()]));
        assert!(!should_eval_via_shell(&["ls".to_string(), "-l".to_string()]));
    }
}
