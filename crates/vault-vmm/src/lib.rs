//! `vault-vmm`: Cross-platform microVM orchestration layer for Tauri (Linux KVM & Windows WHPX/HCS).
//!
//! Connects host-specific `vsock` transports (`Firecracker` UDS on Linux, `HVSocket` on Windows,
//! or `Loopback` in UI dev mode) directly into `vault_core::VaultSession::accept_stream`.

pub mod linux_kvm;
pub mod windows_whpx;

use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use vault_core::control::PORT_CONTROL_PTY;
use vault_core::VaultSession;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VmmBackendKind {
    LinuxFirecrackerKvm,
    WindowsHcsWhpx,
    WindowsQemuWhpx,
    LoopbackPreview,
}

#[derive(Debug)]
pub enum VmmError {
    UnsupportedPlatform(String),
    Config(String),
    Io(String),
    HypervisorStart(String),
}

impl std::fmt::Display for VmmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedPlatform(m)
            | Self::Config(m)
            | Self::Io(m)
            | Self::HypervisorStart(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for VmmError {}

#[derive(Debug, Clone)]
pub struct VmLaunchSpec {
    pub workspace_root: PathBuf,
    pub kernel_path: PathBuf,
    pub initramfs_path: PathBuf,
    pub tools_disk_path: Option<PathBuf>,
    pub vcpu_count: u8,
    pub memory_mib: u32,
}

pub struct RunningVm {
    pub kind: VmmBackendKind,
    stop_fn: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl RunningVm {
    pub fn new<F: FnOnce() + Send + 'static>(kind: VmmBackendKind, stop: F) -> Self {
        Self {
            kind,
            stop_fn: Mutex::new(Some(Box::new(stop))),
        }
    }

    pub fn stop(&self) {
        if let Ok(mut guard) = self.stop_fn.lock() {
            if let Some(f) = guard.take() {
                f();
            }
        }
    }

    /// Gracefully closes `vsock:5002` first so `vault-guestd` runs `sync()` + `umount("/opt/agent-tools")`
    /// + `RB_POWER_OFF` cleanly before tearing down the host hypervisor process.
    pub fn shutdown(&self, session: &VaultSession) {
        session.shutdown_control(std::time::Duration::from_millis(1200));
        self.stop();
    }
}

impl Drop for RunningVm {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Probes the current host OS for available zero-NIC hypervisor backends.
pub fn detect_host_backend() -> (VmmBackendKind, Option<PathBuf>) {
    #[cfg(target_os = "linux")]
    {
        if Path::new("/dev/kvm").exists() {
            if let Some(fc) = find_binary_in_path("firecracker") {
                return (VmmBackendKind::LinuxFirecrackerKvm, Some(fc));
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        if windows_whpx::is_hcs_available() {
            return (
                VmmBackendKind::WindowsHcsWhpx,
                Some(PathBuf::from(r"C:\Windows\System32\computecore.dll")),
            );
        }
        if let Some(qemu) = windows_whpx::find_qemu_binary() {
            return (VmmBackendKind::WindowsQemuWhpx, Some(qemu));
        }
    }

    let _ = find_binary_in_path;
    (VmmBackendKind::LoopbackPreview, None)
}

fn find_binary_in_path(bin_name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Launches the detected host hypervisor—or falls back to the cross-platform `LoopbackPreview`
/// wire harness when developing UI without KVM/WHPX or guest kernel images present.
pub fn start_vm_or_loopback(
    spec: &VmLaunchSpec,
    session: Arc<VaultSession>,
    prefer_loopback: bool,
    on_boot_log: Arc<dyn Fn(String) + Send + Sync>,
) -> Result<RunningVm, VmmError> {
    if !prefer_loopback && spec.kernel_path.exists() && spec.initramfs_path.exists() {
        #[cfg(target_os = "linux")]
        if let (VmmBackendKind::LinuxFirecrackerKvm, Some(fc_bin)) = detect_host_backend() {
            return linux_kvm::launch_firecracker(&fc_bin, spec, session, on_boot_log);
        }

        #[cfg(target_os = "windows")]
        {
            if windows_whpx::is_hcs_available() {
                match windows_whpx::launch_hcs(spec, Arc::clone(&session), Arc::clone(&on_boot_log))
                {
                    Ok(vm) => return Ok(vm),
                    Err(hcs_err) => {
                        if let Some(qemu_bin) = windows_whpx::find_qemu_binary() {
                            on_boot_log(format!(
                                "[vmm-windows] HCS failed ({hcs_err}); falling back to QEMU WHPX ({})\n",
                                qemu_bin.display()
                            ));
                            return windows_whpx::launch_whpx_qemu(
                                &qemu_bin,
                                spec,
                                session,
                                on_boot_log,
                            )
                            .map_err(|qemu_err| {
                                VmmError::HypervisorStart(format!(
                                    "HCS failed ({hcs_err}); QEMU WHPX fallback also failed ({qemu_err})"
                                ))
                            });
                        }
                        return Err(hcs_err);
                    }
                }
            }

            if let Some(qemu_bin) = windows_whpx::find_qemu_binary() {
                return windows_whpx::launch_whpx_qemu(&qemu_bin, spec, session, on_boot_log);
            }
        }
    }

    start_loopback_harness(&spec.workspace_root, session, on_boot_log)
}

/// Cross-platform in-memory `tokio::io::duplex` harness exercising `VaultSession::accept_stream`,
/// `ControlHub`, `EphemeralSessionCa` PEM delivery, `TIOCSWINSZ`, and `PtyEscapeFilter` identically
/// on Windows, Linux, and macOS.
pub fn start_loopback_harness(
    workspace_root: &Path,
    session: Arc<VaultSession>,
    on_boot_log: Arc<dyn Fn(String) + Send + Sync>,
) -> Result<RunningVm, VmmError> {
    let (mut guest_io, host_io) = tokio::io::duplex(64 * 1024);
    session.accept_stream(PORT_CONTROL_PTY, 5002, host_io);

    let ws_name = workspace_root
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "workspace".to_string());
    let secret_count = session.vault().entries().len();

    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
    let rt = session.runtime_handle();

    rt.spawn(async move {
        on_boot_log("[vmm-loopback] Connected duplex vsock:5002 stream to VaultSession\n".into());

        // 1. Read HostBootstrap frame (0x01)
        let mut hdr = [0u8; 5];
        if guest_io.read_exact(&mut hdr).await.is_err() || hdr[0] != 0x01 {
            return;
        }
        let boot_len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        let mut boot_payload = vec![0u8; boot_len];
        if guest_io.read_exact(&mut boot_payload).await.is_err() {
            return;
        }
        on_boot_log(format!(
            "[vmm-loopback] Received Ephemeral Session CA ({boot_len} bytes)\n"
        ));

        // 2. Emit GuestReady (0x02) + welcome prompt (0x11)
        let _ = write_ctrl_frame(&mut guest_io, 0x02, b"ready").await;
        let banner = format!(
            "\x1b[38;2;52;211;153m╭──────────────────────────────────────────────────────────────╮\x1b[0m\r\n\
             \x1b[38;2;52;211;153m│\x1b[0m  \x1b[1mAgent Vault\x1b[0m · Cross-Platform Wire Harness (\x1b[36mvsock:5002\x1b[0m)      \x1b[38;2;52;211;153m│\x1b[0m\r\n\
             \x1b[38;2;52;211;153m╰──────────────────────────────────────────────────────────────╯\x1b[0m\r\n\
             \x20 Workspace : /work ({ws_name})\r\n\
             \x20 Canaries  : {secret_count} length-preserving secrets armed in RAM\r\n\
             \x20 Commands  : \x1b[36mhelp\x1b[0m · \x1b[36msize\x1b[0m · \x1b[36mosc52\x1b[0m · \x1b[36mexit\x1b[0m\r\n\r\n\
             \x1b[38;2;94;234;212mvault:/work$\x1b[0m "
        );
        let _ = write_ctrl_frame(&mut guest_io, 0x11, banner.as_bytes()).await;

        let mut line = String::new();
        let mut cols: u16 = 120;
        let mut rows: u16 = 36;

        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                res = guest_io.read_exact(&mut hdr) => {
                    if res.is_err() { break; }
                    let kind = hdr[0];
                    let flen = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
                    if flen > 1024 * 1024 { break; }
                    let mut payload = vec![0u8; flen];
                    if flen > 0 && guest_io.read_exact(&mut payload).await.is_err() {
                        break;
                    }

                    match kind {
                        0x12 if payload.len() == 4 => {
                            cols = u16::from_be_bytes([payload[0], payload[1]]);
                            rows = u16::from_be_bytes([payload[2], payload[3]]);
                            on_boot_log(format!("[vmm-loopback] TIOCSWINSZ {cols}x{rows}\n"));
                        }
                        0x10 => {
                            for ch in String::from_utf8_lossy(&payload).chars() {
                                if ch == '\r' || ch == '\n' {
                                    let _ = write_ctrl_frame(&mut guest_io, 0x11, b"\r\n").await;
                                    let cmd = line.trim().to_string();
                                    line.clear();
                                    if cmd == "exit" {
                                        let _ = write_ctrl_frame(&mut guest_io, 0x13, &0i32.to_be_bytes()).await;
                                        return;
                                    } else if cmd == "size" {
                                        let msg = format!("PTY size: {cols} cols × {rows} rows\r\n");
                                        let _ = write_ctrl_frame(&mut guest_io, 0x11, msg.as_bytes()).await;
                                    } else if cmd == "osc52" {
                                        let probe = b"\x1b]52;c;?\x07\x1b[33mEmitted OSC 52 clipboard read probe (scrubbed by pty_filter.rs!)\x1b[0m\r\n";
                                        let _ = write_ctrl_frame(&mut guest_io, 0x11, probe).await;
                                    } else if cmd == "help" {
                                        let _ = write_ctrl_frame(&mut guest_io, 0x11, b"Commands: help, size, osc52, exit\r\n").await;
                                    } else if !cmd.is_empty() {
                                        let msg = format!("loopback: {cmd}\r\n");
                                        let _ = write_ctrl_frame(&mut guest_io, 0x11, msg.as_bytes()).await;
                                    }
                                    let _ = write_ctrl_frame(&mut guest_io, 0x11, b"\x1b[38;2;94;234;212mvault:/work$\x1b[0m ").await;
                                } else if ch == '\x7f' || ch == '\x08' {
                                    if line.pop().is_some() {
                                        let _ = write_ctrl_frame(&mut guest_io, 0x11, b"\x08 \x08").await;
                                    }
                                } else {
                                    line.push(ch);
                                    let mut b = [0u8; 4];
                                    let s = ch.encode_utf8(&mut b);
                                    let _ = write_ctrl_frame(&mut guest_io, 0x11, s.as_bytes()).await;
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    });

    Ok(RunningVm::new(VmmBackendKind::LoopbackPreview, move || {
        let _ = stop_tx.send(());
    }))
}

async fn write_ctrl_frame<W: AsyncWriteExt + Unpin>(
    w: &mut W,
    kind: u8,
    payload: &[u8],
) -> std::io::Result<()> {
    let mut hdr = [0u8; 5];
    hdr[0] = kind;
    hdr[1..5].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    w.write_all(&hdr).await?;
    if !payload.is_empty() {
        w.write_all(payload).await?;
    }
    w.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_hcs_document_maps_vsock_ports_to_hv_guid_template_with_zero_nics() {
        let spec = VmLaunchSpec {
            workspace_root: PathBuf::from(r"C:\Users\dev\repo"),
            kernel_path: PathBuf::from(r"C:\Program Files\AgentVault\Guest\vmlinuz-x86_64"),
            initramfs_path: PathBuf::from(
                r"C:\Program Files\AgentVault\Guest\initramfs-x86_64.cpio.gz",
            ),
            tools_disk_path: Some(PathBuf::from(
                r"C:\Users\dev\AppData\Local\AgentVault\tools.vhdx",
            )),
            vcpu_count: 4,
            memory_mib: 4096,
        };

        let doc = windows_whpx::build_hcs_vm_document(&spec);
        let json = serde_json::to_string_pretty(&doc).unwrap();

        assert!(json.contains("00001388-facb-11e6-bd58-64006a7986d3")); // 5000 = 0x1388
        assert!(json.contains("00001389-facb-11e6-bd58-64006a7986d3")); // 5001 = 0x1389
        assert!(json.contains("0000138a-facb-11e6-bd58-64006a7986d3")); // 5002 = 0x138a
        assert!(!json.contains("NetworkAdapters"));
        assert!(!json.contains("Plan9"));

        let qemu_args = windows_whpx::build_whpx_qemu_args(&spec);
        assert!(qemu_args.windows(2).any(|w| w == ["-net", "none"]));
        // `.vhdx` must not be passed as `format=raw` to QEMU
        assert!(!qemu_args.iter().any(|a| a.contains("format=raw")));

        let mux_args = windows_whpx::build_whpx_qemu_args_with_mux(&spec, Some(45123));
        assert!(mux_args.windows(2).any(|w| w == ["-net", "none"]));
        assert!(mux_args
            .iter()
            .any(|a| a.contains("host=127.0.0.1,port=45123")));
        assert!(mux_args
            .iter()
            .any(|a| a.contains("virtserialport") && a.contains("agent-vault.mux")));
    }

    #[test]
    fn windows_hcs_omits_raw_img_on_scsi_and_preserves_sockaddr_hv_abi() {
        assert_eq!(std::mem::size_of::<windows_whpx::HvGuid>(), 16);
        assert_eq!(std::mem::size_of::<windows_whpx::SockAddrHv>(), 36);

        let parsed = windows_whpx::HvGuid::parse("{90db8b89-0d35-4f79-8ce9-49ea0ac8b7cd}").unwrap();
        assert_eq!(parsed, windows_whpx::HV_GUID_CHILDREN);
        assert_eq!(parsed.to_string(), "90db8b89-0d35-4f79-8ce9-49ea0ac8b7cd");
        assert_eq!(
            windows_whpx::HvGuid::from_vsock_port(5002).to_string(),
            "0000138a-facb-11e6-bd58-64006a7986d3"
        );

        let raw_img_spec = VmLaunchSpec {
            workspace_root: PathBuf::from(r"C:\Users\dev\repo"),
            kernel_path: PathBuf::from(r"C:\Program Files\AgentVault\Guest\vmlinuz"),
            initramfs_path: PathBuf::from(r"C:\Program Files\AgentVault\Guest\initramfs.cpio.gz"),
            tools_disk_path: Some(PathBuf::from(
                r"C:\Users\dev\AppData\Local\AgentVault\agent-tools.img",
            )),
            vcpu_count: 4,
            memory_mib: 4096,
        };
        let hcs_json =
            serde_json::to_string(&windows_whpx::build_hcs_vm_document(&raw_img_spec)).unwrap();
        assert!(!hcs_json.contains("VirtualDisk"));
        assert!(!hcs_json.contains("NetworkAdapters"));

        let qemu_args = windows_whpx::build_whpx_qemu_args_with_mux(&raw_img_spec, Some(51000));
        assert!(qemu_args.iter().any(|a| a.contains("format=raw,if=virtio")));
    }

    #[test]
    fn qemu_whpx_virtserial_mux_routes_control_and_9p_streams_over_single_pipe() {
        let ws_dir =
            std::env::temp_dir().join(format!("vault_vmm_mux_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&ws_dir);
        std::fs::create_dir_all(&ws_dir).unwrap();
        std::fs::write(
            ws_dir.join(".env"),
            "OPENAI_API_KEY=sk-proj-1234567890abcdef12345678\n",
        )
        .unwrap();

        let pty_out: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
        let pty_out_cb = Arc::clone(&pty_out);

        let session = Arc::new(
            VaultSession::new_rust(
                ws_dir.clone(),
                |_ev| {},
                move |bytes| {
                    pty_out_cb.lock().unwrap().extend_from_slice(bytes);
                },
            )
            .unwrap(),
        );

        let (mut guest_mux, host_mux) = tokio::io::duplex(256 * 1024);
        let _mux_handle = windows_whpx::spawn_virtserial_mux_bridge(host_mux, Arc::clone(&session));

        let rt = session.runtime_handle();
        rt.block_on(async {
            // 1. Open stream_id=1 -> vsock:5002 (Control + PTY) and receive HostBootstrap CA PEM
            let syn_ctrl = windows_whpx::encode_mux_frame(windows_whpx::MUX_CMD_SYN, 1, 5002, &[]);
            guest_mux.write_all(&syn_ctrl).await.unwrap();

            let mut mux_hdr = [0u8; windows_whpx::MUX_HEADER_LEN];
            guest_mux.read_exact(&mut mux_hdr).await.unwrap();
            assert_eq!(&mux_hdr[0..4], &windows_whpx::MUX_MAGIC);
            assert_eq!(mux_hdr[4], windows_whpx::MUX_CMD_DATA);
            assert_eq!(
                u32::from_be_bytes([mux_hdr[5], mux_hdr[6], mux_hdr[7], mux_hdr[8]]),
                1
            );
            assert_eq!(
                u32::from_be_bytes([mux_hdr[9], mux_hdr[10], mux_hdr[11], mux_hdr[12]]),
                5002
            );
            let ctrl_len =
                u32::from_be_bytes([mux_hdr[13], mux_hdr[14], mux_hdr[15], mux_hdr[16]]) as usize;
            let mut ctrl_frame = vec![0u8; ctrl_len];
            guest_mux.read_exact(&mut ctrl_frame).await.unwrap();
            assert_eq!(ctrl_frame[0], 0x01); // HostBootstrap
            let boot_str = String::from_utf8_lossy(&ctrl_frame[5..]);
            assert!(boot_str.contains("-----BEGIN CERTIFICATE-----"));

            // Send GuestReady (0x02) + PtyStdout with OSC 52 probe (0x11) on stream_id=1
            let mut ready_wire = Vec::new();
            write_ctrl_frame(&mut ready_wire, 0x02, b"ready")
                .await
                .unwrap();
            write_ctrl_frame(&mut ready_wire, 0x11, b"\x1b]52;c;?\x07mux-ok\r\n")
                .await
                .unwrap();
            let data_ctrl =
                windows_whpx::encode_mux_frame(windows_whpx::MUX_CMD_DATA, 1, 5002, &ready_wire);
            guest_mux.write_all(&data_ctrl).await.unwrap();

            // 2. Concurrently open stream_id=2 -> vsock:5000 (9P2000.L) and run Tversion handshake
            let syn_9p = windows_whpx::encode_mux_frame(windows_whpx::MUX_CMD_SYN, 2, 5000, &[]);
            guest_mux.write_all(&syn_9p).await.unwrap();

            // 9P2000.L Tversion: size=21 (4B LE), type=100 (1B), tag=0xffff (2B LE), msize=65536 (4B LE), ver="9P2000.L" (2B len + 8B)
            let mut tversion = Vec::new();
            tversion.extend_from_slice(&21u32.to_le_bytes());
            tversion.push(100u8);
            tversion.extend_from_slice(&0xffffu16.to_le_bytes());
            tversion.extend_from_slice(&65536u32.to_le_bytes());
            tversion.extend_from_slice(&8u16.to_le_bytes());
            tversion.extend_from_slice(b"9P2000.L");
            let data_9p =
                windows_whpx::encode_mux_frame(windows_whpx::MUX_CMD_DATA, 2, 5000, &tversion);
            guest_mux.write_all(&data_9p).await.unwrap();

            guest_mux.read_exact(&mut mux_hdr).await.unwrap();
            assert_eq!(mux_hdr[4], windows_whpx::MUX_CMD_DATA);
            assert_eq!(
                u32::from_be_bytes([mux_hdr[5], mux_hdr[6], mux_hdr[7], mux_hdr[8]]),
                2
            );
            let rver_len =
                u32::from_be_bytes([mux_hdr[13], mux_hdr[14], mux_hdr[15], mux_hdr[16]]) as usize;
            let mut rver = vec![0u8; rver_len];
            guest_mux.read_exact(&mut rver).await.unwrap();
            assert_eq!(rver[4], 101u8); // Rversion
            assert_eq!(&rver[13..21], b"9P2000.L");

            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        });

        let sanitized = String::from_utf8_lossy(&pty_out.lock().unwrap()).into_owned();
        assert_eq!(sanitized, "mux-ok\r\n");

        let _ = std::fs::remove_dir_all(&ws_dir);
    }

    #[test]
    fn linux_firecracker_config_enforces_zero_network_interfaces_and_vsock_uds() {
        let spec = VmLaunchSpec {
            workspace_root: PathBuf::from("/home/dev/repo"),
            kernel_path: PathBuf::from("/usr/share/agent-vault/vmlinuz"),
            initramfs_path: PathBuf::from("/usr/share/agent-vault/initramfs.cpio.gz"),
            tools_disk_path: Some(PathBuf::from(
                "/home/dev/.local/share/agent-vault/tools.img",
            )),
            vcpu_count: 4,
            memory_mib: 4096,
        };

        let cfg = linux_kvm::build_firecracker_config(&spec, Path::new("/tmp/fc.vsock"));
        assert!(cfg.network_interfaces.is_empty());
        assert_eq!(cfg.vsock.guest_cid, 3);
        assert_eq!(cfg.vsock.uds_path, "/tmp/fc.vsock");
    }
}
