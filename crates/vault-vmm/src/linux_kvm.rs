//! `linux_kvm.rs`: Zero-NIC Firecracker (`/dev/kvm`) microVM backend for Linux hosts.
//!
//! How Firecracker maps guest `AF_VSOCK` to the Linux host:
//! When `vsock` is configured with `{ "guest_cid": 3, "uds_path": "/tmp/.../fc.vsock" }`
//! and the guest (`vault-guestd`) connects to `(HOST_CID = 2, port = P)`, Firecracker connects
//! on the host to Unix domain socket `<uds_path>_<P>` (i.e. `fc.vsock_5000`, `fc.vsock_5001`,
//! `fc.vsock_5002`). Binding those three `UnixListener`s before spawning Firecracker routes
//! every `vsock` channel straight into `VaultSession::accept_stream` with zero root privileges!

use crate::VmLaunchSpec;
use serde::Serialize;
use std::path::Path;

#[cfg(unix)]
use crate::{RunningVm, VmmBackendKind, VmmError};
#[cfg(unix)]
use std::path::PathBuf;
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use vault_core::control::{PORT_CONTROL_PTY, PORT_FS_9P, PORT_PROXY};
#[cfg(unix)]
use vault_core::VaultSession;

#[derive(Debug, Serialize)]
pub struct FirecrackerConfig {
    #[serde(rename = "boot-source")]
    pub boot_source: FcBootSource,
    pub drives: Vec<FcDrive>,
    #[serde(rename = "machine-config")]
    pub machine_config: FcMachineConfig,
    pub vsock: FcVsock,
    #[serde(rename = "network-interfaces")]
    pub network_interfaces: Vec<serde_json::Value>,
}

#[derive(Debug, Serialize)]
pub struct FcBootSource {
    pub kernel_image_path: String,
    pub initrd_path: String,
    pub boot_args: String,
}

#[derive(Debug, Serialize)]
pub struct FcDrive {
    pub drive_id: String,
    pub path_on_host: String,
    pub is_root_device: bool,
    pub is_read_only: bool,
}

#[derive(Debug, Serialize)]
pub struct FcMachineConfig {
    pub vcpu_count: u8,
    pub mem_size_mib: u32,
    pub smt: bool,
}

#[derive(Debug, Serialize)]
pub struct FcVsock {
    pub vsock_id: String,
    pub guest_cid: u32,
    pub uds_path: String,
}

/// Builds a strict zero-NIC Firecracker configuration document.
pub fn build_firecracker_config(spec: &VmLaunchSpec, uds_base_path: &Path) -> FirecrackerConfig {
    let console = if cfg!(target_arch = "aarch64") {
        "ttyAMA0"
    } else {
        "ttyS0"
    };
    let boot_args =
        format!("console={console} quiet reboot=k panic=1 pci=off init=/sbin/vault-guestd");

    let mut drives = Vec::new();
    if let Some(ref tools_img) = spec.tools_disk_path {
        drives.push(FcDrive {
            drive_id: "agent-tools".to_string(),
            path_on_host: tools_img.display().to_string(),
            is_root_device: false,
            is_read_only: false,
        });
    }

    FirecrackerConfig {
        boot_source: FcBootSource {
            kernel_image_path: spec.kernel_path.display().to_string(),
            initrd_path: spec.initramfs_path.display().to_string(),
            boot_args,
        },
        drives,
        machine_config: FcMachineConfig {
            vcpu_count: spec.vcpu_count.clamp(1, 16),
            mem_size_mib: spec.memory_mib.clamp(512, 32768),
            smt: false,
        },
        vsock: FcVsock {
            vsock_id: "vault0".to_string(),
            guest_cid: 3,
            uds_path: uds_base_path.display().to_string(),
        },
        // Core security invariant: zero network interfaces!
        network_interfaces: Vec::new(),
    }
}

/// Binds Firecracker's `<uds_base>_5000`, `<uds_base>_5001`, and `<uds_base>_5002` Unix listeners
/// and forwards accepted streams directly into `VaultSession::accept_stream`.
#[cfg(unix)]
pub fn spawn_firecracker_vsock_listeners(
    uds_base_path: &Path,
    session: Arc<VaultSession>,
) -> Result<Vec<tokio::task::JoinHandle<()>>, VmmError> {
    use tokio::net::UnixListener;

    static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(10_000);
    let rt = session.runtime_handle();
    let _enter = rt.enter();

    let mut handles = Vec::with_capacity(3);
    for port in [PORT_FS_9P, PORT_PROXY, PORT_CONTROL_PTY] {
        let sock_path = PathBuf::from(format!("{}_{}", uds_base_path.display(), port));
        let _ = std::fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path)
            .map_err(|e| VmmError::Io(format!("failed to bind {}: {e}", sock_path.display())))?;

        let sess = Arc::clone(&session);
        let handle = rt.spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let cid = NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed);
                sess.accept_stream(port, cid, stream);
            }
        });
        handles.push(handle);
    }

    Ok(handles)
}

#[cfg(unix)]
pub fn launch_firecracker(
    firecracker_bin: &Path,
    spec: &VmLaunchSpec,
    session: Arc<VaultSession>,
    on_boot_log: Arc<dyn Fn(String) + Send + Sync>,
) -> Result<RunningVm, VmmError> {
    use std::process::Stdio;
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::process::Command;

    let run_dir = std::env::temp_dir().join(format!(
        "agent-vault-fc-{}-{}",
        std::process::id(),
        rand_suffix()
    ));
    std::fs::create_dir_all(&run_dir)
        .map_err(|e| VmmError::Io(format!("failed to create Firecracker runtime dir: {e}")))?;

    let uds_base = run_dir.join("fc.vsock");
    let cfg = build_firecracker_config(spec, &uds_base);
    assert!(cfg.network_interfaces.is_empty());

    let cfg_path = run_dir.join("vm-config.json");
    let cfg_json = serde_json::to_string_pretty(&cfg)
        .map_err(|e| VmmError::Config(format!("failed to serialize Firecracker JSON: {e}")))?;
    std::fs::write(&cfg_path, cfg_json)
        .map_err(|e| VmmError::Io(format!("failed to write {}: {e}", cfg_path.display())))?;

    let listener_tasks = spawn_firecracker_vsock_listeners(&uds_base, Arc::clone(&session))?;

    let rt = session.runtime_handle();
    let _enter = rt.enter();

    let mut child = Command::new(firecracker_bin)
        .arg("--no-api")
        .arg("--config-file")
        .arg(&cfg_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| VmmError::HypervisorStart(format!("failed to spawn firecracker: {e}")))?;

    if let Some(stdout) = child.stdout.take() {
        let log_cb = Arc::clone(&on_boot_log);
        rt.spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                log_cb(format!("{line}\n"));
            }
        });
    }

    let (kill_tx, kill_rx) = tokio::sync::oneshot::channel::<()>();
    let (done_tx, done_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let cleanup_dir = run_dir.clone();
    rt.spawn(async move {
        tokio::select! {
            _ = child.wait() => {}
            _ = kill_rx => {
                // Give Firecracker up to 300ms to finish `RB_POWER_OFF` & flush virtio-blk before SIGKILL
                if tokio::time::timeout(std::time::Duration::from_millis(300), child.wait())
                    .await
                    .is_err()
                {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                }
            }
        }
        for t in listener_tasks {
            t.abort();
        }
        let _ = std::fs::remove_dir_all(&cleanup_dir);
        let _ = done_tx.send(());
    });

    Ok(RunningVm::new(
        VmmBackendKind::LinuxFirecrackerKvm,
        move || {
            let _ = kill_tx.send(());
            let _ = done_rx.recv_timeout(std::time::Duration::from_millis(1500));
        },
    ))
}

#[cfg(unix)]
fn rand_suffix() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(1)
}
