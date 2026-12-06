//! `windows_whpx.rs`: Zero-NIC Windows 11 Host Compute System (HCS) & WHPX hypervisor backend.
//!
//! Supports two hardware-accelerated, strictly zero-NIC Windows 11 execution paths:
//! 1. **Primary — Windows HCS (`computecore.dll`) + `AF_HYPERV` (`HVSocket`):**
//!    Creates and boots a Schema 2.1 `LinuxKernelDirect` utility VM via `HcsCreateComputeSystem` /
//!    `HcsStartComputeSystem` with zero `NetworkAdapters` and zero `Plan9` shares. When the guest
//!    kernel loads `hv_sock.ko` (bundled in our Alpine `linux-virt` initramfs), `connect(AF_VSOCK,
//!    CID=2, port=P)` maps over VMBus to host `AF_HYPERV` service GUID
//!    `{P:08x}-facb-11e6-bd58-64006a7986d3` (`HV_GUID_VSOCK_TEMPLATE`) for ports `5000`, `5001`,
//!    and `5002`.
//! 2. **Fallback — QEMU WHPX (`qemu-system-x86_64.exe -accel whpx -net none`):**
//!    For Windows 11 Home or non-elevated setups without `vmcompute` HCS privileges, spawns a
//!    zero-NIC WHPX microVM bridged to `VaultSession` over a multiplexed `virtio-serial` channel
//!    (`agent-vault.mux`) so ports `5000` (9P2000.L), `5001` (TLS MITM proxy), and `5002`
//!    (Control + PTY) work identically without exposing any virtual NIC (`-net none`).

use crate::{RunningVm, VmLaunchSpec, VmmBackendKind, VmmError};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use vault_core::control::{PORT_CONTROL_PTY, PORT_FS_9P, PORT_PROXY};
use vault_core::VaultSession;

pub const AF_HYPERV: u16 = 34;
pub const HV_PROTOCOL_RAW: i32 = 1;

pub const VIRTSERIAL_MUX_PORT_NAME: &str = "agent-vault.mux";
pub const MUX_MAGIC: [u8; 4] = *b"AVMX";
pub const MUX_HEADER_LEN: usize = 17;
pub const MUX_CMD_SYN: u8 = 0x01;
pub const MUX_CMD_DATA: u8 = 0x02;
pub const MUX_CMD_FIN: u8 = 0x03;
pub const MUX_MAX_CHUNK: usize = 64 * 1024;

/// Win32 `GUID` layout (`16` bytes, 4-byte aligned) matching `SOCKADDR_HV` in `<hvsocket.h>`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HvGuid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

/// `00000000-0000-0000-0000-000000000000` (`HV_GUID_WILDCARD` / `HV_GUID_ZERO`).
pub const HV_GUID_WILDCARD: HvGuid = HvGuid {
    data1: 0,
    data2: 0,
    data3: 0,
    data4: [0; 8],
};

/// `90db8b89-0d35-4f79-8ce9-49ea0ac8b7cd` (`HV_GUID_CHILDREN` — accepts connections from child VMs).
pub const HV_GUID_CHILDREN: HvGuid = HvGuid {
    data1: 0x90db_8b89,
    data2: 0x0d35,
    data3: 0x4f79,
    data4: [0x8c, 0xe9, 0x49, 0xea, 0x0a, 0xc8, 0xb7, 0xcd],
};

impl HvGuid {
    /// Maps a Linux `AF_VSOCK` port onto `HV_GUID_VSOCK_TEMPLATE` (`{port:08x}-facb-11e6-bd58-64006a7986d3`).
    pub const fn from_vsock_port(port: u32) -> Self {
        Self {
            data1: port,
            data2: 0xfacb,
            data3: 0x11e6,
            data4: [0xbd, 0x58, 0x64, 0x00, 0x6a, 0x79, 0x86, 0xd3],
        }
    }

    /// Parses a canonical `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` (or `{...}`) GUID string.
    pub fn parse(input: &str) -> Option<Self> {
        let trimmed = input
            .trim()
            .strip_prefix('{')
            .and_then(|s| s.strip_suffix('}'))
            .unwrap_or_else(|| input.trim());
        let mut parts = trimmed.split('-');
        let p1 = parts.next()?;
        let p2 = parts.next()?;
        let p3 = parts.next()?;
        let p4 = parts.next()?;
        let p5 = parts.next()?;
        if parts.next().is_some()
            || p1.len() != 8
            || p2.len() != 4
            || p3.len() != 4
            || p4.len() != 4
            || p5.len() != 12
        {
            return None;
        }

        let data1 = u32::from_str_radix(p1, 16).ok()?;
        let data2 = u16::from_str_radix(p2, 16).ok()?;
        let data3 = u16::from_str_radix(p3, 16).ok()?;
        let mut data4 = [0u8; 8];
        data4[0] = u8::from_str_radix(&p4[0..2], 16).ok()?;
        data4[1] = u8::from_str_radix(&p4[2..4], 16).ok()?;
        for i in 0..6 {
            data4[2 + i] = u8::from_str_radix(&p5[i * 2..i * 2 + 2], 16).ok()?;
        }

        Some(Self {
            data1,
            data2,
            data3,
            data4,
        })
    }
}

impl std::fmt::Display for HvGuid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            self.data1,
            self.data2,
            self.data3,
            self.data4[0],
            self.data4[1],
            self.data4[2],
            self.data4[3],
            self.data4[4],
            self.data4[5],
            self.data4[6],
            self.data4[7],
        )
    }
}

/// Binary-exact `SOCKADDR_HV` (`36` bytes) from Windows SDK `<hvsocket.h>`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SockAddrHv {
    pub family: u16,
    pub reserved: u16,
    pub vm_id: HvGuid,
    pub service_id: HvGuid,
}

impl SockAddrHv {
    pub const fn new(vm_id: HvGuid, service_id: HvGuid) -> Self {
        Self {
            family: AF_HYPERV,
            reserved: 0,
            vm_id,
            service_id,
        }
    }
}

/// Microsoft's standard `HV_GUID_VSOCK_TEMPLATE` suffix (`-facb-11e6-bd58-64006a7986d3`).
pub fn vsock_port_to_hvsocket_guid(port: u32) -> String {
    HvGuid::from_vsock_port(port).to_string()
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct HcsComputeSystemDocument {
    pub owner: String,
    pub schema_version: HcsVersion,
    pub should_terminate_on_last_handle_closed: bool,
    pub virtual_machine: HcsVirtualMachine,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct HcsVersion {
    pub major: u32,
    pub minor: u32,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct HcsVirtualMachine {
    pub stop_on_reset: bool,
    pub chipsets: HcsChipsets,
    pub compute_topology: HcsTopology,
    pub devices: HcsDevices,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct HcsChipsets {
    pub linux_kernel_direct: HcsLinuxKernelDirect,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct HcsLinuxKernelDirect {
    pub kernel_file_path: String,
    pub init_rd_path: String,
    pub kernel_cmd_line: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct HcsTopology {
    pub memory: HcsMemory,
    pub processor: HcsProcessor,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct HcsMemory {
    pub size_in_megabytes: u32,
    pub allow_overcommit: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct HcsProcessor {
    pub count: u8,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct HcsDevices {
    pub hv_socket: HcsHvSocket,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub scsi: BTreeMap<String, HcsScsiController>,
    // Intentionally NO `NetworkAdapters` and NO `Plan9` host shares!
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct HcsHvSocket {
    pub hv_socket_config: HcsHvSocketConfig,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct HcsHvSocketConfig {
    pub default_bind_security_descriptor: String,
    pub default_connect_security_descriptor: String,
    pub service_table: BTreeMap<String, HcsHvSocketService>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct HcsHvSocketService {
    pub allow_wild_card_binds: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct HcsScsiController {
    pub attachments: BTreeMap<String, HcsScsiAttachment>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct HcsScsiAttachment {
    #[serde(rename = "Type")]
    pub attachment_type: String,
    pub path: String,
}

fn is_vhd_or_vhdx(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|ext| ext.eq_ignore_ascii_case("vhdx") || ext.eq_ignore_ascii_case("vhd"))
        .unwrap_or(false)
}

/// Builds a strict zero-NIC Windows HCS Schema 2.1 lightweight utility VM document
/// exposing only `HVSocket` ports `5000` (9P FS), `5001` (TLS Proxy), and `5002` (Control+PTY).
pub fn build_hcs_vm_document(spec: &VmLaunchSpec) -> HcsComputeSystemDocument {
    let mut service_table = BTreeMap::new();
    for port in [PORT_FS_9P, PORT_PROXY, PORT_CONTROL_PTY] {
        service_table.insert(
            vsock_port_to_hvsocket_guid(port),
            HcsHvSocketService {
                allow_wild_card_binds: true,
            },
        );
    }

    // HCS SCSI `VirtualDisk` strictly requires a VHD/VHDX container (attaching a raw `.img`
    // sparse disk fails with `0xc03a001a` `ERROR_VHD_INVALID_TYPE`).
    let mut scsi = BTreeMap::new();
    if let Some(ref tools_disk) = spec.tools_disk_path {
        if is_vhd_or_vhdx(tools_disk) {
            let mut attachments = BTreeMap::new();
            attachments.insert(
                "0".to_string(),
                HcsScsiAttachment {
                    attachment_type: "VirtualDisk".to_string(),
                    path: tools_disk.display().to_string(),
                },
            );
            scsi.insert("0".to_string(), HcsScsiController { attachments });
        }
    }

    let console = if cfg!(target_arch = "aarch64") {
        "ttyAMA0"
    } else {
        "ttyS0"
    };

    // SDDL granting SYSTEM, Built-in Administrators, and current Interactive User access to HVSocket services
    let current_user_sddl = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;IU)".to_string();

    HcsComputeSystemDocument {
        owner: "AgentVault".to_string(),
        schema_version: HcsVersion { major: 2, minor: 1 },
        should_terminate_on_last_handle_closed: true,
        virtual_machine: HcsVirtualMachine {
            stop_on_reset: true,
            chipsets: HcsChipsets {
                linux_kernel_direct: HcsLinuxKernelDirect {
                    kernel_file_path: spec.kernel_path.display().to_string(),
                    init_rd_path: spec.initramfs_path.display().to_string(),
                    kernel_cmd_line: format!(
                        "console={console} quiet panic=-1 init=/sbin/vault-guestd"
                    ),
                },
            },
            compute_topology: HcsTopology {
                memory: HcsMemory {
                    size_in_megabytes: spec.memory_mib.clamp(512, 32768),
                    allow_overcommit: true,
                },
                processor: HcsProcessor {
                    count: spec.vcpu_count.clamp(1, 16),
                },
            },
            devices: HcsDevices {
                hv_socket: HcsHvSocket {
                    hv_socket_config: HcsHvSocketConfig {
                        default_bind_security_descriptor: current_user_sddl.clone(),
                        default_connect_security_descriptor: current_user_sddl,
                        service_table,
                    },
                },
                scsi,
            },
        },
    }
}

/// Locates `qemu-system-x86_64.exe` (or `qemu-system-aarch64.exe` on ARM64 Windows) in `PATH`
/// or standard Windows QEMU installation directories.
pub fn find_qemu_binary() -> Option<PathBuf> {
    let bin_name = if cfg!(target_arch = "aarch64") {
        if cfg!(windows) {
            "qemu-system-aarch64.exe"
        } else {
            "qemu-system-aarch64"
        }
    } else if cfg!(windows) {
        "qemu-system-x86_64.exe"
    } else {
        "qemu-system-x86_64"
    };

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(bin_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        for base in [r"C:\Program Files\qemu", r"C:\Program Files (x86)\qemu"] {
            let candidate = Path::new(base).join(bin_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    None
}

/// Builds a zero-NIC `qemu-system-x86_64 -accel whpx -net none` command-line fallback for
/// Windows 11 systems running without Hyper-V HCS service privileges.
pub fn build_whpx_qemu_args(spec: &VmLaunchSpec) -> Vec<String> {
    build_whpx_qemu_args_with_mux(spec, None)
}

/// Builds a zero-NIC QEMU WHPX invocation optionally wired to a host loopback `virtio-serial`
/// multiplexed channel (`agent-vault.mux`) carrying ports `5000`, `5001`, and `5002`.
pub fn build_whpx_qemu_args_with_mux(
    spec: &VmLaunchSpec,
    mux_tcp_port: Option<u16>,
) -> Vec<String> {
    let (machine, console) = if cfg!(target_arch = "aarch64") {
        ("virt,accel=whpx", "ttyAMA0")
    } else {
        ("q35,accel=whpx", "ttyS0")
    };

    let mut args = vec![
        "-accel".to_string(),
        "whpx".to_string(),
        "-machine".to_string(),
        machine.to_string(),
        "-smp".to_string(),
        spec.vcpu_count.clamp(1, 16).to_string(),
        "-m".to_string(),
        format!("{}M", spec.memory_mib.clamp(512, 32768)),
        "-net".to_string(),
        "none".to_string(), // Strictly zero network interfaces!
        "-nographic".to_string(),
        "-nodefaults".to_string(),
        "-serial".to_string(),
        "stdio".to_string(),
        "-device".to_string(),
        "virtio-rng-pci".to_string(),
        "-kernel".to_string(),
        spec.kernel_path.display().to_string(),
        "-initrd".to_string(),
        spec.initramfs_path.display().to_string(),
        "-append".to_string(),
        format!("console={console} quiet panic=-1 init=/sbin/vault-guestd"),
    ];

    if let Some(port) = mux_tcp_port {
        args.extend([
            "-chardev".to_string(),
            format!("socket,id=avmux0,host=127.0.0.1,port={port},server=off"),
            "-device".to_string(),
            "virtio-serial-pci,id=avserial0".to_string(),
            "-device".to_string(),
            format!(
                "virtserialport,bus=avserial0.0,chardev=avmux0,name={VIRTSERIAL_MUX_PORT_NAME}"
            ),
        ]);
    }

    if let Some(ref disk) = spec.tools_disk_path {
        if !is_vhd_or_vhdx(disk) {
            args.push("-drive".to_string());
            args.push(format!("file={},format=raw,if=virtio", disk.display()));
        }
    }

    args
}

/// Encodes a 17-byte `AVMX` multiplexed `virtio-serial` frame header + payload.
pub fn encode_mux_frame(cmd: u8, stream_id: u32, port: u32, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(MUX_HEADER_LEN + payload.len());
    frame.extend_from_slice(&MUX_MAGIC);
    frame.push(cmd);
    frame.extend_from_slice(&stream_id.to_be_bytes());
    frame.extend_from_slice(&port.to_be_bytes());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// Demultiplexes a single bidirectional `virtio-serial` stream (`agent-vault.mux`) into
/// independent virtual `vsock` connections routed to `VaultSession::accept_stream` (`5000`, `5001`, `5002`).
pub fn spawn_virtserial_mux_bridge<S>(
    mux_stream: S,
    session: Arc<VaultSession>,
) -> tokio::task::JoinHandle<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let rt = session.runtime_handle();
    let rt_inner = rt.clone();

    rt.spawn(async move {
        let (mut mux_reader, mut mux_writer) = tokio::io::split(mux_stream);
        let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);

        let writer_task = rt_inner.spawn(async move {
            while let Some(frame) = out_rx.recv().await {
                if mux_writer.write_all(&frame).await.is_err() {
                    break;
                }
                if mux_writer.flush().await.is_err() {
                    break;
                }
            }
            let _ = mux_writer.shutdown().await;
        });

        let mut streams: HashMap<u32, tokio::sync::mpsc::Sender<Vec<u8>>> = HashMap::new();
        let mut hdr = [0u8; MUX_HEADER_LEN];

        while mux_reader.read_exact(&mut hdr).await.is_ok() {
            if hdr[0..4] != MUX_MAGIC {
                break;
            }
            let cmd = hdr[4];
            let stream_id = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]);
            let port = u32::from_be_bytes([hdr[9], hdr[10], hdr[11], hdr[12]]);
            let len = u32::from_be_bytes([hdr[13], hdr[14], hdr[15], hdr[16]]) as usize;
            if len > MUX_MAX_CHUNK {
                break;
            }

            let mut payload = vec![0u8; len];
            if len > 0 && mux_reader.read_exact(&mut payload).await.is_err() {
                break;
            }

            match cmd {
                MUX_CMD_SYN => {
                    if !matches!(port, PORT_FS_9P | PORT_PROXY | PORT_CONTROL_PTY) {
                        let _ = out_tx
                            .send(encode_mux_frame(MUX_CMD_FIN, stream_id, port, &[]))
                            .await;
                        continue;
                    }

                    let (host_stream, bridge_stream) = tokio::io::duplex(256 * 1024);
                    session.accept_stream(port, u64::from(stream_id), host_stream);

                    let (mut bridge_read, mut bridge_write) = tokio::io::split(bridge_stream);
                    let (in_tx, mut in_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(128);
                    streams.insert(stream_id, in_tx);

                    rt_inner.spawn(async move {
                        while let Some(chunk) = in_rx.recv().await {
                            if bridge_write.write_all(&chunk).await.is_err() {
                                break;
                            }
                        }
                        let _ = bridge_write.shutdown().await;
                    });

                    let out_tx_stream = out_tx.clone();
                    rt_inner.spawn(async move {
                        let mut buf = vec![0u8; MUX_MAX_CHUNK];
                        loop {
                            match bridge_read.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    let frame =
                                        encode_mux_frame(MUX_CMD_DATA, stream_id, port, &buf[..n]);
                                    if out_tx_stream.send(frame).await.is_err() {
                                        return;
                                    }
                                }
                            }
                        }
                        let _ = out_tx_stream
                            .send(encode_mux_frame(MUX_CMD_FIN, stream_id, port, &[]))
                            .await;
                    });
                }
                MUX_CMD_DATA => {
                    let mut closed = false;
                    if let Some(tx) = streams.get(&stream_id) {
                        if tx.send(payload).await.is_err() {
                            closed = true;
                        }
                    } else {
                        closed = true;
                    }
                    if closed {
                        streams.remove(&stream_id);
                        let _ = out_tx
                            .send(encode_mux_frame(MUX_CMD_FIN, stream_id, port, &[]))
                            .await;
                    }
                }
                MUX_CMD_FIN => {
                    streams.remove(&stream_id);
                }
                _ => {}
            }
        }

        streams.clear();
        drop(out_tx);
        writer_task.abort();
    })
}

/// Spawns a zero-NIC `qemu-system-x86_64 -accel whpx -net none` microVM and wires its
/// `virtio-serial` (`agent-vault.mux`) channel into `VaultSession::accept_stream`.
pub fn launch_whpx_qemu(
    qemu_bin: &Path,
    spec: &VmLaunchSpec,
    session: Arc<VaultSession>,
    on_boot_log: Arc<dyn Fn(String) + Send + Sync>,
) -> Result<RunningVm, VmmError> {
    use std::process::Stdio;
    use std::sync::Mutex;
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::process::Command;

    let rt = session.runtime_handle();
    let _enter = rt.enter();

    let std_listener = std::net::TcpListener::bind("127.0.0.1:0")
        .map_err(|e| VmmError::Io(format!("failed to bind loopback QEMU mux socket: {e}")))?;
    std_listener
        .set_nonblocking(true)
        .map_err(|e| VmmError::Io(format!("failed to configure nonblocking mux listener: {e}")))?;
    let mux_port = std_listener
        .local_addr()
        .map_err(|e| VmmError::Io(format!("failed to query mux listener port: {e}")))?
        .port();
    let listener = tokio::net::TcpListener::from_std(std_listener)
        .map_err(|e| VmmError::Io(format!("failed to register QEMU mux listener: {e}")))?;

    let args = build_whpx_qemu_args_with_mux(spec, Some(mux_port));
    on_boot_log(format!(
        "[vmm-whpx] Spawning {} (zero-NIC WHPX, mux 127.0.0.1:{mux_port})\n",
        qemu_bin.display()
    ));

    let mut cmd = Command::new(qemu_bin);
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    #[cfg(target_os = "windows")]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd.spawn().map_err(|e| {
        VmmError::HypervisorStart(format!("failed to spawn {}: {e}", qemu_bin.display()))
    })?;

    if let Some(stdout) = child.stdout.take() {
        let log_cb = Arc::clone(&on_boot_log);
        rt.spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                log_cb(format!("{line}\n"));
            }
        });
    }

    let recent_stderr: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    if let Some(stderr) = child.stderr.take() {
        let log_cb = Arc::clone(&on_boot_log);
        let err_buf = Arc::clone(&recent_stderr);
        rt.spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if let Ok(mut guard) = err_buf.lock() {
                    if guard.len() < 16 {
                        guard.push(line.clone());
                    }
                }
                log_cb(format!("[qemu] {line}\n"));
            }
        });
    }

    // Wait up to 8s for QEMU to connect its `-chardev socket` on startup—or surface an immediate
    // error if QEMU exits early (e.g., Windows Hypervisor Platform optional feature not enabled).
    let handshake = rt.block_on(async {
        tokio::select! {
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _)) => {
                        let _ = stream.set_nodelay(true);
                        Ok(stream)
                    }
                    Err(e) => Err(format!("QEMU mux accept failed: {e}")),
                }
            }
            status_res = child.wait() => {
                let code_desc = match status_res {
                    Ok(st) => format!("status {st}"),
                    Err(e) => format!("wait error {e}"),
                };
                tokio::time::sleep(Duration::from_millis(30)).await;
                let detail = recent_stderr
                    .lock()
                    .ok()
                    .map(|lines| lines.join(" | "))
                    .unwrap_or_default();
                if detail.is_empty() {
                    Err(format!("QEMU WHPX exited before connecting ({code_desc})"))
                } else {
                    Err(format!("QEMU WHPX exited ({code_desc}): {detail}"))
                }
            }
            _ = tokio::time::sleep(Duration::from_secs(8)) => {
                let _ = child.kill().await;
                Err("timed out waiting for QEMU WHPX chardev connection".to_string())
            }
        }
    });

    let mux_stream = match handshake {
        Ok(s) => s,
        Err(msg) => return Err(VmmError::HypervisorStart(msg)),
    };

    drop(listener);
    let mux_task = spawn_virtserial_mux_bridge(mux_stream, Arc::clone(&session));

    let (kill_tx, kill_rx) = tokio::sync::oneshot::channel::<()>();
    let (done_tx, done_rx) = std::sync::mpsc::sync_channel::<()>(1);
    rt.spawn(async move {
        tokio::select! {
            _ = child.wait() => {}
            _ = kill_rx => {
                if tokio::time::timeout(Duration::from_millis(300), child.wait())
                    .await
                    .is_err()
                {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                }
            }
        }
        mux_task.abort();
        let _ = done_tx.send(());
    });

    Ok(RunningVm::new(VmmBackendKind::WindowsQemuWhpx, move || {
        let _ = kill_tx.send(());
        let _ = done_rx.recv_timeout(Duration::from_millis(1500));
    }))
}

#[cfg(not(target_os = "windows"))]
pub fn is_hcs_available() -> bool {
    false
}

#[cfg(not(target_os = "windows"))]
pub fn launch_hcs(
    _spec: &VmLaunchSpec,
    _session: Arc<VaultSession>,
    _on_boot_log: Arc<dyn Fn(String) + Send + Sync>,
) -> Result<RunningVm, VmmError> {
    Err(VmmError::UnsupportedPlatform(
        "Windows HCS is only available on Windows hosts".to_string(),
    ))
}

// =========================================================================
// Native Windows 11 HCS (`computecore.dll`) + `AF_HYPERV` (`HVSocket`) FFI
// =========================================================================

#[cfg(target_os = "windows")]
mod win_hcs_native {
    use super::*;
    use serde::Deserialize;
    use std::ffi::{c_void, OsStr};

    #[derive(Debug, Default, Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct HcsSystemPropertiesDoc {
        pub runtime_id: Option<String>,
    }
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::OnceLock;

    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
    const HCS_WAIT_TIMEOUT_MS: u32 = 30_000;

    type RawWinSocket = usize;
    const INVALID_SOCKET: RawWinSocket = !0usize;
    const SOCKET_ERROR: i32 = -1;
    const SOCK_STREAM: i32 = 1;
    const SD_SEND: i32 = 1;
    const SD_BOTH: i32 = 2;

    type HcsSystem = *mut c_void;
    type HcsOperation = *mut c_void;
    type HcsCallback =
        Option<unsafe extern "system" fn(operation: HcsOperation, context: *const c_void)>;

    type FnHcsCreateOperation =
        unsafe extern "system" fn(context: *const c_void, callback: HcsCallback) -> HcsOperation;
    type FnHcsCloseOperation = unsafe extern "system" fn(operation: HcsOperation);
    type FnHcsWaitForOperationResult = unsafe extern "system" fn(
        operation: HcsOperation,
        timeout_ms: u32,
        result_document: *mut *mut u16,
    ) -> i32;
    type FnHcsCreateComputeSystem = unsafe extern "system" fn(
        id: *const u16,
        configuration: *const u16,
        operation: HcsOperation,
        security_descriptor: *const c_void,
        compute_system: *mut HcsSystem,
    ) -> i32;
    type FnHcsStartComputeSystem = unsafe extern "system" fn(
        compute_system: HcsSystem,
        operation: HcsOperation,
        options: *const u16,
    ) -> i32;
    type FnHcsTerminateComputeSystem = unsafe extern "system" fn(
        compute_system: HcsSystem,
        operation: HcsOperation,
        options: *const u16,
    ) -> i32;
    type FnHcsCloseComputeSystem = unsafe extern "system" fn(compute_system: HcsSystem);
    type FnHcsGetComputeSystemProperties = unsafe extern "system" fn(
        compute_system: HcsSystem,
        operation: HcsOperation,
        property_query: *const u16,
    ) -> i32;

    #[repr(C)]
    struct WsaData {
        w_version: u16,
        w_high_version: u16,
        #[cfg(target_pointer_width = "64")]
        i_max_sockets: u16,
        #[cfg(target_pointer_width = "64")]
        i_max_udp_dg: u16,
        #[cfg(target_pointer_width = "64")]
        lp_vendor_info: *mut u8,
        sz_description: [u8; 257],
        sz_system_status: [u8; 129],
        #[cfg(target_pointer_width = "32")]
        i_max_sockets: u16,
        #[cfg(target_pointer_width = "32")]
        i_max_udp_dg: u16,
        #[cfg(target_pointer_width = "32")]
        lp_vendor_info: *mut u8,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryExW(lp_lib_file_name: *const u16, h_file: isize, dw_flags: u32) -> isize;
        fn GetProcAddress(h_module: isize, lp_proc_name: *const u8) -> *const c_void;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAStartup(w_version_requested: u16, lp_wsa_data: *mut WsaData) -> i32;
        fn WSAGetLastError() -> i32;
        fn socket(af: i32, kind: i32, protocol: i32) -> RawWinSocket;
        fn bind(s: RawWinSocket, name: *const SockAddrHv, namelen: i32) -> i32;
        fn listen(s: RawWinSocket, backlog: i32) -> i32;
        fn accept(s: RawWinSocket, addr: *mut SockAddrHv, addrlen: *mut i32) -> RawWinSocket;
        fn recv(s: RawWinSocket, buf: *mut u8, len: i32, flags: i32) -> i32;
        fn send(s: RawWinSocket, buf: *const u8, len: i32, flags: i32) -> i32;
        fn shutdown(s: RawWinSocket, how: i32) -> i32;
        fn closesocket(s: RawWinSocket) -> i32;
    }

    struct HcsApi {
        create_operation: FnHcsCreateOperation,
        close_operation: FnHcsCloseOperation,
        wait_for_operation_result: FnHcsWaitForOperationResult,
        create_compute_system: FnHcsCreateComputeSystem,
        start_compute_system: FnHcsStartComputeSystem,
        terminate_compute_system: FnHcsTerminateComputeSystem,
        close_compute_system: FnHcsCloseComputeSystem,
        get_compute_system_properties: FnHcsGetComputeSystemProperties,
    }

    // SAFETY: Function pointers inside `HcsApi` point into `computecore.dll` loaded permanently
    // for the lifetime of the process via `OnceLock`.
    unsafe impl Send for HcsApi {}
    unsafe impl Sync for HcsApi {}

    fn to_wide_nul(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    unsafe fn take_hcs_pwstr(ptr_w: *mut u16) -> Option<String> {
        if ptr_w.is_null() {
            return None;
        }
        let mut len = 0usize;
        while *ptr_w.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr_w, len);
        let text = String::from_utf16_lossy(slice);
        let _ = LocalFree(ptr_w as *mut c_void);
        if text.trim().is_empty() {
            None
        } else {
            Some(text)
        }
    }

    unsafe fn load_proc<T: Copy>(module: isize, symbol_nul: &[u8]) -> Result<T, String> {
        let addr = GetProcAddress(module, symbol_nul.as_ptr());
        if addr.is_null() {
            let name = std::str::from_utf8(&symbol_nul[..symbol_nul.len().saturating_sub(1)])
                .unwrap_or("unknown");
            return Err(format!("missing export {name} in computecore.dll"));
        }
        Ok(std::mem::transmute_copy(&addr))
    }

    fn hcs_api() -> Result<&'static HcsApi, String> {
        static API: OnceLock<Result<HcsApi, String>> = OnceLock::new();
        API.get_or_init(|| unsafe {
            let dll_w = to_wide_nul("computecore.dll");
            let module = LoadLibraryExW(dll_w.as_ptr(), 0, LOAD_LIBRARY_SEARCH_SYSTEM32);
            if module == 0 {
                return Err("computecore.dll is unavailable on this Windows installation".into());
            }

            Ok(HcsApi {
                create_operation: load_proc(module, b"HcsCreateOperation\0")?,
                close_operation: load_proc(module, b"HcsCloseOperation\0")?,
                wait_for_operation_result: load_proc(module, b"HcsWaitForOperationResult\0")?,
                create_compute_system: load_proc(module, b"HcsCreateComputeSystem\0")?,
                start_compute_system: load_proc(module, b"HcsStartComputeSystem\0")?,
                terminate_compute_system: load_proc(module, b"HcsTerminateComputeSystem\0")?,
                close_compute_system: load_proc(module, b"HcsCloseComputeSystem\0")?,
                get_compute_system_properties: load_proc(
                    module,
                    b"HcsGetComputeSystemProperties\0",
                )?,
            })
        })
        .as_ref()
        .map_err(Clone::clone)
    }

    fn ensure_winsock() -> Result<(), String> {
        static WSA: OnceLock<Result<(), String>> = OnceLock::new();
        WSA.get_or_init(|| unsafe {
            let mut data: WsaData = std::mem::zeroed();
            let rc = WSAStartup(0x0202, &mut data);
            if rc != 0 {
                Err(format!("WSAStartup failed with code {rc}"))
            } else {
                Ok(())
            }
        })
        .clone()
    }

    struct OwnedHvSocket {
        raw: AtomicUsize,
    }

    impl OwnedHvSocket {
        fn new(sock: RawWinSocket) -> Self {
            Self {
                raw: AtomicUsize::new(sock),
            }
        }

        fn get(&self) -> RawWinSocket {
            self.raw.load(Ordering::Acquire)
        }

        fn shutdown_send(&self) {
            let s = self.get();
            if s != INVALID_SOCKET {
                unsafe {
                    let _ = shutdown(s, SD_SEND);
                }
            }
        }

        fn close(&self) {
            let s = self.raw.swap(INVALID_SOCKET, Ordering::AcqRel);
            if s != INVALID_SOCKET {
                unsafe {
                    let _ = shutdown(s, SD_BOTH);
                    let _ = closesocket(s);
                }
            }
        }
    }

    impl Drop for OwnedHvSocket {
        fn drop(&mut self) {
            self.close();
        }
    }

    struct HcsOperationGuard {
        api: &'static HcsApi,
        op: HcsOperation,
    }

    impl HcsOperationGuard {
        fn new(api: &'static HcsApi) -> Result<Self, String> {
            let op = unsafe { (api.create_operation)(ptr::null(), None) };
            if op.is_null() {
                return Err("HcsCreateOperation returned null".to_string());
            }
            Ok(Self { api, op })
        }

        fn wait(&self, step_name: &str, init_hr: i32) -> Result<Option<String>, String> {
            if init_hr < 0 {
                return Err(format!(
                    "{step_name} failed immediately with HRESULT 0x{:08x}",
                    init_hr as u32
                ));
            }
            let mut result_doc: *mut u16 = ptr::null_mut();
            let wait_hr = unsafe {
                (self.api.wait_for_operation_result)(self.op, HCS_WAIT_TIMEOUT_MS, &mut result_doc)
            };
            let doc_str = unsafe { take_hcs_pwstr(result_doc) };
            if wait_hr < 0 {
                return match doc_str {
                    Some(detail) => Err(format!(
                        "{step_name} failed (HRESULT 0x{:08x}): {detail}",
                        wait_hr as u32
                    )),
                    None => Err(format!(
                        "{step_name} failed (HRESULT 0x{:08x})",
                        wait_hr as u32
                    )),
                };
            }
            Ok(doc_str)
        }
    }

    impl Drop for HcsOperationGuard {
        fn drop(&mut self) {
            if !self.op.is_null() {
                unsafe { (self.api.close_operation)(self.op) };
            }
        }
    }

    struct HcsSystemHandle {
        api: &'static HcsApi,
        system: AtomicUsize,
    }

    impl HcsSystemHandle {
        fn new(api: &'static HcsApi, system: HcsSystem) -> Self {
            Self {
                api,
                system: AtomicUsize::new(system as usize),
            }
        }

        fn as_ptr(&self) -> HcsSystem {
            self.system.load(Ordering::Acquire) as HcsSystem
        }

        fn query_runtime_id(&self) -> Option<HvGuid> {
            let sys = self.as_ptr();
            if sys.is_null() {
                return None;
            }
            let op = HcsOperationGuard::new(self.api).ok()?;
            let hr = unsafe { (self.api.get_compute_system_properties)(sys, op.op, ptr::null()) };
            let doc = op.wait("HcsGetComputeSystemProperties", hr).ok()??;
            let parsed: HcsSystemPropertiesDoc = serde_json::from_str(&doc).ok()?;
            HvGuid::parse(parsed.runtime_id.as_deref()?)
        }

        fn terminate_and_close(&self) {
            let raw = self.system.swap(0, Ordering::AcqRel) as HcsSystem;
            if raw.is_null() {
                return;
            }
            if let Ok(op) = HcsOperationGuard::new(self.api) {
                let hr = unsafe { (self.api.terminate_compute_system)(raw, op.op, ptr::null()) };
                let _ = op.wait("HcsTerminateComputeSystem", hr);
            }
            unsafe { (self.api.close_compute_system)(raw) };
        }
    }

    impl Drop for HcsSystemHandle {
        fn drop(&mut self) {
            self.terminate_and_close();
        }
    }

    fn bind_af_hyperv_listener(
        port: u32,
        runtime_vm_id: Option<HvGuid>,
    ) -> Result<(Arc<OwnedHvSocket>, HvGuid), String> {
        ensure_winsock()?;

        let service_id = HvGuid::from_vsock_port(port);
        let mut candidates = Vec::with_capacity(3);
        if let Some(vm_guid) = runtime_vm_id {
            candidates.push(vm_guid);
        }
        candidates.push(HV_GUID_CHILDREN);
        candidates.push(HV_GUID_WILDCARD);

        let mut last_wsa_err = 0i32;
        for vm_id in candidates {
            let raw = unsafe { socket(i32::from(AF_HYPERV), SOCK_STREAM, HV_PROTOCOL_RAW) };
            if raw == INVALID_SOCKET {
                let code = unsafe { WSAGetLastError() };
                return Err(format!(
                    "socket(AF_HYPERV) failed for vsock:{port} (WSA error {code})"
                ));
            }
            let sock = Arc::new(OwnedHvSocket::new(raw));
            let addr = SockAddrHv::new(vm_id, service_id);
            let bind_rc = unsafe {
                bind(
                    sock.get(),
                    &addr as *const SockAddrHv,
                    std::mem::size_of::<SockAddrHv>() as i32,
                )
            };
            if bind_rc == SOCKET_ERROR {
                last_wsa_err = unsafe { WSAGetLastError() };
                continue;
            }
            let listen_rc = unsafe { listen(sock.get(), 16) };
            if listen_rc == SOCKET_ERROR {
                last_wsa_err = unsafe { WSAGetLastError() };
                continue;
            }
            return Ok((sock, vm_id));
        }

        Err(format!(
            "bind/listen(AF_HYPERV) failed for vsock:{port} ({service_id}, WSA error {last_wsa_err})"
        ))
    }

    fn spawn_af_hyperv_accept_loop(
        port: u32,
        listener: Arc<OwnedHvSocket>,
        session: Arc<VaultSession>,
    ) {
        static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(50_000);
        let rt = session.runtime_handle();

        std::thread::Builder::new()
            .name(format!("av-hvsock-{port}"))
            .spawn(move || loop {
                let s = listener.get();
                if s == INVALID_SOCKET {
                    break;
                }
                let mut peer = SockAddrHv::new(HV_GUID_WILDCARD, HV_GUID_WILDCARD);
                let mut peer_len = std::mem::size_of::<SockAddrHv>() as i32;
                let client_raw = unsafe { accept(s, &mut peer, &mut peer_len) };
                if client_raw == INVALID_SOCKET {
                    if listener.get() == INVALID_SOCKET {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                    continue;
                }

                let client_sock = Arc::new(OwnedHvSocket::new(client_raw));
                let conn_id = NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed);
                bridge_hvsocket_client(port, conn_id, client_sock, &session, &rt);
            })
            .ok();
    }

    fn bridge_hvsocket_client(
        port: u32,
        conn_id: u64,
        client_sock: Arc<OwnedHvSocket>,
        session: &Arc<VaultSession>,
        rt: &tokio::runtime::Handle,
    ) {
        let (host_stream, bridge_stream) = tokio::io::duplex(256 * 1024);
        session.accept_stream(port, conn_id, host_stream);

        let (mut bridge_read, mut bridge_write) = tokio::io::split(bridge_stream);
        let (in_tx, mut in_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(128);

        // Pump `AF_HYPERV` recv() -> Tokio duplex stream
        let sock_recv = Arc::clone(&client_sock);
        let _ = std::thread::Builder::new()
            .name(format!("av-hv-rx-{port}-{conn_id}"))
            .spawn(move || {
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    let s = sock_recv.get();
                    if s == INVALID_SOCKET {
                        break;
                    }
                    let n = unsafe { recv(s, buf.as_mut_ptr(), buf.len() as i32, 0) };
                    if n <= 0 {
                        break;
                    }
                    if in_tx.blocking_send(buf[..n as usize].to_vec()).is_err() {
                        sock_recv.close();
                        return;
                    }
                }
                drop(in_tx);
            });

        let sock_close_on_rx_end = Arc::clone(&client_sock);
        rt.spawn(async move {
            while let Some(chunk) = in_rx.recv().await {
                if bridge_write.write_all(&chunk).await.is_err() {
                    sock_close_on_rx_end.close();
                    return;
                }
            }
            let _ = bridge_write.shutdown().await;
        });

        // Pump Tokio duplex stream -> `AF_HYPERV` send()
        let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(128);
        let sock_send = Arc::clone(&client_sock);
        let _ = std::thread::Builder::new()
            .name(format!("av-hv-tx-{port}-{conn_id}"))
            .spawn(move || {
                while let Some(chunk) = out_rx.blocking_recv() {
                    let mut sent = 0usize;
                    while sent < chunk.len() {
                        let s = sock_send.get();
                        if s == INVALID_SOCKET {
                            return;
                        }
                        let rem = &chunk[sent..];
                        let rc = unsafe { send(s, rem.as_ptr(), rem.len() as i32, 0) };
                        if rc <= 0 {
                            sock_send.close();
                            return;
                        }
                        sent += rc as usize;
                    }
                }
                sock_send.shutdown_send();
            });

        rt.spawn(async move {
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                match bridge_read.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if out_tx.send(buf[..n].to_vec()).await.is_err() {
                            break;
                        }
                    }
                }
            }
            drop(out_tx);
        });
    }

    pub fn is_hcs_available() -> bool {
        Path::new(r"C:\Windows\System32\computecore.dll").exists() && hcs_api().is_ok()
    }

    pub fn launch_hcs(
        spec: &VmLaunchSpec,
        session: Arc<VaultSession>,
        on_boot_log: Arc<dyn Fn(String) + Send + Sync>,
    ) -> Result<RunningVm, VmmError> {
        let api = hcs_api().map_err(VmmError::UnsupportedPlatform)?;

        let doc = build_hcs_vm_document(spec);
        let cfg_json = serde_json::to_string(&doc)
            .map_err(|e| VmmError::Config(format!("failed to serialize HCS VM document: {e}")))?;

        let vm_id = format!(
            "agent-vault-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(1)
        );
        let id_w = to_wide_nul(&vm_id);
        let cfg_w = to_wide_nul(&cfg_json);

        on_boot_log(format!(
            "[vmm-hcs] Calling HcsCreateComputeSystem ({vm_id}, zero-NIC Schema 2.1)\n"
        ));

        // 1. Create the paused HCS lightweight utility VM
        let create_op = HcsOperationGuard::new(api).map_err(VmmError::HypervisorStart)?;
        let mut raw_system: HcsSystem = ptr::null_mut();
        let create_hr = unsafe {
            (api.create_compute_system)(
                id_w.as_ptr(),
                cfg_w.as_ptr(),
                create_op.op,
                ptr::null(),
                &mut raw_system,
            )
        };
        let sys_handle = Arc::new(HcsSystemHandle::new(api, raw_system));
        if let Err(err) = create_op.wait("HcsCreateComputeSystem", create_hr) {
            return Err(VmmError::HypervisorStart(err));
        }
        if sys_handle.as_ptr().is_null() {
            return Err(VmmError::HypervisorStart(
                "HcsCreateComputeSystem succeeded but returned a null HCS_SYSTEM handle"
                    .to_string(),
            ));
        }

        // 2. Bind `AF_HYPERV` listeners for ports 5000, 5001, and 5002 BEFORE starting the guest
        //    so early `vault-guestd` vsock connects never race host listener registration.
        let runtime_guid = sys_handle.query_runtime_id();
        let mut listeners = Vec::with_capacity(3);
        for port in [PORT_FS_9P, PORT_PROXY, PORT_CONTROL_PTY] {
            let (sock, bound_vm_guid) =
                bind_af_hyperv_listener(port, runtime_guid).map_err(VmmError::HypervisorStart)?;
            on_boot_log(format!(
                "[vmm-hcs] Bound AF_HYPERV vsock:{port} (VmId={bound_vm_guid})\n"
            ));
            spawn_af_hyperv_accept_loop(port, Arc::clone(&sock), Arc::clone(&session));
            listeners.push(sock);
        }

        // 3. Boot the Linux microVM (`HcsStartComputeSystem`)
        let start_op = HcsOperationGuard::new(api).map_err(VmmError::HypervisorStart)?;
        let start_hr =
            unsafe { (api.start_compute_system)(sys_handle.as_ptr(), start_op.op, ptr::null()) };
        if let Err(err) = start_op.wait("HcsStartComputeSystem", start_hr) {
            for listener in &listeners {
                listener.close();
            }
            sys_handle.terminate_and_close();
            return Err(VmmError::HypervisorStart(err));
        }

        on_boot_log(format!(
            "[vmm-hcs] HcsStartComputeSystem succeeded ({vm_id}); waiting for vault-guestd...\n"
        ));

        Ok(RunningVm::new(VmmBackendKind::WindowsHcsWhpx, move || {
            for listener in &listeners {
                listener.close();
            }
            sys_handle.terminate_and_close();
        }))
    }
}

#[cfg(target_os = "windows")]
pub use win_hcs_native::{is_hcs_available, launch_hcs};
