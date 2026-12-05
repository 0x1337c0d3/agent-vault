//! `windows_whpx.rs`: Zero-NIC Windows 11 Host Compute System (HCS) & WHPX hypervisor specification.
//!
//! How Windows HCS maps Linux guest `AF_VSOCK` to the Windows host:
//! When the guest kernel loads `hv_sock.ko` (included in our Alpine `linux-virt` initramfs),
//! `connect(AF_VSOCK, CID=2, port=P)` translates over Hyper-V VMBus to `AF_HYPERV` service GUID
//! `{P:08x}-facb-11e6-bd58-64006a7986d3` (`HV_GUID_VSOCK_TEMPLATE`).
//!
//! For Windows 11 Home machines without HCS service privileges, we also generate a zero-NIC
//! `qemu-system-x86_64 -accel whpx -net none` invocation.

use crate::VmLaunchSpec;
use serde::Serialize;
use std::collections::BTreeMap;
use vault_core::control::{PORT_CONTROL_PTY, PORT_FS_9P, PORT_PROXY};

/// Microsoft's standard `HV_GUID_VSOCK_TEMPLATE` suffix (`-facb-11e6-bd58-64006a7986d3`).
pub fn vsock_port_to_hvsocket_guid(port: u32) -> String {
    format!("{port:08x}-facb-11e6-bd58-64006a7986d3")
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

    let mut scsi = BTreeMap::new();
    if let Some(ref tools_vhdx) = spec.tools_disk_path {
        let mut attachments = BTreeMap::new();
        attachments.insert(
            "0".to_string(),
            HcsScsiAttachment {
                attachment_type: "VirtualDisk".to_string(),
                path: tools_vhdx.display().to_string(),
            },
        );
        scsi.insert("0".to_string(), HcsScsiController { attachments });
    }

    // SDDL granting current interactive user read/write access to the per-session HVSocket services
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
                    kernel_cmd_line:
                        "console=ttyS0 quiet panic=-1 init=/sbin/vault-guestd".to_string(),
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

/// Builds a zero-NIC `qemu-system-x86_64 -accel whpx -net none` command-line fallback for
/// Windows 11 systems running without Hyper-V HCS service privileges.
pub fn build_whpx_qemu_args(spec: &VmLaunchSpec) -> Vec<String> {
    let mut args = vec![
        "-accel".to_string(),
        "whpx".to_string(),
        "-machine".to_string(),
        "q35,accel=whpx".to_string(),
        "-smp".to_string(),
        spec.vcpu_count.clamp(1, 16).to_string(),
        "-m".to_string(),
        format!("{}M", spec.memory_mib.clamp(512, 32768)),
        "-net".to_string(),
        "none".to_string(), // Strictly zero network interfaces!
        "-nographic".to_string(),
        "-nodefaults".to_string(),
        "-kernel".to_string(),
        spec.kernel_path.display().to_string(),
        "-initrd".to_string(),
        spec.initramfs_path.display().to_string(),
        "-append".to_string(),
        "console=ttyS0 quiet panic=-1 init=/sbin/vault-guestd".to_string(),
    ];

    if let Some(ref disk) = spec.tools_disk_path {
        args.push("-drive".to_string());
        args.push(format!("file={},format=raw,if=virtio", disk.display()));
    }

    args
}
