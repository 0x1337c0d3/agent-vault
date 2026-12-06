#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter, Manager, State};
use vault_core::canary::WorkspaceManifest;
use vault_core::desktop::{
    build_ide_connectors_rust, install_ide_connector_rust, read_workspace_policy_rust,
    save_workspace_policy_rust, IdeConnectorBundle, WorkspacePolicyDocument, WorkspacePolicyUpdate,
};
use vault_core::events::VaultEvent;
use vault_core::{scan_workspace_manifest_rust, VaultSession};
use vault_vmm::{
    detect_host_backend, start_vm_or_loopback, RunningVm, VmLaunchSpec, VmmBackendKind,
};

struct ActiveSession {
    session: Arc<VaultSession>,
    vm: RunningVm,
}

#[derive(Default)]
struct AppState {
    active: Mutex<Option<ActiveSession>>,
}

#[tauri::command]
fn detect_vmm_label() -> String {
    match detect_host_backend().0 {
        VmmBackendKind::LinuxFirecrackerKvm => "Firecracker · /dev/kvm".to_string(),
        VmmBackendKind::WindowsHcsWhpx => "Windows HCS · HVSocket".to_string(),
        VmmBackendKind::WindowsQemuWhpx => "Windows WHPX".to_string(),
        VmmBackendKind::LoopbackPreview => "Loopback Wire Harness".to_string(),
    }
}

#[tauri::command]
fn scan_workspace(path: String) -> Result<WorkspaceManifest, String> {
    scan_workspace_manifest_rust(Path::new(&path))
}

#[tauri::command]
fn launch_sandbox(
    app: AppHandle,
    state: State<'_, AppState>,
    path: String,
    command_args: Option<Vec<String>>,
) -> Result<String, String> {
    // Shut down any prior session first (`Zeroize`s old secrets)
    if let Ok(mut guard) = state.active.lock() {
        *guard = None;
    }

    let workspace_root = PathBuf::from(&path);
    let app_ev = app.clone();
    let app_pty = app.clone();

    let session = Arc::new(VaultSession::new_rust(
        workspace_root.clone(),
        move |event: VaultEvent| {
            let _ = app_ev.emit("vault-core-event", &event);
        },
        move |bytes: &[u8]| {
            let _ = app_pty.emit("vault-pty-output", bytes.to_vec());
        },
    )?);

    if let Some(args) = command_args {
        if !args.is_empty() {
            session.set_initial_command(args);
        }
    }

    let resource_dir = app
        .path()
        .resource_dir()
        .unwrap_or_else(|_| PathBuf::from("."));
    let app_data_dir = app
        .path()
        .app_local_data_dir()
        .unwrap_or_else(|_| std::env::temp_dir().join("agent-vault"));
    let _ = std::fs::create_dir_all(&app_data_dir);

    let (kernel_path, initramfs_path) = resolve_guest_assets(&resource_dir);
    let tools_disk_path = ensure_sparse_tools_disk(&app_data_dir).ok();

    let spec = VmLaunchSpec {
        workspace_root,
        kernel_path,
        initramfs_path,
        tools_disk_path,
        vcpu_count: 4,
        memory_mib: 4096,
    };

    let vm = start_vm_or_loopback(
        &spec,
        Arc::clone(&session),
        false,
        Arc::new(|_line| {}),
    )
    .map_err(|e| e.to_string())?;

    let mode_label = match vm.kind {
        VmmBackendKind::LinuxFirecrackerKvm => "Firecracker · /dev/kvm",
        VmmBackendKind::WindowsHcsWhpx => "Windows HCS · HVSocket",
        VmmBackendKind::WindowsQemuWhpx => "Windows WHPX",
        VmmBackendKind::LoopbackPreview => "Loopback · vsock:5002",
    }
    .to_string();

    if let Ok(mut guard) = state.active.lock() {
        *guard = Some(ActiveSession { session, vm });
    }

    Ok(mode_label)
}

#[tauri::command]
fn pty_write(state: State<'_, AppState>, bytes: Vec<u8>) {
    if let Ok(guard) = state.active.lock() {
        if let Some(ref active) = *guard {
            let _ = active.session.pty_write(&bytes);
        }
    }
}

#[tauri::command]
fn pty_resize(state: State<'_, AppState>, cols: u16, rows: u16) {
    if let Ok(guard) = state.active.lock() {
        if let Some(ref active) = *guard {
            let _ = active.session.pty_resize(cols, rows);
        }
    }
}

#[tauri::command]
fn resolve_jit(state: State<'_, AppState>, request_id: u64, allow: bool) {
    if let Ok(guard) = state.active.lock() {
        if let Some(ref active) = *guard {
            let _ = active.session.resolve_jit(request_id, allow);
        }
    }
}

#[tauri::command]
fn emergency_kill(state: State<'_, AppState>) {
    if let Ok(mut guard) = state.active.lock() {
        if let Some(active) = guard.take() {
            active.vm.stop();
            drop(active);
        }
    }
}

#[tauri::command]
fn read_workspace_policy(path: String) -> Result<WorkspacePolicyDocument, String> {
    read_workspace_policy_rust(Path::new(&path))
}

#[tauri::command]
fn save_workspace_policy(path: String, update: WorkspacePolicyUpdate) -> Result<(), String> {
    save_workspace_policy_rust(Path::new(&path), &update)
}

fn resolve_companion_cli_path() -> String {
    let bin_name = if cfg!(windows) {
        "agent-vault.exe"
    } else {
        "agent-vault"
    };
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join(bin_name)))
        .filter(|p| p.exists())
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| bin_name.to_string())
}

#[tauri::command]
fn get_ide_connectors(path: String) -> IdeConnectorBundle {
    let cli_path = resolve_companion_cli_path();
    build_ide_connectors_rust(Path::new(&path), &cli_path)
}

#[tauri::command]
fn install_ide_connector(target: String, path: String) -> Result<String, String> {
    let cli_path = resolve_companion_cli_path();
    install_ide_connector_rust(&target, Path::new(&path), &cli_path)
}

#[tauri::command]
fn get_pinned_mcp_tools(state: State<'_, AppState>) -> String {
    if let Ok(guard) = state.active.lock() {
        if let Some(ref active) = *guard {
            return active.session.pinned_mcp_tools_json();
        }
    }
    "{}".to_string()
}

fn resolve_guest_assets(resource_dir: &Path) -> (PathBuf, PathBuf) {
    let candidates = [
        resource_dir.join("Guest"),
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../guest/out"),
    ];
    for dir in candidates {
        let k = dir.join("vmlinuz");
        let i = dir.join("initramfs.cpio.gz");
        if k.exists() && i.exists() {
            return (k, i);
        }
    }
    (
        resource_dir.join("Guest/vmlinuz"),
        resource_dir.join("Guest/initramfs.cpio.gz"),
    )
}

fn ensure_sparse_tools_disk(app_data_dir: &Path) -> std::io::Result<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        let vhdx = app_data_dir.join("agent-tools.vhdx");
        if vhdx.exists() {
            return Ok(vhdx);
        }
    }

    let disk = app_data_dir.join("agent-tools.img");
    if !disk.exists() {
        let f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&disk)?;
        f.set_len(4 * 1024 * 1024 * 1024)?;
    }
    Ok(disk)
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            detect_vmm_label,
            scan_workspace,
            launch_sandbox,
            pty_write,
            pty_resize,
            resolve_jit,
            emergency_kill,
            read_workspace_policy,
            save_workspace_policy,
            get_ide_connectors,
            install_ide_connector,
            get_pinned_mcp_tools,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Agent Vault Tauri application");
}
