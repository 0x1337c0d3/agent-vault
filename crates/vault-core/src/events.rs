//! `events.rs`: Sanitized structured events delivered across C-FFI to SwiftUI.
//!
//! Security rule: `VaultEvent` NEVER carries a raw secret value.

use crate::canary::{Encoding, WorkspaceManifest};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum VaultEvent {
    SessionStarted {
        workspace_root: String,
        secret_count: usize,
        ca_common_name: String,
        manifest: WorkspaceManifest,
    },
    VsockConnected {
        port: u32,
        conn_id: u64,
    },
    /// Signals `VsockConnectionTable` in Swift that Rust has closed its `dup()`'d FD
    /// and the retained `VZVirtioSocketConnection` may now be released safely.
    VsockClosed {
        port: u32,
        conn_id: u64,
    },
    GuestReady,
    GuestExited {
        exit_code: i32,
    },
    SessionClosed,
    ProxyConnectAllowed {
        host: String,
        port: u16,
    },
    ProxyConnectDenied {
        host: String,
        port: u16,
        reason: String,
    },
    SecretSwapped {
        env_key: String,
        target_host: String,
        location: String,
    },
    JitApprovalRequested {
        request_id: u64,
        env_key: String,
        target_host: String,
        timeout_secs: u32,
    },
    JitApprovalResolved {
        request_id: u64,
        env_key: String,
        target_host: String,
        allowed: bool,
    },
    ExfiltrationBlocked {
        env_key: String,
        target_host: String,
        encoding: Encoding,
        reason: String,
    },
    GitWriteBlocked {
        relative_path: String,
        operation: String,
    },
    SecretFileAccessBlocked {
        relative_path: String,
        operation: String,
    },
    EscapeSequencesFiltered {
        count: u64,
    },
    McpToolsPinned {
        server: String,
        tool_count: usize,
    },
    McpRugPullBlocked {
        server: String,
        tool_name: String,
        reason: String,
    },
    McpToolJitRequested {
        request_id: u64,
        server: String,
        tool_name: String,
        arguments_preview: String,
        timeout_secs: u32,
    },
    McpToolJitResolved {
        request_id: u64,
        server: String,
        tool_name: String,
        allowed: bool,
    },
    McpToolCallAudited {
        direction: String,
        server: String,
        tool_name: String,
        allowed: bool,
    },
}
