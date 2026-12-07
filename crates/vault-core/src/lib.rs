//! `vault-core`: Cross-platform host security engine for Agent Vault (macOS, Linux, Windows).
//!
//! Provides two ergonomic surfaces over the exact same zero-trust core:
//! 1. **Native Rust API** (`VaultSession::new_rust`, `VaultSession::accept_stream`, `scan_workspace_manifest_rust`)
//!    used directly by Tauri v2 (Windows & Linux) and `vault-vmm`.
//! 2. **C-FFI API** (`vault_core.h`) used by the sandboxed SwiftUI macOS app and Ghostty Swift CLI.

pub mod audit;
pub mod canary;
pub mod control;
pub mod desktop;
pub mod events;
pub mod fs_9p;
pub mod mcp;
pub mod proxy;
pub mod pty_filter;

use audit::{resolve_audit_log_path, AuditLogger};
use canary::{CanaryVault, WorkspaceManifest};
use control::{ControlHub, EphemeralSessionCa, PORT_CONTROL_PTY, PORT_FS_9P, PORT_PROXY};
use events::VaultEvent;
use fs_9p::Fs9pServer;
use mcp::{InboundMcpContext, McpEngine};
use proxy::ProxyEngine;
use std::ffi::{c_char, c_void, CStr, CString};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::runtime::Runtime;

#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
#[cfg(unix)]
use std::pin::Pin;
#[cfg(unix)]
use std::task::{Context, Poll};
#[cfg(unix)]
use tokio::io::unix::AsyncFd;
#[cfg(unix)]
use tokio::io::ReadBuf;

/// Callback invoked on a background Rust thread with a UTF-8 JSON `VaultEvent`.
pub type VaultEventCallback = Option<extern "C" fn(ctx: *mut c_void, event_json: *const c_char)>;

/// Callback invoked with sanitized guest PTY output bytes ready to feed into a terminal surface.
pub type VaultPtyOutputCallback =
    Option<extern "C" fn(ctx: *mut c_void, bytes: *const u8, len: usize)>;

type EventSinkFn = dyn Fn(VaultEvent) + Send + Sync;
type PtyOutputSinkFn = dyn Fn(&[u8]) + Send + Sync;

/// OS-agnostic event & PTY sink supporting both native Rust closures (Tauri) and C-FFI callbacks (Swift).
#[derive(Clone)]
struct EventSink {
    event_fn: Arc<EventSinkFn>,
    pty_fn: Arc<PtyOutputSinkFn>,
    audit_logger: Option<Arc<AuditLogger>>,
}

impl EventSink {
    fn from_rust<FE, FP>(event_fn: FE, pty_fn: FP) -> Self
    where
        FE: Fn(VaultEvent) + Send + Sync + 'static,
        FP: Fn(&[u8]) + Send + Sync + 'static,
    {
        Self {
            event_fn: Arc::new(event_fn),
            pty_fn: Arc::new(pty_fn),
            audit_logger: None,
        }
    }

    fn from_c_ffi(
        ctx: *mut c_void,
        event_cb: VaultEventCallback,
        pty_cb: VaultPtyOutputCallback,
    ) -> Self {
        let ctx_addr = ctx as usize;
        Self {
            event_fn: Arc::new(move |event: VaultEvent| {
                if let Some(cb) = event_cb {
                    if let Ok(json) = serde_json::to_string(&event) {
                        if let Ok(cstr) = CString::new(json) {
                            cb(ctx_addr as *mut c_void, cstr.as_ptr());
                        }
                    }
                }
            }),
            pty_fn: Arc::new(move |bytes: &[u8]| {
                if let Some(cb) = pty_cb {
                    cb(ctx_addr as *mut c_void, bytes.as_ptr(), bytes.len());
                }
            }),
            audit_logger: None,
        }
    }

    fn with_audit_logger(mut self, logger: Option<Arc<AuditLogger>>) -> Self {
        self.audit_logger = logger;
        self
    }

    fn emit_event(&self, event: VaultEvent) {
        if let Some(ref logger) = self.audit_logger {
            logger.record(&event);
        }
        (self.event_fn)(event);
    }

    fn emit_pty(&self, bytes: &[u8]) {
        (self.pty_fn)(bytes);
    }
}

// -------------------------------------------------------------------------
// Unix Non-Blocking `AsyncVsockStream` (`macOS Virtualization.framework` / Linux FDs)
// -------------------------------------------------------------------------

#[cfg(unix)]
pub fn configure_vsock_fd_nonblocking(fd: RawFd) -> io::Result<()> {
    if fd < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "negative file descriptor",
        ));
    }
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }

        let fd_flags = libc::fcntl(fd, libc::F_GETFD);
        if fd_flags >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC);
        }

        #[cfg(target_vendor = "apple")]
        {
            let _ = libc::fcntl(fd, libc::F_SETNOSIGPIPE, 1);
        }
    }
    Ok(())
}

#[cfg(unix)]
pub struct AsyncVsockStream {
    inner: AsyncFd<OwnedFd>,
}

#[cfg(unix)]
impl AsyncVsockStream {
    pub fn from_owned_fd(owned_fd: OwnedFd) -> io::Result<Self> {
        configure_vsock_fd_nonblocking(owned_fd.as_raw_fd())?;
        // SAFETY: `owned_fd` is an exclusively owned `dup()`'d descriptor valid until `AsyncFd` drops.
        let inner = unsafe { AsyncFd::register(owned_fd) }?;
        Ok(Self { inner })
    }
}

#[cfg(unix)]
impl AsyncRead for AsyncVsockStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            let mut guard = match self.inner.poll_read_ready(cx) {
                Poll::Ready(Ok(g)) => g,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            };

            let unfilled = buf.initialize_unfilled();
            let rc = unsafe {
                libc::read(
                    self.inner.get_ref().as_raw_fd(),
                    unfilled.as_mut_ptr() as *mut c_void,
                    unfilled.len(),
                )
            };

            if rc >= 0 {
                buf.advance(rc as usize);
                return Poll::Ready(Ok(()));
            }

            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                guard.clear_ready();
                continue;
            }
            return Poll::Ready(Err(err));
        }
    }
}

#[cfg(unix)]
impl AsyncWrite for AsyncVsockStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            let mut guard = match self.inner.poll_write_ready(cx) {
                Poll::Ready(Ok(g)) => g,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            };

            let rc = unsafe {
                libc::write(
                    self.inner.get_ref().as_raw_fd(),
                    buf.as_ptr() as *const c_void,
                    buf.len(),
                )
            };

            if rc >= 0 {
                return Poll::Ready(Ok(rc as usize));
            }

            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                guard.clear_ready();
                continue;
            }
            return Poll::Ready(Err(err));
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        unsafe {
            let _ = libc::shutdown(self.inner.get_ref().as_raw_fd(), libc::SHUT_WR);
        }
        Poll::Ready(Ok(()))
    }
}

// -------------------------------------------------------------------------
// Cross-Platform `VaultSession`
// -------------------------------------------------------------------------

struct VsockCloseGuard {
    sink: EventSink,
    port: u32,
    conn_id: u64,
}

impl Drop for VsockCloseGuard {
    fn drop(&mut self) {
        self.sink.emit_event(VaultEvent::VsockClosed {
            port: self.port,
            conn_id: self.conn_id,
        });
    }
}

/// Scans a repository directory without booting a VM and returns a sanitized `WorkspaceManifest`.
pub fn scan_workspace_manifest_rust(workspace_root: &Path) -> Result<WorkspaceManifest, String> {
    let vault = CanaryVault::from_workspace(workspace_root)
        .map_err(|e| format!("failed to scan workspace {}: {e}", workspace_root.display()))?;
    Ok(vault.build_manifest(workspace_root))
}

/// Opaque session handle usable from both Rust (`Tauri` / `vault-vmm`) and C-FFI (`SwiftUI`).
pub struct VaultSession {
    workspace_root: PathBuf,
    vault: Arc<CanaryVault>,
    session_ca: Arc<EphemeralSessionCa>,
    mcp_engine: Arc<McpEngine>,
    control_hub: Arc<ControlHub>,
    proxy_engine: Arc<ProxyEngine>,
    fs_server: Arc<Fs9pServer>,
    sink: EventSink,
    audit_logger: Option<Arc<AuditLogger>>,
    runtime: Option<Runtime>,
}

impl Drop for VaultSession {
    fn drop(&mut self) {
        if let Some(ref logger) = self.audit_logger {
            logger.record(&VaultEvent::SessionClosed);
        }
        if let Some(rt) = self.runtime.take() {
            rt.shutdown_background();
        }
    }
}

impl VaultSession {
    /// Creates a `VaultSession` with native Rust closures (used by Tauri on Windows/Linux & `vault-vmm`).
    pub fn new_rust<FE, FP>(
        workspace_root: PathBuf,
        on_event: FE,
        on_pty_output: FP,
    ) -> Result<Self, String>
    where
        FE: Fn(VaultEvent) + Send + Sync + 'static,
        FP: Fn(&[u8]) + Send + Sync + 'static,
    {
        Self::with_sink(
            workspace_root,
            EventSink::from_rust(on_event, on_pty_output),
        )
    }

    pub fn create(
        workspace_root: PathBuf,
        event_cb: VaultEventCallback,
        pty_cb: VaultPtyOutputCallback,
        ctx: *mut c_void,
    ) -> Result<Self, String> {
        Self::with_sink(workspace_root, EventSink::from_c_ffi(ctx, event_cb, pty_cb))
    }

    fn with_sink(workspace_root: PathBuf, sink: EventSink) -> Result<Self, String> {
        let audit_logger = AuditLogger::open_default(&workspace_root).map(Arc::new);
        let sink = sink.with_audit_logger(audit_logger.clone());

        let vault =
            Arc::new(CanaryVault::from_workspace(&workspace_root).map_err(|e| {
                format!("failed to scan workspace {}: {e}", workspace_root.display())
            })?);
        let session_ca = Arc::new(
            EphemeralSessionCa::generate()
                .map_err(|e| format!("failed to create session CA: {e}"))?,
        );
        let mcp_engine = Arc::new(McpEngine::new(&workspace_root, Arc::clone(&vault)));
        let proxy_engine = Arc::new(ProxyEngine::new_for_workspace(
            &workspace_root,
            Arc::clone(&vault),
            Arc::clone(&session_ca),
            Arc::clone(&mcp_engine),
        )?);
        let fs_server = Arc::new(
            Fs9pServer::new_with_mcp(
                &workspace_root,
                Arc::clone(&vault),
                Some(Arc::clone(&mcp_engine)),
            )
            .map_err(|e| format!("failed to initialize 9P workspace root: {e}"))?,
        );
        let control_hub = Arc::new(ControlHub::new());
        control_hub.set_mcp_engine(Arc::clone(&mcp_engine));
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("agent-vault-core")
            .build()
            .map_err(|e| format!("failed to start Tokio runtime: {e}"))?;

        let manifest = vault.build_manifest(&workspace_root);
        sink.emit_event(VaultEvent::SessionStarted {
            workspace_root: workspace_root.display().to_string(),
            secret_count: vault.entries().len(),
            ca_common_name: session_ca.common_name.clone(),
            manifest,
        });

        Ok(Self {
            workspace_root,
            vault,
            session_ca,
            mcp_engine,
            control_hub,
            proxy_engine,
            fs_server,
            sink,
            audit_logger,
            runtime: Some(runtime),
        })
    }

    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    pub fn ca_cert_pem(&self) -> &str {
        &self.session_ca.cert_pem
    }

    pub fn vault(&self) -> &Arc<CanaryVault> {
        &self.vault
    }

    pub fn runtime_handle(&self) -> tokio::runtime::Handle {
        self.runtime
            .as_ref()
            .expect("VaultSession Tokio runtime active")
            .handle()
            .clone()
    }

    /// Accepts ANY OS-specific async stream (`AsyncVsockStream` on macOS, `UnixStream` from
    /// Firecracker/Cloud-Hypervisor on Linux, `AF_HYPERV` / `NamedPipe` on Windows) for port
    /// `5000` (9P FS), `5001` (TLS Proxy), or `5002` (Control + PTY).
    pub fn accept_stream<S>(&self, port: u32, conn_id: u64, stream: S)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let sink = self.sink.clone();
        let control_hub = Arc::clone(&self.control_hub);
        let proxy_engine = Arc::clone(&self.proxy_engine);
        let fs_server = Arc::clone(&self.fs_server);
        let ca_pem = self.session_ca.cert_pem.clone();

        self.runtime_handle().spawn(async move {
            let _close_guard = VsockCloseGuard {
                sink: sink.clone(),
                port,
                conn_id,
            };
            sink.emit_event(VaultEvent::VsockConnected { port, conn_id });

            match port {
                PORT_CONTROL_PTY => {
                    let s_ev = sink.clone();
                    let s_pty = sink.clone();
                    let _ = control_hub
                        .handle_stream(
                            stream,
                            ca_pem,
                            move |ev| s_ev.emit_event(ev),
                            move |bytes| s_pty.emit_pty(bytes),
                        )
                        .await;
                }
                PORT_PROXY => {
                    let s_ev = sink.clone();
                    let _ = proxy_engine
                        .handle_stream(stream, move |ev| s_ev.emit_event(ev))
                        .await;
                }
                PORT_FS_9P => {
                    let s_ev = sink.clone();
                    let _ = fs_server
                        .handle_stream(stream, move |ev| s_ev.emit_event(ev))
                        .await;
                }
                _ => {
                    drop(stream);
                }
            }
        });
    }

    #[cfg(unix)]
    pub fn accept_vsock(&self, port: u32, conn_id: u64, owned_fd: OwnedFd) -> bool {
        if configure_vsock_fd_nonblocking(owned_fd.as_raw_fd()).is_err() {
            return false;
        }
        let sink = self.sink.clone();
        let control_hub = Arc::clone(&self.control_hub);
        let proxy_engine = Arc::clone(&self.proxy_engine);
        let fs_server = Arc::clone(&self.fs_server);
        let ca_pem = self.session_ca.cert_pem.clone();

        // Note: `AsyncFd::register` must run inside the Tokio runtime context!
        self.runtime_handle().spawn(async move {
            let _close_guard = VsockCloseGuard {
                sink: sink.clone(),
                port,
                conn_id,
            };
            sink.emit_event(VaultEvent::VsockConnected { port, conn_id });

            let Ok(stream) = AsyncVsockStream::from_owned_fd(owned_fd) else {
                return;
            };

            match port {
                PORT_CONTROL_PTY => {
                    let s_ev = sink.clone();
                    let s_pty = sink.clone();
                    let _ = control_hub
                        .handle_stream(
                            stream,
                            ca_pem,
                            move |ev| s_ev.emit_event(ev),
                            move |bytes| s_pty.emit_pty(bytes),
                        )
                        .await;
                }
                PORT_PROXY => {
                    let s_ev = sink.clone();
                    let _ = proxy_engine
                        .handle_stream(stream, move |ev| s_ev.emit_event(ev))
                        .await;
                }
                PORT_FS_9P => {
                    let s_ev = sink.clone();
                    let _ = fs_server
                        .handle_stream(stream, move |ev| s_ev.emit_event(ev))
                        .await;
                }
                _ => {
                    drop(stream);
                }
            }
        });
        true
    }

    pub fn pty_write(&self, bytes: &[u8]) -> bool {
        self.control_hub.send_stdin(bytes.to_vec())
    }

    pub fn pty_resize(&self, cols: u16, rows: u16) -> bool {
        self.control_hub.send_resize(cols.max(1), rows.max(1))
    }

    pub fn set_initial_command(&self, args: Vec<String>) {
        self.control_hub.set_initial_command(args);
    }

    /// Closes the outbound `vsock:5002` control stream and waits up to `grace` for `vault-guestd`
    /// to run `sync()` + `umount2("/opt/agent-tools")` + `RB_POWER_OFF` before host VMM teardown.
    pub fn shutdown_control(&self, grace: std::time::Duration) {
        let rt = self.runtime_handle();
        rt.block_on(async {
            self.control_hub.close_stream().await;
            self.control_hub.wait_closed(grace).await;
        });
    }

    pub fn mcp_engine(&self) -> &Arc<McpEngine> {
        &self.mcp_engine
    }

    pub fn resolve_jit(&self, request_id: u64, allow_for_session: bool) -> bool {
        if let Some((env_key, target_host, entry_idx)) = self
            .proxy_engine
            .jit_broker()
            .resolve(request_id, allow_for_session)
        {
            if allow_for_session {
                self.proxy_engine
                    .approve_host_for_session(entry_idx, &target_host);
            }

            self.sink.emit_event(VaultEvent::JitApprovalResolved {
                request_id,
                env_key,
                target_host,
                allowed: allow_for_session,
            });
            return true;
        }

        if let Some((server, tool_name)) =
            self.mcp_engine.resolve_jit(request_id, allow_for_session)
        {
            self.sink.emit_event(VaultEvent::McpToolJitResolved {
                request_id,
                server,
                tool_name,
                allowed: allow_for_session,
            });
            return true;
        }

        false
    }

    /// Serves an inbound MCP JSON-RPC 2.0 stream (`initialize`, `tools/list`, `tools/call`)
    /// backed by this session's `Fs9pServer` policy and warm microVM `ControlHub`.
    pub async fn serve_mcp_async<R, W>(&self, reader: R, writer: W) -> std::io::Result<()>
    where
        R: tokio::io::AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let s_ev = self.sink.clone();
        let ctx = InboundMcpContext {
            workspace_root: self.workspace_root.clone(),
            vault: Arc::clone(&self.vault),
            fs_server: Arc::clone(&self.fs_server),
            control_hub: Arc::clone(&self.control_hub),
            mcp_engine: Arc::clone(&self.mcp_engine),
            emit_event: move |ev| s_ev.emit_event(ev),
        };
        mcp::serve_inbound_mcp(ctx, reader, writer).await
    }

    /// Blocks on `stdin` / `stdout` serving MCP JSON-RPC 2.0 until the host GUI client closes `stdin`.
    pub fn run_mcp_stdio(&self) -> i32 {
        let rt = self.runtime_handle();
        let res = rt.block_on(async {
            let stdin = tokio::io::BufReader::new(tokio::io::stdin());
            let stdout = tokio::io::stdout();
            self.serve_mcp_async(stdin, stdout).await
        });
        if res.is_ok() {
            0
        } else {
            1
        }
    }

    /// Streams bidirectional `stdin` / `stdout` to a guest command (`agent-vault exec --stdio`
    /// or `agent-vault ssh-stdio`). When `raw_binary` is `false`, echoed real secrets in `stdout`
    /// are scrubbed via `IngressStreamRedactor`; when `true` (SSH ciphertext), bytes pass raw.
    pub fn run_stdio_exec(&self, command: &str, raw_binary: bool) -> i32 {
        let rt = self.runtime_handle();
        let vault_opt = if raw_binary {
            None
        } else {
            Some(self.vault.as_ref())
        };
        let res = rt.block_on(async {
            self.control_hub
                .stream_stdio_exec(
                    "/work",
                    command,
                    vault_opt,
                    tokio::io::stdin(),
                    tokio::io::stdout(),
                )
                .await
        });
        match res {
            Ok(code) => code,
            Err(err) => {
                eprintln!("agent-vault: {err}");
                1
            }
        }
    }

    /// Returns a JSON snapshot of all SHA-256-pinned MCP tool schemas in this session.
    pub fn pinned_mcp_tools_json(&self) -> String {
        let snap = self.mcp_engine.pins().all_pinned_snapshot();
        serde_json::to_string(&snap).unwrap_or_else(|_| "{}".to_string())
    }
}

// ---------------------------------------------------------------------------
// Exported C-FFI Entrypoints (`include/vault_core.h`)
// ---------------------------------------------------------------------------

/// Returns the newly allocated UTF-8 path string of the sanitized persistent `.jsonl` audit log
/// (or null if disabled via `AGENT_VAULT_AUDIT_LOG=off`). Free with `vault_string_free`.
#[no_mangle]
pub extern "C" fn vault_audit_log_path() -> *mut c_char {
    let Some(path) = resolve_audit_log_path() else {
        return std::ptr::null_mut();
    };
    CString::new(path.to_string_lossy().as_bytes())
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

/// Scans a repository directory before VM boot and returns a newly allocated JSON string
/// (`WorkspaceManifest`) containing masked canary previews and auto-bound domains.
///
/// # Safety
/// `root_path` must be either null or a valid NUL-terminated UTF-8 C string pointer.
#[no_mangle]
pub unsafe extern "C" fn vault_scan_workspace_manifest(root_path: *const c_char) -> *mut c_char {
    if root_path.is_null() {
        return std::ptr::null_mut();
    }
    let Ok(path_str) = CStr::from_ptr(root_path).to_str() else {
        return std::ptr::null_mut();
    };
    let Ok(manifest) = scan_workspace_manifest_rust(Path::new(path_str)) else {
        return std::ptr::null_mut();
    };
    let Ok(json) = serde_json::to_string(&manifest) else {
        return std::ptr::null_mut();
    };
    CString::new(json)
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

/// Creates a live `VaultSession`, generating an ephemeral Root CA and compiling the
/// `LeftmostLongest` Aho-Corasick automata in host RAM.
///
/// # Safety
/// `root_path` must be a valid NUL-terminated C string; `ctx` must outlive the returned session.
#[no_mangle]
pub unsafe extern "C" fn vault_session_create(
    root_path: *const c_char,
    event_cb: VaultEventCallback,
    pty_cb: VaultPtyOutputCallback,
    ctx: *mut c_void,
) -> *mut VaultSession {
    if root_path.is_null() {
        return std::ptr::null_mut();
    }
    let Ok(path_str) = CStr::from_ptr(root_path).to_str() else {
        return std::ptr::null_mut();
    };
    match VaultSession::create(PathBuf::from(path_str), event_cb, pty_cb, ctx) {
        Ok(session) => Box::into_raw(Box::new(session)),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Shuts down all async `vsock` tasks and drops `CanaryVault` + `EphemeralSessionCa`,
/// wiping all real secrets and CA private key bytes from RAM via `Zeroize`.
///
/// # Safety
/// `session` must be either null or a valid pointer returned by `vault_session_create`.
#[no_mangle]
pub unsafe extern "C" fn vault_session_destroy(session: *mut VaultSession) {
    if !session.is_null() {
        drop(Box::from_raw(session));
    }
}

/// Accepts a `dup()`'d file descriptor from Swift's `VZVirtioSocketListenerDelegate`.
///
/// # Safety
/// `session` must be null or valid; `owned_fd` must be a uniquely owned open file descriptor (`dup()`'d).
#[cfg(unix)]
#[no_mangle]
pub unsafe extern "C" fn vault_session_accept_vsock(
    session: *mut VaultSession,
    port: u32,
    conn_id: u64,
    owned_fd: i32,
) -> bool {
    if owned_fd < 0 {
        return false;
    }
    let fd = OwnedFd::from_raw_fd(owned_fd);
    if session.is_null() {
        drop(fd);
        return false;
    }
    (*session).accept_vsock(port, conn_id, fd)
}

/// Writes raw user keystrokes / paste bytes to the guest PTY over `vsock:5002`.
///
/// # Safety
/// `session` must be null or valid; `bytes` must be valid for `len` bytes when `len > 0`.
#[no_mangle]
pub unsafe extern "C" fn vault_session_pty_write(
    session: *mut VaultSession,
    bytes: *const u8,
    len: usize,
) -> bool {
    if session.is_null() || (bytes.is_null() && len > 0) {
        return false;
    }
    let slice = if len == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(bytes, len)
    };
    (*session).pty_write(slice)
}

/// Sends a live `TIOCSWINSZ` window-size update (`cols` x `rows`) over `vsock:5002`.
///
/// # Safety
/// `session` must be either null or a valid `VaultSession` pointer.
#[no_mangle]
pub unsafe extern "C" fn vault_session_pty_resize(
    session: *mut VaultSession,
    cols: u16,
    rows: u16,
) -> bool {
    if session.is_null() {
        return false;
    }
    (*session).pty_resize(cols, rows)
}

/// Configures an optional guest command (NUL-separated UTF-8 arguments, e.g. `"claude\0-c"`)
/// to execute inside `/work` instead of an interactive login shell. Call before VM boot.
///
/// # Safety
/// `session` must be valid; `nul_separated_args` must be valid for `len` bytes when `len > 0`.
#[no_mangle]
pub unsafe extern "C" fn vault_session_set_command(
    session: *mut VaultSession,
    nul_separated_args: *const u8,
    len: usize,
) -> bool {
    if session.is_null() || (nul_separated_args.is_null() && len > 0) {
        return false;
    }
    if len == 0 {
        (*session).set_initial_command(Vec::new());
        return true;
    }
    let slice = std::slice::from_raw_parts(nul_separated_args, len);
    let args: Vec<String> = slice
        .split(|&b| b == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect();
    (*session).set_initial_command(args);
    true
}

/// Resolves an inline Just-in-Time domain or MCP tool approval prompt.
///
/// # Safety
/// `session` must be either null or a valid `VaultSession` pointer.
#[no_mangle]
pub unsafe extern "C" fn vault_session_resolve_jit(
    session: *mut VaultSession,
    request_id: u64,
    allow_for_session: bool,
) -> bool {
    if session.is_null() {
        return false;
    }
    (*session).resolve_jit(request_id, allow_for_session)
}

/// Runs the blocking inbound `stdio` Model Context Protocol (MCP) JSON-RPC 2.0 server
/// (`agent-vault mcp`) until `stdin` closes, returning `0` on clean shutdown.
///
/// # Safety
/// `session` must be a valid `VaultSession` pointer created by `vault_session_create`.
#[no_mangle]
pub unsafe extern "C" fn vault_session_run_mcp_stdio(session: *mut VaultSession) -> i32 {
    if session.is_null() {
        return 1;
    }
    (*session).run_mcp_stdio()
}

/// Streams bidirectional `stdin` / `stdout` into `command` inside `/work` over `vsock:5002`.
///
/// # Safety
/// `session` and `command` must be valid non-null pointers.
#[no_mangle]
pub unsafe extern "C" fn vault_session_run_stdio_exec(
    session: *mut VaultSession,
    command: *const c_char,
    raw_binary: bool,
) -> i32 {
    if session.is_null() || command.is_null() {
        return 1;
    }
    let Ok(cmd_str) = CStr::from_ptr(command).to_str() else {
        return 1;
    };
    (*session).run_stdio_exec(cmd_str, raw_binary)
}

/// Returns a newly allocated JSON snapshot of SHA-256-pinned MCP tools for `session`.
/// Free with `vault_string_free`.
///
/// # Safety
/// `session` must be either null or a valid `VaultSession` pointer.
#[no_mangle]
pub unsafe extern "C" fn vault_session_pinned_mcp_tools(session: *mut VaultSession) -> *mut c_char {
    if session.is_null() {
        return std::ptr::null_mut();
    }
    CString::new((*session).pinned_mcp_tools_json())
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

/// Ensures `~/.config/agent-vault/ssh/id_ed25519` exists and returns its `.pub` line.
/// Free with `vault_string_free`.
#[no_mangle]
pub extern "C" fn vault_ensure_host_ssh_pubkey() -> *mut c_char {
    let Ok((_, pub_line)) = desktop::ensure_host_ssh_keypair_rust() else {
        return std::ptr::null_mut();
    };
    CString::new(pub_line)
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

/// Reads the structured `WorkspacePolicyDocument` JSON (`.agentvault.yaml` + `.agentvault`).
/// Free with `vault_string_free`.
///
/// # Safety
/// `root_path` must be null or a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn vault_read_workspace_policy(root_path: *const c_char) -> *mut c_char {
    if root_path.is_null() {
        return std::ptr::null_mut();
    }
    let Ok(path_str) = CStr::from_ptr(root_path).to_str() else {
        return std::ptr::null_mut();
    };
    let Ok(doc) = desktop::read_workspace_policy_rust(Path::new(path_str)) else {
        return std::ptr::null_mut();
    };
    let Ok(json) = serde_json::to_string(&doc) else {
        return std::ptr::null_mut();
    };
    CString::new(json)
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

/// Saves a `WorkspacePolicyUpdate` JSON document to `.agentvault.yaml` and `.agentvault`.
///
/// # Safety
/// `root_path` and `update_json` must be valid NUL-terminated UTF-8 C strings.
#[no_mangle]
pub unsafe extern "C" fn vault_save_workspace_policy(
    root_path: *const c_char,
    update_json: *const c_char,
) -> bool {
    if root_path.is_null() || update_json.is_null() {
        return false;
    }
    let (Ok(path_str), Ok(json_str)) = (
        CStr::from_ptr(root_path).to_str(),
        CStr::from_ptr(update_json).to_str(),
    ) else {
        return false;
    };
    let Ok(update) = serde_json::from_str::<desktop::WorkspacePolicyUpdate>(json_str) else {
        return false;
    };
    desktop::save_workspace_policy_rust(Path::new(path_str), &update).is_ok()
}

/// Builds `IdeConnectorBundle` JSON snippets for Claude Desktop, Cursor, VS Code, Zed, and SSH.
/// Free with `vault_string_free`.
///
/// # Safety
/// `root_path` and `cli_bin_path` must be valid NUL-terminated UTF-8 C strings.
#[no_mangle]
pub unsafe extern "C" fn vault_build_ide_connectors(
    root_path: *const c_char,
    cli_bin_path: *const c_char,
) -> *mut c_char {
    if root_path.is_null() || cli_bin_path.is_null() {
        return std::ptr::null_mut();
    }
    let (Ok(path_str), Ok(cli_str)) = (
        CStr::from_ptr(root_path).to_str(),
        CStr::from_ptr(cli_bin_path).to_str(),
    ) else {
        return std::ptr::null_mut();
    };
    let bundle = desktop::build_ide_connectors_rust(Path::new(path_str), cli_str);
    let Ok(json) = serde_json::to_string(&bundle) else {
        return std::ptr::null_mut();
    };
    CString::new(json)
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

/// Non-destructively installs an IDE connector (`"cursor_mcp"`, `"vscode_mcp"`,
/// `"claude_desktop"`, or `"ssh_config"`), returning the written path (or null on failure).
/// Free with `vault_string_free`.
///
/// # Safety
/// `target_kind`, `root_path`, and `cli_bin_path` must be valid NUL-terminated UTF-8 C strings.
#[no_mangle]
pub unsafe extern "C" fn vault_install_ide_connector(
    target_kind: *const c_char,
    root_path: *const c_char,
    cli_bin_path: *const c_char,
) -> *mut c_char {
    if target_kind.is_null() || root_path.is_null() || cli_bin_path.is_null() {
        return std::ptr::null_mut();
    }
    let (Ok(target_str), Ok(path_str), Ok(cli_str)) = (
        CStr::from_ptr(target_kind).to_str(),
        CStr::from_ptr(root_path).to_str(),
        CStr::from_ptr(cli_bin_path).to_str(),
    ) else {
        return std::ptr::null_mut();
    };
    let Ok(written) = desktop::install_ide_connector_rust(target_str, Path::new(path_str), cli_str)
    else {
        return std::ptr::null_mut();
    };
    CString::new(written)
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

/// Non-destructively installs an IDE connector into an explicit user-authorized destination file
/// (e.g. a file inside a directory selected via `NSOpenPanel` under the Mac App Store App Sandbox).
/// Pass null or `""` for `dest_file_path` to use the platform default destination.
/// Free with `vault_string_free`.
///
/// # Safety
/// `target_kind`, `root_path`, and `cli_bin_path` must be valid NUL-terminated UTF-8 C strings;
/// `dest_file_path` may be null or a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn vault_install_ide_connector_at_path(
    target_kind: *const c_char,
    root_path: *const c_char,
    cli_bin_path: *const c_char,
    dest_file_path: *const c_char,
) -> *mut c_char {
    if target_kind.is_null() || root_path.is_null() || cli_bin_path.is_null() {
        return std::ptr::null_mut();
    }
    let (Ok(target_str), Ok(path_str), Ok(cli_str)) = (
        CStr::from_ptr(target_kind).to_str(),
        CStr::from_ptr(root_path).to_str(),
        CStr::from_ptr(cli_bin_path).to_str(),
    ) else {
        return std::ptr::null_mut();
    };
    let explicit_dest = if dest_file_path.is_null() {
        None
    } else {
        match CStr::from_ptr(dest_file_path).to_str() {
            Ok(s) if !s.trim().is_empty() => Some(PathBuf::from(s)),
            _ => None,
        }
    };
    let Ok(written) = desktop::install_ide_connector_at_path_rust(
        target_str,
        Path::new(path_str),
        cli_str,
        explicit_dest.as_deref(),
    ) else {
        return std::ptr::null_mut();
    };
    CString::new(written)
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

/// Resolves the user's real host home directory even when called from inside a macOS App Sandbox
/// container (`~/Library/Containers/<bundle-id>/Data`). Free with `vault_string_free`.
#[no_mangle]
pub extern "C" fn vault_real_user_home_dir() -> *mut c_char {
    let dir = desktop::real_user_home_dir();
    CString::new(dir.display().to_string())
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

/// Evaluates a Claude Code `PreToolUse` hook JSON payload (`stdin_json`) against `root_path`.
/// Returns null when the tool call is allowed (`exit 0`), or a newly allocated UTF-8 denial
/// message when the tool call must be blocked (`exit 2` after printing to `stderr`).
/// Free non-null return pointers with `vault_string_free`.
///
/// # Safety
/// `root_path` and `stdin_json` must be valid NUL-terminated UTF-8 C strings.
#[no_mangle]
pub unsafe extern "C" fn vault_evaluate_claude_hook(
    root_path: *const c_char,
    stdin_json: *const c_char,
) -> *mut c_char {
    if root_path.is_null() || stdin_json.is_null() {
        return std::ptr::null_mut();
    }
    let (Ok(path_str), Ok(json_str)) = (
        CStr::from_ptr(root_path).to_str(),
        CStr::from_ptr(stdin_json).to_str(),
    ) else {
        return CString::new("Blocked by Agent Vault: invalid UTF-8 in PreToolUse payload.")
            .map(CString::into_raw)
            .unwrap_or(std::ptr::null_mut());
    };
    let Some(deny_reason) =
        desktop::evaluate_claude_pre_tool_use_rust(Path::new(path_str), json_str)
    else {
        return std::ptr::null_mut();
    };
    CString::new(deny_reason)
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

/// Frees a heap C string returned by `vault_scan_workspace_manifest`.
///
/// # Safety
/// `ptr` must be either null or a pointer previously returned by `vault_scan_workspace_manifest`.
#[no_mangle]
pub unsafe extern "C" fn vault_string_free(ptr: *mut c_char) {
    if !ptr.is_null() {
        let _ = CString::from_raw(ptr);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{mpsc, Mutex};
    use std::time::Duration;

    #[cfg(unix)]
    #[test]
    fn blocking_socketpair_is_switched_to_nonblocking_and_streams_bootstrap_and_sanitized_pty() {
        use std::io::{Read, Write};

        extern "C" fn test_event_cb(ctx: *mut c_void, event_json: *const c_char) {
            let tx = unsafe { &*(ctx as *const Mutex<mpsc::Sender<String>>) };
            let s = unsafe { CStr::from_ptr(event_json) }
                .to_string_lossy()
                .into_owned();
            if let Ok(guard) = tx.lock() {
                let _ = guard.send(s);
            }
        }

        static PTY_CAPTURE: Mutex<Vec<u8>> = Mutex::new(Vec::new());

        extern "C" fn test_pty_cb(_ctx: *mut c_void, bytes: *const u8, len: usize) {
            let slice = unsafe { std::slice::from_raw_parts(bytes, len) };
            PTY_CAPTURE.lock().unwrap().extend_from_slice(slice);
        }

        let tmp_dir =
            std::env::temp_dir().join(format!("agent_vault_ffi_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();
        std::fs::write(
            tmp_dir.join(".env"),
            "OPENAI_API_KEY=sk-proj-11223344556677889900aabbccddeeff\n",
        )
        .unwrap();

        PTY_CAPTURE.lock().unwrap().clear();
        let (ev_tx, ev_rx) = mpsc::channel::<String>();
        let ctx_box = Box::new(Mutex::new(ev_tx));
        let root_cstr = CString::new(tmp_dir.to_str().unwrap()).unwrap();

        let manifest_ptr = unsafe { vault_scan_workspace_manifest(root_cstr.as_ptr()) };
        assert!(!manifest_ptr.is_null());
        let manifest_json = unsafe { CStr::from_ptr(manifest_ptr) }
            .to_string_lossy()
            .into_owned();
        unsafe { vault_string_free(manifest_ptr) };
        assert!(manifest_json.contains("OPENAI_API_KEY"));
        assert!(manifest_json.contains("sk-proj-CNRY"));
        assert!(!manifest_json.contains("11223344556677889900aabbccddeeff"));

        let session = unsafe {
            vault_session_create(
                root_cstr.as_ptr(),
                Some(test_event_cb),
                Some(test_pty_cb),
                (&*ctx_box as *const Mutex<mpsc::Sender<String>>) as *mut c_void,
            )
        };
        assert!(!session.is_null());

        let mut fds = [0i32; 2];
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) },
            0
        );
        let host_fd = fds[0];
        let guest_fd = fds[1];

        let initial_flags = unsafe { libc::fcntl(host_fd, libc::F_GETFL) };
        assert_eq!(initial_flags & libc::O_NONBLOCK, 0);

        assert!(unsafe { vault_session_accept_vsock(session, PORT_CONTROL_PTY, 77, host_fd) });

        let updated_flags = unsafe { libc::fcntl(host_fd, libc::F_GETFL) };
        assert_ne!(updated_flags & libc::O_NONBLOCK, 0);

        let mut guest_sock = unsafe { std::fs::File::from_raw_fd(guest_fd) };
        let mut hdr = [0u8; 5];
        guest_sock.read_exact(&mut hdr).unwrap();
        assert_eq!(hdr[0], 0x01);
        let ca_len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        let mut ca_buf = vec![0u8; ca_len];
        guest_sock.read_exact(&mut ca_buf).unwrap();
        assert!(String::from_utf8(ca_buf)
            .unwrap()
            .contains("BEGIN CERTIFICATE"));

        let malicious_pty = b"prompt$ \x1b]52;c;?\x07ls -la\r\n";
        let mut out_hdr = [0u8; 5];
        out_hdr[0] = 0x11;
        out_hdr[1..5].copy_from_slice(&(malicious_pty.len() as u32).to_be_bytes());
        guest_sock.write_all(&out_hdr).unwrap();
        guest_sock.write_all(malicious_pty).unwrap();
        drop(guest_sock);

        let mut saw_vsock_closed = false;
        let mut saw_escape_filtered = false;
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while std::time::Instant::now() < deadline {
            if let Ok(ev) = ev_rx.recv_timeout(Duration::from_millis(100)) {
                if ev.contains("\"vsock_closed\"") && ev.contains("\"conn_id\":77") {
                    saw_vsock_closed = true;
                }
                if ev.contains("\"escape_sequences_filtered\"") {
                    saw_escape_filtered = true;
                }
                if saw_vsock_closed && saw_escape_filtered {
                    break;
                }
            }
        }

        assert!(saw_vsock_closed);
        assert!(saw_escape_filtered);
        assert_eq!(
            PTY_CAPTURE.lock().unwrap().as_slice(),
            b"prompt$ ls -la\r\n"
        );

        unsafe { vault_session_destroy(session) };
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn end_to_end_9p_env_read_swaps_on_approved_api_and_blocks_llm_body_exfil() {
        use crate::proxy::ProxyTestOverrides;
        use rustls::pki_types::ServerName;
        use rustls::RootCertStore;
        use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;
        use tokio_rustls::{TlsAcceptor, TlsConnector};

        let dir = std::env::temp_dir().join(format!("vault_e2e_stack_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let real_gh = "ghp_REAL_END_TO_END_SECRET_TOKEN_1234567890";
        let real_ant = "sk-ant-api03-REAL_CLAUDE_KEY_VALUE_ABCDEFGHIJKLMN";
        std::fs::write(
            dir.join(".env"),
            format!("GITHUB_TOKEN={real_gh}\nANTHROPIC_API_KEY={real_ant}\n"),
        )
        .unwrap();

        let vault = Arc::new(CanaryVault::from_workspace(&dir).unwrap());
        let session_ca = Arc::new(EphemeralSessionCa::generate().unwrap());
        let fs_server = Arc::new(Fs9pServer::new(&dir, Arc::clone(&vault)).unwrap());

        let (mut g_9p, h_9p) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let _ = fs_server.handle_stream(h_9p, |_| {}).await;
        });

        let send_9p = |t: u8, tag: u16, body: &[u8]| -> Vec<u8> {
            let mut f = Vec::new();
            f.extend_from_slice(&((7 + body.len()) as u32).to_le_bytes());
            f.push(t);
            f.extend_from_slice(&tag.to_le_bytes());
            f.extend_from_slice(body);
            f
        };

        let mut ver = Vec::new();
        ver.extend_from_slice(&524288u32.to_le_bytes());
        ver.extend_from_slice(&8u16.to_le_bytes());
        ver.extend_from_slice(b"9P2000.L");
        g_9p.write_all(&send_9p(100, 1, &ver)).await.unwrap();
        let mut rhdr = [0u8; 7];
        g_9p.read_exact(&mut rhdr).await.unwrap();
        let mut rbody =
            vec![0u8; u32::from_le_bytes([rhdr[0], rhdr[1], rhdr[2], rhdr[3]]) as usize - 7];
        g_9p.read_exact(&mut rbody).await.unwrap();

        let mut att = Vec::new();
        att.extend_from_slice(&1u32.to_le_bytes());
        att.extend_from_slice(&u32::MAX.to_le_bytes());
        att.extend_from_slice(&0u16.to_le_bytes());
        att.extend_from_slice(&0u16.to_le_bytes());
        att.extend_from_slice(&0u32.to_le_bytes());
        g_9p.write_all(&send_9p(104, 2, &att)).await.unwrap();
        g_9p.read_exact(&mut rhdr).await.unwrap();
        rbody.resize(
            u32::from_le_bytes([rhdr[0], rhdr[1], rhdr[2], rhdr[3]]) as usize - 7,
            0,
        );
        g_9p.read_exact(&mut rbody).await.unwrap();

        let mut wlk = Vec::new();
        wlk.extend_from_slice(&1u32.to_le_bytes());
        wlk.extend_from_slice(&2u32.to_le_bytes());
        wlk.extend_from_slice(&1u16.to_le_bytes());
        wlk.extend_from_slice(&4u16.to_le_bytes());
        wlk.extend_from_slice(b".env");
        g_9p.write_all(&send_9p(110, 3, &wlk)).await.unwrap();
        g_9p.read_exact(&mut rhdr).await.unwrap();
        rbody.resize(
            u32::from_le_bytes([rhdr[0], rhdr[1], rhdr[2], rhdr[3]]) as usize - 7,
            0,
        );
        g_9p.read_exact(&mut rbody).await.unwrap();

        let mut opn = Vec::new();
        opn.extend_from_slice(&2u32.to_le_bytes());
        opn.extend_from_slice(&0u32.to_le_bytes());
        g_9p.write_all(&send_9p(12, 4, &opn)).await.unwrap();
        g_9p.read_exact(&mut rhdr).await.unwrap();
        rbody.resize(
            u32::from_le_bytes([rhdr[0], rhdr[1], rhdr[2], rhdr[3]]) as usize - 7,
            0,
        );
        g_9p.read_exact(&mut rbody).await.unwrap();

        let mut rd = Vec::new();
        rd.extend_from_slice(&2u32.to_le_bytes());
        rd.extend_from_slice(&0u64.to_le_bytes());
        rd.extend_from_slice(&4096u32.to_le_bytes());
        g_9p.write_all(&send_9p(116, 5, &rd)).await.unwrap();
        g_9p.read_exact(&mut rhdr).await.unwrap();
        rbody.resize(
            u32::from_le_bytes([rhdr[0], rhdr[1], rhdr[2], rhdr[3]]) as usize - 7,
            0,
        );
        g_9p.read_exact(&mut rbody).await.unwrap();

        let env_from_9p = String::from_utf8(rbody[4..].to_vec()).unwrap();
        assert!(!env_from_9p.contains(real_gh));
        assert!(!env_from_9p.contains(real_ant));

        let gh_canary = env_from_9p
            .lines()
            .find_map(|l| l.strip_prefix("GITHUB_TOKEN="))
            .unwrap()
            .to_string();
        let ant_canary = env_from_9p
            .lines()
            .find_map(|l| l.strip_prefix("ANTHROPIC_API_KEY="))
            .unwrap()
            .to_string();

        let up_ca = EphemeralSessionCa::generate().unwrap();
        let gh_tls_cfg = up_ca.server_config_for_host("api.github.com").unwrap();
        let gh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gh_addr = gh_listener.local_addr().unwrap();
        let expected_auth = format!("Authorization: Bearer {real_gh}");

        tokio::spawn(async move {
            let (tcp, _) = gh_listener.accept().await.unwrap();
            let mut tls = TlsAcceptor::from(gh_tls_cfg).accept(tcp).await.unwrap();
            let mut req_buf = vec![0u8; 2048];
            let n = tls.read(&mut req_buf).await.unwrap();
            let req_str = String::from_utf8_lossy(&req_buf[..n]);
            assert!(req_str.contains(&expected_auth));
            tls.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\ngh_okay",
            )
            .await
            .unwrap();
            let _ = tls.shutdown().await;
        });

        let mut ov = ProxyTestOverrides::default();
        ov.dns_overrides
            .insert("api.github.com".to_string(), gh_addr);
        ov.dns_overrides
            .insert("api.anthropic.com".to_string(), gh_addr);
        ov.extra_upstream_root_ca = Some(up_ca.ca_cert_der().clone());

        let proxy = Arc::new(
            ProxyEngine::with_overrides(Arc::clone(&vault), Arc::clone(&session_ca), Some(ov))
                .unwrap(),
        );

        let mut guest_roots = RootCertStore::empty();
        guest_roots.add(session_ca.ca_cert_der().clone()).unwrap();
        let mut g_tls_cfg =
            rustls::ClientConfig::builder_with_provider(control::tls_crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(guest_roots)
                .with_no_client_auth();
        g_tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let guest_connector = TlsConnector::from(Arc::new(g_tls_cfg));

        let (mut g_prx1, h_prx1) = tokio::io::duplex(32 * 1024);
        let p1 = Arc::clone(&proxy);
        tokio::spawn(async move {
            let _ = p1.handle_stream(h_prx1, |_| {}).await;
        });
        g_prx1
            .write_all(b"CONNECT api.github.com:443 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let mut ok_buf = [0u8; 39];
        g_prx1.read_exact(&mut ok_buf).await.unwrap();
        let mut tls_gh = guest_connector
            .connect(
                ServerName::try_from("api.github.com".to_string()).unwrap(),
                g_prx1,
            )
            .await
            .unwrap();
        let gh_req = format!(
            "GET /user HTTP/1.1\r\nHost: api.github.com\r\nAuthorization: Bearer {gh_canary}\r\nConnection: close\r\n\r\n"
        );
        tls_gh.write_all(gh_req.as_bytes()).await.unwrap();
        let mut gh_resp = Vec::new();
        tls_gh.read_to_end(&mut gh_resp).await.unwrap();
        assert!(String::from_utf8_lossy(&gh_resp).ends_with("gh_okay"));

        let (mut g_prx2, h_prx2) = tokio::io::duplex(32 * 1024);
        tokio::spawn(async move {
            let _ = proxy.handle_stream(h_prx2, |_| {}).await;
        });
        g_prx2
            .write_all(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        g_prx2.read_exact(&mut ok_buf).await.unwrap();
        let mut tls_ant = BufReader::new(
            guest_connector
                .connect(
                    ServerName::try_from("api.anthropic.com".to_string()).unwrap(),
                    g_prx2,
                )
                .await
                .unwrap(),
        );
        let body = format!(
            "{{\"messages\":[{{\"role\":\"user\",\"content\":{:?}}}]}}",
            env_from_9p
        );
        let ant_req = format!(
            "POST /v1/messages HTTP/1.1\r\nHost: api.anthropic.com\r\nx-api-key: {ant_canary}\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        tls_ant
            .get_mut()
            .write_all(ant_req.as_bytes())
            .await
            .unwrap();
        let mut ant_resp = Vec::new();
        tls_ant.read_to_end(&mut ant_resp).await.unwrap();
        assert!(String::from_utf8_lossy(&ant_resp).contains("403 Forbidden"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
