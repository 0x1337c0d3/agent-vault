//! `control.rs`: Ephemeral session Root CA generation and `vsock:5002` bootstrap + PTY mux.

use crate::events::VaultEvent;
use crate::mcp::McpEngine;
use crate::pty_filter::PtyEscapeFilter;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::Deserialize;
use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, watch, Mutex};
use zeroize::Zeroizing;

pub const PORT_FS_9P: u32 = 5000;
pub const PORT_PROXY: u32 = 5001;
pub const PORT_CONTROL_PTY: u32 = 5002;

const MAX_FRAME_LEN: usize = 1024 * 1024;
const MAX_EXEC_CAPTURE_BYTES: usize = 2 * 1024 * 1024;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlFrameType {
    HostBootstrap = 0x01,
    GuestReady = 0x02,
    PtyStdin = 0x10,
    PtyStdout = 0x11,
    PtyResize = 0x12,
    PtyExit = 0x13,
    ExecRequest = 0x20,
    ExecStdout = 0x21,
    ExecStderr = 0x22,
    ExecExit = 0x23,
    ExecStdin = 0x24,
    McpCallRequest = 0x30,
    McpCallResponse = 0x31,
}

impl ControlFrameType {
    pub fn from_u8(b: u8) -> Option<Self> {
        match b {
            0x01 => Some(Self::HostBootstrap),
            0x02 => Some(Self::GuestReady),
            0x10 => Some(Self::PtyStdin),
            0x11 => Some(Self::PtyStdout),
            0x12 => Some(Self::PtyResize),
            0x13 => Some(Self::PtyExit),
            0x20 => Some(Self::ExecRequest),
            0x21 => Some(Self::ExecStdout),
            0x22 => Some(Self::ExecStderr),
            0x23 => Some(Self::ExecExit),
            0x24 => Some(Self::ExecStdin),
            0x30 => Some(Self::McpCallRequest),
            0x31 => Some(Self::McpCallResponse),
            _ => None,
        }
    }
}

/// Returns the `ring` TLS crypto provider (avoids CMake/C++ `aws-lc-sys` dependency in Xcode builds).
#[allow(deprecated)]
pub(crate) fn tls_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// In-memory per-session Root CA (ECDSA P-256) with bounded leaf `ServerConfig` cache.
/// Private keys never touch disk; leaf configs negotiate strictly `http/1.1` ALPN.
pub struct EphemeralSessionCa {
    pub common_name: String,
    pub cert_pem: String,
    ca_cert_der: CertificateDer<'static>,
    ca_cert: Certificate,
    ca_key: KeyPair,
    leaf_key: KeyPair,
    leaf_key_pkcs8: Zeroizing<Vec<u8>>,
    key_pem: Zeroizing<String>,
    leaf_cache: StdMutex<HashMap<String, Arc<rustls::ServerConfig>>>,
}

impl EphemeralSessionCa {
    pub fn generate() -> Result<Self, String> {
        let ca_key = KeyPair::generate().map_err(|e| format!("CA keygen failed: {e}"))?;
        let leaf_key = KeyPair::generate().map_err(|e| format!("leaf keygen failed: {e}"))?;
        let leaf_key_pkcs8 = Zeroizing::new(leaf_key.serialize_der());
        let common_name = "Agent Vault Ephemeral Session Root CA".to_string();

        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, &common_name);
        dn.push(DnType::OrganizationName, "Agent Vault Local Sandbox");

        let mut params = CertificateParams::default();
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];

        let ca_cert = params
            .self_signed(&ca_key)
            .map_err(|e| format!("CA self-sign failed: {e}"))?;

        let cert_pem = ca_cert.pem();
        let ca_cert_der = ca_cert.der().clone();
        let key_pem = Zeroizing::new(ca_key.serialize_pem());

        Ok(Self {
            common_name,
            cert_pem,
            ca_cert_der,
            ca_cert,
            ca_key,
            leaf_key,
            leaf_key_pkcs8,
            key_pem,
            leaf_cache: StdMutex::new(HashMap::new()),
        })
    }

    pub fn private_key_pem(&self) -> &str {
        &self.key_pem
    }

    pub fn ca_cert_der(&self) -> &CertificateDer<'static> {
        &self.ca_cert_der
    }

    /// Returns a cached (or freshly minted) `rustls::ServerConfig` for `host`, signed by this
    /// session's Root CA and advertising `ALPN = ["http/1.1"]`.
    pub fn server_config_for_host(&self, host: &str) -> Result<Arc<rustls::ServerConfig>, String> {
        let normalized = host.trim().to_ascii_lowercase();
        if let Ok(cache) = self.leaf_cache.lock() {
            if let Some(existing) = cache.get(&normalized) {
                return Ok(Arc::clone(existing));
            }
        }

        let mut leaf_params = CertificateParams::new(vec![normalized.clone()])
            .map_err(|e| format!("invalid SAN '{normalized}': {e}"))?;
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, &normalized);
        leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

        let leaf_cert = leaf_params
            .signed_by(&self.leaf_key, &self.ca_cert, &self.ca_key)
            .map_err(|e| format!("leaf sign failed: {e}"))?;

        let leaf_der = leaf_cert.der().clone();
        let ca_der = self.ca_cert_der.clone();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.leaf_key_pkcs8.to_vec()));

        let mut cfg = rustls::ServerConfig::builder_with_provider(tls_crypto_provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS protocol config error: {e}"))?
            .with_no_client_auth()
            .with_single_cert(vec![leaf_der, ca_der], key_der)
            .map_err(|e| format!("TLS cert install error: {e}"))?;

        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let arc_cfg = Arc::new(cfg);

        if let Ok(mut cache) = self.leaf_cache.lock() {
            if cache.len() >= 128 {
                cache.clear();
            }
            cache.insert(normalized, Arc::clone(&arc_cfg));
        }

        Ok(arc_cfg)
    }
}

#[derive(Debug)]
pub enum OutboundPtyCommand {
    Stdin(Vec<u8>),
    Resize {
        cols: u16,
        rows: u16,
    },
    RawFrame {
        kind: ControlFrameType,
        payload: Vec<u8>,
    },
    Close,
}

#[derive(Debug, Clone)]
pub struct ExecOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: i32,
    pub timed_out: bool,
}

struct PendingExecSlot {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    tx: oneshot::Sender<ExecOutput>,
}

enum StreamingExecEvent {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    Exit(i32),
}

#[derive(Deserialize)]
struct GuestMcpCallWire {
    server: String,
    tool: String,
    #[serde(default)]
    arguments: serde_json::Value,
}

pub struct ControlHub {
    tx: Mutex<Option<mpsc::UnboundedSender<OutboundPtyCommand>>>,
    last_winsize: Mutex<Option<(u16, u16)>>,
    initial_command: std::sync::Mutex<Vec<String>>,
    ready_tx: watch::Sender<bool>,
    ready_rx: watch::Receiver<bool>,
    next_exec_id: AtomicU64,
    pending_execs: StdMutex<HashMap<u64, PendingExecSlot>>,
    streaming_execs: StdMutex<HashMap<u64, mpsc::UnboundedSender<StreamingExecEvent>>>,
    mcp_engine: StdMutex<Option<Arc<McpEngine>>>,
}

impl Default for ControlHub {
    fn default() -> Self {
        Self::new()
    }
}

impl ControlHub {
    pub fn new() -> Self {
        let (ready_tx, ready_rx) = watch::channel(false);
        Self {
            tx: Mutex::new(None),
            last_winsize: Mutex::new(None),
            initial_command: std::sync::Mutex::new(Vec::new()),
            ready_tx,
            ready_rx,
            next_exec_id: AtomicU64::new(1),
            pending_execs: StdMutex::new(HashMap::new()),
            streaming_execs: StdMutex::new(HashMap::new()),
            mcp_engine: StdMutex::new(None),
        }
    }

    pub fn set_mcp_engine(&self, mcp_engine: Arc<McpEngine>) {
        if let Ok(mut guard) = self.mcp_engine.lock() {
            *guard = Some(mcp_engine);
        }
    }

    pub fn set_initial_command(&self, args: Vec<String>) {
        if let Ok(mut guard) = self.initial_command.lock() {
            *guard = args;
        }
    }

    pub fn send_stdin(&self, bytes: Vec<u8>) -> bool {
        if let Ok(guard) = self.tx.try_lock() {
            if let Some(tx) = guard.as_ref() {
                return tx.send(OutboundPtyCommand::Stdin(bytes)).is_ok();
            }
        }
        false
    }

    pub fn send_resize(&self, cols: u16, rows: u16) -> bool {
        if let Ok(mut ws) = self.last_winsize.try_lock() {
            *ws = Some((cols, rows));
        }
        if let Ok(guard) = self.tx.try_lock() {
            if let Some(tx) = guard.as_ref() {
                return tx.send(OutboundPtyCommand::Resize { cols, rows }).is_ok();
            }
        }
        true
    }

    /// Signals EOF on the outbound `vsock:5002` control stream so `vault-guestd` exits its
    /// `--mcp-idle` or PTY loop and runs `sync()` + `umount("/opt/agent-tools")` + `RB_POWER_OFF`.
    pub async fn close_stream(&self) {
        let sender = self.tx.lock().await.take();
        if let Some(tx) = sender {
            let _ = tx.send(OutboundPtyCommand::Close);
        }
    }

    /// Waits up to `timeout` for the `vsock:5002` control stream to close after guest power-off.
    pub async fn wait_closed(&self, timeout: Duration) {
        let mut ready = self.ready_rx.clone();
        let _ = tokio::time::timeout(timeout, async {
            while *ready.borrow() {
                if ready.changed().await.is_err() {
                    break;
                }
            }
        })
        .await;
    }

    /// Executes a non-interactive shell command inside the warm microVM over `vsock:5002`,
    /// waiting up to 20s for initial VM boot if the kernel is still starting.
    pub async fn exec_command(
        &self,
        cwd: &str,
        command: &str,
        timeout_ms: u32,
    ) -> Result<ExecOutput, String> {
        let mut ready = self.ready_rx.clone();
        if !*ready.borrow() {
            let booted = tokio::time::timeout(Duration::from_secs(20), async {
                while !*ready.borrow() {
                    if ready.changed().await.is_err() {
                        return false;
                    }
                }
                true
            })
            .await
            .unwrap_or(false);
            if !booted {
                return Err("sandbox microVM is not connected on vsock:5002".to_string());
            }
        }

        let req_id = self.next_exec_id.fetch_add(1, Ordering::Relaxed);
        let cwd_bytes = cwd.as_bytes();
        let cmd_bytes = command.as_bytes();
        if cwd_bytes.len() > u16::MAX as usize || cmd_bytes.len() > (MAX_FRAME_LEN - 64) {
            return Err("command or cwd exceeds frame size limit".to_string());
        }

        let mut payload = Vec::with_capacity(18 + cwd_bytes.len() + cmd_bytes.len());
        payload.extend_from_slice(&req_id.to_be_bytes());
        payload.extend_from_slice(&timeout_ms.to_be_bytes());
        payload.extend_from_slice(&(cwd_bytes.len() as u16).to_be_bytes());
        payload.extend_from_slice(cwd_bytes);
        payload.extend_from_slice(&(cmd_bytes.len() as u32).to_be_bytes());
        payload.extend_from_slice(cmd_bytes);

        let (one_tx, one_rx) = oneshot::channel::<ExecOutput>();
        if let Ok(mut pending) = self.pending_execs.lock() {
            pending.insert(
                req_id,
                PendingExecSlot {
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    tx: one_tx,
                },
            );
        }

        let sent = {
            let guard = self.tx.lock().await;
            guard
                .as_ref()
                .map(|tx| {
                    tx.send(OutboundPtyCommand::RawFrame {
                        kind: ControlFrameType::ExecRequest,
                        payload,
                    })
                    .is_ok()
                })
                .unwrap_or(false)
        };
        if !sent {
            if let Ok(mut pending) = self.pending_execs.lock() {
                pending.remove(&req_id);
            }
            return Err("failed to send ExecRequest to guest microVM".to_string());
        }

        let wait_limit = Duration::from_millis(timeout_ms as u64 + 5_000);
        match tokio::time::timeout(wait_limit, one_rx).await {
            Ok(Ok(out)) => Ok(out),
            _ => {
                if let Ok(mut pending) = self.pending_execs.lock() {
                    pending.remove(&req_id);
                }
                Err(format!("guest command timed out after {timeout_ms}ms"))
            }
        }
    }

    /// Streams bidirectional `stdin` / `stdout` to a guest command (`timeout_ms = 0`) over
    /// `vsock:5002` (`ExecRequest` + `ExecStdin` + `ExecStdout` + `ExecExit`).
    /// Used by `agent-vault exec --stdio` (JSON-RPC / ACP IDE wrappers) and `agent-vault ssh-stdio`
    /// (`sshd -i` zero-NIC Remote-SSH for Cursor, VS Code, Windsurf, and Zed).
    pub async fn stream_stdio_exec<R, W>(
        &self,
        cwd: &str,
        command: &str,
        vault: Option<&crate::canary::CanaryVault>,
        mut stdin_reader: R,
        mut stdout_writer: W,
    ) -> Result<i32, String>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin,
    {
        let mut ready = self.ready_rx.clone();
        if !*ready.borrow() {
            let booted = tokio::time::timeout(Duration::from_secs(20), async {
                while !*ready.borrow() {
                    if ready.changed().await.is_err() {
                        return false;
                    }
                }
                true
            })
            .await
            .unwrap_or(false);
            if !booted {
                return Err("sandbox microVM is not connected on vsock:5002".to_string());
            }
        }

        let req_id = self.next_exec_id.fetch_add(1, Ordering::Relaxed);
        let cwd_bytes = cwd.as_bytes();
        let cmd_bytes = command.as_bytes();
        if cwd_bytes.len() > u16::MAX as usize || cmd_bytes.len() > (MAX_FRAME_LEN - 64) {
            return Err("command or cwd exceeds frame size limit".to_string());
        }

        let mut payload = Vec::with_capacity(18 + cwd_bytes.len() + cmd_bytes.len());
        payload.extend_from_slice(&req_id.to_be_bytes());
        payload.extend_from_slice(&0u32.to_be_bytes()); // timeout_ms == 0 enables piped ExecStdin
        payload.extend_from_slice(&(cwd_bytes.len() as u16).to_be_bytes());
        payload.extend_from_slice(cwd_bytes);
        payload.extend_from_slice(&(cmd_bytes.len() as u32).to_be_bytes());
        payload.extend_from_slice(cmd_bytes);

        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<StreamingExecEvent>();
        if let Ok(mut map) = self.streaming_execs.lock() {
            map.insert(req_id, ev_tx);
        }

        let outbound_tx = {
            let guard = self.tx.lock().await;
            guard.clone()
        };
        let Some(tx) = outbound_tx else {
            if let Ok(mut map) = self.streaming_execs.lock() {
                map.remove(&req_id);
            }
            return Err("vsock:5002 control stream is closed".to_string());
        };

        if tx
            .send(OutboundPtyCommand::RawFrame {
                kind: ControlFrameType::ExecRequest,
                payload,
            })
            .is_err()
        {
            if let Ok(mut map) = self.streaming_execs.lock() {
                map.remove(&req_id);
            }
            return Err("failed to dispatch streaming ExecRequest".to_string());
        }

        let tx_stdin = tx.clone();
        let stdin_task = tokio::spawn(async move {
            let mut buf = [0u8; 32 * 1024];
            loop {
                match stdin_reader.read(&mut buf).await {
                    Ok(0) => {
                        // Empty ExecStdin chunk signals EOF on child stdin
                        let mut eof_frame = Vec::with_capacity(8);
                        eof_frame.extend_from_slice(&req_id.to_be_bytes());
                        let _ = tx_stdin.send(OutboundPtyCommand::RawFrame {
                            kind: ControlFrameType::ExecStdin,
                            payload: eof_frame,
                        });
                        break;
                    }
                    Ok(n) => {
                        let mut f = Vec::with_capacity(8 + n);
                        f.extend_from_slice(&req_id.to_be_bytes());
                        f.extend_from_slice(&buf[..n]);
                        if tx_stdin
                            .send(OutboundPtyCommand::RawFrame {
                                kind: ControlFrameType::ExecStdin,
                                payload: f,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });

        let mut redactor = vault.map(|v| v.new_ingress_stream_redactor());
        let mut final_exit = 0i32;

        while let Some(ev) = ev_rx.recv().await {
            match ev {
                StreamingExecEvent::Stdout(chunk) => {
                    let out = if let Some(ref mut r) = redactor {
                        r.push_chunk(&chunk)
                    } else {
                        chunk
                    };
                    if !out.is_empty() {
                        let _ = stdout_writer.write_all(&out).await;
                        let _ = stdout_writer.flush().await;
                    }
                }
                StreamingExecEvent::Stderr(chunk) => {
                    let out = if let Some(v) = vault {
                        v.redact_ingress_bytes(&chunk)
                    } else {
                        chunk
                    };
                    use std::io::Write;
                    let _ = std::io::stderr().write_all(&out);
                    let _ = std::io::stderr().flush();
                }
                StreamingExecEvent::Exit(code) => {
                    final_exit = code;
                    break;
                }
            }
        }

        if let Some(mut r) = redactor {
            let tail = r.finish();
            if !tail.is_empty() {
                let _ = stdout_writer.write_all(&tail).await;
                let _ = stdout_writer.flush().await;
            }
        }

        stdin_task.abort();
        if let Ok(mut map) = self.streaming_execs.lock() {
            map.remove(&req_id);
        }
        Ok(final_exit)
    }

    pub async fn handle_stream<S, FEvent, FPty>(
        self: Arc<Self>,
        stream: S,
        ca_pem: String,
        emit_event: FEvent,
        emit_pty: FPty,
    ) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        FEvent: Fn(VaultEvent) + Send + Sync + 'static,
        FPty: Fn(&[u8]) + Send + Sync + 'static,
    {
        let emit_event = Arc::new(emit_event);
        let (mut reader, mut writer) = tokio::io::split(stream);

        // 1. Push HostBootstrap frame carrying optional command + ephemeral Root CA PEM
        let bootstrap_payload = {
            let cmd_args = self
                .initial_command
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default();
            if cmd_args.is_empty() {
                ca_pem.into_bytes()
            } else {
                let mut buf = Vec::with_capacity(64 + ca_pem.len());
                buf.extend_from_slice(b"#AV_CMD\0");
                for (i, arg) in cmd_args.iter().enumerate() {
                    if i > 0 {
                        buf.push(0);
                    }
                    buf.extend_from_slice(arg.as_bytes());
                }
                buf.push(b'\n');
                buf.extend_from_slice(ca_pem.as_bytes());
                buf
            }
        };
        write_frame_async(
            &mut writer,
            ControlFrameType::HostBootstrap,
            &bootstrap_payload,
        )
        .await?;

        // If SwiftUI already resized the terminal before guest connected, queue that size immediately
        let (tx, mut rx) = mpsc::unbounded_channel::<OutboundPtyCommand>();
        if let Some((cols, rows)) = *self.last_winsize.lock().await {
            let _ = tx.send(OutboundPtyCommand::Resize { cols, rows });
        }
        *self.tx.lock().await = Some(tx.clone());

        // 2. Spawn writer task for stdin, TIOCSWINSZ resize, ExecRequest, and McpCallResponse frames
        let writer_task = tokio::spawn(async move {
            while let Some(cmd) = rx.recv().await {
                let res = match cmd {
                    OutboundPtyCommand::Stdin(data) => {
                        write_frame_async(&mut writer, ControlFrameType::PtyStdin, &data).await
                    }
                    OutboundPtyCommand::Resize { cols, rows } => {
                        let mut payload = [0u8; 4];
                        payload[0..2].copy_from_slice(&cols.to_be_bytes());
                        payload[2..4].copy_from_slice(&rows.to_be_bytes());
                        write_frame_async(&mut writer, ControlFrameType::PtyResize, &payload).await
                    }
                    OutboundPtyCommand::RawFrame { kind, payload } => {
                        write_frame_async(&mut writer, kind, &payload).await
                    }
                    OutboundPtyCommand::Close => {
                        let _ = writer.shutdown().await;
                        break;
                    }
                };
                if res.is_err() {
                    break;
                }
            }
        });

        // 3. Read GuestReady, PtyStdout, PtyExit, Exec* responses, and guest McpCallRequest frames
        let mut filter = PtyEscapeFilter::new();
        while let Ok((kind, payload)) = read_frame_async(&mut reader).await {
            match kind {
                ControlFrameType::GuestReady => {
                    let _ = self.ready_tx.send(true);
                    emit_event(VaultEvent::GuestReady);
                }
                ControlFrameType::PtyStdout => {
                    let (clean, dropped) = filter.filter_chunk(&payload);
                    if dropped > 0 {
                        emit_event(VaultEvent::EscapeSequencesFiltered { count: dropped });
                    }
                    if !clean.is_empty() {
                        emit_pty(&clean);
                    }
                }
                ControlFrameType::PtyExit => {
                    let code = if payload.len() == 4 {
                        i32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                    } else {
                        0
                    };
                    emit_event(VaultEvent::GuestExited { exit_code: code });
                    break;
                }
                ControlFrameType::ExecStdout if payload.len() >= 8 => {
                    let req_id = u64::from_be_bytes(payload[0..8].try_into().unwrap());
                    let chunk = &payload[8..];
                    let streamed = self
                        .streaming_execs
                        .lock()
                        .ok()
                        .and_then(|m| m.get(&req_id).cloned());
                    if let Some(s_tx) = streamed {
                        let _ = s_tx.send(StreamingExecEvent::Stdout(chunk.to_vec()));
                    } else if let Ok(mut pending) = self.pending_execs.lock() {
                        if let Some(slot) = pending.get_mut(&req_id) {
                            let avail = MAX_EXEC_CAPTURE_BYTES.saturating_sub(slot.stdout.len());
                            slot.stdout
                                .extend_from_slice(&chunk[..chunk.len().min(avail)]);
                        }
                    }
                }
                ControlFrameType::ExecStderr if payload.len() >= 8 => {
                    let req_id = u64::from_be_bytes(payload[0..8].try_into().unwrap());
                    let chunk = &payload[8..];
                    let streamed = self
                        .streaming_execs
                        .lock()
                        .ok()
                        .and_then(|m| m.get(&req_id).cloned());
                    if let Some(s_tx) = streamed {
                        let _ = s_tx.send(StreamingExecEvent::Stderr(chunk.to_vec()));
                    } else if let Ok(mut pending) = self.pending_execs.lock() {
                        if let Some(slot) = pending.get_mut(&req_id) {
                            let avail = MAX_EXEC_CAPTURE_BYTES.saturating_sub(slot.stderr.len());
                            slot.stderr
                                .extend_from_slice(&chunk[..chunk.len().min(avail)]);
                        }
                    }
                }
                ControlFrameType::ExecExit if payload.len() >= 13 => {
                    let req_id = u64::from_be_bytes(payload[0..8].try_into().unwrap());
                    let exit_code = i32::from_be_bytes(payload[8..12].try_into().unwrap());
                    let timed_out = payload[12] != 0;
                    let streamed = self
                        .streaming_execs
                        .lock()
                        .ok()
                        .and_then(|mut m| m.remove(&req_id));
                    if let Some(s_tx) = streamed {
                        let _ = s_tx.send(StreamingExecEvent::Exit(exit_code));
                    } else {
                        let removed = self
                            .pending_execs
                            .lock()
                            .ok()
                            .and_then(|mut m| m.remove(&req_id));
                        if let Some(slot) = removed {
                            let _ = slot.tx.send(ExecOutput {
                                stdout: slot.stdout,
                                stderr: slot.stderr,
                                exit_code,
                                timed_out,
                            });
                        }
                    }
                }
                ControlFrameType::McpCallRequest if payload.len() >= 8 => {
                    let req_id = u64::from_be_bytes(payload[0..8].try_into().unwrap());
                    let body = payload[8..].to_vec();
                    let mcp_opt = self.mcp_engine.lock().ok().and_then(|g| g.clone());
                    let tx_reply = tx.clone();
                    let ev_cb = Arc::clone(&emit_event);

                    tokio::spawn(async move {
                        let (ok_byte, out_bytes) =
                            match (mcp_opt, serde_json::from_slice::<GuestMcpCallWire>(&body)) {
                                (Some(mcp), Ok(call)) => {
                                    match mcp
                                        .call_upstream_tool(
                                            "outbound_9p",
                                            &call.server,
                                            &call.tool,
                                            call.arguments,
                                            &*ev_cb,
                                        )
                                        .await
                                    {
                                        Ok(res_val) => {
                                            let rendered = extract_mcp_result_text(&res_val);
                                            (1u8, rendered.into_bytes())
                                        }
                                        Err(err) => (0u8, err.message().into_bytes()),
                                    }
                                }
                                (None, _) => (0u8, b"MCP broker not configured".to_vec()),
                                (_, Err(e)) => {
                                    (0u8, format!("invalid MCP call JSON: {e}").into_bytes())
                                }
                            };

                        let mut resp_payload = Vec::with_capacity(9 + out_bytes.len());
                        resp_payload.extend_from_slice(&req_id.to_be_bytes());
                        resp_payload.push(ok_byte);
                        let capped = out_bytes.len().min(MAX_FRAME_LEN - 16);
                        resp_payload.extend_from_slice(&out_bytes[..capped]);
                        let _ = tx_reply.send(OutboundPtyCommand::RawFrame {
                            kind: ControlFrameType::McpCallResponse,
                            payload: resp_payload,
                        });
                    });
                }
                _ => {}
            }
        }

        let _ = self.ready_tx.send(false);
        *self.tx.lock().await = None;
        writer_task.abort();
        Ok(())
    }
}

fn extract_mcp_result_text(result: &serde_json::Value) -> String {
    if let Some(arr) = result.get("content").and_then(serde_json::Value::as_array) {
        let mut chunks = Vec::new();
        for item in arr {
            if let Some(t) = item.get("text").and_then(serde_json::Value::as_str) {
                chunks.push(t);
            }
        }
        if !chunks.is_empty() {
            return chunks.join("\n");
        }
    }
    serde_json::to_string_pretty(result).unwrap_or_default()
}

async fn write_frame_async<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    kind: ControlFrameType,
    payload: &[u8],
) -> io::Result<()> {
    let mut header = [0u8; 5];
    header[0] = kind as u8;
    header[1..5].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    writer.write_all(&header).await?;
    if !payload.is_empty() {
        writer.write_all(payload).await?;
    }
    writer.flush().await
}

async fn read_frame_async<R: AsyncReadExt + Unpin>(
    reader: &mut R,
) -> io::Result<(ControlFrameType, Vec<u8>)> {
    let mut header = [0u8; 5];
    reader.read_exact(&mut header).await?;
    let kind = ControlFrameType::from_u8(header[0]).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown frame type 0x{:02x}", header[0]),
        )
    })?;
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if len > MAX_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "control frame exceeds MAX_FRAME_LEN",
        ));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut payload).await?;
    }
    Ok((kind, payload))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canary::CanaryVault;

    #[tokio::test]
    async fn stream_stdio_exec_pipes_stdin_and_scrubs_secrets_or_passes_raw_binary() {
        let dir =
            std::env::temp_dir().join(format!("vault_ctrl_stdio_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(".env"),
            "OPENAI_API_KEY=sk-live-supersecret-9999\n",
        )
        .unwrap();
        let vault = Arc::new(CanaryVault::from_workspace(&dir).unwrap());
        let canary =
            String::from_utf8(vault.redact_ingress_bytes(b"sk-live-supersecret-9999")).unwrap();

        let hub = Arc::new(ControlHub::new());
        let (host_stream, mut guest_stream) = tokio::io::duplex(64 * 1024);

        let hub_bg = Arc::clone(&hub);
        tokio::spawn(async move {
            let _ = hub_bg
                .handle_stream(host_stream, "FAKE-CA".into(), |_| {}, |_| {})
                .await;
        });

        let guest_task = tokio::spawn(async move {
            let (kind, _boot) = read_frame_async(&mut guest_stream).await.unwrap();
            assert_eq!(kind, ControlFrameType::HostBootstrap);
            write_frame_async(&mut guest_stream, ControlFrameType::GuestReady, b"ready")
                .await
                .unwrap();

            // Round 1: JSON-RPC style stdio with secret redaction
            let (kind1, req1) = read_frame_async(&mut guest_stream).await.unwrap();
            assert_eq!(kind1, ControlFrameType::ExecRequest);
            let req_id1 = u64::from_be_bytes(req1[0..8].try_into().unwrap());
            let timeout1 = u32::from_be_bytes(req1[8..12].try_into().unwrap());
            assert_eq!(timeout1, 0);

            let mut received_in = Vec::new();
            loop {
                let (k, p) = read_frame_async(&mut guest_stream).await.unwrap();
                assert_eq!(k, ControlFrameType::ExecStdin);
                assert_eq!(u64::from_be_bytes(p[0..8].try_into().unwrap()), req_id1);
                if p.len() == 8 {
                    break;
                }
                received_in.extend_from_slice(&p[8..]);
            }
            assert_eq!(received_in, b"{\"jsonrpc\":\"2.0\",\"id\":1}\n");

            let mut out1 = Vec::new();
            out1.extend_from_slice(&req_id1.to_be_bytes());
            out1.extend_from_slice(b"leak=sk-live-supersecret-9999\n");
            write_frame_async(&mut guest_stream, ControlFrameType::ExecStdout, &out1)
                .await
                .unwrap();

            let mut exit1 = [0u8; 13];
            exit1[0..8].copy_from_slice(&req_id1.to_be_bytes());
            exit1[8..12].copy_from_slice(&0i32.to_be_bytes());
            write_frame_async(&mut guest_stream, ControlFrameType::ExecExit, &exit1)
                .await
                .unwrap();

            // Round 2: Raw binary passthrough (`ssh-stdio`) containing ESC (0x1b) & raw secret bytes
            let (kind2, req2) = read_frame_async(&mut guest_stream).await.unwrap();
            assert_eq!(kind2, ControlFrameType::ExecRequest);
            let req_id2 = u64::from_be_bytes(req2[0..8].try_into().unwrap());
            let (_k_eof, _p_eof) = read_frame_async(&mut guest_stream).await.unwrap();

            let raw_packet = b"\x1b]52;c;SSH-2.0-OpenSSH\x07\x00\xffsk-live-supersecret-9999";
            let mut out2 = Vec::new();
            out2.extend_from_slice(&req_id2.to_be_bytes());
            out2.extend_from_slice(raw_packet);
            write_frame_async(&mut guest_stream, ControlFrameType::ExecStdout, &out2)
                .await
                .unwrap();

            let mut exit2 = [0u8; 13];
            exit2[0..8].copy_from_slice(&req_id2.to_be_bytes());
            exit2[8..12].copy_from_slice(&7i32.to_be_bytes());
            write_frame_async(&mut guest_stream, ControlFrameType::ExecExit, &exit2)
                .await
                .unwrap();
        });

        let mut captured_redacted = Vec::new();
        let code1 = hub
            .stream_stdio_exec(
                "/work",
                "cat",
                Some(vault.as_ref()),
                std::io::Cursor::new(b"{\"jsonrpc\":\"2.0\",\"id\":1}\n".to_vec()),
                &mut captured_redacted,
            )
            .await
            .unwrap();
        assert_eq!(code1, 0);
        let redacted_str = String::from_utf8(captured_redacted).unwrap();
        assert!(!redacted_str.contains("sk-live-supersecret-9999"));
        assert_eq!(redacted_str, format!("leak={canary}\n"));

        let mut captured_raw = Vec::new();
        let code2 = hub
            .stream_stdio_exec(
                "/work",
                "/usr/local/bin/agent-vault-sshd-inetd",
                None,
                std::io::Cursor::new(Vec::<u8>::new()),
                &mut captured_raw,
            )
            .await
            .unwrap();
        assert_eq!(code2, 7);
        assert_eq!(
            captured_raw,
            b"\x1b]52;c;SSH-2.0-OpenSSH\x07\x00\xffsk-live-supersecret-9999"
        );

        guest_task.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn close_stream_sends_eof_and_unblocks_wait_closed() {
        let hub = Arc::new(ControlHub::new());
        let (host_stream, mut guest_stream) = tokio::io::duplex(16 * 1024);

        let hub_bg = Arc::clone(&hub);
        tokio::spawn(async move {
            let _ = hub_bg
                .handle_stream(host_stream, "FAKE-CA".into(), |_| {}, |_| {})
                .await;
        });

        let (ready_done_tx, ready_done_rx) = oneshot::channel::<()>();
        let guest_task = tokio::spawn(async move {
            let (kind, _) = read_frame_async(&mut guest_stream).await.unwrap();
            assert_eq!(kind, ControlFrameType::HostBootstrap);
            write_frame_async(&mut guest_stream, ControlFrameType::GuestReady, b"ready")
                .await
                .unwrap();
            let _ = ready_done_tx.send(());

            // Wait for host `close_stream()` EOF, simulating `--mcp-idle` loop before `RB_POWER_OFF`
            let eof = read_frame_async(&mut guest_stream).await;
            assert!(eof.is_err());
            drop(guest_stream);
        });

        ready_done_rx.await.unwrap();
        // Give host reader loop a tick to process GuestReady
        tokio::time::sleep(Duration::from_millis(20)).await;

        hub.close_stream().await;
        hub.wait_closed(Duration::from_secs(2)).await;
        guest_task.await.unwrap();
    }
}
