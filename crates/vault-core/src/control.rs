//! `control.rs`: Ephemeral session Root CA generation and `vsock:5002` bootstrap + PTY mux.

use crate::events::VaultEvent;
use crate::pty_filter::PtyEscapeFilter;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex as StdMutex};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, Mutex};
use zeroize::Zeroizing;

pub const PORT_FS_9P: u32 = 5000;
pub const PORT_PROXY: u32 = 5001;
pub const PORT_CONTROL_PTY: u32 = 5002;

const MAX_FRAME_LEN: usize = 1024 * 1024;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlFrameType {
    HostBootstrap = 0x01,
    GuestReady = 0x02,
    PtyStdin = 0x10,
    PtyStdout = 0x11,
    PtyResize = 0x12,
    PtyExit = 0x13,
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
    Resize { cols: u16, rows: u16 },
}

pub struct ControlHub {
    tx: Mutex<Option<mpsc::UnboundedSender<OutboundPtyCommand>>>,
    last_winsize: Mutex<Option<(u16, u16)>>,
    initial_command: std::sync::Mutex<Vec<String>>,
}

impl Default for ControlHub {
    fn default() -> Self {
        Self::new()
    }
}

impl ControlHub {
    pub fn new() -> Self {
        Self {
            tx: Mutex::new(None),
            last_winsize: Mutex::new(None),
            initial_command: std::sync::Mutex::new(Vec::new()),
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
        *self.tx.lock().await = Some(tx);

        // 2. Spawn writer task for stdin + TIOCSWINSZ resize frames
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
                };
                if res.is_err() {
                    break;
                }
            }
        });

        // 3. Read GuestReady, PtyStdout (sanitized through PtyEscapeFilter!), and PtyExit
        let mut filter = PtyEscapeFilter::new();
        while let Ok((kind, payload)) = read_frame_async(&mut reader).await {
            match kind {
                ControlFrameType::GuestReady => {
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
                _ => {}
            }
        }

        *self.tx.lock().await = None;
        writer_task.abort();
        Ok(())
    }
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
