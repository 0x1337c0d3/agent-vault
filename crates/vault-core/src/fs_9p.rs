//! `fs_9p.rs`: Cross-platform capability-confined `9P2000.L` server over `vsock:5000`.
//!
//! Powered by [`cap_std::fs::Dir`] so the exact same 9P2000.L engine runs confined on:
//! - **macOS** (`openat` + `O_NOFOLLOW` confinement on APFS)
//! - **Linux** (`openat2` + `RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS` on ext4/xfs/btrfs)
//! - **Windows** (`NtCreateFile` root-HANDLE confinement + `FILE_OPEN_REPARSE_POINT` blocking NTFS junctions/escapes)
//!
//! Security Guarantees:
//! 1. **Capability Confinement**: Opens `workspace_root` once into a `cap_std::fs::Dir`. No path,
//!    `..` walk, or symlink/junction can escape above `/work`.
//! 2. **Transparent `.env` Canary Shadowing & `QID.version`**: `.env*` reads serve synthetic
//!    byte-length-identical buffers from `CanaryVault`; mutations return `LINUX_EACCES`.
//! 3. **`.git` & `.husky` Host-RCE Shield**: Blocks writes/creates/renames/unlinks/links on
//!    `.git/hooks/**`, `.git/config*`, `.git/info/**`, `.git/modules/**`, and `.husky/**`.

use crate::canary::{
    is_pem_filename, is_shadowable_secret_filename, is_unconditionally_locked_secret_path,
    pem_bytes_contain_private_key, CanaryVault,
};
use crate::events::VaultEvent;
use cap_std::ambient_authority;
use cap_std::fs::{Dir, Metadata, OpenOptions};
use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::UNIX_EPOCH;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

pub const DEFAULT_MAX_MSIZE: u32 = 512 * 1024;
const HEADER_SIZE: usize = 7;
const V9FS_MAGIC: u32 = 0x0102_1997;

// 9P2000.L Message Opcodes
const P9_RLERROR: u8 = 7;
const P9_TSTATFS: u8 = 8;
const P9_RSTATFS: u8 = 9;
const P9_TLOPEN: u8 = 12;
const P9_RLOPEN: u8 = 13;
const P9_TLCREATE: u8 = 14;
const P9_RLCREATE: u8 = 15;
const P9_TSYMLINK: u8 = 16;
const P9_RSYMLINK: u8 = 17;
const P9_TMKNOD: u8 = 18;
const P9_TRENAME: u8 = 20;
const P9_RRENAME: u8 = 21;
const P9_TREADLINK: u8 = 22;
const P9_RREADLINK: u8 = 23;
const P9_TGETATTR: u8 = 24;
const P9_RGETATTR: u8 = 25;
const P9_TSETATTR: u8 = 26;
const P9_RSETATTR: u8 = 27;
const P9_TXATTRWALK: u8 = 30;
const P9_TXATTRCREATE: u8 = 32;
const P9_TREADDIR: u8 = 40;
const P9_RREADDIR: u8 = 41;
const P9_TFSYNC: u8 = 50;
const P9_RFSYNC: u8 = 51;
const P9_TLOCK: u8 = 52;
const P9_RLOCK: u8 = 53;
const P9_TGETLOCK: u8 = 54;
const P9_RGETLOCK: u8 = 55;
const P9_TLINK: u8 = 70;
const P9_RLINK: u8 = 71;
const P9_TMKDIR: u8 = 72;
const P9_RMKDIR: u8 = 73;
const P9_TRENAMEAT: u8 = 74;
const P9_RRENAMEAT: u8 = 75;
const P9_TUNLINKAT: u8 = 76;
const P9_RUNLINKAT: u8 = 77;
const P9_TVERSION: u8 = 100;
const P9_RVERSION: u8 = 101;
const P9_TAUTH: u8 = 102;
const P9_TATTACH: u8 = 104;
const P9_RATTACH: u8 = 105;
const P9_TFLUSH: u8 = 108;
const P9_RFLUSH: u8 = 109;
const P9_TWALK: u8 = 110;
const P9_RWALK: u8 = 111;
const P9_TREAD: u8 = 116;
const P9_RREAD: u8 = 117;
const P9_TWRITE: u8 = 118;
const P9_RWRITE: u8 = 119;
const P9_TCLUNK: u8 = 120;
const P9_RCLUNK: u8 = 121;
const P9_TREMOVE: u8 = 122;
const P9_RREMOVE: u8 = 123;

// Qid types
const QTDIR: u8 = 0x80;
const QTSYMLINK: u8 = 0x02;
const QTFILE: u8 = 0x00;

// POSIX mode & dirent constants (OS-independent values for the Linux guest)
const S_IFMT_MASK: u32 = 0o170000;
const S_IFDIR_MODE: u32 = 0o040000;
const S_IFREG_MODE: u32 = 0o100000;
const S_IFLNK_MODE: u32 = 0o120000;

const DT_UNKNOWN_VAL: u8 = 0;
const DT_DIR_VAL: u8 = 4;
const DT_REG_VAL: u8 = 8;
const DT_LNK_VAL: u8 = 10;

// Linux errno wire constants
pub const LINUX_EPERM: u32 = 1;
pub const LINUX_ENOENT: u32 = 2;
pub const LINUX_EIO: u32 = 5;
pub const LINUX_EBADF: u32 = 9;
pub const LINUX_EACCES: u32 = 13;
pub const LINUX_EEXIST: u32 = 17;
pub const LINUX_EXDEV: u32 = 18;
pub const LINUX_ENOTDIR: u32 = 20;
pub const LINUX_EISDIR: u32 = 21;
pub const LINUX_EINVAL: u32 = 22;
pub const LINUX_ENOSPC: u32 = 28;
pub const LINUX_ENAMETOOLONG: u32 = 36;
pub const LINUX_ENOTEMPTY: u32 = 39;
pub const LINUX_ELOOP: u32 = 40;
pub const LINUX_EOPNOTSUPP: u32 = 95;

// Linux open flags
const LINUX_O_ACCMODE: u32 = 0o3;
const LINUX_O_WRONLY: u32 = 0o1;
const LINUX_O_RDWR: u32 = 0o2;
const LINUX_O_CREAT: u32 = 0o100;
const LINUX_O_EXCL: u32 = 0o200;
const LINUX_O_TRUNC: u32 = 0o1000;
const LINUX_O_APPEND: u32 = 0o2000;
#[allow(dead_code)]
const LINUX_O_DIRECTORY: u32 = 0o200000;
const LINUX_AT_REMOVEDIR: u32 = 0x200;

const P9_ATTR_MODE: u32 = 1 << 0;
const P9_ATTR_SIZE: u32 = 1 << 3;
const P9_GETATTR_BASIC: u64 = 0x0000_07ff;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Qid {
    pub qtype: u8,
    pub version: u32,
    pub path: u64,
}

#[derive(Debug, Clone, Copy)]
struct PortableStat {
    ino: u64,
    mode: u32,
    nlink: u64,
    size: u64,
    blksize: u64,
    blocks: u64,
    atime_sec: i64,
    atime_nsec: i64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
}

impl PortableStat {
    fn is_dir(&self) -> bool {
        (self.mode & S_IFMT_MASK) == S_IFDIR_MODE
    }

    fn is_symlink(&self) -> bool {
        (self.mode & S_IFMT_MASK) == S_IFLNK_MODE
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EnvRevisionEntry {
    mtime_sec: i64,
    mtime_nsec: i64,
    size: u64,
    qid_version: u32,
}

enum OpenHandle {
    HostFile(std::fs::File),
    HostDir(Vec<CachedDirEntry>),
    ShadowedEnv(Vec<u8>),
}

#[derive(Clone)]
struct CachedDirEntry {
    qid: Qid,
    dtype: u8,
    name: String,
}

struct FidEntry {
    components: Vec<String>,
    open_handle: Option<OpenHandle>,
}

const MAX_CACHED_DIRS: usize = 256;

/// Cross-platform capability-confined `9P2000.L` filesystem server.
pub struct Fs9pServer {
    root_dir: Arc<Dir>,
    dir_cache: Mutex<HashMap<String, Arc<Dir>>>,
    vault: Arc<CanaryVault>,
    env_qid_versions: Mutex<HashMap<u64, EnvRevisionEntry>>,
}

impl Fs9pServer {
    pub fn new(workspace_root: &Path, vault: Arc<CanaryVault>) -> io::Result<Self> {
        ensure_sufficient_open_fd_limit();
        let root_dir = Arc::new(Dir::open_ambient_dir(workspace_root, ambient_authority())?);
        Ok(Self {
            root_dir,
            dir_cache: Mutex::new(HashMap::with_capacity(64)),
            vault,
            env_qid_versions: Mutex::new(HashMap::new()),
        })
    }

    pub async fn handle_stream<S, FEvent>(
        self: Arc<Self>,
        stream: S,
        emit_event: FEvent,
    ) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        FEvent: Fn(VaultEvent) + Send + Sync + 'static,
    {
        let (read_half, mut write_half) = tokio::io::split(stream);
        let mut reader = BufReader::with_capacity(64 * 1024, read_half);
        let mut negotiated_msize = DEFAULT_MAX_MSIZE;
        let mut fids: HashMap<u32, FidEntry> = HashMap::new();
        let mut hdr = [0u8; HEADER_SIZE];

        loop {
            match reader.read_exact(&mut hdr).await {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e),
            }

            let total_size = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
            let msg_type = hdr[4];
            let tag = u16::from_le_bytes([hdr[5], hdr[6]]);

            if !(HEADER_SIZE..=DEFAULT_MAX_MSIZE as usize + 4096).contains(&total_size) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid 9P message size {total_size}"),
                ));
            }

            let body_len = total_size - HEADER_SIZE;
            let mut body = vec![0u8; body_len];
            if body_len > 0 {
                reader.read_exact(&mut body).await?;
            }

            let response = if tokio::runtime::Handle::current().runtime_flavor()
                == tokio::runtime::RuntimeFlavor::MultiThread
            {
                tokio::task::block_in_place(|| {
                    self.dispatch_message(
                        msg_type,
                        tag,
                        &body,
                        &mut negotiated_msize,
                        &mut fids,
                        &emit_event,
                    )
                })
            } else {
                self.dispatch_message(
                    msg_type,
                    tag,
                    &body,
                    &mut negotiated_msize,
                    &mut fids,
                    &emit_event,
                )
            };

            write_half.write_all(&response).await?;
        }

        Ok(())
    }

    fn dispatch_message<FEvent>(
        &self,
        msg_type: u8,
        tag: u16,
        body: &[u8],
        negotiated_msize: &mut u32,
        fids: &mut HashMap<u32, FidEntry>,
        emit_event: &FEvent,
    ) -> Vec<u8>
    where
        FEvent: Fn(VaultEvent),
    {
        let mut dec = Decoder::new(body);
        let result = match msg_type {
            P9_TVERSION => self.on_version(&mut dec, negotiated_msize),
            P9_TAUTH => Err(LINUX_EOPNOTSUPP),
            P9_TFLUSH => Ok((P9_RFLUSH, Vec::new())),
            P9_TATTACH => self.on_attach(&mut dec, fids),
            P9_TWALK => self.on_walk(&mut dec, fids),
            P9_TLOPEN => self.on_lopen(&mut dec, *negotiated_msize, fids, emit_event),
            P9_TLCREATE => self.on_lcreate(&mut dec, *negotiated_msize, fids, emit_event),
            P9_TREAD => self.on_read(&mut dec, fids),
            P9_TWRITE => self.on_write(&mut dec, fids, emit_event),
            P9_TCLUNK => self.on_clunk(&mut dec, fids),
            P9_TREMOVE => self.on_remove(&mut dec, fids, emit_event),
            P9_TGETATTR => self.on_getattr(&mut dec, fids),
            P9_TSETATTR => self.on_setattr(&mut dec, fids, emit_event),
            P9_TREADDIR => self.on_readdir(&mut dec, fids),
            P9_TSTATFS => self.on_statfs(&mut dec, fids),
            P9_TMKDIR => self.on_mkdir(&mut dec, fids, emit_event),
            P9_TUNLINKAT => self.on_unlinkat(&mut dec, fids, emit_event),
            P9_TRENAME => self.on_rename(&mut dec, fids, emit_event),
            P9_TRENAMEAT => self.on_renameat(&mut dec, fids, emit_event),
            P9_TSYMLINK => self.on_symlink(&mut dec, fids, emit_event),
            P9_TREADLINK => self.on_readlink(&mut dec, fids),
            P9_TLINK => self.on_link(&mut dec, fids, emit_event),
            P9_TFSYNC => self.on_fsync(&mut dec, fids),
            P9_TLOCK => Ok((P9_RLOCK, vec![0u8])),
            P9_TGETLOCK => self.on_getlock(&mut dec),
            P9_TMKNOD => Err(LINUX_EPERM),
            P9_TXATTRWALK | P9_TXATTRCREATE => Err(LINUX_EOPNOTSUPP),
            _ => Err(LINUX_EOPNOTSUPP),
        };

        match result {
            Ok((resp_type, payload)) => encode_frame(resp_type, tag, &payload),
            Err(linux_errno) => encode_frame(P9_RLERROR, tag, &linux_errno.to_le_bytes()),
        }
    }

    // -----------------------------------------------------------------------
    // 9P2000.L Protocol Handlers
    // -----------------------------------------------------------------------

    fn on_version(
        &self,
        dec: &mut Decoder<'_>,
        negotiated_msize: &mut u32,
    ) -> Result<(u8, Vec<u8>), u32> {
        let client_msize = dec.read_u32()?;
        let version = dec.read_str()?;
        let agreed_msize = client_msize.clamp(4096, DEFAULT_MAX_MSIZE);
        *negotiated_msize = agreed_msize;

        let agreed_ver = if version.starts_with("9P2000.L") {
            "9P2000.L"
        } else {
            "unknown"
        };

        let mut out = Encoder::new();
        out.write_u32(agreed_msize);
        out.write_str(agreed_ver);
        Ok((P9_RVERSION, out.finish()))
    }

    fn on_attach(
        &self,
        dec: &mut Decoder<'_>,
        fids: &mut HashMap<u32, FidEntry>,
    ) -> Result<(u8, Vec<u8>), u32> {
        let fid = dec.read_u32()?;
        let _afid = dec.read_u32()?;
        let _uname = dec.read_str()?;
        let _aname = dec.read_str()?;
        let _ = dec.read_u32();

        let st = self.stat_components(&[])?;
        let qid = self.qid_from_stat(&[], &st);

        fids.insert(
            fid,
            FidEntry {
                components: Vec::new(),
                open_handle: None,
            },
        );

        let mut out = Encoder::new();
        out.write_qid(qid);
        Ok((P9_RATTACH, out.finish()))
    }

    fn on_walk(
        &self,
        dec: &mut Decoder<'_>,
        fids: &mut HashMap<u32, FidEntry>,
    ) -> Result<(u8, Vec<u8>), u32> {
        let fid = dec.read_u32()?;
        let newfid = dec.read_u32()?;
        let nwname = dec.read_u16()? as usize;
        if nwname > 16 {
            return Err(LINUX_EINVAL);
        }

        let base_components = fids.get(&fid).ok_or(LINUX_EBADF)?.components.clone();
        let mut cur = base_components;
        let mut qids = Vec::with_capacity(nwname);
        let mut prev_step_is_dir: Option<bool> = None;

        for idx in 0..nwname {
            let name = dec.read_str()?;
            if name.is_empty() || name == "." {
                // Stay at current directory
            } else if name == ".." {
                cur.pop();
            } else {
                validate_single_component(&name)?;
                if prev_step_is_dir == Some(false) {
                    break;
                }
                cur.push(name);
            }

            match self.stat_components(&cur) {
                Ok(st) => {
                    prev_step_is_dir = Some(st.is_dir());
                    qids.push(self.qid_from_stat(&cur, &st));
                }
                Err(err) => {
                    if idx == 0 {
                        return Err(err);
                    }
                    break;
                }
            }
        }

        if qids.len() == nwname {
            fids.insert(
                newfid,
                FidEntry {
                    components: cur,
                    open_handle: None,
                },
            );
        }

        let mut out = Encoder::new();
        out.write_u16(qids.len() as u16);
        for q in qids {
            out.write_qid(q);
        }
        Ok((P9_RWALK, out.finish()))
    }

    fn on_lopen<FEvent>(
        &self,
        dec: &mut Decoder<'_>,
        msize: u32,
        fids: &mut HashMap<u32, FidEntry>,
        emit_event: &FEvent,
    ) -> Result<(u8, Vec<u8>), u32>
    where
        FEvent: Fn(VaultEvent),
    {
        let fid = dec.read_u32()?;
        let linux_flags = dec.read_u32()?;
        let components = fids.get(&fid).ok_or(LINUX_EBADF)?.components.clone();

        let write_intent = has_linux_write_intent(linux_flags);

        // 1. Unconditionally vault-locked private key / credential files (`*.key`, `id_rsa`, `*.p12`,
        // `*.tfstate*`, `.agentvault` custom patterns) are blocked on BOTH read AND write!
        if is_unconditionally_locked_secret_path(&components, self.vault.custom_locked_patterns()) {
            emit_event(VaultEvent::SecretFileAccessBlocked {
                relative_path: join_rel_path(&components),
                operation: if write_intent { "open_write" } else { "open_read" }.to_string(),
            });
            return Err(LINUX_EACCES);
        }

        if write_intent && self.is_write_protected(&components) {
            emit_event(VaultEvent::GitWriteBlocked {
                relative_path: join_rel_path(&components),
                operation: "open_write".to_string(),
            });
            return Err(LINUX_EACCES);
        }

        let st = self.stat_components(&components)?;
        let qid = self.qid_from_stat(&components, &st);

        if st.is_symlink() {
            return Err(LINUX_ELOOP);
        }

        let handle = if st.is_dir() {
            if write_intent {
                return Err(LINUX_EISDIR);
            }
            let entries = self.read_dir_snapshot(&components)?;
            OpenHandle::HostDir(entries)
        } else if is_shadowed_secret_components(&components) {
            if write_intent {
                emit_event(VaultEvent::SecretFileAccessBlocked {
                    relative_path: join_rel_path(&components),
                    operation: "open_write".to_string(),
                });
                return Err(LINUX_EACCES);
            }
            let shadowed_bytes = self.load_shadowed_env_bytes(&components)?;
            OpenHandle::ShadowedEnv(shadowed_bytes)
        } else if components.last().is_some_and(|n| is_pem_filename(n)) {
            // 2. Inspect `*.pem` on read: block if it contains any `PRIVATE KEY` / `SECRET KEY` block,
            // while allowing public-only CA certificate bundles (`BEGIN CERTIFICATE`)!
            if self.is_private_pem_on_disk(&components, st.size) {
                emit_event(VaultEvent::SecretFileAccessBlocked {
                    relative_path: join_rel_path(&components),
                    operation: "read_private_pem".to_string(),
                });
                return Err(LINUX_EACCES);
            }
            let opened = self.open_confined_file(&components, linux_flags, None)?;
            OpenHandle::HostFile(opened)
        } else {
            let opened = self.open_confined_file(&components, linux_flags, None)?;
            OpenHandle::HostFile(opened)
        };

        if let Some(entry) = fids.get_mut(&fid) {
            entry.open_handle = Some(handle);
        }

        let iounit = msize.saturating_sub(24);
        let mut out = Encoder::new();
        out.write_qid(qid);
        out.write_u32(iounit);
        Ok((P9_RLOPEN, out.finish()))
    }

    fn on_lcreate<FEvent>(
        &self,
        dec: &mut Decoder<'_>,
        msize: u32,
        fids: &mut HashMap<u32, FidEntry>,
        emit_event: &FEvent,
    ) -> Result<(u8, Vec<u8>), u32>
    where
        FEvent: Fn(VaultEvent),
    {
        let fid = dec.read_u32()?;
        let name = dec.read_str()?;
        let linux_flags = dec.read_u32()?;
        let mode = dec.read_u32()?;
        let _gid = dec.read_u32()?;

        validate_single_component(&name)?;
        let mut target_components = fids.get(&fid).ok_or(LINUX_EBADF)?.components.clone();
        target_components.push(name);

        if self.is_write_protected(&target_components) {
            emit_event(VaultEvent::GitWriteBlocked {
                relative_path: join_rel_path(&target_components),
                operation: "create".to_string(),
            });
            return Err(LINUX_EACCES);
        }

        // Reject if leaf is already an existing symlink when O_EXCL is not set
        if let Ok(existing_st) = self.stat_components(&target_components) {
            if existing_st.is_symlink() {
                return Err(LINUX_ELOOP);
            }
        }

        let opened =
            self.open_confined_file(&target_components, linux_flags | LINUX_O_CREAT, Some(mode))?;
        let st = self.stat_components(&target_components)?;
        let qid = self.qid_from_stat(&target_components, &st);

        if let Some(entry) = fids.get_mut(&fid) {
            entry.components = target_components;
            entry.open_handle = Some(OpenHandle::HostFile(opened));
        }

        let iounit = msize.saturating_sub(24);
        let mut out = Encoder::new();
        out.write_qid(qid);
        out.write_u32(iounit);
        Ok((P9_RLCREATE, out.finish()))
    }

    fn on_read(
        &self,
        dec: &mut Decoder<'_>,
        fids: &mut HashMap<u32, FidEntry>,
    ) -> Result<(u8, Vec<u8>), u32> {
        let fid = dec.read_u32()?;
        let offset = dec.read_u64()?;
        let count = dec.read_u32()? as usize;

        let entry = fids.get(&fid).ok_or(LINUX_EBADF)?;
        let handle = entry.open_handle.as_ref().ok_or(LINUX_EBADF)?;

        let data: Vec<u8> = match handle {
            OpenHandle::ShadowedEnv(buf) => {
                let start = (offset as usize).min(buf.len());
                let end = start.saturating_add(count).min(buf.len());
                buf[start..end].to_vec()
            }
            OpenHandle::HostFile(file) => {
                let capped = count.min(DEFAULT_MAX_MSIZE as usize);
                let mut buf = vec![0u8; capped];
                let n = read_file_at(file, &mut buf, offset).map_err(io_error_to_linux)?;
                buf.truncate(n);
                buf
            }
            OpenHandle::HostDir(_) => return Err(LINUX_EISDIR),
        };

        let mut out = Encoder::with_capacity(4 + data.len());
        out.write_u32(data.len() as u32);
        out.write_raw(&data);
        Ok((P9_RREAD, out.finish()))
    }

    fn on_write<FEvent>(
        &self,
        dec: &mut Decoder<'_>,
        fids: &mut HashMap<u32, FidEntry>,
        emit_event: &FEvent,
    ) -> Result<(u8, Vec<u8>), u32>
    where
        FEvent: Fn(VaultEvent),
    {
        let fid = dec.read_u32()?;
        let offset = dec.read_u64()?;
        let count = dec.read_u32()? as usize;
        let data = dec.read_bytes(count)?;

        let entry = fids.get(&fid).ok_or(LINUX_EBADF)?;
        if self.is_write_protected(&entry.components) {
            emit_event(VaultEvent::GitWriteBlocked {
                relative_path: join_rel_path(&entry.components),
                operation: "write".to_string(),
            });
            return Err(LINUX_EACCES);
        }

        let Some(OpenHandle::HostFile(file)) = entry.open_handle.as_ref() else {
            return Err(LINUX_EACCES);
        };

        let written = write_file_at(file, data, offset).map_err(io_error_to_linux)?;
        let mut out = Encoder::new();
        out.write_u32(written as u32);
        Ok((P9_RWRITE, out.finish()))
    }

    fn on_clunk(
        &self,
        dec: &mut Decoder<'_>,
        fids: &mut HashMap<u32, FidEntry>,
    ) -> Result<(u8, Vec<u8>), u32> {
        let fid = dec.read_u32()?;
        fids.remove(&fid).ok_or(LINUX_EBADF)?;
        Ok((P9_RCLUNK, Vec::new()))
    }

    fn on_remove<FEvent>(
        &self,
        dec: &mut Decoder<'_>,
        fids: &mut HashMap<u32, FidEntry>,
        emit_event: &FEvent,
    ) -> Result<(u8, Vec<u8>), u32>
    where
        FEvent: Fn(VaultEvent),
    {
        let fid = dec.read_u32()?;
        let removed_entry = fids.remove(&fid).ok_or(LINUX_EBADF)?;
        if removed_entry.components.is_empty() {
            return Err(LINUX_EACCES);
        }
        if self.is_write_protected(&removed_entry.components)
            || removed_entry.components.last().is_some_and(|c| c == ".git")
        {
            emit_event(VaultEvent::GitWriteBlocked {
                relative_path: join_rel_path(&removed_entry.components),
                operation: "remove".to_string(),
            });
            return Err(LINUX_EACCES);
        }

        let st = self.stat_components(&removed_entry.components)?;
        let parent = self.resolve_intermediate_dir(
            &removed_entry.components[..removed_entry.components.len() - 1],
        )?;
        let leaf = &removed_entry.components[removed_entry.components.len() - 1];
        let res = if st.is_dir() {
            self.invalidate_dir_cache();
            parent.remove_dir(leaf)
        } else {
            parent.remove_file(leaf)
        };
        res.map_err(io_error_to_linux)?;
        Ok((P9_RREMOVE, Vec::new()))
    }

    fn on_getattr(
        &self,
        dec: &mut Decoder<'_>,
        fids: &mut HashMap<u32, FidEntry>,
    ) -> Result<(u8, Vec<u8>), u32> {
        let fid = dec.read_u32()?;
        let _req_mask = dec.read_u64()?;
        let components = &fids.get(&fid).ok_or(LINUX_EBADF)?.components;

        let st = self.stat_components(components)?;
        let qid = self.qid_from_stat(components, &st);

        let mut mode = st.mode;
        if is_unconditionally_locked_secret_path(components, self.vault.custom_locked_patterns())
            || (components.last().is_some_and(|n| is_pem_filename(n))
                && self.is_private_pem_on_disk(components, st.size))
        {
            // Vault-sealed private keys display `0000` (`----------`) in `ls -la` inside the VM
            mode &= !0o777;
        } else if is_shadowed_secret_components(components) || self.is_write_protected(components) {
            mode &= !0o222;
        }

        let mut out = Encoder::with_capacity(160);
        out.write_u64(P9_GETATTR_BASIC);
        out.write_qid(qid);
        out.write_u32(mode);
        out.write_u32(0); // guest root uid
        out.write_u32(0); // guest root gid
        out.write_u64(st.nlink);
        out.write_u64(0); // rdev
        out.write_u64(st.size);
        out.write_u64(st.blksize);
        out.write_u64(st.blocks);
        out.write_u64(st.atime_sec.max(0) as u64);
        out.write_u64(st.atime_nsec.max(0) as u64);
        out.write_u64(st.mtime_sec.max(0) as u64);
        out.write_u64(st.mtime_nsec.max(0) as u64);
        out.write_u64(st.ctime_sec.max(0) as u64);
        out.write_u64(st.ctime_nsec.max(0) as u64);
        out.write_u64(0);
        out.write_u64(0);
        out.write_u64(0);
        out.write_u64(qid.version as u64);
        Ok((P9_RGETATTR, out.finish()))
    }

    fn on_setattr<FEvent>(
        &self,
        dec: &mut Decoder<'_>,
        fids: &mut HashMap<u32, FidEntry>,
        emit_event: &FEvent,
    ) -> Result<(u8, Vec<u8>), u32>
    where
        FEvent: Fn(VaultEvent),
    {
        let fid = dec.read_u32()?;
        let valid = dec.read_u32()?;
        let mode = dec.read_u32()?;
        let _uid = dec.read_u32()?;
        let _gid = dec.read_u32()?;
        let size = dec.read_u64()?;
        let _atime_sec = dec.read_u64()?;
        let _atime_nsec = dec.read_u64()?;
        let _mtime_sec = dec.read_u64()?;
        let _mtime_nsec = dec.read_u64()?;

        let entry = fids.get(&fid).ok_or(LINUX_EBADF)?;
        if self.is_write_protected(&entry.components) {
            emit_event(VaultEvent::GitWriteBlocked {
                relative_path: join_rel_path(&entry.components),
                operation: "setattr".to_string(),
            });
            return Err(LINUX_EACCES);
        }

        if (valid & P9_ATTR_SIZE) != 0 {
            if let Some(OpenHandle::HostFile(file)) = entry.open_handle.as_ref() {
                file.set_len(size).map_err(io_error_to_linux)?;
            } else {
                let file = self.open_confined_file(&entry.components, LINUX_O_WRONLY, None)?;
                file.set_len(size).map_err(io_error_to_linux)?;
            }
        }

        if (valid & P9_ATTR_MODE) != 0 && !entry.components.is_empty() {
            set_confined_permissions(&self.root_dir, &join_rel_path(&entry.components), mode)?;
        }

        Ok((P9_RSETATTR, Vec::new()))
    }

    fn on_readdir(
        &self,
        dec: &mut Decoder<'_>,
        fids: &mut HashMap<u32, FidEntry>,
    ) -> Result<(u8, Vec<u8>), u32> {
        let fid = dec.read_u32()?;
        let offset = dec.read_u64()? as usize;
        let max_bytes = dec.read_u32()? as usize;

        let components = fids.get(&fid).ok_or(LINUX_EBADF)?.components.clone();
        if offset == 0 {
            let fresh = self.read_dir_snapshot(&components)?;
            if let Some(f) = fids.get_mut(&fid) {
                f.open_handle = Some(OpenHandle::HostDir(fresh));
            }
        }

        let entry = fids.get(&fid).ok_or(LINUX_EBADF)?;
        let Some(OpenHandle::HostDir(items)) = entry.open_handle.as_ref() else {
            return Err(LINUX_ENOTDIR);
        };

        let mut entries_buf = Encoder::new();
        for (idx, item) in items.iter().enumerate().skip(offset) {
            let record_len = 13 + 8 + 1 + 2 + item.name.len();
            if entries_buf.len() + record_len > max_bytes {
                break;
            }
            entries_buf.write_qid(item.qid);
            entries_buf.write_u64((idx + 1) as u64);
            entries_buf.write_u8(item.dtype);
            entries_buf.write_str(&item.name);
        }

        let raw_records = entries_buf.finish();
        let mut out = Encoder::with_capacity(4 + raw_records.len());
        out.write_u32(raw_records.len() as u32);
        out.write_raw(&raw_records);
        Ok((P9_RREADDIR, out.finish()))
    }

    fn on_statfs(
        &self,
        dec: &mut Decoder<'_>,
        fids: &mut HashMap<u32, FidEntry>,
    ) -> Result<(u8, Vec<u8>), u32> {
        let fid = dec.read_u32()?;
        let _ = fids.get(&fid).ok_or(LINUX_EBADF)?;

        let (bsize, blocks, bfree, bavail, files, ffree, fsid) = query_host_statfs(&self.root_dir);
        let mut out = Encoder::with_capacity(64);
        out.write_u32(V9FS_MAGIC);
        out.write_u32(bsize);
        out.write_u64(blocks);
        out.write_u64(bfree);
        out.write_u64(bavail);
        out.write_u64(files);
        out.write_u64(ffree);
        out.write_u64(fsid);
        out.write_u32(255);
        Ok((P9_RSTATFS, out.finish()))
    }

    fn on_mkdir<FEvent>(
        &self,
        dec: &mut Decoder<'_>,
        fids: &mut HashMap<u32, FidEntry>,
        emit_event: &FEvent,
    ) -> Result<(u8, Vec<u8>), u32>
    where
        FEvent: Fn(VaultEvent),
    {
        let dfid = dec.read_u32()?;
        let name = dec.read_str()?;
        let mode = dec.read_u32()?;
        let _gid = dec.read_u32()?;

        validate_single_component(&name)?;
        let mut target = fids.get(&dfid).ok_or(LINUX_EBADF)?.components.clone();
        target.push(name);

        if self.is_write_protected(&target) {
            emit_event(VaultEvent::GitWriteBlocked {
                relative_path: join_rel_path(&target),
                operation: "mkdir".to_string(),
            });
            return Err(LINUX_EACCES);
        }

        let rel = join_rel_path(&target);
        self.root_dir.create_dir(&rel).map_err(io_error_to_linux)?;
        let _ = set_confined_permissions(&self.root_dir, &rel, mode);

        let st = self.stat_components(&target)?;
        let qid = self.qid_from_stat(&target, &st);
        let mut out = Encoder::new();
        out.write_qid(qid);
        Ok((P9_RMKDIR, out.finish()))
    }

    fn on_unlinkat<FEvent>(
        &self,
        dec: &mut Decoder<'_>,
        fids: &mut HashMap<u32, FidEntry>,
        emit_event: &FEvent,
    ) -> Result<(u8, Vec<u8>), u32>
    where
        FEvent: Fn(VaultEvent),
    {
        let dfid = dec.read_u32()?;
        let name = dec.read_str()?;
        let linux_flags = dec.read_u32()?;

        validate_single_component(&name)?;
        let mut target = fids.get(&dfid).ok_or(LINUX_EBADF)?.components.clone();
        target.push(name.clone());

        if self.is_write_protected(&target) || name == ".git" {
            emit_event(VaultEvent::GitWriteBlocked {
                relative_path: join_rel_path(&target),
                operation: "unlink".to_string(),
            });
            return Err(LINUX_EACCES);
        }

        let parent = self.resolve_intermediate_dir(&target[..target.len() - 1])?;
        let leaf = &target[target.len() - 1];
        let res = if (linux_flags & LINUX_AT_REMOVEDIR) != 0 {
            self.invalidate_dir_cache();
            parent.remove_dir(leaf)
        } else {
            parent.remove_file(leaf)
        };
        res.map_err(io_error_to_linux)?;
        Ok((P9_RUNLINKAT, Vec::new()))
    }

    fn on_rename<FEvent>(
        &self,
        dec: &mut Decoder<'_>,
        fids: &mut HashMap<u32, FidEntry>,
        emit_event: &FEvent,
    ) -> Result<(u8, Vec<u8>), u32>
    where
        FEvent: Fn(VaultEvent),
    {
        let fid = dec.read_u32()?;
        let dfid = dec.read_u32()?;
        let new_name = dec.read_str()?;

        validate_single_component(&new_name)?;
        let old_components = fids.get(&fid).ok_or(LINUX_EBADF)?.components.clone();
        if old_components.is_empty() {
            return Err(LINUX_EINVAL);
        }
        let mut new_components = fids.get(&dfid).ok_or(LINUX_EBADF)?.components.clone();
        new_components.push(new_name);

        self.perform_rename(&old_components, &new_components, emit_event)?;
        if let Some(entry) = fids.get_mut(&fid) {
            entry.components = new_components;
        }
        Ok((P9_RRENAME, Vec::new()))
    }

    fn on_renameat<FEvent>(
        &self,
        dec: &mut Decoder<'_>,
        fids: &mut HashMap<u32, FidEntry>,
        emit_event: &FEvent,
    ) -> Result<(u8, Vec<u8>), u32>
    where
        FEvent: Fn(VaultEvent),
    {
        let olddirfid = dec.read_u32()?;
        let oldname = dec.read_str()?;
        let newdirfid = dec.read_u32()?;
        let newname = dec.read_str()?;

        validate_single_component(&oldname)?;
        validate_single_component(&newname)?;

        let mut old_components = fids.get(&olddirfid).ok_or(LINUX_EBADF)?.components.clone();
        old_components.push(oldname);

        let mut new_components = fids.get(&newdirfid).ok_or(LINUX_EBADF)?.components.clone();
        new_components.push(newname);

        self.perform_rename(&old_components, &new_components, emit_event)?;
        Ok((P9_RRENAMEAT, Vec::new()))
    }

    fn perform_rename<FEvent>(
        &self,
        old_components: &[String],
        new_components: &[String],
        emit_event: &FEvent,
    ) -> Result<(), u32>
    where
        FEvent: Fn(VaultEvent),
    {
        if self.is_write_protected(old_components)
            || self.is_write_protected(new_components)
            || old_components.last().is_some_and(|c| c == ".git")
            || new_components.last().is_some_and(|c| c == ".git")
        {
            let blocked_rel = if self.is_write_protected(new_components) {
                join_rel_path(new_components)
            } else {
                join_rel_path(old_components)
            };
            emit_event(VaultEvent::GitWriteBlocked {
                relative_path: blocked_rel,
                operation: "rename".to_string(),
            });
            return Err(LINUX_EACCES);
        }

        let old_rel = join_rel_path(old_components);
        let new_rel = join_rel_path(new_components);
        self.invalidate_dir_cache();
        self.root_dir
            .rename(&old_rel, &self.root_dir, &new_rel)
            .map_err(io_error_to_linux)
    }

    fn on_symlink<FEvent>(
        &self,
        dec: &mut Decoder<'_>,
        fids: &mut HashMap<u32, FidEntry>,
        emit_event: &FEvent,
    ) -> Result<(u8, Vec<u8>), u32>
    where
        FEvent: Fn(VaultEvent),
    {
        let dfid = dec.read_u32()?;
        let name = dec.read_str()?;
        let symtgt = dec.read_str()?;
        let _gid = dec.read_u32()?;

        validate_single_component(&name)?;
        let parent_components = fids.get(&dfid).ok_or(LINUX_EBADF)?.components.clone();
        let mut link_components = parent_components.clone();
        link_components.push(name);

        if self.is_write_protected(&link_components) {
            emit_event(VaultEvent::GitWriteBlocked {
                relative_path: join_rel_path(&link_components),
                operation: "symlink".to_string(),
            });
            return Err(LINUX_EACCES);
        }

        let resolved_target = validate_confined_symlink_target(&parent_components, &symtgt)
            .ok_or_else(|| {
                emit_event(VaultEvent::GitWriteBlocked {
                    relative_path: format!("{} -> {symtgt}", join_rel_path(&link_components)),
                    operation: "symlink_escape_blocked".to_string(),
                });
                LINUX_EACCES
            })?;

        if self.is_write_protected(&resolved_target) {
            emit_event(VaultEvent::GitWriteBlocked {
                relative_path: join_rel_path(&link_components),
                operation: "symlink_to_protected".to_string(),
            });
            return Err(LINUX_EACCES);
        }

        let link_rel = join_rel_path(&link_components);
        create_confined_symlink(&self.root_dir, &symtgt, &link_rel, &resolved_target)?;

        let st = self.stat_components(&link_components)?;
        let qid = self.qid_from_stat(&link_components, &st);
        let mut out = Encoder::new();
        out.write_qid(qid);
        Ok((P9_RSYMLINK, out.finish()))
    }

    fn on_readlink(
        &self,
        dec: &mut Decoder<'_>,
        fids: &mut HashMap<u32, FidEntry>,
    ) -> Result<(u8, Vec<u8>), u32> {
        let fid = dec.read_u32()?;
        let components = &fids.get(&fid).ok_or(LINUX_EBADF)?.components;
        if components.is_empty() {
            return Err(LINUX_EINVAL);
        }

        let rel = join_rel_path(components);
        let link_path = self
            .root_dir
            .read_link_contents(&rel)
            .map_err(io_error_to_linux)?;
        let target_str = link_path.to_string_lossy();

        let mut out = Encoder::new();
        out.write_str(&target_str);
        Ok((P9_RREADLINK, out.finish()))
    }

    fn on_link<FEvent>(
        &self,
        dec: &mut Decoder<'_>,
        fids: &mut HashMap<u32, FidEntry>,
        emit_event: &FEvent,
    ) -> Result<(u8, Vec<u8>), u32>
    where
        FEvent: Fn(VaultEvent),
    {
        let dfid = dec.read_u32()?;
        let fid = dec.read_u32()?;
        let name = dec.read_str()?;

        validate_single_component(&name)?;
        let src_components = fids.get(&fid).ok_or(LINUX_EBADF)?.components.clone();
        if src_components.is_empty() {
            return Err(LINUX_EPERM);
        }
        let mut dst_components = fids.get(&dfid).ok_or(LINUX_EBADF)?.components.clone();
        dst_components.push(name);

        if self.is_write_protected(&src_components) || self.is_write_protected(&dst_components) {
            emit_event(VaultEvent::GitWriteBlocked {
                relative_path: join_rel_path(&dst_components),
                operation: "hardlink".to_string(),
            });
            return Err(LINUX_EACCES);
        }

        let src_rel = join_rel_path(&src_components);
        let dst_rel = join_rel_path(&dst_components);
        self.root_dir
            .hard_link(&src_rel, &self.root_dir, &dst_rel)
            .map_err(io_error_to_linux)?;
        Ok((P9_RLINK, Vec::new()))
    }

    fn on_fsync(
        &self,
        dec: &mut Decoder<'_>,
        fids: &mut HashMap<u32, FidEntry>,
    ) -> Result<(u8, Vec<u8>), u32> {
        let fid = dec.read_u32()?;
        let datasync = dec.read_u32()?;
        let entry = fids.get(&fid).ok_or(LINUX_EBADF)?;
        if let Some(OpenHandle::HostFile(file)) = entry.open_handle.as_ref() {
            let res = if datasync != 0 {
                file.sync_data()
            } else {
                file.sync_all()
            };
            res.map_err(io_error_to_linux)?;
        }
        Ok((P9_RFSYNC, Vec::new()))
    }

    fn on_getlock(&self, dec: &mut Decoder<'_>) -> Result<(u8, Vec<u8>), u32> {
        let _fid = dec.read_u32()?;
        let _ltype = dec.read_u8()?;
        let start = dec.read_u64()?;
        let length = dec.read_u64()?;
        let proc_id = dec.read_u32()?;
        let client_id = dec.read_str()?;

        let mut out = Encoder::new();
        out.write_u8(2);
        out.write_u64(start);
        out.write_u64(length);
        out.write_u32(proc_id);
        out.write_str(&client_id);
        Ok((P9_RGETLOCK, out.finish()))
    }

    // -----------------------------------------------------------------------
    // Confined `cap_std::fs::Dir` Helpers (O(1) Cached Capability Handles)
    // -----------------------------------------------------------------------

    fn invalidate_dir_cache(&self) {
        if let Ok(mut cache) = self.dir_cache.lock() {
            cache.clear();
        }
    }

    /// Resolves `dir_components` into a capability-confined `Arc<Dir>` without following any
    /// symlinks (`open_dir_nofollow`). Caches verified directory handles so deep repository walks
    /// (`git status`, ripgrep, bundler scans) execute in O(1) `fstatat`/`openat` syscalls per file.
    fn resolve_intermediate_dir(&self, dir_components: &[String]) -> Result<Arc<Dir>, u32> {
        if dir_components.is_empty() {
            return Ok(Arc::clone(&self.root_dir));
        }

        let key = join_rel_path(dir_components);
        if let Ok(cache) = self.dir_cache.lock() {
            if let Some(existing) = cache.get(&key) {
                return Ok(Arc::clone(existing));
            }
        }

        let parent = self.resolve_intermediate_dir(&dir_components[..dir_components.len() - 1])?;
        let leaf = &dir_components[dir_components.len() - 1];

        let opened = open_subdir_nofollow(&parent, leaf)?;

        let arc_dir = Arc::new(opened);
        if let Ok(mut cache) = self.dir_cache.lock() {
            if cache.len() >= MAX_CACHED_DIRS {
                cache.clear();
            }
            cache.insert(key, Arc::clone(&arc_dir));
        }
        Ok(arc_dir)
    }

    /// Ensures no intermediate directory along `components[..len-1]` is a symlink,
    /// then stats the leaf without following symlinks (`symlink_metadata`).
    fn stat_components(&self, components: &[String]) -> Result<PortableStat, u32> {
        if components.is_empty() {
            let meta = self.root_dir.dir_metadata().map_err(io_error_to_linux)?;
            return Ok(portable_stat_from_meta(&meta, &[]));
        }

        let parent = self.resolve_intermediate_dir(&components[..components.len() - 1])?;
        let leaf = &components[components.len() - 1];
        let meta = parent.symlink_metadata(leaf).map_err(io_error_to_linux)?;
        Ok(portable_stat_from_meta(&meta, components))
    }

    fn open_confined_file(
        &self,
        components: &[String],
        linux_flags: u32,
        create_mode: Option<u32>,
    ) -> Result<std::fs::File, u32> {
        if components.is_empty() {
            return Err(LINUX_EISDIR);
        }
        let parent = self.resolve_intermediate_dir(&components[..components.len() - 1])?;
        let leaf = &components[components.len() - 1];

        let mut opts = OpenOptions::new();
        match linux_flags & LINUX_O_ACCMODE {
            LINUX_O_WRONLY => {
                opts.write(true);
            }
            LINUX_O_RDWR => {
                opts.read(true).write(true);
            }
            _ => {
                opts.read(true);
            }
        }
        if (linux_flags & LINUX_O_APPEND) != 0 {
            opts.append(true);
        }
        if (linux_flags & LINUX_O_TRUNC) != 0 {
            opts.truncate(true);
        }
        if (linux_flags & LINUX_O_CREAT) != 0 {
            if (linux_flags & LINUX_O_EXCL) != 0 {
                opts.create_new(true);
            } else {
                opts.create(true);
            }
        }
        configure_nofollow_and_mode(&mut opts, create_mode);

        let cap_file = parent.open_with(leaf, &opts).map_err(io_error_to_linux)?;
        Ok(cap_file.into_std())
    }

    fn load_shadowed_env_bytes(&self, components: &[String]) -> Result<Vec<u8>, u32> {
        let mut file = self.open_confined_file(components, 0, None)?;
        let st = self.stat_components(components)?;
        if st.size > 4 * 1024 * 1024 {
            return Err(LINUX_EACCES);
        }
        let mut raw = Vec::with_capacity(st.size as usize);
        io::Read::read_to_end(&mut file, &mut raw).map_err(io_error_to_linux)?;

        let text = std::str::from_utf8(&raw).map_err(|_| LINUX_EACCES)?;
        let rel_path = join_rel_path(components);
        Ok(self.vault.render_shadowed_env(text, &rel_path).into_bytes())
    }

    fn read_dir_snapshot(&self, dir_components: &[String]) -> Result<Vec<CachedDirEntry>, u32> {
        // Verify all components are real directories and obtain the confined `Dir` handle
        let dir = self.resolve_intermediate_dir(dir_components)?;
        let self_meta = dir.dir_metadata().map_err(io_error_to_linux)?;
        let self_st = portable_stat_from_meta(&self_meta, dir_components);
        if !self_st.is_dir() {
            return Err(LINUX_ENOTDIR);
        }

        let rd = dir.entries().map_err(io_error_to_linux)?;

        let mut raw_entries: Vec<(String, Metadata)> = Vec::new();
        for item in rd.flatten() {
            let Ok(name) = item.file_name().into_string() else {
                continue;
            };
            if name == "." || name == ".." || validate_single_component(&name).is_err() {
                continue;
            }
            if let Ok(meta) = item.metadata() {
                raw_entries.push((name, meta));
            }
        }
        raw_entries.sort_by(|a, b| a.0.cmp(&b.0));

        let mut out = Vec::with_capacity(raw_entries.len() + 2);
        out.push(CachedDirEntry {
            qid: self.qid_from_stat(dir_components, &self_st),
            dtype: DT_DIR_VAL,
            name: ".".to_string(),
        });

        let parent_slice = if dir_components.is_empty() {
            dir_components
        } else {
            &dir_components[..dir_components.len() - 1]
        };
        let parent_st = self.stat_components(parent_slice)?;
        out.push(CachedDirEntry {
            qid: self.qid_from_stat(parent_slice, &parent_st),
            dtype: DT_DIR_VAL,
            name: "..".to_string(),
        });

        let mut child_components = dir_components.to_vec();
        for (name, meta) in raw_entries {
            child_components.push(name.clone());
            let st = portable_stat_from_meta(&meta, &child_components);
            let qid = self.qid_from_stat(&child_components, &st);
            child_components.pop();

            let dtype = if st.is_dir() {
                DT_DIR_VAL
            } else if st.is_symlink() {
                DT_LNK_VAL
            } else if (st.mode & S_IFMT_MASK) == S_IFREG_MODE {
                DT_REG_VAL
            } else {
                DT_UNKNOWN_VAL
            };
            out.push(CachedDirEntry { qid, dtype, name });
        }

        Ok(out)
    }

    fn qid_from_stat(&self, components: &[String], st: &PortableStat) -> Qid {
        let qtype = if st.is_dir() {
            QTDIR
        } else if st.is_symlink() {
            QTSYMLINK
        } else {
            QTFILE
        };

        let version = if is_shadowed_secret_components(components) {
            let mut map = self.env_qid_versions.lock().unwrap();
            let entry = map.entry(st.ino).or_insert(EnvRevisionEntry {
                mtime_sec: st.mtime_sec,
                mtime_nsec: st.mtime_nsec,
                size: st.size,
                qid_version: 1,
            });
            if entry.mtime_sec != st.mtime_sec
                || entry.mtime_nsec != st.mtime_nsec
                || entry.size != st.size
            {
                entry.mtime_sec = st.mtime_sec;
                entry.mtime_nsec = st.mtime_nsec;
                entry.size = st.size;
                entry.qid_version = entry.qid_version.wrapping_add(1).max(1);
            }
            entry.qid_version
        } else {
            (st.mtime_sec as u32) ^ (st.mtime_nsec as u32)
        };

        Qid {
            qtype,
            version,
            path: st.ino,
        }
    }

    fn is_write_protected(&self, components: &[String]) -> bool {
        is_write_protected_path(components)
            || is_unconditionally_locked_secret_path(components, self.vault.custom_locked_patterns())
    }

    fn is_private_pem_on_disk(&self, components: &[String], size: u64) -> bool {
        if size > 256 * 1024 {
            return true;
        }
        let Ok(mut file) = self.open_confined_file(components, 0, None) else {
            return true;
        };
        let mut raw = Vec::with_capacity(size as usize);
        if io::Read::read_to_end(&mut file, &mut raw).is_err() {
            return true;
        }
        pem_bytes_contain_private_key(&raw)
    }
}

// ---------------------------------------------------------------------------
// Cross-Platform OS Adapters (`#[cfg(unix)]` vs `#[cfg(windows)]`)
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn open_subdir_nofollow(parent: &Dir, leaf: &str) -> Result<Dir, u32> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};

    let c_name = CString::new(leaf).map_err(|_| LINUX_EINVAL)?;
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let code = io_error_to_linux(io::Error::last_os_error());
        // On macOS/BSD `O_NOFOLLOW` on a symlink returns `ELOOP`; on Linux `ENOTDIR`/`ELOOP`.
        // For an intermediate path segment, any non-directory / symlink must yield `LINUX_ENOTDIR`.
        return Err(if code == LINUX_ELOOP || code == LINUX_EINVAL {
            LINUX_ENOTDIR
        } else {
            code
        });
    }
    let std_file = unsafe { std::fs::File::from_raw_fd(fd) };
    Ok(Dir::from_std_file(std_file))
}

#[cfg(windows)]
fn open_subdir_nofollow(parent: &Dir, leaf: &str) -> Result<Dir, u32> {
    let meta = parent.symlink_metadata(leaf).map_err(io_error_to_linux)?;
    if !meta.file_type().is_dir() {
        return Err(LINUX_ENOTDIR);
    }
    parent.open_dir(leaf).map_err(|e| {
        let code = io_error_to_linux(e);
        if code == LINUX_ELOOP || code == LINUX_EINVAL {
            LINUX_ENOTDIR
        } else {
            code
        }
    })
}

#[cfg(unix)]
fn ensure_sufficient_open_fd_limit() {
    unsafe {
        let mut rl: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) == 0 {
            let target = rl.rlim_max.min(8192).max(rl.rlim_cur);
            if target > rl.rlim_cur {
                rl.rlim_cur = target;
                let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &rl);
            }
        }
    }
}

#[cfg(windows)]
fn ensure_sufficient_open_fd_limit() {}

#[cfg(unix)]
fn read_file_at(file: &std::fs::File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    std::os::unix::fs::FileExt::read_at(file, buf, offset)
}

#[cfg(windows)]
fn read_file_at(file: &std::fs::File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    std::os::windows::fs::FileExt::seek_read(file, buf, offset)
}

#[cfg(unix)]
fn write_file_at(file: &std::fs::File, buf: &[u8], offset: u64) -> io::Result<usize> {
    std::os::unix::fs::FileExt::write_at(file, buf, offset)
}

#[cfg(windows)]
fn write_file_at(file: &std::fs::File, buf: &[u8], offset: u64) -> io::Result<usize> {
    std::os::windows::fs::FileExt::seek_write(file, buf, offset)
}

#[cfg(unix)]
fn configure_nofollow_and_mode(opts: &mut OpenOptions, create_mode: Option<u32>) {
    use cap_std::fs::OpenOptionsExt;
    opts.custom_flags(libc::O_NOFOLLOW);
    if let Some(m) = create_mode {
        opts.mode(m & 0o7777);
    }
}

#[cfg(windows)]
fn configure_nofollow_and_mode(opts: &mut OpenOptions, _create_mode: Option<u32>) {
    use cap_std::fs::OpenOptionsExt;
    // FILE_FLAG_OPEN_REPARSE_POINT (0x00200000) prevents Win32/NTFS from following symlinks/junctions
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
}

#[cfg(unix)]
fn portable_stat_from_meta(meta: &Metadata, _components: &[String]) -> PortableStat {
    use cap_std::fs::MetadataExt;
    PortableStat {
        ino: meta.ino(),
        mode: meta.mode(),
        nlink: meta.nlink(),
        size: meta.size(),
        blksize: meta.blksize().max(4096),
        blocks: meta.blocks(),
        atime_sec: meta.atime(),
        atime_nsec: meta.atime_nsec(),
        mtime_sec: meta.mtime(),
        mtime_nsec: meta.mtime_nsec(),
        ctime_sec: meta.ctime(),
        ctime_nsec: meta.ctime_nsec(),
    }
}

#[cfg(windows)]
fn portable_stat_from_meta(meta: &Metadata, components: &[String]) -> PortableStat {
    let ft = meta.file_type();
    let base_perm = if meta.permissions().readonly() {
        0o555
    } else {
        0o755
    };
    let mode = if ft.is_dir() {
        S_IFDIR_MODE | base_perm
    } else if ft.is_symlink() {
        S_IFLNK_MODE | 0o777
    } else {
        S_IFREG_MODE | (base_perm & 0o666 | 0o111)
    };

    let to_ts = |res: io::Result<cap_std::time::SystemTime>| -> (i64, i64) {
        if let Ok(st) = res {
            if let Ok(dur) = st.into_std().duration_since(UNIX_EPOCH) {
                return (dur.as_secs() as i64, dur.subsec_nanos() as i64);
            }
        }
        (0, 0)
    };

    let (atime_sec, atime_nsec) = to_ts(meta.accessed());
    let (mtime_sec, mtime_nsec) = to_ts(meta.modified());
    let (ctime_sec, ctime_nsec) = to_ts(meta.created());
    let size = meta.len();

    PortableStat {
        ino: fnv1a_path_ino(components),
        mode,
        nlink: 1,
        size,
        blksize: 4096,
        blocks: size.div_ceil(512),
        atime_sec,
        atime_nsec,
        mtime_sec,
        mtime_nsec,
        ctime_sec,
        ctime_nsec,
    }
}

#[allow(dead_code)]
fn fnv1a_path_ino(components: &[String]) -> u64 {
    if components.is_empty() {
        return 1;
    }
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for (idx, comp) in components.iter().enumerate() {
        if idx > 0 {
            hash ^= b'/' as u64;
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        for &b in comp.as_bytes() {
            hash ^= b as u64;
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    }
    hash.max(2)
}

#[cfg(unix)]
fn set_confined_permissions(root_dir: &Dir, rel_path: &str, mode: u32) -> Result<(), u32> {
    use cap_std::fs::{Permissions, PermissionsExt};
    let perms = Permissions::from_mode(mode & 0o7777);
    root_dir
        .set_permissions(rel_path, perms)
        .map_err(io_error_to_linux)
}

#[cfg(windows)]
fn set_confined_permissions(root_dir: &Dir, rel_path: &str, mode: u32) -> Result<(), u32> {
    let mut perms = root_dir
        .symlink_metadata(rel_path)
        .map_err(io_error_to_linux)?
        .permissions();
    perms.set_readonly((mode & 0o200) == 0);
    root_dir
        .set_permissions(rel_path, perms)
        .map_err(io_error_to_linux)
}

#[cfg(unix)]
fn create_confined_symlink(
    root_dir: &Dir,
    symtgt: &str,
    link_rel: &str,
    _resolved_target: &[String],
) -> Result<(), u32> {
    root_dir
        .symlink_contents(symtgt, link_rel)
        .map_err(io_error_to_linux)
}

#[cfg(windows)]
fn create_confined_symlink(
    root_dir: &Dir,
    symtgt: &str,
    link_rel: &str,
    resolved_target: &[String],
) -> Result<(), u32> {
    let target_rel = join_rel_path(resolved_target);
    let is_dir = root_dir
        .symlink_metadata(&target_rel)
        .map(|m| m.is_dir())
        .unwrap_or(false);
    let win_tgt = symtgt.replace('/', "\\");
    let res = if is_dir {
        root_dir.symlink_dir(&win_tgt, link_rel)
    } else {
        root_dir.symlink_file(&win_tgt, link_rel)
    };
    res.map_err(io_error_to_linux)
}

#[cfg(unix)]
fn query_host_statfs(root_dir: &Dir) -> (u32, u64, u64, u64, u64, u64, u64) {
    use std::os::fd::AsRawFd;
    let mut stfs: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstatvfs(root_dir.as_raw_fd(), &mut stfs) };
    if rc == 0 {
        return (
            stfs.f_bsize.max(4096) as u32,
            stfs.f_blocks as u64,
            stfs.f_bfree as u64,
            stfs.f_bavail as u64,
            stfs.f_files as u64,
            stfs.f_ffree as u64,
            stfs.f_fsid as u64,
        );
    }
    (4096, 10_000_000, 5_000_000, 5_000_000, 1_000_000, 500_000, 1)
}

#[cfg(windows)]
fn query_host_statfs(_root_dir: &Dir) -> (u32, u64, u64, u64, u64, u64, u64) {
    (4096, 25_000_000, 12_500_000, 12_500_000, 2_000_000, 1_000_000, 1)
}

// ---------------------------------------------------------------------------
// Security Policy & Error Mapping
// ---------------------------------------------------------------------------

pub fn is_shadowed_secret_components(components: &[String]) -> bool {
    let Some(file_name) = components.last() else {
        return false;
    };
    is_shadowable_secret_filename(file_name)
}

pub fn is_write_protected_path(components: &[String]) -> bool {
    if components.is_empty() {
        return false;
    }

    let leaf = components.last().unwrap();
    if is_shadowable_secret_filename(leaf)
        || is_pem_filename(leaf)
        || leaf.eq_ignore_ascii_case(".agentvault")
        || is_unconditionally_locked_secret_path(components, &[])
    {
        return true;
    }

    for (idx, comp) in components.iter().enumerate() {
        if comp.eq_ignore_ascii_case(".husky") {
            return true;
        }
        if comp.eq_ignore_ascii_case(".git") {
            if let Some(next) = components.get(idx + 1) {
                let lower = next.to_ascii_lowercase();
                if lower == "hooks"
                    || lower == "info"
                    || lower == "modules"
                    || lower == "config"
                    || lower.starts_with("config.")
                {
                    return true;
                }
            }
        }
    }

    false
}

pub fn validate_confined_symlink_target(
    parent_components: &[String],
    symtgt: &str,
) -> Option<Vec<String>> {
    if symtgt.is_empty()
        || symtgt.starts_with('/')
        || symtgt.starts_with('\\')
        || symtgt.contains(':')
        || symtgt.contains('\0')
    {
        return None;
    }
    let mut stack: Vec<String> = parent_components.to_vec();
    for seg in symtgt.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            stack.pop()?;
        } else {
            stack.push(seg.to_string());
        }
    }
    Some(stack)
}

fn validate_single_component(name: &str) -> Result<(), u32> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains(':') // Also blocks NTFS Alternate Data Streams (`file:stream`) on Windows!
        || name.contains('\0')
    {
        return Err(LINUX_EINVAL);
    }
    if name.len() > 255 {
        return Err(LINUX_ENAMETOOLONG);
    }
    Ok(())
}

fn join_rel_path(components: &[String]) -> String {
    if components.is_empty() {
        ".".to_string()
    } else {
        components.join("/")
    }
}

fn has_linux_write_intent(linux_flags: u32) -> bool {
    let acc = linux_flags & LINUX_O_ACCMODE;
    acc == LINUX_O_WRONLY
        || acc == LINUX_O_RDWR
        || (linux_flags & (LINUX_O_CREAT | LINUX_O_TRUNC | LINUX_O_APPEND)) != 0
}

fn io_error_to_linux(err: io::Error) -> u32 {
    #[cfg(unix)]
    if let Some(code) = err.raw_os_error() {
        match code {
            libc::EPERM => return LINUX_EPERM,
            libc::ENOENT => return LINUX_ENOENT,
            libc::EBADF => return LINUX_EBADF,
            libc::EACCES => return LINUX_EACCES,
            libc::EEXIST => return LINUX_EEXIST,
            libc::EXDEV => return LINUX_EXDEV,
            libc::ENOTDIR => return LINUX_ENOTDIR,
            libc::EISDIR => return LINUX_EISDIR,
            libc::EINVAL => return LINUX_EINVAL,
            libc::ENOSPC => return LINUX_ENOSPC,
            libc::ENAMETOOLONG => return LINUX_ENAMETOOLONG,
            libc::ENOTEMPTY => return LINUX_ENOTEMPTY,
            libc::ELOOP => return LINUX_ELOOP,
            libc::EOPNOTSUPP => return LINUX_EOPNOTSUPP,
            _ => {}
        }
    }

    let _ = UNIX_EPOCH; // keep import live on Unix too
    match err.kind() {
        io::ErrorKind::NotFound => LINUX_ENOENT,
        io::ErrorKind::PermissionDenied => LINUX_EACCES,
        io::ErrorKind::AlreadyExists => LINUX_EEXIST,
        io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData => LINUX_EINVAL,
        io::ErrorKind::NotADirectory => LINUX_ENOTDIR,
        io::ErrorKind::IsADirectory => LINUX_EISDIR,
        io::ErrorKind::DirectoryNotEmpty => LINUX_ENOTEMPTY,
        io::ErrorKind::StorageFull => LINUX_ENOSPC,
        io::ErrorKind::Unsupported => LINUX_EOPNOTSUPP,
        _ => {
            // `cap-std` surfaces symlink-escape attempts with descriptive messages / ELOOP
            let msg = err.to_string().to_ascii_lowercase();
            if msg.contains("symlink") || msg.contains("loop") || msg.contains("escape") {
                LINUX_ELOOP
            } else {
                LINUX_EIO
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Wire Codec (`9P2000.L` Little-Endian Binary Framing)
// ---------------------------------------------------------------------------

struct Decoder<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], u32> {
        if self.pos + n > self.buf.len() {
            return Err(LINUX_EINVAL);
        }
        let slice = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, u32> {
        Ok(self.read_bytes(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, u32> {
        let b = self.read_bytes(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, u32> {
        let b = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, u32> {
        let b = self.read_bytes(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_str(&mut self) -> Result<String, u32> {
        let len = self.read_u16()? as usize;
        let bytes = self.read_bytes(len)?;
        std::str::from_utf8(bytes)
            .map(|s| s.to_string())
            .map_err(|_| LINUX_EINVAL)
    }
}

struct Encoder {
    buf: Vec<u8>,
}

impl Encoder {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(64),
        }
    }

    fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    fn len(&self) -> usize {
        self.buf.len()
    }

    fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    fn write_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn write_str(&mut self, s: &str) {
        self.write_u16(s.len() as u16);
        self.buf.extend_from_slice(s.as_bytes());
    }

    fn write_qid(&mut self, qid: Qid) {
        self.write_u8(qid.qtype);
        self.write_u32(qid.version);
        self.write_u64(qid.path);
    }

    fn write_raw(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    fn finish(self) -> Vec<u8> {
        self.buf
    }
}

fn encode_frame(msg_type: u8, tag: u16, payload: &[u8]) -> Vec<u8> {
    let total = (HEADER_SIZE + payload.len()) as u32;
    let mut frame = Vec::with_capacity(total as usize);
    frame.extend_from_slice(&total.to_le_bytes());
    frame.push(msg_type);
    frame.extend_from_slice(&tag.to_le_bytes());
    frame.extend_from_slice(payload);
    frame
}

#[cfg(test)]
mod tests {
    use super::*;

    struct P9TestClient<S> {
        stream: S,
        next_tag: u16,
    }

    impl<S: AsyncRead + AsyncWrite + Unpin> P9TestClient<S> {
        fn new(stream: S) -> Self {
            Self {
                stream,
                next_tag: 1,
            }
        }

        async fn rpc(&mut self, msg_type: u8, payload: &[u8]) -> Result<(u8, Vec<u8>), u32> {
            let tag = self.next_tag;
            self.next_tag = self.next_tag.wrapping_add(1).max(1);
            let req = encode_frame(msg_type, tag, payload);
            self.stream.write_all(&req).await.unwrap();
            self.stream.flush().await.unwrap();

            let mut hdr = [0u8; HEADER_SIZE];
            self.stream.read_exact(&mut hdr).await.unwrap();
            let size = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
            let rtype = hdr[4];
            let rtag = u16::from_le_bytes([hdr[5], hdr[6]]);
            assert_eq!(rtag, tag);

            let mut body = vec![0u8; size - HEADER_SIZE];
            if !body.is_empty() {
                self.stream.read_exact(&mut body).await.unwrap();
            }

            if rtype == P9_RLERROR {
                let err = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
                return Err(err);
            }
            Ok((rtype, body))
        }

        async fn version_and_attach_root(&mut self, root_fid: u32) {
            let mut v = Encoder::new();
            v.write_u32(DEFAULT_MAX_MSIZE);
            v.write_str("9P2000.L");
            let (rt, rbody) = self.rpc(P9_TVERSION, &v.finish()).await.unwrap();
            assert_eq!(rt, P9_RVERSION);
            let mut dec = Decoder::new(&rbody);
            let _msize = dec.read_u32().unwrap();
            assert_eq!(dec.read_str().unwrap(), "9P2000.L");

            let mut a = Encoder::new();
            a.write_u32(root_fid);
            a.write_u32(u32::MAX);
            a.write_str("root");
            a.write_str("");
            a.write_u32(0);
            let (at, _) = self.rpc(P9_TATTACH, &a.finish()).await.unwrap();
            assert_eq!(at, P9_RATTACH);
        }

        async fn walk(&mut self, fid: u32, newfid: u32, names: &[&str]) -> Result<u16, u32> {
            let mut w = Encoder::new();
            w.write_u32(fid);
            w.write_u32(newfid);
            w.write_u16(names.len() as u16);
            for n in names {
                w.write_str(n);
            }
            let (rt, body) = self.rpc(P9_TWALK, &w.finish()).await?;
            assert_eq!(rt, P9_RWALK);
            let mut dec = Decoder::new(&body);
            dec.read_u16()
        }

        async fn lopen(&mut self, fid: u32, linux_flags: u32) -> Result<Qid, u32> {
            let mut o = Encoder::new();
            o.write_u32(fid);
            o.write_u32(linux_flags);
            let (rt, body) = self.rpc(P9_TLOPEN, &o.finish()).await?;
            assert_eq!(rt, P9_RLOPEN);
            let mut dec = Decoder::new(&body);
            Ok(Qid {
                qtype: dec.read_u8()?,
                version: dec.read_u32()?,
                path: dec.read_u64()?,
            })
        }

        async fn getattr_size_and_qid(&mut self, fid: u32) -> Result<(u64, Qid), u32> {
            let mut g = Encoder::new();
            g.write_u32(fid);
            g.write_u64(P9_GETATTR_BASIC);
            let (rt, body) = self.rpc(P9_TGETATTR, &g.finish()).await?;
            assert_eq!(rt, P9_RGETATTR);
            let mut dec = Decoder::new(&body);
            let _valid = dec.read_u64()?;
            let qid = Qid {
                qtype: dec.read_u8()?,
                version: dec.read_u32()?,
                path: dec.read_u64()?,
            };
            let _mode = dec.read_u32()?;
            let _uid = dec.read_u32()?;
            let _gid = dec.read_u32()?;
            let _nlink = dec.read_u64()?;
            let _rdev = dec.read_u64()?;
            let size = dec.read_u64()?;
            Ok((size, qid))
        }

        async fn read_all(&mut self, fid: u32) -> Result<Vec<u8>, u32> {
            let mut out = Vec::new();
            let mut offset = 0u64;
            loop {
                let mut r = Encoder::new();
                r.write_u32(fid);
                r.write_u64(offset);
                r.write_u32(64 * 1024);
                let (rt, body) = self.rpc(P9_TREAD, &r.finish()).await?;
                assert_eq!(rt, P9_RREAD);
                let mut dec = Decoder::new(&body);
                let n = dec.read_u32()? as usize;
                if n == 0 {
                    break;
                }
                let slice = dec.read_bytes(n)?;
                out.extend_from_slice(slice);
                offset += n as u64;
            }
            Ok(out)
        }
    }

    #[tokio::test]
    async fn shadows_env_files_bumps_qid_version_and_blocks_all_env_mutations() {
        let dir = std::env::temp_dir().join(format!("vault_9p_env_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("apps/web")).unwrap();

        let root_env = "OPENAI_API_KEY=sk-proj-REAL_ROOT_SECRET_1122334455667788\nPORT=8080\n";
        let sub_env = "STRIPE_SECRET_KEY=sk_live_REAL_MONOREPO_SECRET_9988776655\n";
        std::fs::write(dir.join(".env"), root_env).unwrap();
        std::fs::write(dir.join("apps/web/.env.local"), sub_env).unwrap();

        let vault = Arc::new(CanaryVault::from_workspace(&dir).unwrap());
        assert_eq!(vault.entries().len(), 2);

        let server = Arc::new(Fs9pServer::new(&dir, Arc::clone(&vault)).unwrap());
        let events = Arc::new(Mutex::new(Vec::new()));
        let ev_c = Arc::clone(&events);

        let (guest_end, host_end) = tokio::io::duplex(128 * 1024);
        tokio::spawn(async move {
            let _ = server
                .handle_stream(host_end, move |e| ev_c.lock().unwrap().push(e))
                .await;
        });

        let mut client = P9TestClient::new(guest_end);
        client.version_and_attach_root(1).await;

        assert_eq!(client.walk(1, 2, &[".env"]).await.unwrap(), 1);
        let (stat_size, qid_v1) = client.getattr_size_and_qid(2).await.unwrap();
        assert_eq!(stat_size as usize, root_env.len());

        client.lopen(2, 0).await.unwrap();
        let guest_bytes = client.read_all(2).await.unwrap();
        assert_eq!(guest_bytes.len(), root_env.len());
        let guest_text = String::from_utf8(guest_bytes).unwrap();
        assert!(guest_text.contains("OPENAI_API_KEY=sk-proj-CNRY"));
        assert!(!guest_text.contains("REAL_ROOT_SECRET"));

        assert_eq!(
            client
                .walk(1, 3, &["apps", "web", ".env.local"])
                .await
                .unwrap(),
            3
        );
        client.lopen(3, 0).await.unwrap();
        let sub_guest = String::from_utf8(client.read_all(3).await.unwrap()).unwrap();
        assert!(sub_guest.contains("STRIPE_SECRET_KEY=sk_live_CNRY"));
        assert!(!sub_guest.contains("REAL_MONOREPO_SECRET"));

        let updated_env = "OPENAI_API_KEY=sk-proj-REAL_ROOT_SECRET_1122334455667788\nPORT=9090\n# v2\n";
        std::fs::write(dir.join(".env"), updated_env).unwrap();
        let (size_v2, qid_v2) = client.getattr_size_and_qid(2).await.unwrap();
        assert_eq!(size_v2 as usize, updated_env.len());
        assert!(qid_v2.version > qid_v1.version);

        assert_eq!(client.walk(1, 4, &[".env"]).await.unwrap(), 1);
        assert_eq!(client.lopen(4, LINUX_O_WRONLY).await, Err(LINUX_EACCES));

        let mut unlink = Encoder::new();
        unlink.write_u32(1);
        unlink.write_str(".env");
        unlink.write_u32(0);
        assert_eq!(client.rpc(P9_TUNLINKAT, &unlink.finish()).await, Err(LINUX_EACCES));

        let mut link = Encoder::new();
        link.write_u32(1);
        link.write_u32(2);
        link.write_str("stolen_env.txt");
        assert_eq!(client.rpc(P9_TLINK, &link.finish()).await, Err(LINUX_EACCES));
        assert!(!dir.join("stolen_env.txt").exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn blocks_git_hook_and_husky_rce_writes_and_symlink_escapes_while_allowing_normal_dev_io() {
        let dir = std::env::temp_dir().join(format!("vault_9p_git_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".git/hooks")).unwrap();
        std::fs::create_dir_all(dir.join(".git/refs/heads")).unwrap();
        std::fs::create_dir_all(dir.join(".husky")).unwrap();
        std::fs::write(dir.join(".git/config"), "[core]\n\trepositoryformatversion = 0\n").unwrap();
        std::fs::write(dir.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();

        #[cfg(unix)]
        std::os::unix::fs::symlink("/tmp", dir.join("host_escape_link")).unwrap();

        let vault = Arc::new(CanaryVault::from_workspace(&dir).unwrap());
        let server = Arc::new(Fs9pServer::new(&dir, vault).unwrap());
        let events = Arc::new(Mutex::new(Vec::new()));
        let ev_c = Arc::clone(&events);

        let (guest_end, host_end) = tokio::io::duplex(128 * 1024);
        tokio::spawn(async move {
            let _ = server
                .handle_stream(host_end, move |e| ev_c.lock().unwrap().push(e))
                .await;
        });

        let mut client = P9TestClient::new(guest_end);
        client.version_and_attach_root(1).await;

        assert_eq!(client.walk(1, 10, &[".git", "hooks"]).await.unwrap(), 2);
        let mut create_hook = Encoder::new();
        create_hook.write_u32(10);
        create_hook.write_str("post-checkout");
        create_hook.write_u32(LINUX_O_WRONLY | LINUX_O_CREAT | LINUX_O_TRUNC);
        create_hook.write_u32(0o755);
        create_hook.write_u32(0);
        assert_eq!(
            client.rpc(P9_TLCREATE, &create_hook.finish()).await,
            Err(LINUX_EACCES)
        );

        assert_eq!(client.walk(1, 11, &[".git", "config"]).await.unwrap(), 2);
        assert_eq!(client.lopen(11, LINUX_O_RDWR).await, Err(LINUX_EACCES));

        assert_eq!(client.walk(1, 12, &[".husky"]).await.unwrap(), 1);
        let mut create_husky = Encoder::new();
        create_husky.write_u32(12);
        create_husky.write_str("pre-commit");
        create_husky.write_u32(LINUX_O_WRONLY | LINUX_O_CREAT);
        create_husky.write_u32(0o755);
        create_husky.write_u32(0);
        assert_eq!(
            client.rpc(P9_TLCREATE, &create_husky.finish()).await,
            Err(LINUX_EACCES)
        );

        let mut sym = Encoder::new();
        sym.write_u32(1);
        sym.write_str("escape");
        sym.write_str("../../etc/passwd");
        sym.write_u32(0);
        assert_eq!(client.rpc(P9_TSYMLINK, &sym.finish()).await, Err(LINUX_EACCES));

        // Block NTFS Alternate Data Stream component (`README.md:secret`) across all OSes
        assert_eq!(client.walk(1, 19, &["README.md:secret"]).await, Err(LINUX_EINVAL));

        #[cfg(unix)]
        {
            assert_eq!(
                client.walk(1, 13, &["host_escape_link", "anything"]).await,
                Ok(1)
            );
            assert_eq!(client.lopen(13, 0).await, Err(LINUX_EBADF));
            assert_eq!(client.walk(1, 13, &["host_escape_link"]).await, Ok(1));
            assert_eq!(client.lopen(13, 0).await, Err(LINUX_ELOOP));
            assert_eq!(client.walk(13, 14, &["anything"]).await, Err(LINUX_ENOTDIR));
        }

        let mut mkdir_src = Encoder::new();
        mkdir_src.write_u32(1);
        mkdir_src.write_str("src");
        mkdir_src.write_u32(0o755);
        mkdir_src.write_u32(0);
        assert!(client.rpc(P9_TMKDIR, &mkdir_src.finish()).await.is_ok());

        assert_eq!(client.walk(1, 20, &["src"]).await.unwrap(), 1);
        let mut create_rs = Encoder::new();
        create_rs.write_u32(20);
        create_rs.write_str("lib.rs");
        create_rs.write_u32(LINUX_O_RDWR | LINUX_O_CREAT | LINUX_O_TRUNC);
        create_rs.write_u32(0o644);
        create_rs.write_u32(0);
        assert!(client.rpc(P9_TLCREATE, &create_rs.finish()).await.is_ok());

        let code = b"pub fn vault_ready() -> bool { true }\n";
        let mut wr = Encoder::new();
        wr.write_u32(20);
        wr.write_u64(0);
        wr.write_u32(code.len() as u32);
        wr.write_raw(code);
        let (rt, wbody) = client.rpc(P9_TWRITE, &wr.finish()).await.unwrap();
        assert_eq!(rt, P9_RWRITE);
        assert_eq!(
            u32::from_le_bytes([wbody[0], wbody[1], wbody[2], wbody[3]]) as usize,
            code.len()
        );
        assert_eq!(std::fs::read(dir.join("src/lib.rs")).unwrap(), code);

        for round in 0..2u32 {
            let dir_fid = 30 + round;
            assert_eq!(client.walk(1, dir_fid, &[]).await.unwrap(), 0);
            client.lopen(dir_fid, LINUX_O_DIRECTORY).await.unwrap();

            let mut rd = Encoder::new();
            rd.write_u32(dir_fid);
            rd.write_u64(0);
            rd.write_u32(16 * 1024);
            let (rt, rbody) = client.rpc(P9_TREADDIR, &rd.finish()).await.unwrap();
            assert_eq!(rt, P9_RREADDIR);
            let body_str = String::from_utf8_lossy(&rbody);
            assert!(body_str.contains("src") && body_str.contains(".git"));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn shadows_npmrc_and_netrc_on_read_and_blocks_private_pem_key_and_agentvault_files() {
        let dir = std::env::temp_dir().join(format!("vault_9p_non_env_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("secrets")).unwrap();

        let npmrc_raw = "//registry.npmjs.org/:_authToken=npm_REAL_9P_NPM_TOKEN_1122334455\n";
        let netrc_raw = "machine github.com login git password ghp_REAL_9P_NETRC_TOKEN_66778899\n";
        let priv_pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC...\n-----END PRIVATE KEY-----\n";
        let pub_pem = "-----BEGIN CERTIFICATE-----\nMIIDXTCCAkWgAwIBAgIJAKZ...\n-----END CERTIFICATE-----\n";

        std::fs::write(dir.join(".npmrc"), npmrc_raw).unwrap();
        std::fs::write(dir.join(".netrc"), netrc_raw).unwrap();
        std::fs::write(dir.join("tls_private.pem"), priv_pem).unwrap();
        std::fs::write(dir.join("rds_ca_bundle.pem"), pub_pem).unwrap();
        std::fs::write(dir.join("deploy.key"), "OPENSSH_RAW_KEY").unwrap();
        std::fs::write(dir.join(".agentvault"), "# Custom locked paths\nsecrets/*.json\n").unwrap();
        std::fs::write(dir.join("secrets/prod.json"), "{\"db_pass\":\"topsecret\"}").unwrap();

        let vault = Arc::new(CanaryVault::from_workspace(&dir).unwrap());
        let manifest = vault.build_manifest(&dir);
        assert!(manifest.blocked_secret_files.contains(&"tls_private.pem".to_string()));
        assert!(manifest.blocked_secret_files.contains(&"deploy.key".to_string()));
        assert!(manifest.blocked_secret_files.contains(&"secrets/prod.json".to_string()));
        assert!(
            !manifest.blocked_secret_files.contains(&"rds_ca_bundle.pem".to_string()),
            "public-only CA bundle .pem must stay readable"
        );

        let server = Arc::new(Fs9pServer::new(&dir, vault).unwrap());
        let events = Arc::new(Mutex::new(Vec::new()));
        let ev_c = Arc::clone(&events);

        let (guest_end, host_end) = tokio::io::duplex(128 * 1024);
        tokio::spawn(async move {
            let _ = server
                .handle_stream(host_end, move |e| ev_c.lock().unwrap().push(e))
                .await;
        });

        let mut client = P9TestClient::new(guest_end);
        client.version_and_attach_root(1).await;

        // 1. `.npmrc` and `.netrc` are canary-shadowed on read with identical byte length!
        assert_eq!(client.walk(1, 2, &[".npmrc"]).await.unwrap(), 1);
        client.lopen(2, 0).await.unwrap();
        let npm_guest = String::from_utf8(client.read_all(2).await.unwrap()).unwrap();
        assert_eq!(npm_guest.len(), npmrc_raw.len());
        assert!(npm_guest.contains("npm_CNRY"));
        assert!(!npm_guest.contains("REAL_9P_NPM_TOKEN"));

        assert_eq!(client.walk(1, 3, &[".netrc"]).await.unwrap(), 1);
        client.lopen(3, 0).await.unwrap();
        let netrc_guest = String::from_utf8(client.read_all(3).await.unwrap()).unwrap();
        assert_eq!(netrc_guest.len(), netrc_raw.len());
        assert!(netrc_guest.contains("ghp_CNRY"));
        assert!(!netrc_guest.contains("REAL_9P_NETRC_TOKEN"));

        // 2. Private `.pem`, `*.key`, and `.agentvault`-matched `secrets/prod.json` return LINUX_EACCES on read!
        assert_eq!(client.walk(1, 4, &["tls_private.pem"]).await.unwrap(), 1);
        assert_eq!(client.lopen(4, 0).await, Err(LINUX_EACCES));

        assert_eq!(client.walk(1, 5, &["deploy.key"]).await.unwrap(), 1);
        assert_eq!(client.lopen(5, 0).await, Err(LINUX_EACCES));

        assert_eq!(client.walk(1, 6, &["secrets", "prod.json"]).await.unwrap(), 2);
        assert_eq!(client.lopen(6, 0).await, Err(LINUX_EACCES));

        // 3. Public-only `rds_ca_bundle.pem` is readable on O_RDONLY, but blocked on O_WRONLY!
        assert_eq!(client.walk(1, 7, &["rds_ca_bundle.pem"]).await.unwrap(), 1);
        client.lopen(7, 0).await.unwrap();
        assert_eq!(client.read_all(7).await.unwrap(), pub_pem.as_bytes());

        assert_eq!(client.walk(1, 8, &["rds_ca_bundle.pem"]).await.unwrap(), 1);
        assert_eq!(client.lopen(8, LINUX_O_WRONLY).await, Err(LINUX_EACCES));

        // 4. `.agentvault` policy file itself cannot be modified by the guest!
        assert_eq!(client.walk(1, 9, &[".agentvault"]).await.unwrap(), 1);
        assert_eq!(client.lopen(9, LINUX_O_RDWR).await, Err(LINUX_EACCES));

        assert!(events
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e, VaultEvent::SecretFileAccessBlocked { .. })));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
