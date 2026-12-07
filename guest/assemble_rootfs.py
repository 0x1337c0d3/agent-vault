#!/usr/bin/env python3
"""
Docker-free Alpine ARM64 `vmlinuz` + `initramfs.cpio.gz` builder for Agent Vault.

Runs natively on macOS (zero Docker, zero root/sudo, zero case-sensitive APFS volumes):
1. Downloads & SHA1-verifies official Alpine v3.21 aarch64 `.apk` packages into a local cache.
2. Resolves the full transitive dependency graph (including `so:` and `cmd:` provides).
3. Unwraps `boot/vmlinuz-virt` from EFI `zimg` into a raw `ARM\x64` kernel image for `VZLinuxBootLoader`.
4. Streams all rootfs entries, static `vault-guestd`, and `/init` directly into a `newc` (`070701`)
   `initramfs.cpio.gz` archive with `uid=0, gid=0` and exact POSIX permissions.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import os
import stat
import struct
import sys
import tarfile
import urllib.request
import zlib
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

ALPINE_BRANCH = "v3.21"
ALPINE_MIRROR = f"https://dl-cdn.alpinelinux.org/alpine/{ALPINE_BRANCH}"
REPOS = ("main", "community")

ROOT_PACKAGES = [
    "alpine-baselayout",
    "alpine-baselayout-data",
    "busybox",
    "kmod",
    "ca-certificates-bundle",
    "bash",
    "coreutils",
    "curl",
    "e2fsprogs",
    "e2fsprogs-extra",
    "git",
    "nodejs",
    "npm",
    "openssh",
    "python3",
    "py3-pip",
    "ripgrep",
]

KERNEL_PACKAGE = "linux-virt"

# Keep all core/virtio/vsock/9p/ext4/crypto/lib kernel modules while omitting bulky hardware NIC/GPU/sound drivers
INCLUDED_KMOD_PREFIXES = (
    "kernel/arch/",
    "kernel/crypto/",
    "kernel/lib/",
    "kernel/drivers/virtio/",
    "kernel/drivers/vhost/",
    "kernel/drivers/hv/",
    "kernel/drivers/scsi/",
    "kernel/drivers/block/",
    "kernel/drivers/char/hw_random/",
    "kernel/drivers/char/virtio",
    "kernel/drivers/pci/",
    "kernel/fs/9p/",
    "kernel/fs/ext4/",
    "kernel/fs/jbd2/",
    "kernel/fs/mbcache",
    "kernel/fs/netfs/",
    "kernel/fs/nls/",
    "kernel/fs/iomap/",
    "kernel/net/9p/",
    "kernel/net/core/",
    "kernel/net/vmw_vsock/",
)


class ApkPkg:
    def __init__(self, repo: str, arch: str, fields: Dict[str, str]) -> None:
        self.repo = repo
        self.arch = arch
        self.name = fields["P"]
        self.version = fields["V"]
        self.checksum = fields.get("C", "")
        self.license = fields.get("L", "Unknown")
        self.upstream_url = fields.get("U", "")
        self.origin = fields.get("o", self.name)
        self.deps = [
            tok.lstrip("!")
            for tok in fields.get("D", "").split()
            if tok and not tok.startswith("!")
        ]
        self.provides = [self.name]
        for tok in fields.get("p", "").split():
            prov_name = tok.split("=", 1)[0]
            if prov_name:
                self.provides.append(prov_name)

    @property
    def filename(self) -> str:
        return f"{self.name}-{self.version}.apk"

    @property
    def url(self) -> str:
        return f"{ALPINE_MIRROR}/{self.repo}/{self.arch}/{self.filename}"

    @property
    def alpine_aport_url(self) -> str:
        branch_slug = f"{ALPINE_BRANCH.lstrip('v')}-stable"
        return f"https://gitlab.alpinelinux.org/alpine/aports/-/tree/{branch_slug}/{self.repo}/{self.origin}"


def fetch_bytes(url: str, cache_path: Path, expected_q1_sha1: Optional[str] = None) -> bytes:
    if cache_path.exists():
        cached = cache_path.read_bytes()
        if expected_q1_sha1 is None or verify_q1_sha1(cached, expected_q1_sha1):
            return cached

    cache_path.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": "AgentVault-RootfsBuilder/0.1"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = resp.read()

    if expected_q1_sha1 and not verify_q1_sha1(data, expected_q1_sha1):
        raise RuntimeError(f"SHA1 mismatch for {url}")

    cache_path.write_bytes(data)
    return data


def split_gzip_members(data: bytes) -> List[bytes]:
    members: List[bytes] = []
    view = memoryview(data)
    while view:
        dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        dec.decompress(view)
        if not dec.eof:
            raise RuntimeError("Truncated gzip stream in .apk archive")
        consumed = len(view) - len(dec.unused_data)
        members.append(bytes(view[:consumed]))
        view = view[consumed:]
    return members


def verify_q1_sha1(data: bytes, checksum_field: str) -> bool:
    if not checksum_field.startswith("Q1"):
        return True
    expected = base64.b64decode(checksum_field[2:])
    # In Alpine APKv2, `C:Q1...` is the SHA-1 of the control gzip stream (`members[-2]`),
    # or `members[0]` on unsigned 2-stream packages.
    members = split_gzip_members(data)
    return any(hashlib.sha1(m).digest() == expected for m in members)


def load_apk_indices(cache_dir: Path, arch: str) -> Tuple[Dict[str, ApkPkg], Dict[str, str]]:
    pkgs: Dict[str, ApkPkg] = {}
    provides_map: Dict[str, str] = {}

    for repo in REPOS:
        idx_url = f"{ALPINE_MIRROR}/{repo}/{arch}/APKINDEX.tar.gz"
        raw = fetch_bytes(idx_url, cache_dir / f"APKINDEX-{ALPINE_BRANCH}-{repo}-{arch}.tar.gz")
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
            member = tf.extractfile("APKINDEX")
            assert member is not None
            text = member.read().decode("utf-8")

        for block in text.split("\n\n"):
            if not block.strip():
                continue
            fields: Dict[str, str] = {}
            for line in block.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    fields[k] = v
            if "P" not in fields or "V" not in fields:
                continue
            pkg = ApkPkg(repo, arch, fields)
            pkgs[pkg.name] = pkg
            for prov in pkg.provides:
                provides_map.setdefault(prov, pkg.name)

    return pkgs, provides_map


def normalize_dep_token(tok: str) -> str:
    for sep in (">=", "<=", "=", "<", ">", "~"):
        if sep in tok:
            return tok.split(sep, 1)[0]
    return tok


def resolve_closure(
    seed_names: Iterable[str],
    pkgs: Dict[str, ApkPkg],
    provides_map: Dict[str, str],
) -> List[ApkPkg]:
    ordered: List[ApkPkg] = []
    visited: Set[str] = set()

    def visit(pkg_name: str) -> None:
        if pkg_name in visited:
            return
        pkg = pkgs.get(pkg_name)
        if pkg is None:
            return
        visited.add(pkg_name)
        for raw_dep in pkg.deps:
            dep_key = normalize_dep_token(raw_dep)
            if dep_key == "/bin/sh":
                dep_target = "busybox"
            else:
                dep_target = provides_map.get(dep_key)
            if dep_target:
                visit(dep_target)
        ordered.append(pkg)

    for s in seed_names:
        if s not in pkgs:
            raise RuntimeError(f"Package '{s}' not found in Alpine {ALPINE_BRANCH} APKINDEX")
        visit(s)

    return ordered


def iter_apk_tar_entries(apk_bytes: bytes) -> Iterable[Tuple[str, int, int, str, bytes]]:
    """
    Iterates `(path, mode, typeflag_byte, linkname, file_bytes)` across concatenated gzip streams
    inside an Alpine `.apk` archive, skipping APK metadata (`.PKGINFO`, `.SIGN.*`, `.trigger`, `PaxHeaders`).
    """
    decompressed = gzip.decompress(apk_bytes)
    pos = 0
    pending_longname: Optional[str] = None
    pending_longlink: Optional[str] = None
    pax_path: Optional[str] = None
    pax_linkpath: Optional[str] = None

    while pos + 512 <= len(decompressed):
        hdr = decompressed[pos : pos + 512]
        pos += 512
        if hdr == b"\x00" * 512:
            continue

        raw_name = hdr[0:100].split(b"\x00", 1)[0].decode("utf-8", "replace")
        mode_raw = hdr[100:108].split(b"\x00", 1)[0].strip()
        size_raw = hdr[124:136].split(b"\x00", 1)[0].strip()
        typeflag = hdr[156:157]
        raw_link = hdr[157:257].split(b"\x00", 1)[0].decode("utf-8", "replace")
        magic = hdr[257:263]
        prefix = (
            hdr[345:500].split(b"\x00", 1)[0].decode("utf-8", "replace")
            if magic.startswith(b"ustar")
            else ""
        )

        mode = int(mode_raw, 8) if mode_raw else 0o644
        size = int(size_raw, 8) if size_raw else 0
        payload = decompressed[pos : pos + size]
        pos += (size + 511) & ~511

        # PAX extended header (`x` or `g`)
        if typeflag in (b"x", b"g"):
            for line in payload.decode("utf-8", "replace").splitlines():
                sp = line.find(" ")
                if sp > 0:
                    kv = line[sp + 1 :]
                    if kv.startswith("path="):
                        pax_path = kv[5:]
                    elif kv.startswith("linkpath="):
                        pax_linkpath = kv[9:]
            continue

        # GNU longname / longlink
        if typeflag == b"L":
            pending_longname = payload.rstrip(b"\x00").decode("utf-8", "replace")
            continue
        if typeflag == b"K":
            pending_longlink = payload.rstrip(b"\x00").decode("utf-8", "replace")
            continue

        full_name = pax_path or pending_longname or (f"{prefix}/{raw_name}" if prefix else raw_name)
        link_name = pax_linkpath or pending_longlink or raw_link
        pending_longname = None
        pending_longlink = None
        pax_path = None
        pax_linkpath = None

        clean = full_name.lstrip("./")
        if not clean or clean.startswith(".SIGN.") or clean in (".PKGINFO", ".pre-install", ".post-install", ".trigger"):
            continue
        if "/PaxHeaders/" in clean or clean.startswith("PaxHeaders/"):
            continue

        yield (clean, mode & 0o7777, typeflag[0] if typeflag else ord("0"), link_name, payload)


def prepare_kernel_for_arch(vmlinuz_bytes: bytes, arch: str) -> bytes:
    """
    - On `aarch64`: unwraps EFI `zimg` into a raw `ARM\\x64` `Image` for `VZLinuxBootLoader` / KVM.
    - On `x86_64`: verifies standard Linux `bzImage` (`HdrS` boot protocol magic at 0x202) for
      KVM / Firecracker / Cloud-Hypervisor / Windows HCS & WHPX.
    """
    if arch == "x86_64":
        if len(vmlinuz_bytes) > 0x206 and vmlinuz_bytes[0x202:0x206] == b"HdrS":
            return vmlinuz_bytes
        raise RuntimeError("x86_64 vmlinuz-virt missing Linux bzImage HdrS magic")

    if len(vmlinuz_bytes) >= 64 and vmlinuz_bytes[56:60] == b"ARM\x64":
        return vmlinuz_bytes

    if vmlinuz_bytes[:8] == b"MZ\x00\x00zimg":
        payload_offset, payload_size = struct.unpack_from("<II", vmlinuz_bytes, 8)
        comp_type = vmlinuz_bytes[24:32].split(b"\x00", 1)[0].decode("ascii", "replace")
        compressed = vmlinuz_bytes[payload_offset : payload_offset + payload_size]
        if comp_type == "gzip":
            # Trailing 4 bytes in zboot payload may carry size metadata; decompressobj stops cleanly at gzip EOF
            d = zlib.decompressobj(16 + zlib.MAX_WBITS)
            image = d.decompress(compressed)
        else:
            raise RuntimeError(f"Unsupported EFI zboot compression '{comp_type}'")

        if len(image) >= 64 and image[56:60] == b"ARM\x64":
            return image

    raise RuntimeError("Kernel image did not unwrap to a valid ARM64 Linux Image header")


class CpioNewcWriter:
    def __init__(self, out_stream: io.BufferedIOBase) -> None:
        self.out = out_stream
        self.next_ino = 100
        self.seen_dirs: Set[str] = set()

    def ensure_parent_dirs(self, rel_path: str) -> None:
        parts = [p for p in rel_path.strip("/").split("/")[:-1] if p]
        cur = ""
        for p in parts:
            cur = f"{cur}/{p}" if cur else p
            if cur not in self.seen_dirs:
                self.add_dir(cur, 0o755)

    def add_dir(self, rel_path: str, perm: int = 0o755) -> None:
        clean = rel_path.strip("/")
        if not clean or clean in self.seen_dirs:
            return
        self.ensure_parent_dirs(clean)
        self.seen_dirs.add(clean)
        self._write_entry(clean, stat.S_IFDIR | (perm & 0o7777), b"", nlink=2)

    def add_file(self, rel_path: str, data: bytes, perm: int = 0o644) -> None:
        clean = rel_path.strip("/")
        self.ensure_parent_dirs(clean)
        self._write_entry(clean, stat.S_IFREG | (perm & 0o7777), data, nlink=1)

    def add_symlink(self, rel_path: str, target: str) -> None:
        clean = rel_path.strip("/")
        self.ensure_parent_dirs(clean)
        self._write_entry(clean, stat.S_IFLNK | 0o777, target.encode("utf-8"), nlink=1)

    def finish(self) -> None:
        self._write_raw_entry("TRAILER!!!", 0, b"", ino=0, nlink=1)

    def _write_entry(self, name: str, mode: int, payload: bytes, nlink: int) -> None:
        ino = self.next_ino
        self.next_ino += 1
        self._write_raw_entry(name, mode, payload, ino=ino, nlink=nlink)

    def _write_raw_entry(self, name: str, mode: int, payload: bytes, ino: int, nlink: int) -> None:
        name_bytes = name.encode("utf-8") + b"\x00"
        namesize = len(name_bytes)
        filesize = len(payload)
        header = (
            "070701"
            f"{ino:08X}"
            f"{mode:08X}"
            f"{0:08X}"  # uid = 0 (root)
            f"{0:08X}"  # gid = 0 (root)
            f"{nlink:08X}"
            f"{1700000000:08X}"  # deterministic mtime
            f"{filesize:08X}"
            f"{3:08X}"
            f"{1:08X}"
            f"{0:08X}"
            f"{0:08X}"
            f"{namesize:08X}"
            f"{0:08X}"
        ).encode("ascii")

        self.out.write(header)
        self.out.write(name_bytes)
        hdr_pad = (4 - ((110 + namesize) % 4)) % 4
        if hdr_pad:
            self.out.write(b"\x00" * hdr_pad)

        if filesize:
            self.out.write(payload)
            data_pad = (4 - (filesize % 4)) % 4
            if data_pad:
                self.out.write(b"\x00" * data_pad)


def should_keep_kmod_entry(rel_path: str) -> bool:
    # Keep `/lib/modules/<ver>/modules.*` indices and selected kernel driver subtrees
    parts = rel_path.split("/", 3)
    if len(parts) < 4 or parts[0] != "lib" or parts[1] != "modules":
        return False
    sub = parts[3]
    if sub.startswith("modules."):
        return True
    return sub.startswith(INCLUDED_KMOD_PREFIXES)


def main() -> None:
    if len(sys.argv) not in (4, 5):
        print(
            f"Usage: {sys.argv[0]} <vault-guestd-elf> <cache-dir> <out-dir> [aarch64|x86_64]",
            file=sys.stderr,
        )
        sys.exit(1)

    guestd_bin_path = Path(sys.argv[1])
    cache_dir = Path(sys.argv[2])
    out_dir = Path(sys.argv[3])
    arch = sys.argv[4] if len(sys.argv) == 5 else "aarch64"
    if arch not in ("aarch64", "x86_64"):
        raise RuntimeError(f"Unsupported guest architecture '{arch}'")
    out_dir.mkdir(parents=True, exist_ok=True)

    guestd_bytes = guestd_bin_path.read_bytes()
    if guestd_bytes[:4] != b"\x7fELF":
        raise RuntimeError(f"{guestd_bin_path} is not a Linux ELF binary")

    print(f"==> Resolving Alpine {ALPINE_BRANCH} ({arch}) package graph...")
    pkgs, provides = load_apk_indices(cache_dir, arch)
    userland_closure = resolve_closure(ROOT_PACKAGES, pkgs, provides)
    kernel_pkg = pkgs[KERNEL_PACKAGE]

    print(f"==> Resolved {len(userland_closure)} userland packages + {kernel_pkg.filename}")

    # Virtual filesystem table so later packages / overlays cleanly override earlier ones without duplicates
    vfs: Dict[str, Tuple[str, int, bytes]] = {}
    hardlink_targets: List[Tuple[str, str]] = []

    for pkg in userland_closure:
        apk_raw = fetch_bytes(pkg.url, cache_dir / pkg.filename, pkg.checksum)
        for path, perm, tflag, linkname, data in iter_apk_tar_entries(apk_raw):
            clean = path.strip("/")
            if not clean:
                continue
            if tflag == ord("5"):
                vfs[clean] = ("dir", perm or 0o755, b"")
            elif tflag == ord("2"):
                vfs[clean] = ("symlink", 0o777, linkname.encode("utf-8"))
            elif tflag == ord("1"):
                hardlink_targets.append((clean, linkname.strip("/")))
            elif tflag in (ord("0"), 0):
                vfs[clean] = ("file", perm, data)

    for link_path, target_path in hardlink_targets:
        if target_path in vfs:
            vfs[link_path] = vfs[target_path]

    # Strip PEP 668 `EXTERNALLY-MANAGED` marker inside the sandbox VM so `pip install <pkg>`
    # works alongside `python3 -m venv` without requiring `--break-system-packages`.
    for k in [k for k in vfs if k.startswith("usr/lib/python") and k.endswith("/EXTERNALLY-MANAGED")]:
        del vfs[k]

    # Provide `python` -> `python3` and `pip` -> `pip3` convenience symlinks for agent scripts
    if "usr/bin/python3" in vfs:
        vfs.setdefault("usr/bin/python", ("symlink", 0o777, b"python3"))
    if "usr/bin/pip3" in vfs:
        vfs.setdefault("usr/bin/pip", ("symlink", 0o777, b"pip3"))

    # Extract kernel + essential virtio/vsock/9p/ext4 modules from `linux-virt`
    print(f"==> Extracting ARM64 kernel & virtio/9p/vsock/ext4 modules from {kernel_pkg.filename}...")
    kernel_apk = fetch_bytes(kernel_pkg.url, cache_dir / kernel_pkg.filename, kernel_pkg.checksum)
    unwrapped_kernel: Optional[bytes] = None

    for path, perm, tflag, linkname, data in iter_apk_tar_entries(kernel_apk):
        clean = path.strip("/")
        if clean == "boot/vmlinuz-virt" and tflag in (ord("0"), 0):
            unwrapped_kernel = prepare_kernel_for_arch(data, arch)
        elif clean.startswith("lib/modules/") and should_keep_kmod_entry(clean):
            if tflag == ord("5"):
                vfs[clean] = ("dir", perm or 0o755, b"")
            elif tflag == ord("2"):
                vfs[clean] = ("symlink", 0o777, linkname.encode("utf-8"))
            elif tflag in (ord("0"), 0):
                vfs[clean] = ("file", perm, data)

    if unwrapped_kernel is None:
        raise RuntimeError("boot/vmlinuz-virt not found inside linux-virt package")

    vmlinuz_out = out_dir / "vmlinuz"
    vmlinuz_out.write_bytes(unwrapped_kernel)

    # Ensure core rootfs directories, BusyBox symlinks, /etc/passwd, and Agent Vault PID 1 init
    for req_dir in (
        "proc",
        "sys",
        "dev",
        "dev/pts",
        "tmp",
        "run",
        "work",
        "opt/agent-tools",
        "opt/agent-tools/bin",
        "etc/ssl/certs",
        "etc/profile.d",
        "etc/bash",
        "sbin",
        "bin",
        "usr/bin",
        "usr/sbin",
        "usr/local/bin",
    ):
        vfs.setdefault(req_dir, ("dir", 0o1777 if req_dir == "tmp" else 0o755, b""))

    for applet in (
        "sh", "ash", "mount", "umount", "mkdir", "ln", "cat", "ls", "rm", "cp", "mv",
        "chmod", "chown", "sleep", "ps", "pidof", "kill", "killall", "grep", "egrep",
        "fgrep", "sed", "awk", "tar", "gzip", "gunzip", "zcat", "find", "xargs", "vi",
        "less", "more", "head", "tail", "wc", "sort", "uniq", "tr", "cut", "du", "df",
        "free", "top", "uptime", "dmesg", "hostname", "uname", "date", "id", "env",
        "which", "readlink", "realpath", "touch", "dd", "od", "hexdump", "clear", "reset",
    ):
        vfs.setdefault(f"bin/{applet}", ("symlink", 0o777, b"/bin/busybox"))
    for sbin_applet in ("ip", "ifconfig", "route", "sysctl", "hwclock", "poweroff", "reboot"):
        vfs.setdefault(f"sbin/{sbin_applet}", ("symlink", 0o777, b"/bin/busybox"))

    # Pre-seed `/etc/hosts` and `/etc/resolv.conf` so local hostname & stub lookups never stall
    vfs["etc/hosts"] = (
        "file",
        0o644,
        b"127.0.0.1\tlocalhost agent-vault\n::1\t\tlocalhost ip6-localhost ip6-loopback agent-vault\n",
    )
    vfs["etc/resolv.conf"] = (
        "file",
        0o644,
        b"nameserver 127.0.0.1\noptions timeout:1 attempts:1\n",
    )
    vfs.setdefault(
        "etc/alpine-release",
        ("file", 0o644, f"{ALPINE_BRANCH.lstrip('v')}.0\n".encode("utf-8")),
    )

    # Link `/sbin/modprobe` and `/sbin/insmod` to `/bin/kmod` if `kmod` installed there
    if "bin/kmod" in vfs:
        vfs["sbin/modprobe"] = ("symlink", 0o777, b"/bin/kmod")
        vfs["sbin/insmod"] = ("symlink", 0o777, b"/bin/kmod")
        vfs["sbin/depmod"] = ("symlink", 0o777, b"/bin/kmod")

    # Seed `/etc/ssl/certs/ca-certificates.crt` from `ca-certificates-bundle` (`/etc/ssl/cert.pem`)
    if "etc/ssl/cert.pem" in vfs and "etc/ssl/certs/ca-certificates.crt" not in vfs:
        vfs["etc/ssl/certs/ca-certificates.crt"] = vfs["etc/ssl/cert.pem"]

    if "etc/passwd" in vfs and "bin/bash" in vfs:
        kind, perm, passwd_bytes = vfs["etc/passwd"]
        vfs["etc/passwd"] = (
            kind,
            perm,
            passwd_bytes.replace(
                b"root:x:0:0:root:/root:/bin/sh",
                b"root:x:0:0:root:/root:/bin/bash",
            ),
        )
    else:
        vfs.setdefault(
            "etc/passwd",
            ("file", 0o644, b"root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/:/sbin/nologin\n"),
        )
    vfs.setdefault("etc/group", ("file", 0o644, b"root:x:0:root\nnogroup:x:65534:\n"))
    # Ensure `sshd` privilege-separation user/group & unlocked `/etc/shadow` (`*` instead of `!`)
    # exist for zero-NIC `sshd -i` (`agent-vault ssh-stdio`)
    _, p_perm, p_bytes = vfs["etc/passwd"]
    if b"sshd:" not in p_bytes:
        vfs["etc/passwd"] = ("file", p_perm, p_bytes + b"sshd:x:22:22:sshd:/var/empty:/sbin/nologin\n")
    _, g_perm, g_bytes = vfs["etc/group"]
    if b"sshd:" not in g_bytes:
        vfs["etc/group"] = ("file", g_perm, g_bytes + b"sshd:x:22:\n")
    if "etc/shadow" in vfs:
        _, s_perm, s_bytes = vfs["etc/shadow"]
        s_bytes = s_bytes.replace(b"root:!:", b"root:*:")
        if b"sshd:" not in s_bytes:
            s_bytes += b"sshd:*:19000:0:99999:7:::\n"
        vfs["etc/shadow"] = ("file", 0o600, s_bytes)
    else:
        vfs["etc/shadow"] = (
            "file",
            0o600,
            b"root:*:19000:0:99999:7:::\nnobody:*:19000:0:99999:7:::\nsshd:*:19000:0:99999:7:::\n",
        )
    vfs["var/empty"] = ("dir", 0o755, b"")

    # Note: `alpine-baselayout-data` provides `/etc/profile` with a hardcoded
    # `export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"` that
    # otherwise clobbers `vault-guestd`'s `PATH` on login shells (`bash -l` / `sh -l`).
    # Patch `/etc/profile` directly AND install `/etc/profile.d` + `/etc/bash` hooks.
    default_guest_path = b"/opt/agent-tools/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    if "etc/profile" in vfs:
        kind, perm, profile_bytes = vfs["etc/profile"]
        patched_profile = profile_bytes.replace(
            b'export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"',
            b'export PATH="' + default_guest_path + b'"',
        )
        vfs["etc/profile"] = (kind, perm, patched_profile)
    else:
        vfs["etc/profile"] = (
            "file",
            0o644,
            b'export PATH="' + default_guest_path + b'"\n',
        )

    agent_vault_shell_rc = (
        'case ":$PATH:" in\n'
        '    *:/opt/agent-tools/bin:*) ;;\n'
        '    *) export PATH="/opt/agent-tools/bin${PATH:+:$PATH}" ;;\n'
        'esac\n'
        'export NPM_CONFIG_PREFIX="${NPM_CONFIG_PREFIX:-/opt/agent-tools}"\n'
        'export PYTHONUSERBASE="${PYTHONUSERBASE:-/opt/agent-tools}"\n'
        'case "$-" in\n'
        '    *i*)\n'
        '        if [ -n "${BASH_VERSION:-}" ]; then\n'
        '            PS1=\'\\[\\e[38;2;52;211;153m\\]vault\\[\\e[0m\\]:\\[\\e[38;2;94;234;212m\\]\\w\\[\\e[0m\\]\\$ \'\n'
        '        fi\n'
        '        ;;\n'
        'esac\n'
    ).encode("utf-8")
    vfs["etc/profile.d/99-agent-vault.sh"] = ("file", 0o644, agent_vault_shell_rc)
    vfs["etc/bash/agent-vault.sh"] = ("file", 0o644, agent_vault_shell_rc)

    init_script = (
        "#!/bin/busybox sh\n"
        "export HOME=/root USER=root LOGNAME=root PATH=\"/opt/agent-tools/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\"\n"
        "mount -t proc proc /proc 2>/dev/null || true\n"
        "mount -t sysfs sysfs /sys 2>/dev/null || true\n"
        "mount -t devtmpfs devtmpfs /dev 2>/dev/null || true\n"
        "mkdir -p /dev/pts /dev/shm /tmp /run /root /work /opt/agent-tools\n"
        "mount -t devpts devpts /dev/pts 2>/dev/null || true\n"
        "mount -t tmpfs tmpfs /tmp 2>/dev/null || true\n"
        "hostname agent-vault 2>/dev/null || true\n"
        "\n"
        "# Load virtio_rng FIRST (instant hardware CRNG init!) + virtio/vsock/9p/ext4 in a single modprobe invocation\n"
        "/sbin/modprobe -qa virtio_pci rng_core virtio_rng virtio_blk virtio_console vsock vmw_vsock_virtio_transport_common vmw_vsock_virtio_transport 9pnet 9pnet_fd 9p ext4 2>/dev/null || true\n"
        "if [ -d /sys/bus/vmbus ]; then\n"
        "    /sbin/modprobe -qa hv_vmbus hv_storvsc hv_sock 2>/dev/null || true\n"
        "fi\n"
        "\n"
        "ip link set lo up >/dev/null 2>&1 || ifconfig lo 127.0.0.1 up >/dev/null 2>&1 || true\n"
        "exec /sbin/vault-guestd-bin\n"
    ).encode("utf-8")

    def make_npm_installer_script(pkg_spec: str, bin_name: str) -> bytes:
        return (
            "#!/bin/sh\n"
            "set -e\n"
            f"echo '==> Installing {pkg_spec} into persistent /opt/agent-tools...'\n"
            "mkdir -p /opt/agent-tools/bin\n"
            f"STAMP=\"/opt/agent-tools/.installing-{bin_name}\"\n"
            "OK=0\n"
            "cleanup() {\n"
            "    rm -rf /tmp/npm-cache\n"
            "    if [ \"$OK\" -ne 1 ]; then\n"
            f"        rm -f \"/opt/agent-tools/bin/{bin_name}\"\n"
            "    fi\n"
            "    sync\n"
            "}\n"
            "trap cleanup EXIT\n"
            ": > \"$STAMP\"\n"
            "sync\n"
            f"npm install -g --no-audit --no-fund --cache /tmp/npm-cache --prefix /opt/agent-tools {pkg_spec}\n"
            "OK=1\n"
            "rm -f \"$STAMP\"\n"
            "sync\n"
            "echo '==> Installed!'\n"
        ).encode("utf-8")

    def make_bootstrap_shim(bin_name: str, installer_name: str) -> bytes:
        return (
            "#!/bin/sh\n"
            "set -e\n"
            f"if [ -e \"/opt/agent-tools/.installing-{bin_name}\" ] || [ ! -x \"/opt/agent-tools/bin/{bin_name}\" ]; then\n"
            f"    /usr/local/bin/{installer_name}\n"
            "fi\n"
            f'exec /opt/agent-tools/bin/{bin_name} "$@"\n'
        ).encode("utf-8")

    install_claude_script = make_npm_installer_script("@anthropic-ai/claude-code", "claude")
    install_codex_script = make_npm_installer_script("@openai/codex", "codex")
    install_opencode_script = make_npm_installer_script("opencode-ai", "opencode")

    install_antigravity_script = (
        "#!/bin/sh\n"
        "set -e\n"
        "echo '==> Installing Google Antigravity CLI (agy) into persistent /opt/agent-tools...'\n"
        "mkdir -p /opt/agent-tools/bin\n"
        "STAMP=\"/opt/agent-tools/.installing-agy\"\n"
        "TMP_INSTALLER=\"/tmp/install-antigravity.$$.sh\"\n"
        "OK=0\n"
        "cleanup() {\n"
        "    rm -f \"$TMP_INSTALLER\"\n"
        "    rm -rf /root/.cache/antigravity/staging\n"
        "    if [ \"$OK\" -ne 1 ]; then\n"
        "        rm -f /opt/agent-tools/bin/agy /opt/agent-tools/bin/antigravity\n"
        "        if [ -f /opt/agent-tools/bin/agy.bak ]; then\n"
        "            mv -f /opt/agent-tools/bin/agy.bak /opt/agent-tools/bin/agy\n"
        "            ln -sf agy /opt/agent-tools/bin/antigravity\n"
        "        fi\n"
        "    fi\n"
        "    sync\n"
        "}\n"
        "trap cleanup EXIT\n"
        ": > \"$STAMP\"\n"
        "sync\n"
        "curl -fsSL https://antigravity.google/cli/install.sh -o \"$TMP_INSTALLER\"\n"
        "if [ -f /opt/agent-tools/bin/agy ]; then\n"
        "    mv -f /opt/agent-tools/bin/agy /opt/agent-tools/bin/agy.bak\n"
        "fi\n"
        "bash \"$TMP_INSTALLER\" --dir /opt/agent-tools/bin\n"
        "rm -f /opt/agent-tools/bin/agy.bak\n"
        "ln -sf agy /opt/agent-tools/bin/antigravity\n"
        "OK=1\n"
        "rm -f \"$STAMP\"\n"
        "sync\n"
        "echo '==> Installed!'\n"
    ).encode("utf-8")

    vfs["sbin/vault-guestd-bin"] = ("file", 0o755, guestd_bytes)
    vfs["sbin/vault-guestd"] = ("file", 0o755, init_script)
    vfs["init"] = ("symlink", 0o777, b"/sbin/vault-guestd")

    sshd_config = (
        "HostKey /etc/ssh/ssh_host_ed25519_key\n"
        "LogLevel ERROR\n"
        "PermitRootLogin prohibit-password\n"
        "PubkeyAuthentication yes\n"
        "PasswordAuthentication no\n"
        "KbdInteractiveAuthentication no\n"
        "AuthorizedKeysFile /root/.ssh/authorized_keys\n"
        "AllowTcpForwarding yes\n"
        "AllowAgentForwarding yes\n"
        "X11Forwarding no\n"
        "PrintMotd no\n"
        "UseDNS no\n"
        "Subsystem sftp internal-sftp\n"
        "SetEnv HTTPS_PROXY=http://127.0.0.1:8080 HTTP_PROXY=http://127.0.0.1:8080 "
        "https_proxy=http://127.0.0.1:8080 http_proxy=http://127.0.0.1:8080 "
        "NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost "
        "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt "
        "NODE_EXTRA_CA_CERTS=/etc/ssl/certs/agent-vault-ca.pem "
        "REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt "
        "CURL_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt\n"
    ).encode("utf-8")
    vfs["etc/ssh/sshd_config"] = ("file", 0o644, sshd_config)

    sshd_inetd_helper = (
        "#!/bin/sh\n"
        "set -e\n"
        "mkdir -p /var/empty /run/sshd /root/.ssh /etc/ssh\n"
        "chown 0:0 / /root /root/.ssh /var/empty\n"
        "chmod 755 / /root /var/empty /run/sshd\n"
        "chmod 700 /root/.ssh\n"
        "KEY_STORE=\"/etc/ssh\"\n"
        "if [ -d /opt/agent-tools/root-state ]; then\n"
        "    KEY_STORE=\"/opt/agent-tools/root-state/ssh\"\n"
        "    mkdir -p \"$KEY_STORE\"\n"
        "    chmod 700 \"$KEY_STORE\"\n"
        "fi\n"
        "if [ ! -f \"$KEY_STORE/ssh_host_ed25519_key\" ]; then\n"
        "    /usr/bin/ssh-keygen -q -t ed25519 -N \"\" -f \"$KEY_STORE/ssh_host_ed25519_key\"\n"
        "fi\n"
        "if [ \"$KEY_STORE\" != \"/etc/ssh\" ]; then\n"
        "    ln -sf \"$KEY_STORE/ssh_host_ed25519_key\" /etc/ssh/ssh_host_ed25519_key\n"
        "    ln -sf \"$KEY_STORE/ssh_host_ed25519_key.pub\" /etc/ssh/ssh_host_ed25519_key.pub\n"
        "fi\n"
        "if [ -n \"${1:-}\" ]; then\n"
        "    printf '%s\\n' \"$1\" > /root/.ssh/authorized_keys\n"
        "    chmod 600 /root/.ssh/authorized_keys\n"
        "fi\n"
        "exec /usr/sbin/sshd -i -e -f /etc/ssh/sshd_config\n"
    ).encode("utf-8")
    vfs["usr/local/bin/agent-vault-sshd-inetd"] = ("file", 0o755, sshd_inetd_helper)

    # Auto-bootstrapping shims in `/usr/local/bin`:
    # Once `/opt/agent-tools/bin/<cli>` exists, `$PATH` (`/opt/agent-tools/bin:...`) hits the real binary directly!
    vfs["usr/local/bin/install-claude-code"] = ("file", 0o755, install_claude_script)
    vfs["usr/local/bin/claude"] = ("file", 0o755, make_bootstrap_shim("claude", "install-claude-code"))

    vfs["usr/local/bin/install-antigravity"] = ("file", 0o755, install_antigravity_script)
    vfs["usr/local/bin/agy"] = ("file", 0o755, make_bootstrap_shim("agy", "install-antigravity"))
    vfs["usr/local/bin/antigravity"] = ("file", 0o755, make_bootstrap_shim("agy", "install-antigravity"))

    vfs["usr/local/bin/install-codex"] = ("file", 0o755, install_codex_script)
    vfs["usr/local/bin/codex"] = ("file", 0o755, make_bootstrap_shim("codex", "install-codex"))

    vfs["usr/local/bin/install-opencode"] = ("file", 0o755, install_opencode_script)
    vfs["usr/local/bin/opencode"] = ("file", 0o755, make_bootstrap_shim("opencode", "install-opencode"))

    initramfs_out = out_dir / "initramfs.cpio.gz"
    print(f"==> Packing {len(vfs)} entries into {initramfs_out} (fast-boot deflate level 1)...")
    with gzip.open(initramfs_out, mode="wb", compresslevel=1) as gz:
        cpio = CpioNewcWriter(gz)
        # Emit directories first, then files & symlinks in deterministic sorted order
        for path in sorted(vfs.keys()):
            kind, perm, payload = vfs[path]
            if kind == "dir":
                cpio.add_dir(path, perm)
        for path in sorted(vfs.keys()):
            kind, perm, payload = vfs[path]
            if kind == "file":
                cpio.add_file(path, payload, perm)
            elif kind == "symlink":
                cpio.add_symlink(path, payload.decode("utf-8"))
        cpio.finish()

    print(
        f"==> Done! Kernel: {vmlinuz_out.stat().st_size / (1024*1024):.1f} MiB | "
        f"Initramfs: {initramfs_out.stat().st_size / (1024*1024):.1f} MiB"
    )

    manifest_pkgs = sorted([kernel_pkg, *userland_closure], key=lambda p: p.name)
    manifest_data = {
        "alpineBranch": ALPINE_BRANCH,
        "architecture": arch,
        "kernelPackage": kernel_pkg.name,
        "kernelVersion": kernel_pkg.version,
        "kernelLicense": kernel_pkg.license,
        "kernelBytes": vmlinuz_out.stat().st_size,
        "initramfsBytes": initramfs_out.stat().st_size,
        "packages": [
            {
                "name": p.name,
                "version": p.version,
                "license": p.license,
                "upstreamUrl": p.upstream_url,
                "sourceUrl": p.alpine_aport_url,
                "apkUrl": p.url,
            }
            for p in manifest_pkgs
        ],
    }
    manifest_out = out_dir / "guest-manifest.json"
    manifest_out.write_text(json.dumps(manifest_data, indent=2) + "\n", encoding="utf-8")
    print(f"==> Wrote guest attribution manifest: {manifest_out} ({len(manifest_pkgs)} packages)")


if __name__ == "__main__":
    main()
