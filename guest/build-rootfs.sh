#!/usr/bin/env bash
# Zero-Docker cross-platform builder for Agent Vault's Linux (`aarch64` or `x86_64`) guest image.
#
# Usage:
#   ./guest/build-rootfs.sh            # Defaults to current host CPU arch (aarch64 or x86_64)
#   ./guest/build-rootfs.sh aarch64    # Apple Silicon / ARM64 Linux / Windows on ARM
#   ./guest/build-rootfs.sh x86_64     # x64 Windows (HCS/WHPX) & x64 Linux (KVM/Firecracker)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HOST_ARCH="$(uname -m)"
if [[ "${1:-}" != "" ]]; then
    GUEST_ARCH="$1"
elif [[ "$HOST_ARCH" == "arm64" || "$HOST_ARCH" == "aarch64" ]]; then
    GUEST_ARCH="aarch64"
else
    GUEST_ARCH="x86_64"
fi

if [[ "$GUEST_ARCH" != "aarch64" && "$GUEST_ARCH" != "x86_64" ]]; then
    echo "error: unsupported arch '$GUEST_ARCH' (expected aarch64 or x86_64)" >&2
    exit 1
fi

RUST_TARGET="${GUEST_ARCH}-unknown-linux-musl"
OUT_DIR="$REPO_ROOT/guest/out"
CACHE_DIR="$REPO_ROOT/target/alpine-apk-cache"
LINKER_DIR="$REPO_ROOT/target/linker-bin"

mkdir -p "$OUT_DIR" "$CACHE_DIR" "$LINKER_DIR"

if ! rustup target list --installed | grep -q "^${RUST_TARGET}$"; then
    echo "==> Installing Rust target ${RUST_TARGET}..."
    rustup target add "$RUST_TARGET"
fi

SYSROOT="$(rustc --print sysroot)"
RUST_LLD="$(find "$SYSROOT" \( -name rust-lld -o -name rust-lld.exe \) | head -n 1)"
if [[ -z "$RUST_LLD" ]]; then
    echo "error: rust-lld not found in $SYSROOT" >&2
    exit 1
fi
if [[ "$RUST_LLD" == *.exe ]]; then
    LLD_WRAPPER="$LINKER_DIR/ld.lld.exe"
    cp -f "$RUST_LLD" "$LLD_WRAPPER"
else
    LLD_WRAPPER="$LINKER_DIR/ld.lld"
    ln -sf "$RUST_LLD" "$LLD_WRAPPER"
fi

echo "==> Cross-compiling static ${GUEST_ARCH} vault-guestd via rust-lld..."
if [[ "$GUEST_ARCH" == "aarch64" ]]; then
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$LLD_WRAPPER" \
        cargo build --manifest-path "$REPO_ROOT/crates/vault-guestd/Cargo.toml" \
        --release --target "$RUST_TARGET"
else
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="$LLD_WRAPPER" \
        cargo build --manifest-path "$REPO_ROOT/crates/vault-guestd/Cargo.toml" \
        --release --target "$RUST_TARGET"
fi

GUESTD_ELF="$REPO_ROOT/target/${RUST_TARGET}/release/vault-guestd"
PYTHON_BIN="$(command -v python3 || command -v python)"
"$PYTHON_BIN" "$REPO_ROOT/guest/assemble_rootfs.py" "$GUESTD_ELF" "$CACHE_DIR" "$OUT_DIR" "$GUEST_ARCH"

ls -lh "$OUT_DIR/vmlinuz" "$OUT_DIR/initramfs.cpio.gz"
