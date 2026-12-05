#!/usr/bin/env bash
# Builds and signs the standalone `agent-vault` CLI for Ghostty & macOS terminals.
# Pass `--install` to symlink into `~/.local/bin/agent-vault`.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="$REPO_ROOT/target/cli"
BIN_PATH="$OUT_DIR/agent-vault"

mkdir -p "$OUT_DIR"

echo "==> Building vault-core release staticlib..."
"$REPO_ROOT/scripts/build-rust.sh" release

echo "==> Compiling Swift agent-vault CLI..."
swiftc \
    -O \
    -swift-version 6 \
    -import-objc-header "$REPO_ROOT/crates/vault-core/include/vault_core.h" \
    -L "$REPO_ROOT/target/aarch64-apple-darwin/release" \
    -lvault_core \
    -framework Virtualization \
    -framework CoreFoundation \
    -framework Security \
    -framework Foundation \
    -o "$BIN_PATH" \
    -parse-as-library \
    "$REPO_ROOT/macos/AgentVaultCLI/AgentVaultCLI.swift"

codesign --force --sign - --entitlements "$REPO_ROOT/macos/AgentVaultCLI/AgentVaultCLI.entitlements" "$BIN_PATH"

echo "==> Signed CLI binary: $BIN_PATH"

if [[ "${1:-}" == "--install" ]]; then
    INSTALL_DIR="$HOME/.local/bin"
    mkdir -p "$INSTALL_DIR"
    ln -sf "$BIN_PATH" "$INSTALL_DIR/agent-vault"
    echo "==> Installed symlink: $INSTALL_DIR/agent-vault -> $BIN_PATH"
fi
