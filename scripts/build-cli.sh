#!/usr/bin/env bash
# Builds and signs the standalone `agent-vault` CLI for Ghostty & macOS terminals.
#
# Usage:
#   ./scripts/build-cli.sh [release|debug] [--install]
#
# - `release` (default): Builds `target/cli/agent-vault` (-O, stripped Rust staticlib, hardened entitlements).
# - `debug`:             Builds `target/cli/agent-vault-debug` (-Onone -g, unstripped Rust DWARF + .dSYM,
#                        and `com.apple.security.get-task-allow` so Xcode / Zed CodeLLDB / lldb can attach).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="$REPO_ROOT/target/cli"

PROFILE="release"
INSTALL=0

for arg in "$@"; do
    case "$arg" in
        debug|--debug)
            PROFILE="debug"
            ;;
        release|--release)
            PROFILE="release"
            ;;
        --install)
            INSTALL=1
            ;;
        *)
            echo "Usage: $0 [release|debug] [--install]" >&2
            exit 1
            ;;
    esac
done

mkdir -p "$OUT_DIR"

if [[ "$PROFILE" == "debug" ]]; then
    BIN_PATH="$OUT_DIR/agent-vault-debug"
    RUST_LIB_DIR="$REPO_ROOT/target/aarch64-apple-darwin/debug"
    SWIFT_OPT_FLAGS=(-Onone -g)
    ENTITLEMENTS="$REPO_ROOT/macos/AgentVaultCLI/AgentVaultCLI.debug.entitlements"
else
    BIN_PATH="$OUT_DIR/agent-vault"
    RUST_LIB_DIR="$REPO_ROOT/target/aarch64-apple-darwin/release"
    SWIFT_OPT_FLAGS=(-O)
    ENTITLEMENTS="$REPO_ROOT/macos/AgentVaultCLI/AgentVaultCLI.entitlements"
fi

echo "==> Building vault-core ($PROFILE) staticlib..."
"$REPO_ROOT/scripts/build-rust.sh" "$PROFILE"

echo "==> Compiling Swift CLI ($PROFILE)..."
if [[ "$PROFILE" == "debug" ]]; then
    OBJ_PATH="$OUT_DIR/AgentVaultCLI.o"
    MOD_PATH="$OUT_DIR/AgentVaultCLI.swiftmodule"
    swiftc \
        -Onone -g \
        -swift-version 6 \
        -module-name AgentVaultCLI \
        -module-cache-path "$OUT_DIR/module-cache" \
        -import-objc-header "$REPO_ROOT/crates/vault-core/include/vault_core.h" \
        -parse-as-library \
        -emit-object -o "$OBJ_PATH" \
        -emit-module-path "$MOD_PATH" \
        "$REPO_ROOT/macos/AgentVaultCLI/AgentVaultCLI.swift"

    swiftc \
        -g \
        -L "$RUST_LIB_DIR" \
        -lvault_core \
        -framework Virtualization \
        -framework CoreFoundation \
        -framework Security \
        -framework Foundation \
        -Xlinker -add_ast_path -Xlinker "$MOD_PATH" \
        -o "$BIN_PATH" \
        "$OBJ_PATH"

    echo "==> Generating .dSYM bundle for Swift + Rust DWARF symbols..."
    dsymutil "$BIN_PATH" -o "${BIN_PATH}.dSYM"
else
    swiftc \
        "${SWIFT_OPT_FLAGS[@]}" \
        -swift-version 6 \
        -module-cache-path "$OUT_DIR/module-cache" \
        -import-objc-header "$REPO_ROOT/crates/vault-core/include/vault_core.h" \
        -L "$RUST_LIB_DIR" \
        -lvault_core \
        -framework Virtualization \
        -framework CoreFoundation \
        -framework Security \
        -framework Foundation \
        -o "$BIN_PATH" \
        -parse-as-library \
        "$REPO_ROOT/macos/AgentVaultCLI/AgentVaultCLI.swift"
fi

CODESIGN_IDENTITY="${CODESIGN_IDENTITY:--}"
if [[ "$CODESIGN_IDENTITY" == "-" ]]; then
    codesign --force --sign - --entitlements "$ENTITLEMENTS" "$BIN_PATH"
else
    codesign --force --options runtime --timestamp --sign "$CODESIGN_IDENTITY" --entitlements "$ENTITLEMENTS" "$BIN_PATH"
fi

echo "==> Signed CLI binary ($PROFILE, identity='$CODESIGN_IDENTITY'): $BIN_PATH"
if [[ "$PROFILE" == "debug" ]]; then
    echo "    Debug in LLDB: lldb \"$BIN_PATH\" -- \"$REPO_ROOT\" -- /bin/sh -c 'ls -la /work'"
fi

if [[ "$INSTALL" -eq 1 ]]; then
    INSTALL_DIR="$HOME/.local/bin"
    mkdir -p "$INSTALL_DIR"
    if [[ "$PROFILE" == "debug" ]]; then
        ln -sf "$BIN_PATH" "$INSTALL_DIR/agent-vault-debug"
        echo "==> Installed symlink: $INSTALL_DIR/agent-vault-debug -> $BIN_PATH"
    else
        ln -sf "$BIN_PATH" "$INSTALL_DIR/agent-vault"
        echo "==> Installed symlink: $INSTALL_DIR/agent-vault -> $BIN_PATH"
    fi
fi
