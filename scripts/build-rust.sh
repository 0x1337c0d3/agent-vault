#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROFILE="${1:-release}"

cd "$REPO_ROOT"

if [[ "$PROFILE" == "debug" ]]; then
    cargo build -p vault-core --target aarch64-apple-darwin
    LIB_PATH="$REPO_ROOT/target/aarch64-apple-darwin/debug/libvault_core.a"
else
    cargo build -p vault-core --release --target aarch64-apple-darwin
    LIB_PATH="$REPO_ROOT/target/aarch64-apple-darwin/release/libvault_core.a"
fi

echo "Built static library: $LIB_PATH"
echo "Generated C header:   $REPO_ROOT/crates/vault-core/include/vault_core.h"
