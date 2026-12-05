#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONFIG="${1:-Debug}"

cd "$REPO_ROOT/macos"
xcodegen generate

xcodebuild \
    -project "$REPO_ROOT/macos/AgentVault.xcodeproj" \
    -scheme AgentVault \
    -configuration "$CONFIG" \
    -derivedDataPath "$REPO_ROOT/macos/Build" \
    -skipPackagePluginValidation \
    build

echo "==> Built: $REPO_ROOT/macos/Build/Products/$CONFIG/AgentVault.app"
