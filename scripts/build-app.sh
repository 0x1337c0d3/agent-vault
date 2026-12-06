#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONFIG="${1:-Debug}"
CODESIGN_IDENTITY="${CODESIGN_IDENTITY:--}"

XCODE_SIGN_ARGS=(
    "CODE_SIGN_IDENTITY=${CODESIGN_IDENTITY}"
)
if [[ -n "${APPLE_TEAM_ID:-}" ]]; then
    XCODE_SIGN_ARGS+=("DEVELOPMENT_TEAM=${APPLE_TEAM_ID}")
fi
if [[ -n "${PROVISIONING_PROFILE_SPECIFIER:-}" ]]; then
    XCODE_SIGN_ARGS+=("PROVISIONING_PROFILE_SPECIFIER=${PROVISIONING_PROFILE_SPECIFIER}")
fi

cd "$REPO_ROOT/macos"
xcodegen generate

xcodebuild \
    -project "$REPO_ROOT/macos/AgentVault.xcodeproj" \
    -scheme AgentVault \
    -configuration "$CONFIG" \
    -derivedDataPath "$REPO_ROOT/macos/Build" \
    -skipPackagePluginValidation \
    "${XCODE_SIGN_ARGS[@]}" \
    build

echo "==> Built: $REPO_ROOT/macos/Build/Products/$CONFIG/AgentVault.app (identity='$CODESIGN_IDENTITY')"
