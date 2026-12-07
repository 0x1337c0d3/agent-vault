#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONFIG="Debug"
MAS_BUILD=0

for arg in "$@"; do
    case "$arg" in
        Debug|Release)
            CONFIG="$arg"
            ;;
        --app-store|--mas)
            MAS_BUILD=1
            CONFIG="Release"
            ;;
        *)
            echo "Usage: $0 [Debug|Release] [--app-store]" >&2
            exit 1
            ;;
    esac
done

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
if [[ "$MAS_BUILD" -eq 1 ]]; then
    XCODE_SIGN_ARGS+=(
        "CODE_SIGN_ENTITLEMENTS=AgentVault/AgentVault.appstore.entitlements"
        "AGENT_VAULT_MAS_BUILD=1"
    )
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

APP_OUT="$REPO_ROOT/macos/Build/Products/$CONFIG/AgentVault.app"
echo "==> Built: $APP_OUT (identity='$CODESIGN_IDENTITY', mas=$MAS_BUILD)"

if [[ "$MAS_BUILD" -eq 1 && -n "${MAS_INSTALLER_IDENTITY:-}" ]]; then
    PKG_OUT="$REPO_ROOT/macos/Build/Products/$CONFIG/AgentVault.pkg"
    productbuild \
        --component "$APP_OUT" /Applications \
        --sign "$MAS_INSTALLER_IDENTITY" \
        "$PKG_OUT"
    echo "==> Packaged Mac App Store installer: $PKG_OUT"
fi
