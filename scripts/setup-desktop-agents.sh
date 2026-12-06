#!/usr/bin/env bash
# Agent Vault — macOS & Linux Desktop Agent Setup Script
#
# Hooks Claude Desktop, Cursor, VS Code, Windsurf, Zed, Codex, and zero-NIC Remote-SSH
# into an Agent Vault microVM for a target repository.
#
# Examples:
#   ./scripts/setup-desktop-agents.sh                       # Hook current repo (auto-detect installed apps)
#   ./scripts/setup-desktop-agents.sh -C ~/Dev/my-app       # Hook a specific repo
#   ./scripts/setup-desktop-agents.sh --agents all          # Write configs for all 7 desktop targets
#   ./scripts/setup-desktop-agents.sh --dry-run             # Preview changes without modifying disk
#   ./scripts/setup-desktop-agents.sh --uninstall           # Cleanly remove hooks for this repo

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if command -v python3 >/dev/null 2>&1; then
  exec python3 "$SCRIPT_DIR/setup-desktop-agents.py" "$@"
elif command -v python >/dev/null 2>&1; then
  exec python "$SCRIPT_DIR/setup-desktop-agents.py" "$@"
else
  echo "error: python3 is required to run setup-desktop-agents.sh" >&2
  exit 1
fi
