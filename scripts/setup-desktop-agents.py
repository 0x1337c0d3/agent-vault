#!/usr/bin/env python3
"""
Cross-platform Desktop Agent & IDE Setup Utility for Agent Vault (macOS, Linux, Windows).

Non-destructively hooks host desktop agents and IDEs into a zero-NIC Agent Vault microVM:
  - claude   : Claude Desktop (`claude_desktop_config.json`, including Windows MSIX Store path)
  - cursor   : Cursor IDE (`.cursor/mcp.json`, plus `~/.cursor/mcp.json` with `--global`)
  - vscode   : VS Code Copilot Agent Mode (`.vscode/mcp.json`)
  - windsurf : Windsurf Cascade (`~/.codeium/windsurf/mcp_config.json`)
  - zed      : Zed Editor (`settings.json` -> `context_servers`, JSONC-aware)
  - codex    : OpenAI Codex Desktop / CLI (`~/.codex/config.toml` -> `[mcp_servers.*]`)
  - ssh      : Zero-NIC Remote-SSH (`~/.ssh/config` -> `Host vault-<repo>` over `AF_VSOCK`)
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ALL_TARGETS = ("claude", "cursor", "vscode", "windsurf", "zed", "codex", "ssh")


def sanitize_slug(raw: str) -> str:
    chars: List[str] = []
    for ch in raw:
        if ch.isalnum() or ch in ("-", "_"):
            chars.append(ch.lower())
        elif ch.isspace() or ch == ".":
            chars.append("-")
    slug = "".join(chars).strip("-")
    return slug or "repo"


def home_dir() -> Path:
    env_home = os.environ.get("HOME") or os.environ.get("USERPROFILE")
    return Path(env_home) if env_home else Path.home()


def is_windows() -> bool:
    return os.name == "nt" or platform.system().lower().startswith("win")


def is_macos() -> bool:
    return platform.system().lower() == "darwin"


def discover_cli_binary(explicit_cli: Optional[str], repo_root: Path, auto_build: bool) -> str:
    if explicit_cli:
        p = Path(explicit_cli).expanduser()
        return str(p.resolve()) if p.exists() else explicit_cli

    script_root = Path(__file__).resolve().parent.parent
    exe_name = "agent-vault.exe" if is_windows() else "agent-vault"
    home = home_dir()

    candidates: List[Path] = []
    which_hit = shutil.which(exe_name) or shutil.which("agent-vault")
    if which_hit:
        candidates.append(Path(which_hit))

    if is_macos():
        candidates.extend([
            home / ".local/bin/agent-vault",
            Path("/Applications/AgentVault.app/Contents/MacOS/agent-vault"),
            home / "Applications/AgentVault.app/Contents/MacOS/agent-vault",
            script_root / "target/cli/agent-vault",
            script_root / "macos/Build/Products/Release/AgentVault.app/Contents/MacOS/agent-vault",
            script_root / "macos/Build/Products/Debug/AgentVault.app/Contents/MacOS/agent-vault",
        ])
    elif is_windows():
        local_app = Path(os.environ.get("LOCALAPPDATA", str(home / "AppData/Local")))
        prog_files = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
        candidates.extend([
            local_app / "AgentVault/agent-vault.exe",
            local_app / "Programs/Agent Vault/agent-vault.exe",
            prog_files / "Agent Vault/agent-vault.exe",
            script_root / "target/release/agent-vault.exe",
            script_root / "target/debug/agent-vault.exe",
        ])
    else:
        candidates.extend([
            home / ".local/bin/agent-vault",
            Path("/usr/local/bin/agent-vault"),
            Path("/usr/bin/agent-vault"),
            script_root / "target/release/agent-vault",
            script_root / "target/debug/agent-vault",
        ])

    for cand in candidates:
        if cand.is_file():
            return str(cand.resolve())

    if auto_build and (script_root / "Cargo.toml").is_file():
        print("==> Building agent-vault CLI binary...")
        if is_macos() and (script_root / "scripts/build-cli.sh").is_file():
            subprocess.run([str(script_root / "scripts/build-cli.sh"), "release"], cwd=str(script_root), check=True)
            built = script_root / "target/cli/agent-vault"
            if built.is_file():
                return str(built.resolve())
        else:
            subprocess.run(
                ["cargo", "build", "--release", "-p", "vault-vmm", "--bin", "agent-vault"],
                cwd=str(script_root),
                check=True,
            )
            built = script_root / "target/release" / exe_name
            if built.is_file():
                return str(built.resolve())

    # Fall back to bare binary name so --dry-run or pre-install setup still works cleanly
    return exe_name


def strip_jsonc(raw: str) -> str:
    """Strips `//` and `/* ... */` comments + trailing commas so Zed `settings.json` parses cleanly."""
    out: List[str] = []
    i = 0
    n = len(raw)
    in_str = False
    esc = False
    while i < n:
        ch = raw[i]
        if in_str:
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
            continue

        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and raw[i + 1] == "/":
            i += 2
            while i < n and raw[i] not in ("\n", "\r"):
                i += 1
        elif ch == "/" and i + 1 < n and raw[i + 1] == "*":
            i += 2
            while i + 1 < n and not (raw[i] == "*" and raw[i + 1] == "/"):
                i += 1
            i += 2
        else:
            out.append(ch)
            i += 1

    cleaned = "".join(out)
    return re.sub(r",(\s*[}\]])", r"\1", cleaned)


def load_json_object(path: Path, allow_jsonc: bool = False) -> Dict[str, Any]:
    if not path.exists():
        return {}
    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        return {}
    text = strip_jsonc(raw) if allow_jsonc else raw
    parsed = json.loads(text)
    if not isinstance(parsed, dict):
        raise ValueError(f"{path} root must be a JSON object")
    return parsed


def backup_once(path: Path, dry_run: bool, create_backup: bool) -> None:
    if dry_run or not create_backup or not path.exists():
        return
    bak = path.with_name(path.name + ".agentvault.bak")
    if not bak.exists():
        shutil.copy2(path, bak)


def write_text_atomic(path: Path, content: str, dry_run: bool, create_backup: bool, mode_600: bool = False) -> None:
    if dry_run:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    backup_once(path, dry_run=dry_run, create_backup=create_backup)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(content, encoding="utf-8")
    tmp.replace(path)
    if mode_600:
        restrict_file_permissions(path)


def restrict_dir_permissions(path: Path) -> None:
    if is_windows():
        user = os.environ.get("USERNAME")
        if user:
            subprocess.run(
                ["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:(OI)(CI)F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
    else:
        os.chmod(path, stat.S_IRWXU)


def restrict_file_permissions(path: Path) -> None:
    if is_windows():
        user = os.environ.get("USERNAME")
        if user:
            subprocess.run(
                ["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
    else:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)


def claude_desktop_paths() -> List[Path]:
    home = home_dir()
    if is_macos():
        return [home / "Library/Application Support/Claude/claude_desktop_config.json"]
    if is_windows():
        appdata = Path(os.environ.get("APPDATA", str(home / "AppData/Roaming")))
        local_app = Path(os.environ.get("LOCALAPPDATA", str(home / "AppData/Local")))
        paths = [appdata / "Claude/claude_desktop_config.json"]
        for pkg_dir in glob.glob(str(local_app / "Packages/Claude_*")):
            store_cfg = Path(pkg_dir) / "LocalCache/Roaming/Claude/claude_desktop_config.json"
            paths.append(store_cfg)
        return paths
    xdg_cfg = Path(os.environ.get("XDG_CONFIG_HOME", str(home / ".config")))
    return [xdg_cfg / "Claude/claude_desktop_config.json"]


def zed_settings_path() -> Path:
    home = home_dir()
    if is_windows():
        appdata = Path(os.environ.get("APPDATA", str(home / "AppData/Roaming")))
        return appdata / "Zed/settings.json"
    xdg_cfg = Path(os.environ.get("XDG_CONFIG_HOME", str(home / ".config")))
    return xdg_cfg / "zed/settings.json"


def windsurf_config_path() -> Path:
    return home_dir() / ".codeium/windsurf/mcp_config.json"


def codex_config_path() -> Path:
    return home_dir() / ".codex/config.toml"


CLAUDE_CODE_DENY_RULES = [
    "Read(.env)",
    "Read(**/.env)",
    "Read(**/.env.local)",
    "Read(**/.env.development*)",
    "Read(**/.env.production*)",
    "Read(**/.env.staging*)",
    "Read(**/.env.test*)",
    "Edit(.env)",
    "Edit(**/.env*)",
    "Write(.env)",
    "Write(**/.env*)",
    "Read(**/.npmrc)",
    "Read(**/.pypirc)",
    "Read(**/.netrc)",
    "Edit(**/.npmrc)",
    "Write(**/.npmrc)",
    "Edit(**/.pypirc)",
    "Write(**/.pypirc)",
    "Edit(**/.netrc)",
    "Write(**/.netrc)",
    "Read(**/*.key)",
    "Read(**/*.p12)",
    "Read(**/*.pfx)",
    "Read(**/*.tfstate*)",
    "Read(**/id_rsa*)",
    "Read(**/id_ed25519*)",
    "Read(**/id_ecdsa*)",
    "Edit(.git/hooks/**)",
    "Write(.git/hooks/**)",
    "Edit(.git/config*)",
    "Write(.git/config*)",
    "Edit(.husky/**)",
    "Write(.husky/**)",
    "Edit(.claude/**)",
    "Write(.claude/**)",
    "Edit(.mcp.json)",
    "Write(.mcp.json)",
    "Edit(.agentvault*)",
    "Write(.agentvault*)",
]


def update_claude_code_local_guard(
    repo_root: Path,
    server_key: str,
    cli_bin: str,
    uninstall: bool,
    dry_run: bool,
    create_backup: bool,
) -> bool:
    settings_path = repo_root / ".claude/settings.local.json"
    if uninstall and not settings_path.exists():
        return False

    doc = load_json_object(settings_path)
    allow_rule = f"mcp__{server_key}__*"

    if uninstall:
        changed = False
        enabled = doc.get("enabledMcpjsonServers")
        if isinstance(enabled, list) and server_key in enabled:
            enabled.remove(server_key)
            changed = True
        perms = doc.get("permissions")
        if isinstance(perms, dict):
            allow_list = perms.get("allow")
            if isinstance(allow_list, list) and allow_rule in allow_list:
                allow_list.remove(allow_rule)
                changed = True
            deny_list = perms.get("deny")
            if isinstance(deny_list, list):
                before = len(deny_list)
                perms["deny"] = [r for r in deny_list if r not in CLAUDE_CODE_DENY_RULES]
                if len(perms["deny"]) != before:
                    changed = True
        hooks = doc.get("hooks")
        if isinstance(hooks, dict) and isinstance(hooks.get("PreToolUse"), list):
            before_h = len(hooks["PreToolUse"])
            hooks["PreToolUse"] = [
                h for h in hooks["PreToolUse"] if "claude-hook" not in json.dumps(h)
            ]
            if len(hooks["PreToolUse"]) != before_h:
                changed = True
        if not changed:
            return False
    else:
        doc["enableAllProjectMcpServers"] = True
        enabled = doc.setdefault("enabledMcpjsonServers", [])
        if isinstance(enabled, list) and server_key not in enabled:
            enabled.append(server_key)
        perms = doc.setdefault("permissions", {})
        if not isinstance(perms, dict):
            perms = {}
            doc["permissions"] = perms
        allow_list = perms.setdefault("allow", [])
        if isinstance(allow_list, list) and allow_rule not in allow_list:
            allow_list.append(allow_rule)
        deny_list = perms.setdefault("deny", [])
        if isinstance(deny_list, list):
            for rule in CLAUDE_CODE_DENY_RULES:
                if rule not in deny_list:
                    deny_list.append(rule)

        hooks = doc.setdefault("hooks", {})
        if not isinstance(hooks, dict):
            hooks = {}
            doc["hooks"] = hooks
        pre_list = hooks.setdefault("PreToolUse", [])
        if not isinstance(pre_list, list):
            pre_list = []
            hooks["PreToolUse"] = pre_list
        pre_list[:] = [h for h in pre_list if "claude-hook" not in json.dumps(h)]
        pre_list.append(
            {
                "matcher": "Bash|Read|Edit|Write|MultiEdit|NotebookEdit|Grep|Glob",
                "hooks": [
                    {
                        "type": "command",
                        "command": f'"{cli_bin}" claude-hook -C "{repo_root}"',
                    }
                ],
            }
        )

    rendered = json.dumps(doc, indent=2) + "\n"
    write_text_atomic(settings_path, rendered, dry_run=dry_run, create_backup=create_backup)
    return True


def update_mcp_json(
    path: Path,
    top_key: str,
    server_key: str,
    entry: Optional[Dict[str, Any]],
    dry_run: bool,
    create_backup: bool,
    allow_jsonc: bool = False,
) -> bool:
    if entry is None and not path.exists():
        return False
    doc = load_json_object(path, allow_jsonc=allow_jsonc)
    section = doc.get(top_key)
    if not isinstance(section, dict):
        if entry is None:
            return False
        section = {}
        doc[top_key] = section

    if entry is None:
        if server_key not in section:
            return False
        del section[server_key]
    else:
        if section.get(server_key) == entry:
            return True
        section[server_key] = entry

    rendered = json.dumps(doc, indent=2) + "\n"
    write_text_atomic(path, rendered, dry_run=dry_run, create_backup=create_backup)
    return True


def upsert_delimited_block(
    path: Path,
    begin_marker: str,
    end_marker: str,
    block_body: Optional[str],
    dry_run: bool,
    create_backup: bool,
    mode_600: bool = False,
) -> bool:
    if block_body is None and not path.exists():
        return False
    existing = path.read_text(encoding="utf-8") if path.exists() else ""

    b_idx = existing.find(begin_marker)
    e_idx = existing.find(end_marker, b_idx) if b_idx != -1 else -1

    if block_body is None:
        if b_idx == -1 or e_idx == -1:
            return False
        after = e_idx + len(end_marker)
        while after < len(existing) and existing[after] in ("\r", "\n"):
            after += 1
        updated = existing[:b_idx].rstrip("\r\n")
        tail = existing[after:]
        if updated and tail:
            updated = updated + "\n\n" + tail
        elif tail:
            updated = tail
        elif updated:
            updated = updated + "\n"
        write_text_atomic(path, updated, dry_run=dry_run, create_backup=create_backup, mode_600=mode_600)
        return True

    full_block = f"{begin_marker}\n{block_body.rstrip()}\n{end_marker}\n"
    if b_idx != -1 and e_idx != -1:
        after = e_idx + len(end_marker)
        while after < len(existing) and existing[after] in ("\r", "\n"):
            after += 1
        updated = existing[:b_idx] + full_block + existing[after:]
    else:
        prefix = existing
        if prefix and not prefix.endswith("\n"):
            prefix += "\n"
        if prefix:
            prefix += "\n"
        updated = prefix + full_block

    if updated != existing:
        write_text_atomic(path, updated, dry_run=dry_run, create_backup=create_backup, mode_600=mode_600)
    return True


def ensure_ssh_keypair(dry_run: bool) -> Path:
    ssh_dir = home_dir() / ".config/agent-vault/ssh"
    priv_key = ssh_dir / "id_ed25519"
    pub_key = ssh_dir / "id_ed25519.pub"
    if dry_run:
        return priv_key

    ssh_dir.mkdir(parents=True, exist_ok=True)
    restrict_dir_permissions(ssh_dir)

    if not priv_key.is_file() or not pub_key.is_file():
        for p in (priv_key, pub_key):
            if p.exists():
                p.unlink()
        keygen = shutil.which("ssh-keygen") or (
            r"C:\Windows\System32\OpenSSH\ssh-keygen.exe" if is_windows() else "ssh-keygen"
        )
        subprocess.run(
            [keygen, "-q", "-t", "ed25519", "-N", "", "-C", "agent-vault-local", "-f", str(priv_key)],
            check=True,
        )
        restrict_file_permissions(priv_key)
    return priv_key


def select_auto_targets(force_all: bool) -> List[str]:
    if force_all:
        return list(ALL_TARGETS)
    selected = ["cursor", "vscode", "ssh"]
    for p in claude_desktop_paths():
        if p.exists() or p.parent.exists() or (is_macos() and Path("/Applications/Claude.app").exists()):
            selected.append("claude")
            break
    if windsurf_config_path().exists() or windsurf_config_path().parent.exists():
        selected.append("windsurf")
    if zed_settings_path().exists() or zed_settings_path().parent.exists() or (
        is_macos() and Path("/Applications/Zed.app").exists()
    ):
        selected.append("zed")
    if codex_config_path().exists() or codex_config_path().parent.exists():
        selected.append("codex")
    return selected


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Hook Claude Desktop, Cursor, VS Code, Windsurf, Zed, Codex, and Remote-SSH into Agent Vault."
    )
    parser.add_argument("-C", "--repo", default=".", help="Workspace repository directory (default: current directory)")
    parser.add_argument(
        "--agents",
        default="auto",
        help="Comma-separated targets: auto (default), all, or subset of claude,cursor,vscode,windsurf,zed,codex,ssh",
    )
    parser.add_argument("--cli", default=None, help="Explicit path to agent-vault(.exe) CLI binary")
    parser.add_argument("--global-cursor", action="store_true", help="Also register inside global ~/.cursor/mcp.json")
    parser.add_argument("--build", action="store_true", help="Build agent-vault CLI if not already compiled")
    parser.add_argument("--uninstall", action="store_true", help="Remove Agent Vault entries for this repo")
    parser.add_argument("--dry-run", action="store_true", help="Preview config changes without writing files")
    parser.add_argument("--no-backup", action="store_true", help="Skip creating .agentvault.bak backup files")
    return parser.parse_args(argv)


def run_setup(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo).expanduser().resolve()
    if not repo_root.is_dir():
        print(f"error: repository directory does not exist: {repo_root}", file=sys.stderr)
        return 1

    slug = sanitize_slug(repo_root.name)
    server_key = f"agent-vault-{slug}"
    toml_key = f"agent_vault_{slug.replace('-', '_')}"
    ssh_alias = f"vault-{slug}"

    raw_agents = args.agents.strip().lower()
    if raw_agents == "auto":
        targets = list(ALL_TARGETS) if args.uninstall else select_auto_targets(force_all=False)
    elif raw_agents == "all":
        targets = list(ALL_TARGETS)
    else:
        targets = [t.strip() for t in raw_agents.split(",") if t.strip()]
        unknown = [t for t in targets if t not in ALL_TARGETS]
        if unknown:
            print(f"error: unknown --agents target(s): {', '.join(unknown)}", file=sys.stderr)
            return 2

    cli_bin = discover_cli_binary(args.cli, repo_root, auto_build=args.build)
    repo_str = str(repo_root)
    create_backup = not args.no_backup
    mode_verb = "Uninstalling" if args.uninstall else ("Previewing (dry-run)" if args.dry_run else "Configuring")

    print(f"==> {mode_verb} Agent Vault desktop hooks")
    print(f"    OS        : {platform.system()} ({platform.machine()})")
    print(f"    Workspace : {repo_str}")
    print(f"    CLI Binary: {cli_bin}")
    print(f"    Server Key: {server_key}  |  SSH Host: {ssh_alias}")
    print()

    std_mcp_entry = None if args.uninstall else {"command": cli_bin, "args": ["mcp", "-C", repo_str]}
    vscode_mcp_entry = (
        None if args.uninstall else {"type": "stdio", "command": cli_bin, "args": ["mcp", "-C", repo_str]}
    )
    zed_entry = (
        None
        if args.uninstall
        else {"command": {"path": cli_bin, "args": ["mcp", "-C", repo_str]}}
    )

    actions: List[Tuple[str, Path]] = []

    if "claude" in targets:
        # 1. Project-scoped `.mcp.json` + `.claude/settings.local.json` (`PreToolUse` `.env` & Bash guard)
        #    for Claude Code Desktop (`</>` "This computer" tab) and host `claude` CLI!
        proj_mcp = repo_root / ".mcp.json"
        if update_mcp_json(proj_mcp, "mcpServers", server_key, std_mcp_entry, args.dry_run, create_backup):
            actions.append(("Claude Code (.mcp.json)", proj_mcp))
        if update_claude_code_local_guard(repo_root, server_key, cli_bin, args.uninstall, args.dry_run, create_backup):
            actions.append(("Claude Code (.env/Bash Guard)", repo_root / ".claude/settings.local.json"))
        if not args.uninstall and not args.dry_run:
            git_info_dir = repo_root / ".git/info"
            if git_info_dir.is_dir():
                excl_file = git_info_dir / "exclude"
                existing_text = excl_file.read_text(encoding="utf-8") if excl_file.exists() else ""
                existing_lines = {ln.strip() for ln in existing_text.splitlines()}
                missing_excl = [e for e in (".mcp.json", ".claude/settings.local.json") if e not in existing_lines]
                if missing_excl:
                    prefix = existing_text if (not existing_text or existing_text.endswith("\n")) else existing_text + "\n"
                    excl_file.write_text(prefix + "\n".join(missing_excl) + "\n", encoding="utf-8")

        # 2. Global `claude_desktop_config.json` for Claude Chat tab
        c_paths = claude_desktop_paths()
        existing_c = [p for p in c_paths if p.exists() or p.parent.exists()]
        target_c_paths = existing_c if existing_c else [c_paths[0]]
        for cp in target_c_paths:
            if update_mcp_json(cp, "mcpServers", server_key, std_mcp_entry, args.dry_run, create_backup):
                actions.append(("Claude Desktop (MCP)", cp))

    if "cursor" in targets:
        cur_ws = repo_root / ".cursor/mcp.json"
        if update_mcp_json(cur_ws, "mcpServers", server_key, std_mcp_entry, args.dry_run, create_backup):
            actions.append(("Cursor Workspace (MCP)", cur_ws))
        if args.global_cursor or args.uninstall:
            cur_global = home_dir() / ".cursor/mcp.json"
            if args.global_cursor or cur_global.exists():
                if update_mcp_json(cur_global, "mcpServers", server_key, std_mcp_entry, args.dry_run, create_backup):
                    actions.append(("Cursor Global (MCP)", cur_global))

    if "vscode" in targets:
        vs_ws = repo_root / ".vscode/mcp.json"
        if update_mcp_json(vs_ws, "servers", server_key, vscode_mcp_entry, args.dry_run, create_backup):
            actions.append(("VS Code Workspace (MCP)", vs_ws))

    if "windsurf" in targets:
        ws_cfg = windsurf_config_path()
        if update_mcp_json(ws_cfg, "mcpServers", server_key, std_mcp_entry, args.dry_run, create_backup):
            actions.append(("Windsurf Cascade (MCP)", ws_cfg))

    if "zed" in targets:
        zed_cfg = zed_settings_path()
        if update_mcp_json(
            zed_cfg, "context_servers", server_key, zed_entry, args.dry_run, create_backup, allow_jsonc=True
        ):
            actions.append(("Zed Editor (context_servers)", zed_cfg))

    if "codex" in targets:
        codex_cfg = codex_config_path()
        begin_m = f"# >>> agent-vault:{server_key} >>>"
        end_m = f"# <<< agent-vault:{server_key} <<<"
        codex_block = (
            None
            if args.uninstall
            else (
                f"[mcp_servers.{toml_key}]\n"
                f"command = {json.dumps(cli_bin)}\n"
                f"args = {json.dumps(['mcp', '-C', repo_str])}"
            )
        )
        if upsert_delimited_block(codex_cfg, begin_m, end_m, codex_block, args.dry_run, create_backup):
            actions.append(("OpenAI Codex (config.toml)", codex_cfg))

    if "ssh" in targets:
        ssh_cfg = home_dir() / ".ssh/config"
        begin_m = f"# >>> agent-vault:{ssh_alias} >>>"
        end_m = f"# <<< agent-vault:{ssh_alias} <<<"
        if args.uninstall:
            if upsert_delimited_block(ssh_cfg, begin_m, end_m, None, args.dry_run, create_backup, mode_600=True):
                actions.append(("Zero-NIC Remote-SSH", ssh_cfg))
        else:
            if not args.dry_run:
                ssh_dir = home_dir() / ".ssh"
                ssh_dir.mkdir(parents=True, exist_ok=True)
                restrict_dir_permissions(ssh_dir)
            priv_key = ensure_ssh_keypair(args.dry_run)
            # Normalize slashes for OpenSSH ProxyCommand & IdentityFile compatibility across Windows/macOS/Linux
            cli_ssh = cli_bin.replace("\\", "/")
            repo_ssh = repo_str.replace("\\", "/")
            key_ssh = str(priv_key).replace("\\", "/")
            null_known = "NUL" if is_windows() else "/dev/null"
            ssh_block = (
                f"Host {ssh_alias}\n"
                f"  HostName localhost\n"
                f"  User root\n"
                f"  IdentityFile \"{key_ssh}\"\n"
                f"  IdentitiesOnly yes\n"
                f"  StrictHostKeyChecking no\n"
                f"  UserKnownHostsFile {null_known}\n"
                f"  ProxyCommand \"{cli_ssh}\" ssh-stdio -C \"{repo_ssh}\""
            )
            if upsert_delimited_block(ssh_cfg, begin_m, end_m, ssh_block, args.dry_run, create_backup, mode_600=True):
                actions.append(("Zero-NIC Remote-SSH", ssh_cfg))

    if not actions:
        print("No matching desktop agent configs required changes.")
        return 0

    symbol = "-" if args.uninstall else ("~" if args.dry_run else "✓")
    for label, path in actions:
        print(f"  [{symbol}] {label:<28} -> {path}")

    if not args.uninstall:
        print("\nNext steps:")
        print(f"  • Cursor Remote-SSH : cursor --remote ssh-remote+{ssh_alias} /work")
        print(f"  • VS Code Remote-SSH: code --remote ssh-remote+{ssh_alias} /work")
        print(f"  • Zed ACP Wrapper   : \"{cli_bin}\" exec --stdio -C \"{repo_str}\" -- claude")
        print("  • Restart Claude Desktop / Cursor / Windsurf if already open to reload MCP servers.")

    return 0


if __name__ == "__main__":
    sys.exit(run_setup(parse_args()))
