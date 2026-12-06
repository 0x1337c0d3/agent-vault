# Agent Vault

**Zero-NIC microVM sandbox for running autonomous coding agents—in your terminal or inside GUI apps like Claude Desktop, Cursor, and Zed—without ever exposing your secrets to guest RAM or cloud LLM prompts.**

Agent Vault boots a lightweight Linux microVM with **no virtual network card** and **no unfiltered host filesystem mount**. Instead, every file read, outbound HTTPS/MCP call, and terminal or `stdio` byte passes through `vault-core` in host memory over three explicit `vsock` channels.

Coding agents (Claude Code, Claude Desktop, Google Antigravity, OpenAI Codex, OpenCode, Cursor, Zed) can read `.env`, run test suites, use `git`, invoke MCP tools, and call authenticated APIs normally—while seeing only deterministic **canary tokens**.

---

## Why Agent Vault?

Giving an AI coding agent shell or MCP access on your laptop—or mounting a repo directly into a standard container/VM—creates four immediate failure modes:

1. **Prompt-Injection Secret Exfiltration:** An agent reads `.env`, `.npmrc`, or `~/.aws/credentials` and sends your live production keys into the LLM conversation context, an MCP tool call, or an attacker-controlled endpoint.
2. **`.git` Host Code Execution:** A compromised dependency or agent inside the sandbox writes to `.git/hooks/post-checkout`, `.git/config`, `.git/info/attributes`, or `.husky/*`, triggering arbitrary code execution on your **host** machine the next time you run `git status` or `git checkout`.
3. **MCP Tool Poisoning & Rug-Pulls:** A remote MCP server mutates a trusted tool's description mid-session to inject hidden instructions, or an agent invokes a destructive MCP tool (`delete_*`, `merge_*`) without approval.
4. **Terminal Escape Attacks:** Malicious output inside the guest emits `OSC 52` sequences to silently read/overwrite your host clipboard or `CSI` device queries to inject keystrokes.

---

## How It Works

```text
Host Repo   ◄──[ vsock:5000 · 9P2000.L /work + /mcp       ]─┐
Internet    ◄──[ vsock:5001 · TLS + MCP Swap Proxy        ]─┼── Zero-NIC Linux MicroVM
TTY / IDE   ◄──[ vsock:5002 · PTY + Exec + SSH-Stdio Mux  ]─┘
```

- **Length- & Format-Preserving Canaries (`vsock:5000`):** When the guest (or an inbound `agent-vault mcp` client) reads `.env`, `.env.*`, `.npmrc`, `.pypirc`, or `.netrc`, `vault-core` replaces every secret in host memory with an exact-byte-length HMAC canary (e.g., `sk-proj-CNRY...`, `ghp_CNRY...`). Real secrets never enter guest RAM and are wiped on exit via `Zeroize`.
- **Header-Scoped TLS Swap, Egress YAML & Exfil Kill-Switch (`vsock:5001`):** Outbound HTTPS traffic traverses an ephemeral per-session TLS MITM proxy with host-pinned DNS and SSRF blocking.
  - When a canary appears in an authentication header (`Authorization`, `x-api-key`) heading to that secret's authorized domain, `vault-core` swaps the real secret in flight and redacts any echoed secret from the response.
  - If a canary appears inside a **request body** (e.g., an LLM prompt payload or MCP `tools/call` argument), in Base64/URL-encoded form, or heading to an **unapproved host**, the proxy aborts the request with `403 Forbidden` before opening an upstream socket.
  - Unknown custom keys (`ACME_API_KEY`) and mutating MCP tool calls pause automatically for **Just-in-Time (JIT)** one-click session approval.
- **Two-Way MCP Security & Virtual `/mcp` Mount (`mcp.rs`):**
  - **Outbound Streamable HTTP & Virtual `/mcp` (`mcpfs` pattern):** `proxy.rs` pins `tools/list` schemas with SHA-256 to block mid-session rug-pulls and gates mutating `tools/call` requests. Configured HTTP and host-brokered `stdio` MCP servers are also mounted read-only at `/mcp/<server>/{tools,resources,skills}` inside the VM with zero credentials in guest RAM.
  - **Inbound `agent-vault mcp`, `exec --stdio`, & Zero-NIC `ssh-stdio`:** Host GUI apps (**Claude Desktop**, **Cursor**, **Zed**, **Windsurf**, **VS Code**) connect via 1-click installers over `stdio` MCP (`agent-vault mcp`), bidirectional JSON-RPC (`agent-vault exec --stdio`), or zero-NIC OpenSSH `ProxyCommand` (`agent-vault ssh-stdio`)—with zero virtual NICs and zero open TCP ports.
- **`.git` Host-RCE & Keyfile Shield (`vsock:5000`):** All paths resolve via `openat(..., O_NOFOLLOW)`. Writes to `.git/hooks/**`, `.git/config*`, `.git/info/**`, `.git/modules/**`, `.husky/**`, and `.agentvault*` return `EACCES`, while `git status` / `git diff` / `git commit` continue working. Private keys (`*.key`, private `*.pem`, `id_rsa`, `id_ed25519`, `*.p12`, `*.tfstate*`) are locked out on both read and write.
- **Host PTY Escape Sanitizer (`vsock:5002`):** Strips `OSC 52` clipboard sequences, `DCS`/`APC`/`PM`/`SOS` strings, and terminal-echoing `CSI` probes before bytes reach `SwiftTerm`, Ghostty, Tauri, or MCP tool results.

### Workspace & Virtual Filesystem Policy at a Glance

| Path | Guest / MCP `read()` | Guest / MCP `write()` / `unlink()` |
| :--- | :--- | :--- |
| Normal `/work` source files & `.env.example` | Allowed | Allowed (confined to `/work`) |
| `.env`, `.env.*`, `.npmrc`, `.pypirc`, `.netrc` | **Canary-shadowed** (exact byte length) | **Blocked (`EACCES`)** |
| `*.pem` (public `CERTIFICATE` bundle only) | Allowed | **Blocked (`EACCES`)** |
| `*.pem` (with `PRIVATE KEY`), `*.key`, `id_*`, `*.p12`, `*.tfstate*` | **Blocked (`EACCES`)** | **Blocked (`EACCES`)** |
| Custom patterns in `.agentvault` | **Blocked (`EACCES`)** | **Blocked (`EACCES`)** |
| `.git/hooks/**`, `.git/config*`, `.git/info/**`, `.git/modules/**`, `.husky/**`, `.agentvault*` | Allowed | **Blocked (`EACCES`)** |
| `.git/index*`, `.git/objects/**`, `.git/refs/**` | Allowed | Allowed (`git add` / `commit` work) |
| `/mcp/<server>/{tools,resources,skills}` | **Read-only shims & SHA-256-verified skills** | **Blocked (`EROFS` / `EACCES`)** |

### Supported Agent CLIs & Persistent Tool Volume

Agent Vault ships a clean, Mac App Store–compliant Alpine Linux base image without bundling proprietary third-party binaries. Each supported coding CLI has an auto-bootstrapping shim in `/usr/local/bin` that installs into the persistent sparse `ext4` volume (`~/Library/Application Support/AgentVault/agent-tools.img`, mounted at `/opt/agent-tools`) on first launch, with login & config state symlinked onto `/opt/agent-tools/root-state`:

| Command(s) | Explicit Installer / Updater | Upstream Source | Persistent Guest State |
| :--- | :--- | :--- | :--- |
| `claude` | `install-claude-code` | `@anthropic-ai/claude-code` (npm) | `~/.claude`, `~/.claude.json` |
| `agy`, `antigravity` | `install-antigravity` | `antigravity.google/cli/install.sh` (native `musl`) | `~/.gemini` |
| `codex` | `install-codex` | `@openai/codex` (npm `musl` binary) | `~/.codex` |
| `opencode` | `install-opencode` | `opencode-ai` (npm `musl` binary) | `~/.config/opencode`, `~/.local/share/opencode` |
| *Remote-SSH IDEs* | *Automatic on SSH connect* | Cursor / VS Code / Windsurf / Zed Remote-SSH | `~/.cursor-server`, `~/.vscode-server`, `~/.windsurf-server`, `~/.zed_server`, `root-state/ssh` |

### Outbound Egress Allowlist (`vsock:5001` — TCP `443` Only)

Raw IP literals, non-443 ports, private/loopback/link-local/CGNAT addresses, and known telemetry sinks (`*.statsig.com`, `*.sentry.io`, `*.datadoghq.com`, `api.segment.io`) are rejected at `CONNECT`.

Built-in fallback defaults live in `crates/vault-core/src/proxy.rs` and are mirrored in **[config/egress-allowlist.yaml](config/egress-allowlist.yaml)**:

| Category | Default Allowlisted Hostnames |
| :--- | :--- |
| **Anthropic / Claude Code** | `api.anthropic.com`, `claude.ai`, `console.anthropic.com`, `platform.claude.com` |
| **OpenAI / Codex CLI** | `api.openai.com`, `auth.openai.com`, `platform.openai.com`, `chatgpt.com`, `ab.chatgpt.com`, `codex-cloud-backend.chatgpt.com`, `codex-portals.api.openai.com` |
| **Google Antigravity & Gemini** | `antigravity.google`, `www.antigravity.google`, `antigravity.google.com`, `antigravity-cli-auto-updater-974169037036.us-central1.run.app`, `edgedl.me.gvt1.com`, `storage.googleapis.com`, `accounts.google.com`, `oauth2.googleapis.com`, `www.googleapis.com`, `lh3.googleusercontent.com`, `sts.googleapis.com`, `iamcredentials.googleapis.com`, `generativelanguage.googleapis.com`, `aicode.googleapis.com`, `businessaicode.googleapis.com`, `businessaicode.{us,eu}.rep.googleapis.com`, `{,daily-,autopush-,staging-}cloudcode-pa.googleapis.com`, `cloudaicompanion.googleapis.com`, `cloudresourcemanager.googleapis.com`, `serviceusage.googleapis.com`, `aiplatform.googleapis.com`, `aiplatform.{us,eu}.rep.googleapis.com`, `{,us-,eu-}discoveryengine.googleapis.com` |
| **OpenCode & Model Routers** | `opencode.ai`, `api.opencode.ai`, `app.opencode.ai`, `models.opencode.ai`, `models.dev`, `openrouter.ai` |
| **Git & Code Hosting** | `github.com`, `api.github.com`, `codeload.github.com`, `objects.githubusercontent.com`, `raw.githubusercontent.com`, `uploads.github.com`, `gitlab.com` |
| **Package Registries** | `registry.npmjs.org`, `npmjs.org`, `pypi.org`, `files.pythonhosted.org`, `crates.io`, `static.crates.io`, `index.crates.io`, `dl-cdn.alpinelinux.org` |

- **Customizing Egress Without Recompiling (Visual UI or YAML):** Use **Policy Studio** in `AgentVault.app` or the Tauri desktop app, or place an override YAML at `~/.config/agent-vault/egress.yaml` (`~/Library/Application Support/AgentVault/egress.yaml`, `<repo>/.agentvault.yaml`, or `$AGENT_VAULT_EGRESS_CONFIG`) with `mode: extend` or `mode: replace`, `hosts:` (including `"*.corp.internal"` suffixes), and optional `deny_hosts:`.
- **Dynamic SDK Prefix Expansion:** Known secrets detected in `.env` automatically authorize their matching API domain for header-scoped injection (e.g., `sk_live_*` → `api.stripe.com`, `xoxb-*` → `*.slack.com`, `AKIA*` → `*.amazonaws.com`).
- **Exfiltration Kill-Switch Remains Active Everywhere:** Even on allowlisted hosts, canaries are **only** swapped inside approved authentication headers destined for that specific secret's bound domain—any canary appearing in an HTTP body or MCP argument is blocked with `403 Forbidden`.

---

## Quickstart (macOS — Apple Silicon)

### Prerequisites
- macOS 15+ on Apple Silicon (CLI works on macOS 14+; `AgentVault.app` targets macOS 15+)
- Rust toolchain (`rustup`) & Python 3
- Xcode / Command Line Tools (plus `xcodegen` if building `AgentVault.app`)

### 1. Build the Guest Linux Kernel & Initramfs (No Docker Required)

Cross-compiles the static `vault-guestd` binary via `rust-lld` and assembles a minimal Alpine Linux image (`nodejs`, `npm`, `python3`, `py3-pip`, `git`, `ripgrep`, `openssh`, `ca-certificates`) into `guest/out/`:

```bash
./guest/build-rootfs.sh
```

### 2. Option A — Standalone `agent-vault` CLI (Ghostty, iTerm2, Terminal.app)

Build, codesign with `com.apple.security.virtualization`, and optionally symlink `~/.local/bin/agent-vault`:

```bash
./scripts/build-cli.sh --install
```

Run inside any repository:

```bash
# Inspect detected .env canaries, auto-bound domains, and locked keyfiles without booting
agent-vault status

# Boot an interactive zero-NIC Linux shell with $PWD mounted at /work
agent-vault

# Launch an agent inside /work (auto-installs onto persistent agent-tools.img on first run)
agent-vault claude
agent-vault agy
agent-vault codex
agent-vault opencode

# Target another repository, run a headless one-shot command, or stream sanitized audit logs
agent-vault -C ~/Development/my-app claude
agent-vault exec -C ~/Development/my-app -- npm test
agent-vault logs -f
```

### 3. Option B — Host GUI Agents & IDEs (`mcp`, `exec --stdio`, & Zero-NIC Remote-SSH)

Connect **Claude Desktop**, **Cursor**, **VS Code**, **Windsurf**, **Zed**, or **OpenAI Codex** in one step via the **Connect IDE / MCP** dialog inside `AgentVault.app` / Tauri, or run the cross-platform setup script on **macOS, Linux, or Windows**:

```bash
# macOS & Linux — auto-detects installed desktop apps & configures Remote-SSH (creates .agentvault.bak backups)
./scripts/setup-desktop-agents.sh -C ~/Development/my-app
./scripts/setup-desktop-agents.sh -C ~/Development/my-app --agents all --dry-run
./scripts/setup-desktop-agents.sh -C ~/Development/my-app --uninstall
```

```powershell
# Windows 11 PowerShell (zero external dependencies; supports both EXE & Microsoft Store Claude Desktop)
powershell -ExecutionPolicy Bypass -File .\scripts\setup-desktop-agents.ps1 -Repo C:\Dev\my-app
powershell -ExecutionPolicy Bypass -File .\scripts\setup-desktop-agents.ps1 -Repo C:\Dev\my-app -Uninstall
```

| Integration Mode | Target Apps | How It Connects |
| :--- | :--- | :--- |
| **1. `stdio` MCP Server (`agent-vault mcp`)** | **Claude Desktop**, Cursor, VS Code, Windsurf, Zed, Codex | Exposes `bash`, `read_file`, `write_file`, `edit_file`, `glob`, `grep`, `vault_status`, and upstream `<server>__<tool>` tools over `stdio` |
| **2. JSON-RPC Wrapper (`agent-vault exec --stdio`)** | **Zed** (ACP), Codex App Server, IDE extensions | Streams bidirectional `stdin`/`stdout` over `vsock:5002` (`ExecStdin = 0x24`) while redacting leaked secrets on `stdout` |
| **3. Zero-NIC Remote-SSH (`agent-vault ssh-stdio`)** | **Cursor**, **VS Code**, **Windsurf**, **Zed** Remote-SSH | Tunnels OpenSSH `sshd -i` directly over `AF_VSOCK` `ProxyCommand` (`Host vault-<repo>`) with zero NICs and zero TCP ports |

```bash
# 1. Built-in stdio MCP server (Claude Desktop, Cursor MCP, VS Code MCP)
agent-vault mcp -C ~/Development/my-app

# 2. Bidirectional JSON-RPC / ACP stdio wrapper (Zed ACP, Codex App Server)
agent-vault exec --stdio -C ~/Development/my-app -- codex app-server

# 3. Zero-NIC Remote-SSH over AF_VSOCK ProxyCommand (or click "Install Host in ~/.ssh/config" in UI)
ssh -o IdentityFile=~/.config/agent-vault/ssh/id_ed25519 \
    -o ProxyCommand="agent-vault ssh-stdio -C ~/Development/my-app" \
    root@localhost
cursor --remote ssh-remote+vault-my-app /work
```

Example `claude_desktop_config.json` / `.cursor/mcp.json` entry:

```json
{
  "mcpServers": {
    "agent-vault": {
      "command": "/Users/you/.local/bin/agent-vault",
      "args": ["mcp", "-C", "/Users/you/Development/my-app"]
    }
  }
}
```

### 4. Option C — Native Sandboxed macOS App (`AgentVault.app`)

Build the `libvault_core.a` static library, C bridging header, bundled `Contents/MacOS/agent-vault` companion CLI, and SwiftUI Mac App Store target:

```bash
./scripts/build-rust.sh release
./scripts/build-app.sh Release
open macos/Build/Products/Release/AgentVault.app
```

Drop a repository folder onto the **Drop Chamber** to preview masked canaries, pick a **Launch Target** (`Shell`, `Claude`, `Antigravity`, `Codex`, `OpenCode`, or headless `IDE Guard`), configure `.agentvault.yaml` / MCP policies visually in **Policy Studio**, install **1-Click IDE / Remote-SSH Connectors**, and monitor live swaps & external MCP/CLI sessions from the macOS **Menu-Bar Guard**.

### 5. Option D — Linux (`/dev/kvm` + Firecracker) & Windows 11 (HCS / WHPX)

`vault-core` and `vault-vmm` also power a cross-platform Tauri v2 desktop app under `tauri/` with the same Agent Quick-Launch Picker, 1-Click IDE/SSH Connectors modal, and Visual Policy Studio:

```bash
./guest/build-rootfs.sh x86_64
cd tauri
bun install && bun run tauri dev
```

---

## Per-Repository `.agentvault` & `.agentvault.yaml` Rules

Lock custom credential files (`EACCES` on both read and write) and optionally configure host-brokered MCP servers in `.agentvault` (or `.agentvault.toml`):

```toml
# Plain lines above [sections] lock custom credential blobs from entering guest RAM
config/master.json
secrets/*
*.secret.yaml

# Optional: mount & broker external HTTP or local stdio MCP servers at /mcp/<name>/
[mcp.servers.linear]
transport = "http"
url = "https://mcp.linear.app/mcp"
auth_env = "LINEAR_API_KEY"
allow_tools = ["list_*", "get_*"]
jit_tools = ["create_*", "update_*"]
deny_tools = ["delete_*"]
```

Customize allowed HTTPS egress domains per repository in `.agentvault.yaml` (write-locked inside the VM):

```yaml
mode: extend
hosts:
  - api.mycorp.internal
  - "*.artifacts.mycorp.internal"
deny_hosts:
  - gitlab.com
```

---

## Verification, Testing & CI

Run the full Rust workspace unit and wire integration suite (covering length-preserving HMAC canary generation, `LeftmostLongest` overlap scanning, chunk-split ingress redaction, `9P2000.L` workspace & virtual `/mcp` mounts, TLS MITM + Streamable HTTP/SSE MCP rug-pull & exfiltration blocking, inbound `agent-vault mcp`, bidirectional `ExecStdin` `exec --stdio` & binary `ssh-stdio` streaming, Policy Studio & IDE connector merges, YAML egress layering, and ANSI/OSC 52 escape filtering):

```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Run the live hypervisor end-to-end smoke test on Apple Silicon (boots `guest/out/vmlinuz` inside a real zero-NIC `VZVirtualMachine` and verifies Linux `9p` `/work` + read-only `/mcp` mounts, `.env` canary shadowing, `.git/hooks` write blocking, and `vsock:5001` proxy enforcement):

```bash
./scripts/smoke-test-vm.sh
```

GitHub Actions ([.github/workflows/build.yml](.github/workflows/build.yml)) runs Clippy + unit tests and builds release artifacts across **macOS (`arm64` CLI + `AgentVault.app`)**, **Linux (`x86_64` `.deb` + `.AppImage`)**, and **Windows (`x86_64` `.msi` + NSIS `.exe`)**, with optional secrets hooks ready for Apple Developer ID signing and notarization.

---

## Documentation & Repository Structure

- **[docs/architecture.md](docs/architecture.md)** — Canonical architecture, wire protocols, MCP broker & virtual `/mcp` 9P spec, desktop/IDE zero-NIC bridges, five hardening invariants, hypervisor transport matrix, and `vault_core.h` C-FFI specification.
- **[docs/debugging.md](docs/debugging.md)** — Stepping through `vault-core` and live microVM `vsock` sessions in **Zed** (`.zed/debug.json`), **Xcode** (`AgentVault.xcodeproj`), and **`lldb`** (`./scripts/build-cli.sh debug`), plus a 6-stop breakpoint tour.
