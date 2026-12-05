# Agent Vault

**Zero-NIC microVM sandbox for running autonomous coding agents against real repositories—without ever exposing your secrets to guest RAM or cloud LLM prompts.**

Agent Vault boots a lightweight Linux microVM with **no virtual network card** and **no unfiltered host filesystem mount**. Instead, every file read, outbound HTTPS call, and terminal byte passes through `vault-core` in host memory over three explicit `vsock` channels.

Coding agents (Claude Code, Google Antigravity, OpenAI Codex, OpenCode) can read `.env`, run test suites, use `git`, and call authenticated APIs normally—while seeing only deterministic **canary tokens** inside the VM.

---

## Why Agent Vault?

Giving an AI coding agent shell access on your laptop—or mounting a repo directly into a standard container/VM—creates three immediate failure modes:

1. **Prompt-Injection Secret Exfiltration:** An agent reads `.env`, `.npmrc`, or `~/.aws/credentials` and sends your live production keys into the LLM conversation context or to an attacker-controlled endpoint.
2. **`.git` Host Code Execution:** A compromised dependency or agent inside the sandbox writes to `.git/hooks/post-checkout`, `.git/config`, `.git/info/attributes`, or `.husky/*`, triggering arbitrary code execution on your **host** machine the next time you run `git status` or `git checkout`.
3. **Terminal Escape Attacks:** Malicious output inside the guest emits `OSC 52` sequences to silently read/overwrite your host clipboard or `CSI` device queries to inject keystrokes.

---

## How It Works

```text
Host Repo ◄──[ vsock:5000 · 9P2000.L Filtered FS ]──┐
Internet  ◄──[ vsock:5001 · TLS Canary-Swap Proxy ]─┼── Zero-NIC Linux MicroVM (/work)
Terminal  ◄──[ vsock:5002 · Esc-Filtered PTY Mux  ]─┘
```

- **Length- & Format-Preserving Canaries (`vsock:5000`):** When the guest reads `.env`, `.env.*`, `.npmrc`, `.pypirc`, or `.netrc`, `vault-core` replaces every secret in host memory with an exact-byte-length HMAC canary (e.g., `sk-proj-CNRY...`, `ghp_CNRY...`). Real secrets never enter guest RAM and are wiped on exit via `Zeroize`.
- **Header-Scoped TLS Swap & Exfil Kill-Switch (`vsock:5001`):** Outbound HTTPS traffic traverses an ephemeral per-session TLS MITM proxy with host-pinned DNS and SSRF blocking.
  - When a canary appears in an authentication header (`Authorization`, `x-api-key`) heading to that secret's authorized domain, `vault-core` swaps the real secret in flight and redacts any echoed secret from the response.
  - If a canary appears inside a **request body** (e.g., an LLM prompt payload), in Base64/URL-encoded form, or heading to an **unapproved host**, the proxy aborts the request with `403 Forbidden` before opening an upstream socket.
  - Unknown custom keys (`ACME_API_KEY`) pause automatically for **Just-in-Time (JIT)** one-click session approval.
- **`.git` Host-RCE & Keyfile Shield (`vsock:5000`):** All paths resolve via `openat(..., O_NOFOLLOW)`. Writes to `.git/hooks/**`, `.git/config*`, `.git/info/**`, `.git/modules/**`, and `.husky/**` return `EACCES`, while `git status` / `git diff` / `git commit` continue working. Private keys (`*.key`, private `*.pem`, `id_rsa`, `id_ed25519`, `*.p12`, `*.tfstate*`) are locked out on both read and write.
- **Host PTY Escape Sanitizer (`vsock:5002`):** Strips `OSC 52` clipboard sequences, `DCS`/`APC`/`PM`/`SOS` strings, and terminal-echoing `CSI` probes before bytes reach `SwiftTerm` or Ghostty.

### Workspace File Policy at a Glance

| Workspace Path | Guest `read()` | Guest `write()` / `unlink()` |
| :--- | :--- | :--- |
| Normal source files & `.env.example` | Allowed | Allowed (confined to `/work`) |
| `.env`, `.env.*`, `.npmrc`, `.pypirc`, `.netrc` | **Canary-shadowed** (exact byte length) | **Blocked (`EACCES`)** |
| `*.pem` (public `CERTIFICATE` bundle only) | Allowed | **Blocked (`EACCES`)** |
| `*.pem` (with `PRIVATE KEY`), `*.key`, `id_*`, `*.p12`, `*.tfstate*` | **Blocked (`EACCES`)** | **Blocked (`EACCES`)** |
| Custom patterns in `.agentvault` | **Blocked (`EACCES`)** | **Blocked (`EACCES`)** |
| `.git/hooks/**`, `.git/config*`, `.git/info/**`, `.git/modules/**`, `.husky/**` | Allowed | **Blocked (`EACCES`)** |
| `.git/index*`, `.git/objects/**`, `.git/refs/**` | Allowed | Allowed (`git add` / `commit` work) |

### Supported Agent CLIs & Persistent Tool Volume

Agent Vault ships a clean, Mac App Store–compliant Alpine Linux base image without bundling proprietary third-party binaries. Each supported coding CLI has an auto-bootstrapping shim in `/usr/local/bin` that installs into the persistent sparse `ext4` volume (`~/Library/Application Support/AgentVault/agent-tools.img`, mounted at `/opt/agent-tools`) on first launch, with login & config state symlinked onto `/opt/agent-tools/root-state`:

| Command(s) | Explicit Installer / Updater | Upstream Source | Persistent Guest State |
| :--- | :--- | :--- | :--- |
| `claude` | `install-claude-code` | `@anthropic-ai/claude-code` (npm) | `~/.claude`, `~/.claude.json` |
| `agy`, `antigravity` | `install-antigravity` | `antigravity.google/cli/install.sh` (native `musl`) | `~/.gemini` |
| `codex` | `install-codex` | `@openai/codex` (npm `musl` binary) | `~/.codex` |
| `opencode` | `install-opencode` | `opencode-ai` (npm `musl` binary) | `~/.config/opencode`, `~/.local/share/opencode` |

### Default Outbound Egress Allowlist (`vsock:5001` — TCP `443` Only)

Raw IP literals, non-443 ports, private/loopback/link-local/CGNAT addresses, and known telemetry sinks (`*.statsig.com`, `*.sentry.io`, `*.datadoghq.com`, `api.segment.io`) are rejected at `CONNECT`. By default, outbound HTTPS is restricted to:

| Category | Default Allowlisted Hostnames |
| :--- | :--- |
| **Anthropic / Claude Code** | `api.anthropic.com`, `claude.ai`, `console.anthropic.com`, `platform.claude.com` |
| **OpenAI / Codex CLI** | `api.openai.com`, `auth.openai.com`, `platform.openai.com`, `chatgpt.com`, `ab.chatgpt.com`, `codex-cloud-backend.chatgpt.com`, `codex-portals.api.openai.com` |
| **Google Antigravity & Gemini** | `antigravity.google`, `www.antigravity.google`, `antigravity.google.com`, `antigravity-cli-auto-updater-974169037036.us-central1.run.app`, `edgedl.me.gvt1.com`, `storage.googleapis.com`, `accounts.google.com`, `oauth2.googleapis.com`, `www.googleapis.com`, `lh3.googleusercontent.com`, `sts.googleapis.com`, `iamcredentials.googleapis.com`, `generativelanguage.googleapis.com`, `aicode.googleapis.com`, `businessaicode.googleapis.com`, `businessaicode.{us,eu}.rep.googleapis.com`, `{,daily-,autopush-,staging-}cloudcode-pa.googleapis.com`, `cloudaicompanion.googleapis.com`, `cloudresourcemanager.googleapis.com`, `serviceusage.googleapis.com`, `aiplatform.googleapis.com`, `aiplatform.{us,eu}.rep.googleapis.com`, `{,us-,eu-}discoveryengine.googleapis.com` |
| **OpenCode & Model Routers** | `opencode.ai`, `api.opencode.ai`, `app.opencode.ai`, `models.opencode.ai`, `models.dev`, `openrouter.ai` |
| **Git & Code Hosting** | `github.com`, `api.github.com`, `codeload.github.com`, `objects.githubusercontent.com`, `raw.githubusercontent.com`, `uploads.github.com`, `gitlab.com` |
| **Package Registries** | `registry.npmjs.org`, `npmjs.org`, `pypi.org`, `files.pythonhosted.org`, `crates.io`, `static.crates.io`, `index.crates.io`, `dl-cdn.alpinelinux.org` |

- **Dynamic SDK Prefix Expansion:** Known secrets detected in `.env` automatically authorize their matching API domain for header-scoped injection (e.g., `sk_live_*` → `api.stripe.com`, `xoxb-*` → `*.slack.com`, `AKIA*` → `*.amazonaws.com`).
- **Exfiltration Kill-Switch Remains Active Everywhere:** Even on allowlisted hosts, canaries are **only** swapped inside approved authentication headers (`Authorization`, `x-api-key`, `x-goog-api-key`, etc.) destined for that specific secret's bound domain—any canary appearing in an HTTP body or sent to a different allowlisted host is blocked with `403 Forbidden`.

---

## Quickstart (macOS — Apple Silicon)

### Prerequisites
- macOS 14+ on Apple Silicon
- Rust toolchain (`rustup`) & Python 3
- Xcode / Command Line Tools (plus `xcodegen` if building `AgentVault.app`)

### 1. Build the Guest Linux Kernel & Initramfs (No Docker Required)

Cross-compiles the static `vault-guestd` binary via `rust-lld` and assembles a minimal Alpine Linux image (`nodejs`, `npm`, `python3`, `py3-pip`, `git`, `ripgrep`, `ca-certificates`) into `guest/out/`:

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

# Target another repository directory or stream sanitized security audit logs
agent-vault -C ~/Development/my-app claude
agent-vault logs -f
```

### 3. Option B — Native Sandboxed macOS App (`AgentVault.app`)

Build the `libvault_core.a` static library, C bridging header, and SwiftUI Mac App Store target:

```bash
./scripts/build-rust.sh release
./scripts/build-app.sh Debug
open macos/Build/Products/Debug/AgentVault.app
```

Drop a repository folder onto the **Drop Chamber** to preview masked canaries and active shields, then click **Launch** for an embedded `SwiftTerm` session with live wire inspection and inline JIT domain approval banners.

### 4. Option C — Linux (`/dev/kvm` + Firecracker) & Windows 11 (HCS / WHPX)

`vault-core` and `vault-vmm` also power a cross-platform Tauri v2 desktop app under `tauri/`:

```bash
./guest/build-rootfs.sh x86_64
cd tauri
bun install && bun run tauri dev
```

---

## Per-Repository `.agentvault` Rules

To lock additional custom credential files (`EACCES` on both read and write inside the VM), add an optional `.agentvault` file at the root of your repository:

```gitignore
# Block custom credential blobs from entering guest RAM
config/master.json
secrets/*
*.secret.yaml
```

---

## Verification & Testing

Run the full Rust workspace unit and integration suite (covering length-preserving HMAC canary generation, `LeftmostLongest` overlap scanning, chunk-split ingress redaction, full `9P2000.L` client/server wire tests, TLS MITM proxy exfiltration blocking, and ANSI/OSC 52 escape filtering):

```bash
cargo test --workspace
```

Run the live hypervisor end-to-end smoke test on Apple Silicon (boots `guest/out/vmlinuz` inside a real zero-NIC `VZVirtualMachine` and verifies Linux `9p` mounting, `.env` canary shadowing, `.git/hooks` write blocking, and `vsock:5001` proxy enforcement):

```bash
./scripts/smoke-test-vm.sh
```

---

## Documentation & Repository Structure

- **[docs/architecture.md](docs/architecture.md)** — Canonical architecture, wire protocols, five hardening invariants, hypervisor transport matrix, and `vault_core.h` C-FFI specification.
- **[docs/debugging.md](docs/debugging.md)** — Stepping through `vault-core` and live microVM `vsock` sessions in **Zed** (`.zed/debug.json`), **Xcode** (`AgentVault.xcodeproj`), and **`lldb`** (`./scripts/build-cli.sh debug`), plus a 6-stop breakpoint tour.
