# Agent Vault — Architecture & Security Specification

## 1. Core Security Invariant

The Linux microVM guest boots with **zero network interfaces** (`VZVirtioNetworkDevice` / Firecracker `network-interfaces` / HCS `NetworkAdapters` omitted) and **zero stock host directory shares** (`VZVirtioFileSystemDevice` / HCS `Plan9` omitted).

Every filesystem operation, outbound HTTP/TLS or MCP request, and terminal or structured `exec` byte crosses one of three explicit host-to-guest `AF_VSOCK` channels terminated in host memory by `vault-core`:

| `vsock` Port | Module | Protocol | Purpose |
| :--- | :--- | :--- | :--- |
| **`5000`** | `fs_9p.rs` + `mcp.rs` | `9P2000.L` (`msize=512 KiB`) | Root-confined workspace filesystem (`/work`, `aname=vault`) with secret canary shadowing, keyfile locking, & `.git`/`.husky` RCE blocking, plus read-only virtual `/mcp` mount (`aname=mcp`) exposing MCP `tools/`, `resources/`, and SHA-256-verified `skills/` |
| **`5001`** | `proxy.rs` + `mcp.rs` | HTTP `CONNECT` + TLS MITM | Host-pinned DNS & SSRF gate, layered YAML egress allowlist, ephemeral leaf cert minting, header-scoped canary swapping, Streamable HTTP/SSE MCP schema pinning & tool JIT gating, exfiltration kill-switch, and ingress response redaction |
| **`5002`** | `control.rs` + `pty_filter.rs` | Framed binary mux | Session Root CA & command bootstrap, `openpty()` stdin/stdout streaming, `TIOCSWINSZ` resize, structured warm-VM `ExecRequest` + `ExecStdin` (`0x20`–`0x24`) for `mcp` / `exec --stdio` / zero-NIC `ssh-stdio`, `/mcp` shim `McpCallRequest` (`0x30`–`0x31`), and ANSI/VT escape sanitization |

```text
┌──────────────────────────────────────────────────────────────────────────────────┐
│ HOST OS (macOS App Sandbox / Ghostty CLI / Claude Desktop & IDEs / Linux / Win)  │
│                                                                                  │
│  ┌──────────────────────────┐    ┌────────────────────────────────────────────┐  │
│  │ SwiftUI / Tauri / CLI    │    │ vault-core (Host Memory — Zeroize Backed)  │  │
│  │  • Drop Chamber & Guard  │◄──►│  • CanaryVault (HMAC-SHA256 + AhoCorasick) │  │
│  │  • Policy Studio & Setup │FFI │  • EphemeralSessionCa (ECDSA P-256 in RAM) │  │
│  │  • mcp / exec / ssh-stdio│    │  • McpEngine + desktop.rs (Pin/JIT/Config) │──┼──► stdio/HTTP MCPs
│  └──────────────────────────┘    │  • Fs9pServer     (vsock:5000) ───────────►│──┼──► Host Repo
│                                  │  • ProxyEngine    (vsock:5001) ───────────►│──┼──► TLS Internet
│                                  │  • ControlHub+PTY (vsock:5002)             │  │
│                                  └───────▲──────────────▲──────────────▲──────┘  │
└──────────────────────────────────────────┼──────────────┼──────────────┼─────────┘
                                vsock:5000 │   vsock:5001 │   vsock:5002 │
                         (/work + /mcp 9P) │  (TLS + MCP) │(PTY/Exec/SSH)│
┌──────────────────────────────────────────▼──────────────▼──────────────▼─────────┐
│ LINUX MICROVM GUEST (Zero NIC · No eth0 · Alpine Linux + vault-guestd PID 1)     │
│                                                                                  │
│  • Mounts /work (rw) & /mcp (ro, aname=mcp) via 9pnet_fd (version=9p2000.L)      │
│  • Installs session Root CA + rewrites git@github.com: SSH URLs to HTTPS         │
│  • Bridges 127.0.0.1:8080 ──► vsock:5001 & /tmp/.agent-vault-mcp.sock ──► :5002  │
│  • Mounts /opt/agent-tools ext4; serves PTY, ExecStdin, & inetd sshd -i over :5002│
└──────────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Repository Layout

```text
agent-vault/
├── .github/workflows/
│   └── build.yml                     # Multi-OS CI & release builder (macOS arm64, Linux, Windows + signing hooks)
├── Cargo.toml                        # Rust workspace (vault-core, vault-vmm, vault-guestd)
├── Makefile                          # Cold-clone setup, Rust/CLI/Xcode/Tauri builds, and VM smoke tests
├── README.md                         # Quickstart, usage, and developer guide
├── config/
│   └── egress-allowlist.yaml         # Default categorized HTTPS egress allowlist (bundled into apps)
├── docs/
│   ├── architecture.md               # Canonical architecture & security specification
│   └── debugging.md                  # Zed, Xcode, and LLDB debugging guide
├── crates/
│   ├── vault-core/                   # Cross-platform host security engine (Rust API + C-FFI)
│   │   ├── Cargo.toml
│   │   ├── build.rs                  # Auto-generates include/vault_core.h via cbindgen
│   │   ├── cbindgen.toml
│   │   ├── include/
│   │   │   └── vault_core.h          # C-FFI header bridged into SwiftUI & AgentVaultCLI
│   │   └── src/
│   │       ├── lib.rs                # Session lifecycle, native Rust API, C-FFI, O_NONBLOCK vsock intake
│   │       ├── canary.rs             # Length/format-preserving HMAC canaries, LeftmostLongest automata, Zeroize
│   │       ├── fs_9p.rs              # 9P2000.L server (vsock:5000): /work confinement, virtual /mcp, .git shield
│   │       ├── mcp.rs                # MCP schema pinning, tool JIT gate, HTTP/stdio broker, inbound stdio MCP
│   │       ├── proxy.rs              # 4-state TLS MITM proxy (vsock:5001), YAML egress, swap, MCP SSE/JSON, redactor
│   │       ├── control.rs            # Ephemeral ECDSA P-256 Root CA & vsock:5002 PTY + Exec + Stdio + McpCall mux
│   │       ├── desktop.rs            # Policy Studio (.agentvault.yaml/.agentvault) & 1-click IDE/SSH connectors
│   │       ├── pty_filter.rs         # Stateful ANSI/OSC/DCS/CSI escape sequence sanitizer
│   │       ├── audit.rs              # Size-capped rotating JSONL security audit log writer
│   │       └── events.rs             # Sanitized audit & telemetry events (never contains raw secrets)
│   ├── vault-guestd/                 # Static musl guest PID 1 / bridge daemon (aarch64 & x86_64)
│   │   └── src/main.rs               # CA trust, /work + /mcp 9p mounts, :8080 bridge, openpty(), ExecStdin & mcp-call
│   └── vault-vmm/                    # Cross-platform VMM drivers & CLI for Linux & Windows
│       └── src/
│           ├── lib.rs                # Hypervisor backend detection & loopback dev harness
│           ├── linux_kvm.rs          # Zero-NIC Firecracker (/dev/kvm) + Unix socket vsock mux
│           ├── windows_whpx.rs       # Zero-NIC Windows 11 HCS (HVSocket) & QEMU WHPX fallback
│           └── bin/
│               └── agent-vault.rs    # Linux/Windows `agent-vault` CLI (mcp, exec [--stdio], ssh-stdio, status, logs)
├── guest/
│   ├── build-rootfs.sh               # Zero-Docker guest kernel + initramfs builder (rust-lld + Python)
│   ├── assemble_rootfs.py            # Alpine APK assembler (nodejs, npm, python3, git, ripgrep, openssh + sshd-inetd)
│   └── rootfs.manifest
├── macos/
│   ├── project.yml                   # XcodeGen spec (ad-hoc default + Developer ID signing overrides)
│   ├── AgentVault/                   # Sandboxed macOS SwiftUI App Store target (Virtualization.framework)
│   │   ├── AgentVault.entitlements   # App Sandbox + Virtualization + Security-Scoped Bookmarks
│   │   ├── App/                      # VaultSessionStore (+ audit.jsonl tailer), AgentVaultApp (+ MenuBarExtra), VaultTheme
│   │   ├── Bridge/                   # VaultCoreBridge, VsockConnectionTable, VaultModels
│   │   ├── VM/                       # SandboxVMController, SparseDiskManager
│   │   └── UI/                       # DropChamberView, WorkspaceWindowView, DesktopControlSheets, TerminalSurfaceView, JitApprovalBanner
│   └── AgentVaultCLI/                # Standalone & bundled `agent-vault` CLI (shell, exec [--stdio], ssh-stdio, mcp, status, logs)
│       ├── AgentVaultCLI.swift
│       └── AgentVaultCLI.entitlements
├── tauri/                            # Cross-platform Tauri v2 desktop app (Linux KVM & Windows 11 HCS)
│   ├── src-tauri/                    # Native Rust bridge (sandbox, Policy Studio, IDE connectors, icons/resources)
│   └── ui/                           # TypeScript + Vite UI (Quick-Launch Picker, Connect IDE & Policy modals, xterm.js)
└── scripts/
    ├── build-rust.sh                 # Builds libvault_core.a + generates include/vault_core.h
    ├── build-app.sh                  # Generates Xcode project & builds AgentVault.app
    ├── build-cli.sh                  # Builds & codesigns standalone `agent-vault` CLI (macOS)
    ├── setup-desktop-agents.py       # Cross-platform Desktop Agent & Remote-SSH setup engine
    ├── setup-desktop-agents.sh       # macOS & Linux setup script wrapper
    ├── setup-desktop-agents.ps1      # Zero-dependency Windows 11 PowerShell setup script
    └── smoke-test-vm.sh              # Live Apple Silicon Virtualization.framework end-to-end smoke test
```

---

## 3. Subsystem Specifications

### 3.1 `CanaryVault`: Length- & Format-Preserving Secret Canaries (`canary.rs`)

Anchoring the vault around **strictly byte-length-preserving, format-preserving canaries** (`canary.len() == real_value.len()`) guarantees:
- `fs_9p.rs` never has to shift file offsets or synthesize `stat()` sizes when serving shadowed files.
- `proxy.rs` swaps secrets in-place inside HTTP headers without recalculating framing lengths.
- Client SDKs (Anthropic, OpenAI, GitHub, Stripe, Slack, AWS) pass local prefix/charset validation inside the VM before making an API call.

**Key Mechanics:**
1. **Deterministic Per-Session Derivation & `Zeroize`:**
   - At session startup, `CanaryVault` generates a 32-byte CSPRNG `session_salt` wrapped in `Zeroizing<[u8; 32]>`. Every `SecretEntry` wraps `real_value` in `Zeroizing<String>` so real secrets and keys are wiped from host RAM when the session ends.
   - Shadowable files (`.env`, `.env.*` excluding `.example`/`.sample`/`.template`/`.dist`/`.schema`, plus `.npmrc`, `.pypirc`, `.netrc`, and `_netrc` up to depth 3) are parsed line-by-line without altering comments, blank lines, quotes, or CRLF/LF line endings.
   - Obvious non-secrets (`NODE_ENV`, `PORT`, `DEBUG`, `HOST`, `TZ`, booleans, values `< 8` bytes, or credential-free URLs) are left untouched. For connection URIs (`postgres://user:PASS@host:5432/db`), only the `PASS` span is replaced.
   - Known SDK prefixes (`sk-ant-api03-`, `sk-proj-`, `ghp_`, `github_pat_`, `sk_live_`, `xoxb-`, `AKIA`, etc.) are preserved, followed by a `CNRY` tag (`c0de` for strict lowercase hex secrets) and deterministic `HMAC-SHA256(session_salt, env_key || real_value || counter)` bytes encoded into the original secret's character alphabet (`hex`, uppercase alphanumeric, or `base62`). Repeated reads within a session return identical bytes; rebooting rotates every canary.

2. **Zero-Config Domain Auto-Binding & Header Scoping:**

   | Secret Pattern / Prefix | Auto-Allowed Host(s) | Default Scope |
   | :--- | :--- | :--- |
   | `sk-ant-api03-`, `sk-ant-`, `ANTHROPIC_API_KEY` | `api.anthropic.com` | `HeaderOnly` |
   | `sk-proj-`, `sk-svcacct-`, `sk-`, `OPENAI_API_KEY` | `api.openai.com` | `HeaderOnly` |
   | `GEMINI_API_KEY` | `generativelanguage.googleapis.com`, `aiplatform.googleapis.com` | `HeaderOnly` |
   | `sk-or-v1-`, `OPENROUTER_API_KEY` | `openrouter.ai` | `HeaderOnly` |
   | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_` | `api.github.com`, `github.com`, `uploads.github.com` | `HeaderOnly` |
   | `sk_live_`, `sk_test_`, `rk_live_`, `rk_test_` | `api.stripe.com` | `HeaderOnly` |
   | `xoxb-`, `xoxp-`, `xapp-` | `slack.com`, `*.slack.com` | `HeaderOnly` |
   | `AKIA...`, `ASIA...` (20-char AWS access key IDs) | `*.amazonaws.com` | `HeaderOnly` |
   | `npm_`, `.npmrc` auth tokens | `registry.npmjs.org`, `npmjs.org` | `HeaderOnly` |
   | `pypi-`, `.pypirc` tokens | `pypi.org`, `upload.pypi.org`, `test.pypi.org` | `HeaderOnly` |
   | `.netrc` machine credentials | Bound to the entry's `machine <host>` | `HeaderOnly` |
   | Configured HTTP MCP `auth_env` | Bound to that `[mcp.servers.<name>]` URL host | `HeaderOnly` |
   | Unknown `*_KEY`, `*_TOKEN`, `*_SECRET`, etc. | **Empty (pauses for JIT user approval)** | `HeaderOnly` |

   - **LLM Self-Exfiltration Prevention (`InjectScope::HeaderOnly`):** Because coding agents talk to `api.anthropic.com` / `api.openai.com` / `generativelanguage.googleapis.com` using an API key *and* send workspace context in the JSON request body, `HeaderOnly` swaps canaries strictly inside approved authentication headers (`Authorization`, `Proxy-Authorization`, `x-api-key`, `api-key`, `x-auth-token`, `x-github-token`, `x-goog-api-key`, `Cookie`)—never inside an HTTP request body or MCP tool argument.

3. **Single-Pass `LeftmostLongest` Aho-Corasick Automata:**
   - Both `egress_matcher` and `ingress_matcher` compile with `MatchKind::LeftmostLongest` in $O(n)$ time with zero regex backtracking, ensuring overlapping or prefix-shared secrets never partially match.
   - `egress_matcher` indexes every canary in `Raw`, `UrlEncoded`, and `Base64` (standard + URL-safe) forms.
   - `ingress_matcher` indexes every `real_value` in `Raw`, `JsonEscaped`, and `UrlEncoded` forms, paired with `IngressStreamRedactor` (which holds back `max_pattern_len - 1` trailing bytes across TCP chunks so a secret split across packet boundaries cannot leak into guest RAM).

---

### 3.2 Filtered `9P2000.L` Filesystem & Virtual `/mcp` Server (`vsock:5000` — `fs_9p.rs`)

`Fs9pServer` implements the Linux `9P2000.L` wire protocol directly in host Rust, multiplexing two mount trees over `vsock:5000` distinguished by `Tattach` `aname`:

1. **Workspace Tree (`/work`, `aname = "vault"`):**
   - **Root-FD Confinement & Symlink Escape Protection:** Opens `workspace_root` once into a `cap_std::fs::Dir` (`O_RDONLY | O_DIRECTORY | O_CLOEXEC`), resolving intermediate directories via `openat(..., O_NOFOLLOW)`. `Twalk` clamps `..` at the root; `Tlopen` refuses symlink traversal (`LINUX_ELOOP`); `Tsymlink` rejects absolute or escaping `..` targets; `Tlink` blocks hardlinking protected files.
   - **Three-Tier Secret File Protection:**
     - *Canary-Shadowed on Read, `EACCES` on Write:* `.env`, `.env.*` (non-template), `.npmrc`, `.pypirc`, `.netrc`, and `_netrc` serve synthetic length-identical canary buffers on `O_RDONLY` and reject mutations with `LINUX_EACCES`.
     - *Unconditionally Vault-Locked (`EACCES` on Read & Write):* `*.key`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `*.kdbx`, `*.tfstate*`, SSH private keys (`id_rsa`, `id_ed25519`, etc.), `master.key`, `*service-account*.json`, `.aws/credentials`, `.kube/config`, `.docker/config.json`, and custom globs in `.agentvault`.
     - *Content-Inspected `*.pem` Files:* Any `.pem` containing `PRIVATE KEY` / `SECRET KEY` fails closed with `LINUX_EACCES` on read, while public CA bundles (`BEGIN CERTIFICATE`) remain readable and write-protected.
   - **`.git`, `.husky` & Policy Config Shield:** Rejects all write/create/rename/unlink/setattr/link operations targeting `.git/hooks/**`, `.git/config*`, `.git/info/**`, `.git/modules/**`, `.husky/**`, `.agentvault`, `.agentvault.toml`, `.agentvault.yaml`, and `.agentvault.yml`.

2. **Virtual Read-Only `/mcp` Tree (`/mcp`, `aname = "mcp"`):**
   - Mounted inside the guest with `MS_RDONLY | MS_NOATIME` and `aname=mcp`, adopting the `mcpfs` filesystem layout directly inside `fs_9p.rs` with zero guest FUSE, zero `vhost-user`, and zero guest credentials:
     - `/mcp/index.json` (`0444`): JSON catalog of configured MCP servers, pinned tool schemas, and skills.
     - `/mcp/<server>/tools/<tool_name>` (`0555`): Executable `/bin/sh` shim with embedded schema & SHA-256 pin header comments that invokes `exec /sbin/vault-guestd-bin mcp-call "<server>" "<tool_name>" "$@"`.
     - `/mcp/<server>/resources/<file>` (`0444`): Fetched on demand via the host MCP broker (`resources/read`) and scrubbed through `IngressStreamRedactor`.
     - `/mcp/<server>/skills/<skill>/SKILL.md` (`0444`): Verified against its configured SHA-256 digest before read (emitting `McpRugPullBlocked` + `LINUX_EACCES` on mismatch).
   - All mutating 9P opcodes on `aname = "mcp"` return `LINUX_EACCES`.

---

### 3.3 Four-State TLS-Terminating Canary-Swap & MCP Proxy (`vsock:5001` — `proxy.rs`)

Every guest TCP connection to `127.0.0.1:8080` is forwarded by `vault-guestd` over `vsock:5001` into `ProxyEngine`:

```text
[1. CONNECT & DNS Pin] ──► [2. Ephemeral TLS MITM] ──► [3. Egress Swap / MCP / JIT / Kill] ──► [4. MCP Pin & Ingress Redact]
```

1. **State 1 — `CONNECT` Gate, SSRF Denylist, Host DNS Pinning & Layered YAML Egress:**
   - Rejects raw IP literals, non-443 ports, known telemetry sinks (`*.statsig.com`, `*.sentry.io`, `*.datadoghq.com`, `api.segment.io`), and private/loopback/link-local/CGNAT/metadata IPs (`is_forbidden_ip`), pinning vetted `SocketAddr`s once on the host.
   - **Layered Egress Allowlist (`load_egress_allowlist`):** Starts from compiled-in fallback defaults (`builtin_default_egress_allowlist()` in `proxy.rs`) and layers any present YAML files in order:
     1. Bundled / repo `config/egress-allowlist.yaml`
     2. User global `~/.config/agent-vault/egress.yaml` (or `~/Library/Application Support/AgentVault/egress.yaml` / `%APPDATA%\AgentVault\egress.yaml`)
     3. Per-workspace `<repo>/.agentvault.yaml` / `.agentvault.yml` (write-locked inside `/work`)
     4. `$AGENT_VAULT_EGRESS_CONFIG`
   - Supports `mode: extend` (default) or `mode: replace`, wildcard suffixes (`"*.corp.internal"`), and `deny_hosts:`, plus automatic domain expansion from `.env` SDK prefixes and configured HTTP MCP server URLs.

2. **State 2 — Ephemeral Leaf Certificate Minting:**
   - Mints/caches short-lived ECDSA P-256 leaf certs signed by `EphemeralSessionCa` (`ALPN = ["http/1.1"]`, `Zeroizing` RAM keys).

3. **State 3 — Egress Scan, Header-Scoped Swap, MCP `tools/call` Gate & Exfil Kill-Switch:**
   - Swaps authorized `Encoding::Raw` canaries strictly inside credential headers (including `Authorization: Basic <base64>`) and strips `Accept-Encoding` when secrets are active.
   - **Streamable HTTP MCP Request Inspection:** Detects JSON-RPC 2.0 MCP `POST` payloads, scans `tools/call` arguments and `resources/read` URIs for `.env` canaries (aborting with `403` + JSON-RPC `-32001`), and enforces `Allow` / `AskJit` / `Deny` tool policies (pausing mutating `tools/call` requests on `McpToolJitRequested` before opening upstream sockets).
   - Aborts any HTTP body exfiltration, encoded canary, or cross-host secret leak with `403 Forbidden` + `VaultEvent::ExfiltrationBlocked`.

4. **State 4 — Streamable HTTP/SSE MCP Schema Pinning & Ingress Redaction:**
   - On MCP `application/json` and `text/event-stream` (`SseMcpStreamVerifier`) responses, verifies `result.tools` arrays against `SessionPinTable` **before** releasing bytes to the guest—aborting mid-session tool mutations or surprise tool additions with `502 Bad Gateway` + `VaultEvent::McpRugPullBlocked`.
   - Scrubs all response headers and body chunks through `IngressStreamRedactor`.

---

### 3.4 Control Channel, Structured Exec & Escape Sanitizer (`vsock:5002` — `control.rs`)

`control.rs` and `vault-guestd` multiplex interactive PTY I/O, structured warm-VM command execution, and `/mcp` tool calls over a compact 5-byte framed binary protocol (`[type: u8][len: u32 BE][payload]`):
- `0x01 HostBootstrap`: Ephemeral Root CA PEM + optional `#AV_CMD\0...` guest command (or `--mcp-idle` for headless warm-VM daemon mode).
- `0x02 GuestReady`: Sent once CA trust, `/etc/gitconfig`, `:8080` forwarder, `/tmp/.agent-vault-mcp.sock`, `/opt/agent-tools`, `/work`, and `/mcp` are active.
- `0x10 PtyStdin` / `0x11 PtyStdout` (filtered via `PtyEscapeFilter`) / `0x12 PtyResize` / `0x13 PtyExit`.
- `0x20 ExecRequest` / `0x21 ExecStdout` / `0x22 ExecStderr` / `0x23 ExecExit` / `0x24 ExecStdin`: Non-PTY command execution supporting both bounded timeout execution (`agent-vault mcp` `bash` tool) and bidirectional `stdin`/`stdout` streaming (`timeout_ms == 0`) for JSON-RPC IDE shims (`agent-vault exec --stdio`, scrubbed through `IngressStreamRedactor`) and zero-NIC OpenSSH `sshd -i` (`agent-vault ssh-stdio`, raw binary SSHv2 passthrough).
- `0x30 McpCallRequest` / `0x31 McpCallResponse`: Bridges `/sbin/vault-guestd-bin mcp-call <server> <tool>` inside the guest to `vault-core`'s host MCP broker.

---

### 3.5 Unified MCP Engine, Desktop Control Plane & Zero-NIC IDE Bridges (`mcp.rs`, `desktop.rs`)

`McpEngine` and `desktop.rs` unify outbound MCP consumption, inbound host GUI/IDE integration, and visual policy authoring:
- **Host-Brokered `stdio` MCP Clients:** Spawned on the host with `env_clear()`, minimal safe OS paths, and explicit `pass_env` secrets supplied from `CanaryVault`—never exposing credentials inside the VM.
- **Inbound `stdio` MCP Server (`agent-vault mcp [-C <dir>]`):** Exposes `bash`, `read_file`, `write_file`, `edit_file`, `glob`, `grep`, `vault_status`, and `<server>__<tool>` bridged upstream tools over newline-delimited or `Content-Length`-framed JSON-RPC 2.0 for Claude Desktop, Cursor, Zed, and VS Code.
- **Bidirectional JSON-RPC `exec --stdio` & Zero-NIC `ssh-stdio`:** `agent-vault exec --stdio -- <cmd>` streams JSON-RPC/ACP agents (Zed, Codex App Server) over `vsock:5002`, while `agent-vault ssh-stdio` runs OpenSSH `sshd -i` inside the guest over `AF_VSOCK` `ProxyCommand` (`~/.config/agent-vault/ssh/id_ed25519`, with `.vscode-server`/`.cursor-server` persisted on `/opt/agent-tools/root-state`) so Cursor, VS Code, Windsurf, and Zed Remote-SSH work with zero virtual NICs and zero open TCP ports.
- **Visual Policy Studio & Menu-Bar Guard:** `desktop.rs` provides roundtrip editing of `.agentvault.yaml` + `.agentvault` and non-destructive 1-click config installers for Claude Desktop, `.cursor/mcp.json`, `.vscode/mcp.json`, and `~/.ssh/config`, while `AgentVault.app`'s `MenuBarExtra` Guard tails both in-app and external CLI/MCP `audit.jsonl` sessions.

---

### 3.6 Sanitized Audit Trail & External Session Telemetry (`audit.rs`, `events.rs`)

- Every `VaultSession` appends structured, secret-free `VaultEvent` records (`SessionStarted`, `SecretSwapped`, `ProxyConnectAllowed`/`Denied`, `JitApprovalRequested`/`Resolved`, `ExfiltrationBlocked`, `GitWriteBlocked`, `SecretFileAccessBlocked`, `EscapeSequencesFiltered`, `McpToolsPinned`, `McpRugPullBlocked`, `McpToolJitRequested`/`Resolved`, `McpToolCallAudited`) to `~/Library/Logs/AgentVault/audit.jsonl` (`~/.local/state/agent-vault/audit.jsonl` on Linux), rotating cleanly to `audit.jsonl.1` at `MAX_AUDIT_LOG_BYTES` (10 MiB).
- Both `agent-vault logs -f` and `AgentVault.app`'s background `MenuBarExtra` tailer stream `audit.jsonl` in real time so headless IDE sessions (`agent-vault mcp`, `exec --stdio`, `ssh-stdio`) remain observable from the host desktop.

---

## 4. Five Systems & Platform Hardening Invariants

1. **`dup(fd)` + `O_NONBLOCK` Before Tokio `kqueue` Registration (macOS `Virtualization.framework`):**
   - Swift retains `VZVirtioSocketConnection` in `VsockConnectionTable` until Rust emits `VaultEvent::VsockClosed { port, conn_id }`, passing a `dup()`'d descriptor into `vault_session_accept_vsock` that Rust immediately switches to `O_NONBLOCK | FD_CLOEXEC` before `AsyncFd` registration.
2. **Universal Guest CA Trust & Git-over-HTTPS Rewrite (`vault-guestd`):**
   - Installs `/etc/ssl/certs/agent-vault-ca.pem`, exports `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, and `HTTPS_PROXY=http://127.0.0.1:8080`, and rewrites `git@github.com:` SSH URLs to HTTPS in `/etc/gitconfig`.
3. **`9pnet_fd` Cache Strategy & Monotonic `QID.version` Tracking:**
   - Mounts `/work` (`cache=none`) and `/mcp` (`ro,aname=mcp,cache=none`), tracking `(mtime, size)` tuples on shadowed files to bump `QID.version` monotonically.
4. **Mac App Store Sandbox Compliance & Persistent User Tool Volume:**
   - `AgentVault.app` runs inside the macOS App Sandbox with security-scoped bookmarks and ships a clean Alpine Linux image without proprietary agent binaries; CLIs (`claude`, `agy`, `codex`, `opencode`) auto-install onto the per-user 4 GiB sparse `ext4` volume (`agent-tools.img` at `/opt/agent-tools`), with APFS Copy-on-Write (`clonefile`) fallback when multiple concurrent VMs run simultaneously.
5. **Host-Side PTY Escape Sequence Sanitizer (`pty_filter.rs`):**
   - Strips **OSC 52**, unapproved OSC codes, **DCS**/**SOS**/**PM**/**APC**, legacy `ESC Z`, and terminal-echoing **CSI queries** across both interactive PTY streams and structured MCP `bash` output.

---

## 5. Cross-Platform Hypervisor Transport Matrix

| Host Target | Hypervisor | Zero-NIC Enforcement | `vsock` Host Transport |
| :--- | :--- | :--- | :--- |
| **macOS App (`AgentVault.app`)** | `Virtualization.framework` | `config.networkDevices = []` | `VZVirtioSocketListener` -> `dup(fd)` -> `AsyncFd` |
| **macOS CLI, MCP & SSH-Stdio (`agent-vault`)** | `Virtualization.framework` | `config.networkDevices = []` | `VZVirtioSocketListener` -> `dup(fd)` -> `AsyncFd` |
| **Linux Desktop & CLI (`tauri` + `agent-vault`)** | Firecracker (`/dev/kvm`) | `"network-interfaces": []` | Unix domain sockets `<uds>_5000`, `<uds>_5001`, `<uds>_5002` |
| **Windows 11 Desktop & CLI (`tauri` + `agent-vault.exe`)** | Windows HCS (`computecore.dll`) / QEMU WHPX fallback | `NetworkAdapters` omitted / `-net none` | `AF_HYPERV` (`HVSocket`) or `virtio-serial` (`agent-vault.mux`) |

---

## 6. Exact C-FFI Surface (`vault_core.h`)

Auto-generated by `cbindgen` in `crates/vault-core/include/vault_core.h`:

```c
#define MAX_AUDIT_LOG_BYTES ((10 * 1024) * 1024)
#define PORT_FS_9P 5000
#define PORT_PROXY 5001
#define PORT_CONTROL_PTY 5002
#define DEFAULT_MAX_MSIZE (512 * 1024)

typedef struct VaultSession VaultSession;

typedef void (*VaultEventCallback)(void *ctx, const char *event_json);
typedef void (*VaultPtyOutputCallback)(void *ctx, const uint8_t *bytes, uintptr_t len);

char *vault_audit_log_path(void);
char *vault_scan_workspace_manifest(const char *root_path);

struct VaultSession *vault_session_create(
    const char *root_path,
    VaultEventCallback event_cb,
    VaultPtyOutputCallback pty_cb,
    void *ctx
);

void vault_session_destroy(struct VaultSession *session);

bool vault_session_accept_vsock(
    struct VaultSession *session,
    uint32_t port,
    uint64_t conn_id,
    int32_t owned_fd
);

bool vault_session_pty_write(struct VaultSession *session, const uint8_t *bytes, uintptr_t len);
bool vault_session_pty_resize(struct VaultSession *session, uint16_t cols, uint16_t rows);

bool vault_session_set_command(
    struct VaultSession *session,
    const uint8_t *nul_separated_args,
    uintptr_t len
);

bool vault_session_resolve_jit(
    struct VaultSession *session,
    uint64_t request_id,
    bool allow_for_session
);

int32_t vault_session_run_mcp_stdio(struct VaultSession *session);
int32_t vault_session_run_stdio_exec(
    struct VaultSession *session,
    const char *command,
    bool raw_binary
);
char *vault_session_pinned_mcp_tools(struct VaultSession *session);

char *vault_ensure_host_ssh_pubkey(void);
char *vault_read_workspace_policy(const char *root_path);
bool vault_save_workspace_policy(const char *root_path, const char *update_json);
char *vault_build_ide_connectors(const char *root_path, const char *cli_bin_path);
char *vault_install_ide_connector(
    const char *target_kind,
    const char *root_path,
    const char *cli_bin_path
);

void vault_string_free(char *ptr);
```
