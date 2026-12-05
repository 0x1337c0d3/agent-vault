# Agent Vault — Architecture & Security Specification

## 1. Core Security Invariant

The Linux microVM guest boots with **zero network interfaces** (`VZVirtioNetworkDevice` / Firecracker `network-interfaces` / HCS `NetworkAdapters` omitted) and **zero stock host directory shares** (`VZVirtioFileSystemDevice` / HCS `Plan9` omitted).

Every filesystem operation, outbound HTTP/TLS request, and terminal byte crosses one of three explicit host-to-guest `AF_VSOCK` channels terminated in host memory by `vault-core`:

| `vsock` Port | Module | Protocol | Purpose |
| :--- | :--- | :--- | :--- |
| **`5000`** | `fs_9p.rs` | `9P2000.L` (`msize=512 KiB`) | Root-confined workspace filesystem (`/work`), transparent secret canary shadowing, private key locking, and `.git`/`.husky` host-RCE blocking |
| **`5001`** | `proxy.rs` | HTTP `CONNECT` + TLS MITM | Host-pinned DNS & SSRF gate, ephemeral leaf cert minting, header-scoped canary swapping, Just-in-Time (JIT) domain approval, exfiltration kill-switch, and ingress response redaction |
| **`5002`** | `control.rs` + `pty_filter.rs` | Framed binary mux | Session Root CA & command bootstrap, `openpty()` stdin/stdout streaming, `TIOCSWINSZ` live terminal resize, and ANSI/VT escape sanitization |

```text
┌──────────────────────────────────────────────────────────────────────────────────┐
│ HOST OS (macOS App Sandbox / Ghostty CLI / Linux KVM / Windows 11 HCS)           │
│                                                                                  │
│  ┌──────────────────────────┐    ┌────────────────────────────────────────────┐  │
│  │ SwiftUI + SwiftTerm      │    │ vault-core (Host Memory — Zeroize Backed)  │  │
│  │  • MAS App Sandbox       │◄──►│  • CanaryVault (HMAC-SHA256 + AhoCorasick) │  │
│  │  • Security Bookmarks    │FFI │  • EphemeralSessionCa (ECDSA P-256 in RAM) │  │
│  │  • Ghostty CLI / Tauri   │    │  • Fs9pServer     (vsock:5000) ───────────►│──┼──► Host Repo
│  └──────────────────────────┘    │  • ProxyEngine    (vsock:5001) ───────────►│──┼──► TLS Internet
│                                  │  • ControlHub+PTY (vsock:5002)             │  │
│                                  └───────▲──────────────▲──────────────▲──────┘  │
└──────────────────────────────────────────┼──────────────┼──────────────┼─────────┘
                                vsock:5000 │   vsock:5001 │   vsock:5002 │
                                (9P2000.L) │  (TLS Proxy) │ (CA + PTY)   │
┌──────────────────────────────────────────▼──────────────▼──────────────▼─────────┐
│ LINUX MICROVM GUEST (Zero NIC · No eth0 · Alpine Linux + vault-guestd PID 1)     │
│                                                                                  │
│  • Mounts /work via 9pnet_fd (trans=fd,version=9p2000.L,msize=524288,cache=none) │
│  • Installs session Root CA + rewrites git@github.com: SSH URLs to HTTPS         │
│  • Bridges 127.0.0.1:8080 ──► vsock:5001 (HTTP_PROXY / HTTPS_PROXY)              │
│  • Mounts persistent /opt/agent-tools ext4 volume & spawns shell/agent on PTY    │
└──────────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Repository Layout

```text
agent-vault/
├── Cargo.toml                        # Rust workspace (vault-core, vault-vmm, vault-guestd)
├── README.md                         # Quickstart, usage, and developer guide
├── docs/
│   └── architecture.md               # Canonical architecture & security specification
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
│   │       ├── fs_9p.rs              # 9P2000.L server (vsock:5000), secret shadowing/locking, .git RCE shield
│   │       ├── proxy.rs              # 4-state TLS MITM proxy (vsock:5001), DNS/SSRF gate, swap, JIT, redactor
│   │       ├── control.rs            # Ephemeral ECDSA P-256 Root CA & vsock:5002 bootstrap/PTY mux
│   │       ├── pty_filter.rs         # Stateful ANSI/OSC/DCS/CSI escape sequence sanitizer
│   │       ├── audit.rs              # Size-capped rotating JSONL security audit log writer
│   │       └── events.rs             # Sanitized audit & telemetry events (never contains raw secrets)
│   ├── vault-guestd/                 # Static musl guest PID 1 / bridge daemon (aarch64 & x86_64)
│   │   └── src/main.rs               # CA trust, /etc/gitconfig rewrite, 9pnet_fd mount, :8080 forwarder, openpty()
│   └── vault-vmm/                    # Cross-platform VMM drivers for Linux & Windows
│       └── src/
│           ├── lib.rs                # Hypervisor backend detection & loopback dev harness
│           ├── linux_kvm.rs          # Zero-NIC Firecracker (/dev/kvm) + Unix socket vsock mux
│           └── windows_whpx.rs       # Zero-NIC Windows 11 HCS (HVSocket) & QEMU WHPX fallback
├── guest/
│   ├── build-rootfs.sh               # Zero-Docker guest kernel + initramfs builder (rust-lld + Python)
│   ├── assemble_rootfs.py            # Alpine Linux APK assembler (nodejs, npm, python3, py3-pip, git, ripgrep)
│   └── rootfs.manifest
├── macos/
│   ├── project.yml                   # XcodeGen spec
│   ├── AgentVault/                   # Sandboxed macOS SwiftUI App Store target (Virtualization.framework)
│   │   ├── AgentVault.entitlements   # App Sandbox + Virtualization + Security-Scoped Bookmarks
│   │   ├── App/                      # VaultSessionStore, AgentVaultApp, VaultTheme
│   │   ├── Bridge/                   # VaultCoreBridge, VsockConnectionTable, VaultModels
│   │   ├── VM/                       # SandboxVMController, SparseDiskManager
│   │   └── UI/                       # DropChamberView, WorkspaceWindowView, TerminalSurfaceView, JitApprovalBanner
│   └── AgentVaultCLI/                # Standalone `agent-vault` Swift CLI for Ghostty & macOS terminals
│       ├── main.swift
│       └── AgentVaultCLI.entitlements
├── tauri/                            # Cross-platform Tauri v2 desktop app (Linux KVM & Windows 11 HCS)
│   ├── src-tauri/                    # Native Rust bridge to vault-core + vault-vmm
│   └── ui/                           # TypeScript + Vite frontend
└── scripts/
    ├── build-rust.sh                 # Builds libvault_core.a + generates include/vault_core.h
    ├── build-app.sh                  # Generates Xcode project & builds AgentVault.app
    ├── build-cli.sh                  # Builds & codesigns standalone `agent-vault` CLI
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
   | Unknown `*_KEY`, `*_TOKEN`, `*_SECRET`, etc. | **Empty (pauses for JIT user approval)** | `HeaderOnly` |

   - **LLM Self-Exfiltration Prevention (`InjectScope::HeaderOnly`):** Because coding agents talk to `api.anthropic.com` / `api.openai.com` / `generativelanguage.googleapis.com` using an API key *and* send workspace context in the JSON request body, `HeaderOnly` swaps canaries strictly inside approved authentication headers (`Authorization`, `Proxy-Authorization`, `x-api-key`, `api-key`, `x-auth-token`, `x-github-token`, `x-goog-api-key`, `Cookie`)—never inside an HTTP request body. If a prompt-injected agent reads `.env` and pastes `ANTHROPIC_API_KEY` into its prompt or tool output, the proxy blocks or leaves the canary unswapped.

3. **Single-Pass `LeftmostLongest` Aho-Corasick Automata:**
   - Both `egress_matcher` and `ingress_matcher` compile with `MatchKind::LeftmostLongest` in $O(n)$ time with zero regex backtracking, ensuring overlapping or prefix-shared secrets never partially match.
   - `egress_matcher` indexes every canary in `Raw`, `UrlEncoded`, and `Base64` (standard + URL-safe) forms.
   - `ingress_matcher` indexes every `real_value` in `Raw`, `JsonEscaped`, and `UrlEncoded` forms, paired with `IngressStreamRedactor` (which holds back `max_pattern_len - 1` trailing bytes across TCP chunks so a secret split across packet boundaries cannot leak into guest RAM).

---

### 3.2 Filtered `9P2000.L` Filesystem Server (`vsock:5000` — `fs_9p.rs`)

`Fs9pServer` implements the Linux `9P2000.L` wire protocol directly in host Rust, translating platform `errno` values explicitly to Linux constants (`LINUX_EACCES = 13`, `LINUX_ELOOP = 40`, etc.).

1. **Root-FD Confinement & Symlink Escape Protection:**
   - On Unix hosts, the workspace root is opened once at session creation (`O_RDONLY | O_DIRECTORY | O_CLOEXEC`), and every path component is resolved step-by-step via `openat(..., O_NOFOLLOW)` and `fstatat(..., AT_SYMLINK_NOFOLLOW)`, eliminating TOCTOU path swap races.
   - `Twalk` clamps `..` at the workspace root; `Tlopen` refuses symlink traversal with `LINUX_ELOOP`; `Tsymlink` runs `validate_confined_symlink_target` to reject absolute targets and relative `..` chains that would escape `/work`; `Tlink` blocks hardlinking protected or shadowed files under alternate filenames.

2. **Three-Tier Secret File Protection:**
   - **Canary-Shadowed on Read, `EACCES` on Write:** `.env`, `.env.*` (non-template), `.npmrc`, `.pypirc`, `.netrc`, and `_netrc` (at root and nested subdirectories) return synthetic length-identical canary buffers on `O_RDONLY` and reject writes, truncations, renames, hardlinks, and unlinks with `LINUX_EACCES`.
   - **Unconditionally Vault-Locked (`EACCES` on Read & Write):** Private keys and credential stores—`*.key`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `*.kdbx`, `*.tfstate*`, SSH private keys (`id_rsa`, `id_ed25519`, `id_ecdsa`, etc.), `master.key`, `*service-account*.json`, `.aws/credentials`, `.kube/config`, `.docker/config.json`, and any path matching per-repo `.agentvault` wildcard rules—never enter guest memory.
   - **Content-Inspected `*.pem` Files:** On `open()`, `fs_9p.rs` inspects `*.pem` files: any file containing `PRIVATE KEY` / `OPENSSH PRIVATE KEY` / `PGP PRIVATE KEY` / `SECRET KEY` blocks (or oversized/binary blobs) fails closed with `LINUX_EACCES` on read, while public-only CA certificate bundles (`BEGIN CERTIFICATE`) remain readable (and write-protected).

3. **`.git` & `.husky` Host-RCE Shield:**
   - Blocks all write-intent opens, creates, `setattr` mutations, renames, unlinks, hardlinks, and symlinks targeting:
     - `.git/hooks` & `.git/hooks/**`
     - `.git/config` & `.git/config*` (`.git/config.worktree`, `.git/config.lock`)
     - `.git/info` & `.git/info/**` (prevents `.git/info/attributes` clean/smudge filter-driver RCE)
     - `.git/modules` & `.git/modules/**`
     - `.husky` & `.husky/**`
   - Normal in-sandbox Git operations (`git status`, `git diff`, `git add`, `git commit`) continue to work seamlessly because `.git/index*`, `.git/objects/**`, `COMMIT_EDITMSG`, and `.git/refs/**` remain writable.

---

### 3.3 Four-State TLS-Terminating Canary-Swap Proxy (`vsock:5001` — `proxy.rs`)

Every guest TCP connection to `127.0.0.1:8080` is forwarded by `vault-guestd` over `vsock:5001` into `ProxyEngine`:

```text
[1. CONNECT & DNS Pin] ──► [2. Ephemeral TLS MITM] ──► [3. Egress Swap / JIT / Kill] ──► [4. Ingress Redact]
```

1. **State 1 — `CONNECT` Gate, SSRF Denylist & Host DNS Pinning:**
   - Parses `CONNECT host:port HTTP/1.1`; rejects raw IP literals and non-443 ports with `403 Forbidden`.
   - Fast-rejects known background telemetry sinks (`statsig.anthropic.com`, `*.statsig.com`, `sentry.io`, `*.sentry.io`, `*.datadoghq.com`, `api.segment.io`) at `CONNECT` before DNS resolution or TLS key generation so background SDK telemetry never triggers JIT prompts or startup stalls.
   - Resolves `host` **once** on the host OS and checks every returned `IpAddr` against `is_forbidden_ip`, rejecting loopback (`127.0.0.0/8`, `::1`), RFC1918 private networks (`10/8`, `172.16/12`, `192.168/16`), link-local & cloud metadata (`169.254.0.0/16`, `fe80::/10`), Carrier-Grade NAT / Tailscale (`100.64.0.0/10`), unique-local (`fc00::/7`), multicast, unspecified, and IPv4-mapped IPv6 addresses.
   - Verifies `host` against the session egress allowlist (unless unknown secrets exist that may request JIT domain binding in State 3) and **pins the vetted `SocketAddr` list** so State 3 never resolves DNS a second time (defeating DNS rebinding).

   **Default Zero-Config Session Egress Allowlist (`default_egress_allowlist()`):**

   | Ecosystem | Exact Allowlisted Hostnames (TCP `443`) |
   | :--- | :--- |
   | **Anthropic / Claude Code** | `api.anthropic.com`, `claude.ai`, `console.anthropic.com`, `platform.claude.com` |
   | **OpenAI / Codex CLI** | `api.openai.com`, `auth.openai.com`, `platform.openai.com`, `chatgpt.com`, `ab.chatgpt.com`, `codex-cloud-backend.chatgpt.com`, `codex-portals.api.openai.com` |
   | **Google Antigravity (`agy`) — Installer & Updates** | `antigravity.google`, `www.antigravity.google`, `antigravity.google.com`, `antigravity-cli-auto-updater-974169037036.us-central1.run.app`, `edgedl.me.gvt1.com`, `storage.googleapis.com` |
   | **Google Antigravity (`agy`) — OAuth & ADC** | `accounts.google.com`, `oauth2.googleapis.com`, `www.googleapis.com`, `lh3.googleusercontent.com`, `sts.googleapis.com`, `iamcredentials.googleapis.com` |
   | **Google Antigravity (`agy`) — Gemini & Enterprise Inference** | `generativelanguage.googleapis.com`, `aicode.googleapis.com`, `businessaicode.googleapis.com`, `businessaicode.us.rep.googleapis.com`, `businessaicode.eu.rep.googleapis.com`, `cloudcode-pa.googleapis.com`, `daily-cloudcode-pa.googleapis.com`, `autopush-cloudcode-pa.googleapis.com`, `staging-cloudcode-pa.googleapis.com`, `cloudaicompanion.googleapis.com`, `cloudresourcemanager.googleapis.com`, `serviceusage.googleapis.com`, `aiplatform.googleapis.com`, `aiplatform.us.rep.googleapis.com`, `aiplatform.eu.rep.googleapis.com`, `discoveryengine.googleapis.com`, `us-discoveryengine.googleapis.com`, `eu-discoveryengine.googleapis.com` |
   | **OpenCode (`opencode`) & Routers** | `opencode.ai`, `api.opencode.ai`, `app.opencode.ai`, `models.opencode.ai`, `models.dev`, `openrouter.ai` |
   | **Git & Code Hosting** | `github.com`, `api.github.com`, `codeload.github.com`, `objects.githubusercontent.com`, `raw.githubusercontent.com`, `uploads.github.com`, `gitlab.com` |
   | **Package Registries** | `registry.npmjs.org`, `npmjs.org`, `pypi.org`, `files.pythonhosted.org`, `crates.io`, `static.crates.io`, `index.crates.io`, `dl-cdn.alpinelinux.org` |

   At session creation, `ProxyEngine` merges `default_egress_allowlist()` with any domains pre-authorized by `CanaryVault` secret prefixes (Section 3.1), and dynamically appends hosts approved for the session via `approve_host_for_session()`. Note that allowlisting a host permits clean HTTPS egress to that host—it **never** authorizes sending another provider's canary or sending any canary inside an HTTP request body.

2. **State 2 — Ephemeral Leaf Certificate Minting:**
   - Mints (and caches in memory per hostname) a short-lived ECDSA P-256 leaf certificate via `rcgen` signed by `EphemeralSessionCa`, negotiating `ALPN = ["http/1.1"]` over `tokio-rustls` (`ring` crypto provider). CA private keys live strictly in `Zeroizing` RAM.

3. **State 3 — Egress Scan, Header-Scoped Swap, JIT Broker & Exfiltration Kill-Switch:**
   - Upstream TCP+TLS connections to the pinned `SocketAddr`s are opened **lazily**—only after the guest's HTTP/1.1 request passes inspection:
     - **Clean request to allowlisted host:** Forwarded unmodified.
     - **Authorized `Encoding::Raw` canary in auth header (`Authorization`, `x-api-key`, etc., including `Authorization: Basic <base64>` credential pairs):** Swaps `canary -> real_value` in host memory and **strips `Accept-Encoding`** on outbound requests carrying swapped secrets so upstream responses arrive uncompressed for reliable State 4 redaction.
     - **Unknown secret in auth header (`allowed_hosts` empty):** Pauses the connection in `JitApprovalBroker` (coalescing concurrent requests for the same `(secret, host)` pair) and emits `VaultEvent::JitApprovalRequested` to the host UI (`[ Allow for Session ]` / `[ Block ]`, 30s timeout).
     - **Exfiltration Kill-Switch:** Any canary appearing in an HTTP body under `HeaderOnly`, any `UrlEncoded` or `Base64`-encoded canary outside `Authorization: Basic`, or any canary sent to an unapproved host (e.g., `STRIPE_SECRET_KEY` sent to `api.anthropic.com`) is aborted **before touching the upstream socket** with `403 Forbidden` and `VaultEvent::ExfiltrationBlocked`.

4. **State 4 — Streaming Ingress Response Redaction:**
   - Upstream HTTP response headers and bodies (both `Content-Length` and `Transfer-Encoding: chunked`) pass through `IngressStreamRedactor`, replacing any echoed `real_value` (`Raw`, `JsonEscaped`, or `UrlEncoded`) back with its session `canary` before bytes cross `vsock` into guest RAM.

---

### 3.4 Control Channel, Guest Daemon & Terminal Escape Sanitizer (`vsock:5002`)

`control.rs` and `vault-guestd` speak a compact 5-byte framed binary protocol (`[type: u8][len: u32 BE][payload]`, capped at 1 MiB):
- `0x01 HostBootstrap`: Delivers the ephemeral session Root CA PEM (and optional NUL-delimited `#AV_CMD\0...` command configured via `vault_session_set_command`).
- `0x02 GuestReady`: Sent by `vault-guestd` once CA trust, `/etc/gitconfig`, `:8080` proxy forwarder, `/work` `9p` mount, and `openpty()` are active.
- `0x10 PtyStdin` / `0x11 PtyStdout` / `0x12 PtyResize` (`cols: u16, rows: u16` -> `ioctl(TIOCSWINSZ)`) / `0x13 PtyExit` (`exit_code: i32`).

---

## 4. Five Systems & Platform Hardening Invariants

1. **`dup(fd)` + `O_NONBLOCK` Before Tokio `kqueue` Registration (macOS `Virtualization.framework`):**
   - `VZVirtioSocketConnection.fileDescriptor` is owned by the Objective-C connection object and arrives in **blocking** mode.
   - Swift retains `VZVirtioSocketConnection` in `VsockConnectionTable` until Rust emits `VaultEvent::VsockClosed { port, conn_id }`, passing a `dup()`'d descriptor into `vault_session_accept_vsock`.
   - Rust immediately sets `O_NONBLOCK` and `FD_CLOEXEC` via `fcntl` before registering the descriptor with `tokio::io::unix::AsyncFd`, preventing blocking reads/writes from stalling Tokio worker threads on macOS `kqueue`.

2. **Universal Guest CA Trust & Git-over-HTTPS Rewrite (`vault-guestd`):**
   - Upon receiving `HostBootstrap`, `vault-guestd` writes `/etc/ssl/certs/agent-vault-ca.pem`, appends it to `/etc/ssl/certs/ca-certificates.crt`, and exports `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `HTTP_PROXY`, and `HTTPS_PROXY=http://127.0.0.1:8080`.
   - Because the guest has no NIC (and no port 22 SSH), `vault-guestd` writes `/etc/gitconfig` rewriting `git@github.com:` and `ssh://git@github.com/` to `https://github.com/` so `git clone/fetch/push` seamlessly traverses `vsock:5001` with `GITHUB_TOKEN` canary swapping.

3. **`9pnet_fd` Cache Strategy & Monotonic `QID.version` Tracking:**
   - `vault-guestd` mounts `/work` with `trans=fd,version=9p2000.L,msize=524288,cache=none` for strict read/write consistency.
   - `fs_9p.rs` tracks per-inode `(mtime, size)` tuples on shadowed secret files to bump `QID.version` monotonically, ensuring future `cache=mmap` / `cache=loose` modes never serve stale cached secret bytes.

4. **Mac App Store Sandbox Compliance & Persistent User Tool Volume:**
   - `AgentVault.app` runs inside the macOS App Sandbox (`com.apple.security.app-sandbox`, `com.apple.security.virtualization`, `com.apple.security.network.client`, `com.apple.security.files.user-selected.read-write`, `com.apple.security.files.bookmarks.app-scope`), persisting workspace folder access via security-scoped bookmarks.
   - `.app/Contents/Resources/` ships only a clean, auditable Alpine Linux kernel + initramfs (`nodejs`, `npm`, `python3`, `py3-pip`, `git`, `ripgrep`, `ca-certificates`)—never bundling proprietary third-party agent CLIs.
   - A per-user 4 GiB sparse `ext4` volume (`~/Library/Application Support/AgentVault/agent-tools.img`) attaches as a secondary virtio block device at `/opt/agent-tools` (`NPM_CONFIG_PREFIX=/opt/agent-tools`, `$PATH` prefixed with `/opt/agent-tools/bin`).
   - `assemble_rootfs.py` installs auto-bootstrapping shims in `/usr/local/bin` (`claude`, `agy` / `antigravity`, `codex`, `opencode`) paired with explicit installer/updater scripts (`install-claude-code`, `install-antigravity`, `install-codex`, `install-opencode`) that populate `/opt/agent-tools/bin` on first run through the allowlisted `vsock:5001` proxy.
   - On boot, `vault-guestd` symlinks `/root/.claude`, `/root/.claude.json`, `/root/.gemini`, `/root/.codex`, `/root/.config/opencode`, and `/root/.local/share/opencode` onto `/opt/agent-tools/root-state` so OAuth logins and CLI preferences survive across ephemeral microVM sessions.

5. **Host-Side PTY Escape Sequence Sanitizer (`pty_filter.rs`):**
   - Every `PtyStdout` frame from the guest passes through `PtyEscapeFilter` before reaching `SwiftTerm`, Ghostty, or Tauri's terminal view.
   - Strips **OSC 52** (clipboard read/write exfiltration), unapproved OSC codes (allowing only sanitized window title `0/1/2`, working-dir `7`, and hyperlink `8`), **DCS** (`ESC P`), **SOS** (`ESC X`), **PM** (`ESC ^`), **APC** (`ESC _`), legacy `ESC Z`, and terminal-echoing **CSI queries** (`n` DSR, `c` DA, `t` XTWINOPS, `q` XTVERSION, `$p` DECRQM) that could trick a host terminal into injecting synthetic response bytes onto guest stdin—while preserving UTF-8 box-drawing, truecolor SGR, alt-screen, and bracketed paste.

---

## 5. Cross-Platform Hypervisor Transport Matrix

`vault-core` is hypervisor-agnostic (`VaultSession::accept_stream<S: AsyncRead + AsyncWrite>`) and drives four host targets:

| Host Target | Hypervisor | Zero-NIC Enforcement | `vsock` Host Transport |
| :--- | :--- | :--- | :--- |
| **macOS App (`AgentVault.app`)** | `Virtualization.framework` | `config.networkDevices = []` | `VZVirtioSocketListener` -> `dup(fd)` -> `AsyncFd` |
| **macOS CLI (`agent-vault`)** | `Virtualization.framework` | `config.networkDevices = []` | `VZVirtioSocketListener` -> `dup(fd)` -> `AsyncFd` |
| **Linux Desktop (`tauri` + `vault-vmm`)** | Firecracker (`/dev/kvm`) | `"network-interfaces": []` | Unix domain sockets `<uds>_5000`, `<uds>_5001`, `<uds>_5002` |
| **Windows 11 Desktop (`tauri` + `vault-vmm`)** | Windows HCS (`computecore.dll`) / QEMU WHPX fallback | `NetworkAdapters` omitted / `-net none` | `AF_HYPERV` (`HVSocket` GUID `{port:08x}-facb-11e6-bd58-64006a7986d3`) or `virtio-serial` (`agent-vault.mux`) |

---

## 6. Exact C-FFI Surface (`vault_core.h`)

Auto-generated by `cbindgen` in `crates/vault-core/include/vault_core.h`:

```c
#define PORT_FS_9P 5000
#define PORT_PROXY 5001
#define PORT_CONTROL_PTY 5002
#define DEFAULT_MAX_MSIZE (512 * 1024)

typedef struct VaultSession VaultSession;

typedef void (*VaultEventCallback)(void *ctx, const char *event_json);
typedef void (*VaultPtyOutputCallback)(void *ctx, const uint8_t *bytes, uintptr_t len);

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

void vault_string_free(char *ptr);
```
