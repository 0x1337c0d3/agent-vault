# Debugging Guide (`vault-core` & Live MicroVM)

Agent Vault supports source-level debugging across **Rust (`vault-core`, `vault-guestd`)** and **Swift (`AgentVault.app`, `agent-vault` CLI)** in **Zed**, **Xcode**, and command-line **`lldb`**.

---

## 1. Two Ways to Debug

| Workflow | Binary / Target | Best For |
| :--- | :--- | :--- |
| **In-Process Test Harnesses** *(Recommended first)* | `cargo test -p vault-core` | Single-stepping `CanaryVault`, `Fs9pServer` (`9P2000.L`), `ProxyEngine` (4-state TLS MITM), `ControlMux`, and `PtyEscapeFilter` over in-memory `tokio::io::duplex` streams—**zero VM timeouts** while paused on breakpoints. |
| **Live MicroVM Debugging** | `target/cli/agent-vault-debug` or `AgentVault.app` (`Debug`) | Stepping across the Swift ↔ C FFI boundary (`vault_core.h`) while a real Linux `VZVirtualMachine` boots and sends live `vsock` frames on ports `5000`, `5001`, and `5002`. |

---

## 2. How Debug Builds & Entitlements Work (`build-cli.sh debug`)

On macOS with SIP enabled, binaries using `Virtualization.framework` must be explicitly signed with `com.apple.security.virtualization`—and macOS blocks LLDB (`task_for_pid`) from attaching unless **`com.apple.security.get-task-allow`** is also present in the entitlements plist.

`./scripts/build-cli.sh` keeps release and debug builds separate so your daily `agent-vault` binary stays optimized and hardened:

```bash
# Release (default) -> target/cli/agent-vault
# -O, stripped release libvault_core.a, hardened AgentVaultCLI.entitlements (no get-task-allow)
./scripts/build-cli.sh release

# Debug -> target/cli/agent-vault-debug (+ agent-vault-debug.dSYM)
# -Onone -g, unstripped debug libvault_core.a, Swift AST + Rust DWARF dSYM bundle,
# and AgentVaultCLI.debug.entitlements (virtualization + get-task-allow)
./scripts/build-cli.sh debug
```

Pass `--install` (`./scripts/build-cli.sh debug --install`) to symlink `~/.local/bin/agent-vault-debug` alongside `~/.local/bin/agent-vault`.

---

## 3. Debugging in Zed (`.zed/debug.json` + CodeLLDB)

`.zed/debug.json` ships five ready-to-run **CodeLLDB** configurations:

1. Open the repository root in Zed and click in the gutter of any `.rs` file to set breakpoints.
2. Press **`F4`** (or open the Command Palette → **`debugger: start`**) and select a preset:

| Preset | What It Runs |
| :--- | :--- |
| **`Debug E2E Stack (9P + Canary + MITM Proxy)`** | Runs `end_to_end_9p_env_read_swaps_on_approved_api_and_blocks_llm_body_exfil` in `crates/vault-core/src/lib.rs`—exercises `.env` canary minting, `9P2000.L` shadowed reads, TLS MITM header canary swapping, and `403` body-exfiltration blocking in a single process. |
| **`Debug Control & PTY Escape Filter (Port 5002)`** | Runs `blocking_socketpair_is_switched_to_nonblocking_and_streams_bootstrap_and_sanitized_pty`—exercises `O_NONBLOCK` FFI socket handoff, ephemeral CA bootstrap framing, and OSC 52 clipboard escape stripping. |
| **`Debug All vault-core Unit Tests (Single-Threaded)`** | Runs all `vault-core` tests with `--test-threads=1` so breakpoints never interleave across parallel test threads. |
| **`Debug Live MicroVM CLI (Non-Interactive Command)`** | Runs `./scripts/build-cli.sh debug`, boots the real Linux microVM, and executes `/bin/sh -c "ls -la /work && head -n 5 /work/README.md"` inside Zed's Debug Console (avoiding raw TTY mode on piped stdin). |
| **`Attach to Running agent-vault-debug (Ghostty)`** | Attaches CodeLLDB to an interactive `./target/cli/agent-vault-debug .` session running in Ghostty so you can type `cat .env`, `python3`, `curl`, or `agy` live in the VM and hit breakpoints in Zed. |

---

## 4. Debugging in Xcode (Swift ↔ Rust FFI Live)

`macos/project.yml` includes `crates/vault-core/src` as a reference-only `vault-core` group (`buildPhase: none`), surfacing all 8 Rust modules directly in Xcode's Project Navigator while Cargo compiles `debug/libvault_core.a` in the pre-build script phase:

1. Open the Xcode project:
   ```bash
   open macos/AgentVault.xcodeproj
   ```
2. Expand **`vault-core`** in Xcode's left sidebar (`lib.rs`, `canary.rs`, `fs_9p.rs`, `proxy.rs`, `control.rs`, `pty_filter.rs`, `audit.rs`, `events.rs`) and click line numbers in the gutter to place breakpoints alongside Swift breakpoints in `VaultCoreBridge.swift` or `SandboxVMController.swift`.
3. Select the **`AgentVault`** scheme (`My Mac`, `Debug`) and press **`⌘R`**. When you drop or open a workspace folder and launch the sandbox, Xcode's LLDB steps seamlessly from Swift across the C FFI straight into Rust with full local variable inspection.

*(Note: If you edit `macos/project.yml`, regenerate the project with `xcodegen generate --spec macos/project.yml --project macos`.)*

---

## 5. Command-Line `lldb` Quick Reference

### Debug a `vault-core` integration test directly
```bash
cargo test -p vault-core --lib --no-run
lldb target/debug/deps/vault_core-* -- end_to_end_9p_env_read --nocapture
```

### Debug the live MicroVM CLI
```bash
./scripts/build-cli.sh debug
lldb ./target/cli/agent-vault-debug -- . -- /bin/sh -c 'ls -la /work'
```

Useful `(lldb)` breakpoints:
```lldb
b canary.rs:206
b fs_9p.rs:219
b proxy.rs:395
b control.rs:214
b pty_filter.rs:42
b AgentVaultCLI.swift:950
run
```

---

## 6. Guided 6-Stop Breakpoint Tour of `vault-core`

To understand the entire Rust codebase end-to-end, follow these six stops in order:

1. **Session Init & Length-Preserving Canary Minting**
   - `vault_session_create` (`crates/vault-core/src/lib.rs`) → `CanaryVault::from_workspace_with_salt` (`crates/vault-core/src/canary.rs`)
   - **What to inspect:** `entries` (`SecretEntry` structs holding `env_key`, `canary`, `Zeroizing<String>` `real_value`, `inject_scope`, and `allowed_hosts`), plus the two `LeftmostLongest` Aho-Corasick automata (`egress_ac` over canaries and `ingress_ac` over real values).
2. **Swift-to-Rust Vsock FFI Handoff**
   - `vault_session_accept_vsock` (`crates/vault-core/src/lib.rs`)
   - **What to inspect:** How raw Unix file descriptors from `Virtualization.framework` have `O_NONBLOCK` enforced via `fcntl` before wrapping in `tokio::net::UnixStream` and routing by port (`5000` → 9P, `5001` → Proxy, `5002` → Control/PTY).
3. **Port `5002` Bootstrap & Stateful PTY Escape Sanitizer**
   - `ControlMux::handle_stream` (`crates/vault-core/src/control.rs`) & `PtyEscapeFilter::filter_chunk` (`crates/vault-core/src/pty_filter.rs`)
   - **What to inspect:** Frame `0x01 HostBootstrap` delivering the session's ephemeral ECDSA P-256 Root CA PEM + optional command to `vault-guestd`, and `State` transitions (`Ground` → `Esc` → `Osc` / `Csi` / `IgnoredString`) stripping OSC 52 clipboard reads/writes and terminal-echoing CSI queries.
4. **Port `5000` `9P2000.L` Capability-Confined Shadow Filesystem**
   - `Fs9pServer::handle_stream` (`crates/vault-core/src/fs_9p.rs`)
   - **What to inspect:** The 7-byte `[size:u32][opcode:u8][tag:u16]` 9P2000.L RPC loop (`Tversion`, `Tattach`, `Twalk`, `Tlopen`, `Tread`, `Twrite`). Watch `Tlopen` on `.env` populate `FidKind::ShadowedBytes` from `CanaryVault` in RAM (never serving raw disk secrets), `*.pem` content inspection blocking private keys, and `.git/hooks/**` / `.husky/**` mutations returning `LINUX_EACCES`.
5. **Port `5001` Four-State TLS MITM Proxy & Exfiltration Kill-Switch**
   - `ProxyEngine::handle_stream` (`crates/vault-core/src/proxy.rs`)
   - **What to inspect:**
     - **State 1 (`CONNECT`):** Raw-IP/non-443 rejection, telemetry sink fast-reject, single host-side DNS resolution (`resolve_and_vet_target` + `is_forbidden_ip`), and `pinned_addrs`.
     - **State 2 (Guest TLS):** On-the-fly leaf cert generation via `session_ca.server_config_for_host(&host)`.
     - **State 3 (Egress Scan & JIT):** `vault.scan_egress` checking headers vs. body, swapping `CNRY -> real_value` strictly inside approved auth headers (`HeaderOnly`), stripping `Accept-Encoding`, pausing unknown keys in `JitApprovalBroker`, or aborting exfiltration with `403 Forbidden` *before* opening the upstream TCP/TLS socket.
     - **State 4 (Ingress Redaction):** `IngressStreamRedactor` rewriting any upstream-echoed real secret back to its canary across TCP chunk boundaries.
6. **Guest Init Daemon (`vault-guestd`)**
   - `crates/vault-guestd/src/main.rs` (`cargo test -p vault-guestd`)
   - **What to inspect:** Ephemeral CA trust installation, `/etc/gitconfig` SSH-to-HTTPS rewriting through `127.0.0.1:8080`, `9pnet_fd` (`trans=fd`) workspace mounting at `/work`, and `/opt/agent-tools` persistent state symlinking.
