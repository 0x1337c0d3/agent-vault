import CoreFoundation
import Darwin
import Foundation
import Virtualization

// MARK: - Terminal Raw Mode Guard (Restores & Self-Heals Ghostty termios)

nonisolated(unsafe) private var gSavedTermios = termios()
nonisolated(unsafe) private var gHasSavedTermios = false

/// Ensures `t` has standard cooked-mode flags enabled so restoring on exit (or healing after
/// an abnormal signal) never leaves Ghostty with `ONLCR`/`ECHO`/`ICANON` disabled.
private func sanitizeCookedTermios(_ t: inout termios) {
    t.c_iflag |= tcflag_t(ICRNL | IXON)
    t.c_oflag |= tcflag_t(OPOST | ONLCR)
    t.c_lflag |= tcflag_t(ICANON | ECHO | ECHOE | ECHOK | ISIG | IEXTEN)
}

/// If an earlier process crashed while Ghostty was in raw mode (`ONLCR` or `OPOST` cleared),
/// heal the host TTY immediately before printing CLI output.
private func healCookedTerminalIfBroken() {
    let fd = isatty(STDIN_FILENO) != 0 ? STDIN_FILENO : (isatty(STDOUT_FILENO) != 0 ? STDOUT_FILENO : -1)
    guard fd >= 0 else { return }
    var current = termios()
    guard tcgetattr(fd, &current) == 0 else { return }
    let cookedMask = tcflag_t(OPOST | ONLCR)
    let localMask = tcflag_t(ICANON | ECHO | ISIG)
    if (current.c_oflag & cookedMask) != cookedMask || (current.c_lflag & localMask) != localMask {
        sanitizeCookedTermios(&current)
        tcsetattr(fd, TCSANOW, &current)
    }
}

private func restoreHostTerminal() {
    if gHasSavedTermios {
        var copy = gSavedTermios
        tcsetattr(STDIN_FILENO, TCSANOW, &copy)
        gHasSavedTermios = false
    }
}

private func fatalSignalRestoreTermios(_ sig: Int32) {
    if gHasSavedTermios {
        var copy = gSavedTermios
        tcsetattr(STDIN_FILENO, TCSANOW, &copy)
        gHasSavedTermios = false
    }
    signal(sig, SIG_DFL)
    raise(sig)
}

private func installFatalSignalGuards() {
    for sig in [SIGABRT, SIGSEGV, SIGBUS, SIGILL, SIGTRAP, SIGTERM, SIGHUP] {
        signal(sig, fatalSignalRestoreTermios)
    }
}

private func enterRawHostTerminal() {
    guard isatty(STDIN_FILENO) != 0 else { return }
    if tcgetattr(STDIN_FILENO, &gSavedTermios) == 0 {
        sanitizeCookedTermios(&gSavedTermios)
        gHasSavedTermios = true
        atexit(restoreHostTerminal)
        installFatalSignalGuards()
        var raw = gSavedTermios
        cfmakeraw(&raw)
        tcsetattr(STDIN_FILENO, TCSANOW, &raw)
    }
}

private func queryHostTerminalSize() -> (cols: UInt16, rows: UInt16) {
    var ws = winsize()
    if ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0, ws.ws_col > 0, ws.ws_row > 0 {
        return (ws.ws_col, ws.ws_row)
    }
    if ioctl(STDIN_FILENO, TIOCGWINSZ, &ws) == 0, ws.ws_col > 0, ws.ws_row > 0 {
        return (ws.ws_col, ws.ws_row)
    }
    return (120, 36)
}

// MARK: - CLI Argument Parsing

struct CLIOptions {
    var workspaceDir: URL
    var hasExplicitDir: Bool = false
    var quiet: Bool = false
    var verboseBoot: Bool = false
    var statusOnly: Bool = false
    var mcpMode: Bool = false
    var claudeHookMode: Bool = false
    var stdioExecMode: Bool = false
    var sshStdioMode: Bool = false
    var logsMode: Bool = false
    var logsFollow: Bool = false
    var logsJson: Bool = false
    var logsPathOnly: Bool = false
    var logsHereOnly: Bool = false
    var logsTailCount: Int = 50
    var commandArgs: [String] = []
}

private func printHelp() {
    let text = """
    \u{001B}[1;32mAgent Vault\u{001B}[0m — Zero-NIC microVM sandbox for Ghostty & macOS terminals

    \u{001B}[1mUSAGE:\u{001B}[0m
      agent-vault [options] [--] [command [args...]]
      agent-vault mcp [-C <dir>]
      agent-vault claude-hook [-C <dir>]
      agent-vault exec [--stdio] [-C <dir>] [--] <command> [args...]
      agent-vault ssh-stdio [-C <dir>]
      agent-vault status [-C <dir>]
      agent-vault logs [-f] [-n <lines>] [--here | -C <dir>] [--json] [--path]

    \u{001B}[1mEXAMPLES:\u{001B}[0m
      agent-vault                                 Boot interactive sandbox shell at /work ($PWD)
      agent-vault claude                          Run Claude Code inside /work (auto-installs on first run)
      agent-vault -C ~/dev/app claude             Mount ~/dev/app at /work and launch Claude Code
      agent-vault mcp -C ~/dev/app                Serve stdio MCP server backed by warm zero-NIC microVM
      agent-vault exec --stdio -- claude -p ...   Pipe raw stdin/stdout JSON-RPC (Zed ACP / Codex App Server)
      agent-vault ssh-stdio -C ~/dev/app          Zero-NIC SSH ProxyCommand for Cursor / VS Code / Zed Remote-SSH
      agent-vault status                          Inspect shadowed .env canaries & shields without booting
      agent-vault logs -f                         Live-tail sanitized security audit events in Ghostty

    \u{001B}[1mOPTIONS:\u{001B}[0m
      -C, --dir <path>      Repository directory to mount or filter logs by (default: $PWD)
      -q, --quiet           Suppress pre-boot and post-exit Vault status banners
      -v, --verbose-boot    Stream Linux kernel hvc0 boot logs to stderr
      -h, --help            Show this help message

    \u{001B}[1mLOGS OPTIONS:\u{001B}[0m
      -f, --follow          Stream new audit events in real time (Ctrl+C to stop)
      -n <count>            Number of recent events to show (default: 50)
      --here                Filter events to current working directory only
      --json                Output raw JSONL records (for piping into jq)
      --path                Print the audit.jsonl file path and exit
    """
    print(text)
}

private func parseCLIArguments() -> CLIOptions {
    let cwd = URL(fileURLWithPath: FileManager.default.currentDirectoryPath, isDirectory: true)
    var opts = CLIOptions(workspaceDir: cwd)

    let rawArgs = Array(CommandLine.arguments.dropFirst())
    if rawArgs.first == "claude-hook" {
        opts.claudeHookMode = true
        opts.quiet = true
        var idx = 1
        while idx < rawArgs.count {
            let arg = rawArgs[idx]
            switch arg {
            case "-h", "--help":
                printHelp()
                exit(0)
            case "-C", "--dir":
                guard idx + 1 < rawArgs.count else {
                    fputs("error: \(arg) requires a directory path\n", stderr)
                    exit(2)
                }
                let expanded = (rawArgs[idx + 1] as NSString).expandingTildeInPath
                opts.workspaceDir = URL(fileURLWithPath: expanded, isDirectory: true).standardizedFileURL
                opts.hasExplicitDir = true
                idx += 2
            default:
                idx += 1
            }
        }
        return opts
    }

    if rawArgs.first == "mcp" {
        opts.mcpMode = true
        opts.quiet = true
        var idx = 1
        while idx < rawArgs.count {
            let arg = rawArgs[idx]
            switch arg {
            case "-h", "--help":
                printHelp()
                exit(0)
            case "-v", "--verbose-boot":
                opts.verboseBoot = true
                idx += 1
            case "-C", "--dir":
                guard idx + 1 < rawArgs.count else {
                    fputs("error: \(arg) requires a directory path\n", stderr)
                    exit(2)
                }
                let expanded = (rawArgs[idx + 1] as NSString).expandingTildeInPath
                opts.workspaceDir = URL(fileURLWithPath: expanded, isDirectory: true).standardizedFileURL
                opts.hasExplicitDir = true
                idx += 2
            default:
                fputs("error: unknown `agent-vault mcp` flag: \(arg)\n", stderr)
                exit(2)
            }
        }
        return opts
    }

    if rawArgs.first == "ssh-stdio" {
        opts.sshStdioMode = true
        opts.quiet = true
        var idx = 1
        while idx < rawArgs.count {
            let arg = rawArgs[idx]
            switch arg {
            case "-h", "--help":
                printHelp()
                exit(0)
            case "-v", "--verbose-boot":
                opts.verboseBoot = true
                idx += 1
            case "-C", "--dir":
                guard idx + 1 < rawArgs.count else {
                    fputs("error: \(arg) requires a directory path\n", stderr)
                    exit(2)
                }
                let expanded = (rawArgs[idx + 1] as NSString).expandingTildeInPath
                opts.workspaceDir = URL(fileURLWithPath: expanded, isDirectory: true).standardizedFileURL
                opts.hasExplicitDir = true
                idx += 2
            default:
                fputs("error: unknown `agent-vault ssh-stdio` flag: \(arg)\n", stderr)
                exit(2)
            }
        }
        return opts
    }

    if rawArgs.first == "exec" {
        opts.stdioExecMode = true
        opts.quiet = true
        var idx = 1
        while idx < rawArgs.count {
            let arg = rawArgs[idx]
            if arg == "--" {
                opts.commandArgs.append(contentsOf: rawArgs[(idx + 1)...])
                break
            } else if arg == "-h" || arg == "--help" {
                printHelp()
                exit(0)
            } else if arg == "--stdio" || arg == "-q" || arg == "--quiet" {
                idx += 1
            } else if arg == "-v" || arg == "--verbose-boot" {
                opts.verboseBoot = true
                idx += 1
            } else if arg == "-C" || arg == "--dir" {
                guard idx + 1 < rawArgs.count else {
                    fputs("error: \(arg) requires a directory path\n", stderr)
                    exit(2)
                }
                let expanded = (rawArgs[idx + 1] as NSString).expandingTildeInPath
                opts.workspaceDir = URL(fileURLWithPath: expanded, isDirectory: true).standardizedFileURL
                opts.hasExplicitDir = true
                idx += 2
            } else {
                opts.commandArgs.append(contentsOf: rawArgs[idx...])
                break
            }
        }
        if opts.commandArgs.isEmpty {
            fputs("error: `agent-vault exec` requires a command to run inside /work\n", stderr)
            exit(2)
        }
        return opts
    }

    if rawArgs.first == "logs" {
        opts.logsMode = true
        var idx = 1
        while idx < rawArgs.count {
            let arg = rawArgs[idx]
            switch arg {
            case "-h", "--help":
                printHelp()
                exit(0)
            case "-f", "--follow":
                opts.logsFollow = true
                idx += 1
            case "--json":
                opts.logsJson = true
                idx += 1
            case "--path":
                opts.logsPathOnly = true
                idx += 1
            case "--here":
                opts.logsHereOnly = true
                idx += 1
            case "-n":
                guard idx + 1 < rawArgs.count, let count = Int(rawArgs[idx + 1]), count >= 0 else {
                    fputs("error: -n requires a non-negative integer\n", stderr)
                    exit(2)
                }
                opts.logsTailCount = count
                idx += 2
            case "-C", "--dir":
                guard idx + 1 < rawArgs.count else {
                    fputs("error: \(arg) requires a directory path\n", stderr)
                    exit(2)
                }
                let expanded = (rawArgs[idx + 1] as NSString).expandingTildeInPath
                opts.workspaceDir = URL(fileURLWithPath: expanded, isDirectory: true).standardizedFileURL
                opts.hasExplicitDir = true
                idx += 2
            default:
                fputs("error: unknown `agent-vault logs` flag: \(arg)\n", stderr)
                exit(2)
            }
        }
        return opts
    }

    var idx = 0
    while idx < rawArgs.count {
        let arg = rawArgs[idx]
        if arg == "--" {
            opts.commandArgs.append(contentsOf: rawArgs[(idx + 1)...])
            break
        } else if arg == "-h" || arg == "--help" {
            printHelp()
            exit(0)
        } else if arg == "-q" || arg == "--quiet" {
            opts.quiet = true
            idx += 1
        } else if arg == "-v" || arg == "--verbose-boot" {
            opts.verboseBoot = true
            idx += 1
        } else if arg == "-C" || arg == "--dir" {
            guard idx + 1 < rawArgs.count else {
                fputs("error: \(arg) requires a directory path\n", stderr)
                exit(2)
            }
            let expanded = (rawArgs[idx + 1] as NSString).expandingTildeInPath
            opts.workspaceDir = URL(fileURLWithPath: expanded, isDirectory: true).standardizedFileURL
            opts.hasExplicitDir = true
            idx += 2
        } else if arg == "status" && opts.commandArgs.isEmpty && idx == 0 {
            opts.statusOnly = true
            idx += 1
        } else {
            // Everything from the first positional command token onward runs inside the guest!
            opts.commandArgs.append(contentsOf: rawArgs[idx...])
            break
        }
    }
    return opts
}

// MARK: - Manifest JSON Models (Lightweight CLI Copy)

private struct CLIManifest: Decodable {
    let root_path: String
    let env_files_detected: [String]
    let secrets: [CLISecret]
    let blocked_secret_files: [String]?
    let protected_git_paths: [String]
}

private struct CLISecret: Decodable {
    let env_key: String
    let source_file: String
    let masked_canary: String
    let allowed_hosts: [String]
    let requires_jit_approval: Bool
}

private func scanManifest(at dir: URL) -> CLIManifest? {
    return dir.path.withCString { cPath in
        guard let ptr = vault_scan_workspace_manifest(cPath) else { return nil }
        defer { vault_string_free(ptr) }
        let json = String(cString: ptr)
        guard let data = json.data(using: .utf8) else { return nil }
        return try? JSONDecoder().decode(CLIManifest.self, from: data)
    }
}

private func queryAuditLogPath() -> String? {
    guard let ptr = vault_audit_log_path() else { return nil }
    defer { vault_string_free(ptr) }
    return String(cString: ptr)
}

private func formatAuditLinePretty(_ line: String, filterWorkspace: String?) -> String? {
    guard let data = line.data(using: .utf8),
          let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
          let ev = root["event"] as? [String: Any],
          let type = ev["type"] as? String
    else {
        return nil
    }

    let workspace = (root["workspace"] as? String) ?? ""
    if let filterWorkspace, workspace != filterWorkspace {
        return nil
    }

    let repoName = URL(fileURLWithPath: workspace).lastPathComponent
    let iso = (root["iso_utc"] as? String) ?? ""
    // Extract compact `HH:MM:SS.mmm` from `YYYY-MM-DDTHH:MM:SS.mmmZ`
    let shortTime: String = {
        if let tIdx = iso.firstIndex(of: "T") {
            let rest = iso[iso.index(after: tIdx)...]
            return String(rest.trimmingCharacters(in: CharacterSet(charactersIn: "Z")))
        }
        return iso
    }()

    let badge: String
    let detail: String

    switch type {
    case "session_started":
        let count = (ev["secret_count"] as? NSNumber)?.intValue ?? 0
        badge = "\u{001B}[38;2;52;211;153m● START \u{001B}[0m"
        detail = "Vault armed (\(count) canaries shadowed)"
    case "guest_ready":
        badge = "\u{001B}[38;2;52;211;153m● READY \u{001B}[0m"
        detail = "Guest microVM connected over vsock"
    case "guest_exited":
        let code = (ev["exit_code"] as? NSNumber)?.intValue ?? 0
        badge = "\u{001B}[90m● EXIT  \u{001B}[0m"
        detail = "Guest command exited (code \(code))"
    case "session_closed":
        badge = "\u{001B}[90m● CLOSE \u{001B}[0m"
        detail = "Session closed · RAM secrets zeroized"
    case "secret_swapped":
        let key = (ev["env_key"] as? String) ?? "?"
        let host = (ev["target_host"] as? String) ?? "?"
        let loc = (ev["location"] as? String) ?? "header"
        badge = "\u{001B}[36m⇄ SWAP  \u{001B}[0m"
        detail = "\u{001B}[1m\(key)\u{001B}[0m → \(host) (\(loc))"
    case "proxy_connect_allowed":
        let host = (ev["host"] as? String) ?? "?"
        let port = (ev["port"] as? NSNumber)?.intValue ?? 443
        badge = "\u{001B}[32m✓ ALLOW \u{001B}[0m"
        detail = "CONNECT \(host):\(port)"
    case "proxy_connect_denied":
        let host = (ev["host"] as? String) ?? "?"
        let port = (ev["port"] as? NSNumber)?.intValue ?? 443
        let reason = (ev["reason"] as? String) ?? "denied"
        badge = "\u{001B}[33m✕ DENY  \u{001B}[0m"
        detail = "CONNECT \(host):\(port) (\(reason))"
    case "jit_approval_requested":
        let key = (ev["env_key"] as? String) ?? "?"
        let host = (ev["target_host"] as? String) ?? "?"
        badge = "\u{001B}[33m? JIT   \u{001B}[0m"
        detail = "Prompted user: \(key) → \(host)"
    case "jit_approval_resolved":
        let key = (ev["env_key"] as? String) ?? "?"
        let host = (ev["target_host"] as? String) ?? "?"
        let allowed = (ev["allowed"] as? Bool) ?? false
        badge = allowed ? "\u{001B}[32m✓ JIT   \u{001B}[0m" : "\u{001B}[31m✕ JIT   \u{001B}[0m"
        detail = "\(allowed ? "Approved" : "Blocked") \(key) → \(host)"
    case "exfiltration_blocked":
        let key = (ev["env_key"] as? String) ?? "?"
        let host = (ev["target_host"] as? String) ?? "?"
        let enc = (ev["encoding"] as? String) ?? "raw"
        let reason = (ev["reason"] as? String) ?? "blocked"
        badge = "\u{001B}[1;31m▲ EXFIL \u{001B}[0m"
        detail = "\u{001B}[1;31m\(key) (\(enc)) → \(host) [\(reason)]\u{001B}[0m"
    case "git_write_blocked":
        let path = (ev["relative_path"] as? String) ?? ".git"
        let op = (ev["operation"] as? String) ?? "write"
        badge = "\u{001B}[1;31m▲ RCE   \u{001B}[0m"
        detail = "Blocked \(op) on protected \(path)"
    case "secret_file_access_blocked":
        let path = (ev["relative_path"] as? String) ?? "secret"
        let op = (ev["operation"] as? String) ?? "read"
        badge = "\u{001B}[1;31m▲ LOCK  \u{001B}[0m"
        detail = "Blocked \(op) on vault-sealed \(path)"
    case "escape_sequences_filtered":
        let count = (ev["count"] as? NSNumber)?.uint64Value ?? 1
        badge = "\u{001B}[33m✕ PTY   \u{001B}[0m"
        detail = "Stripped \(count) terminal escape probe/OSC52 sequence(s)"
    case "mcp_tools_pinned":
        let srv = (ev["server"] as? String) ?? "mcp"
        let count = (ev["tool_count"] as? NSNumber)?.intValue ?? 0
        badge = "\u{001B}[38;2;52;211;153m● MCP   \u{001B}[0m"
        detail = "Pinned \(count) SHA-256 tool schema(s) for \(srv)"
    case "mcp_rug_pull_blocked":
        let srv = (ev["server"] as? String) ?? "mcp"
        let tool = (ev["tool_name"] as? String) ?? "?"
        let reason = (ev["reason"] as? String) ?? "mutated"
        badge = "\u{001B}[1;31m▲ MCP   \u{001B}[0m"
        detail = "\u{001B}[1;31mBlocked rug-pull on \(srv).\(tool) [\(reason)]\u{001B}[0m"
    case "mcp_tool_jit_requested":
        let srv = (ev["server"] as? String) ?? "mcp"
        let tool = (ev["tool_name"] as? String) ?? "?"
        badge = "\u{001B}[33m? MCP   \u{001B}[0m"
        detail = "Prompted user: \(srv).\(tool)"
    case "mcp_tool_jit_resolved":
        let srv = (ev["server"] as? String) ?? "mcp"
        let tool = (ev["tool_name"] as? String) ?? "?"
        let allowed = (ev["allowed"] as? Bool) ?? false
        badge = allowed ? "\u{001B}[32m✓ MCP   \u{001B}[0m" : "\u{001B}[31m✕ MCP   \u{001B}[0m"
        detail = "\(allowed ? "Approved" : "Blocked") \(srv).\(tool)"
    case "mcp_tool_call_audited":
        let srv = (ev["server"] as? String) ?? "mcp"
        let tool = (ev["tool_name"] as? String) ?? "?"
        let dir = (ev["direction"] as? String) ?? "mcp"
        let allowed = (ev["allowed"] as? Bool) ?? false
        badge = allowed ? "\u{001B}[36m⇄ MCP   \u{001B}[0m" : "\u{001B}[31m✕ MCP   \u{001B}[0m"
        detail = "\(srv).\(tool) (\(dir))"
    default:
        badge = "\u{001B}[90m· EVENT \u{001B}[0m"
        detail = type
    }

    return "\u{001B}[90m\(shortTime)\u{001B}[0m  \(badge) \u{001B}[90m[\(repoName)]\u{001B}[0m \(detail)"
}

private func emitAuditLine(_ line: String, jsonMode: Bool, filterWorkspace: String?) {
    let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty else { return }
    if jsonMode {
        if let filterWorkspace {
            guard let data = trimmed.data(using: .utf8),
                  let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
                  (root["workspace"] as? String) == filterWorkspace
            else { return }
        }
        print(trimmed)
        fflush(stdout)
    } else if let formatted = formatAuditLinePretty(trimmed, filterWorkspace: filterWorkspace) {
        print(formatted)
        fflush(stdout)
    }
}

private func runAuditLogsCommand(opts: CLIOptions) -> Never {
    guard let logPath = queryAuditLogPath() else {
        fputs("agent-vault: audit logging is disabled (AGENT_VAULT_AUDIT_LOG=off).\n", stderr)
        exit(1)
    }

    if opts.logsPathOnly {
        print(logPath)
        exit(0)
    }

    let filterWorkspace: String? = (opts.logsHereOnly || opts.hasExplicitDir)
        ? opts.workspaceDir.standardizedFileURL.path
        : nil

    let logURL = URL(fileURLWithPath: logPath, isDirectory: false)
    let parentDir = logURL.deletingLastPathComponent()

    if !FileManager.default.fileExists(atPath: logPath) {
        if !opts.logsFollow {
            fputs("\u{001B}[90m● No audit events recorded yet (\(logPath))\u{001B}[0m\n", stderr)
            exit(0)
        }
        try? FileManager.default.createDirectory(
            at: parentDir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        let createdFd = logPath.withCString { Darwin.open($0, O_CREAT | O_APPEND | O_WRONLY, 0o600) }
        if createdFd >= 0 { Darwin.close(createdFd) }
    }

    let fd = logPath.withCString { Darwin.open($0, O_RDONLY | O_CLOEXEC) }
    guard fd >= 0 else {
        fputs("agent-vault: failed to open audit log at \(logPath)\n", stderr)
        exit(1)
    }

    // Read existing content to show the last `opts.logsTailCount` matching lines
    let existingData = (try? Data(contentsOf: logURL)) ?? Data()
    let readOffset = off_t(existingData.count)

    if !existingData.isEmpty, opts.logsTailCount > 0 {
        let text = String(decoding: existingData, as: UTF8.self)
        let allLines = text.split(separator: "\n", omittingEmptySubsequences: true).map(String.init)
        let filtered: [String]
        if let filterWorkspace {
            filtered = allLines.filter { line in
                guard let d = line.data(using: .utf8),
                      let obj = (try? JSONSerialization.jsonObject(with: d)) as? [String: Any]
                else { return false }
                return (obj["workspace"] as? String) == filterWorkspace
            }
        } else {
            filtered = allLines
        }
        for line in filtered.suffix(opts.logsTailCount) {
            emitAuditLine(line, jsonMode: opts.logsJson, filterWorkspace: nil)
        }
    }

    if !opts.logsFollow {
        Darwin.close(fd)
        exit(0)
    }

    if !opts.logsJson {
        let scopeNote = filterWorkspace.map { " · filter: \($0)" } ?? ""
        fputs("\u{001B}[90m● Following \(logPath)\(scopeNote) (Ctrl+C to exit)\u{001B}[0m\n", stderr)
    }

    final class TailState: @unchecked Sendable {
        var fd: Int32
        var offset: off_t
        var carry: Data = Data()

        init(fd: Int32, offset: off_t) {
            self.fd = fd
            self.offset = offset
        }
    }

    let state = TailState(fd: fd, offset: readOffset)
    let tailQueue = DispatchQueue(label: "com.agentvault.cli.audit-tail")

    let drainNewBytes: @Sendable () -> Void = {
        var st = stat()
        if fstat(state.fd, &st) == 0, st.st_size < state.offset {
            state.offset = 0
            state.carry.removeAll()
        }
        var buf = [UInt8](repeating: 0, count: 16 * 1024)
        while true {
            let n = Darwin.pread(state.fd, &buf, buf.count, state.offset)
            if n <= 0 { break }
            state.offset += off_t(n)
            state.carry.append(buf, count: n)
            while let nlIdx = state.carry.firstIndex(of: 0x0A) {
                let lineData = state.carry.subdata(in: 0..<nlIdx)
                state.carry.removeSubrange(0...nlIdx)
                let line = String(decoding: lineData, as: UTF8.self)
                emitAuditLine(line, jsonMode: opts.logsJson, filterWorkspace: filterWorkspace)
            }
        }
    }

    let source = DispatchSource.makeFileSystemObjectSource(
        fileDescriptor: fd,
        eventMask: [.extend, .write, .rename, .delete],
        queue: tailQueue
    )
    source.setEventHandler {
        let flags = source.data
        drainNewBytes()
        if flags.contains(.rename) || flags.contains(.delete) {
            // Log rotated (`audit.jsonl` -> `audit.jsonl.1`): reopen fresh `audit.jsonl` if created
            let newFd = logPath.withCString { Darwin.open($0, O_RDONLY | O_CLOEXEC) }
            if newFd >= 0 {
                Darwin.close(state.fd)
                state.fd = newFd
                state.offset = 0
                state.carry.removeAll()
                drainNewBytes()
            }
        }
    }
    source.resume()
    dispatchMain()
}

private func printStatusReport(dir: URL, manifest: CLIManifest) {
    print("\u{001B}[1;32m● Agent Vault Manifest\u{001B}[0m · \u{001B}[1m\(dir.lastPathComponent)\u{001B}[0m")
    print("  Path      : \(dir.path)")
    print("  Network   : Zero NIC · Egress via vsock:5001 TLS Gate")
    if let auditPath = queryAuditLogPath() {
        print("  Audit Log : \(auditPath)")
    }
    print("  RCE Locks : \(manifest.protected_git_paths.joined(separator: ", "))")
    if let lockedKeys = manifest.blocked_secret_files, !lockedKeys.isEmpty {
        print("  Key Locks : \u{001B}[33m\(lockedKeys.joined(separator: ", "))\u{001B}[0m (read & write EACCES)")
    }
    if manifest.secrets.isEmpty {
        print("  Secrets   : None detected in .env*")
    } else {
        print("  Secrets   : \(manifest.secrets.count) shadowed in RAM (\(manifest.env_files_detected.joined(separator: ", ")))")
        for s in manifest.secrets {
            let route = s.requires_jit_approval
                ? "\u{001B}[33mAsk on First Use\u{001B}[0m"
                : "\u{001B}[32m\(s.allowed_hosts.joined(separator: ", "))\u{001B}[0m"
            print("    • \(s.env_key) → \u{001B}[36m\(s.masked_canary)\u{001B}[0m  [\(route)]")
        }
    }
}

// MARK: - App Group Shared Container & Security-Scoped Workspace Helpers (MAS Companion CLI)

private struct SharedWorkspaceBookmarkRecord: Decodable {
    let path: String
    let bookmarkData: Data
}

private func resolveBundledSharedDirectory() -> URL? {
    if let envShared = ProcessInfo.processInfo.environment["AGENT_VAULT_SHARED_DIR"],
       !envShared.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    {
        let dir = URL(fileURLWithPath: (envShared as NSString).expandingTildeInPath, isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    let execURL = URL(fileURLWithPath: CommandLine.arguments[0]).resolvingSymlinksInPath()
    let contentsDir = execURL.deletingLastPathComponent().deletingLastPathComponent()
    let infoPlistURL = contentsDir.appendingPathComponent("Info.plist", isDirectory: false)
    if let dict = NSDictionary(contentsOf: infoPlistURL) as? [String: Any],
       let rawGroup = dict["AgentVaultAppGroup"] as? String
    {
        let groupId = rawGroup.trimmingCharacters(in: .whitespacesAndNewlines)
        if !groupId.isEmpty,
           !groupId.hasPrefix("."),
           !groupId.contains("$("),
           let groupContainer = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: groupId)
        {
            let dir = groupContainer
                .appendingPathComponent("Library/Application Support/AgentVault", isDirectory: true)
            try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            setenv("AGENT_VAULT_SHARED_DIR", dir.path, 1)
            return dir
        }
    }
    return nil
}

/// When the CLI is invoked inside a Mac App Store App Sandbox, unlocks any matching workspace
/// security-scoped bookmark previously authorized via `AgentVault.app`.
private func unlockSharedWorkspaceBookmarkIfNeeded(for targetURL: URL, sharedDir: URL?) -> URL? {
    guard let sharedDir else { return nil }
    let bookmarksFile = sharedDir.appendingPathComponent("authorized-workspaces.json", isDirectory: false)
    guard let raw = try? Data(contentsOf: bookmarksFile),
          let items = try? JSONDecoder().decode([SharedWorkspaceBookmarkRecord].self, from: raw)
    else {
        return nil
    }
    let stdTarget = targetURL.standardizedFileURL.path
    for item in items {
        let candidate = URL(fileURLWithPath: item.path).standardizedFileURL.path
        if stdTarget == candidate || stdTarget.hasPrefix(candidate + "/") {
            var isStale = false
            if let resolved = try? URL(
                resolvingBookmarkData: item.bookmarkData,
                options: [.withSecurityScope],
                relativeTo: nil,
                bookmarkDataIsStale: &isStale
            ), resolved.startAccessingSecurityScopedResource() {
                return resolved
            }
        }
    }
    return nil
}

// MARK: - Guest Image & Persistent Tools Disk Resolution

private func ensureToolsSparseDisk() throws -> URL {
    if let customDisk = ProcessInfo.processInfo.environment["AGENT_VAULT_TOOLS_DISK"], !customDisk.isEmpty {
        return URL(fileURLWithPath: (customDisk as NSString).expandingTildeInPath, isDirectory: false)
    }
    let vaultDir: URL
    if let sharedDir = resolveBundledSharedDirectory() {
        vaultDir = sharedDir
    } else {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        vaultDir = appSupport.appendingPathComponent("AgentVault", isDirectory: true)
        try FileManager.default.createDirectory(at: vaultDir, withIntermediateDirectories: true)
    }
    let diskURL = vaultDir.appendingPathComponent("agent-tools.img", isDirectory: false)

    if !FileManager.default.fileExists(atPath: diskURL.path) {
        let fd = diskURL.path.withCString { Darwin.open($0, O_CREAT | O_RDWR | O_CLOEXEC, S_IRUSR | S_IWUSR) }
        guard fd >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        defer { Darwin.close(fd) }
        let sizeBytes: off_t = 4 * 1024 * 1024 * 1024
        if Darwin.ftruncate(fd, sizeBytes) != 0 {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
    }
    return diskURL
}

private func sweepStaleToolsClones(in dir: URL) {
    guard let names = try? FileManager.default.contentsOfDirectory(atPath: dir.path) else { return }
    let prefix = "agent-tools-cow-"
    for name in names where name.hasPrefix(prefix) && name.hasSuffix(".img") {
        let body = name.dropFirst(prefix.count).dropLast(4)
        let pidToken = body.split(separator: "-", maxSplits: 1).first.map(String.init) ?? String(body)
        if let pid = pid_t(pidToken), pid > 0, pid != getpid() {
            if Darwin.kill(pid, 0) != 0 && errno == ESRCH {
                let staleURL = dir.appendingPathComponent(name, isDirectory: false)
                _ = staleURL.path.withCString { Darwin.unlink($0) }
            }
        }
    }
}

/// Acquires a persistent exclusive advisory lock on `agent-tools.img.lock` kept open for the
/// entire VM lifetime so concurrent startups never suffer a TOCTOU race before `vm.start`.
private func acquirePrimaryToolsDiskLock(for baseDiskURL: URL) -> Int32 {
    let lockURL = URL(fileURLWithPath: baseDiskURL.path + ".lock", isDirectory: false)
    return lockURL.path.withCString {
        Darwin.open($0, O_CREAT | O_RDWR | O_EXLOCK | O_NONBLOCK | O_CLOEXEC, S_IRUSR | S_IWUSR)
    }
}

/// Creates an instant zero-copy APFS CoW clone (`clonefile`) when another `agent-vault` VM
/// already holds the exclusive lock on `agent-tools.img` or when running headless `mcp`/`exec`.
private func createEphemeralToolsClone(from baseDiskURL: URL) throws -> URL {
    let dir = baseDiskURL.deletingLastPathComponent()
    sweepStaleToolsClones(in: dir)
    let suffix = UUID().uuidString.prefix(8).lowercased()
    let cloneURL = dir
        .appendingPathComponent("agent-tools-cow-\(getpid())-\(suffix).img", isDirectory: false)
    _ = cloneURL.path.withCString { Darwin.unlink($0) }
    let rc = baseDiskURL.path.withCString { src in
        cloneURL.path.withCString { dst in
            Darwin.clonefile(src, dst, 0)
        }
    }
    if rc != 0 {
        throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
    }
    return cloneURL
}

private func locateGuestAssets(compiledRepoRoot: String) -> (kernel: URL, initramfs: URL)? {
    let fm = FileManager.default
    var searchDirs: [URL] = []

    if let envDir = ProcessInfo.processInfo.environment["AGENT_VAULT_GUEST_DIR"], !envDir.isEmpty {
        searchDirs.append(URL(fileURLWithPath: (envDir as NSString).expandingTildeInPath, isDirectory: true))
    }

    // Resolve symlinks on `argv[0]` so `~/.local/bin/agent-vault -> .../agent-vault` finds sibling assets!
    let execURL = URL(fileURLWithPath: CommandLine.arguments[0]).resolvingSymlinksInPath()
    let execDir = execURL.deletingLastPathComponent()
    // Inside `AgentVault.app/Contents/MacOS/agent-vault` -> `../Resources/Guest`
    searchDirs.append(execDir.deletingLastPathComponent().appendingPathComponent("Resources/Guest", isDirectory: true))
    // Sibling `guest/out` relative to repo `target/` or `macos/Build/...`
    searchDirs.append(execDir.appendingPathComponent("Guest", isDirectory: true))

    if let appSupport = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first {
        searchDirs.append(appSupport.appendingPathComponent("AgentVault/Guest", isDirectory: true))
    }

    searchDirs.append(URL(fileURLWithPath: compiledRepoRoot, isDirectory: true).appendingPathComponent("guest/out", isDirectory: true))

    for dir in searchDirs {
        let k = dir.appendingPathComponent("vmlinuz")
        let i = dir.appendingPathComponent("initramfs.cpio.gz")
        if fm.fileExists(atPath: k.path) && fm.fileExists(atPath: i.path) {
            return (k, i)
        }
    }
    return nil
}

// MARK: - Native macOS System Dialogs for Out-of-Band JIT & Exfiltration Alerts

private func promptMacOSJitApproval(envKey: String, targetHost: String, timeoutSecs: UInt32) -> Bool {
    var responseFlags: CFOptionFlags = 0
    let header = "Agent Vault — Domain Approval" as CFString
    let message = "Sandbox wants to send \(envKey) (Header Only) to \(targetHost).\n\nAllow for this VM session?" as CFString
    let allowBtn = "Allow Session" as CFString
    let blockBtn = "Block" as CFString

    let err = CFUserNotificationDisplayAlert(
        CFTimeInterval(timeoutSecs),
        kCFUserNotificationCautionAlertLevel,
        nil,
        nil,
        nil,
        header,
        message,
        allowBtn,
        blockBtn,
        nil,
        &responseFlags
    )
    if err != 0 {
        return false
    }
    let buttonPressed = responseFlags & 0x3
    return buttonPressed == kCFUserNotificationDefaultResponse
}

private func promptMacOSMcpToolApproval(
    server: String,
    toolName: String,
    argumentsPreview: String,
    timeoutSecs: UInt32
) -> Bool {
    var responseFlags: CFOptionFlags = 0
    let header = "Agent Vault — MCP Tool Approval" as CFString
    let message = "Agent wants to invoke mutating MCP tool \(server).\(toolName)\n\nArgs: \(argumentsPreview)\n\nAllow for this session?" as CFString
    let allowBtn = "Allow Session" as CFString
    let blockBtn = "Block" as CFString

    let err = CFUserNotificationDisplayAlert(
        CFTimeInterval(timeoutSecs),
        kCFUserNotificationCautionAlertLevel,
        nil,
        nil,
        nil,
        header,
        message,
        allowBtn,
        blockBtn,
        nil,
        &responseFlags
    )
    if err != 0 {
        return false
    }
    let buttonPressed = responseFlags & 0x3
    return buttonPressed == kCFUserNotificationDefaultResponse
}

private func notifyExfiltrationBlocked(envKey: String, targetHost: String, reason: String) {
    // Ring terminal bell without corrupting active TUI layout
    let bel: UInt8 = 0x07
    _ = withUnsafePointer(to: bel) { Darwin.write(STDERR_FILENO, $0, 1) }

    DispatchQueue.global(qos: .userInitiated).async {
        CFUserNotificationDisplayNotice(
            8.0,
            kCFUserNotificationStopAlertLevel,
            nil,
            nil,
            nil,
            "Agent Vault — Exfiltration Blocked" as CFString,
            "Aborted outbound connection sending \(envKey) to \(targetHost) (\(reason))." as CFString,
            "OK" as CFString
        )
    }
}

// MARK: - Live Session Coordinator

final class CLISessionCoordinator: NSObject, VZVirtioSocketListenerDelegate, VZVirtualMachineDelegate, @unchecked Sendable {
    let lock = NSLock()
    var session: OpaquePointer?
    var activeConns: [UInt64: VZVirtioSocketConnection] = [:]
    var nextConnId: UInt64 = 1

    var swapCount: Int = 0
    var blockedCount: Int = 0
    var blockedSummaries: [String] = []
    var exitCode: Int32 = 0
    let doneSem = DispatchSemaphore(value: 0)
    private var finished = false

    func finishOnce(code: Int32) {
        lock.lock()
        if finished {
            lock.unlock()
            return
        }
        finished = true
        exitCode = code
        let all = Array(activeConns.values)
        activeConns.removeAll()
        lock.unlock()

        for c in all { c.close() }
        doneSem.signal()
    }

    func releaseConn(_ id: UInt64) {
        lock.lock()
        let conn = activeConns.removeValue(forKey: id)
        lock.unlock()
        conn?.close()
    }

    func handleEventJSON(_ json: String) {
        guard let data = json.data(using: .utf8),
              let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let type = obj["type"] as? String
        else {
            return
        }

        switch type {
        case "vsock_closed":
            if let cid = (obj["conn_id"] as? NSNumber)?.uint64Value {
                releaseConn(cid)
            }
        case "secret_swapped":
            lock.lock()
            swapCount += 1
            lock.unlock()
        case "proxy_connect_denied":
            lock.lock()
            blockedCount += 1
            lock.unlock()
        case "git_write_blocked", "secret_file_access_blocked":
            let path = (obj["relative_path"] as? String) ?? ".git"
            let op = (obj["operation"] as? String) ?? "access"
            lock.lock()
            blockedCount += 1
            blockedSummaries.append("Blocked \(op) on \(path)")
            lock.unlock()
        case "exfiltration_blocked":
            let key = (obj["env_key"] as? String) ?? "SECRET"
            let host = (obj["target_host"] as? String) ?? "unknown"
            let reason = (obj["reason"] as? String) ?? "blocked"
            lock.lock()
            blockedCount += 1
            blockedSummaries.append("Exfiltration blocked: \(key) → \(host) (\(reason))")
            lock.unlock()
            notifyExfiltrationBlocked(envKey: key, targetHost: host, reason: reason)
        case "jit_approval_requested":
            guard let reqId = (obj["request_id"] as? NSNumber)?.uint64Value,
                  let key = obj["env_key"] as? String,
                  let host = obj["target_host"] as? String
            else { return }
            let timeout = (obj["timeout_secs"] as? NSNumber)?.uint32Value ?? 30
            DispatchQueue.global(qos: .userInteractive).async { [weak self] in
                let allow = promptMacOSJitApproval(envKey: key, targetHost: host, timeoutSecs: timeout)
                guard let self else { return }
                self.lock.lock()
                if let s = self.session {
                    _ = vault_session_resolve_jit(s, reqId, allow)
                }
                self.lock.unlock()
            }
        case "mcp_tool_jit_requested":
            guard let reqId = (obj["request_id"] as? NSNumber)?.uint64Value,
                  let server = obj["server"] as? String,
                  let toolName = obj["tool_name"] as? String
            else { return }
            let preview = (obj["arguments_preview"] as? String) ?? "{}"
            let timeout = (obj["timeout_secs"] as? NSNumber)?.uint32Value ?? 60
            DispatchQueue.global(qos: .userInteractive).async { [weak self] in
                let allow = promptMacOSMcpToolApproval(
                    server: server,
                    toolName: toolName,
                    argumentsPreview: preview,
                    timeoutSecs: timeout
                )
                guard let self else { return }
                self.lock.lock()
                if let s = self.session {
                    _ = vault_session_resolve_jit(s, reqId, allow)
                }
                self.lock.unlock()
            }
        case "mcp_rug_pull_blocked":
            let server = (obj["server"] as? String) ?? "mcp"
            let toolName = (obj["tool_name"] as? String) ?? "tool"
            let reason = (obj["reason"] as? String) ?? "mutated"
            lock.lock()
            blockedCount += 1
            blockedSummaries.append("MCP rug-pull blocked: \(server).\(toolName) (\(reason))")
            lock.unlock()
            notifyExfiltrationBlocked(envKey: "MCP:\(toolName)", targetHost: server, reason: reason)
        case "guest_exited":
            let code = (obj["exit_code"] as? NSNumber)?.int32Value ?? 0
            finishOnce(code: code)
        default:
            break
        }
    }

    func listener(
        _ listener: VZVirtioSocketListener,
        shouldAcceptNewConnection connection: VZVirtioSocketConnection,
        from socketDevice: VZVirtioSocketDevice
    ) -> Bool {
        let rawFd = connection.fileDescriptor
        guard rawFd >= 0 else { return false }
        let dupFd = Darwin.dup(rawFd)
        guard dupFd >= 0 else { return false }

        lock.lock()
        guard let s = session else {
            lock.unlock()
            Darwin.close(dupFd)
            return false
        }
        let cid = nextConnId
        nextConnId &+= 1
        activeConns[cid] = connection
        let accepted = vault_session_accept_vsock(s, connection.destinationPort, cid, dupFd)
        if !accepted {
            activeConns.removeValue(forKey: cid)
        }
        lock.unlock()
        return accepted
    }

    func guestDidStop(_ virtualMachine: VZVirtualMachine) {
        finishOnce(code: exitCode)
    }

    func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: Error) {
        finishOnce(code: 1)
    }
}

private func writeAllStdout(_ ptr: UnsafePointer<UInt8>, count: Int) {
    var written = 0
    while written < count {
        let rc = Darwin.write(STDOUT_FILENO, ptr.advanced(by: written), count - written)
        if rc > 0 {
            written += rc
        } else if rc < 0 && (errno == EINTR || errno == EAGAIN) {
            usleep(1000)
        } else {
            break
        }
    }
}

// MARK: - Non-Isolated C-FFI Trampolines (Invoked Directly from Rust Tokio Threads)

private func cliVaultEventTrampoline(
    rawCtx: UnsafeMutableRawPointer?,
    jsonPtr: UnsafePointer<CChar>?
) {
    guard let rawCtx, let jsonPtr else { return }
    let coord = Unmanaged<CLISessionCoordinator>.fromOpaque(rawCtx).takeUnretainedValue()
    coord.handleEventJSON(String(cString: jsonPtr))
}

private func cliVaultPtyTrampoline(
    rawCtx: UnsafeMutableRawPointer?,
    bytesPtr: UnsafePointer<UInt8>?,
    len: UInt
) {
    _ = rawCtx
    guard let bytesPtr, len > 0 else { return }
    writeAllStdout(bytesPtr, count: Int(len))
}

private func cliVaultPtyNoopTrampoline(
    rawCtx: UnsafeMutableRawPointer?,
    bytesPtr: UnsafePointer<UInt8>?,
    len: UInt
) {
    _ = rawCtx
    _ = bytesPtr
    _ = len
}

// MARK: - Non-Isolated CLI Entrypoint

@main
enum AgentVaultCLI {
    private static let compiledRepoRoot: String = {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // AgentVaultCLI
            .deletingLastPathComponent() // macos
            .deletingLastPathComponent() // repo root
            .path
    }()

    static func main() {
        runCLI()
    }

    nonisolated private static func shellQuotePOSIX(_ s: String) -> String {
        if !s.isEmpty && s.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || "-_./:=@+".contains($0)) }) {
            return s
        }
        return "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    nonisolated private static func runCLI() -> Never {
        let sharedDir = resolveBundledSharedDirectory()
        let opts = parseCLIArguments()

        if opts.claudeHookMode {
            let unlockedHookURL = unlockSharedWorkspaceBookmarkIfNeeded(for: opts.workspaceDir, sharedDir: sharedDir)
            _ = unlockedHookURL
            let stdinData = FileHandle.standardInput.readDataToEndOfFile()
            let stdinStr = String(data: stdinData, encoding: .utf8) ?? ""
            let denyPtr = opts.workspaceDir.path.withCString { cRoot in
                stdinStr.withCString { cJson in
                    vault_evaluate_claude_hook(cRoot, cJson)
                }
            }
            if let denyPtr {
                let msg = String(cString: denyPtr)
                vault_string_free(denyPtr)
                fputs("\(msg)\n", stderr)
                exit(2)
            }
            exit(0)
        }

        let isHeadlessPipeMode = opts.mcpMode || opts.stdioExecMode || opts.sshStdioMode
        if !isHeadlessPipeMode {
            healCookedTerminalIfBroken()
        }

        if opts.logsMode {
            runAuditLogsCommand(opts: opts)
        }

        let unlockedBookmarkURL = unlockSharedWorkspaceBookmarkIfNeeded(for: opts.workspaceDir, sharedDir: sharedDir)
        _ = unlockedBookmarkURL // keep security-scoped access alive for process lifetime

        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: opts.workspaceDir.path, isDirectory: &isDir), isDir.boolValue else {
            fputs("agent-vault: directory not found: \(opts.workspaceDir.path)\n", stderr)
            if ProcessInfo.processInfo.environment["APP_SANDBOX_CONTAINER_ID"] != nil {
                fputs("hint: In the Mac App Store build, open '\(opts.workspaceDir.path)' once in AgentVault.app to grant sandbox folder access.\n", stderr)
            }
            exit(1)
        }

        guard let manifest = scanManifest(at: opts.workspaceDir) else {
            fputs("agent-vault: failed to scan workspace \(opts.workspaceDir.path)\n", stderr)
            if ProcessInfo.processInfo.environment["APP_SANDBOX_CONTAINER_ID"] != nil {
                fputs("hint: Open '\(opts.workspaceDir.path)' once in AgentVault.app to grant Mac App Store sandbox permission.\n", stderr)
            }
            exit(1)
        }

        if opts.statusOnly {
            printStatusReport(dir: opts.workspaceDir, manifest: manifest)
            exit(0)
        }

        guard VZVirtualMachine.isSupported else {
            fputs("agent-vault: Apple Virtualization.framework is unsupported or missing entitlement.\n", stderr)
            exit(1)
        }

        guard let guestAssets = locateGuestAssets(compiledRepoRoot: compiledRepoRoot) else {
            fputs("agent-vault: Linux ARM64 guest image not found. Run ./guest/build-rootfs.sh first.\n", stderr)
            exit(1)
        }

        let toolsDiskURL: URL
        do {
            toolsDiskURL = try ensureToolsSparseDisk()
        } catch {
            fputs("agent-vault: failed to prepare sparse tools disk: \(error.localizedDescription)\n", stderr)
            exit(1)
        }

        if !opts.quiet {
            let secretCount = manifest.secrets.count
            let cmdDesc = opts.commandArgs.isEmpty ? "login shell" : opts.commandArgs.joined(separator: " ")
            fputs("\u{001B}[38;2;52;211;153m● Agent Vault\u{001B}[0m · \u{001B}[1m\(opts.workspaceDir.lastPathComponent)\u{001B}[0m → /work · \(secretCount) canaries armed · Zero NIC · [\(cmdDesc)]\r\n", stderr)
        }

        let coordinator = CLISessionCoordinator()
        let ctxPtr = Unmanaged.passUnretained(coordinator).toOpaque()

        let createdSession = opts.workspaceDir.path.withCString { cPath in
            if isHeadlessPipeMode {
                return vault_session_create(
                    cPath,
                    cliVaultEventTrampoline,
                    cliVaultPtyNoopTrampoline,
                    ctxPtr
                )
            } else {
                return vault_session_create(
                    cPath,
                    cliVaultEventTrampoline,
                    cliVaultPtyTrampoline,
                    ctxPtr
                )
            }
        }

        guard let createdSession else {
            fputs("agent-vault: failed to initialize vault-core session.\n", stderr)
            exit(1)
        }
        coordinator.session = createdSession

        // Forward initial size & optional guest command (`agent-vault claude` or `--mcp-idle`) before VM boots
        if isHeadlessPipeMode {
            let idleArg = Array("--mcp-idle".utf8)
            idleArg.withUnsafeBufferPointer { buf in
                _ = vault_session_set_command(createdSession, buf.baseAddress, UInt(buf.count))
            }
        } else {
            let initialSize = queryHostTerminalSize()
            _ = vault_session_pty_resize(createdSession, initialSize.cols, initialSize.rows)

            if !opts.commandArgs.isEmpty {
                var nulJoined = Data()
                for (i, arg) in opts.commandArgs.enumerated() {
                    if i > 0 { nulJoined.append(0) }
                    nulJoined.append(contentsOf: arg.utf8)
                }
                nulJoined.withUnsafeBytes { rawBuf in
                    if let base = rawBuf.bindMemory(to: UInt8.self).baseAddress {
                        _ = vault_session_set_command(createdSession, base, UInt(nulJoined.count))
                    }
                }
            }
        }

        // Configure zero-NIC, zero-VirtioFS Linux 6.12 ARM64 VM
        let vmQueue = DispatchQueue(label: "com.agentvault.cli.vm-queue", qos: .userInteractive)
        let config = VZVirtualMachineConfiguration()
        let hostCores = ProcessInfo.processInfo.activeProcessorCount
        config.cpuCount = min(max(2, hostCores / 2), 8)
        config.memorySize = 4 * 1024 * 1024 * 1024
        config.platform = VZGenericPlatformConfiguration()

        let bootLoader = VZLinuxBootLoader(kernelURL: guestAssets.kernel)
        bootLoader.initialRamdiskURL = guestAssets.initramfs
        bootLoader.commandLine = "console=hvc0 quiet panic=-1 init=/sbin/vault-guestd"
        config.bootLoader = bootLoader
        config.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]

        var ephemeralCloneURL: URL?
        var toolsLockFd: Int32 = -1
        let releaseToolsResources = {
            if let cow = ephemeralCloneURL {
                try? FileManager.default.removeItem(at: cow)
            }
            if toolsLockFd >= 0 {
                Darwin.close(toolsLockFd)
                toolsLockFd = -1
            }
        }

        // Headless `mcp` and `exec` VMs always boot from a zero-copy APFS CoW clone so:
        // 1. Concurrent Claude Desktop MCP spawns (Chat + Cowork/Code shared-pool) never collide.
        // 2. Background MCP daemons never starve interactive `agent-vault claude` sessions from
        //    persisting `/root/.claude` credentials and history onto `agent-tools.img`.
        let preferEphemeralClone = opts.mcpMode || opts.stdioExecMode
        var diskAttachment: VZDiskImageStorageDeviceAttachment?

        if !preferEphemeralClone {
            let lockFd = acquirePrimaryToolsDiskLock(for: toolsDiskURL)
            if lockFd >= 0 {
                if let primaryAttachment = try? VZDiskImageStorageDeviceAttachment(
                    url: toolsDiskURL,
                    readOnly: false,
                    cachingMode: .cached,
                    synchronizationMode: .fsync
                ) {
                    toolsLockFd = lockFd
                    diskAttachment = primaryAttachment
                } else {
                    Darwin.close(lockFd)
                }
            }
        }

        if diskAttachment == nil {
            do {
                let cowURL = try createEphemeralToolsClone(from: toolsDiskURL)
                ephemeralCloneURL = cowURL
                diskAttachment = try VZDiskImageStorageDeviceAttachment(
                    url: cowURL,
                    readOnly: false,
                    cachingMode: .cached,
                    synchronizationMode: .none
                )
            } catch {
                releaseToolsResources()
                vault_session_destroy(createdSession)
                fputs("agent-vault: failed to attach sparse tools disk: \(error.localizedDescription)\n", stderr)
                exit(1)
            }
        }

        let blockDev = VZVirtioBlockDeviceConfiguration(attachment: diskAttachment!)
        blockDev.blockDeviceIdentifier = "agent-tools"
        config.storageDevices = [blockDev]

        let diagOutPipe = Pipe()
        let diagInPipe = Pipe()
        if opts.verboseBoot {
            diagOutPipe.fileHandleForReading.readabilityHandler = { fh in
                let d = fh.availableData
                if !d.isEmpty {
                    FileHandle.standardError.write(d)
                }
            }
        } else {
            diagOutPipe.fileHandleForReading.readabilityHandler = { fh in
                _ = fh.availableData
            }
        }
        let consolePort = VZVirtioConsolePortConfiguration()
        consolePort.isConsole = true
        consolePort.attachment = VZFileHandleSerialPortAttachment(
            fileHandleForReading: diagInPipe.fileHandleForReading,
            fileHandleForWriting: diagOutPipe.fileHandleForWriting
        )
        let consoleDev = VZVirtioConsoleDeviceConfiguration()
        consoleDev.ports[0] = consolePort
        config.consoleDevices = [consoleDev]

        config.socketDevices = [VZVirtioSocketDeviceConfiguration()]
        config.networkDevices = []
        config.directorySharingDevices = []

        do {
            try config.validate()
        } catch {
            releaseToolsResources()
            vault_session_destroy(createdSession)
            fputs("agent-vault: invalid VM configuration: \(error.localizedDescription)\n", stderr)
            exit(1)
        }

        final class VMBootState: @unchecked Sendable {
            var config: VZVirtualMachineConfiguration
            let socketListener: VZVirtioSocketListener
            var vm: VZVirtualMachine?
            var bootError: Error?

            init(config: VZVirtualMachineConfiguration, socketListener: VZVirtioSocketListener) {
                self.config = config
                self.socketListener = socketListener
            }
        }

        let socketListener = VZVirtioSocketListener()
        socketListener.delegate = coordinator
        let bootState = VMBootState(config: config, socketListener: socketListener)

        let attemptStartVM = {
            let startSem = DispatchSemaphore(value: 0)
            vmQueue.async {
                bootState.bootError = nil
                let vm = VZVirtualMachine(configuration: bootState.config, queue: vmQueue)
                vm.delegate = coordinator
                bootState.vm = vm
                if let sock = vm.socketDevices.first as? VZVirtioSocketDevice {
                    sock.setSocketListener(bootState.socketListener, forPort: UInt32(PORT_FS_9P))
                    sock.setSocketListener(bootState.socketListener, forPort: UInt32(PORT_PROXY))
                    sock.setSocketListener(bootState.socketListener, forPort: UInt32(PORT_CONTROL_PTY))
                }
                vm.start { result in
                    if case let .failure(err) = result {
                        bootState.bootError = err
                    }
                    startSem.signal()
                }
            }
            startSem.wait()
        }

        attemptStartVM()

        // If `vm.start` rejected the primary `agent-tools.img` (e.g. held by a pre-lockfile VM),
        // fall back seamlessly to an instant APFS CoW clone instead of aborting.
        if bootState.bootError != nil && ephemeralCloneURL == nil {
            if toolsLockFd >= 0 {
                Darwin.close(toolsLockFd)
                toolsLockFd = -1
            }
            if let cowURL = try? createEphemeralToolsClone(from: toolsDiskURL),
               let cowAttach = try? VZDiskImageStorageDeviceAttachment(
                   url: cowURL,
                   readOnly: false,
                   cachingMode: .cached,
                   synchronizationMode: .none
               )
            {
                ephemeralCloneURL = cowURL
                let cowBlock = VZVirtioBlockDeviceConfiguration(attachment: cowAttach)
                cowBlock.blockDeviceIdentifier = "agent-tools"
                bootState.config.storageDevices = [cowBlock]
                if (try? bootState.config.validate()) != nil {
                    attemptStartVM()
                }
            }
        }

        if let bootError = bootState.bootError {
            vault_session_destroy(createdSession)
            releaseToolsResources()
            fputs("agent-vault: failed to boot VM: \(bootError.localizedDescription)\n", stderr)
            exit(1)
        }

        if isHeadlessPipeMode {
            let pipeExitCode: Int32
            if opts.mcpMode {
                pipeExitCode = vault_session_run_mcp_stdio(createdSession)
            } else if opts.sshStdioMode {
                guard let pubPtr = vault_ensure_host_ssh_pubkey() else {
                    fputs("agent-vault: failed to prepare host SSH keypair\n", stderr)
                    vault_session_destroy(createdSession)
                    releaseToolsResources()
                    exit(1)
                }
                let pubKey = String(cString: pubPtr)
                vault_string_free(pubPtr)
                let sshCmd = "/usr/local/bin/agent-vault-sshd-inetd \(shellQuotePOSIX(pubKey))"
                pipeExitCode = sshCmd.withCString { cCmd in
                    vault_session_run_stdio_exec(createdSession, cCmd, true)
                }
            } else {
                let execCmd: String
                if opts.commandArgs.count == 1,
                   opts.commandArgs[0].contains(where: { $0.isWhitespace || "|&;<>$*?()'\"`~=".contains($0) }) {
                    execCmd = opts.commandArgs[0]
                } else {
                    execCmd = opts.commandArgs.map(shellQuotePOSIX).joined(separator: " ")
                }
                pipeExitCode = execCmd.withCString { cCmd in
                    vault_session_run_stdio_exec(createdSession, cCmd, false)
                }
            }

            diagOutPipe.fileHandleForReading.readabilityHandler = nil

            vmQueue.sync {
                if let vm = bootState.vm, vm.canStop {
                    vm.stop { _ in }
                }
                bootState.vm = nil
            }

            coordinator.lock.lock()
            let all = Array(coordinator.activeConns.values)
            coordinator.activeConns.removeAll()
            coordinator.session = nil
            coordinator.lock.unlock()
            for c in all { c.close() }

            vault_session_destroy(createdSession)
            releaseToolsResources()
            exit(pipeExitCode)
        }

        // Switch Ghostty TTY into raw passthrough mode & subscribe to live SIGWINCH resize signals
        enterRawHostTerminal()

        signal(SIGWINCH, SIG_IGN)
        let winchSource = DispatchSource.makeSignalSource(signal: SIGWINCH, queue: .global(qos: .userInteractive))
        winchSource.setEventHandler {
            let sz = queryHostTerminalSize()
            coordinator.lock.lock()
            if let s = coordinator.session {
                _ = vault_session_pty_resize(s, sz.cols, sz.rows)
            }
            coordinator.lock.unlock()
        }
        winchSource.resume()

        // Forward host stdin bytes directly to guest PTY over `vsock:5002`
        DispatchQueue.global(qos: .userInteractive).async {
            var buf = [UInt8](repeating: 0, count: 4096)
            while true {
                let n = Darwin.read(STDIN_FILENO, &buf, buf.count)
                if n > 0 {
                    coordinator.lock.lock()
                    let s = coordinator.session
                    if let s {
                        buf.withUnsafeBufferPointer { ptr in
                            _ = vault_session_pty_write(s, ptr.baseAddress, UInt(n))
                        }
                    }
                    coordinator.lock.unlock()
                    if s == nil { break }
                } else if n == 0 {
                    break
                } else if errno == EINTR {
                    continue
                } else {
                    break
                }
            }
        }

        // Block until guest shell/command exits or VM stops
        coordinator.doneSem.wait()
        winchSource.cancel()
        diagOutPipe.fileHandleForReading.readabilityHandler = nil
        restoreHostTerminal()

        vmQueue.sync {
            if let vm = bootState.vm, vm.canStop {
                vm.stop { _ in }
            }
            bootState.vm = nil
        }

        coordinator.lock.lock()
        let finalExitCode = coordinator.exitCode
        let swaps = coordinator.swapCount
        let blocked = coordinator.blockedCount
        let blockedNotes = coordinator.blockedSummaries
        coordinator.session = nil
        coordinator.lock.unlock()

        vault_session_destroy(createdSession)
        releaseToolsResources()

        if !opts.quiet {
            for note in blockedNotes {
                fputs("\u{001B}[31m▲ \(note)\u{001B}[0m\n", stderr)
            }
            fputs("\u{001B}[90m● Agent Vault closed · \(swaps) swaps · \(blocked) blocked · RAM zeroized\u{001B}[0m\n", stderr)
        }

        exit(finalExitCode)
    }
}
