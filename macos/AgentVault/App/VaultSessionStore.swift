import AppKit
import Foundation
import Observation

@MainActor
@Observable
final class VaultSessionStore {
    enum Phase: Equatable {
        case dropChamber
        case booting
        case activeWorkspace(isLoopback: Bool)
    }

    // MARK: - Observable UI State

    private(set) var phase: Phase = .dropChamber
    private(set) var selectedWorkspaceURL: URL?
    private(set) var manifest: WorkspaceManifest?
    private(set) var guestAssets: GuestImageAssets?
    private(set) var recentVaults: [RecentVaultBookmark] = []
    var errorMessage: String?

    // Active Session Telemetry
    private(set) var sessionStartedAt: Date?
    private(set) var guestReady: Bool = false
    private(set) var terminalTitle: String = "Agent Vault"
    private(set) var swapCount: Int = 0
    private(set) var blockedCount: Int = 0
    private(set) var filteredEscapesCount: UInt64 = 0
    private(set) var lastStatusLine: String = "Sealed · Waiting for guest vsock:5002 handshake…"
    private(set) var pendingJitPrompts: [JitPromptItem] = []
    private(set) var activeExfilAlert: ExfiltrationAlertItem?
    private(set) var wireLog: [WireLogEntry] = []
    private(set) var bootDiagnosticsLog: String = ""

    var showBottomStatusStrip: Bool = true
    var showWireInspector: Bool = false
    var showDiagnosticsSheet: Bool = false
    var showIdeConnectorsSheet: Bool = false
    var showPolicyStudioSheet: Bool = false
    var launchTarget: AgentLaunchTarget = .shell

    private(set) var policyDocument: WorkspacePolicyDocument?
    private(set) var ideConnectors: IdeConnectorBundle?
    private(set) var pinnedMcpTools: [String: [McpPinnedToolItem]] = [:]

    // External CLI / Claude Desktop MCP Telemetry (Menu-Bar Guard)
    private(set) var externalSwapCount: Int = 0
    private(set) var externalBlockedCount: Int = 0
    private(set) var externalStatusSummary: String = "No external CLI/MCP activity yet"
    private var auditTailOffset: UInt64 = 0
    private var auditTailTimer: Timer?

    // MARK: - Private Runtime Handles

    private var activeSecurityScopedURL: URL?
    private var bridge: VaultCoreBridge?
    private var vmController: SandboxVMController?
    private var ptySink: ((Data) -> Void)?
    private var bufferedEarlyPtyOutput = Data()

    private static let recentBookmarksKey = "com.agentvault.recentBookmarks.v1"
    private static let maxWireLogEntries = 250

    init() {
        loadRecentVaults()
        refreshGuestAssets()
        startExternalAuditTailer()
    }

    func refreshGuestAssets() {
        guestAssets = SparseDiskManager.locateGuestImageAssets()
    }

    // MARK: - Workspace Selection & Security-Scoped Bookmarks

    func promptOpenWorkspaceFolder() {
        let panel = NSOpenPanel()
        panel.title = "Select Repository for Agent Vault"
        panel.prompt = "Inspect Vault"
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.showsHiddenFiles = false

        if panel.runModal() == .OK, let url = panel.url {
            selectWorkspace(url: url, saveBookmark: true)
        }
    }

    func selectWorkspace(url: URL, saveBookmark: Bool) {
        errorMessage = nil
        releaseSecurityScopeIfNeeded()

        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDir), isDir.boolValue else {
            errorMessage = "Please drop a folder (repository directory), not an individual file."
            return
        }

        if url.startAccessingSecurityScopedResource() {
            activeSecurityScopedURL = url
        }

        selectedWorkspaceURL = url
        refreshGuestAssets()

        if let scanned = VaultCoreBridge.scanWorkspaceManifest(at: url) {
            manifest = scanned
            reloadPolicyAndConnectors()
        } else {
            errorMessage = "Could not scan \(url.lastPathComponent). Check folder permissions."
            manifest = nil
            policyDocument = nil
            ideConnectors = nil
        }

        if saveBookmark {
            persistSecurityBookmark(for: url)
        }
    }

    func openRecentVault(_ item: RecentVaultBookmark) {
        var isStale = false
        do {
            let resolved = try URL(
                resolvingBookmarkData: item.bookmarkData,
                options: [.withSecurityScope],
                relativeTo: nil,
                bookmarkDataIsStale: &isStale
            )
            selectWorkspace(url: resolved, saveBookmark: isStale)
        } catch {
            errorMessage = "Bookmark for \(item.name) expired. Please drop the folder again."
            recentVaults.removeAll { $0.id == item.id }
            saveRecentVaults()
        }
    }

    func clearSelection() {
        guard phase == .dropChamber else { return }
        selectedWorkspaceURL = nil
        manifest = nil
        policyDocument = nil
        ideConnectors = nil
        errorMessage = nil
        releaseSecurityScopeIfNeeded()
    }

    func reloadPolicyAndConnectors() {
        guard let url = selectedWorkspaceURL else { return }
        policyDocument = VaultCoreBridge.readWorkspacePolicy(at: url)
        ideConnectors = VaultCoreBridge.buildIdeConnectors(at: url)
        pinnedMcpTools = bridge?.pinnedMcpTools() ?? [:]
    }

    func saveWorkspacePolicy(_ update: WorkspacePolicyUpdate) -> Bool {
        guard let url = selectedWorkspaceURL else { return false }
        let ok = VaultCoreBridge.saveWorkspacePolicy(at: url, update: update)
        if ok {
            manifest = VaultCoreBridge.scanWorkspaceManifest(at: url)
            reloadPolicyAndConnectors()
        }
        return ok
    }

    func installIdeConnector(target: String) -> String? {
        guard let url = selectedWorkspaceURL else { return nil }
        return VaultCoreBridge.installIdeConnector(target: target, at: url)
    }

    // MARK: - Launching & Stopping the Sandbox

    func launchSandbox(preferLoopbackInDebug: Bool = false) {
        guard phase == .dropChamber, let workspaceURL = selectedWorkspaceURL else { return }
        errorMessage = nil
        refreshGuestAssets()

        resetSessionTelemetry()
        phase = .booting

        let createdBridge = VaultCoreBridge(
            workspaceURL: workspaceURL,
            onEvent: { [weak self] event in
                Task { @MainActor [weak self] in
                    self?.handleCoreEvent(event)
                }
            },
            onPtyBytes: { [weak self] chunk in
                Task { @MainActor [weak self] in
                    self?.deliverPtyOutput(chunk)
                }
            }
        )

        guard let createdBridge else {
            phase = .dropChamber
            errorMessage = "Failed to initialize Rust vault-core session."
            return
        }
        createdBridge.setInitialCommand(launchTarget.commandArgs)
        self.bridge = createdBridge

        let controller = SandboxVMController(
            bridge: createdBridge,
            onBootDiagnosticLine: { [weak self] text in
                Task { @MainActor [weak self] in
                    self?.bootDiagnosticsLog.append(text)
                }
            },
            onVmStopped: { [weak self] errMsg in
                Task { @MainActor [weak self] in
                    guard let self, self.phase != .dropChamber else { return }
                    if let errMsg {
                        self.appendWireLog(category: "VM", summary: "VM stopped with error", detail: errMsg, severity: .blocked)
                    }
                    self.teardownSessionToDropChamber(message: errMsg)
                }
            }
        )
        self.vmController = controller

        #if DEBUG
        if preferLoopbackInDebug || guestAssets == nil {
            do {
                let secretCount = manifest?.secrets.count ?? 0
                try controller.startLoopbackPreview(
                    workspaceName: workspaceURL.lastPathComponent,
                    secretCount: secretCount
                )
                sessionStartedAt = Date()
                phase = .activeWorkspace(isLoopback: true)
                return
            } catch {
                teardownSessionToDropChamber(message: error.localizedDescription)
                return
            }
        }
        #endif

        guard let assets = guestAssets else {
            teardownSessionToDropChamber(
                message: SandboxVMController.ControllerError.missingGuestAssets.localizedDescription
            )
            return
        }

        Task { @MainActor in
            do {
                try await controller.start(assets: assets)
                self.sessionStartedAt = Date()
                self.phase = .activeWorkspace(isLoopback: false)
                self.appendWireLog(
                    category: "VM",
                    summary: "Booted Linux ARM64 guest (\(assets.sourceLabel))",
                    detail: "Zero NIC · Zero VirtioFS · vsock :5000/:5001/:5002 armed",
                    severity: .nominal
                )
            } catch {
                self.teardownSessionToDropChamber(message: error.localizedDescription)
            }
        }
    }

    /// Emergency Panic Switch (`⇧⌘K`): halts VM, closes all `vsock` FDs, and zeroizes host secret RAM.
    func emergencyKillAndZeroize() {
        NSSound.beep()
        teardownSessionToDropChamber(message: nil)
    }

    private func teardownSessionToDropChamber(message: String?) {
        vmController?.forceStop()
        vmController = nil

        bridge?.destroy()
        bridge = nil

        ptySink = nil
        bufferedEarlyPtyOutput.removeAll(keepingCapacity: false)
        pendingJitPrompts.removeAll()
        activeExfilAlert = nil
        guestReady = false
        phase = .dropChamber
        errorMessage = message

        // Re-scan workspace manifest so Drop Chamber stays fresh
        if let url = selectedWorkspaceURL {
            manifest = VaultCoreBridge.scanWorkspaceManifest(at: url)
        }
    }

    // MARK: - Terminal Binding (`SwiftTerm`)

    func bindTerminalOutputSink(_ sink: @escaping (Data) -> Void) {
        self.ptySink = sink
        if !bufferedEarlyPtyOutput.isEmpty {
            sink(bufferedEarlyPtyOutput)
            bufferedEarlyPtyOutput.removeAll(keepingCapacity: false)
        }
    }

    func sendTerminalInput(_ data: Data) {
        bridge?.writePtyStdin(data)
    }

    func resizeTerminal(cols: Int, rows: Int) {
        guard cols > 0, rows > 0 else { return }
        bridge?.resizePty(cols: UInt16(clamping: cols), rows: UInt16(clamping: rows))
    }

    func updateTerminalTitle(_ title: String) {
        let trimmed = title.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty {
            terminalTitle = trimmed
        }
    }

    private func deliverPtyOutput(_ chunk: Data) {
        if let sink = ptySink {
            sink(chunk)
        } else {
            bufferedEarlyPtyOutput.append(chunk)
        }
    }

    // MARK: - JIT Domain Approvals & Alert Dismissal

    func resolveTopJitPrompt(allowForSession: Bool) {
        guard let prompt = pendingJitPrompts.first else { return }
        resolveJitPrompt(prompt, allowForSession: allowForSession)
    }

    func resolveJitPrompt(_ prompt: JitPromptItem, allowForSession: Bool) {
        pendingJitPrompts.removeAll { $0.requestId == prompt.requestId }
        bridge?.resolveJit(requestId: prompt.requestId, allowForSession: allowForSession)
    }

    func dismissExfiltrationAlert() {
        activeExfilAlert = nil
    }

    #if DEBUG
    func simulateJitApprovalBanner() {
        let id = UInt64.random(in: 10_000...99_999)
        let key = manifest?.secrets.first?.envKey ?? "ACME_SECRET_KEY"
        handleCoreEvent(.jitApprovalRequested(requestId: id, envKey: key, targetHost: "api.acme.dev", timeoutSecs: 30))
    }

    func simulateExfiltrationKillSwitch() {
        let key = manifest?.secrets.first?.envKey ?? "STRIPE_LIVE_KEY"
        handleCoreEvent(.exfiltrationBlocked(
            envKey: key,
            targetHost: "api.anthropic.com",
            encoding: "raw",
            reason: "secret_in_request_body_or_unapproved_header"
        ))
    }
    #endif

    // MARK: - Event Handling from `vault-core`

    private func handleCoreEvent(_ event: VaultCoreEvent) {
        switch event {
        case let .sessionStarted(_, secretCount, caName, updatedManifest):
            manifest = updatedManifest
            lastStatusLine = "Armed \(secretCount) canaries · \(caName)"
            appendWireLog(
                category: "VAULT",
                summary: "Armed \(secretCount) length-preserving canaries",
                detail: caName,
                severity: .nominal
            )

        case let .vsockConnected(port, connId):
            appendWireLog(
                category: "VSOCK",
                summary: "Accepted guest stream on :\(port)",
                detail: "conn_id=\(connId) (O_NONBLOCK + kqueue)",
                severity: .nominal
            )

        case let .vsockClosed(port, connId):
            appendWireLog(
                category: "VSOCK",
                summary: "Closed guest stream on :\(port)",
                detail: "Released VZVirtioSocketConnection conn_id=\(connId)",
                severity: .nominal
            )

        case .guestReady:
            guestReady = true
            lastStatusLine = "Sealed · Guest PTY & CA trust active on vsock:5002"
            appendWireLog(
                category: "BOOT",
                summary: "Guest CA installed & PTY ready",
                detail: "SSL_CERT_FILE + NODE_EXTRA_CA_CERTS + git HTTPS rewrite active",
                severity: .nominal
            )

        case let .guestExited(exitCode):
            lastStatusLine = "Guest shell exited (\(exitCode))"
            teardownSessionToDropChamber(message: nil)

        case let .proxyConnectAllowed(host, port):
            lastStatusLine = "CONNECT \(host):\(port) → 200 OK"
            appendWireLog(
                category: "PROXY",
                summary: "CONNECT \(host):\(port)",
                detail: "DNS pinned · Host allowlisted",
                severity: .nominal
            )

        case let .proxyConnectDenied(host, port, reason):
            blockedCount += 1
            lastStatusLine = "Blocked CONNECT \(host):\(port) (\(reason))"
            appendWireLog(
                category: "BLOCK",
                summary: "Denied CONNECT \(host):\(port)",
                detail: reason,
                severity: .blocked
            )

        case let .secretSwapped(envKey, targetHost, location):
            swapCount += 1
            lastStatusLine = "✓ Swapped \(envKey) [\(location)] → \(targetHost)"
            appendWireLog(
                category: "SWAP",
                summary: "\(envKey) → \(targetHost)",
                detail: "Injected real value in \(location)",
                severity: .swap
            )

        case let .jitApprovalRequested(requestId, envKey, targetHost, timeoutSecs):
            let expires = Date().addingTimeInterval(TimeInterval(timeoutSecs))
            pendingJitPrompts.append(
                JitPromptItem(
                    requestId: requestId,
                    envKey: envKey,
                    targetHost: targetHost,
                    expiresAt: expires
                )
            )
            lastStatusLine = "Awaiting approval: \(envKey) → \(targetHost)"
            appendWireLog(
                category: "JIT",
                summary: "Paused \(envKey) → \(targetHost)",
                detail: "Waiting for session approval (\(timeoutSecs)s timeout)",
                severity: .warning
            )

        case let .jitApprovalResolved(_, envKey, targetHost, allowed):
            lastStatusLine = allowed
                ? "Approved \(envKey) → \(targetHost) for session"
                : "Blocked \(envKey) → \(targetHost)"
            appendWireLog(
                category: "JIT",
                summary: "\(allowed ? "Approved" : "Blocked") \(envKey) → \(targetHost)",
                detail: allowed ? "Bound for current VM session" : "Connection rejected",
                severity: allowed ? .swap : .blocked
            )

        case let .exfiltrationBlocked(envKey, targetHost, encoding, reason):
            blockedCount += 1
            NSSound.beep()
            activeExfilAlert = ExfiltrationAlertItem(
                timestamp: Date(),
                envKey: envKey,
                targetHost: targetHost,
                encoding: encoding,
                reason: reason
            )
            lastStatusLine = "▲ EXFIL BLOCKED: \(envKey) → \(targetHost)"
            appendWireLog(
                category: "KILL",
                summary: "Blocked \(envKey) → \(targetHost)",
                detail: "reason=\(reason) encoding=\(encoding)",
                severity: .blocked
            )

        case let .gitWriteBlocked(relativePath, operation):
            blockedCount += 1
            lastStatusLine = "Shielded .git write: \(operation) \(relativePath)"
            appendWireLog(
                category: "FS-9P",
                summary: "Blocked \(operation) on \(relativePath)",
                detail: "Returned EACCES to prevent host git hook RCE",
                severity: .blocked
            )

        case let .secretFileAccessBlocked(relativePath, operation):
            blockedCount += 1
            lastStatusLine = "Sealed key file blocked: \(operation) \(relativePath)"
            appendWireLog(
                category: "KEY-LOCK",
                summary: "Blocked \(operation) on \(relativePath)",
                detail: "Returned EACCES — private key/secret file never enters VM RAM",
                severity: .blocked
            )

        case let .escapeSequencesFiltered(count):
            filteredEscapesCount += count
            lastStatusLine = "Stripped \(count) dangerous PTY escape sequence(s)"
            appendWireLog(
                category: "PTY",
                summary: "Scrubbed \(count) unsafe escape query/OSC sequence(s)",
                detail: "Blocked OSC 52 / DCS / terminal-echo probe",
                severity: .warning
            )

        case let .mcpToolsPinned(server, toolCount):
            pinnedMcpTools = bridge?.pinnedMcpTools() ?? pinnedMcpTools
            lastStatusLine = "Pinned \(toolCount) MCP tool schema(s) for \(server)"
            appendWireLog(
                category: "MCP",
                summary: "Pinned \(toolCount) tool schema(s) for \(server)",
                detail: "SHA-256 definitions locked against mid-session rug-pulls",
                severity: .nominal
            )

        case let .mcpRugPullBlocked(server, toolName, reason):
            blockedCount += 1
            NSSound.beep()
            activeExfilAlert = ExfiltrationAlertItem(
                timestamp: Date(),
                envKey: "MCP:\(toolName)",
                targetHost: server,
                encoding: "jsonrpc",
                reason: reason
            )
            lastStatusLine = "▲ MCP RUG-PULL BLOCKED: \(server).\(toolName)"
            appendWireLog(
                category: "MCP-KILL",
                summary: "Blocked mutated MCP tool \(server).\(toolName)",
                detail: reason,
                severity: .blocked
            )

        case let .mcpToolJitRequested(requestId, server, toolName, argumentsPreview, timeoutSecs):
            let expires = Date().addingTimeInterval(TimeInterval(timeoutSecs))
            pendingJitPrompts.append(
                JitPromptItem(
                    requestId: requestId,
                    envKey: "MCP · \(server).\(toolName)",
                    targetHost: argumentsPreview,
                    expiresAt: expires
                )
            )
            lastStatusLine = "Awaiting MCP tool approval: \(server).\(toolName)"
            appendWireLog(
                category: "MCP-JIT",
                summary: "Paused \(server).\(toolName)",
                detail: argumentsPreview,
                severity: .warning
            )

        case let .mcpToolJitResolved(_, server, toolName, allowed):
            lastStatusLine = allowed
                ? "Approved MCP tool \(server).\(toolName) for session"
                : "Blocked MCP tool \(server).\(toolName)"
            appendWireLog(
                category: "MCP-JIT",
                summary: "\(allowed ? "Approved" : "Blocked") \(server).\(toolName)",
                detail: allowed ? "Authorized for current VM session" : "Tool call rejected",
                severity: allowed ? .swap : .blocked
            )

        case let .mcpToolCallAudited(direction, server, toolName, allowed):
            if !allowed {
                blockedCount += 1
            }
            appendWireLog(
                category: "MCP",
                summary: "\(allowed ? "Allowed" : "Denied") \(server).\(toolName)",
                detail: "direction=\(direction)",
                severity: allowed ? .nominal : .blocked
            )

        case .unknown:
            break
        }
    }

    private func resetSessionTelemetry() {
        guestReady = false
        swapCount = 0
        blockedCount = 0
        filteredEscapesCount = 0
        pendingJitPrompts.removeAll()
        activeExfilAlert = nil
        wireLog.removeAll()
        bootDiagnosticsLog = ""
        lastStatusLine = "Initializing ephemeral Root CA & canary vault…"
    }

    private func appendWireLog(
        category: String,
        summary: String,
        detail: String,
        severity: WireLogSeverity
    ) {
        wireLog.insert(
            WireLogEntry(
                timestamp: Date(),
                category: category,
                summary: summary,
                detail: detail,
                severity: severity
            ),
            at: 0
        )
        if wireLog.count > Self.maxWireLogEntries {
            wireLog.removeLast(wireLog.count - Self.maxWireLogEntries)
        }
    }

    // MARK: - Persistence Helpers

    private func persistSecurityBookmark(for url: URL) {
        guard let data = try? url.bookmarkData(
            options: [.withSecurityScope],
            includingResourceValuesForKeys: nil,
            relativeTo: nil
        ) else {
            return
        }
        recentVaults.removeAll { $0.path == url.path }
        recentVaults.insert(
            RecentVaultBookmark(
                name: url.lastPathComponent,
                path: url.path,
                bookmarkData: data,
                lastOpened: Date()
            ),
            at: 0
        )
        if recentVaults.count > 6 {
            recentVaults = Array(recentVaults.prefix(6))
        }
        saveRecentVaults()
    }

    private func loadRecentVaults() {
        guard let raw = UserDefaults.standard.data(forKey: Self.recentBookmarksKey),
              let decoded = try? JSONDecoder().decode([RecentVaultBookmark].self, from: raw)
        else {
            return
        }
        recentVaults = decoded
    }

    private func saveRecentVaults() {
        if let encoded = try? JSONEncoder().encode(recentVaults) {
            UserDefaults.standard.set(encoded, forKey: Self.recentBookmarksKey)
        }
    }

    private func releaseSecurityScopeIfNeeded() {
        if let scoped = activeSecurityScopedURL {
            scoped.stopAccessingSecurityScopedResource()
            activeSecurityScopedURL = nil
        }
    }

    // MARK: - Background `audit.jsonl` Tailer for Menu-Bar Guard

    private func startExternalAuditTailer() {
        guard let path = VaultCoreBridge.auditLogPath() else { return }
        if let attrs = try? FileManager.default.attributesOfItem(atPath: path),
           let size = attrs[.size] as? NSNumber
        {
            auditTailOffset = size.uint64Value
        }

        auditTailTimer = Timer.scheduledTimer(withTimeInterval: 2.0, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.pollExternalAuditLog()
            }
        }
    }

    private func pollExternalAuditLog() {
        guard let path = VaultCoreBridge.auditLogPath(),
              let fh = FileHandle(forReadingAtPath: path)
        else {
            return
        }
        defer { try? fh.close() }

        let endOffset = (try? fh.seekToEnd()) ?? 0
        if endOffset < auditTailOffset {
            auditTailOffset = 0
        }
        guard endOffset > auditTailOffset else { return }
        try? fh.seek(toOffset: auditTailOffset)
        guard let chunk = try? fh.readToEnd(), !chunk.isEmpty else { return }
        auditTailOffset = endOffset

        let myPid = Int(ProcessInfo.processInfo.processIdentifier)
        let text = String(decoding: chunk, as: UTF8.self)
        for line in text.split(separator: "\n") {
            guard let data = line.data(using: .utf8),
                  let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
                  let pid = (obj["pid"] as? NSNumber)?.intValue,
                  pid != myPid,
                  let ev = obj["event"] as? [String: Any],
                  let evType = ev["type"] as? String
            else {
                continue
            }
            let repo = URL(fileURLWithPath: (obj["workspace"] as? String) ?? "repo").lastPathComponent
            switch evType {
            case "secret_swapped":
                externalSwapCount += 1
                let key = (ev["env_key"] as? String) ?? "KEY"
                let host = (ev["target_host"] as? String) ?? "host"
                externalStatusSummary = "[\(repo)] ✓ Swapped \(key) → \(host)"
            case "exfiltration_blocked", "mcp_rug_pull_blocked", "git_write_blocked", "secret_file_access_blocked", "proxy_connect_denied":
                externalBlockedCount += 1
                externalStatusSummary = "[\(repo)] ▲ Blocked \(evType.replacingOccurrences(of: "_", with: " "))"
            case "mcp_tool_call_audited":
                let srv = (ev["server"] as? String) ?? "mcp"
                let tool = (ev["tool_name"] as? String) ?? "tool"
                externalStatusSummary = "[\(repo)] MCP \(srv).\(tool)"
            default:
                break
            }
        }
    }
}
