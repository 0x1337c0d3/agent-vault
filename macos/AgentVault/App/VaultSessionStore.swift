import AppKit
import Foundation
import Observation
import Virtualization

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
    var showSetupOnboardingSheet: Bool = false
    var showLicensesSheet: Bool = false
    var launchTarget: AgentLaunchTarget = .shell

    private(set) var policyDocument: WorkspacePolicyDocument?
    private(set) var ideConnectors: IdeConnectorBundle?
    private(set) var pinnedMcpTools: [String: [McpPinnedToolItem]] = [:]

    // Mac App Store Readiness, Persistent Disk, Host Permissions & Attribution State
    private(set) var hypervisorSupported: Bool = VZVirtualMachine.isSupported
    private(set) var toolsDiskStatus: ToolsDiskStatus?
    private(set) var guestAttribution: GuestAttributionManifest?
    private(set) var cliSymlinkInstalled: Bool = false
    private(set) var sshKeyReady: Bool = false
    private(set) var sshFolderAuthorized: Bool = false
    private(set) var claudeFolderAuthorized: Bool = false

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
    private static let onboardingCompletedKey = "com.agentvault.onboardingCompleted.v1"
    private static let sshDirBookmarkKey = "com.agentvault.hostBookmark.sshDir.v1"
    private static let claudeDirBookmarkKey = "com.agentvault.hostBookmark.claudeDir.v1"
    private static let localBinBookmarkKey = "com.agentvault.hostBookmark.localBinDir.v1"
    private static let maxWireLogEntries = 250

    init() {
        SparseDiskManager.configureSharedEnvironment()
        loadRecentVaults()
        refreshGuestAssets()
        refreshHostSetupStatus()
        startExternalAuditTailer()

        if !UserDefaults.standard.bool(forKey: Self.onboardingCompletedKey) {
            showSetupOnboardingSheet = true
        }
    }

    func refreshGuestAssets() {
        guestAssets = SparseDiskManager.locateGuestImageAssets()
        guestAttribution = SparseDiskManager.loadGuestAttributionManifest()
        toolsDiskStatus = SparseDiskManager.inspectToolsDiskStatus()
    }

    func markOnboardingCompleted() {
        UserDefaults.standard.set(true, forKey: Self.onboardingCompletedKey)
        showSetupOnboardingSheet = false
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
        switch target {
        case "claude_code":
            return VaultCoreBridge.installIdeConnector(target: "claude_code", at: url)

        case "claude_desktop":
            // Always install `<repo>/.mcp.json` + `<repo>/.claude/settings.local.json` first so
            // Claude Code Desktop (`</>` tab on "This computer") enforces PreToolUse `.env` & Bash guarding!
            let repoGuardPath = VaultCoreBridge.installIdeConnector(target: "claude_code", at: url)

            if let authDir = resolveHostDirectoryBookmark(key: Self.claudeDirBookmarkKey, expectedChildName: "Claude") {
                defer { authDir.base.stopAccessingSecurityScopedResource() }
                try? FileManager.default.createDirectory(at: authDir.target, withIntermediateDirectories: true)
                let dest = authDir.target.appendingPathComponent("claude_desktop_config.json", isDirectory: false)
                if let written = VaultCoreBridge.installIdeConnector(target: target, at: url, destinationFile: dest) {
                    refreshHostSetupStatus()
                    return "\(written) + .claude/settings.local.json"
                }
            }
            if let written = VaultCoreBridge.installIdeConnector(target: target, at: url) {
                refreshHostSetupStatus()
                return "\(written) + .claude/settings.local.json"
            }
            // Prompt once via NSOpenPanel to grant Mac App Store sandbox access to ~/Library/Application Support/Claude
            guard let granted = promptHostDirectoryAuthorization(
                key: Self.claudeDirBookmarkKey,
                preferredDir: VaultCoreBridge.realUserHomeDirectory()
                    .appendingPathComponent("Library/Application Support/Claude", isDirectory: true),
                expectedChildName: "Claude",
                title: "Authorize Claude Desktop Configuration Folder",
                prompt: "Authorize Claude Folder",
                message: "Allow Agent Vault to non-destructively register its MCP server in claude_desktop_config.json.",
                showsHiddenFiles: false
            ) else {
                return repoGuardPath
            }
            defer { granted.base.stopAccessingSecurityScopedResource() }
            try? FileManager.default.createDirectory(at: granted.target, withIntermediateDirectories: true)
            let dest = granted.target.appendingPathComponent("claude_desktop_config.json", isDirectory: false)
            if let written = VaultCoreBridge.installIdeConnector(target: target, at: url, destinationFile: dest) {
                refreshHostSetupStatus()
                return "\(written) + .claude/settings.local.json"
            }
            return repoGuardPath

        case "ssh_config":
            if let authDir = resolveHostDirectoryBookmark(key: Self.sshDirBookmarkKey, expectedChildName: ".ssh") {
                defer { authDir.base.stopAccessingSecurityScopedResource() }
                try? FileManager.default.createDirectory(at: authDir.target, withIntermediateDirectories: true)
                let dest = authDir.target.appendingPathComponent("config", isDirectory: false)
                if let written = VaultCoreBridge.installIdeConnector(target: target, at: url, destinationFile: dest) {
                    refreshHostSetupStatus()
                    return written
                }
            }
            if let written = VaultCoreBridge.installIdeConnector(target: target, at: url) {
                refreshHostSetupStatus()
                return written
            }
            guard let granted = promptHostDirectoryAuthorization(
                key: Self.sshDirBookmarkKey,
                preferredDir: VaultCoreBridge.realUserHomeDirectory().appendingPathComponent(".ssh", isDirectory: true),
                expectedChildName: ".ssh",
                title: "Authorize ~/.ssh Folder for Zero-NIC Remote-SSH",
                prompt: "Authorize ~/.ssh",
                message: "Allow Agent Vault to add Host entries (ProxyCommand agent-vault ssh-stdio) into ~/.ssh/config.",
                showsHiddenFiles: true
            ) else {
                return nil
            }
            defer { granted.base.stopAccessingSecurityScopedResource() }
            try? FileManager.default.createDirectory(at: granted.target, withIntermediateDirectories: true)
            let dest = granted.target.appendingPathComponent("config", isDirectory: false)
            let written = VaultCoreBridge.installIdeConnector(target: target, at: url, destinationFile: dest)
            refreshHostSetupStatus()
            return written

        default:
            return VaultCoreBridge.installIdeConnector(target: target, at: url)
        }
    }

    // MARK: - First-Run Onboarding & Host Permission Actions (MAS App Sandbox Friendly)

    func refreshHostSetupStatus() {
        hypervisorSupported = VZVirtualMachine.isSupported
        toolsDiskStatus = SparseDiskManager.inspectToolsDiskStatus()

        let fm = FileManager.default
        let realHome = VaultCoreBridge.realUserHomeDirectory()
        let localBinLink = realHome.appendingPathComponent(".local/bin/agent-vault", isDirectory: false)
        let usrLocalLink = URL(fileURLWithPath: "/usr/local/bin/agent-vault", isDirectory: false)
        cliSymlinkInstalled = fm.fileExists(atPath: localBinLink.path) || fm.fileExists(atPath: usrLocalLink.path)

        if let sharedDir = try? SparseDiskManager.appSupportDirectory() {
            let pubKey = sharedDir.appendingPathComponent("ssh/id_ed25519.pub", isDirectory: false)
            sshKeyReady = fm.fileExists(atPath: pubKey.path)
        } else {
            let fallbackPub = realHome.appendingPathComponent(".config/agent-vault/ssh/id_ed25519.pub", isDirectory: false)
            sshKeyReady = fm.fileExists(atPath: fallbackPub.path)
        }

        if let sshAuth = resolveHostDirectoryBookmark(key: Self.sshDirBookmarkKey, expectedChildName: ".ssh") {
            sshAuth.base.stopAccessingSecurityScopedResource()
            sshFolderAuthorized = true
        } else {
            sshFolderAuthorized = fm.isWritableFile(atPath: realHome.appendingPathComponent(".ssh", isDirectory: true).path)
        }

        if let claudeAuth = resolveHostDirectoryBookmark(key: Self.claudeDirBookmarkKey, expectedChildName: "Claude") {
            claudeAuth.base.stopAccessingSecurityScopedResource()
            claudeFolderAuthorized = true
        } else {
            let claudeDir = realHome.appendingPathComponent("Library/Application Support/Claude", isDirectory: true)
            claudeFolderAuthorized = fm.isWritableFile(atPath: claudeDir.path)
        }
    }

    func initializePersistentToolsDiskNow() -> Result<URL, Error> {
        do {
            let url = try SparseDiskManager.ensurePersistentToolsDisk()
            refreshGuestAssets()
            refreshHostSetupStatus()
            return .success(url)
        } catch {
            return .failure(error)
        }
    }

    func installCliSymlinkInLocalBin() -> String? {
        let fm = FileManager.default
        let cliSource = VaultCoreBridge.companionCliPath()
        guard cliSource.hasPrefix("/"), fm.isExecutableFile(atPath: cliSource) else {
            return nil
        }

        let realHome = VaultCoreBridge.realUserHomeDirectory()
        let defaultBinDir = realHome.appendingPathComponent(".local/bin", isDirectory: true)

        let writeSymlink: (URL) -> String? = { binDir in
            do {
                try fm.createDirectory(at: binDir, withIntermediateDirectories: true)
                let linkURL = binDir.appendingPathComponent("agent-vault", isDirectory: false)
                if fm.fileExists(atPath: linkURL.path) || (try? fm.destinationOfSymbolicLink(atPath: linkURL.path)) != nil {
                    try fm.removeItem(at: linkURL)
                }
                try fm.createSymbolicLink(atPath: linkURL.path, withDestinationPath: cliSource)
                return linkURL.path
            } catch {
                return nil
            }
        }

        if let auth = resolveHostDirectoryBookmark(key: Self.localBinBookmarkKey, expectedChildName: ".local/bin") {
            defer { auth.base.stopAccessingSecurityScopedResource() }
            if let path = writeSymlink(auth.target) {
                refreshHostSetupStatus()
                return path
            }
        }

        if let path = writeSymlink(defaultBinDir) {
            refreshHostSetupStatus()
            return path
        }

        guard let granted = promptHostDirectoryAuthorization(
            key: Self.localBinBookmarkKey,
            preferredDir: defaultBinDir,
            expectedChildName: ".local/bin",
            title: "Authorize ~/.local/bin for CLI Symlink",
            prompt: "Authorize Folder",
            message: "Select ~/.local/bin (or your home folder) so Agent Vault can link 'agent-vault' -> bundled CLI.",
            showsHiddenFiles: true
        ) else {
            return nil
        }
        defer { granted.base.stopAccessingSecurityScopedResource() }
        let path = writeSymlink(granted.target)
        refreshHostSetupStatus()
        return path
    }

    func prepareSshKeyAndAuthorizeConfig() -> String? {
        guard VaultCoreBridge.ensureHostSshPubkey() != nil else {
            return nil
        }
        refreshHostSetupStatus()

        if selectedWorkspaceURL != nil, let written = installIdeConnector(target: "ssh_config") {
            return "Ready · Updated \(written)"
        }

        if let existing = resolveHostDirectoryBookmark(key: Self.sshDirBookmarkKey, expectedChildName: ".ssh") {
            let targetPath = existing.target.path
            existing.base.stopAccessingSecurityScopedResource()
            refreshHostSetupStatus()
            return "Ed25519 key ready & \(targetPath) authorized"
        }

        guard let granted = promptHostDirectoryAuthorization(
            key: Self.sshDirBookmarkKey,
            preferredDir: VaultCoreBridge.realUserHomeDirectory().appendingPathComponent(".ssh", isDirectory: true),
            expectedChildName: ".ssh",
            title: "Authorize ~/.ssh Folder for Zero-NIC Remote-SSH",
            prompt: "Authorize ~/.ssh",
            message: "Grant one-time access to ~/.ssh so Agent Vault can configure Cursor, VS Code, Windsurf, and Zed Remote-SSH.",
            showsHiddenFiles: true
        ) else {
            return nil
        }
        let path = granted.target.path
        try? FileManager.default.createDirectory(at: granted.target, withIntermediateDirectories: true)
        granted.base.stopAccessingSecurityScopedResource()
        refreshHostSetupStatus()
        return "Ed25519 key ready & \(path) authorized"
    }

    func authorizeClaudeDesktopConfigFolder() -> String? {
        if selectedWorkspaceURL != nil, let written = installIdeConnector(target: "claude_desktop") {
            return "Connected · Updated \(written)"
        }

        if let existing = resolveHostDirectoryBookmark(key: Self.claudeDirBookmarkKey, expectedChildName: "Claude") {
            let targetPath = existing.target.path
            existing.base.stopAccessingSecurityScopedResource()
            refreshHostSetupStatus()
            return "Authorized \(targetPath)"
        }

        guard let granted = promptHostDirectoryAuthorization(
            key: Self.claudeDirBookmarkKey,
            preferredDir: VaultCoreBridge.realUserHomeDirectory()
                .appendingPathComponent("Library/Application Support/Claude", isDirectory: true),
            expectedChildName: "Claude",
            title: "Authorize Claude Desktop Configuration Folder",
            prompt: "Authorize Claude Folder",
            message: "Select ~/Library/Application Support/Claude (or Application Support) to enable 1-click Claude Desktop MCP setup.",
            showsHiddenFiles: false
        ) else {
            return nil
        }
        try? FileManager.default.createDirectory(at: granted.target, withIntermediateDirectories: true)
        let path = granted.target.path
        granted.base.stopAccessingSecurityScopedResource()
        refreshHostSetupStatus()
        return "Authorized \(path)"
    }

    private func promptHostDirectoryAuthorization(
        key: String,
        preferredDir: URL,
        expectedChildName: String,
        title: String,
        prompt: String,
        message: String,
        showsHiddenFiles: Bool
    ) -> (base: URL, target: URL)? {
        let fm = FileManager.default
        var initialDir = preferredDir
        while !fm.fileExists(atPath: initialDir.path) && initialDir.path != "/" {
            initialDir = initialDir.deletingLastPathComponent()
        }

        let panel = NSOpenPanel()
        panel.title = title
        panel.prompt = prompt
        panel.message = message
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.canCreateDirectories = true
        panel.allowsMultipleSelection = false
        panel.showsHiddenFiles = showsHiddenFiles
        panel.directoryURL = initialDir

        guard panel.runModal() == .OK, let chosen = panel.url else {
            return nil
        }

        if let data = try? chosen.bookmarkData(
            options: [.withSecurityScope],
            includingResourceValuesForKeys: nil,
            relativeTo: nil
        ) {
            UserDefaults.standard.set(data, forKey: key)
        }

        _ = chosen.startAccessingSecurityScopedResource()
        let targetDir = Self.resolveTargetSubdirectory(chosen: chosen, expectedChildName: expectedChildName)
        return (base: chosen, target: targetDir)
    }

    private func resolveHostDirectoryBookmark(
        key: String,
        expectedChildName: String
    ) -> (base: URL, target: URL)? {
        guard let data = UserDefaults.standard.data(forKey: key) else { return nil }
        var isStale = false
        guard let resolved = try? URL(
            resolvingBookmarkData: data,
            options: [.withSecurityScope],
            relativeTo: nil,
            bookmarkDataIsStale: &isStale
        ) else {
            UserDefaults.standard.removeObject(forKey: key)
            return nil
        }
        if isStale,
           let refreshed = try? resolved.bookmarkData(
               options: [.withSecurityScope],
               includingResourceValuesForKeys: nil,
               relativeTo: nil
           )
        {
            UserDefaults.standard.set(refreshed, forKey: key)
        }
        guard resolved.startAccessingSecurityScopedResource() else { return nil }
        let targetDir = Self.resolveTargetSubdirectory(chosen: resolved, expectedChildName: expectedChildName)
        return (base: resolved, target: targetDir)
    }

    private static func resolveTargetSubdirectory(chosen: URL, expectedChildName: String) -> URL {
        let stdPath = chosen.standardizedFileURL.path
        if stdPath.hasSuffix("/" + expectedChildName) {
            return chosen
        }
        // Handle e.g. user selecting `/Users/alice` when expectedChildName is `.local/bin` or `.ssh`,
        // or selecting `~/Library/Application Support` when expectedChildName is `Claude`.
        if expectedChildName == ".local/bin" && chosen.lastPathComponent == ".local" {
            return chosen.appendingPathComponent("bin", isDirectory: true)
        }
        return chosen.appendingPathComponent(expectedChildName, isDirectory: true)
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
        SparseDiskManager.mirrorAuthorizedWorkspaces(decoded)
    }

    private func saveRecentVaults() {
        if let encoded = try? JSONEncoder().encode(recentVaults) {
            UserDefaults.standard.set(encoded, forKey: Self.recentBookmarksKey)
        }
        SparseDiskManager.mirrorAuthorizedWorkspaces(recentVaults)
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
