import AppKit
import ServiceManagement
import SwiftUI

// MARK: - 1. One-Click Desktop & IDE Connectors Sheet

struct IdeConnectorsSheet: View {
    let store: VaultSessionStore
    @State private var selectedTab: ConnectorTab = .claudeDesktop
    @State private var statusBanner: String?
    @State private var isErrorBanner = false

    enum ConnectorTab: String, CaseIterable, Identifiable {
        case claudeDesktop = "Claude Desktop"
        case cursorVsCodeMcp = "Cursor & VS Code"
        case remoteSsh = "Remote-SSH"
        case stdioWrapper = "Zed & Stdio"

        var id: String { rawValue }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Connect Desktop App or IDE")
                        .font(.headline)
                        .foregroundStyle(.primary)
                    Text("Connect host editors and AI apps to the zero-NIC microVM without exposing raw `.env` secrets.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Done") {
                    store.showIdeConnectorsSheet = false
                }
                .keyboardShortcut(.cancelAction)
            }

            Picker("", selection: $selectedTab) {
                ForEach(ConnectorTab.allCases) { tab in
                    Text(tab.rawValue).tag(tab)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()

            if let bundle = store.ideConnectors {
                tabBody(bundle: bundle)
            } else {
                Text("Select a repository folder first to generate IDE connector configurations.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, minHeight: 200)
            }

            if let banner = statusBanner {
                HStack(spacing: 8) {
                    Image(systemName: isErrorBanner ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                        .foregroundStyle(isErrorBanner ? VaultTheme.statusWarning : VaultTheme.statusNominal)
                    Text(banner)
                        .font(.caption.monospaced())
                        .foregroundStyle(.primary)
                        .lineLimit(2)
                    Spacer()
                }
                .padding(10)
                .nativeCard(cornerRadius: 8)
            }
        }
        .padding(20)
        .frame(width: 640, height: 440)
        .onAppear {
            store.reloadPolicyAndConnectors()
        }
    }

    @ViewBuilder
    private func tabBody(bundle: IdeConnectorBundle) -> some View {
        switch selectedTab {
        case .claudeDesktop:
            VStack(alignment: .leading, spacing: 10) {
                Text("Installs `.mcp.json` + `.claude/settings.local.json` (`PreToolUse` hook blocking host `.env` reads & unsandboxed `Bash` in Claude Code Desktop's `</>` tab) and registers `\(bundle.serverKey)` in `claude_desktop_config.json`.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)

                codeBlock(
                    "# .claude/settings.local.json (Claude Code Desktop </> & CLI guard):\n"
                        + bundle.claudeCodeSettingsJson
                        + "\n\n# .mcp.json & claude_desktop_config.json:\n"
                        + bundle.claudeDesktopJson
                )

                HStack(spacing: 8) {
                    Button("Protect Repo in Claude Code & Desktop…") {
                        runInstall(target: "claude_desktop", fallbackCopy: bundle.claudeCodeSettingsJson, targetPath: bundle.claudeCodeSettingsPath)
                    }
                    .buttonStyle(.borderedProminent)

                    Button("Guard Repo Only (.claude + .mcp.json)") {
                        runInstall(target: "claude_code", fallbackCopy: bundle.claudeCodeSettingsJson, targetPath: bundle.claudeCodeSettingsPath)
                    }
                    .buttonStyle(.bordered)

                    Button("Copy JSON") {
                        copyToClipboard(bundle.claudeCodeSettingsJson, label: "Copied .claude/settings.local.json guard")
                    }
                    .buttonStyle(.bordered)

                    Spacer()
                }
            }

        case .cursorVsCodeMcp:
            VStack(alignment: .leading, spacing: 10) {
                Text("Writes a workspace-scoped `.cursor/mcp.json` or `.vscode/mcp.json` inside the selected repository while preserving existing MCP servers.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)

                codeBlock(bundle.cursorMcpJson)

                HStack(spacing: 8) {
                    Button("Install .cursor/mcp.json") {
                        runInstall(target: "cursor_mcp", fallbackCopy: bundle.cursorMcpJson, targetPath: bundle.cursorMcpPath)
                    }
                    .buttonStyle(.borderedProminent)

                    Button("Install .vscode/mcp.json") {
                        runInstall(target: "vscode_mcp", fallbackCopy: bundle.vscodeMcpJson, targetPath: bundle.vscodeMcpPath)
                    }
                    .buttonStyle(.bordered)

                    Button("Copy JSON") {
                        copyToClipboard(bundle.cursorMcpJson, label: "Copied MCP JSON snippet")
                    }
                    .buttonStyle(.bordered)

                    Spacer()
                }
            }

        case .remoteSsh:
            VStack(alignment: .leading, spacing: 10) {
                Text("Zero-NIC Remote-SSH (`sshd -i` over `vsock:5002`) for Cursor, VS Code, Windsurf, and Zed. Workspace mounts at `/work`; IDE server state persists across reboots on `/opt/agent-tools`.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)

                codeBlock(bundle.sshConfigEntry + "\n# Open in Cursor:\n" + bundle.cursorRemoteSshCommand)

                HStack(spacing: 8) {
                    Button("Install in ~/.ssh/config…") {
                        runInstall(target: "ssh_config", fallbackCopy: bundle.sshConfigEntry, targetPath: bundle.sshConfigPath)
                    }
                    .buttonStyle(.borderedProminent)

                    Button("Copy SSH Host Block") {
                        copyToClipboard(bundle.sshConfigEntry, label: "Copied ~/.ssh/config entry")
                    }
                    .buttonStyle(.bordered)

                    Button("Copy Cursor Launch Command") {
                        copyToClipboard(bundle.cursorRemoteSshCommand, label: "Copied Cursor Remote-SSH command")
                    }
                    .buttonStyle(.bordered)

                    Spacer()
                }
            }

        case .stdioWrapper:
            VStack(alignment: .leading, spacing: 10) {
                Text("Bidirectional raw `stdio` pipe (`agent-vault exec --stdio`) for Zed Agent Client Protocol (ACP), Codex App Server, or custom JSON-RPC IDE wrappers.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)

                codeBlock("# Zed ACP / Claude stream-json wrapper:\n\(bundle.zedAcpCommand)\n\n# OpenAI Codex App Server wrapper:\n\(bundle.codexStdioCommand)")

                HStack(spacing: 8) {
                    Button("Copy Claude Wrapper") {
                        copyToClipboard(bundle.zedAcpCommand, label: "Copied Claude stdio wrapper command")
                    }
                    .buttonStyle(.borderedProminent)

                    Button("Copy Codex Wrapper") {
                        copyToClipboard(bundle.codexStdioCommand, label: "Copied Codex App Server wrapper command")
                    }
                    .buttonStyle(.bordered)

                    Spacer()
                }
            }
        }
    }

    private func codeBlock(_ text: String) -> some View {
        ScrollView {
            Text(text)
                .font(.system(.caption, design: .monospaced))
                .foregroundStyle(.primary)
                .frame(maxWidth: .infinity, alignment: .leading)
                .textSelection(.enabled)
                .padding(12)
        }
        .frame(maxHeight: .infinity)
        .nativeCard(cornerRadius: 8, fill: VaultTheme.wellSurface)
    }

    private func runInstall(target: String, fallbackCopy: String, targetPath: String) {
        if let written = store.installIdeConnector(target: target) {
            isErrorBanner = false
            statusBanner = "Installed in \(written)"
        } else {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(fallbackCopy, forType: .string)
            isErrorBanner = true
            statusBanner = "Folder access cancelled — copied snippet to clipboard for \(targetPath)"
        }
    }

    private func copyToClipboard(_ text: String, label: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        isErrorBanner = false
        statusBanner = label
    }
}

// MARK: - 2. Visual Egress & MCP Policy Studio Sheet

struct PolicyStudioSheet: View {
    let store: VaultSessionStore

    @State private var activeTab: StudioTab = .egress
    @State private var egressMode: String = "extend"
    @State private var customAllowHosts: [String] = []
    @State private var customDenyHosts: [String] = []
    @State private var builtinHosts: [String] = []
    @State private var blockedPatterns: [String] = []
    @State private var mcpServers: [McpServerPolicyItem] = []

    @State private var newHostInput: String = ""
    @State private var builtinSearch: String = ""
    @State private var newPatternInput: String = ""

    @State private var draftMcpName: String = ""
    @State private var draftMcpTransport: String = "http"
    @State private var draftMcpEndpoint: String = ""
    @State private var draftMcpAuthEnv: String = ""
    @State private var draftMcpAllowTools: String = "list_*, get_*, search_*"
    @State private var draftMcpJitTools: String = "create_*, update_*"
    @State private var draftMcpDenyTools: String = "delete_*"

    @State private var saveBanner: String?

    enum StudioTab: String, CaseIterable, Identifiable {
        case egress = "Outbound Egress"
        case fileLocks = "Secret File Locks"
        case mcp = "MCP Servers"

        var id: String { rawValue }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Policy Studio — \(store.selectedWorkspaceURL?.lastPathComponent ?? "Workspace")")
                        .font(.headline)
                        .foregroundStyle(.primary)
                    Text("Configure `.agentvault.yaml` HTTPS egress domains, locked credential globs, and MCP server policies.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                Spacer()
            }

            Picker("", selection: $activeTab) {
                ForEach(StudioTab.allCases) { tab in
                    Text(tab.rawValue).tag(tab)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()

            Group {
                switch activeTab {
                case .egress:
                    egressTab
                case .fileLocks:
                    fileLocksTab
                case .mcp:
                    mcpTab
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            Divider()

            HStack {
                if let msg = saveBanner {
                    Text(msg)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Cancel") {
                    store.showPolicyStudioSheet = false
                }
                .keyboardShortcut(.cancelAction)

                Button("Save Policy") {
                    saveChanges()
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 680, height: 520)
        .onAppear {
            loadFromStore()
        }
    }

    // MARK: - Egress Tab

    private var egressTab: some View {
        VStack(alignment: .leading, spacing: 12) {
            Picker("Policy Mode", selection: $egressMode) {
                Text("Extend Built-in Defaults").tag("extend")
                Text("Strict Custom Allowlist Only").tag("replace")
            }
            .pickerStyle(.segmented)

            HStack(spacing: 8) {
                TextField("Add domain or wildcard suffix (e.g. api.mycorp.internal or *.staging.mycorp.com)", text: $newHostInput)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(.subheadline, design: .monospaced))
                    .onSubmit { addCustomHost() }

                Button("Add Host") { addCustomHost() }
                    .buttonStyle(.bordered)
                    .disabled(newHostInput.trimmingCharacters(in: .whitespaces).isEmpty)
            }

            HStack(alignment: .top, spacing: 12) {
                // Custom Allowed Hosts
                VStack(alignment: .leading, spacing: 6) {
                    Text("Custom Allowed (\(customAllowHosts.count))")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)

                    ScrollView {
                        VStack(spacing: 0) {
                            if customAllowHosts.isEmpty {
                                Text("No custom hosts added")
                                    .font(.caption)
                                    .foregroundStyle(.tertiary)
                                    .frame(maxWidth: .infinity, minHeight: 80)
                            } else {
                                ForEach(customAllowHosts, id: \.self) { h in
                                    HStack {
                                        Text(h)
                                            .font(.caption.monospaced())
                                            .foregroundStyle(.primary)
                                        Spacer()
                                        Button {
                                            customAllowHosts.removeAll { $0 == h }
                                        } label: {
                                            Image(systemName: "minus.circle.fill")
                                                .foregroundStyle(.secondary)
                                        }
                                        .buttonStyle(.borderless)
                                    }
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 6)
                                    Divider()
                                }
                            }
                        }
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .nativeCard(cornerRadius: 8, fill: VaultTheme.wellSurface)
                }

                // Built-in Defaults with 1-click Deny Toggle
                if egressMode == "extend" {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text("Built-in Defaults (\(builtinHosts.count - customDenyHosts.count)/\(builtinHosts.count))")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.secondary)
                            Spacer()
                            TextField("Filter…", text: $builtinSearch)
                                .textFieldStyle(.roundedBorder)
                                .controlSize(.small)
                                .frame(width: 120)
                        }

                        ScrollView {
                            LazyVStack(spacing: 0) {
                                ForEach(filteredBuiltins, id: \.self) { host in
                                    let isDenied = customDenyHosts.contains(host)
                                    HStack {
                                        Text(host)
                                            .font(.caption.monospaced())
                                            .foregroundStyle(isDenied ? .secondary : .primary)
                                            .strikethrough(isDenied)
                                        Spacer()
                                        Button(isDenied ? "Blocked" : "Allowed") {
                                            if isDenied {
                                                customDenyHosts.removeAll { $0 == host }
                                            } else {
                                                customDenyHosts.append(host)
                                            }
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.mini)
                                        .tint(isDenied ? VaultTheme.statusDanger : nil)
                                    }
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 5)
                                    Divider()
                                }
                            }
                        }
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                        .nativeCard(cornerRadius: 8, fill: VaultTheme.wellSurface)
                    }
                }
            }
        }
    }

    private var filteredBuiltins: [String] {
        let q = builtinSearch.trimmingCharacters(in: .whitespaces).lowercased()
        if q.isEmpty { return builtinHosts }
        return builtinHosts.filter { $0.lowercased().contains(q) }
    }

    // MARK: - File Locks Tab

    private var fileLocksTab: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Files matching these patterns return `EACCES` on both read and write inside `/work` and `agent-vault mcp` (in addition to built-in `*.key`, private `*.pem`, `id_*`, `*.p12`, and `*.tfstate*` shields).")
                .font(.subheadline)
                .foregroundStyle(.secondary)

            HStack(spacing: 8) {
                TextField("Add glob pattern (e.g. config/master.json or secrets/*)", text: $newPatternInput)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(.subheadline, design: .monospaced))
                    .onSubmit { addBlockedPattern() }

                Button("Add Pattern") { addBlockedPattern() }
                    .buttonStyle(.bordered)
                    .disabled(newPatternInput.trimmingCharacters(in: .whitespaces).isEmpty)
            }

            ScrollView {
                VStack(spacing: 0) {
                    if blockedPatterns.isEmpty {
                        Text("No custom file lock patterns configured")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .frame(maxWidth: .infinity, minHeight: 120)
                    } else {
                        ForEach(blockedPatterns, id: \.self) { pat in
                            HStack(spacing: 8) {
                                Image(systemName: "lock.fill")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                Text(pat)
                                    .font(.system(.subheadline, design: .monospaced))
                                    .foregroundStyle(.primary)
                                Spacer()
                                Button {
                                    blockedPatterns.removeAll { $0 == pat }
                                } label: {
                                    Image(systemName: "trash")
                                        .foregroundStyle(.secondary)
                                }
                                .buttonStyle(.borderless)
                            }
                            .padding(.horizontal, 12)
                            .padding(.vertical, 8)
                            Divider()
                        }
                    }
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .nativeCard(cornerRadius: 8, fill: VaultTheme.wellSurface)
        }
    }

    // MARK: - MCP Servers & Pins Tab

    private var mcpTab: some View {
        VStack(alignment: .leading, spacing: 10) {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    TextField("Name (e.g. linear)", text: $draftMcpName)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 125)

                    Picker("", selection: $draftMcpTransport) {
                        Text("HTTP").tag("http")
                        Text("stdio").tag("stdio")
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                    .frame(width: 105)

                    TextField(
                        draftMcpTransport == "http" ? "https://mcp.example.com/mcp" : "Command (e.g. npx -y @pkg/mcp)",
                        text: $draftMcpEndpoint
                    )
                    .textFieldStyle(.roundedBorder)
                    .font(.system(.caption, design: .monospaced))

                    TextField(draftMcpTransport == "http" ? "AUTH_ENV_KEY" : "PASS_ENV_KEY", text: $draftMcpAuthEnv)
                        .textFieldStyle(.roundedBorder)
                        .font(.system(.caption, design: .monospaced))
                        .frame(width: 125)

                    Button("Add") { addMcpServer() }
                        .buttonStyle(.borderedProminent)
                        .disabled(draftMcpName.trimmingCharacters(in: .whitespaces).isEmpty || draftMcpEndpoint.trimmingCharacters(in: .whitespaces).isEmpty)
                }

                HStack(spacing: 8) {
                    TextField("Allow globs", text: $draftMcpAllowTools)
                    TextField("JIT globs", text: $draftMcpJitTools)
                    TextField("Deny globs", text: $draftMcpDenyTools)
                }
                .textFieldStyle(.roundedBorder)
                .controlSize(.small)
                .font(.caption.monospaced())
            }
            .padding(12)
            .nativeCard(cornerRadius: 10)

            ScrollView {
                VStack(alignment: .leading, spacing: 8) {
                    if mcpServers.isEmpty {
                        Text("No repository MCP servers configured in `.agentvault`")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .frame(maxWidth: .infinity, minHeight: 110)
                    } else {
                        ForEach(mcpServers) { srv in
                            VStack(alignment: .leading, spacing: 4) {
                                HStack {
                                    Text(srv.name)
                                        .font(.subheadline.monospaced().weight(.semibold))
                                        .foregroundStyle(.primary)
                                    Text(srv.transport.uppercased())
                                        .font(.caption2.weight(.medium))
                                        .foregroundStyle(.secondary)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 1)
                                        .background(VaultTheme.subtleFill, in: Capsule())
                                    Text(srv.transport == "http" ? srv.url : ([srv.command] + srv.args).joined(separator: " "))
                                        .font(.caption.monospaced())
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                    Spacer()
                                    Button {
                                        mcpServers.removeAll { $0.name == srv.name }
                                    } label: {
                                        Image(systemName: "trash")
                                            .foregroundStyle(.secondary)
                                    }
                                    .buttonStyle(.borderless)
                                }

                                Text("Allow: \(srv.allowTools.joined(separator: ", ")) · JIT: \(srv.jitTools.joined(separator: ", ")) · Deny: \(srv.denyTools.joined(separator: ", "))")
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(.secondary)

                                if let pins = store.pinnedMcpTools[srv.name.lowercased()], !pins.isEmpty {
                                    Text("Pinned SHA-256 schemas (\(pins.count)): " + pins.map { "\($0.name) [\($0.sha256Pin.prefix(8))]" }.joined(separator: ", "))
                                        .font(.caption2.monospaced())
                                        .foregroundStyle(VaultTheme.statusNominal)
                                }
                            }
                            .padding(10)
                            .nativeCard(cornerRadius: 8)
                        }
                    }
                }
                .padding(8)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .nativeCard(cornerRadius: 8, fill: VaultTheme.wellSurface)
        }
    }

    // MARK: - Helpers

    private func loadFromStore() {
        store.reloadPolicyAndConnectors()
        guard let doc = store.policyDocument else { return }
        egressMode = doc.egressMode
        builtinHosts = doc.builtinHosts
        customAllowHosts = doc.customAllowHosts
        customDenyHosts = doc.customDenyHosts
        blockedPatterns = doc.blockedFilePatterns
        mcpServers = doc.mcpServers
    }

    private func addCustomHost() {
        let h = newHostInput.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !h.isEmpty, !customAllowHosts.contains(h) else { return }
        customAllowHosts.append(h)
        newHostInput = ""
    }

    private func addBlockedPattern() {
        let p = newPatternInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !p.isEmpty, !blockedPatterns.contains(p) else { return }
        blockedPatterns.append(p)
        newPatternInput = ""
    }

    private func addMcpServer() {
        let name = draftMcpName.trimmingCharacters(in: .whitespacesAndNewlines)
        let ep = draftMcpEndpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty, !ep.isEmpty else { return }

        let parseCsv: (String) -> [String] = { raw in
            raw.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        }
        let envKey = draftMcpAuthEnv.trimmingCharacters(in: .whitespacesAndNewlines)

        let item: McpServerPolicyItem
        if draftMcpTransport == "stdio" {
            let parts = ep.split(separator: " ").map(String.init)
            let cmd = parts.first ?? ep
            let args = Array(parts.dropFirst())
            item = McpServerPolicyItem(
                name: name,
                transport: "stdio",
                url: "",
                authEnv: "",
                command: cmd,
                args: args,
                passEnv: envKey.isEmpty ? [] : [envKey],
                allowTools: parseCsv(draftMcpAllowTools),
                jitTools: parseCsv(draftMcpJitTools),
                denyTools: parseCsv(draftMcpDenyTools)
            )
        } else {
            item = McpServerPolicyItem(
                name: name,
                transport: "http",
                url: ep,
                authEnv: envKey,
                command: "",
                args: [],
                passEnv: [],
                allowTools: parseCsv(draftMcpAllowTools),
                jitTools: parseCsv(draftMcpJitTools),
                denyTools: parseCsv(draftMcpDenyTools)
            )
        }

        mcpServers.removeAll { $0.name == name }
        mcpServers.append(item)
        draftMcpName = ""
        draftMcpEndpoint = ""
        draftMcpAuthEnv = ""
    }

    private func saveChanges() {
        let update = WorkspacePolicyUpdate(
            egressMode: egressMode,
            customAllowHosts: customAllowHosts,
            customDenyHosts: customDenyHosts,
            blockedFilePatterns: blockedPatterns,
            mcpServers: mcpServers
        )
        if store.saveWorkspacePolicy(update) {
            saveBanner = "Saved .agentvault.yaml & .agentvault policies"
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.45) {
                store.showPolicyStudioSheet = false
            }
        } else {
            saveBanner = "Failed to save policy files — check folder permissions."
        }
    }
}

// MARK: - 3. Menu-Bar Companion Guard (`MenuBarExtra`)

struct MenuBarGuardView: View {
    let store: VaultSessionStore
    @Environment(\.openWindow) private var openWindow
    @Environment(\.dismiss) private var dismiss
    @State private var launchAtLogin: Bool = SMAppService.mainApp.status == .enabled

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                StatusDot(
                    color: store.activeExfilAlert != nil
                        ? VaultTheme.statusDanger
                        : (!store.pendingJitPrompts.isEmpty ? VaultTheme.statusWarning : VaultTheme.statusNominal)
                )
                Text(store.phase == .dropChamber ? "Agent Vault" : "Active · \(store.selectedWorkspaceURL?.lastPathComponent ?? "Sandbox")")
                    .font(.headline)
                    .foregroundStyle(.primary)
                Spacer()
                Text(store.phase == .dropChamber ? "Standby" : "Running")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            HStack(spacing: 14) {
                Label("\(store.swapCount + store.externalSwapCount) Swaps", systemImage: "arrow.left.arrow.right")
                    .foregroundStyle(.secondary)
                Label("\(store.blockedCount + store.externalBlockedCount) Blocked", systemImage: "exclamationmark.shield")
                    .foregroundStyle((store.blockedCount + store.externalBlockedCount) > 0 ? VaultTheme.statusDanger : .secondary)
            }
            .font(.caption)

            Text(store.phase != .dropChamber ? store.lastStatusLine : store.externalStatusSummary)
                .font(.caption2.monospaced())
                .foregroundStyle(.secondary)
                .lineLimit(2)

            if let prompt = store.pendingJitPrompts.first {
                Divider()
                VStack(alignment: .leading, spacing: 6) {
                    Text("Approval Needed")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(VaultTheme.statusWarning)
                    Text("\(prompt.envKey) → \(prompt.targetHost)")
                        .font(.caption.monospaced())
                        .foregroundStyle(.primary)
                        .lineLimit(2)
                    HStack(spacing: 8) {
                        Button("Block") {
                            store.resolveJitPrompt(prompt, allowForSession: false)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)

                        Button("Allow for Session") {
                            store.resolveJitPrompt(prompt, allowForSession: true)
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                    }
                }
            }

            Divider()

            Toggle(isOn: Binding(
                get: { launchAtLogin },
                set: { enabled in
                    do {
                        if enabled {
                            try SMAppService.mainApp.register()
                        } else {
                            try SMAppService.mainApp.unregister()
                        }
                        launchAtLogin = SMAppService.mainApp.status == .enabled
                    } catch {
                        launchAtLogin = SMAppService.mainApp.status == .enabled
                    }
                }
            )) {
                Text("Launch at Login")
                    .font(.subheadline)
            }
            .toggleStyle(.switch)
            .controlSize(.small)

            Divider()

            HStack {
                Button("Open Window") {
                    openWindow(id: "main")
                    NSApp.activate(ignoringOtherApps: true)
                    dismiss()
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)

                if store.phase != .dropChamber {
                    Button("Stop VM", role: .destructive) {
                        store.emergencyKillAndZeroize()
                    }
                    .buttonStyle(.bordered)
                    .tint(VaultTheme.statusDanger)
                    .controlSize(.small)
                }

                Spacer()

                Button("Quit") {
                    if store.phase != .dropChamber {
                        store.emergencyKillAndZeroize()
                    }
                    NSApplication.shared.terminate(nil)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
        }
        .padding(14)
        .frame(width: 320)
        .onAppear {
            launchAtLogin = SMAppService.mainApp.status == .enabled
        }
    }
}
