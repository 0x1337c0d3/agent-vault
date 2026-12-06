import AppKit
import SwiftUI

// MARK: - 1. One-Click Desktop & IDE Connectors Sheet

struct IdeConnectorsSheet: View {
    let store: VaultSessionStore
    @State private var selectedTab: ConnectorTab = .claudeDesktop
    @State private var statusBanner: String?
    @State private var isErrorBanner = false

    enum ConnectorTab: String, CaseIterable, Identifiable {
        case claudeDesktop = "Claude Desktop"
        case cursorVsCodeMcp = "Cursor / VS Code MCP"
        case remoteSsh = "Remote-SSH"
        case stdioWrapper = "Zed ACP / Stdio"

        var id: String { rawValue }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Connect Desktop App or IDE")
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(.white)
                    Text("Drive the zero-NIC microVM from native host GUIs without exposing raw .env secrets.")
                        .font(.system(size: 11.5))
                        .foregroundStyle(VaultTheme.mutedText)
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
                Text("Select a repository folder first to generate IDE connector snippets.")
                    .font(.system(size: 12))
                    .foregroundStyle(VaultTheme.mutedText)
                    .frame(maxWidth: .infinity, minHeight: 200)
            }

            if let banner = statusBanner {
                HStack(spacing: 8) {
                    Image(systemName: isErrorBanner ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                        .foregroundStyle(isErrorBanner ? VaultTheme.jitAmber : VaultTheme.sealEmerald)
                    Text(banner)
                        .font(.system(size: 11.5, design: .monospaced))
                        .foregroundStyle(.white.opacity(0.92))
                        .lineLimit(2)
                    Spacer()
                }
                .padding(10)
                .machinedCard(cornerRadius: 8, fill: VaultTheme.elevatedSurface)
            }
        }
        .padding(18)
        .frame(width: 640, height: 440)
        .background(VaultTheme.canvasBackground)
        .onAppear {
            store.reloadPolicyAndConnectors()
        }
    }

    @ViewBuilder
    private func tabBody(bundle: IdeConnectorBundle) -> some View {
        switch selectedTab {
        case .claudeDesktop:
            VStack(alignment: .leading, spacing: 10) {
                Text("Registers `\(bundle.serverKey)` in Claude Desktop (`claude_desktop_config.json`) exposing sandboxed `bash`, `read_file`, `write_file`, `edit_file`, `glob`, `grep`, and `vault_status`.")
                    .font(.system(size: 11.5))
                    .foregroundStyle(VaultTheme.mutedText)

                codeBlock(bundle.claudeDesktopJson)

                HStack(spacing: 10) {
                    actionButton("Install into Claude Desktop", primary: true) {
                        runInstall(target: "claude_desktop", fallbackCopy: bundle.claudeDesktopJson, targetPath: bundle.claudeDesktopConfigPath)
                    }
                    actionButton("Copy JSON", primary: false) {
                        copyToClipboard(bundle.claudeDesktopJson, label: "Copied Claude Desktop JSON snippet")
                    }
                    Spacer()
                }
            }

        case .cursorVsCodeMcp:
            VStack(alignment: .leading, spacing: 10) {
                Text("Writes a workspace-scoped `.cursor/mcp.json` or `.vscode/mcp.json` inside the selected repository without clobbering existing MCP servers.")
                    .font(.system(size: 11.5))
                    .foregroundStyle(VaultTheme.mutedText)

                codeBlock(bundle.cursorMcpJson)

                HStack(spacing: 10) {
                    actionButton("Install .cursor/mcp.json", primary: true) {
                        runInstall(target: "cursor_mcp", fallbackCopy: bundle.cursorMcpJson, targetPath: bundle.cursorMcpPath)
                    }
                    actionButton("Install .vscode/mcp.json", primary: false) {
                        runInstall(target: "vscode_mcp", fallbackCopy: bundle.vscodeMcpJson, targetPath: bundle.vscodeMcpPath)
                    }
                    actionButton("Copy JSON", primary: false) {
                        copyToClipboard(bundle.cursorMcpJson, label: "Copied MCP JSON snippet")
                    }
                    Spacer()
                }
            }

        case .remoteSsh:
            VStack(alignment: .leading, spacing: 10) {
                Text("Zero-NIC Remote-SSH (`sshd -i` over `vsock:5002`) for Cursor, VS Code, Windsurf, and Zed. Workspace mounts at `/work`; IDE server state persists across reboots on `/opt/agent-tools`.")
                    .font(.system(size: 11.5))
                    .foregroundStyle(VaultTheme.mutedText)

                codeBlock(bundle.sshConfigEntry + "\n# Open in Cursor:\n" + bundle.cursorRemoteSshCommand)

                HStack(spacing: 10) {
                    actionButton("Install ~/.ssh/config Entry", primary: true) {
                        runInstall(target: "ssh_config", fallbackCopy: bundle.sshConfigEntry, targetPath: bundle.sshConfigPath)
                    }
                    actionButton("Copy SSH Host Block", primary: false) {
                        copyToClipboard(bundle.sshConfigEntry, label: "Copied ~/.ssh/config entry")
                    }
                    actionButton("Copy Cursor Launch Cmd", primary: false) {
                        copyToClipboard(bundle.cursorRemoteSshCommand, label: "Copied Cursor Remote-SSH command")
                    }
                    Spacer()
                }
            }

        case .stdioWrapper:
            VStack(alignment: .leading, spacing: 10) {
                Text("Bidirectional raw `stdio` pipe (`agent-vault exec --stdio`) for Zed Agent Client Protocol (ACP), Codex App Server, or custom JSON-RPC IDE wrappers.")
                    .font(.system(size: 11.5))
                    .foregroundStyle(VaultTheme.mutedText)

                codeBlock("# Zed ACP / Claude stream-json wrapper:\n\(bundle.zedAcpCommand)\n\n# OpenAI Codex App Server wrapper:\n\(bundle.codexStdioCommand)")

                HStack(spacing: 10) {
                    actionButton("Copy Claude Wrapper", primary: true) {
                        copyToClipboard(bundle.zedAcpCommand, label: "Copied Claude stdio wrapper command")
                    }
                    actionButton("Copy Codex Wrapper", primary: false) {
                        copyToClipboard(bundle.codexStdioCommand, label: "Copied Codex App Server wrapper command")
                    }
                    Spacer()
                }
            }
        }
    }

    private func codeBlock(_ text: String) -> some View {
        ScrollView {
            Text(text)
                .font(.system(size: 11.5, design: .monospaced))
                .foregroundStyle(.white.opacity(0.9))
                .frame(maxWidth: .infinity, alignment: .leading)
                .textSelection(.enabled)
                .padding(12)
        }
        .frame(maxHeight: .infinity)
        .machinedCard(cornerRadius: 9, fill: VaultTheme.chamberWell)
    }

    private func actionButton(_ label: String, primary: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(label)
                .font(.system(size: 12, weight: primary ? .semibold : .medium))
                .foregroundStyle(primary ? .black : .white)
                .padding(.horizontal, 12)
                .padding(.vertical, 7)
                .background(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(primary ? VaultTheme.sealEmerald : VaultTheme.elevatedSurface)
                )
        }
        .buttonStyle(.plain)
    }

    private func runInstall(target: String, fallbackCopy: String, targetPath: String) {
        if let written = store.installIdeConnector(target: target) {
            isErrorBanner = false
            statusBanner = "Installed into \(written)"
        } else {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(fallbackCopy, forType: .string)
            isErrorBanner = true
            statusBanner = "App Sandbox blocked direct write outside workspace — copied snippet to clipboard for \(targetPath)"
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
        case egress = "Outbound Egress (.agentvault.yaml)"
        case fileLocks = "Secret File Locks (.agentvault)"
        case mcp = "MCP Servers & Pins"

        var id: String { rawValue }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Vault Policy Studio — \(store.selectedWorkspaceURL?.lastPathComponent ?? "Workspace")")
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(.white)
                    Text("Configure HTTPS egress domains, custom locked credential globs, and MCP server policies.")
                        .font(.system(size: 11.5))
                        .foregroundStyle(VaultTheme.mutedText)
                }
                Spacer()
                Button("Cancel") {
                    store.showPolicyStudioSheet = false
                }
                .keyboardShortcut(.cancelAction)

                Button {
                    saveChanges()
                } label: {
                    Text("Save Policy")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(.black)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 6)
                        .background(VaultTheme.sealEmerald, in: RoundedRectangle(cornerRadius: 7, style: .continuous))
                }
                .buttonStyle(.plain)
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

            if let msg = saveBanner {
                Text(msg)
                    .font(.system(size: 11.5, design: .monospaced))
                    .foregroundStyle(VaultTheme.sealEmerald)
            }
        }
        .padding(18)
        .frame(width: 680, height: 500)
        .background(VaultTheme.canvasBackground)
        .onAppear {
            loadFromStore()
        }
    }

    // MARK: - Egress Tab

    private var egressTab: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 12) {
                Text("Mode:")
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(.white)
                Picker("", selection: $egressMode) {
                    Text("Extend Built-in Defaults").tag("extend")
                    Text("Replace Defaults (Strict Custom Only)").tag("replace")
                }
                .pickerStyle(.segmented)
                .frame(width: 360)
                Spacer()
            }

            HStack(spacing: 8) {
                TextField("Add domain or suffix (e.g. api.mycorp.internal or *.staging.mycorp.com)", text: $newHostInput)
                    .textFieldStyle(.plain)
                    .font(.system(size: 12, design: .monospaced))
                    .foregroundStyle(.white)
                    .padding(8)
                    .machinedCard(cornerRadius: 7, fill: VaultTheme.chamberWell)
                    .onSubmit { addCustomHost() }

                Button("Add Host") { addCustomHost() }
                    .buttonStyle(.plain)
                    .font(.system(size: 11.5, weight: .semibold))
                    .foregroundStyle(.white)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    .machinedCard(cornerRadius: 7, fill: VaultTheme.elevatedSurface)
            }

            HStack(alignment: .top, spacing: 12) {
                // Custom Allowed Hosts
                VStack(alignment: .leading, spacing: 6) {
                    Text("CUSTOM ALLOWED (\(customAllowHosts.count))")
                        .font(.system(size: 10, weight: .semibold, design: .monospaced))
                        .foregroundStyle(VaultTheme.swapCyan)

                    ScrollView {
                        VStack(spacing: 4) {
                            ForEach(customAllowHosts, id: \.self) { h in
                                HStack {
                                    Text(h)
                                        .font(.system(size: 11.5, design: .monospaced))
                                        .foregroundStyle(.white)
                                    Spacer()
                                    Button {
                                        customAllowHosts.removeAll { $0 == h }
                                    } label: {
                                        Image(systemName: "xmark.circle.fill")
                                            .foregroundStyle(VaultTheme.mutedText)
                                    }
                                    .buttonStyle(.plain)
                                }
                                .padding(.horizontal, 8)
                                .padding(.vertical, 5)
                                .machinedCard(cornerRadius: 6, fill: VaultTheme.cardSurface)
                            }
                        }
                    }
                    .padding(8)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .machinedCard(cornerRadius: 9, fill: VaultTheme.chamberWell)
                }

                // Built-in Defaults with 1-click Deny Toggle
                if egressMode == "extend" {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text("BUILT-IN DEFAULTS (\(builtinHosts.count - customDenyHosts.count)/\(builtinHosts.count) ACTIVE)")
                                .font(.system(size: 10, weight: .semibold, design: .monospaced))
                                .foregroundStyle(VaultTheme.mutedText)
                            Spacer()
                            TextField("Filter…", text: $builtinSearch)
                                .textFieldStyle(.plain)
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(.white)
                                .frame(width: 110)
                        }

                        ScrollView {
                            LazyVStack(spacing: 4) {
                                ForEach(filteredBuiltins, id: \.self) { host in
                                    let isDenied = customDenyHosts.contains(host)
                                    HStack {
                                        Text(host)
                                            .font(.system(size: 11, design: .monospaced))
                                            .foregroundStyle(isDenied ? VaultTheme.killCrimson : .white.opacity(0.85))
                                            .strikethrough(isDenied)
                                        Spacer()
                                        Button(isDenied ? "Denied" : "Allowed") {
                                            if isDenied {
                                                customDenyHosts.removeAll { $0 == host }
                                            } else {
                                                customDenyHosts.append(host)
                                            }
                                        }
                                        .buttonStyle(.plain)
                                        .font(.system(size: 10, weight: .semibold, design: .monospaced))
                                        .foregroundStyle(isDenied ? VaultTheme.killCrimson : VaultTheme.sealEmerald)
                                    }
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 4)
                                    .machinedCard(cornerRadius: 6, fill: VaultTheme.cardSurface)
                                }
                            }
                        }
                        .padding(8)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                        .machinedCard(cornerRadius: 9, fill: VaultTheme.chamberWell)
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
                .font(.system(size: 11.5))
                .foregroundStyle(VaultTheme.mutedText)

            HStack(spacing: 8) {
                TextField("Add glob pattern (e.g. config/master.json or secrets/*)", text: $newPatternInput)
                    .textFieldStyle(.plain)
                    .font(.system(size: 12, design: .monospaced))
                    .foregroundStyle(.white)
                    .padding(8)
                    .machinedCard(cornerRadius: 7, fill: VaultTheme.chamberWell)
                    .onSubmit { addBlockedPattern() }

                Button("Add Pattern") { addBlockedPattern() }
                    .buttonStyle(.plain)
                    .font(.system(size: 11.5, weight: .semibold))
                    .foregroundStyle(.white)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    .machinedCard(cornerRadius: 7, fill: VaultTheme.elevatedSurface)
            }

            ScrollView {
                VStack(spacing: 5) {
                    ForEach(blockedPatterns, id: \.self) { pat in
                        HStack {
                            Image(systemName: "lock.fill")
                                .font(.system(size: 11))
                                .foregroundStyle(VaultTheme.jitAmber)
                            Text(pat)
                                .font(.system(size: 12, design: .monospaced))
                                .foregroundStyle(.white)
                            Spacer()
                            Button {
                                blockedPatterns.removeAll { $0 == pat }
                            } label: {
                                Image(systemName: "trash")
                                    .foregroundStyle(VaultTheme.mutedText)
                            }
                            .buttonStyle(.plain)
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .machinedCard(cornerRadius: 7, fill: VaultTheme.cardSurface)
                    }
                }
            }
            .padding(8)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .machinedCard(cornerRadius: 9, fill: VaultTheme.chamberWell)
        }
    }

    // MARK: - MCP Servers & Pins Tab

    private var mcpTab: some View {
        VStack(alignment: .leading, spacing: 10) {
            // Quick Add Server Row
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 8) {
                    TextField("Name (e.g. linear)", text: $draftMcpName)
                        .frame(width: 115)
                        .textFieldStyle(.plain)
                        .font(.system(size: 11.5, design: .monospaced))
                        .foregroundStyle(.white)
                        .padding(6)
                        .machinedCard(cornerRadius: 6, fill: VaultTheme.chamberWell)

                    Picker("", selection: $draftMcpTransport) {
                        Text("HTTP").tag("http")
                        Text("stdio").tag("stdio")
                    }
                    .pickerStyle(.segmented)
                    .frame(width: 110)

                    TextField(draftMcpTransport == "http" ? "https://mcp.example.com/mcp" : "Command (e.g. npx -y @pkg/mcp)", text: $draftMcpEndpoint)
                        .textFieldStyle(.plain)
                        .font(.system(size: 11.5, design: .monospaced))
                        .foregroundStyle(.white)
                        .padding(6)
                        .machinedCard(cornerRadius: 6, fill: VaultTheme.chamberWell)

                    TextField(draftMcpTransport == "http" ? "AUTH_ENV_KEY" : "PASS_ENV_KEY", text: $draftMcpAuthEnv)
                        .frame(width: 120)
                        .textFieldStyle(.plain)
                        .font(.system(size: 11.5, design: .monospaced))
                        .foregroundStyle(.white)
                        .padding(6)
                        .machinedCard(cornerRadius: 6, fill: VaultTheme.chamberWell)

                    Button("Add MCP") { addMcpServer() }
                        .buttonStyle(.plain)
                        .font(.system(size: 11.5, weight: .semibold))
                        .foregroundStyle(.black)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(VaultTheme.swapCyan, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                }

                HStack(spacing: 8) {
                    TextField("Allow globs (comma-sep)", text: $draftMcpAllowTools)
                    TextField("JIT globs (comma-sep)", text: $draftMcpJitTools)
                    TextField("Deny globs (comma-sep)", text: $draftMcpDenyTools)
                }
                .textFieldStyle(.plain)
                .font(.system(size: 11, design: .monospaced))
                .foregroundStyle(VaultTheme.mutedText)
            }
            .padding(10)
            .machinedCard(cornerRadius: 9, fill: VaultTheme.cardSurface)

            ScrollView {
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(mcpServers) { srv in
                        VStack(alignment: .leading, spacing: 4) {
                            HStack {
                                Text(srv.name)
                                    .font(.system(size: 12.5, weight: .semibold, design: .monospaced))
                                    .foregroundStyle(VaultTheme.swapCyan)
                                Text(srv.transport.uppercased())
                                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                                    .foregroundStyle(VaultTheme.sealEmerald)
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(VaultTheme.sealEmerald.opacity(0.14), in: Capsule())
                                Text(srv.transport == "http" ? srv.url : ([srv.command] + srv.args).joined(separator: " "))
                                    .font(.system(size: 11, design: .monospaced))
                                    .foregroundStyle(.white.opacity(0.85))
                                    .lineLimit(1)
                                Spacer()
                                Button {
                                    mcpServers.removeAll { $0.name == srv.name }
                                } label: {
                                    Image(systemName: "trash")
                                        .foregroundStyle(VaultTheme.mutedText)
                                }
                                .buttonStyle(.plain)
                            }
                            Text("Allow: \(srv.allowTools.joined(separator: ", "))  ·  JIT: \(srv.jitTools.joined(separator: ", "))  ·  Deny: \(srv.denyTools.joined(separator: ", "))")
                                .font(.system(size: 10.5, design: .monospaced))
                                .foregroundStyle(VaultTheme.mutedText)

                            if let pins = store.pinnedMcpTools[srv.name.lowercased()], !pins.isEmpty {
                                Text("Pinned SHA-256 Schemas (\(pins.count)): " + pins.map { "\($0.name) [\($0.sha256Pin.prefix(8))]" }.joined(separator: ", "))
                                    .font(.system(size: 10, design: .monospaced))
                                    .foregroundStyle(VaultTheme.sealEmerald)
                            }
                        }
                        .padding(10)
                        .machinedCard(cornerRadius: 8, fill: VaultTheme.cardSurface)
                    }
                }
            }
            .padding(8)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .machinedCard(cornerRadius: 9, fill: VaultTheme.chamberWell)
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
            saveBanner = "✓ Saved .agentvault.yaml & .agentvault policies"
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) {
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

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                StatusLED(
                    color: store.activeExfilAlert != nil
                        ? VaultTheme.killCrimson
                        : (!store.pendingJitPrompts.isEmpty ? VaultTheme.jitAmber : VaultTheme.sealEmerald),
                    pulsing: store.phase != .dropChamber
                )
                Text(store.phase == .dropChamber ? "Agent Vault · Standby" : "Sealed · \(store.selectedWorkspaceURL?.lastPathComponent ?? "Active")")
                    .font(.system(size: 12.5, weight: .semibold, design: .monospaced))
                    .foregroundStyle(.white)
                Spacer()
            }

            // In-App + External CLI/MCP Telemetry Summary
            HStack(spacing: 12) {
                Label("\(store.swapCount + store.externalSwapCount) Swaps", systemImage: "arrow.left.arrow.right")
                    .foregroundStyle(VaultTheme.swapCyan)
                Label("\(store.blockedCount + store.externalBlockedCount) Blocked", systemImage: "shield.lefthalf.filled")
                    .foregroundStyle((store.blockedCount + store.externalBlockedCount) > 0 ? VaultTheme.killCrimson : VaultTheme.mutedText)
            }
            .font(.system(size: 11.5, weight: .medium, design: .monospaced))

            Text(store.phase != .dropChamber ? store.lastStatusLine : store.externalStatusSummary)
                .font(.system(size: 10.5, design: .monospaced))
                .foregroundStyle(VaultTheme.mutedText)
                .lineLimit(2)

            if let prompt = store.pendingJitPrompts.first {
                Divider().overlay(VaultTheme.hairline)
                VStack(alignment: .leading, spacing: 6) {
                    Text("JIT Approval Needed:")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(VaultTheme.jitAmber)
                    Text("\(prompt.envKey) → \(prompt.targetHost)")
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(.white)
                        .lineLimit(2)
                    HStack(spacing: 8) {
                        Button("Block") {
                            store.resolveJitPrompt(prompt, allowForSession: false)
                        }
                        .buttonStyle(.plain)
                        .font(.system(size: 11, weight: .medium))
                        .padding(.horizontal, 10)
                        .padding(.vertical, 4)
                        .machinedCard(cornerRadius: 6, fill: VaultTheme.elevatedSurface)

                        Button("Allow Session") {
                            store.resolveJitPrompt(prompt, allowForSession: true)
                        }
                        .buttonStyle(.plain)
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(.black)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 4)
                        .background(VaultTheme.jitAmber, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                    }
                }
            }

            Divider().overlay(VaultTheme.hairline)

            HStack(spacing: 8) {
                Button("Open Vault Window") {
                    NSApp.activate(ignoringOtherApps: true)
                }
                .buttonStyle(.plain)
                .font(.system(size: 11.5, weight: .medium))
                .foregroundStyle(.white)
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .machinedCard(cornerRadius: 6, fill: VaultTheme.elevatedSurface)

                Spacer()

                if store.phase != .dropChamber {
                    Button("Kill & Wipe RAM") {
                        store.emergencyKillAndZeroize()
                    }
                    .buttonStyle(.plain)
                    .font(.system(size: 11.5, weight: .semibold))
                    .foregroundStyle(VaultTheme.killCrimson)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .background(VaultTheme.killCrimson.opacity(0.16), in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                }
            }
        }
        .padding(14)
        .frame(width: 330)
        .background(VaultTheme.cardSurface)
    }
}
