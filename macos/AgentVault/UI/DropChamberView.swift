import AppKit
import SwiftUI
import UniformTypeIdentifiers

struct DropChamberView: View {
    @Bindable var store: VaultSessionStore
    @State private var isDropTargeted = false

    var body: some View {
        NavigationSplitView {
            sidebarContent
                .navigationSplitViewColumnWidth(min: 200, ideal: 225, max: 280)
        } detail: {
            detailContent
                .frame(minWidth: 600, minHeight: 480)
                .background(VaultTheme.windowBackground)
        }
        .navigationTitle(store.selectedWorkspaceURL?.lastPathComponent ?? "Agent Vault")
        .navigationSubtitle(
            store.selectedWorkspaceURL.map { ($0.path as NSString).abbreviatingWithTildeInPath }
                ?? "Zero-NIC Linux Sandbox"
        )
        .toolbar {
            ToolbarItem(placement: .status) {
                vmStatusToolbarButton
            }

            ToolbarItemGroup(placement: .primaryAction) {
                Button {
                    store.showIdeConnectorsSheet = true
                } label: {
                    Label("Connect IDE", systemImage: "point.3.connected.trianglepath.dotted")
                }
                .help("Connect Claude Desktop, Cursor, VS Code, or Remote-SSH")
                .disabled(store.selectedWorkspaceURL == nil)

                Button {
                    store.showPolicyStudioSheet = true
                } label: {
                    Label("Policy", systemImage: "slider.horizontal.3")
                }
                .help("Configure outbound HTTPS egress, file locks, and MCP policies")
                .disabled(store.selectedWorkspaceURL == nil)
            }
        }
        .onDrop(of: [.fileURL], isTargeted: $isDropTargeted) { providers in
            handleDrop(providers: providers)
        }
        .sheet(isPresented: $store.showIdeConnectorsSheet) {
            IdeConnectorsSheet(store: store)
        }
        .sheet(isPresented: $store.showPolicyStudioSheet) {
            PolicyStudioSheet(store: store)
        }
    }

    // MARK: - Native Vibrancy Sidebar

    private var sidebarContent: some View {
        List {
            Section("Recent Repositories") {
                if store.recentVaults.isEmpty {
                    Text("No recent repositories")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .padding(.vertical, 4)
                } else {
                    ForEach(store.recentVaults) { item in
                        let isSelected = store.selectedWorkspaceURL?.path == item.path
                        Button {
                            store.openRecentVault(item)
                        } label: {
                            HStack(spacing: 8) {
                                Image(nsImage: folderIcon(for: item.path))
                                    .resizable()
                                    .frame(width: 18, height: 18)

                                VStack(alignment: .leading, spacing: 1) {
                                    Text(item.name)
                                        .font(.body.weight(isSelected ? .semibold : .regular))
                                        .foregroundStyle(.primary)
                                        .lineLimit(1)
                                    Text((item.path as NSString).abbreviatingWithTildeInPath)
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                }
                                Spacer(minLength: 0)
                            }
                            .padding(.vertical, 3)
                            .padding(.horizontal, 6)
                            .contentShape(Rectangle())
                            .background(
                                RoundedRectangle(cornerRadius: 6, style: .continuous)
                                    .fill(isSelected ? Color.accentColor.opacity(0.16) : Color.clear)
                            )
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
        }
        .listStyle(.sidebar)
        .safeAreaInset(edge: .bottom) {
            VStack(spacing: 0) {
                Divider()
                HStack(spacing: 8) {
                    Button {
                        store.promptOpenWorkspaceFolder()
                    } label: {
                        Label("Open…", systemImage: "folder.badge.plus")
                            .font(.subheadline)
                    }
                    .buttonStyle(.borderless)

                    Spacer()

                    Button {
                        store.showSetupOnboardingSheet = true
                    } label: {
                        Image(systemName: "gearshape")
                            .font(.subheadline)
                    }
                    .buttonStyle(.borderless)
                    .help("Setup, Host Permissions & VM Readiness")
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 9)
            }
            .background(.bar)
        }
    }

    private var vmStatusToolbarButton: some View {
        Button {
            store.showSetupOnboardingSheet = true
        } label: {
            HStack(spacing: 6) {
                StatusDot(color: store.guestAssets != nil ? VaultTheme.statusNominal : VaultTheme.statusWarning)
                Text(store.guestAssets != nil ? "Linux VM Ready" : "Setup Required")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
        }
        .buttonStyle(.plain)
        .help("View VM image & host integration readiness")
    }

    // MARK: - Detail Content

    @ViewBuilder
    private var detailContent: some View {
        VStack(spacing: 16) {
            if let err = store.errorMessage {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(VaultTheme.statusWarning)
                    Text(err)
                        .font(.callout)
                        .foregroundStyle(.primary)
                    Spacer()
                    Button {
                        store.errorMessage = nil
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                }
                .padding(10)
                .nativeCard(cornerRadius: 8, fill: VaultTheme.statusWarning.opacity(0.10))
            }

            if let manifest = store.manifest, let url = store.selectedWorkspaceURL {
                workspaceInspectorView(url: url, manifest: manifest)
            } else {
                emptyDropZone
            }
        }
        .padding(24)
    }

    // MARK: - Native Empty Drop State

    private var emptyDropZone: some View {
        VStack(spacing: 16) {
            Spacer()

            Image(systemName: isDropTargeted ? "arrow.down.doc.fill" : "lock.doc")
                .font(.system(size: 44, weight: .regular))
                .symbolRenderingMode(.hierarchical)
                .foregroundStyle(isDropTargeted ? Color.accentColor : .secondary)

            VStack(spacing: 6) {
                Text("Select or Drop a Repository")
                    .font(.title2.weight(.semibold))
                    .foregroundStyle(.primary)

                Text("Agent Vault mounts your project inside an isolated Linux microVM with no virtual network card. Secrets in `.env` stay in Mac memory and are replaced with length-preserving canaries.")
                    .font(.body)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 440)
            }

            HStack(spacing: 10) {
                Button {
                    store.promptOpenWorkspaceFolder()
                } label: {
                    Text("Choose Repository…")
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)

                Button {
                    store.showSetupOnboardingSheet = true
                } label: {
                    Text("Setup & Integrations…")
                }
                .buttonStyle(.bordered)
                .controlSize(.large)
            }
            .padding(.top, 4)

            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(isDropTargeted ? Color.accentColor.opacity(0.06) : VaultTheme.cardSurface.opacity(0.55))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(
                    isDropTargeted ? Color.accentColor : VaultTheme.separator,
                    style: StrokeStyle(lineWidth: isDropTargeted ? 2 : 1, dash: isDropTargeted ? [6, 4] : [])
                )
        )
    }

    // MARK: - Selected Repository Inspector

    private func workspaceInspectorView(url: URL, manifest: WorkspaceManifest) -> some View {
        VStack(alignment: .leading, spacing: 16) {
            // 1. Repository Header & Launch Controls Card
            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 12) {
                    Image(nsImage: folderIcon(for: url.path))
                        .resizable()
                        .frame(width: 38, height: 38)

                    VStack(alignment: .leading, spacing: 2) {
                        Text(url.lastPathComponent)
                            .font(.title3.weight(.semibold))
                            .foregroundStyle(.primary)
                        Text((url.path as NSString).abbreviatingWithTildeInPath)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }

                    Spacer()

                    Button("Change…") {
                        store.promptOpenWorkspaceFolder()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)

                    Button("Close") {
                        store.clearSelection()
                    }
                    .buttonStyle(.borderless)
                    .controlSize(.small)
                    .foregroundStyle(.secondary)
                }

                Divider()

                HStack(spacing: 12) {
                    Picker("Launch Target", selection: $store.launchTarget) {
                        ForEach(AgentLaunchTarget.allCases) { target in
                            Label(target.label, systemImage: target.icon)
                                .tag(target)
                        }
                    }
                    .pickerStyle(.menu)
                    .frame(maxWidth: 230)

                    Spacer()

                    #if DEBUG
                    if store.guestAssets != nil {
                        Button("Loopback Preview") {
                            store.launchSandbox(preferLoopbackInDebug: true)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.large)
                    }
                    #endif

                    Button {
                        store.launchSandbox()
                    } label: {
                        HStack(spacing: 6) {
                            if store.phase == .booting {
                                ProgressView()
                                    .controlSize(.small)
                            } else {
                                Image(systemName: "play.fill")
                                    .font(.caption)
                            }
                            Text(store.guestAssets != nil ? "Start Sandbox" : "Start Loopback")
                        }
                        .padding(.horizontal, 4)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .disabled(store.phase == .booting)
                    .keyboardShortcut(.return, modifiers: [.command])
                }
            }
            .padding(16)
            .nativeCard(cornerRadius: 12)

            // 2. Shadowed Secrets Table / Card
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text("Shadowed Environment Secrets")
                        .font(.headline)
                        .foregroundStyle(.primary)

                    Text("\(manifest.secrets.count)")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(VaultTheme.subtleFill, in: Capsule())

                    Spacer()

                    if !manifest.envFilesDetected.isEmpty {
                        Text(manifest.envFilesDetected.joined(separator: ", "))
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                    }
                }

                if manifest.secrets.isEmpty {
                    HStack(spacing: 10) {
                        Image(systemName: "checkmark.circle.fill")
                            .foregroundStyle(VaultTheme.statusNominal)
                        Text("No `.env` secrets detected in the repository root. Filesystem and outbound TLS protections remain active.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                        Spacer()
                    }
                    .padding(14)
                    .nativeCard(cornerRadius: 10)
                } else {
                    ScrollView {
                        VStack(spacing: 0) {
                            ForEach(Array(manifest.secrets.enumerated()), id: \.element.id) { index, secret in
                                HStack(spacing: 10) {
                                    Text(secret.envKey)
                                        .font(.system(.subheadline, design: .monospaced).weight(.medium))
                                        .foregroundStyle(.primary)

                                    Image(systemName: "arrow.right")
                                        .font(.caption2)
                                        .foregroundStyle(.tertiary)

                                    Text(secret.maskedCanary)
                                        .font(.system(.caption, design: .monospaced))
                                        .foregroundStyle(.secondary)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(VaultTheme.subtleFill, in: RoundedRectangle(cornerRadius: 4, style: .continuous))

                                    Spacer()

                                    if secret.requiresJitApproval {
                                        Label("Ask on First Use", systemImage: "hand.raised")
                                            .font(.caption)
                                            .foregroundStyle(VaultTheme.statusWarning)
                                    } else {
                                        Text(secret.allowedHosts.joined(separator: ", "))
                                            .font(.caption.monospaced())
                                            .foregroundStyle(.secondary)
                                    }
                                }
                                .padding(.horizontal, 14)
                                .padding(.vertical, 9)

                                if index < manifest.secrets.count - 1 {
                                    Divider()
                                        .padding(.leading, 14)
                                }
                            }
                        }
                    }
                    .frame(maxHeight: .infinity)
                    .nativeCard(cornerRadius: 10)
                }
            }
            .frame(maxHeight: .infinity, alignment: .top)

            // 3. Quiet Protection Summary Footer
            HStack(spacing: 16) {
                protectionSummaryItem(
                    icon: "lock.doc",
                    title: "Git & Config Lock",
                    detail: manifest.protectedGitPaths.joined(separator: ", ")
                )

                if !manifest.blockedSecretFiles.isEmpty {
                    protectionSummaryItem(
                        icon: "key.slash",
                        title: "Blocked Keyfiles",
                        detail: manifest.blockedSecretFiles.joined(separator: ", ")
                    )
                }

                protectionSummaryItem(
                    icon: "network",
                    title: "Egress Gate",
                    detail: "Zero NIC · vsock HTTPS Proxy"
                )
            }
        }
    }

    private func protectionSummaryItem(icon: String, title: String, detail: String) -> some View {
        HStack(spacing: 8) {
            Image(systemName: icon)
                .font(.subheadline)
                .symbolRenderingMode(.hierarchical)
                .foregroundStyle(Color.accentColor)
            VStack(alignment: .leading, spacing: 1) {
                Text(title)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.primary)
                Text(detail)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .nativeCard(cornerRadius: 8)
    }

    private func folderIcon(for path: String) -> NSImage {
        if FileManager.default.fileExists(atPath: path) {
            return NSWorkspace.shared.icon(forFile: path)
        }
        return NSWorkspace.shared.icon(for: .folder)
    }

    private func handleDrop(providers: [NSItemProvider]) -> Bool {
        guard let provider = providers.first(where: { $0.hasItemConformingToTypeIdentifier(UTType.fileURL.identifier) }) else {
            return false
        }
        provider.loadItem(forTypeIdentifier: UTType.fileURL.identifier, options: nil) { item, _ in
            let resolvedURL: URL?
            if let data = item as? Data {
                resolvedURL = URL(dataRepresentation: data, relativeTo: nil)
            } else if let url = item as? URL {
                resolvedURL = url
            } else {
                resolvedURL = nil
            }
            if let resolvedURL {
                Task { @MainActor in
                    store.selectWorkspace(url: resolvedURL, saveBookmark: true)
                }
            }
        }
        return true
    }
}
