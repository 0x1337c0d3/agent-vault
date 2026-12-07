import SwiftUI

struct WorkspaceWindowView: View {
    @Bindable var store: VaultSessionStore
    let isLoopback: Bool

    var body: some View {
        ZStack(alignment: .top) {
            VStack(spacing: 0) {
                if store.launchTarget == .mcpGuard {
                    ideGuardWorkspacePanel
                } else {
                    TerminalSurfaceView(store: store)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                }

                if store.showBottomStatusStrip {
                    bottomTelemetryStrip
                }
            }

            JitApprovalBannerStack(store: store)
        }
        .background(
            store.launchTarget == .mcpGuard
                ? VaultTheme.windowBackground
                : Color(nsColor: VaultTheme.terminalBackground)
        )
        .navigationTitle(store.selectedWorkspaceURL?.lastPathComponent ?? "Agent Vault")
        .navigationSubtitle(isLoopback ? "Loopback Preview · vsock:5002" : "Zero-NIC Linux Sandbox · /work")
        .toolbar {
            ToolbarItem(placement: .status) {
                telemetryCounterButton
            }

            ToolbarItemGroup(placement: .primaryAction) {
                Button {
                    store.showIdeConnectorsSheet = true
                } label: {
                    Label("Connect IDE", systemImage: "point.3.connected.trianglepath.dotted")
                }
                .help("Connect Claude Desktop, Cursor, VS Code, or Remote-SSH")

                Button {
                    store.showPolicyStudioSheet = true
                } label: {
                    Label("Policy", systemImage: "slider.horizontal.3")
                }
                .help("Open Egress & MCP Policy Studio")

                Button(role: .destructive) {
                    store.emergencyKillAndZeroize()
                } label: {
                    Label("Stop", systemImage: "stop.circle")
                }
                .help("Stop VM and wipe all real secrets from host RAM (⇧⌘K)")
            }
        }
        .sheet(isPresented: $store.showDiagnosticsSheet) {
            bootDiagnosticsSheet
        }
        .sheet(isPresented: $store.showIdeConnectorsSheet) {
            IdeConnectorsSheet(store: store)
        }
        .sheet(isPresented: $store.showPolicyStudioSheet) {
            PolicyStudioSheet(store: store)
        }
    }

    private var ideGuardWorkspacePanel: some View {
        VStack(spacing: 14) {
            Spacer()

            Image(systemName: "point.3.connected.trianglepath.dotted")
                .font(.system(size: 40, weight: .regular))
                .symbolRenderingMode(.hierarchical)
                .foregroundStyle(Color.accentColor)

            Text("IDE & MCP Sandbox Active")
                .font(.title3.weight(.semibold))
                .foregroundStyle(.primary)

            Text("Serving `/work` and `/mcp` 9P mounts over `vsock` while monitoring credential swaps, MCP tool pins, and Just-in-Time approvals.")
                .font(.body)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 460)

            HStack(spacing: 10) {
                Button("Connect Desktop App or IDE…") {
                    store.showIdeConnectorsSheet = true
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)

                Button("Policy Studio…") {
                    store.showPolicyStudioSheet = true
                }
                .buttonStyle(.bordered)
                .controlSize(.large)
            }
            .padding(.top, 4)

            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    // MARK: - Native Toolbar Activity Pill

    private var telemetryCounterButton: some View {
        let canaryCount = store.manifest?.secrets.count ?? 0

        return Button {
            store.showWireInspector.toggle()
        } label: {
            HStack(spacing: 8) {
                StatusDot(
                    color: store.blockedCount > 0
                        ? VaultTheme.statusDanger
                        : (isLoopback ? VaultTheme.statusInfo : VaultTheme.statusNominal)
                )

                Text("\(canaryCount) Canaries")
                    .foregroundStyle(.primary)

                Text("·").foregroundStyle(.tertiary)

                Text("\(store.swapCount) Swaps")
                    .foregroundStyle(.secondary)

                if store.blockedCount > 0 {
                    Text("·").foregroundStyle(.tertiary)
                    Text("\(store.blockedCount) Blocked")
                        .foregroundStyle(VaultTheme.statusDanger)
                        .fontWeight(.medium)
                }
            }
            .font(.caption)
            .padding(.horizontal, 10)
            .padding(.vertical, 4)
        }
        .buttonStyle(.bordered)
        .controlSize(.small)
        .help("Inspect live wire & security events")
        .popover(isPresented: $store.showWireInspector, arrowEdge: .bottom) {
            WireInspectorPopover(store: store)
        }
    }

    // MARK: - Quiet Bottom Status Bar (`⌘/`)

    private var bottomTelemetryStrip: some View {
        VStack(spacing: 0) {
            Divider()
            HStack(spacing: 8) {
                StatusDot(color: store.guestReady ? VaultTheme.statusNominal : VaultTheme.statusWarning)

                Text(store.lastStatusLine)
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)

                Spacer()

                if store.filteredEscapesCount > 0 {
                    Text("Filtered escapes: \(store.filteredEscapesCount)")
                        .font(.caption2.monospaced())
                        .foregroundStyle(VaultTheme.statusWarning)
                }

                Text("/work")
                    .font(.caption2.monospaced())
                    .foregroundStyle(.tertiary)
            }
            .padding(.horizontal, 12)
            .frame(height: 24)
            .background(.bar)
        }
    }

    // MARK: - Read-Only `hvc0` Boot Diagnostics Sheet

    private var bootDiagnosticsSheet: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("Kernel & Guest Daemon Diagnostics (hvc0)")
                    .font(.headline)
                    .foregroundStyle(.primary)
                Spacer()
                Button("Done") {
                    store.showDiagnosticsSheet = false
                }
                .keyboardShortcut(.cancelAction)
            }

            ScrollView {
                Text(store.bootDiagnosticsLog.isEmpty ? "No hvc0 console output recorded." : store.bootDiagnosticsLog)
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(.primary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .textSelection(.enabled)
                    .padding(10)
            }
            .nativeCard(cornerRadius: 8, fill: VaultTheme.wellSurface)
        }
        .padding(20)
        .frame(width: 620, height: 380)
    }
}
