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
        .background(Color(nsColor: VaultTheme.terminalBackground))
        .toolbar {
            ToolbarItem(placement: .navigation) {
                vaultSealPill
            }

            ToolbarItem(placement: .principal) {
                telemetryCounterButton
            }

            ToolbarItemGroup(placement: .primaryAction) {
                Button {
                    store.showIdeConnectorsSheet = true
                } label: {
                    Image(systemName: "point.3.connected.trianglepath.dotted")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(VaultTheme.swapCyan)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 5)
                        .machinedCard(cornerRadius: 7, fill: VaultTheme.cardSurface)
                }
                .buttonStyle(.plain)
                .help("Connect Claude Desktop, Cursor, VS Code, or Zed")

                Button {
                    store.showPolicyStudioSheet = true
                } label: {
                    Image(systemName: "slider.horizontal.3")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(.white)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 5)
                        .machinedCard(cornerRadius: 7, fill: VaultTheme.cardSurface)
                }
                .buttonStyle(.plain)
                .help("Open Egress & MCP Policy Studio")

                emergencyKillButton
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
        VStack(spacing: 16) {
            Spacer()
            Image(systemName: "point.3.connected.trianglepath.dotted")
                .font(.system(size: 32, weight: .medium))
                .foregroundStyle(VaultTheme.swapCyan)

            Text("Warm Zero-NIC MicroVM Active (IDE / MCP Guard Mode)")
                .font(.system(size: 15, weight: .semibold))
                .foregroundStyle(.white)

            Text("Serving `/work` + `/mcp` 9P mounts and structured `vsock:5002` exec while monitoring live swaps, MCP pins, and JIT approvals.")
                .font(.system(size: 12))
                .foregroundStyle(VaultTheme.mutedText)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 480)

            HStack(spacing: 10) {
                Button("Connect Claude Desktop / Cursor / Zed…") {
                    store.showIdeConnectorsSheet = true
                }
                .buttonStyle(.plain)
                .font(.system(size: 12, weight: .semibold))
                .foregroundStyle(.black)
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
                .background(VaultTheme.sealEmerald, in: RoundedRectangle(cornerRadius: 8, style: .continuous))

                Button("Policy Studio…") {
                    store.showPolicyStudioSheet = true
                }
                .buttonStyle(.plain)
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(.white)
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
                .machinedCard(cornerRadius: 8, fill: VaultTheme.elevatedSurface)
            }
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    // MARK: - Unified Instrument Toolbar Items

    private var vaultSealPill: some View {
        HStack(spacing: 7) {
            StatusLED(color: isLoopback ? VaultTheme.swapCyan : VaultTheme.sealEmerald, pulsing: true)

            Text(store.selectedWorkspaceURL?.lastPathComponent ?? "workspace")
                .font(.system(size: 12, weight: .semibold, design: .monospaced))
                .foregroundStyle(.white)

            Text(isLoopback ? "Loopback · vsock:5002" : "Sealed · Zero NIC")
                .font(.system(size: 11, design: .monospaced))
                .foregroundStyle(VaultTheme.mutedText)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 4)
        .machinedCard(cornerRadius: 8, fill: VaultTheme.cardSurface)
    }

    private var telemetryCounterButton: some View {
        let canaryCount = store.manifest?.secrets.count ?? 0

        return Button {
            store.showWireInspector.toggle()
        } label: {
            HStack(spacing: 10) {
                Label("\(canaryCount) Canaries", systemImage: "key.horizontal.fill")
                    .foregroundStyle(.white.opacity(0.9))

                Text("·").foregroundStyle(VaultTheme.subtleText)

                Text("\(store.swapCount) Swaps")
                    .foregroundStyle(VaultTheme.swapCyan)

                Text("·").foregroundStyle(VaultTheme.subtleText)

                Text("\(store.blockedCount) Blocked")
                    .foregroundStyle(store.blockedCount > 0 ? VaultTheme.killCrimson : VaultTheme.mutedText)
            }
            .font(.system(size: 11.5, weight: .medium, design: .monospaced))
            .padding(.horizontal, 12)
            .padding(.vertical, 4)
            .machinedCard(cornerRadius: 8, fill: VaultTheme.cardSurface)
        }
        .buttonStyle(.plain)
        .popover(isPresented: $store.showWireInspector, arrowEdge: .bottom) {
            WireInspectorPopover(store: store)
        }
    }

    private var emergencyKillButton: some View {
        Button {
            store.emergencyKillAndZeroize()
        } label: {
            HStack(spacing: 5) {
                Image(systemName: "power.dotted")
                    .font(.system(size: 11, weight: .bold))
                Text("Kill & Wipe")
                    .font(.system(size: 11.5, weight: .semibold))
            }
            .foregroundStyle(VaultTheme.killCrimson)
            .padding(.horizontal, 10)
            .padding(.vertical, 4)
            .background(VaultTheme.killCrimson.opacity(0.14), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .strokeBorder(VaultTheme.killCrimson.opacity(0.35), lineWidth: 1)
            )
        }
        .buttonStyle(.plain)
        .help("Immediately halt VM and Zeroize all real secrets in host RAM (⇧⌘K)")
    }

    // MARK: - Quiet Bottom Status Strip (`⌘/`)

    private var bottomTelemetryStrip: some View {
        HStack(spacing: 10) {
            Image(systemName: "waveform.path.ecg")
                .font(.system(size: 10))
                .foregroundStyle(VaultTheme.swapCyan)

            Text(store.lastStatusLine)
                .font(.system(size: 11, design: .monospaced))
                .foregroundStyle(VaultTheme.mutedText)
                .lineLimit(1)

            Spacer()

            if store.filteredEscapesCount > 0 {
                Text("OSC/CSI scrubbed: \(store.filteredEscapesCount)")
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundStyle(VaultTheme.jitAmber)
            }

            Text("/work")
                .font(.system(size: 10.5, weight: .medium, design: .monospaced))
                .foregroundStyle(VaultTheme.subtleText)
        }
        .padding(.horizontal, 12)
        .frame(height: 24)
        .background(VaultTheme.chamberWell)
        .overlay(alignment: .top) {
            Rectangle().fill(VaultTheme.hairline).frame(height: 1)
        }
    }

    // MARK: - Read-Only `hvc0` Boot Diagnostics Sheet

    private var bootDiagnosticsSheet: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("Kernel & Guest Daemon Diagnostics (hvc0)")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(.white)
                Spacer()
                Button("Done") {
                    store.showDiagnosticsSheet = false
                }
                .keyboardShortcut(.cancelAction)
            }

            ScrollView {
                Text(store.bootDiagnosticsLog.isEmpty ? "No hvc0 console output recorded." : store.bootDiagnosticsLog)
                    .font(.system(size: 11.5, design: .monospaced))
                    .foregroundStyle(.white.opacity(0.88))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .textSelection(.enabled)
            }
            .padding(10)
            .machinedCard(cornerRadius: 8, fill: VaultTheme.chamberWell)
        }
        .padding(18)
        .frame(width: 620, height: 380)
        .background(VaultTheme.canvasBackground)
    }
}
