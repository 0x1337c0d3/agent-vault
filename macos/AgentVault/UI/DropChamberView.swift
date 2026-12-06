import SwiftUI
import UniformTypeIdentifiers

struct DropChamberView: View {
    @Bindable var store: VaultSessionStore
    @State private var isDropTargeted = false

    var body: some View {
        VStack(spacing: 16) {
            headerBar

            if let manifest = store.manifest, let url = store.selectedWorkspaceURL {
                manifestInspectCard(url: url, manifest: manifest)
            } else {
                dropReceptacleWell
            }

            if let err = store.errorMessage {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(VaultTheme.jitAmber)
                    Text(err)
                        .font(.system(size: 12))
                        .foregroundStyle(.white.opacity(0.9))
                    Spacer()
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .machinedCard(cornerRadius: 8, fill: VaultTheme.killCrimson.opacity(0.14))
            }

            footerBar
        }
        .padding(24)
        .frame(minWidth: 740, minHeight: 540)
        .background(VaultTheme.canvasBackground)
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

    // MARK: - Top Header

    private var headerBar: some View {
        HStack(spacing: 12) {
            ZStack {
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(VaultTheme.elevatedSurface)
                    .frame(width: 38, height: 38)
                    .overlay(
                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                            .strokeBorder(VaultTheme.hairlineStrong, lineWidth: 1)
                    )
                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 18, weight: .semibold))
                    .foregroundStyle(VaultTheme.sealEmerald)
            }

            VStack(alignment: .leading, spacing: 2) {
                Text("Agent Vault")
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(.white)
                Text("Zero-NIC microVM · Length-preserving .env canaries · vsock TLS gate")
                    .font(.system(size: 11.5))
                    .foregroundStyle(VaultTheme.mutedText)
            }

            Spacer()

            guestBaseImageBadge
        }
    }

    private var guestBaseImageBadge: some View {
        HStack(spacing: 6) {
            if let assets = store.guestAssets {
                StatusLED(color: VaultTheme.sealEmerald)
                Text("Alpine ARM64 · \(assets.sourceLabel)")
                    .font(.system(size: 11, weight: .medium, design: .monospaced))
                    .foregroundStyle(.white.opacity(0.88))
            } else {
                StatusLED(color: VaultTheme.jitAmber)
                Text("Loopback Ready · Build VM via ./guest/build-rootfs.sh")
                    .font(.system(size: 10.5, weight: .medium, design: .monospaced))
                    .foregroundStyle(VaultTheme.jitAmber)
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .machinedCard(cornerRadius: 999, fill: VaultTheme.chamberWell)
    }

    // MARK: - Empty Drop Receptacle Well

    private var dropReceptacleWell: some View {
        VStack(spacing: 16) {
            Spacer()

            ZStack {
                Circle()
                    .fill(isDropTargeted ? VaultTheme.sealEmerald.opacity(0.18) : VaultTheme.elevatedSurface)
                    .frame(width: 64, height: 64)
                    .overlay(
                        Circle()
                            .strokeBorder(
                                isDropTargeted ? VaultTheme.sealEmerald : VaultTheme.hairlineStrong,
                                lineWidth: 1
                            )
                    )
                Image(systemName: "arrow.down.doc.fill")
                    .font(.system(size: 24, weight: .medium))
                    .foregroundStyle(isDropTargeted ? VaultTheme.sealEmerald : .white.opacity(0.85))
            }

            VStack(spacing: 5) {
                Text("Drop a Repository Folder into the Chamber")
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(.white)

                Text("Secrets in .env stay in host RAM and are replaced with exact-length canaries before mounting /work.")
                    .font(.system(size: 12))
                    .foregroundStyle(VaultTheme.mutedText)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 460)
            }

            Button {
                store.promptOpenWorkspaceFolder()
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: "folder")
                    Text("Choose Repository…")
                }
                .font(.system(size: 12.5, weight: .medium))
                .foregroundStyle(.white)
                .padding(.horizontal, 14)
                .padding(.vertical, 7)
                .machinedCard(cornerRadius: 8, fill: VaultTheme.elevatedSurface)
            }
            .buttonStyle(.plain)

            if !store.recentVaults.isEmpty {
                VStack(spacing: 8) {
                    Text("RECENT VAULTS")
                        .font(.system(size: 10, weight: .semibold, design: .monospaced))
                        .foregroundStyle(VaultTheme.subtleText)

                    HStack(spacing: 8) {
                        ForEach(store.recentVaults.prefix(4)) { item in
                            Button {
                                store.openRecentVault(item)
                            } label: {
                                HStack(spacing: 5) {
                                    Image(systemName: "clock.arrow.circlepath")
                                        .font(.system(size: 10))
                                        .foregroundStyle(VaultTheme.mutedText)
                                    Text(item.name)
                                        .font(.system(size: 11.5, weight: .medium, design: .monospaced))
                                        .foregroundStyle(.white.opacity(0.9))
                                }
                                .padding(.horizontal, 10)
                                .padding(.vertical, 5)
                                .machinedCard(cornerRadius: 7, fill: VaultTheme.cardSurface)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
                .padding(.top, 8)
            }

            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .fill(VaultTheme.chamberWell)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(
                    isDropTargeted ? VaultTheme.sealEmerald : VaultTheme.hairlineStrong,
                    style: StrokeStyle(lineWidth: isDropTargeted ? 1.5 : 1, dash: [6, 4])
                )
        )
    }

    // MARK: - Pre-Flight Vault Manifest Preview Card

    private func manifestInspectCard(url: URL, manifest: WorkspaceManifest) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                HStack(spacing: 10) {
                    Image(systemName: "folder.fill.badge.gearshape")
                        .font(.system(size: 16))
                        .foregroundStyle(VaultTheme.swapCyan)

                    VStack(alignment: .leading, spacing: 1) {
                        Text(url.lastPathComponent)
                            .font(.system(size: 14, weight: .semibold, design: .monospaced))
                            .foregroundStyle(.white)
                        Text(url.path)
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(VaultTheme.mutedText)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                }

                Spacer()

                Button {
                    store.showIdeConnectorsSheet = true
                } label: {
                    Label("Connect IDE / MCP", systemImage: "point.3.connected.trianglepath.dotted")
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundStyle(VaultTheme.swapCyan)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 5)
                        .machinedCard(cornerRadius: 7, fill: VaultTheme.elevatedSurface)
                }
                .buttonStyle(.plain)

                Button {
                    store.showPolicyStudioSheet = true
                } label: {
                    Label("Policy Studio", systemImage: "slider.horizontal.3")
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundStyle(.white)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 5)
                        .machinedCard(cornerRadius: 7, fill: VaultTheme.elevatedSurface)
                }
                .buttonStyle(.plain)

                Button("Change Folder") {
                    store.clearSelection()
                }
                .buttonStyle(.plain)
                .font(.system(size: 11.5, weight: .medium))
                .foregroundStyle(VaultTheme.mutedText)
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .machinedCard(cornerRadius: 7, fill: VaultTheme.elevatedSurface)
            }

            Divider().overlay(VaultTheme.hairline)

            // Shadowed Secrets List
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text("SHADOWED SECRETS (\(manifest.secrets.count))")
                        .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                        .foregroundStyle(VaultTheme.mutedText)
                    Spacer()
                    if !manifest.envFilesDetected.isEmpty {
                        Text(manifest.envFilesDetected.joined(separator: " · "))
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundStyle(VaultTheme.swapCyan)
                    }
                }

                if manifest.secrets.isEmpty {
                    HStack(spacing: 8) {
                        Image(systemName: "checkmark.seal")
                            .foregroundStyle(VaultTheme.sealEmerald)
                        Text("No .env secrets detected in repository root. Filesystem & egress shields remain armed.")
                            .font(.system(size: 12))
                            .foregroundStyle(VaultTheme.mutedText)
                    }
                    .padding(12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .machinedCard(cornerRadius: 9, fill: VaultTheme.chamberWell)
                } else {
                    ScrollView {
                        VStack(spacing: 6) {
                            ForEach(manifest.secrets) { secret in
                                HStack(spacing: 10) {
                                    Text(secret.envKey)
                                        .font(.system(size: 12, weight: .semibold, design: .monospaced))
                                        .foregroundStyle(.white)

                                    Image(systemName: "arrow.right")
                                        .font(.system(size: 9, weight: .bold))
                                        .foregroundStyle(VaultTheme.subtleText)

                                    Text(secret.maskedCanary)
                                        .font(.system(size: 11.5, design: .monospaced))
                                        .foregroundStyle(VaultTheme.swapCyan)

                                    Spacer()

                                    if secret.requiresJitApproval {
                                        Text("Ask on First Use")
                                            .font(.system(size: 10.5, weight: .medium, design: .monospaced))
                                            .foregroundStyle(VaultTheme.jitAmber)
                                            .padding(.horizontal, 8)
                                            .padding(.vertical, 3)
                                            .background(VaultTheme.jitAmber.opacity(0.14), in: Capsule())
                                    } else {
                                        Text(secret.allowedHosts.joined(separator: ", "))
                                            .font(.system(size: 10.5, weight: .medium, design: .monospaced))
                                            .foregroundStyle(VaultTheme.sealEmerald)
                                            .padding(.horizontal, 8)
                                            .padding(.vertical, 3)
                                            .background(VaultTheme.sealEmerald.opacity(0.14), in: Capsule())
                                    }
                                }
                                .padding(.horizontal, 11)
                                .padding(.vertical, 8)
                                .machinedCard(cornerRadius: 8, fill: VaultTheme.chamberWell)
                            }
                        }
                    }
                    .frame(maxHeight: 195)
                }
            }

            // Write Shields & Network Invariant Pills
            if !manifest.blockedSecretFiles.isEmpty {
                shieldPill(
                    icon: "key.slash.fill",
                    label: "Sealed Keys (Read/Write Blocked): \(manifest.blockedSecretFiles.joined(separator: ", "))"
                )
            }

            HStack(spacing: 8) {
                shieldPill(icon: "lock.doc.fill", label: "RCE Lock: \(manifest.protectedGitPaths.joined(separator: ", "))")
                Spacer()
                shieldPill(icon: "network.slash", label: "Zero NIC · vsock:5000/5001/5002")
            }

            // Agent Quick-Launch Picker
            HStack(spacing: 8) {
                Text("LAUNCH TARGET:")
                    .font(.system(size: 10, weight: .semibold, design: .monospaced))
                    .foregroundStyle(VaultTheme.subtleText)

                ForEach(AgentLaunchTarget.allCases) { target in
                    let selected = store.launchTarget == target
                    Button {
                        store.launchTarget = target
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: target.icon)
                                .font(.system(size: 10.5))
                            Text(target.label)
                                .font(.system(size: 11, weight: selected ? .semibold : .medium, design: .monospaced))
                        }
                        .foregroundStyle(selected ? .black : .white.opacity(0.85))
                        .padding(.horizontal, 9)
                        .padding(.vertical, 5)
                        .background(
                            RoundedRectangle(cornerRadius: 7, style: .continuous)
                                .fill(selected ? VaultTheme.swapCyan : VaultTheme.chamberWell)
                        )
                    }
                    .buttonStyle(.plain)
                }
                Spacer(minLength: 0)
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .machinedCard(cornerRadius: 14, fill: VaultTheme.cardSurface)
    }

    private func shieldPill(icon: String, label: String) -> some View {
        HStack(spacing: 6) {
            Image(systemName: icon)
                .font(.system(size: 10.5))
                .foregroundStyle(VaultTheme.sealEmerald)
            Text(label)
                .font(.system(size: 10.5, design: .monospaced))
                .foregroundStyle(VaultTheme.mutedText)
                .lineLimit(1)
        }
        .padding(.horizontal, 9)
        .padding(.vertical, 5)
        .machinedCard(cornerRadius: 7, fill: VaultTheme.chamberWell)
    }

    // MARK: - Bottom Action Bar

    private var footerBar: some View {
        HStack {
            Text("Real secret values are wiped from RAM with Zeroize when the session closes.")
                .font(.system(size: 11))
                .foregroundStyle(VaultTheme.subtleText)

            Spacer()

            #if DEBUG
            if store.selectedWorkspaceURL != nil && store.guestAssets != nil {
                Button("Loopback Preview") {
                    store.launchSandbox(preferLoopbackInDebug: true)
                }
                .buttonStyle(.plain)
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(VaultTheme.mutedText)
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .machinedCard(cornerRadius: 9, fill: VaultTheme.elevatedSurface)
            }
            #endif

            Button {
                store.launchSandbox()
            } label: {
                HStack(spacing: 8) {
                    Image(systemName: "bolt.shield.fill")
                    Text(store.guestAssets != nil ? "Unlock & Launch Sandbox" : "Unlock & Launch (Loopback)")
                    Text("⌘⏎")
                        .font(.system(size: 11, weight: .semibold, design: .monospaced))
                        .opacity(0.75)
                }
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(store.selectedWorkspaceURL == nil ? VaultTheme.subtleText : .black)
                .padding(.horizontal, 16)
                .padding(.vertical, 9)
                .background(
                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                        .fill(store.selectedWorkspaceURL == nil ? VaultTheme.elevatedSurface : VaultTheme.sealEmerald)
                )
            }
            .buttonStyle(.plain)
            .disabled(store.selectedWorkspaceURL == nil || store.phase == .booting)
            .keyboardShortcut(.return, modifiers: [.command])
        }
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
