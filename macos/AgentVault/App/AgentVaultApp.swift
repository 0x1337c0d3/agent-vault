import SwiftUI

@main
struct AgentVaultApp: App {
    @State private var store = VaultSessionStore()

    var body: some Scene {
        WindowGroup("Agent Vault") {
            RootContentView(store: store)
        }
        .windowToolbarStyle(.unifiedCompact)
        .defaultSize(width: 760, height: 560)
        .commands {
            CommandMenu("Vault") {
                Button("Open Repository…") {
                    store.promptOpenWorkspaceFolder()
                }
                .keyboardShortcut("o", modifiers: [.command])
                .disabled(store.phase != .dropChamber)

                Button("Connect Desktop App / IDE…") {
                    store.showIdeConnectorsSheet = true
                }
                .keyboardShortcut("i", modifiers: [.command, .shift])
                .disabled(store.selectedWorkspaceURL == nil)

                Button("Vault Policy Studio…") {
                    store.showPolicyStudioSheet = true
                }
                .keyboardShortcut("p", modifiers: [.command, .shift])
                .disabled(store.selectedWorkspaceURL == nil)

                Divider()

                Button("Allow Pending Request for Session") {
                    store.resolveTopJitPrompt(allowForSession: true)
                }
                .keyboardShortcut("y", modifiers: [.command, .option])
                .disabled(store.pendingJitPrompts.isEmpty)

                Button("Block Pending Request") {
                    store.resolveTopJitPrompt(allowForSession: false)
                }
                .keyboardShortcut("n", modifiers: [.command, .option])
                .disabled(store.pendingJitPrompts.isEmpty)

                Divider()

                Button("Toggle Bottom Telemetry Strip") {
                    store.showBottomStatusStrip.toggle()
                }
                .keyboardShortcut("/", modifiers: [.command])

                Button("Show Kernel Boot Log (hvc0)") {
                    store.showDiagnosticsSheet = true
                }
                .keyboardShortcut("d", modifiers: [.command, .shift])
                .disabled(store.phase == .dropChamber)

                Divider()

                Button("Kill Sandbox & Zeroize RAM") {
                    store.emergencyKillAndZeroize()
                }
                .keyboardShortcut("k", modifiers: [.command, .shift])
                .disabled(store.phase == .dropChamber)
            }
        }

        MenuBarExtra {
            MenuBarGuardView(store: store)
        } label: {
            Image(
                systemName: store.activeExfilAlert != nil || !store.pendingJitPrompts.isEmpty
                    ? "exclamationmark.shield.fill"
                    : "lock.shield.fill"
            )
        }
        .menuBarExtraStyle(.window)
    }
}
