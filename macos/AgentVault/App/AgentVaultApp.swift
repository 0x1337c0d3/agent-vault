import AppKit
import SwiftUI

final class AgentVaultAppDelegate: NSObject, NSApplicationDelegate {
    var onTerminationCleanup: (() -> Void)?

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        // Keep Agent Vault resident in the macOS Status Menu when the main window is closed.
        false
    }

    func applicationWillTerminate(_ notification: Notification) {
        onTerminationCleanup?()
    }
}

@main
struct AgentVaultApp: App {
    @NSApplicationDelegateAdaptor(AgentVaultAppDelegate.self) private var appDelegate
    @State private var store = VaultSessionStore()

    var body: some Scene {
        Window("Agent Vault", id: "main") {
            RootContentView(store: store)
                .onAppear {
                    let capturedStore = store
                    appDelegate.onTerminationCleanup = {
                        MainActor.assumeIsolated {
                            if capturedStore.phase != .dropChamber {
                                capturedStore.emergencyKillAndZeroize()
                            }
                        }
                    }
                }
        }
        .windowToolbarStyle(.unified)
        .defaultSize(width: 880, height: 600)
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

                Button("Setup & Host Permissions…") {
                    store.showSetupOnboardingSheet = true
                }
                .keyboardShortcut("s", modifiers: [.command, .shift])

                Button("Open-Source & Linux Attribution…") {
                    store.showLicensesSheet = true
                }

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

                Button("Stop Sandbox & Zeroize RAM") {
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
