import SwiftUI

struct RootContentView: View {
    @Bindable var store: VaultSessionStore

    var body: some View {
        Group {
            switch store.phase {
            case .dropChamber, .booting:
                DropChamberView(store: store)
            case let .activeWorkspace(isLoopback):
                WorkspaceWindowView(store: store, isLoopback: isLoopback)
                    .frame(minWidth: 880, minHeight: 560)
            }
        }
        .sheet(isPresented: $store.showSetupOnboardingSheet) {
            SetupOnboardingSheet(store: store)
        }
        .sheet(isPresented: $store.showLicensesSheet) {
            OpenSourceLicensesSheet(store: store)
        }
    }
}
