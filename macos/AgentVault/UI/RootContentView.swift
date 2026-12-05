import SwiftUI

struct RootContentView: View {
    let store: VaultSessionStore

    var body: some View {
        Group {
            switch store.phase {
            case .dropChamber, .booting:
                DropChamberView(store: store)
            case let .activeWorkspace(isLoopback):
                WorkspaceWindowView(store: store, isLoopback: isLoopback)
                    .frame(minWidth: 920, minHeight: 600)
            }
        }
        .preferredColorScheme(.dark)
    }
}
