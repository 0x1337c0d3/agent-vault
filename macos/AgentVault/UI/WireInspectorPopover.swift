import SwiftUI

struct WireInspectorPopover: View {
    let store: VaultSessionStore

    private static let timeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f
    }()

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Live Wire & Shield Telemetry")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(.white)
                    Text("Sanitized audit log · Zero raw secret bytes ever logged")
                        .font(.system(size: 10.5))
                        .foregroundStyle(VaultTheme.mutedText)
                }
                Spacer()
                Button("Boot Log") {
                    store.showWireInspector = false
                    store.showDiagnosticsSheet = true
                }
                .buttonStyle(.plain)
                .font(.system(size: 11, weight: .medium, design: .monospaced))
                .foregroundStyle(VaultTheme.swapCyan)
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .machinedCard(cornerRadius: 6, fill: VaultTheme.elevatedSurface)
            }

            #if DEBUG
            HStack(spacing: 8) {
                Text("TEST HARNESS:")
                    .font(.system(size: 10, weight: .semibold, design: .monospaced))
                    .foregroundStyle(VaultTheme.subtleText)

                Button("Simulate JIT Prompt") {
                    store.simulateJitApprovalBanner()
                }
                .buttonStyle(.plain)
                .font(.system(size: 10.5, weight: .medium))
                .foregroundStyle(VaultTheme.jitAmber)
                .padding(.horizontal, 8)
                .padding(.vertical, 3)
                .background(VaultTheme.jitAmber.opacity(0.14), in: Capsule())

                Button("Simulate Kill-Switch") {
                    store.simulateExfiltrationKillSwitch()
                }
                .buttonStyle(.plain)
                .font(.system(size: 10.5, weight: .medium))
                .foregroundStyle(VaultTheme.killCrimson)
                .padding(.horizontal, 8)
                .padding(.vertical, 3)
                .background(VaultTheme.killCrimson.opacity(0.14), in: Capsule())
            }
            #endif

            Divider().overlay(VaultTheme.hairline)

            if store.wireLog.isEmpty {
                Text("No wire events recorded yet.")
                    .font(.system(size: 12))
                    .foregroundStyle(VaultTheme.mutedText)
                    .frame(maxWidth: .infinity, minHeight: 160)
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 6) {
                        ForEach(store.wireLog) { item in
                            HStack(alignment: .top, spacing: 8) {
                                Text(Self.timeFormatter.string(from: item.timestamp))
                                    .font(.system(size: 10.5, design: .monospaced))
                                    .foregroundStyle(VaultTheme.subtleText)

                                Text(item.category)
                                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                                    .foregroundStyle(badgeColor(for: item.severity))
                                    .frame(width: 50, alignment: .leading)

                                VStack(alignment: .leading, spacing: 1) {
                                    Text(item.summary)
                                        .font(.system(size: 11.5, weight: .medium, design: .monospaced))
                                        .foregroundStyle(.white)
                                    Text(item.detail)
                                        .font(.system(size: 10.5, design: .monospaced))
                                        .foregroundStyle(VaultTheme.mutedText)
                                }
                                Spacer(minLength: 0)
                            }
                            .padding(.horizontal, 8)
                            .padding(.vertical, 6)
                            .machinedCard(cornerRadius: 7, fill: VaultTheme.chamberWell)
                        }
                    }
                }
                .frame(height: 280)
            }
        }
        .padding(14)
        .frame(width: 470)
        .background(VaultTheme.cardSurface)
    }

    private func badgeColor(for severity: WireLogSeverity) -> Color {
        switch severity {
        case .nominal: return VaultTheme.sealEmerald
        case .swap: return VaultTheme.swapCyan
        case .warning: return VaultTheme.jitAmber
        case .blocked: return VaultTheme.killCrimson
        }
    }
}
