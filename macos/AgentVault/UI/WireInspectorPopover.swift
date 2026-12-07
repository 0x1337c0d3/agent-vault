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
                    Text("Activity & Security Log")
                        .font(.headline)
                        .foregroundStyle(.primary)
                    Text("Sanitized wire telemetry · Raw secret values are never logged")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Boot Log…") {
                    store.showWireInspector = false
                    store.showDiagnosticsSheet = true
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }

            #if DEBUG
            HStack(spacing: 8) {
                Text("Simulate:")
                    .font(.caption)
                    .foregroundStyle(.secondary)

                Button("JIT Prompt") {
                    store.simulateJitApprovalBanner()
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)

                Button("Exfiltration Alert") {
                    store.simulateExfiltrationKillSwitch()
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
            }
            #endif

            Divider()

            if store.wireLog.isEmpty {
                VStack(spacing: 6) {
                    Image(systemName: "checkmark.shield")
                        .font(.title2)
                        .foregroundStyle(.tertiary)
                    Text("No activity recorded yet")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, minHeight: 160)
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 0) {
                        ForEach(Array(store.wireLog.enumerated()), id: \.element.id) { index, item in
                            HStack(alignment: .top, spacing: 8) {
                                Text(Self.timeFormatter.string(from: item.timestamp))
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(.tertiary)
                                    .padding(.top, 2)

                                Text(item.category)
                                    .font(.caption2.monospaced().weight(.semibold))
                                    .foregroundStyle(badgeColor(for: item.severity))
                                    .frame(width: 54, alignment: .leading)
                                    .padding(.top, 2)

                                VStack(alignment: .leading, spacing: 2) {
                                    Text(item.summary)
                                        .font(.caption.weight(.medium))
                                        .foregroundStyle(.primary)
                                    Text(item.detail)
                                        .font(.caption2.monospaced())
                                        .foregroundStyle(.secondary)
                                }
                                Spacer(minLength: 0)
                            }
                            .padding(.vertical, 7)
                            .padding(.horizontal, 4)

                            if index < store.wireLog.count - 1 {
                                Divider()
                            }
                        }
                    }
                }
                .frame(height: 280)
            }
        }
        .padding(14)
        .frame(width: 460)
    }

    private func badgeColor(for severity: WireLogSeverity) -> Color {
        switch severity {
        case .nominal: return VaultTheme.statusNominal
        case .swap: return VaultTheme.statusInfo
        case .warning: return VaultTheme.statusWarning
        case .blocked: return VaultTheme.statusDanger
        }
    }
}
