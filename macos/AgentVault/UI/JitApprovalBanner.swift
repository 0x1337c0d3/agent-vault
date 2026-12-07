import SwiftUI

/// Non-focus-stealing translucent macOS banners anchored to the top of the workspace viewport.
/// Lets the developer keep typing in the terminal or approve/block via `⌥⌘Y` / `⌥⌘N`.
struct JitApprovalBannerStack: View {
    let store: VaultSessionStore

    var body: some View {
        VStack(spacing: 8) {
            if let alert = store.activeExfilAlert {
                ExfiltrationKillSwitchBanner(
                    alert: alert,
                    onInspect: {
                        store.showWireInspector = true
                        store.dismissExfiltrationAlert()
                    },
                    onKillVM: {
                        store.emergencyKillAndZeroize()
                    },
                    onDismiss: {
                        store.dismissExfiltrationAlert()
                    }
                )
                .transition(.move(edge: .top).combined(with: .opacity))
            }

            if let prompt = store.pendingJitPrompts.first {
                JitDomainPromptBanner(
                    prompt: prompt,
                    queuedCount: store.pendingJitPrompts.count - 1,
                    onAllowSession: {
                        store.resolveJitPrompt(prompt, allowForSession: true)
                    },
                    onBlock: {
                        store.resolveJitPrompt(prompt, allowForSession: false)
                    }
                )
                .transition(.move(edge: .top).combined(with: .opacity))
            }
        }
        .padding(.horizontal, 14)
        .padding(.top, 10)
        .animation(.spring(response: 0.28, dampingFraction: 0.86), value: store.activeExfilAlert)
        .animation(.spring(response: 0.28, dampingFraction: 0.86), value: store.pendingJitPrompts)
    }
}

private struct JitDomainPromptBanner: View {
    let prompt: JitPromptItem
    let queuedCount: Int
    let onAllowSession: () -> Void
    let onBlock: () -> Void

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1.0)) { context in
            let remaining = max(0, Int(prompt.expiresAt.timeIntervalSince(context.date).rounded(.up)))

            HStack(spacing: 12) {
                Image(systemName: "hand.raised.circle.fill")
                    .font(.title2)
                    .symbolRenderingMode(.hierarchical)
                    .foregroundStyle(VaultTheme.statusWarning)

                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text("Approval Requested for Outbound Credential")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.primary)

                        if queuedCount > 0 {
                            Text("+\(queuedCount) more")
                                .font(.caption2.weight(.medium))
                                .foregroundStyle(.secondary)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 1)
                                .background(VaultTheme.subtleFill, in: Capsule())
                        }
                    }

                    HStack(spacing: 6) {
                        Text(prompt.envKey)
                            .font(.caption.monospaced().weight(.medium))
                            .foregroundStyle(.primary)
                        Image(systemName: "arrow.right")
                            .font(.caption2)
                            .foregroundStyle(.tertiary)
                        Text(prompt.targetHost)
                            .font(.caption.monospaced().weight(.medium))
                            .foregroundStyle(.primary)
                        Text("· Header Only · \(remaining)s")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                Spacer()

                Button("Block", action: onBlock)
                    .buttonStyle(.bordered)
                    .controlSize(.small)

                Button("Allow for Session", action: onAllowSession)
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
            .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .strokeBorder(VaultTheme.separator, lineWidth: 0.75)
            )
            .shadow(color: .black.opacity(0.16), radius: 10, y: 4)
        }
    }
}

private struct ExfiltrationKillSwitchBanner: View {
    let alert: ExfiltrationAlertItem
    let onInspect: () -> Void
    let onKillVM: () -> Void
    let onDismiss: () -> Void

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: "exclamationmark.octagon.fill")
                .font(.title2)
                .symbolRenderingMode(.hierarchical)
                .foregroundStyle(VaultTheme.statusDanger)

            VStack(alignment: .leading, spacing: 2) {
                Text("Secret Exfiltration Blocked")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.primary)

                Text("\(alert.envKey) → \(alert.targetHost) (\(alert.reason.replacingOccurrences(of: "_", with: " ")))")
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
            }

            Spacer()

            Button("Inspect", action: onInspect)
                .buttonStyle(.bordered)
                .controlSize(.small)

            Button("Stop Sandbox", role: .destructive, action: onKillVM)
                .buttonStyle(.borderedProminent)
                .tint(VaultTheme.statusDanger)
                .controlSize(.small)

            Button(action: onDismiss) {
                Image(systemName: "xmark")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
            }
            .buttonStyle(.borderless)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(VaultTheme.statusDanger.opacity(0.55), lineWidth: 1)
        )
        .shadow(color: .black.opacity(0.18), radius: 10, y: 4)
    }
}
