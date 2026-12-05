import SwiftUI

/// Non-focus-stealing translucent instrument banners anchored to the top of the terminal viewport.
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
        .animation(.spring(response: 0.28, dampingFraction: 0.84), value: store.activeExfilAlert)
        .animation(.spring(response: 0.28, dampingFraction: 0.84), value: store.pendingJitPrompts)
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
                StatusLED(color: VaultTheme.jitAmber, pulsing: true)

                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text("Sandbox requests outbound secret injection")
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(.white)

                        if queuedCount > 0 {
                            Text("+\(queuedCount) queued")
                                .font(.system(size: 10, weight: .medium, design: .monospaced))
                                .foregroundStyle(VaultTheme.jitAmber)
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .background(VaultTheme.jitAmber.opacity(0.16), in: Capsule())
                        }
                    }

                    HStack(spacing: 6) {
                        Text(prompt.envKey)
                            .font(.system(size: 11.5, weight: .semibold, design: .monospaced))
                            .foregroundStyle(VaultTheme.jitAmber)
                        Image(systemName: "arrow.right")
                            .font(.system(size: 10, weight: .bold))
                            .foregroundStyle(VaultTheme.mutedText)
                        Text(prompt.targetHost)
                            .font(.system(size: 11.5, weight: .semibold, design: .monospaced))
                            .foregroundStyle(.white)
                        Text("· Header Only · \(remaining)s")
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(VaultTheme.mutedText)
                    }
                }

                Spacer()

                Button(action: onBlock) {
                    Text("Block  ⌥⌘N")
                        .font(.system(size: 11.5, weight: .medium))
                        .padding(.horizontal, 10)
                        .padding(.vertical, 5)
                }
                .buttonStyle(.plain)
                .background(Color.white.opacity(0.08), in: RoundedRectangle(cornerRadius: 7, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 7, style: .continuous)
                        .strokeBorder(VaultTheme.hairlineStrong, lineWidth: 1)
                )

                Button(action: onAllowSession) {
                    Text("Allow Session  ⌥⌘Y")
                        .font(.system(size: 11.5, weight: .semibold))
                        .foregroundStyle(.black)
                        .padding(.horizontal, 11)
                        .padding(.vertical, 5)
                }
                .buttonStyle(.plain)
                .background(VaultTheme.jitAmber, in: RoundedRectangle(cornerRadius: 7, style: .continuous))
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
            .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 11, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 11, style: .continuous)
                    .strokeBorder(VaultTheme.jitAmber.opacity(0.55), lineWidth: 1)
            )
            .shadow(color: .black.opacity(0.45), radius: 14, y: 6)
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
            Image(systemName: "exclamationmark.shield.fill")
                .font(.system(size: 18, weight: .semibold))
                .foregroundStyle(VaultTheme.killCrimson)

            VStack(alignment: .leading, spacing: 2) {
                Text("EXFILTRATION BLOCKED — Connection aborted before upstream socket opened")
                    .font(.system(size: 12, weight: .bold))
                    .foregroundStyle(.white)

                Text("\(alert.envKey) detected heading to \(alert.targetHost) (\(alert.reason.replacingOccurrences(of: "_", with: " ")))")
                    .font(.system(size: 11.5, design: .monospaced))
                    .foregroundStyle(Color(red: 1.0, green: 0.75, blue: 0.75))
            }

            Spacer()

            Button("Inspect", action: onInspect)
                .buttonStyle(.plain)
                .font(.system(size: 11.5, weight: .medium))
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .background(Color.white.opacity(0.10), in: RoundedRectangle(cornerRadius: 7, style: .continuous))

            Button("Kill & Wipe RAM", action: onKillVM)
                .buttonStyle(.plain)
                .font(.system(size: 11.5, weight: .semibold))
                .foregroundStyle(.white)
                .padding(.horizontal, 11)
                .padding(.vertical, 5)
                .background(VaultTheme.killCrimson, in: RoundedRectangle(cornerRadius: 7, style: .continuous))

            Button(action: onDismiss) {
                Image(systemName: "xmark")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(VaultTheme.mutedText)
                    .padding(5)
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .background(
            RoundedRectangle(cornerRadius: 11, style: .continuous)
                .fill(Color(red: 0.22, green: 0.06, blue: 0.07).opacity(0.95))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 11, style: .continuous)
                .strokeBorder(VaultTheme.killCrimson.opacity(0.75), lineWidth: 1)
        )
        .shadow(color: .black.opacity(0.5), radius: 16, y: 6)
    }
}
