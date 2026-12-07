import AppKit
import SwiftUI

/// Native macOS semantic design tokens & lightweight card helpers.
/// Adapts automatically to macOS Light Mode, Dark Mode, Increased Contrast, and user Accent Color.
enum VaultTheme {
    // Semantic macOS Surfaces
    static let windowBackground = Color(nsColor: .windowBackgroundColor)
    static let cardSurface = Color(nsColor: .controlBackgroundColor)
    static let wellSurface = Color(nsColor: .textBackgroundColor)
    static let subtleFill = Color.primary.opacity(0.045)
    static let separator = Color(nsColor: .separatorColor)

    // Adaptive Terminal Palette (Crisp Paper/Ink in Light Mode, Xcode Midnight Slate in Dark Mode)
    static let terminalBackground = NSColor(name: nil) { appearance in
        let isDark = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
        return isDark
            ? NSColor(srgbRed: 0.118, green: 0.122, blue: 0.137, alpha: 1.0)
            : NSColor(srgbRed: 0.992, green: 0.992, blue: 0.996, alpha: 1.0)
    }

    static let terminalForeground = NSColor(name: nil) { appearance in
        let isDark = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
        return isDark
            ? NSColor(srgbRed: 0.910, green: 0.914, blue: 0.929, alpha: 1.0)
            : NSColor(srgbRed: 0.114, green: 0.114, blue: 0.122, alpha: 1.0)
    }

    static let terminalCursor = NSColor.controlAccentColor

    // Calibrated Apple Semantic Status Colors
    static let statusNominal = Color(nsColor: .systemGreen)
    static let statusInfo = Color.accentColor
    static let statusWarning = Color(nsColor: .systemOrange)
    static let statusDanger = Color(nsColor: .systemRed)
}

struct NativeSectionCardModifier: ViewModifier {
    var cornerRadius: CGFloat = 10
    var fill: Color = VaultTheme.cardSurface

    func body(content: Content) -> some View {
        content
            .background(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .fill(fill)
            )
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(Color(nsColor: .separatorColor).opacity(0.65), lineWidth: 0.75)
            )
    }
}

extension View {
    func nativeCard(cornerRadius: CGFloat = 10, fill: Color = VaultTheme.cardSurface) -> some View {
        modifier(NativeSectionCardModifier(cornerRadius: cornerRadius, fill: fill))
    }
}

struct StatusDot: View {
    let color: Color

    var body: some View {
        Circle()
            .fill(color)
            .frame(width: 7, height: 7)
    }
}
