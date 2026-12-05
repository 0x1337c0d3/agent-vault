import AppKit
import SwiftUI

/// "Tactile Vault" design tokens — warm anodized graphite, hairline machined borders,
/// physical LED indicators, and monospaced instrument typography.
enum VaultTheme {
    // Surfaces
    static let canvasBackground = Color(red: 0.075, green: 0.078, blue: 0.088)
    static let chamberWell = Color(red: 0.055, green: 0.058, blue: 0.066)
    static let cardSurface = Color(red: 0.105, green: 0.110, blue: 0.124)
    static let elevatedSurface = Color(red: 0.135, green: 0.142, blue: 0.160)
    static let terminalBackground = NSColor(calibratedRed: 0.063, green: 0.067, blue: 0.076, alpha: 1.0)
    static let terminalForeground = NSColor(calibratedRed: 0.902, green: 0.914, blue: 0.937, alpha: 1.0)
    static let terminalCursor = NSColor(calibratedRed: 0.369, green: 0.918, blue: 0.831, alpha: 1.0)

    // Borders
    static let hairline = Color.white.opacity(0.085)
    static let hairlineStrong = Color.white.opacity(0.16)

    // Semantic Instrument Accents
    static let sealEmerald = Color(red: 0.204, green: 0.827, blue: 0.600)
    static let swapCyan = Color(red: 0.369, green: 0.918, blue: 0.831)
    static let jitAmber = Color(red: 0.961, green: 0.620, blue: 0.043)
    static let killCrimson = Color(red: 0.937, green: 0.267, blue: 0.267)
    static let mutedText = Color(white: 0.60)
    static let subtleText = Color(white: 0.44)
}

struct MachinedCardModifier: ViewModifier {
    var cornerRadius: CGFloat = 12
    var fill: Color = VaultTheme.cardSurface

    func body(content: Content) -> some View {
        content
            .background(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .fill(fill)
            )
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(
                        LinearGradient(
                            colors: [Color.white.opacity(0.13), Color.white.opacity(0.04)],
                            startPoint: .top,
                            endPoint: .bottom
                        ),
                        lineWidth: 1
                    )
            )
    }
}

extension View {
    func machinedCard(cornerRadius: CGFloat = 12, fill: Color = VaultTheme.cardSurface) -> some View {
        modifier(MachinedCardModifier(cornerRadius: cornerRadius, fill: fill))
    }
}

struct StatusLED: View {
    let color: Color
    var pulsing: Bool = false
    @State private var glow = false

    var body: some View {
        Circle()
            .fill(color)
            .frame(width: 7, height: 7)
            .shadow(color: color.opacity(glow ? 0.85 : 0.35), radius: glow ? 5 : 2)
            .onAppear {
                guard pulsing else { return }
                withAnimation(.easeInOut(duration: 1.6).repeatForever(autoreverses: true)) {
                    glow = true
                }
            }
    }
}
