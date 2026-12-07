import AppKit
@preconcurrency import SwiftTerm
import SwiftUI

/// High-throughput truecolor `SwiftTerm` surface wired directly to `vsock:5002`.
///
/// Streams incoming sanitized PTY bytes via a direct `@MainActor` closure (avoiding SwiftUI diffing)
/// and forwards `sizeChanged(newCols:newRows:)` straight to `vault_session_pty_resize` (`TIOCSWINSZ`).
struct TerminalSurfaceView: NSViewRepresentable {
    let store: VaultSessionStore

    func makeCoordinator() -> Coordinator {
        Coordinator(store: store)
    }

    func makeNSView(context: Context) -> TerminalView {
        let term = TerminalView(frame: NSRect(x: 0, y: 0, width: 960, height: 600))
        term.terminalDelegate = context.coordinator
        term.font = Self.preferredTerminalFont()
        term.nativeBackgroundColor = VaultTheme.terminalBackground
        term.nativeForegroundColor = VaultTheme.terminalForeground
        term.caretColor = VaultTheme.terminalCursor
        term.optionAsMetaKey = true

        store.bindTerminalOutputSink { [weak term] data in
            guard let term, !data.isEmpty else { return }
            let bytes = [UInt8](data)
            term.feed(byteArray: bytes[...])
        }

        DispatchQueue.main.async {
            term.window?.makeFirstResponder(term)
        }

        return term
    }

    func updateNSView(_ nsView: TerminalView, context: Context) {
        context.coordinator.store = store
        nsView.nativeBackgroundColor = VaultTheme.terminalBackground
        nsView.nativeForegroundColor = VaultTheme.terminalForeground
        nsView.caretColor = VaultTheme.terminalCursor
    }

    private static func preferredTerminalFont() -> NSFont {
        let candidates = ["SFMono-Regular", "JetBrainsMono-Regular", "Menlo-Regular"]
        for name in candidates {
            if let font = NSFont(name: name, size: 13) {
                return font
            }
        }
        return NSFont.monospacedSystemFont(ofSize: 13, weight: .regular)
    }

    @MainActor
    final class Coordinator: NSObject, @preconcurrency TerminalViewDelegate {
        var store: VaultSessionStore

        init(store: VaultSessionStore) {
            self.store = store
        }

        func sizeChanged(source: TerminalView, newCols: Int, newRows: Int) {
            store.resizeTerminal(cols: newCols, rows: newRows)
        }

        func setTerminalTitle(source: TerminalView, title: String) {
            store.updateTerminalTitle(title)
        }

        func hostCurrentDirectoryUpdate(source: TerminalView, directory: String?) {}

        func send(source: TerminalView, data: ArraySlice<UInt8>) {
            store.sendTerminalInput(Data(data))
        }

        func scrolled(source: TerminalView, position: Double) {}

        func requestOpenLink(source: TerminalView, link: String, params: [String: String]) {
            guard let url = URL(string: link),
                  let scheme = url.scheme?.lowercased(),
                  scheme == "https" || scheme == "http"
            else {
                return
            }
            NSWorkspace.shared.open(url)
        }

        func bell(source: TerminalView) {
            NSSound.beep()
        }

        func clipboardCopy(source: TerminalView, content: Data) {
            // Even if SwiftTerm supports OSC 52 internally, `pty_filter.rs` already strips OSC 52
            // before bytes ever reach `SwiftTerm`. Keep explicit user copy working cleanly.
            guard let str = String(data: content, encoding: .utf8) else { return }
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(str, forType: .string)
        }

        func rangeChanged(source: TerminalView, startY: Int, endY: Int) {}
    }
}
