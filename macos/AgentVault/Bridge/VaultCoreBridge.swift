import Foundation
import Virtualization

/// Safe Swift wrapper around `VaultSession*` (`vault_core.h`).
///
/// Marshals background Rust Tokio callbacks (`VaultEventCallback`, `VaultPtyOutputCallback`)
/// onto `@MainActor` handlers and coordinates `VsockConnectionTable` cleanup.
final class VaultCoreBridge: @unchecked Sendable {
    private final class CallbackBox: @unchecked Sendable {
        let connectionTable: VsockConnectionTable
        let onEvent: @Sendable (VaultCoreEvent) -> Void
        let onPtyBytes: @Sendable (Data) -> Void

        init(
            connectionTable: VsockConnectionTable,
            onEvent: @escaping @Sendable (VaultCoreEvent) -> Void,
            onPtyBytes: @escaping @Sendable (Data) -> Void
        ) {
            self.connectionTable = connectionTable
            self.onEvent = onEvent
            self.onPtyBytes = onPtyBytes
        }
    }

    private let lock = NSLock()
    private var sessionPtr: OpaquePointer?
    private var callbackBoxPtr: UnsafeMutableRawPointer?
    let connectionTable = VsockConnectionTable()

    // MARK: - Static Pre-Flight Workspace Scan (No VM Required)

    static func scanWorkspaceManifest(at url: URL) -> WorkspaceManifest? {
        return url.path.withCString { cPath in
            guard let rawJsonPtr = vault_scan_workspace_manifest(cPath) else {
                return nil
            }
            defer { vault_string_free(rawJsonPtr) }
            let jsonString = String(cString: rawJsonPtr)
            guard let data = jsonString.data(using: .utf8) else {
                return nil
            }
            return try? JSONDecoder().decode(WorkspaceManifest.self, from: data)
        }
    }

    // MARK: - Live Session Lifecycle

    init?(
        workspaceURL: URL,
        onEvent: @escaping @Sendable (VaultCoreEvent) -> Void,
        onPtyBytes: @escaping @Sendable (Data) -> Void
    ) {
        let table = self.connectionTable
        let box = CallbackBox(
            connectionTable: table,
            onEvent: { event in
                if case let .vsockClosed(_, connId) = event {
                    table.releaseConnection(connId: connId)
                }
                onEvent(event)
            },
            onPtyBytes: onPtyBytes
        )

        let retainedBox = Unmanaged.passRetained(box).toOpaque()

        let createdSession: OpaquePointer? = workspaceURL.path.withCString { cPath in
            vault_session_create(
                cPath,
                vaultCoreEventTrampoline,
                vaultCorePtyTrampoline,
                retainedBox
            )
        }

        guard let createdSession else {
            Unmanaged<CallbackBox>.fromOpaque(retainedBox).release()
            return nil
        }

        self.sessionPtr = createdSession
        self.callbackBoxPtr = retainedBox
    }

    deinit {
        destroy()
    }

    /// Shuts down all Rust `vsock` tasks, releases retained `VZVirtioSocketConnection`s,
    /// and invokes `Zeroize` on all host secret memory.
    func destroy() {
        lock.lock()
        let session = sessionPtr
        let boxPtr = callbackBoxPtr
        sessionPtr = nil
        callbackBoxPtr = nil
        lock.unlock()

        connectionTable.closeAll()

        if let session {
            vault_session_destroy(session)
        }
        if let boxPtr {
            let boxAddr = Int(bitPattern: boxPtr)
            // Delay release briefly so any in-flight background callback returns cleanly.
            DispatchQueue.global().asyncAfter(deadline: .now() + 0.25) {
                if let ptr = UnsafeMutableRawPointer(bitPattern: boxAddr) {
                    Unmanaged<CallbackBox>.fromOpaque(ptr).release()
                }
            }
        }
    }

    // MARK: - Vsock Intake (`VZVirtioSocketConnection` + Raw Loopback FD)

    func acceptVsockConnection(_ connection: VZVirtioSocketConnection, port: UInt32) -> Bool {
        guard let dup = connectionTable.registerAndDup(connection) else {
            return false
        }
        lock.lock()
        guard let session = sessionPtr else {
            lock.unlock()
            Darwin.close(dup.ownedFd)
            connectionTable.releaseConnection(connId: dup.connId)
            return false
        }
        let accepted = vault_session_accept_vsock(session, port, dup.connId, dup.ownedFd)
        lock.unlock()

        if !accepted {
            connectionTable.releaseConnection(connId: dup.connId)
        }
        return accepted
    }

    /// Accepts an already-owned raw file descriptor (used by `#if DEBUG` loopback harness).
    func acceptOwnedDescriptor(_ ownedFd: Int32, port: UInt32, connId: UInt64 = 900_001) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard let session = sessionPtr else {
            if ownedFd >= 0 { Darwin.close(ownedFd) }
            return false
        }
        return vault_session_accept_vsock(session, port, connId, ownedFd)
    }

    // MARK: - PTY I/O & JIT Resolution

    func writePtyStdin(_ data: Data) {
        guard !data.isEmpty else { return }
        lock.lock()
        defer { lock.unlock() }
        guard let session = sessionPtr else { return }
        data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.bindMemory(to: UInt8.self).baseAddress else { return }
            _ = vault_session_pty_write(session, base, UInt(data.count))
        }
    }

    func resizePty(cols: UInt16, rows: UInt16) {
        lock.lock()
        defer { lock.unlock() }
        guard let session = sessionPtr else { return }
        _ = vault_session_pty_resize(session, cols, rows)
    }

    func resolveJit(requestId: UInt64, allowForSession: Bool) {
        lock.lock()
        defer { lock.unlock() }
        guard let session = sessionPtr else { return }
        _ = vault_session_resolve_jit(session, requestId, allowForSession)
    }

    fileprivate static func dispatchEvent(ctx: UnsafeMutableRawPointer?, jsonPtr: UnsafePointer<CChar>?) {
        guard let ctx, let jsonPtr else { return }
        let box = Unmanaged<CallbackBox>.fromOpaque(ctx).takeUnretainedValue()
        let json = String(cString: jsonPtr)
        guard let data = json.data(using: .utf8),
              let event = try? JSONDecoder().decode(VaultCoreEvent.self, from: data)
        else {
            return
        }
        box.onEvent(event)
    }

    fileprivate static func dispatchPty(ctx: UnsafeMutableRawPointer?, bytes: UnsafePointer<UInt8>?, len: Int) {
        guard let ctx, let bytes, len > 0 else { return }
        let box = Unmanaged<CallbackBox>.fromOpaque(ctx).takeUnretainedValue()
        let chunk = Data(bytes: bytes, count: len)
        box.onPtyBytes(chunk)
    }
}

private func vaultCoreEventTrampoline(
    ctx: UnsafeMutableRawPointer?,
    eventJson: UnsafePointer<CChar>?
) {
    VaultCoreBridge.dispatchEvent(ctx: ctx, jsonPtr: eventJson)
}

private func vaultCorePtyTrampoline(
    ctx: UnsafeMutableRawPointer?,
    bytes: UnsafePointer<UInt8>?,
    len: UInt
) {
    VaultCoreBridge.dispatchPty(ctx: ctx, bytes: bytes, len: Int(len))
}
