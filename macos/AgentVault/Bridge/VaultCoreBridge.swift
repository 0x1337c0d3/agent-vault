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

    static func auditLogPath() -> String? {
        guard let ptr = vault_audit_log_path() else { return nil }
        defer { vault_string_free(ptr) }
        return String(cString: ptr)
    }

    static func realUserHomeDirectory() -> URL {
        if let ptr = vault_real_user_home_dir() {
            defer { vault_string_free(ptr) }
            let path = String(cString: ptr)
            if !path.isEmpty {
                return URL(fileURLWithPath: path, isDirectory: true)
            }
        }
        return FileManager.default.homeDirectoryForCurrentUser
    }

    static func ensureHostSshPubkey() -> String? {
        guard let ptr = vault_ensure_host_ssh_pubkey() else { return nil }
        defer { vault_string_free(ptr) }
        return String(cString: ptr)
    }

    static func companionCliPath() -> String {
        let fm = FileManager.default
        if let bundled = Bundle.main.executableURL?
            .deletingLastPathComponent()
            .appendingPathComponent("agent-vault"),
           fm.isExecutableFile(atPath: bundled.path)
        {
            return bundled.path
        }
        let localBin = realUserHomeDirectory().appendingPathComponent(".local/bin/agent-vault")
        if fm.isExecutableFile(atPath: localBin.path) {
            return localBin.path
        }
        return "agent-vault"
    }

    static func readWorkspacePolicy(at url: URL) -> WorkspacePolicyDocument? {
        url.path.withCString { cPath in
            guard let ptr = vault_read_workspace_policy(cPath) else { return nil }
            defer { vault_string_free(ptr) }
            guard let data = String(cString: ptr).data(using: .utf8) else { return nil }
            return try? JSONDecoder().decode(WorkspacePolicyDocument.self, from: data)
        }
    }

    static func saveWorkspacePolicy(at url: URL, update: WorkspacePolicyUpdate) -> Bool {
        guard let jsonData = try? JSONEncoder().encode(update),
              let jsonStr = String(data: jsonData, encoding: .utf8)
        else {
            return false
        }
        return url.path.withCString { cRoot in
            jsonStr.withCString { cJson in
                vault_save_workspace_policy(cRoot, cJson)
            }
        }
    }

    static func buildIdeConnectors(at url: URL) -> IdeConnectorBundle? {
        let cliPath = companionCliPath()
        return url.path.withCString { cRoot in
            cliPath.withCString { cCli in
                guard let ptr = vault_build_ide_connectors(cRoot, cCli) else { return nil }
                defer { vault_string_free(ptr) }
                guard let data = String(cString: ptr).data(using: .utf8) else { return nil }
                return try? JSONDecoder().decode(IdeConnectorBundle.self, from: data)
            }
        }
    }

    static func installIdeConnector(target: String, at url: URL, destinationFile: URL? = nil) -> String? {
        let cliPath = companionCliPath()
        return target.withCString { cTarget in
            url.path.withCString { cRoot in
                cliPath.withCString { cCli in
                    if let destPath = destinationFile?.path {
                        return destPath.withCString { cDest in
                            guard let ptr = vault_install_ide_connector_at_path(cTarget, cRoot, cCli, cDest) else {
                                return nil
                            }
                            defer { vault_string_free(ptr) }
                            return String(cString: ptr)
                        }
                    } else {
                        guard let ptr = vault_install_ide_connector(cTarget, cRoot, cCli) else {
                            return nil
                        }
                        defer { vault_string_free(ptr) }
                        return String(cString: ptr)
                    }
                }
            }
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

    func setInitialCommand(_ args: [String]) {
        lock.lock()
        defer { lock.unlock() }
        guard let session = sessionPtr else { return }
        if args.isEmpty {
            _ = vault_session_set_command(session, nil, 0)
            return
        }
        var nulJoined = Data()
        for (idx, arg) in args.enumerated() {
            if idx > 0 { nulJoined.append(0) }
            nulJoined.append(contentsOf: arg.utf8)
        }
        nulJoined.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.bindMemory(to: UInt8.self).baseAddress else { return }
            _ = vault_session_set_command(session, base, UInt(nulJoined.count))
        }
    }

    func pinnedMcpTools() -> [String: [McpPinnedToolItem]] {
        lock.lock()
        defer { lock.unlock() }
        guard let session = sessionPtr,
              let ptr = vault_session_pinned_mcp_tools(session)
        else {
            return [:]
        }
        defer { vault_string_free(ptr) }
        guard let data = String(cString: ptr).data(using: .utf8),
              let decoded = try? JSONDecoder().decode([String: [McpPinnedToolItem]].self, from: data)
        else {
            return [:]
        }
        return decoded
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
