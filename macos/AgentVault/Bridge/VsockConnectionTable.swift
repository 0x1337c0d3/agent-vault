import Darwin
import Foundation
import Virtualization

/// Retains `VZVirtioSocketConnection` instances while Rust's Tokio runtime owns a `dup()`'d
/// file descriptor for the same underlying virtio-vsock channel.
///
/// Why this exists:
/// `VZVirtioSocketConnection` automatically closes its underlying socket when the Objective-C
/// object deallocates. By retaining `VZVirtioSocketConnection` keyed by `connId` until Rust
/// emits `VaultCoreEvent.vsockClosed(port:connId:)`, and passing a `dup()`'d descriptor into
/// `vault_session_accept_vsock` (which immediately sets `O_NONBLOCK | FD_CLOEXEC`), neither side
/// can race or double-close the descriptor.
final class VsockConnectionTable: @unchecked Sendable {
    private let lock = NSLock()
    private var nextConnId: UInt64 = 1
    private var active: [UInt64: VZVirtioSocketConnection] = [:]

    struct DuplicatedConnection {
        let connId: UInt64
        let ownedFd: Int32
    }

    /// Retains `connection` and returns a `dup()`'d file descriptor ready to transfer to Rust.
    func registerAndDup(_ connection: VZVirtioSocketConnection) -> DuplicatedConnection? {
        let rawFd = connection.fileDescriptor
        guard rawFd >= 0 else {
            return nil
        }

        let dupFd = Darwin.dup(rawFd)
        guard dupFd >= 0 else {
            return nil
        }

        lock.lock()
        let id = nextConnId
        nextConnId &+= 1
        active[id] = connection
        lock.unlock()

        return DuplicatedConnection(connId: id, ownedFd: dupFd)
    }

    /// Releases and closes the retained `VZVirtioSocketConnection` once Rust drops its `OwnedFd`.
    func releaseConnection(connId: UInt64) {
        lock.lock()
        let conn = active.removeValue(forKey: connId)
        lock.unlock()
        conn?.close()
    }

    /// Tears down all retained connections when the VM stops or emergency kill fires.
    func closeAll() {
        lock.lock()
        let all = Array(active.values)
        active.removeAll()
        lock.unlock()
        for conn in all {
            conn.close()
        }
    }

    var activeCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return active.count
    }
}
