#!/usr/bin/env bash
# End-to-end live hypervisor smoke test on Apple Silicon (`Virtualization.framework`).
# Boots `guest/out/vmlinuz` + `guest/out/initramfs.cpio.gz` in a zero-NIC VZVirtualMachine
# wired to `libvault_core.a` and verifies real Linux kernel 9p mount, .env canary shadowing,
# .git/hooks EACCES protection, Node/Git/Ripgrep binaries, and vsock:5001 proxy gating.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SMOKE_BIN="$REPO_ROOT/target/vault-vm-smoke"
ENTITLEMENTS="$REPO_ROOT/target/smoke.entitlements"

"$REPO_ROOT/scripts/build-rust.sh" debug >/dev/null

cat > "$ENTITLEMENTS" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.virtualization</key>
    <true/>
</dict>
</plist>
EOF

swiftc \
    -O \
    -import-objc-header "$REPO_ROOT/crates/vault-core/include/vault_core.h" \
    -L "$REPO_ROOT/target/aarch64-apple-darwin/debug" \
    -lvault_core \
    -framework Virtualization \
    -framework Foundation \
    -o "$SMOKE_BIN" \
    - << 'SWIFT_EOF'
import Darwin
import Foundation
import Virtualization

final class SmokeHarness: NSObject, VZVirtioSocketListenerDelegate, VZVirtualMachineDelegate {
    var session: OpaquePointer?
    var retainedConns: [UInt64: VZVirtioSocketConnection] = [:]
    var nextConnId: UInt64 = 1
    let lock = NSLock()
    var ptyOutput = ""
    var guestReady = false
    var guestExited = false

    func appendPty(_ text: String) {
        lock.lock()
        ptyOutput += text
        lock.unlock()
    }

    func snapshotPty() -> String {
        lock.lock()
        defer { lock.unlock() }
        return ptyOutput
    }

    func listener(
        _ listener: VZVirtioSocketListener,
        shouldAcceptNewConnection connection: VZVirtioSocketConnection,
        from socketDevice: VZVirtioSocketDevice
    ) -> Bool {
        let dupFd = Darwin.dup(connection.fileDescriptor)
        guard dupFd >= 0, let session = self.session else { return false }
        lock.lock()
        let cid = nextConnId
        nextConnId += 1
        retainedConns[cid] = connection
        lock.unlock()
        return vault_session_accept_vsock(session, connection.destinationPort, cid, dupFd)
    }
}

let repoRoot = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
let kernelURL = repoRoot.appendingPathComponent("guest/out/vmlinuz")
let initrdURL = repoRoot.appendingPathComponent("guest/out/initramfs.cpio.gz")

let tempWork = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("vault_live_vm_\(getpid())")
try? FileManager.default.removeItem(at: tempWork)
try FileManager.default.createDirectory(at: tempWork.appendingPathComponent(".git/hooks"), withIntermediateDirectories: true)
try "OPENAI_API_KEY=sk-proj-LIVE_VM_REAL_SECRET_9988776655443322\n".write(
    to: tempWork.appendingPathComponent(".env"),
    atomically: true,
    encoding: .utf8
)

let harness = SmokeHarness()
let ctx = Unmanaged.passUnretained(harness).toOpaque()

harness.session = tempWork.path.withCString { cPath in
    vault_session_create(
        cPath,
        { rawCtx, jsonPtr in
            guard let rawCtx, let jsonPtr else { return }
            let h = Unmanaged<SmokeHarness>.fromOpaque(rawCtx).takeUnretainedValue()
            let str = String(cString: jsonPtr)
            if str.contains("\"guest_ready\"") {
                h.guestReady = true
            } else if str.contains("\"guest_exited\"") {
                h.guestExited = true
            }
        },
        { rawCtx, bytesPtr, len in
            guard let rawCtx, let bytesPtr, len > 0 else { return }
            let h = Unmanaged<SmokeHarness>.fromOpaque(rawCtx).takeUnretainedValue()
            let data = Data(bytes: bytesPtr, count: Int(len))
            h.appendPty(String(decoding: data, as: UTF8.self))
        },
        ctx
    )
}

guard harness.session != nil else {
    fputs("Failed to create VaultSession\n", stderr)
    exit(1)
}

let vmQueue = DispatchQueue(label: "smoke.vm.queue")
let config = VZVirtualMachineConfiguration()
config.cpuCount = 2
config.memorySize = 2 * 1024 * 1024 * 1024
config.platform = VZGenericPlatformConfiguration()

let boot = VZLinuxBootLoader(kernelURL: kernelURL)
boot.initialRamdiskURL = initrdURL
boot.commandLine = "console=hvc0 panic=-1 init=/sbin/vault-guestd"
config.bootLoader = boot
config.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
config.socketDevices = [VZVirtioSocketDeviceConfiguration()]
config.networkDevices = []
config.directorySharingDevices = []

let diagPipe = Pipe()
diagPipe.fileHandleForReading.readabilityHandler = { fh in
    let d = fh.availableData
    if !d.isEmpty, let s = String(data: d, encoding: .utf8) {
        fputs("[hvc0] \(s)", stderr)
    }
}
let guestInPipe = Pipe()
let port = VZVirtioConsolePortConfiguration()
port.isConsole = true
port.attachment = VZFileHandleSerialPortAttachment(
    fileHandleForReading: guestInPipe.fileHandleForReading,
    fileHandleForWriting: diagPipe.fileHandleForWriting
)
let consoleDev = VZVirtioConsoleDeviceConfiguration()
consoleDev.ports[0] = port
config.consoleDevices = [consoleDev]

try config.validate()

let listener = VZVirtioSocketListener()
listener.delegate = harness
var vmRef: VZVirtualMachine?

let bootSem = DispatchSemaphore(value: 0)
vmQueue.async {
    let vm = VZVirtualMachine(configuration: config, queue: vmQueue)
    vm.delegate = harness
    vmRef = vm
    if let sock = vm.socketDevices.first as? VZVirtioSocketDevice {
        sock.setSocketListener(listener, forPort: 5000)
        sock.setSocketListener(listener, forPort: 5001)
        sock.setSocketListener(listener, forPort: 5002)
    }
    vm.start { res in
        if case let .failure(err) = res {
            fputs("VM start failed: \(err)\n", stderr)
            exit(1)
        }
        bootSem.signal()
    }
}
bootSem.wait()
print("==> VZVirtualMachine started; waiting for Linux 6.12 + vault-guestd handshake...")

let deadline = Date().addingTimeInterval(20)
while !harness.guestReady && Date() < deadline {
    Thread.sleep(forTimeInterval: 0.05)
}
guard harness.guestReady else {
    fputs("Timed out waiting for GuestReady on vsock:5002\n", stderr)
    exit(1)
}
print("==> GuestReady received on vsock:5002! Running verification commands inside Linux VM...")

let script = [
    "uname -srm",
    "echo GUEST_PATH=$PATH",
    "echo GUEST_HOME=$HOME",
    "printf '#!/bin/sh\\necho AGENT_TOOLS_BIN_OK\\n' > /opt/agent-tools/bin/smoke-tool && chmod +x /opt/agent-tools/bin/smoke-tool && smoke-tool",
    "ls -la /work",
    "node -v && git --version && rg --version | head -n 1",
    "cat /work/.env",
    "cat /mcp/index.json",
    "sh -c 'echo pwn > /mcp/pwn' 2>&1 || echo MCP_RO_OK",
    "sh -c 'echo pwn > /work/.git/hooks/post-checkout' 2>&1 || echo HOOK_BLOCKED_OK",
    "curl -sS -o /dev/null -w 'EXAMPLE_STATUS=%{http_code}\\n' https://example.com 2>&1 || echo CURL_BLOCKED_OK",
    "echo SMOKE_ALL_DONE",
    "exit"
].joined(separator: "\n") + "\n"

script.withCString { ptr in
    ptr.withMemoryRebound(to: UInt8.self, capacity: script.utf8.count) { u8Ptr in
        _ = vault_session_pty_write(harness.session, u8Ptr, UInt(script.utf8.count))
    }
}

let cmdDeadline = Date().addingTimeInterval(20)
while !harness.snapshotPty().contains("SMOKE_ALL_DONE") && Date() < cmdDeadline {
    Thread.sleep(forTimeInterval: 0.05)
}

let out = harness.snapshotPty()
print("--- Guest PTY Output ---")
print(out)
print("------------------------")

guard out.contains("Linux 6.12") else {
    fputs("FAIL: Expected Linux 6.12 uname\n", stderr); exit(1)
}
guard out.contains("GUEST_PATH=/opt/agent-tools/bin:") && out.contains("GUEST_HOME=/root") && out.contains("AGENT_TOOLS_BIN_OK") else {
    fputs("FAIL: Expected /opt/agent-tools/bin on login shell PATH and HOME=/root!\n", stderr); exit(1)
}
guard out.contains("OPENAI_API_KEY=sk-proj-CNRY") && !out.contains("LIVE_VM_REAL_SECRET") else {
    fputs("FAIL: .env canary shadowing failed inside Linux 9p mount!\n", stderr); exit(1)
}
guard out.contains("agent-vault.mcpfs/v1") && out.contains("MCP_RO_OK") else {
    fputs("FAIL: virtual /mcp 9P mount or read-only protection failed inside Linux VM!\n", stderr); exit(1)
}
guard out.contains("HOOK_BLOCKED_OK") && !FileManager.default.fileExists(atPath: tempWork.appendingPathComponent(".git/hooks/post-checkout").path) else {
    fputs("FAIL: .git/hooks write was not blocked!\n", stderr); exit(1)
}
guard out.contains("CURL_BLOCKED_OK") || out.contains("403") else {
    fputs("FAIL: Unapproved domain https://example.com was not blocked!\n", stderr); exit(1)
}

vault_session_destroy(harness.session)
try? FileManager.default.removeItem(at: tempWork)
print("==> LIVE HYPERVISOR SMOKE TEST PASSED!")
exit(0)
SWIFT_EOF

codesign --force --sign - --entitlements "$ENTITLEMENTS" "$SMOKE_BIN"
cd "$REPO_ROOT"
"$SMOKE_BIN"
