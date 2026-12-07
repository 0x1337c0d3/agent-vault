import Darwin
import Foundation
import Virtualization

/// Manages a zero-NIC, zero-VirtioFS Linux ARM64 `VZVirtualMachine` routed exclusively over `vsock`.
///
/// Threading contract required by Apple's `Virtualization.framework`:
/// Every `VZVirtualMachine` interaction and `VZVirtioSocketDevice` listener registration executes
/// strictly on `vmQueue`, the dedicated serial `DispatchQueue` passed at initialization.
final class SandboxVMController: NSObject, @unchecked Sendable {
    enum ControllerError: LocalizedError {
        case virtualizationUnsupported
        case missingGuestAssets
        case invalidConfiguration(String)

        var errorDescription: String? {
            switch self {
            case .virtualizationUnsupported:
                return "Apple Virtualization.framework is unavailable on this Mac or missing entitlements."
            case .missingGuestAssets:
                return "Guest kernel/initramfs not found. Run ./guest/build-rootfs.sh to build the clean Alpine ARM64 base image."
            case let .invalidConfiguration(msg):
                return "Invalid VM configuration: \(msg)"
            }
        }
    }

    private let vmQueue = DispatchQueue(label: "com.agentvault.vm-serial-queue", qos: .userInteractive)
    private let bridge: VaultCoreBridge
    private let onBootDiagnosticLine: @Sendable (String) -> Void
    private let onVmStopped: @Sendable (String?) -> Void

    private var virtualMachine: VZVirtualMachine?
    private var socketListener: VZVirtioSocketListener?
    private var consoleReadPipe: Pipe?
    private var consoleWritePipe: Pipe?
    private var toolsLockFd: Int32 = -1
    private var ephemeralCloneURL: URL?

    #if DEBUG
    private var loopbackTask: DispatchQueue?
    private var loopbackGuestFd: Int32 = -1
    #endif

    init(
        bridge: VaultCoreBridge,
        onBootDiagnosticLine: @escaping @Sendable (String) -> Void,
        onVmStopped: @escaping @Sendable (String?) -> Void
    ) {
        self.bridge = bridge
        self.onBootDiagnosticLine = onBootDiagnosticLine
        self.onVmStopped = onVmStopped
        super.init()
    }

    // MARK: - Real `VZVirtualMachine` Boot

    func start(assets: GuestImageAssets) async throws {
        guard VZVirtualMachine.isSupported else {
            throw ControllerError.virtualizationUnsupported
        }

        let toolsDiskURL = try SparseDiskManager.ensurePersistentToolsDisk()

        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            vmQueue.async { [weak self] in
                guard let self else {
                    cont.resume(throwing: CancellationError())
                    return
                }

                let config: VZVirtualMachineConfiguration
                do {
                    config = try self.buildConfiguration(assets: assets, toolsDiskURL: toolsDiskURL, forceClone: false)
                    precondition(config.networkDevices.isEmpty, "Invariant violation: VM must have zero network devices")
                    precondition(config.directorySharingDevices.isEmpty, "Invariant violation: VM must have zero VirtioFS shares")
                    try config.validate()
                } catch {
                    self.releaseToolsDiskResources()
                    cont.resume(throwing: error)
                    return
                }

                let startWithConfig: (VZVirtualMachineConfiguration, @escaping (Result<Void, Error>) -> Void) -> Void = { cfg, done in
                    let vm = VZVirtualMachine(configuration: cfg, queue: self.vmQueue)
                    vm.delegate = self
                    self.virtualMachine = vm

                    let listener = VZVirtioSocketListener()
                    listener.delegate = self
                    self.socketListener = listener

                    if let socketDevice = vm.socketDevices.first as? VZVirtioSocketDevice {
                        socketDevice.setSocketListener(listener, forPort: UInt32(PORT_FS_9P))
                        socketDevice.setSocketListener(listener, forPort: UInt32(PORT_PROXY))
                        socketDevice.setSocketListener(listener, forPort: UInt32(PORT_CONTROL_PTY))
                    }

                    vm.start(completionHandler: done)
                }

                startWithConfig(config) { [weak self] result in
                    guard let self else {
                        cont.resume(throwing: CancellationError())
                        return
                    }
                    switch result {
                    case .success:
                        cont.resume(returning: ())
                    case let .failure(error):
                        if self.ephemeralCloneURL == nil,
                           let retryCfg = try? self.buildConfiguration(assets: assets, toolsDiskURL: toolsDiskURL, forceClone: true),
                           (try? retryCfg.validate()) != nil
                        {
                            startWithConfig(retryCfg) { [weak self] retryResult in
                                switch retryResult {
                                case .success:
                                    cont.resume(returning: ())
                                case let .failure(retryErr):
                                    self?.releaseToolsDiskResources()
                                    cont.resume(throwing: retryErr)
                                }
                            }
                            return
                        }
                        self.releaseToolsDiskResources()
                        cont.resume(throwing: error)
                    }
                }
            }
        }
    }

    private func releaseToolsDiskResources() {
        if let cow = ephemeralCloneURL {
            try? FileManager.default.removeItem(at: cow)
            ephemeralCloneURL = nil
        }
        if toolsLockFd >= 0 {
            Darwin.close(toolsLockFd)
            toolsLockFd = -1
        }
    }

    private func buildConfiguration(assets: GuestImageAssets, toolsDiskURL: URL, forceClone: Bool) throws -> VZVirtualMachineConfiguration {
        releaseToolsDiskResources()
        let config = VZVirtualMachineConfiguration()

        let hostCores = ProcessInfo.processInfo.activeProcessorCount
        let targetCores = min(max(2, hostCores / 2), 8)
        config.cpuCount = min(max(targetCores, VZVirtualMachineConfiguration.minimumAllowedCPUCount), VZVirtualMachineConfiguration.maximumAllowedCPUCount)

        let fourGiB: UInt64 = 4 * 1024 * 1024 * 1024
        config.memorySize = min(max(fourGiB, VZVirtualMachineConfiguration.minimumAllowedMemorySize), VZVirtualMachineConfiguration.maximumAllowedMemorySize)

        let platform = VZGenericPlatformConfiguration()
        config.platform = platform

        let bootLoader = VZLinuxBootLoader(kernelURL: assets.kernelURL)
        bootLoader.initialRamdiskURL = assets.initramfsURL
        bootLoader.commandLine = "console=hvc0 quiet panic=-1 init=/sbin/vault-guestd"
        config.bootLoader = bootLoader

        // 1. Entropy device for fast guest CSPRNG seeding
        config.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]

        // 2. Persistent user sparse disk (`agent-tools.img`) or zero-copy APFS CoW fallback
        var diskAttachment: VZDiskImageStorageDeviceAttachment?
        if !forceClone {
            let lockFd = SparseDiskManager.acquirePrimaryToolsDiskLock(for: toolsDiskURL)
            if lockFd >= 0 {
                if let primary = try? VZDiskImageStorageDeviceAttachment(
                    url: toolsDiskURL,
                    readOnly: false,
                    cachingMode: .cached,
                    synchronizationMode: .fsync
                ) {
                    self.toolsLockFd = lockFd
                    diskAttachment = primary
                } else {
                    Darwin.close(lockFd)
                }
            }
        }
        if diskAttachment == nil {
            let cowURL = try SparseDiskManager.createEphemeralToolsClone(from: toolsDiskURL)
            self.ephemeralCloneURL = cowURL
            diskAttachment = try VZDiskImageStorageDeviceAttachment(
                url: cowURL,
                readOnly: false,
                cachingMode: .cached,
                synchronizationMode: .none
            )
        }
        let blockConfig = VZVirtioBlockDeviceConfiguration(attachment: diskAttachment!)
        blockConfig.blockDeviceIdentifier = "agent-tools"
        config.storageDevices = [blockConfig]

        // 3. Read-only `hvc0` boot diagnostics console (kept strictly separate from interactive PTY)
        let hostReadFromGuest = Pipe()
        let guestReadFromHost = Pipe()
        self.consoleReadPipe = hostReadFromGuest
        self.consoleWritePipe = guestReadFromHost

        let diagCallback = self.onBootDiagnosticLine
        hostReadFromGuest.fileHandleForReading.readabilityHandler = { handle in
            let data = handle.availableData
            guard !data.isEmpty, let text = String(data: data, encoding: .utf8) else { return }
            diagCallback(text)
        }

        let serialAttachment = VZFileHandleSerialPortAttachment(
            fileHandleForReading: guestReadFromHost.fileHandleForReading,
            fileHandleForWriting: hostReadFromGuest.fileHandleForWriting
        )
        let consolePort = VZVirtioConsolePortConfiguration()
        consolePort.name = "boot-diagnostics"
        consolePort.isConsole = true
        consolePort.attachment = serialAttachment

        let consoleDevice = VZVirtioConsoleDeviceConfiguration()
        consoleDevice.ports[0] = consolePort
        config.consoleDevices = [consoleDevice]

        // 4. Sole host-guest data plane: `VZVirtioSocketDeviceConfiguration` (`vsock`)
        config.socketDevices = [VZVirtioSocketDeviceConfiguration()]

        // 5. Explicitly zero network interfaces & zero stock VirtioFS directory shares
        config.networkDevices = []
        config.directorySharingDevices = []

        return config
    }

    // MARK: - Emergency Stop / Teardown

    func forceStop() {
        consoleReadPipe?.fileHandleForReading.readabilityHandler = nil

        #if DEBUG
        if loopbackGuestFd >= 0 {
            Darwin.close(loopbackGuestFd)
            loopbackGuestFd = -1
        }
        #endif

        vmQueue.async { [weak self] in
            guard let self else { return }
            if let vm = self.virtualMachine {
                if let socketDevice = vm.socketDevices.first as? VZVirtioSocketDevice {
                    socketDevice.removeSocketListener(forPort: UInt32(PORT_FS_9P))
                    socketDevice.removeSocketListener(forPort: UInt32(PORT_PROXY))
                    socketDevice.removeSocketListener(forPort: UInt32(PORT_CONTROL_PTY))
                }
                if vm.canStop {
                    vm.stop { _ in }
                }
            }
            self.virtualMachine = nil
            self.socketListener = nil
            self.releaseToolsDiskResources()
        }
    }

    // MARK: - `#if DEBUG` Loopback Sandbox Harness (Exercises Real Rust C-FFI + vsock:5002 + SwiftTerm)

    #if DEBUG
    func startLoopbackPreview(workspaceName: String, secretCount: Int) throws {
        var fds: [Int32] = [-1, -1]
        guard Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0 else {
            throw ControllerError.invalidConfiguration("socketpair() failed")
        }
        let hostFd = fds[0]
        let guestFd = fds[1]
        self.loopbackGuestFd = guestFd

        guard bridge.acceptOwnedDescriptor(hostFd, port: UInt32(PORT_CONTROL_PTY), connId: 5002) else {
            Darwin.close(guestFd)
            self.loopbackGuestFd = -1
            throw ControllerError.invalidConfiguration("vault_session_accept_vsock rejected loopback fd")
        }

        let diag = self.onBootDiagnosticLine
        let stopped = self.onVmStopped
        let q = DispatchQueue(label: "com.agentvault.debug-loopback")
        self.loopbackTask = q

        q.async {
            diag("[loopback] Connected to vault-core vsock:5002 via real C-FFI socketpair\n")

            // 1. Read HostBootstrap frame (type 0x01 + u32 len + CA PEM)
            guard let bootstrap = Self.readFrame(fd: guestFd), bootstrap.type == 0x01 else {
                stopped("Loopback bootstrap failed")
                return
            }
            let pemLines = String(decoding: bootstrap.payload, as: UTF8.self).split(separator: "\n").count
            diag("[loopback] Received Ephemeral Session Root CA (\(pemLines) PEM lines)\n")

            // 2. Send GuestReady (0x02)
            _ = Self.writeFrame(fd: guestFd, type: 0x02, payload: Array("ready".utf8))

            let banner = [
                "\u{001B}[38;2;94;234;212m╭──────────────────────────────────────────────────────────────╮\u{001B}[0m\r\n",
                "\u{001B}[38;2;94;234;212m│\u{001B}[0m  \u{001B}[1mAgent Vault\u{001B}[0m · Loopback Wire Harness (\u{001B}[32mvsock:5002 active\u{001B}[0m)     \u{001B}[38;2;94;234;212m│\u{001B}[0m\r\n",
                "\u{001B}[38;2;94;234;212m╰──────────────────────────────────────────────────────────────╯\u{001B}[0m\r\n",
                "  Workspace : /work (\(workspaceName))\r\n",
                "  Canaries  : \(secretCount) length-preserving secrets armed in RAM\r\n",
                "  Commands  : \u{001B}[36mhelp\u{001B}[0m · \u{001B}[36menv\u{001B}[0m · \u{001B}[36mosc52\u{001B}[0m (test escape filter) · \u{001B}[36mexit\u{001B}[0m\r\n\r\n",
                "\u{001B}[38;2;161;161;170mvault:/work$\u{001B}[0m "
            ].joined()
            _ = Self.writeFrame(fd: guestFd, type: 0x11, payload: Array(banner.utf8))

            var lineBuf = ""
            var cols: UInt16 = 120
            var rows: UInt16 = 36

            while let frame = Self.readFrame(fd: guestFd) {
                switch frame.type {
                case 0x12 where frame.payload.count == 4:
                    cols = (UInt16(frame.payload[0]) << 8) | UInt16(frame.payload[1])
                    rows = (UInt16(frame.payload[2]) << 8) | UInt16(frame.payload[3])
                    diag("[loopback] Applied TIOCSWINSZ \(cols)x\(rows)\n")
                case 0x10:
                    for ch in String(decoding: frame.payload, as: UTF8.self) {
                        if ch == "\r" || ch == "\n" {
                            _ = Self.writeFrame(fd: guestFd, type: 0x11, payload: Array("\r\n".utf8))
                            let cmd = lineBuf.trimmingCharacters(in: .whitespaces)
                            lineBuf.removeAll()
                            if cmd == "exit" {
                                _ = Self.writeFrame(fd: guestFd, type: 0x13, payload: [0, 0, 0, 0])
                                Darwin.close(guestFd)
                                return
                            } else if cmd == "osc52" {
                                // Emit a real OSC 52 clipboard read probe -> Rust PtyEscapeFilter strips it!
                                let probe = "\u{001B}]52;c;?\u{0007}\u{001B}[33mSent OSC 52 clipboard probe — check Wire Inspector (filtered by Rust)!\u{001B}[0m\r\n"
                                _ = Self.writeFrame(fd: guestFd, type: 0x11, payload: Array(probe.utf8))
                            } else if cmd == "size" {
                                let msg = "PTY winsize: \(cols) cols × \(rows) rows\r\n"
                                _ = Self.writeFrame(fd: guestFd, type: 0x11, payload: Array(msg.utf8))
                            } else if cmd == "help" {
                                let msg = "Available loopback commands: help, size, osc52, exit\r\n"
                                _ = Self.writeFrame(fd: guestFd, type: 0x11, payload: Array(msg.utf8))
                            } else if !cmd.isEmpty {
                                let msg = "loopback: \(cmd) (run ./guest/build-rootfs.sh for full Alpine ARM64 VM)\r\n"
                                _ = Self.writeFrame(fd: guestFd, type: 0x11, payload: Array(msg.utf8))
                            }
                            _ = Self.writeFrame(fd: guestFd, type: 0x11, payload: Array("\u{001B}[38;2;161;161;170mvault:/work$\u{001B}[0m ".utf8))
                        } else if ch == "\u{007F}" || ch == "\u{0008}" {
                            if !lineBuf.isEmpty {
                                lineBuf.removeLast()
                                _ = Self.writeFrame(fd: guestFd, type: 0x11, payload: [0x08, 0x20, 0x08])
                            }
                        } else {
                            lineBuf.append(ch)
                            _ = Self.writeFrame(fd: guestFd, type: 0x11, payload: Array(String(ch).utf8))
                        }
                    }
                default:
                    break
                }
            }
            stopped(nil)
        }
    }

    private static func readExact(fd: Int32, count: Int) -> [UInt8]? {
        var buf = [UInt8](repeating: 0, count: count)
        var offset = 0
        while offset < count {
            let n = buf.withUnsafeMutableBytes { ptr in
                Darwin.read(fd, ptr.baseAddress!.advanced(by: offset), count - offset)
            }
            if n <= 0 { return nil }
            offset += n
        }
        return buf
    }

    private static func readFrame(fd: Int32) -> (type: UInt8, payload: [UInt8])? {
        guard let hdr = readExact(fd: fd, count: 5) else { return nil }
        let len = (Int(hdr[1]) << 24) | (Int(hdr[2]) << 16) | (Int(hdr[3]) << 8) | Int(hdr[4])
        guard len >= 0 && len <= 1_048_576 else { return nil }
        let payload = len > 0 ? (readExact(fd: fd, count: len) ?? []) : []
        return (hdr[0], payload)
    }

    private static func writeFrame(fd: Int32, type: UInt8, payload: [UInt8]) -> Bool {
        let len = UInt32(payload.count)
        var frame: [UInt8] = [
            type,
            UInt8((len >> 24) & 0xFF),
            UInt8((len >> 16) & 0xFF),
            UInt8((len >> 8) & 0xFF),
            UInt8(len & 0xFF)
        ]
        frame.append(contentsOf: payload)
        return frame.withUnsafeBytes { ptr in
            Darwin.write(fd, ptr.baseAddress!, frame.count) == frame.count
        }
    }
    #endif
}

// MARK: - `VZVirtioSocketListenerDelegate` & `VZVirtualMachineDelegate`

extension SandboxVMController: VZVirtioSocketListenerDelegate {
    func listener(
        _ listener: VZVirtioSocketListener,
        shouldAcceptNewConnection connection: VZVirtioSocketConnection,
        from socketDevice: VZVirtioSocketDevice
    ) -> Bool {
        return bridge.acceptVsockConnection(connection, port: connection.destinationPort)
    }
}

extension SandboxVMController: VZVirtualMachineDelegate {
    func guestDidStop(_ virtualMachine: VZVirtualMachine) {
        releaseToolsDiskResources()
        onVmStopped(nil)
    }

    func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: Error) {
        releaseToolsDiskResources()
        onVmStopped(error.localizedDescription)
    }
}
