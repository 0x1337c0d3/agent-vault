import Darwin
import Foundation

struct GuestImageAssets: Sendable, Equatable {
    let kernelURL: URL
    let initramfsURL: URL
    let manifestURL: URL?
    let sourceLabel: String
    let totalBytes: UInt64
}

enum SparseDiskError: LocalizedError {
    case appSupportUnavailable
    case openFailed(Int32)
    case truncateFailed(Int32)

    var errorDescription: String? {
        switch self {
        case .appSupportUnavailable:
            return "Unable to locate sandboxed Application Support directory."
        case let .openFailed(errnoVal):
            return "Failed to open sparse tools disk image (errno \(errnoVal))."
        case let .truncateFailed(errnoVal):
            return "Failed to size sparse tools disk image (errno \(errnoVal))."
        }
    }
}

enum SparseDiskManager {
    /// 4 GiB logical RAW volume (`ftruncate` on APFS uses 0 physical blocks until written).
    static let defaultToolsDiskBytes: off_t = 4 * 1024 * 1024 * 1024

    /// Resolves a valid Mac App Store App Group container (`<TeamID>.com.agentvault.shared`) when
    /// code-signed with a Developer Team ID, returning `nil` during ad-hoc local builds (`-`) so
    /// `containermanagerd` / AMFI never rejects unsigned dev runs.
    static func activeAppGroupContainer() -> (groupId: String, containerURL: URL)? {
        guard let rawGroup = Bundle.main.object(forInfoDictionaryKey: "AgentVaultAppGroup") as? String else {
            return nil
        }
        let groupId = rawGroup.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !groupId.isEmpty,
              !groupId.hasPrefix("."),
              !groupId.contains("$("),
              let container = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: groupId)
        else {
            return nil
        }
        return (groupId, container)
    }

    static func appSupportDirectory() throws -> URL {
        if let envShared = ProcessInfo.processInfo.environment["AGENT_VAULT_SHARED_DIR"],
           !envShared.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        {
            let dir = URL(fileURLWithPath: envShared, isDirectory: true)
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            return dir
        }

        if let (_, groupContainer) = activeAppGroupContainer() {
            let dir = groupContainer
                .appendingPathComponent("Library/Application Support/AgentVault", isDirectory: true)
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            return dir
        }

        guard let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else {
            throw SparseDiskError.appSupportUnavailable
        }
        let dir = base.appendingPathComponent("AgentVault", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    /// Exports `AGENT_VAULT_SHARED_DIR` before Rust `vault-core` initializes so `audit.jsonl`,
    /// pure-Rust Ed25519 SSH keys (`ssh/id_ed25519`), and `egress.yaml` live inside the shared
    /// App Group / sandbox container directory.
    static func configureSharedEnvironment() {
        guard let dir = try? appSupportDirectory() else { return }
        setenv("AGENT_VAULT_SHARED_DIR", dir.path, 1)
    }

    /// Mirrors security-scoped workspace bookmarks into `<SharedDir>/authorized-workspaces.json`
    /// so the bundled MAS `Contents/MacOS/agent-vault` companion CLI shares authorized folders.
    static func mirrorAuthorizedWorkspaces(_ bookmarks: [RecentVaultBookmark]) {
        guard let dir = try? appSupportDirectory(),
              let encoded = try? JSONEncoder().encode(bookmarks)
        else {
            return
        }
        let target = dir.appendingPathComponent("authorized-workspaces.json", isDirectory: false)
        try? encoded.write(to: target, options: .atomic)
    }

    /// Ensures `agent-tools.img` exists as a 512-byte-aligned APFS sparse RAW disk image so
    /// user-installed CLIs (`@anthropic-ai/claude-code`, `agy`, `codex`, `opencode`) persist across
    /// VM boots without bundling third-party binaries inside `.app/Contents/Resources`.
    static func ensurePersistentToolsDisk(sizeBytes: off_t = defaultToolsDiskBytes) throws -> URL {
        let dir = try appSupportDirectory()
        let diskURL = dir.appendingPathComponent("agent-tools.img", isDirectory: false)

        if FileManager.default.fileExists(atPath: diskURL.path) {
            return diskURL
        }

        let fd = diskURL.path.withCString { cPath in
            Darwin.open(cPath, O_CREAT | O_RDWR | O_CLOEXEC, S_IRUSR | S_IWUSR)
        }
        guard fd >= 0 else {
            throw SparseDiskError.openFailed(errno)
        }
        defer { Darwin.close(fd) }

        if Darwin.ftruncate(fd, sizeBytes) != 0 {
            throw SparseDiskError.truncateFailed(errno)
        }
        return diskURL
    }

    static func acquirePrimaryToolsDiskLock(for baseDiskURL: URL) -> Int32 {
        let lockURL = URL(fileURLWithPath: baseDiskURL.path + ".lock", isDirectory: false)
        return lockURL.path.withCString {
            Darwin.open($0, O_CREAT | O_RDWR | O_EXLOCK | O_NONBLOCK | O_CLOEXEC, S_IRUSR | S_IWUSR)
        }
    }

    static func sweepStaleToolsClones(in dir: URL) {
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: dir.path) else { return }
        let prefix = "agent-tools-cow-"
        for name in names where name.hasPrefix(prefix) && name.hasSuffix(".img") {
            let body = name.dropFirst(prefix.count).dropLast(4)
            let pidToken = body.split(separator: "-", maxSplits: 1).first.map(String.init) ?? String(body)
            if let pid = pid_t(pidToken), pid > 0, pid != getpid() {
                if Darwin.kill(pid, 0) != 0 && errno == ESRCH {
                    let staleURL = dir.appendingPathComponent(name, isDirectory: false)
                    _ = staleURL.path.withCString { Darwin.unlink($0) }
                }
            }
        }
    }

    static func createEphemeralToolsClone(from baseDiskURL: URL) throws -> URL {
        let dir = baseDiskURL.deletingLastPathComponent()
        sweepStaleToolsClones(in: dir)
        let suffix = UUID().uuidString.prefix(8).lowercased()
        let cloneURL = dir.appendingPathComponent("agent-tools-cow-\(getpid())-\(suffix).img", isDirectory: false)
        _ = cloneURL.path.withCString { Darwin.unlink($0) }
        let rc = baseDiskURL.path.withCString { src in
            cloneURL.path.withCString { dst in
                Darwin.clonefile(src, dst, 0)
            }
        }
        if rc != 0 {
            throw SparseDiskError.openFailed(errno)
        }
        return cloneURL
    }

    static func inspectToolsDiskStatus() -> ToolsDiskStatus? {
        guard let dir = try? appSupportDirectory() else { return nil }
        let diskURL = dir.appendingPathComponent("agent-tools.img", isDirectory: false)
        let isGroup = activeAppGroupContainer() != nil
        let isSandboxed = ProcessInfo.processInfo.environment["APP_SANDBOX_CONTAINER_ID"] != nil
        let modeLabel: String
        if isGroup {
            modeLabel = "App Group Shared"
        } else if isSandboxed {
            modeLabel = "App Sandbox Container"
        } else {
            modeLabel = "Application Support"
        }

        guard FileManager.default.fileExists(atPath: diskURL.path) else {
            return ToolsDiskStatus(
                url: diskURL,
                exists: false,
                logicalBytes: UInt64(defaultToolsDiskBytes),
                allocatedBytes: 0,
                storageModeLabel: modeLabel,
                isAppGroupShared: isGroup
            )
        }

        let keys: Set<URLResourceKey> = [.fileSizeKey, .totalFileAllocatedSizeKey, .fileAllocatedSizeKey]
        let vals = try? diskURL.resourceValues(forKeys: keys)
        let logical = UInt64(vals?.fileSize ?? Int(defaultToolsDiskBytes))
        let allocated = UInt64(vals?.totalFileAllocatedSize ?? vals?.fileAllocatedSize ?? 0)
        return ToolsDiskStatus(
            url: diskURL,
            exists: true,
            logicalBytes: logical,
            allocatedBytes: allocated,
            storageModeLabel: modeLabel,
            isAppGroupShared: isGroup
        )
    }

    /// Searches bundled Resources first (MAS distribution), then Application Support and dev `guest/out/`.
    static func locateGuestImageAssets() -> GuestImageAssets? {
        let fm = FileManager.default
        var candidates: [(URL, String)] = []

        if let resURL = Bundle.main.resourceURL {
            candidates.append((resURL.appendingPathComponent("Guest", isDirectory: true), "App Bundle"))
            candidates.append((resURL, "App Bundle"))
        }

        if let appSupport = try? appSupportDirectory() {
            candidates.append((appSupport.appendingPathComponent("Guest", isDirectory: true), "Application Support"))
        }

        #if DEBUG
        // Allow running directly against `<repo>/guest/out` during local development
        let srcRelative = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // VM
            .deletingLastPathComponent() // AgentVault
            .deletingLastPathComponent() // macos
            .deletingLastPathComponent() // repo root
            .appendingPathComponent("guest/out", isDirectory: true)
        candidates.append((srcRelative, "guest/out"))
        #endif

        for (dir, label) in candidates {
            let kernel = dir.appendingPathComponent("vmlinuz")
            let initramfs = dir.appendingPathComponent("initramfs.cpio.gz")
            if fm.fileExists(atPath: kernel.path) && fm.fileExists(atPath: initramfs.path) {
                let manifestCandidate = dir.appendingPathComponent("guest-manifest.json")
                let manifestURL = fm.fileExists(atPath: manifestCandidate.path) ? manifestCandidate : nil
                let kSize = (try? fm.attributesOfItem(atPath: kernel.path)[.size] as? NSNumber)?.uint64Value ?? 0
                let iSize = (try? fm.attributesOfItem(atPath: initramfs.path)[.size] as? NSNumber)?.uint64Value ?? 0
                return GuestImageAssets(
                    kernelURL: kernel,
                    initramfsURL: initramfs,
                    manifestURL: manifestURL,
                    sourceLabel: label,
                    totalBytes: kSize + iSize
                )
            }
        }
        return nil
    }

    static func loadGuestAttributionManifest() -> GuestAttributionManifest? {
        guard let manifestURL = locateGuestImageAssets()?.manifestURL,
              let data = try? Data(contentsOf: manifestURL)
        else {
            return nil
        }
        return try? JSONDecoder().decode(GuestAttributionManifest.self, from: data)
    }
}
