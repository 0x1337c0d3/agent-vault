import Darwin
import Foundation

struct GuestImageAssets: Sendable, Equatable {
    let kernelURL: URL
    let initramfsURL: URL
    let sourceLabel: String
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

    static func appSupportDirectory() throws -> URL {
        guard let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else {
            throw SparseDiskError.appSupportUnavailable
        }
        let dir = base.appendingPathComponent("AgentVault", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    /// Ensures `~/Library/Application Support/AgentVault/agent-tools.img` exists as a 512-byte-aligned
    /// APFS sparse RAW disk image so user-installed CLIs (`@anthropic-ai/claude-code`) persist across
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
                return GuestImageAssets(kernelURL: kernel, initramfsURL: initramfs, sourceLabel: label)
            }
        }
        return nil
    }
}
