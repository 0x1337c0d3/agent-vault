import Foundation

// MARK: - Pre-Flight Workspace Manifest

struct WorkspaceManifest: Codable, Equatable, Sendable {
    let rootPath: String
    let envFilesDetected: [String]
    let secrets: [ManifestSecretPreview]
    let blockedSecretFiles: [String]
    let protectedGitPaths: [String]

    enum CodingKeys: String, CodingKey {
        case rootPath = "root_path"
        case envFilesDetected = "env_files_detected"
        case secrets
        case blockedSecretFiles = "blocked_secret_files"
        case protectedGitPaths = "protected_git_paths"
    }
}

struct ManifestSecretPreview: Codable, Equatable, Identifiable, Sendable {
    var id: String { "\(sourceFile):\(envKey)" }

    let envKey: String
    let sourceFile: String
    let byteLen: Int
    let maskedCanary: String
    let allowedHosts: [String]
    let requiresJitApproval: Bool
    let injectScope: String

    enum CodingKeys: String, CodingKey {
        case envKey = "env_key"
        case sourceFile = "source_file"
        case byteLen = "byte_len"
        case maskedCanary = "masked_canary"
        case allowedHosts = "allowed_hosts"
        case requiresJitApproval = "requires_jit_approval"
        case injectScope = "inject_scope"
    }
}

// MARK: - Structured Telemetry & Security Events from `vault-core`

enum VaultCoreEvent: Sendable, Equatable {
    case sessionStarted(workspaceRoot: String, secretCount: Int, caCommonName: String, manifest: WorkspaceManifest)
    case vsockConnected(port: UInt32, connId: UInt64)
    case vsockClosed(port: UInt32, connId: UInt64)
    case guestReady
    case guestExited(exitCode: Int32)
    case proxyConnectAllowed(host: String, port: UInt16)
    case proxyConnectDenied(host: String, port: UInt16, reason: String)
    case secretSwapped(envKey: String, targetHost: String, location: String)
    case jitApprovalRequested(requestId: UInt64, envKey: String, targetHost: String, timeoutSecs: UInt32)
    case jitApprovalResolved(requestId: UInt64, envKey: String, targetHost: String, allowed: Bool)
    case exfiltrationBlocked(envKey: String, targetHost: String, encoding: String, reason: String)
    case gitWriteBlocked(relativePath: String, operation: String)
    case secretFileAccessBlocked(relativePath: String, operation: String)
    case escapeSequencesFiltered(count: UInt64)
    case unknown(type: String)
}

extension VaultCoreEvent: Decodable {
    private enum CodingKeys: String, CodingKey {
        case type
        case workspaceRoot = "workspace_root"
        case secretCount = "secret_count"
        case caCommonName = "ca_common_name"
        case manifest
        case port
        case connId = "conn_id"
        case exitCode = "exit_code"
        case host
        case reason
        case envKey = "env_key"
        case targetHost = "target_host"
        case location
        case requestId = "request_id"
        case timeoutSecs = "timeout_secs"
        case allowed
        case encoding
        case relativePath = "relative_path"
        case operation
        case count
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let type = try c.decode(String.self, forKey: .type)

        switch type {
        case "session_started":
            self = .sessionStarted(
                workspaceRoot: try c.decode(String.self, forKey: .workspaceRoot),
                secretCount: try c.decode(Int.self, forKey: .secretCount),
                caCommonName: try c.decode(String.self, forKey: .caCommonName),
                manifest: try c.decode(WorkspaceManifest.self, forKey: .manifest)
            )
        case "vsock_connected":
            self = .vsockConnected(
                port: try c.decode(UInt32.self, forKey: .port),
                connId: try c.decode(UInt64.self, forKey: .connId)
            )
        case "vsock_closed":
            self = .vsockClosed(
                port: try c.decode(UInt32.self, forKey: .port),
                connId: try c.decode(UInt64.self, forKey: .connId)
            )
        case "guest_ready":
            self = .guestReady
        case "guest_exited":
            self = .guestExited(exitCode: try c.decode(Int32.self, forKey: .exitCode))
        case "proxy_connect_allowed":
            self = .proxyConnectAllowed(
                host: try c.decode(String.self, forKey: .host),
                port: try c.decode(UInt16.self, forKey: .port)
            )
        case "proxy_connect_denied":
            self = .proxyConnectDenied(
                host: try c.decode(String.self, forKey: .host),
                port: try c.decode(UInt16.self, forKey: .port),
                reason: try c.decode(String.self, forKey: .reason)
            )
        case "secret_swapped":
            self = .secretSwapped(
                envKey: try c.decode(String.self, forKey: .envKey),
                targetHost: try c.decode(String.self, forKey: .targetHost),
                location: try c.decode(String.self, forKey: .location)
            )
        case "jit_approval_requested":
            self = .jitApprovalRequested(
                requestId: try c.decode(UInt64.self, forKey: .requestId),
                envKey: try c.decode(String.self, forKey: .envKey),
                targetHost: try c.decode(String.self, forKey: .targetHost),
                timeoutSecs: try c.decode(UInt32.self, forKey: .timeoutSecs)
            )
        case "jit_approval_resolved":
            self = .jitApprovalResolved(
                requestId: try c.decode(UInt64.self, forKey: .requestId),
                envKey: try c.decode(String.self, forKey: .envKey),
                targetHost: try c.decode(String.self, forKey: .targetHost),
                allowed: try c.decode(Bool.self, forKey: .allowed)
            )
        case "exfiltration_blocked":
            self = .exfiltrationBlocked(
                envKey: try c.decode(String.self, forKey: .envKey),
                targetHost: try c.decode(String.self, forKey: .targetHost),
                encoding: try c.decode(String.self, forKey: .encoding),
                reason: try c.decode(String.self, forKey: .reason)
            )
        case "git_write_blocked":
            self = .gitWriteBlocked(
                relativePath: try c.decode(String.self, forKey: .relativePath),
                operation: try c.decode(String.self, forKey: .operation)
            )
        case "secret_file_access_blocked":
            self = .secretFileAccessBlocked(
                relativePath: try c.decode(String.self, forKey: .relativePath),
                operation: try c.decode(String.self, forKey: .operation)
            )
        case "escape_sequences_filtered":
            self = .escapeSequencesFiltered(count: try c.decode(UInt64.self, forKey: .count))
        default:
            self = .unknown(type: type)
        }
    }
}

// MARK: - UI Models for Wire Inspector & JIT Banners

struct JitPromptItem: Identifiable, Equatable, Sendable {
    let requestId: UInt64
    let envKey: String
    let targetHost: String
    let expiresAt: Date

    var id: UInt64 { requestId }
}

struct ExfiltrationAlertItem: Identifiable, Equatable, Sendable {
    let id = UUID()
    let timestamp: Date
    let envKey: String
    let targetHost: String
    let encoding: String
    let reason: String
}

enum WireLogSeverity: Sendable {
    case nominal
    case swap
    case warning
    case blocked
}

struct WireLogEntry: Identifiable, Sendable {
    let id = UUID()
    let timestamp: Date
    let category: String
    let summary: String
    let detail: String
    let severity: WireLogSeverity
}

struct RecentVaultBookmark: Codable, Identifiable, Equatable, Sendable {
    var id: String { path }
    let name: String
    let path: String
    let bookmarkData: Data
    var lastOpened: Date
}
