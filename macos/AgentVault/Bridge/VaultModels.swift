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
    var id: String { "\(sourceFile):\(envKey):\(maskedCanary)" }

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
    case mcpToolsPinned(server: String, toolCount: Int)
    case mcpRugPullBlocked(server: String, toolName: String, reason: String)
    case mcpToolJitRequested(requestId: UInt64, server: String, toolName: String, argumentsPreview: String, timeoutSecs: UInt32)
    case mcpToolJitResolved(requestId: UInt64, server: String, toolName: String, allowed: Bool)
    case mcpToolCallAudited(direction: String, server: String, toolName: String, allowed: Bool)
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
        case server
        case toolCount = "tool_count"
        case toolName = "tool_name"
        case argumentsPreview = "arguments_preview"
        case direction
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
        case "mcp_tools_pinned":
            self = .mcpToolsPinned(
                server: try c.decode(String.self, forKey: .server),
                toolCount: try c.decode(Int.self, forKey: .toolCount)
            )
        case "mcp_rug_pull_blocked":
            self = .mcpRugPullBlocked(
                server: try c.decode(String.self, forKey: .server),
                toolName: try c.decode(String.self, forKey: .toolName),
                reason: try c.decode(String.self, forKey: .reason)
            )
        case "mcp_tool_jit_requested":
            self = .mcpToolJitRequested(
                requestId: try c.decode(UInt64.self, forKey: .requestId),
                server: try c.decode(String.self, forKey: .server),
                toolName: try c.decode(String.self, forKey: .toolName),
                argumentsPreview: try c.decode(String.self, forKey: .argumentsPreview),
                timeoutSecs: try c.decode(UInt32.self, forKey: .timeoutSecs)
            )
        case "mcp_tool_jit_resolved":
            self = .mcpToolJitResolved(
                requestId: try c.decode(UInt64.self, forKey: .requestId),
                server: try c.decode(String.self, forKey: .server),
                toolName: try c.decode(String.self, forKey: .toolName),
                allowed: try c.decode(Bool.self, forKey: .allowed)
            )
        case "mcp_tool_call_audited":
            self = .mcpToolCallAudited(
                direction: try c.decode(String.self, forKey: .direction),
                server: try c.decode(String.self, forKey: .server),
                toolName: try c.decode(String.self, forKey: .toolName),
                allowed: try c.decode(Bool.self, forKey: .allowed)
            )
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

// MARK: - Desktop Control Plane Models (Agent Picker, Policy Studio & IDE Connectors)

enum AgentLaunchTarget: String, CaseIterable, Identifiable, Sendable {
    case shell = "shell"
    case claudeCode = "claude"
    case antigravity = "agy"
    case codex = "codex"
    case openCode = "opencode"
    case mcpGuard = "mcp_guard"

    var id: String { rawValue }

    var label: String {
        switch self {
        case .shell: return "Shell"
        case .claudeCode: return "Claude"
        case .antigravity: return "Antigravity"
        case .codex: return "Codex"
        case .openCode: return "OpenCode"
        case .mcpGuard: return "IDE Guard"
        }
    }

    var icon: String {
        switch self {
        case .shell: return "terminal"
        case .claudeCode: return "sparkles"
        case .antigravity: return "globe"
        case .codex: return "cpu"
        case .openCode: return "chevron.left.forwardslash.chevron.right"
        case .mcpGuard: return "point.3.connected.trianglepath.dotted"
        }
    }

    var commandArgs: [String] {
        switch self {
        case .shell:
            return []
        case .claudeCode:
            return ["if command -v claude >/dev/null 2>&1; then exec claude; else printf '\\033[33m[agent-vault]\\033[0m Claude Code is not installed on /opt/agent-tools yet.\\nRun once inside this vault: npm install -g @anthropic-ai/claude-code\\n\\n'; exec /bin/bash -l; fi"]
        case .antigravity:
            return ["if command -v agy >/dev/null 2>&1; then exec agy; else printf '\\033[33m[agent-vault]\\033[0m Antigravity CLI (agy) is not installed on /opt/agent-tools yet.\\n\\n'; exec /bin/bash -l; fi"]
        case .codex:
            return ["if command -v codex >/dev/null 2>&1; then exec codex; else printf '\\033[33m[agent-vault]\\033[0m OpenAI Codex CLI is not installed on /opt/agent-tools yet.\\nRun once inside this vault: npm install -g @openai/codex\\n\\n'; exec /bin/bash -l; fi"]
        case .openCode:
            return ["if command -v opencode >/dev/null 2>&1; then exec opencode; else printf '\\033[33m[agent-vault]\\033[0m OpenCode CLI is not installed on /opt/agent-tools yet.\\nRun once inside this vault: npm install -g opencode-ai\\n\\n'; exec /bin/bash -l; fi"]
        case .mcpGuard:
            return ["--mcp-idle"]
        }
    }
}

struct McpServerPolicyItem: Codable, Equatable, Identifiable, Sendable {
    var id: String { name }
    var name: String
    var transport: String
    var url: String
    var authEnv: String
    var command: String
    var args: [String]
    var passEnv: [String]
    var allowTools: [String]
    var jitTools: [String]
    var denyTools: [String]

    enum CodingKeys: String, CodingKey {
        case name
        case transport
        case url
        case authEnv = "auth_env"
        case command
        case args
        case passEnv = "pass_env"
        case allowTools = "allow_tools"
        case jitTools = "jit_tools"
        case denyTools = "deny_tools"
    }
}

struct WorkspacePolicyDocument: Codable, Equatable, Sendable {
    var egressMode: String
    var builtinHosts: [String]
    var customAllowHosts: [String]
    var customDenyHosts: [String]
    var blockedFilePatterns: [String]
    var mcpServers: [McpServerPolicyItem]

    enum CodingKeys: String, CodingKey {
        case egressMode = "egress_mode"
        case builtinHosts = "builtin_hosts"
        case customAllowHosts = "custom_allow_hosts"
        case customDenyHosts = "custom_deny_hosts"
        case blockedFilePatterns = "blocked_file_patterns"
        case mcpServers = "mcp_servers"
    }
}

struct WorkspacePolicyUpdate: Codable, Equatable, Sendable {
    var egressMode: String
    var customAllowHosts: [String]
    var customDenyHosts: [String]
    var blockedFilePatterns: [String]
    var mcpServers: [McpServerPolicyItem]

    enum CodingKeys: String, CodingKey {
        case egressMode = "egress_mode"
        case customAllowHosts = "custom_allow_hosts"
        case customDenyHosts = "custom_deny_hosts"
        case blockedFilePatterns = "blocked_file_patterns"
        case mcpServers = "mcp_servers"
    }
}

struct McpPinnedToolItem: Codable, Equatable, Identifiable, Sendable {
    var id: String { name }
    let name: String
    let description: String
    let sha256Pin: String

    enum CodingKeys: String, CodingKey {
        case name
        case description
        case sha256Pin = "sha256_pin"
    }
}

struct IdeConnectorBundle: Codable, Equatable, Sendable {
    let serverKey: String
    let cliBinaryPath: String
    let claudeDesktopConfigPath: String
    let claudeDesktopJson: String
    let claudeCodeSettingsPath: String
    let claudeCodeSettingsJson: String
    let cursorMcpPath: String
    let cursorMcpJson: String
    let vscodeMcpPath: String
    let vscodeMcpJson: String
    let zedAcpCommand: String
    let codexStdioCommand: String
    let sshHostAlias: String
    let sshConfigPath: String
    let sshConfigEntry: String
    let cursorRemoteSshCommand: String
    let vscodeRemoteSshCommand: String

    enum CodingKeys: String, CodingKey {
        case serverKey = "server_key"
        case cliBinaryPath = "cli_binary_path"
        case claudeDesktopConfigPath = "claude_desktop_config_path"
        case claudeDesktopJson = "claude_desktop_json"
        case claudeCodeSettingsPath = "claude_code_settings_path"
        case claudeCodeSettingsJson = "claude_code_settings_json"
        case cursorMcpPath = "cursor_mcp_path"
        case cursorMcpJson = "cursor_mcp_json"
        case vscodeMcpPath = "vscode_mcp_path"
        case vscodeMcpJson = "vscode_mcp_json"
        case zedAcpCommand = "zed_acp_command"
        case codexStdioCommand = "codex_stdio_command"
        case sshHostAlias = "ssh_host_alias"
        case sshConfigPath = "ssh_config_path"
        case sshConfigEntry = "ssh_config_entry"
        case cursorRemoteSshCommand = "cursor_remote_ssh_command"
        case vscodeRemoteSshCommand = "vscode_remote_ssh_command"
    }
}

// MARK: - Mac App Store Onboarding, Storage Readiness & GPLv2 Attribution Models

struct ToolsDiskStatus: Equatable, Sendable {
    let url: URL
    let exists: Bool
    let logicalBytes: UInt64
    let allocatedBytes: UInt64
    let storageModeLabel: String
    let isAppGroupShared: Bool
}

struct GuestPackageAttribution: Codable, Equatable, Identifiable, Sendable {
    var id: String { name }
    let name: String
    let version: String
    let license: String
    let upstreamUrl: String
    let sourceUrl: String
    let apkUrl: String
}

struct GuestAttributionManifest: Codable, Equatable, Sendable {
    let alpineBranch: String
    let architecture: String
    let kernelPackage: String
    let kernelVersion: String
    let kernelLicense: String
    let kernelBytes: UInt64
    let initramfsBytes: UInt64
    let packages: [GuestPackageAttribution]
}
