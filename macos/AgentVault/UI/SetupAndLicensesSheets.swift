import AppKit
import SwiftUI

// MARK: - 1. First-Run Setup & Mac App Store Readiness Sheet

struct SetupOnboardingSheet: View {
    @Bindable var store: VaultSessionStore
    @State private var feedbackBanner: String?
    @State private var isWarningFeedback = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            header

            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    vmReadinessCard
                    persistentToolsDiskCard
                    companionCliCard
                    hostPermissionsCard
                }
                .padding(.vertical, 2)
            }

            if let banner = feedbackBanner {
                HStack(spacing: 8) {
                    Image(systemName: isWarningFeedback ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                        .foregroundStyle(isWarningFeedback ? VaultTheme.statusWarning : VaultTheme.statusNominal)
                    Text(banner)
                        .font(.caption.monospaced())
                        .foregroundStyle(.primary)
                        .lineLimit(2)
                    Spacer()
                }
                .padding(10)
                .nativeCard(cornerRadius: 8)
            }

            Divider()

            footer
        }
        .padding(20)
        .frame(width: 640, height: 540)
        .onAppear {
            store.refreshGuestAssets()
            store.refreshHostSetupStatus()
        }
    }

    private var header: some View {
        HStack(spacing: 12) {
            Image(nsImage: NSApp.applicationIconImage)
                .resizable()
                .frame(width: 48, height: 48)

            VStack(alignment: .leading, spacing: 2) {
                Text("Welcome to Agent Vault")
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(.primary)
                Text("Everything needed to boot the zero-NIC Linux sandbox is bundled inside the app. Optional CLI and IDE integrations can be enabled below.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }

            Spacer()
        }
    }

    // MARK: - Step 1: Hypervisor & Bundled Guest Image

    private var vmReadinessCard: some View {
        let vmReady = store.hypervisorSupported && store.guestAssets != nil
        return VStack(alignment: .leading, spacing: 6) {
            HStack {
                Label("Apple Hypervisor & Linux MicroVM Image", systemImage: "cpu")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.primary)
                Spacer()
                statusPill(
                    ok: vmReady,
                    label: vmReady ? "Ready" : (store.hypervisorSupported ? "Missing Image" : "Unsupported")
                )
            }

            if let assets = store.guestAssets {
                let mb = Double(assets.totalBytes) / (1024.0 * 1024.0)
                let kernelInfo = store.guestAttribution.map { "\($0.kernelPackage) \($0.kernelVersion) · Alpine \($0.alpineBranch)" }
                    ?? "Alpine Linux ARM64"
                Text("\(kernelInfo) (\(String(format: "%.1f MB", mb)) in \(assets.sourceLabel)). Pre-built and code-signed—no Docker or compiler toolchain required.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                Text("Guest kernel and initramfs were not found in app resources. For local development builds, run `./guest/build-rootfs.sh`.")
                    .font(.caption)
                    .foregroundStyle(VaultTheme.statusWarning)
            }
        }
        .padding(12)
        .nativeCard(cornerRadius: 10)
    }

    // MARK: - Step 2: Persistent Sparse Agent Tools Volume

    private var persistentToolsDiskCard: some View {
        let disk = store.toolsDiskStatus
        let exists = disk?.exists ?? false
        return VStack(alignment: .leading, spacing: 8) {
            HStack {
                Label("Persistent Agent Tools Disk", systemImage: "internaldrive")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.primary)
                Spacer()
                statusPill(
                    ok: true,
                    label: disk.map { "\($0.storageModeLabel) · \(exists ? "Initialized" : "Auto-Create")" } ?? "Auto-Create"
                )
            }

            Text("Coding CLIs (Claude Code, Antigravity `agy`, Codex, OpenCode) install onto a sparse 4.0 GB APFS disk image at `/opt/agent-tools` on first run.")
                .font(.caption)
                .foregroundStyle(.secondary)

            HStack(spacing: 8) {
                if let disk, disk.exists {
                    let usedMB = Double(disk.allocatedBytes) / (1024.0 * 1024.0)
                    Text(String(format: "Disk usage: %.1f MB of 4.0 GB logical", usedMB))
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)

                    Spacer()

                    Button("Show in Finder") {
                        NSWorkspace.shared.activateFileViewerSelecting([disk.url])
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                } else {
                    Button("Initialize Volume Now") {
                        switch store.initializePersistentToolsDiskNow() {
                        case let .success(url):
                            setFeedback("Created sparse volume at \(url.path)", warning: false)
                        case let .failure(err):
                            setFeedback(err.localizedDescription, warning: true)
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    Spacer()
                }
            }
        }
        .padding(12)
        .nativeCard(cornerRadius: 10)
    }

    // MARK: - Step 3: Companion CLI (`agent-vault`) in Terminal PATH

    private var companionCliCard: some View {
        let cliPath = VaultCoreBridge.companionCliPath()
        return VStack(alignment: .leading, spacing: 8) {
            HStack {
                Label("Command Line Tool (`agent-vault`)", systemImage: "terminal")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.primary)
                Spacer()
                statusPill(
                    ok: store.cliSymlinkInstalled,
                    label: store.cliSymlinkInstalled ? "Installed" : "Optional"
                )
            }

            Text("Create a `~/.local/bin/agent-vault` symlink to run `agent-vault claude`, `agent-vault status`, and `agent-vault logs -f` from Terminal, iTerm2, or Ghostty.")
                .font(.caption)
                .foregroundStyle(.secondary)

            HStack(spacing: 8) {
                Button(store.cliSymlinkInstalled ? "Update Symlink…" : "Install in ~/.local/bin…") {
                    if let linked = store.installCliSymlinkInLocalBin() {
                        setFeedback("Linked \(linked) → \(cliPath)", warning: false)
                    } else {
                        setFeedback("Symlink installation cancelled or companion binary not found.", warning: true)
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Button("Copy Binary Path") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(cliPath, forType: .string)
                    setFeedback("Copied \(cliPath)", warning: false)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Spacer()
            }
        }
        .padding(12)
        .nativeCard(cornerRadius: 10)
    }

    // MARK: - Step 4: One-Time Sandbox Host Config Permissions

    private var hostPermissionsCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Label("Desktop IDE & Remote-SSH Access", systemImage: "point.3.connected.trianglepath.dotted")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.primary)
                Spacer()
                statusPill(
                    ok: store.sshFolderAuthorized && store.claudeFolderAuthorized,
                    label: (store.sshFolderAuthorized && store.claudeFolderAuthorized) ? "Authorized" : "Optional"
                )
            }

            Text("App Sandboxing protects `~/.ssh` and `~/Library/Application Support/Claude`. Grant folder access once for 1-click Remote-SSH and Claude Desktop setup.")
                .font(.caption)
                .foregroundStyle(.secondary)

            HStack(spacing: 8) {
                Button(store.sshFolderAuthorized && store.sshKeyReady ? "SSH Key & ~/.ssh Ready" : "Authorize ~/.ssh…") {
                    if let msg = store.prepareSshKeyAndAuthorizeConfig() {
                        setFeedback(msg, warning: false)
                    } else {
                        setFeedback("SSH folder authorization cancelled (Ed25519 key is ready).", warning: true)
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Button(store.claudeFolderAuthorized ? "Claude Desktop Ready" : "Authorize Claude Desktop…") {
                    if let msg = store.authorizeClaudeDesktopConfigFolder() {
                        setFeedback(msg, warning: false)
                    } else {
                        setFeedback("Claude Desktop folder authorization cancelled.", warning: true)
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Spacer()
            }
        }
        .padding(12)
        .nativeCard(cornerRadius: 10)
    }

    // MARK: - Footer

    private var footer: some View {
        HStack {
            Button {
                store.showSetupOnboardingSheet = false
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) {
                    store.showLicensesSheet = true
                }
            } label: {
                Text("Open-Source Acknowledgments…")
                    .font(.caption)
            }
            .buttonStyle(.link)

            Spacer()

            Button("Done") {
                store.markOnboardingCompleted()
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.regular)
            .keyboardShortcut(.defaultAction)
        }
    }

    private func statusPill(ok: Bool, label: String) -> some View {
        HStack(spacing: 5) {
            StatusDot(color: ok ? VaultTheme.statusNominal : .secondary)
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }

    private func setFeedback(_ msg: String, warning: Bool) {
        feedbackBanner = msg
        isWarningFeedback = warning
    }
}

// MARK: - 2. Open-Source Licenses & Linux / Alpine GPLv2 Attribution Sheet

struct OpenSourceLicensesSheet: View {
    let store: VaultSessionStore
    @State private var activeTab: LicenseTab = .guestLinux
    @State private var searchQuery: String = ""

    enum LicenseTab: String, CaseIterable, Identifiable {
        case guestLinux = "Bundled Linux & Alpine Packages"
        case hostLibraries = "Host Swift & Rust Libraries"

        var id: String { rawValue }
    }

    private struct HostCrateItem: Identifiable {
        var id: String { name }
        let name: String
        let license: String
        let url: String
        let role: String
    }

    private static let hostLibraries: [HostCrateItem] = [
        HostCrateItem(name: "SwiftTerm", license: "MIT", url: "https://github.com/migueldeicaza/SwiftTerm", role: "macOS VT100/Xterm terminal view"),
        HostCrateItem(name: "tokio", license: "MIT", url: "https://github.com/tokio-rs/tokio", role: "Async I/O runtime for vsock multiplexers"),
        HostCrateItem(name: "rustls & tokio-rustls", license: "Apache-2.0 OR ISC OR MIT", url: "https://github.com/rustls/rustls", role: "Memory-safe TLS proxy engine"),
        HostCrateItem(name: "webpki-roots", license: "MPL-2.0", url: "https://github.com/rustls/webpki-roots", role: "Mozilla root CA bundle for upstream verification"),
        HostCrateItem(name: "ring", license: "ISC AND MIT AND OpenSSL", url: "https://github.com/briansmith/ring", role: "Cryptographic primitives & Ed25519 SSH keygen"),
        HostCrateItem(name: "rcgen", license: "MIT OR Apache-2.0", url: "https://github.com/rustls/rcgen", role: "Ephemeral per-session Root & leaf X.509 certificates"),
        HostCrateItem(name: "aho-corasick", license: "Unlicense OR MIT", url: "https://github.com/BurntSushi/aho-corasick", role: "LeftmostLongest streaming canary & secret scanner"),
        HostCrateItem(name: "cap-std", license: "Apache-2.0 WITH LLVM-exception", url: "https://github.com/bytecodealliance/cap-std", role: "Capability-oriented 9P2000.L workspace confinement"),
        HostCrateItem(name: "hmac & sha2", license: "MIT OR Apache-2.0", url: "https://github.com/RustCrypto/MACs", role: "HMAC-SHA256 canary synthesis & MCP schema pinning"),
        HostCrateItem(name: "zeroize", license: "Apache-2.0 OR MIT", url: "https://github.com/RustCrypto/utils", role: "Deterministic secret & CA key RAM wiping on drop"),
        HostCrateItem(name: "serde & serde_json", license: "MIT OR Apache-2.0", url: "https://github.com/serde-rs/serde", role: "JSON-RPC 2.0 MCP & C-FFI serialization"),
        HostCrateItem(name: "base64", license: "MIT OR Apache-2.0", url: "https://github.com/marshallpierce/rust-base64", role: "Base64 secret exfiltration detection & SSH encoding")
    ]

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Open-Source Acknowledgments")
                        .font(.headline)
                        .foregroundStyle(.primary)
                    Text("Source code links and license notices for bundled Linux guest packages and host libraries.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Done") {
                    store.showLicensesSheet = false
                }
                .keyboardShortcut(.cancelAction)
            }

            Picker("", selection: $activeTab) {
                ForEach(LicenseTab.allCases) { tab in
                    Text(tab.rawValue).tag(tab)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()

            switch activeTab {
            case .guestLinux:
                guestLinuxView
            case .hostLibraries:
                hostLibrariesView
            }
        }
        .padding(20)
        .frame(width: 660, height: 510)
    }

    private var guestLinuxView: some View {
        VStack(alignment: .leading, spacing: 10) {
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Label("GPLv2 / LGPL Virtual Machine Guest Notice", systemImage: "shippingbox")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                    Spacer()
                    openUrlButton("kernel.org", urlString: "https://www.kernel.org")
                    openUrlButton("Alpine v3.21 aports", urlString: "https://gitlab.alpinelinux.org/alpine/aports/-/tree/3.21-stable")
                }

                Text("Agent Vault boots an unmodified Alpine Linux ARM64 kernel (`linux-virt`, GPL-2.0-only) and initramfs inside an isolated Apple `VZVirtualMachine` communicating over `AF_VSOCK`. Build recipes (`APKBUILD`) and upstream source archives are linked below.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .padding(12)
            .nativeCard(cornerRadius: 10)

            TextField("Filter bundled packages (e.g. linux-virt, busybox, git, openssh)…", text: $searchQuery)
                .textFieldStyle(.roundedBorder)

            if let manifest = store.guestAttribution {
                let filtered = manifest.packages.filter { pkg in
                    let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    return q.isEmpty
                        || pkg.name.lowercased().contains(q)
                        || pkg.license.lowercased().contains(q)
                }

                ScrollView {
                    LazyVStack(spacing: 0) {
                        ForEach(filtered) { pkg in
                            HStack(spacing: 10) {
                                VStack(alignment: .leading, spacing: 2) {
                                    HStack(spacing: 6) {
                                        Text(pkg.name)
                                            .font(.subheadline.monospaced().weight(.medium))
                                            .foregroundStyle(.primary)
                                        Text(pkg.version)
                                            .font(.caption.monospaced())
                                            .foregroundStyle(.secondary)
                                    }
                                    Text(pkg.license)
                                        .font(.caption2.monospaced())
                                        .foregroundStyle(.secondary)
                                }

                                Spacer()

                                if !pkg.upstreamUrl.isEmpty {
                                    openUrlButton("Upstream", urlString: pkg.upstreamUrl)
                                }
                                openUrlButton("APKBUILD", urlString: pkg.sourceUrl)
                            }
                            .padding(.horizontal, 12)
                            .padding(.vertical, 8)
                            Divider()
                        }
                    }
                }
                .nativeCard(cornerRadius: 8, fill: VaultTheme.wellSurface)
            } else {
                Text("Guest package manifest (`guest-manifest.json`) not found. Run `./guest/build-rootfs.sh` to generate package attribution metadata.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
    }

    private var hostLibrariesView: some View {
        ScrollView {
            VStack(spacing: 0) {
                ForEach(Self.hostLibraries) { item in
                    HStack(spacing: 10) {
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 8) {
                                Text(item.name)
                                    .font(.subheadline.monospaced().weight(.medium))
                                    .foregroundStyle(.primary)
                                Text(item.license)
                                    .font(.caption2.weight(.medium))
                                    .foregroundStyle(.secondary)
                                    .padding(.horizontal, 7)
                                    .padding(.vertical, 2)
                                    .background(VaultTheme.subtleFill, in: Capsule())
                            }
                            Text(item.role)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        openUrlButton("Repository", urlString: item.url)
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 9)
                    Divider()
                }
            }
        }
        .nativeCard(cornerRadius: 8, fill: VaultTheme.wellSurface)
    }

    private func openUrlButton(_ label: String, urlString: String) -> some View {
        Button {
            if let url = URL(string: urlString) {
                NSWorkspace.shared.open(url)
            }
        } label: {
            HStack(spacing: 3) {
                Text(label)
                Image(systemName: "arrow.up.right")
                    .font(.system(size: 9, weight: .semibold))
            }
        }
        .buttonStyle(.bordered)
        .controlSize(.small)
    }
}
