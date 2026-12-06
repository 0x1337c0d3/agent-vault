import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { open } from "@tauri-apps/plugin-dialog";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";

interface SecretPreview {
  env_key: string;
  source_file: string;
  masked_canary: string;
  allowed_hosts: string[];
  requires_jit_approval: boolean;
}

interface WorkspaceManifest {
  root_path: string;
  env_files_detected: string[];
  secrets: SecretPreview[];
  blocked_secret_files?: string[];
  protected_git_paths: string[];
}

interface JitPrompt {
  request_id: number;
  env_key: string;
  target_host: string;
}

interface ExfilAlert {
  env_key: string;
  target_host: string;
  reason: string;
}

interface McpServerPolicyDto {
  name: string;
  transport: string;
  url: string;
  auth_env: string;
  command: string;
  args: string[];
  pass_env: string[];
  allow_tools: string[];
  jit_tools: string[];
  deny_tools: string[];
}

interface WorkspacePolicyDocument {
  egress_mode: string;
  builtin_hosts: string[];
  custom_allow_hosts: string[];
  custom_deny_hosts: string[];
  blocked_file_patterns: string[];
  mcp_servers: McpServerPolicyDto[];
}

interface WorkspacePolicyUpdate {
  egress_mode: string;
  custom_allow_hosts: string[];
  custom_deny_hosts: string[];
  blocked_file_patterns: string[];
  mcp_servers: McpServerPolicyDto[];
}

interface PinnedMcpTool {
  name: string;
  description: string;
  sha256_pin: string;
}

interface IdeConnectorBundle {
  server_key: string;
  cli_binary_path: string;
  claude_desktop_config_path: string;
  claude_desktop_json: string;
  cursor_mcp_path: string;
  cursor_mcp_json: string;
  vscode_mcp_path: string;
  vscode_mcp_json: string;
  zed_acp_command: string;
  codex_stdio_command: string;
  ssh_host_alias: string;
  ssh_config_path: string;
  ssh_config_entry: string;
  cursor_remote_ssh_command: string;
  vscode_remote_ssh_command: string;
}

type LaunchTargetId = "shell" | "claude" | "agy" | "codex" | "opencode" | "mcp_guard";

const LAUNCH_TARGETS: { id: LaunchTargetId; label: string; args: string[] }[] = [
  { id: "shell", label: "Shell", args: [] },
  {
    id: "claude",
    label: "Claude",
    args: [
      "if command -v claude >/dev/null 2>&1; then exec claude; else printf '\\033[33m[agent-vault]\\033[0m Claude Code is not installed on /opt/agent-tools yet.\\nRun once inside this vault: npm install -g @anthropic-ai/claude-code\\n\\n'; exec /bin/bash -l; fi",
    ],
  },
  {
    id: "agy",
    label: "Antigravity",
    args: [
      "if command -v agy >/dev/null 2>&1; then exec agy; else printf '\\033[33m[agent-vault]\\033[0m Antigravity CLI (agy) is not installed on /opt/agent-tools yet.\\n\\n'; exec /bin/bash -l; fi",
    ],
  },
  {
    id: "codex",
    label: "Codex",
    args: [
      "if command -v codex >/dev/null 2>&1; then exec codex; else printf '\\033[33m[agent-vault]\\033[0m OpenAI Codex CLI is not installed on /opt/agent-tools yet.\\nRun once inside this vault: npm install -g @openai/codex\\n\\n'; exec /bin/bash -l; fi",
    ],
  },
  {
    id: "opencode",
    label: "OpenCode",
    args: [
      "if command -v opencode >/dev/null 2>&1; then exec opencode; else printf '\\033[33m[agent-vault]\\033[0m OpenCode CLI is not installed on /opt/agent-tools yet.\\nRun once inside this vault: npm install -g opencode-ai\\n\\n'; exec /bin/bash -l; fi",
    ],
  },
  { id: "mcp_guard", label: "IDE Guard", args: ["--mcp-idle"] },
];

let phase: "drop" | "workspace" = "drop";
let manifest: WorkspaceManifest | null = null;
let launchTarget: LaunchTargetId = "shell";
let vmmLabel = "Detecting VMM…";
let swapCount = 0;
let blockedCount = 0;
let statusLine = "Sealed · Waiting for guest vsock:5002…";
let jitQueue: JitPrompt[] = [];
let exfilAlert: ExfilAlert | null = null;
let errorMsg: string | null = null;

// Modal state
let activeModal: "none" | "connectors" | "policy" = "none";
let connectorTab: "claude" | "cursor" | "ssh" | "stdio" = "claude";
let connectors: IdeConnectorBundle | null = null;
let modalToast: string | null = null;

let policyTab: "egress" | "mcp" | "files" = "egress";
let policyDoc: WorkspacePolicyDocument | null = null;
let pinnedMcpTools: Record<string, PinnedMcpTool[]> = {};
let showBuiltins = false;

let term: Terminal | null = null;
let fitAddon: FitAddon | null = null;
let resizeObserver: ResizeObserver | null = null;

const appEl = document.getElementById("app")!;

async function init() {
  vmmLabel = await invoke<string>("detect_vmm_label").catch(() => "KVM / WHPX");

  await listen<number[]>("vault-pty-output", (ev) => {
    if (term) {
      term.write(new Uint8Array(ev.payload));
    }
  });

  await listen<Record<string, unknown>>("vault-core-event", (ev) => {
    const p = ev.payload;
    switch (p.type) {
      case "guest_ready":
        statusLine = "Sealed · Guest CA & control hub active on vsock:5002";
        updateWorkspaceHUD();
        break;
      case "guest_exited":
        teardownToDropChamber();
        break;
      case "secret_swapped":
        swapCount += 1;
        statusLine = `✓ Swapped ${p.env_key} [${p.location}] → ${p.target_host}`;
        updateWorkspaceHUD();
        break;
      case "proxy_connect_denied":
      case "git_write_blocked":
      case "secret_file_access_blocked":
        blockedCount += 1;
        statusLine =
          p.type === "secret_file_access_blocked"
            ? `Sealed key file blocked: ${p.operation} ${p.relative_path}`
            : p.type === "git_write_blocked"
            ? `Shielded .git write: ${p.operation} ${p.relative_path}`
            : `Denied CONNECT ${p.host}:${p.port}`;
        updateWorkspaceHUD();
        break;
      case "jit_approval_requested":
        jitQueue.push({
          request_id: p.request_id as number,
          env_key: p.env_key as string,
          target_host: p.target_host as string,
        });
        updateWorkspaceHUD();
        break;
      case "exfiltration_blocked":
        blockedCount += 1;
        exfilAlert = {
          env_key: p.env_key as string,
          target_host: p.target_host as string,
          reason: p.reason as string,
        };
        statusLine = `▲ EXFIL BLOCKED: ${p.env_key} → ${p.target_host}`;
        updateWorkspaceHUD();
        break;
      case "mcp_tools_pinned":
        statusLine = `Pinned ${p.tool_count} MCP tool schema(s) for ${p.server}`;
        updateWorkspaceHUD();
        break;
      case "mcp_rug_pull_blocked":
        blockedCount += 1;
        exfilAlert = {
          env_key: `MCP:${p.tool_name}`,
          target_host: p.server as string,
          reason: p.reason as string,
        };
        statusLine = `▲ MCP RUG-PULL BLOCKED: ${p.server}.${p.tool_name}`;
        updateWorkspaceHUD();
        break;
      case "mcp_tool_jit_requested":
        jitQueue.push({
          request_id: p.request_id as number,
          env_key: `MCP · ${p.server}.${p.tool_name}`,
          target_host: p.arguments_preview as string,
        });
        statusLine = `Awaiting MCP tool approval: ${p.server}.${p.tool_name}`;
        updateWorkspaceHUD();
        break;
      case "mcp_tool_jit_resolved":
        statusLine = p.allowed
          ? `Approved MCP tool ${p.server}.${p.tool_name}`
          : `Blocked MCP tool ${p.server}.${p.tool_name}`;
        updateWorkspaceHUD();
        break;
    }
  });

  render();
}

async function pickFolder() {
  const selected = await open({ directory: true, multiple: false });
  if (typeof selected === "string") {
    await selectWorkspace(selected);
  }
}

async function selectWorkspace(path: string) {
  errorMsg = null;
  try {
    manifest = await invoke<WorkspaceManifest>("scan_workspace", { path });
  } catch (e) {
    errorMsg = String(e);
    manifest = null;
  }
  render();
}

async function launchSandbox() {
  if (!manifest) return;
  errorMsg = null;
  swapCount = 0;
  blockedCount = 0;
  jitQueue = [];
  exfilAlert = null;
  const spec = LAUNCH_TARGETS.find((t) => t.id === launchTarget) ?? LAUNCH_TARGETS[0];
  try {
    const mode = await invoke<string>("launch_sandbox", {
      path: manifest.root_path,
      commandArgs: spec.args,
    });
    vmmLabel = mode;
    phase = "workspace";
    render();
    if (launchTarget !== "mcp_guard") {
      mountTerminal();
    }
  } catch (e) {
    errorMsg = String(e);
    render();
  }
}

async function emergencyKill() {
  await invoke("emergency_kill").catch(() => {});
  teardownToDropChamber();
}

function teardownToDropChamber() {
  resizeObserver?.disconnect();
  resizeObserver = null;
  term?.dispose();
  term = null;
  fitAddon = null;
  activeModal = "none";
  phase = "drop";
  render();
}

async function resolveJit(requestId: number, allow: boolean) {
  jitQueue = jitQueue.filter((j) => j.request_id !== requestId);
  await invoke("resolve_jit", { requestId, allow });
  updateWorkspaceHUD();
}

async function openConnectorsModal() {
  if (!manifest) return;
  modalToast = null;
  connectors = await invoke<IdeConnectorBundle>("get_ide_connectors", {
    path: manifest.root_path,
  });
  activeModal = "connectors";
  renderModalOverlay();
}

async function openPolicyModal() {
  if (!manifest) return;
  modalToast = null;
  policyDoc = await invoke<WorkspacePolicyDocument>("read_workspace_policy", {
    path: manifest.root_path,
  });
  try {
    const rawPins = await invoke<string>("get_pinned_mcp_tools");
    pinnedMcpTools = JSON.parse(rawPins || "{}");
  } catch {
    pinnedMcpTools = {};
  }
  activeModal = "policy";
  renderModalOverlay();
}

function closeModal() {
  activeModal = "none";
  modalToast = null;
  const overlay = document.getElementById("modal-overlay");
  overlay?.remove();
}

async function installConnector(target: string) {
  if (!manifest) return;
  try {
    const writtenPath = await invoke<string>("install_ide_connector", {
      target,
      path: manifest.root_path,
    });
    modalToast = `Installed config → ${writtenPath}`;
  } catch (e) {
    modalToast = `Install failed: ${String(e)}`;
  }
  renderModalOverlay();
}

async function copyText(text: string, label: string) {
  await navigator.clipboard.writeText(text).catch(() => {});
  modalToast = `Copied ${label} to clipboard`;
  renderModalOverlay();
}

async function savePolicyFromModal() {
  if (!manifest || !policyDoc) return;
  const update: WorkspacePolicyUpdate = {
    egress_mode: policyDoc.egress_mode,
    custom_allow_hosts: policyDoc.custom_allow_hosts,
    custom_deny_hosts: policyDoc.custom_deny_hosts,
    blocked_file_patterns: policyDoc.blocked_file_patterns,
    mcp_servers: policyDoc.mcp_servers,
  };
  try {
    await invoke("save_workspace_policy", { path: manifest.root_path, update });
    manifest = await invoke<WorkspaceManifest>("scan_workspace", {
      path: manifest.root_path,
    });
    closeModal();
    if (phase === "drop") {
      render();
    } else {
      statusLine = "Saved .agentvault.yaml & .agentvault policy";
      updateWorkspaceHUD();
    }
  } catch (e) {
    modalToast = `Failed saving policy: ${String(e)}`;
    renderModalOverlay();
  }
}

function mountTerminal() {
  const host = document.getElementById("terminal-host");
  if (!host) return;

  term = new Terminal({
    fontFamily: '"JetBrains Mono", "Cascadia Mono", "SF Mono", monospace',
    fontSize: 13,
    cursorBlink: true,
    theme: {
      background: "#101114",
      foreground: "#e6e9ef",
      cursor: "#5eead4",
    },
  });
  fitAddon = new FitAddon();
  term.loadAddon(fitAddon);
  term.open(host);
  fitAddon.fit();
  term.focus();

  invoke("pty_resize", { cols: term.cols, rows: term.rows }).catch(() => {});

  term.onData((data) => {
    const bytes = Array.from(new TextEncoder().encode(data));
    invoke("pty_write", { bytes }).catch(() => {});
  });

  resizeObserver = new ResizeObserver(() => {
    if (fitAddon && term) {
      fitAddon.fit();
      invoke("pty_resize", { cols: term.cols, rows: term.rows }).catch(() => {});
    }
  });
  resizeObserver.observe(host);
}

function render() {
  if (phase === "drop") {
    renderDropChamber();
  } else {
    renderWorkspaceShell();
  }
  if (activeModal !== "none") {
    renderModalOverlay();
  }
}

function renderDropChamber() {
  const repoName = manifest ? manifest.root_path.split(/[\\/]/).pop() : "";
  const activeTarget = LAUNCH_TARGETS.find((t) => t.id === launchTarget) ?? LAUNCH_TARGETS[0];

  appEl.innerHTML = `
    <div class="chamber-root">
      <div class="chamber-header">
        <div class="brand-group">
          <div class="brand-icon">🔒</div>
          <div>
            <div class="brand-title">Agent Vault</div>
            <div class="brand-sub">Zero-NIC microVM · Length-preserving .env canaries · vsock TLS & MCP gate</div>
          </div>
        </div>
        <div class="pill-badge">
          <span class="led emerald"></span>
          <span>${escapeHtml(vmmLabel)}</span>
        </div>
      </div>

      ${
        manifest
          ? `
        <div class="manifest-card">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
            <div>
              <div style="font-family:var(--mono);font-weight:600;font-size:14px;">${escapeHtml(repoName || "")}</div>
              <div style="font-family:var(--mono);font-size:11px;color:var(--text-muted);">${escapeHtml(manifest.root_path)}</div>
            </div>
            <div style="display:flex;gap:8px;">
              <button class="btn" id="btn-connectors">Connect IDE / MCP</button>
              <button class="btn" id="btn-policy">Policy Studio</button>
              <button class="btn" id="btn-change">Change Folder</button>
            </div>
          </div>

          <div class="picker-bar">
            <span class="picker-label">LAUNCH TARGET</span>
            <div class="segmented-group">
              ${LAUNCH_TARGETS.map(
                (t) => `
                <button class="seg-btn ${t.id === launchTarget ? "active" : ""}" data-target="${t.id}">
                  ${escapeHtml(t.label)}
                </button>`
              ).join("")}
            </div>
          </div>

          <div style="font-family:var(--mono);font-size:10.5px;color:var(--text-muted);">
            SHADOWED SECRETS (${manifest.secrets.length}) · LOCKED KEY FILES (${manifest.blocked_secret_files?.length ?? 0})
          </div>
          <div class="secret-list">
            ${
              manifest.secrets.length === 0
                ? `<div style="color:var(--text-muted);font-size:12px;padding:8px;">No .env secrets detected in repository. Filesystem, egress & MCP shields remain armed.</div>`
                : manifest.secrets
                    .map(
                      (s) => `
                  <div class="secret-row">
                    <strong>${escapeHtml(s.env_key)}</strong>
                    <span style="color:var(--text-subtle);">→</span>
                    <span class="secret-canary">${escapeHtml(s.masked_canary)}</span>
                    <span class="secret-host ${s.requires_jit_approval ? "jit" : ""}">
                      ${s.requires_jit_approval ? "Ask on First Use" : escapeHtml(s.allowed_hosts.join(", "))}
                    </span>
                  </div>`
                    )
                    .join("")
            }
          </div>
        </div>`
          : `
        <div class="drop-well" id="drop-well">
          <div style="font-size:15px;font-weight:600;">Select a Repository Folder for the Vault</div>
          <div style="font-size:12px;color:var(--text-muted);max-width:440px;">
            Secrets in .env remain in host RAM and are swapped with exact-length canaries before mounting /work.
          </div>
          <button class="btn" id="btn-pick">Choose Repository…</button>
        </div>`
      }

      ${errorMsg ? `<div style="color:var(--kill-crimson);font-size:12px;">${escapeHtml(errorMsg)}</div>` : ""}

      <div class="chamber-footer">
        <span style="font-size:11px;color:var(--text-subtle);">Real secret values are wiped from RAM with Zeroize on close.</span>
        <button class="btn primary" id="btn-launch" ${manifest ? "" : "disabled"}>
          Unlock & Launch ${escapeHtml(activeTarget.label)}
        </button>
      </div>
    </div>
  `;

  document.getElementById("btn-pick")?.addEventListener("click", pickFolder);
  document.getElementById("btn-change")?.addEventListener("click", () => {
    manifest = null;
    render();
  });
  document.getElementById("btn-connectors")?.addEventListener("click", openConnectorsModal);
  document.getElementById("btn-policy")?.addEventListener("click", openPolicyModal);
  document.getElementById("btn-launch")?.addEventListener("click", launchSandbox);

  document.querySelectorAll<HTMLButtonElement>(".seg-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      launchTarget = (btn.dataset.target as LaunchTargetId) || "shell";
      render();
    });
  });
}

function renderWorkspaceShell() {
  const repoName = manifest?.root_path.split(/[\\/]/).pop() ?? "workspace";
  const isIdeGuard = launchTarget === "mcp_guard";
  appEl.innerHTML = `
    <div class="workspace-root">
      <div class="instrument-toolbar">
        <div class="pill-badge">
          <span class="led emerald"></span>
          <strong>${escapeHtml(repoName)}</strong>
          <span style="color:var(--text-muted);">Sealed · Zero NIC (${escapeHtml(vmmLabel)})</span>
        </div>
        <div class="telemetry-pill" id="hud-counters"></div>
        <div style="display:flex;gap:8px;align-items:center;">
          <button class="btn" id="btn-ws-connectors">Connect IDE</button>
          <button class="btn" id="btn-ws-policy">Policy</button>
          <button class="btn danger" id="btn-kill">Kill & Wipe RAM</button>
        </div>
      </div>
      <div class="banner-stack" id="banner-stack"></div>
      ${
        isIdeGuard
          ? `
        <div class="ide-guard-panel">
          <div style="font-size:16px;font-weight:600;">Headless IDE & MCP Guard Active</div>
          <div style="font-size:12.5px;color:var(--text-muted);max-width:480px;text-align:center;line-height:1.5;">
            Warm microVM booted in zero-NIC guard mode without an interactive shell. Connect Claude Desktop, Cursor, VS Code, or Remote-SSH while monitoring live JIT prompts and canary swaps here.
          </div>
          <div style="display:flex;gap:10px;">
            <button class="btn primary" id="btn-guard-connect">Connect IDE / MCP…</button>
            <button class="btn" id="btn-guard-policy">Open Policy Studio…</button>
          </div>
        </div>`
          : `<div class="terminal-host" id="terminal-host"></div>`
      }
      <div class="status-strip">
        <span id="hud-status"></span>
        <span>/work · /mcp</span>
      </div>
    </div>
  `;

  document.getElementById("btn-kill")?.addEventListener("click", emergencyKill);
  document.getElementById("btn-ws-connectors")?.addEventListener("click", openConnectorsModal);
  document.getElementById("btn-ws-policy")?.addEventListener("click", openPolicyModal);
  document.getElementById("btn-guard-connect")?.addEventListener("click", openConnectorsModal);
  document.getElementById("btn-guard-policy")?.addEventListener("click", openPolicyModal);
  updateWorkspaceHUD();
}

function updateWorkspaceHUD() {
  const countersEl = document.getElementById("hud-counters");
  if (countersEl) {
    const canaries = manifest?.secrets.length ?? 0;
    countersEl.innerHTML = `${canaries} Canaries · <span style="color:var(--swap-cyan)">${swapCount} Swaps</span> · <span style="color:${blockedCount > 0 ? "var(--kill-crimson)" : "var(--text-muted)"}">${blockedCount} Blocked</span>`;
  }
  const statusEl = document.getElementById("hud-status");
  if (statusEl) {
    statusEl.textContent = statusLine;
  }

  const stackEl = document.getElementById("banner-stack");
  if (!stackEl) return;

  let html = "";
  if (exfilAlert) {
    html += `
      <div class="kill-banner">
        <strong style="color:var(--kill-crimson);">▲ EXFILTRATION BLOCKED</strong>
        <span style="font-family:var(--mono);">${escapeHtml(exfilAlert.env_key)} → ${escapeHtml(exfilAlert.target_host)} (${escapeHtml(exfilAlert.reason)})</span>
        <button class="btn" style="margin-left:auto;" id="btn-dismiss-exfil">Dismiss</button>
      </div>`;
  }
  if (jitQueue.length > 0) {
    const top = jitQueue[0];
    html += `
      <div class="jit-banner">
        <span class="led amber"></span>
        <span>Allow <strong style="font-family:var(--mono);color:var(--jit-amber);">${escapeHtml(top.env_key)}</strong> → <strong style="font-family:var(--mono);">${escapeHtml(top.target_host)}</strong> for session?</span>
        <div style="margin-left:auto;display:flex;gap:8px;">
          <button class="btn" id="btn-jit-block">Block</button>
          <button class="btn amber" id="btn-jit-allow">Allow Session</button>
        </div>
      </div>`;
  }
  stackEl.innerHTML = html;

  document.getElementById("btn-dismiss-exfil")?.addEventListener("click", () => {
    exfilAlert = null;
    updateWorkspaceHUD();
  });
  if (jitQueue.length > 0) {
    const reqId = jitQueue[0].request_id;
    document.getElementById("btn-jit-block")?.addEventListener("click", () => resolveJit(reqId, false));
    document.getElementById("btn-jit-allow")?.addEventListener("click", () => resolveJit(reqId, true));
  }
}

function renderModalOverlay() {
  document.getElementById("modal-overlay")?.remove();
  if (activeModal === "none") return;

  const overlay = document.createElement("div");
  overlay.id = "modal-overlay";
  overlay.className = "modal-backdrop";

  if (activeModal === "connectors" && connectors) {
    overlay.innerHTML = renderConnectorsModalHtml(connectors);
  } else if (activeModal === "policy" && policyDoc) {
    overlay.innerHTML = renderPolicyModalHtml(policyDoc);
  }

  appEl.appendChild(overlay);
  bindModalEvents();
}

function renderConnectorsModalHtml(c: IdeConnectorBundle): string {
  let body = "";
  if (connectorTab === "claude") {
    body = `
      <div class="modal-note">
        Registers <code>${escapeHtml(c.server_key)}</code> in Claude Desktop so file edits, bash commands, and git run inside the sealed Linux microVM via <code>agent-vault mcp</code>.
      </div>
      <div class="code-path">${escapeHtml(c.claude_desktop_config_path)}</div>
      <pre class="code-box">${escapeHtml(c.claude_desktop_json)}</pre>
      <div style="display:flex;gap:8px;">
        <button class="btn primary" data-install="claude_desktop">Install into Claude Desktop</button>
        <button class="btn" data-copy="claude">Copy JSON</button>
      </div>`;
  } else if (connectorTab === "cursor") {
    body = `
      <div class="modal-note">
        Writes workspace-scoped MCP configs into your repository so Cursor and VS Code route agent tool calls into the microVM.
      </div>
      <div class="code-path">${escapeHtml(c.cursor_mcp_path)}</div>
      <pre class="code-box">${escapeHtml(c.cursor_mcp_json)}</pre>
      <div style="display:flex;gap:8px;margin-bottom:10px;">
        <button class="btn primary" data-install="cursor_mcp">Write .cursor/mcp.json</button>
        <button class="btn" data-copy="cursor">Copy Cursor JSON</button>
      </div>
      <div class="code-path">${escapeHtml(c.vscode_mcp_path)}</div>
      <div style="display:flex;gap:8px;">
        <button class="btn" data-install="vscode_mcp">Write .vscode/mcp.json</button>
        <button class="btn" data-copy="vscode">Copy VS Code JSON</button>
      </div>`;
  } else if (connectorTab === "ssh") {
    body = `
      <div class="modal-note">
        Zero-NIC Remote-SSH tunnels OpenSSH <code>sshd -i</code> directly over <code>AF_VSOCK</code> via <code>ProxyCommand</code> — zero TCP ports, zero virtual NICs.
      </div>
      <div class="code-path">${escapeHtml(c.ssh_config_path)} (Host ${escapeHtml(c.ssh_host_alias)})</div>
      <pre class="code-box">${escapeHtml(c.ssh_config_entry)}</pre>
      <div style="display:flex;gap:8px;flex-wrap:wrap;">
        <button class="btn primary" data-install="ssh_config">Install Host in ~/.ssh/config</button>
        <button class="btn" data-copy="ssh_cursor">Copy Cursor Remote Command</button>
        <button class="btn" data-copy="ssh_vscode">Copy VS Code Remote Command</button>
      </div>`;
  } else {
    body = `
      <div class="modal-note">
        Bidirectional <code>exec --stdio</code> bridges newline-delimited JSON-RPC over <code>vsock:5002</code> while scrubbing leaked secrets on stdout.
      </div>
      <div class="code-path">Zed Agent Client Protocol (ACP)</div>
      <pre class="code-box">${escapeHtml(c.zed_acp_command)}</pre>
      <button class="btn" data-copy="zed" style="margin-bottom:10px;">Copy Zed Command</button>
      <div class="code-path">OpenAI Codex App Server (stdio)</div>
      <pre class="code-box">${escapeHtml(c.codex_stdio_command)}</pre>
      <button class="btn" data-copy="codex">Copy Codex Command</button>`;
  }

  return `
    <div class="modal-card">
      <div class="modal-header">
        <div>
          <div style="font-weight:600;font-size:15px;">Connect Desktop Apps & IDEs</div>
          <div style="font-size:11.5px;color:var(--text-muted);">1-click zero-NIC MCP, Remote-SSH, and JSON-RPC stdio bridges</div>
        </div>
        <button class="btn" id="btn-modal-close">Done</button>
      </div>
      <div class="segmented-group">
        <button class="seg-btn ${connectorTab === "claude" ? "active" : ""}" data-ctab="claude">Claude Desktop</button>
        <button class="seg-btn ${connectorTab === "cursor" ? "active" : ""}" data-ctab="cursor">Cursor & VS Code</button>
        <button class="seg-btn ${connectorTab === "ssh" ? "active" : ""}" data-ctab="ssh">Remote-SSH</button>
        <button class="seg-btn ${connectorTab === "stdio" ? "active" : ""}" data-ctab="stdio">Zed / Codex stdio</button>
      </div>
      <div class="modal-body">${body}</div>
      ${modalToast ? `<div class="modal-toast">${escapeHtml(modalToast)}</div>` : ""}
    </div>`;
}

function renderPolicyModalHtml(doc: WorkspacePolicyDocument): string {
  let body = "";
  if (policyTab === "egress") {
    body = `
      <div style="display:flex;align-items:center;gap:12px;">
        <span class="picker-label">DEFAULT LIST MODE</span>
        <div class="segmented-group">
          <button class="seg-btn ${doc.egress_mode === "extend" ? "active" : ""}" data-emode="extend">Extend Defaults</button>
          <button class="seg-btn ${doc.egress_mode === "replace" ? "active" : ""}" data-emode="replace">Strict Custom Only</button>
        </div>
      </div>

      <div class="code-path">ALLOWED HOSTS (.agentvault.yaml → hosts)</div>
      <div class="chip-wrap">
        ${doc.custom_allow_hosts
          .map(
            (h, idx) =>
              `<span class="chip emerald">${escapeHtml(h)} <b data-del-allow="${idx}">×</b></span>`
          )
          .join("")}
      </div>
      <div class="input-row">
        <input class="text-in" id="in-allow-host" placeholder="api.stripe.com or *.internal.corp" />
        <button class="btn" id="btn-add-allow">Add Host</button>
      </div>

      <div class="code-path">DENIED HOSTS (.agentvault.yaml → deny_hosts)</div>
      <div class="chip-wrap">
        ${doc.custom_deny_hosts
          .map(
            (h, idx) =>
              `<span class="chip crimson">${escapeHtml(h)} <b data-del-deny="${idx}">×</b></span>`
          )
          .join("")}
      </div>
      <div class="input-row">
        <input class="text-in" id="in-deny-host" placeholder="pypi.org or *.example.com" />
        <button class="btn" id="btn-add-deny">Add Deny</button>
      </div>

      <div>
        <button class="btn" id="btn-toggle-builtins">
          ${showBuiltins ? "Hide" : "Show"} Built-in Default Domains (${doc.builtin_hosts.length})
        </button>
        ${
          showBuiltins
            ? `<div class="chip-wrap" style="margin-top:8px;">${doc.builtin_hosts
                .map((h) => `<span class="chip">${escapeHtml(h)}</span>`)
                .join("")}</div>`
            : ""
        }
      </div>`;
  } else if (policyTab === "mcp") {
    const pinnedEntries = Object.entries(pinnedMcpTools);
    body = `
      <div class="modal-note">
        Configure outbound MCP servers mounted into read-only <code>/mcp/&lt;server&gt;/</code> inside the guest, with schema SHA-256 rug-pull pinning and per-tool JIT gates.
      </div>
      ${doc.mcp_servers
        .map(
          (srv, idx) => `
        <div class="srv-card">
          <div style="display:flex;justify-content:space-between;align-items:center;">
            <strong style="font-family:var(--mono);font-size:12.5px;">[mcp.servers.${escapeHtml(srv.name)}] (${escapeHtml(srv.transport)})</strong>
            <button class="btn danger" data-del-mcp="${idx}" style="padding:3px 8px;font-size:11px;">Remove</button>
          </div>
          <div style="font-family:var(--mono);font-size:11px;color:var(--text-muted);">
            ${srv.transport === "http" ? `url: ${escapeHtml(srv.url)} ${srv.auth_env ? `(auth: ${escapeHtml(srv.auth_env)})` : ""}` : `cmd: ${escapeHtml(srv.command)} ${escapeHtml(srv.args.join(" "))}`}
          </div>
          <div style="font-family:var(--mono);font-size:11px;color:var(--swap-cyan);">
            allow=[${escapeHtml(srv.allow_tools.join(", "))}] · jit=[${escapeHtml(srv.jit_tools.join(", "))}] · deny=[${escapeHtml(srv.deny_tools.join(", "))}]
          </div>
        </div>`
        )
        .join("")}

      <div class="srv-card">
        <div class="code-path">ADD MCP SERVER</div>
        <div class="input-row">
          <input class="text-in" id="in-mcp-name" placeholder="name (e.g. github)" style="max-width:140px;" />
          <select class="text-in" id="in-mcp-transport" style="max-width:110px;">
            <option value="http">http</option>
            <option value="stdio">stdio</option>
          </select>
          <input class="text-in" id="in-mcp-target" placeholder="https://api.example.com/mcp or npx -y @server" />
        </div>
        <div class="input-row">
          <input class="text-in" id="in-mcp-auth" placeholder="auth_env / pass_env (optional, e.g. GITHUB_TOKEN)" />
          <input class="text-in" id="in-mcp-jit" placeholder="jit_tools comma-separated (e.g. * or create_pr)" />
          <button class="btn" id="btn-add-mcp">Add Server</button>
        </div>
      </div>

      ${
        pinnedEntries.length > 0
          ? `<div class="code-path">LIVE SHA-256 PINNED TOOL SCHEMAS</div>
             ${pinnedEntries
               .map(
                 ([srv, tools]) =>
                   `<div class="srv-card"><strong>${escapeHtml(srv)}</strong>${tools
                     .map(
                       (t) =>
                         `<div style="font-family:var(--mono);font-size:11px;color:var(--text-muted);">${escapeHtml(t.name)} · sha256:${escapeHtml(t.sha256_pin.slice(0, 16))}…</div>`
                     )
                     .join("")}</div>`
               )
               .join("")}`
          : ""
      }`;
  } else {
    body = `
      <div class="modal-note">
        Files matching these globs in <code>.agentvault</code> return <code>EACCES</code> inside <code>/work</code> on top of built-in blocks (<code>*.pem</code>, <code>*.key</code>, <code>id_ed25519</code>).
      </div>
      <div class="chip-wrap">
        ${doc.blocked_file_patterns
          .map(
            (g, idx) =>
              `<span class="chip crimson">${escapeHtml(g)} <b data-del-glob="${idx}">×</b></span>`
          )
          .join("")}
      </div>
      <div class="input-row">
        <input class="text-in" id="in-glob" placeholder="config/master.key or secrets/*.json" />
        <button class="btn" id="btn-add-glob">Add Pattern</button>
      </div>`;
  }

  return `
    <div class="modal-card">
      <div class="modal-header">
        <div>
          <div style="font-weight:600;font-size:15px;">Visual Egress & MCP Policy Studio</div>
          <div style="font-size:11.5px;color:var(--text-muted);">Edits .agentvault.yaml & .agentvault directly in your repository</div>
        </div>
        <div style="display:flex;gap:8px;">
          <button class="btn" id="btn-modal-close">Cancel</button>
          <button class="btn primary" id="btn-policy-save">Save Policy</button>
        </div>
      </div>
      <div class="segmented-group">
        <button class="seg-btn ${policyTab === "egress" ? "active" : ""}" data-ptab="egress">Egress Domains</button>
        <button class="seg-btn ${policyTab === "mcp" ? "active" : ""}" data-ptab="mcp">MCP Servers & Pins</button>
        <button class="seg-btn ${policyTab === "files" ? "active" : ""}" data-ptab="files">Secret Files</button>
      </div>
      <div class="modal-body">${body}</div>
      ${modalToast ? `<div class="modal-toast">${escapeHtml(modalToast)}</div>` : ""}
    </div>`;
}

function bindModalEvents() {
  document.getElementById("btn-modal-close")?.addEventListener("click", closeModal);
  document.getElementById("btn-policy-save")?.addEventListener("click", savePolicyFromModal);

  document.querySelectorAll<HTMLButtonElement>("[data-ctab]").forEach((b) => {
    b.addEventListener("click", () => {
      connectorTab = b.dataset.ctab as typeof connectorTab;
      modalToast = null;
      renderModalOverlay();
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-install]").forEach((b) => {
    b.addEventListener("click", () => installConnector(b.dataset.install!));
  });

  document.querySelectorAll<HTMLButtonElement>("[data-copy]").forEach((b) => {
    b.addEventListener("click", () => {
      if (!connectors) return;
      const k = b.dataset.copy!;
      if (k === "claude") copyText(connectors.claude_desktop_json, "Claude Desktop JSON");
      else if (k === "cursor") copyText(connectors.cursor_mcp_json, "Cursor MCP JSON");
      else if (k === "vscode") copyText(connectors.vscode_mcp_json, "VS Code MCP JSON");
      else if (k === "ssh_cursor") copyText(connectors.cursor_remote_ssh_command, "Cursor SSH command");
      else if (k === "ssh_vscode") copyText(connectors.vscode_remote_ssh_command, "VS Code SSH command");
      else if (k === "zed") copyText(connectors.zed_acp_command, "Zed ACP command");
      else if (k === "codex") copyText(connectors.codex_stdio_command, "Codex stdio command");
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-ptab]").forEach((b) => {
    b.addEventListener("click", () => {
      policyTab = b.dataset.ptab as typeof policyTab;
      modalToast = null;
      renderModalOverlay();
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-emode]").forEach((b) => {
    b.addEventListener("click", () => {
      if (!policyDoc) return;
      policyDoc.egress_mode = b.dataset.emode!;
      renderModalOverlay();
    });
  });

  document.getElementById("btn-toggle-builtins")?.addEventListener("click", () => {
    showBuiltins = !showBuiltins;
    renderModalOverlay();
  });

  document.getElementById("btn-add-allow")?.addEventListener("click", () => {
    const val = (document.getElementById("in-allow-host") as HTMLInputElement | null)?.value.trim();
    if (val && policyDoc && !policyDoc.custom_allow_hosts.includes(val)) {
      policyDoc.custom_allow_hosts.push(val);
      renderModalOverlay();
    }
  });

  document.getElementById("btn-add-deny")?.addEventListener("click", () => {
    const val = (document.getElementById("in-deny-host") as HTMLInputElement | null)?.value.trim();
    if (val && policyDoc && !policyDoc.custom_deny_hosts.includes(val)) {
      policyDoc.custom_deny_hosts.push(val);
      renderModalOverlay();
    }
  });

  document.getElementById("btn-add-glob")?.addEventListener("click", () => {
    const val = (document.getElementById("in-glob") as HTMLInputElement | null)?.value.trim();
    if (val && policyDoc && !policyDoc.blocked_file_patterns.includes(val)) {
      policyDoc.blocked_file_patterns.push(val);
      renderModalOverlay();
    }
  });

  document.querySelectorAll<HTMLElement>("[data-del-allow]").forEach((el) => {
    el.addEventListener("click", () => {
      policyDoc?.custom_allow_hosts.splice(Number(el.dataset.delAllow), 1);
      renderModalOverlay();
    });
  });
  document.querySelectorAll<HTMLElement>("[data-del-deny]").forEach((el) => {
    el.addEventListener("click", () => {
      policyDoc?.custom_deny_hosts.splice(Number(el.dataset.delDeny), 1);
      renderModalOverlay();
    });
  });
  document.querySelectorAll<HTMLElement>("[data-del-glob]").forEach((el) => {
    el.addEventListener("click", () => {
      policyDoc?.blocked_file_patterns.splice(Number(el.dataset.delGlob), 1);
      renderModalOverlay();
    });
  });
  document.querySelectorAll<HTMLButtonElement>("[data-del-mcp]").forEach((el) => {
    el.addEventListener("click", () => {
      policyDoc?.mcp_servers.splice(Number(el.dataset.delMcp), 1);
      renderModalOverlay();
    });
  });

  document.getElementById("btn-add-mcp")?.addEventListener("click", () => {
    if (!policyDoc) return;
    const name = (document.getElementById("in-mcp-name") as HTMLInputElement | null)?.value.trim() || "";
    const transport = (document.getElementById("in-mcp-transport") as HTMLSelectElement | null)?.value || "http";
    const target = (document.getElementById("in-mcp-target") as HTMLInputElement | null)?.value.trim() || "";
    const auth = (document.getElementById("in-mcp-auth") as HTMLInputElement | null)?.value.trim() || "";
    const jitRaw = (document.getElementById("in-mcp-jit") as HTMLInputElement | null)?.value.trim() || "";
    if (!name || !target) return;

    const jitList = jitRaw ? jitRaw.split(",").map((s) => s.trim()).filter(Boolean) : [];
    const parts = target.split(/\s+/);
    policyDoc.mcp_servers.push({
      name,
      transport,
      url: transport === "http" ? target : "",
      auth_env: transport === "http" ? auth : "",
      command: transport === "stdio" ? parts[0] : "",
      args: transport === "stdio" ? parts.slice(1) : [],
      pass_env: transport === "stdio" && auth ? [auth] : [],
      allow_tools: jitList.length === 0 ? ["*"] : [],
      jit_tools: jitList,
      deny_tools: [],
    });
    renderModalOverlay();
  });
}

function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]!));
}

init();
