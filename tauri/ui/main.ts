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

let phase: "drop" | "workspace" = "drop";
let manifest: WorkspaceManifest | null = null;
let vmmLabel = "Detecting VMM…";
let swapCount = 0;
let blockedCount = 0;
let statusLine = "Sealed · Waiting for guest vsock:5002…";
let jitQueue: JitPrompt[] = [];
let exfilAlert: ExfilAlert | null = null;
let errorMsg: string | null = null;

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
        statusLine = "Sealed · Guest CA & PTY active on vsock:5002";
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
        statusLine = p.type === "secret_file_access_blocked"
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
  try {
    const mode = await invoke<string>("launch_sandbox", { path: manifest.root_path });
    vmmLabel = mode;
    phase = "workspace";
    render();
    mountTerminal();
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
  phase = "drop";
  render();
}

async function resolveJit(requestId: number, allow: boolean) {
  jitQueue = jitQueue.filter((j) => j.request_id !== requestId);
  await invoke("resolve_jit", { requestId, allow });
  updateWorkspaceHUD();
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
}

function renderDropChamber() {
  const repoName = manifest ? manifest.root_path.split(/[\\/]/).pop() : "";
  appEl.innerHTML = `
    <div class="chamber-root">
      <div class="chamber-header">
        <div class="brand-group">
          <div class="brand-icon">🔒</div>
          <div>
            <div class="brand-title">Agent Vault</div>
            <div class="brand-sub">Zero-NIC microVM · Length-preserving .env canaries · vsock TLS gate</div>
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
          <div style="display:flex;justify-content:space-between;align-items:center;">
            <div>
              <div style="font-family:var(--mono);font-weight:600;font-size:14px;">${escapeHtml(repoName || "")}</div>
              <div style="font-family:var(--mono);font-size:11px;color:var(--text-muted);">${escapeHtml(manifest.root_path)}</div>
            </div>
            <button class="btn" id="btn-change">Change Folder</button>
          </div>
          <div style="font-family:var(--mono);font-size:10.5px;color:var(--text-muted);">
            SHADOWED SECRETS (${manifest.secrets.length})
          </div>
          <div class="secret-list">
            ${
              manifest.secrets.length === 0
                ? `<div style="color:var(--text-muted);font-size:12px;padding:8px;">No .env secrets detected in repository. Filesystem & egress shields remain armed.</div>`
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
        <button class="btn primary" id="btn-launch" ${manifest ? "" : "disabled"}>Unlock & Launch Sandbox</button>
      </div>
    </div>
  `;

  document.getElementById("btn-pick")?.addEventListener("click", pickFolder);
  document.getElementById("btn-change")?.addEventListener("click", () => {
    manifest = null;
    render();
  });
  document.getElementById("btn-launch")?.addEventListener("click", launchSandbox);
}

function renderWorkspaceShell() {
  const repoName = manifest?.root_path.split(/[\\/]/).pop() ?? "workspace";
  appEl.innerHTML = `
    <div class="workspace-root">
      <div class="instrument-toolbar">
        <div class="pill-badge">
          <span class="led emerald"></span>
          <strong>${escapeHtml(repoName)}</strong>
          <span style="color:var(--text-muted);">Sealed · Zero NIC (${escapeHtml(vmmLabel)})</span>
        </div>
        <div class="telemetry-pill" id="hud-counters"></div>
        <button class="btn danger" id="btn-kill">Kill & Wipe RAM</button>
      </div>
      <div class="banner-stack" id="banner-stack"></div>
      <div class="terminal-host" id="terminal-host"></div>
      <div class="status-strip">
        <span id="hud-status"></span>
        <span>/work</span>
      </div>
    </div>
  `;

  document.getElementById("btn-kill")?.addEventListener("click", emergencyKill);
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

function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]!));
}

init();
