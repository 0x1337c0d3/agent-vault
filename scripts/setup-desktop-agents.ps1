<#
.SYNOPSIS
  Agent Vault — Windows 11 Desktop Agent & IDE Setup Script (Zero External Dependencies).

.DESCRIPTION
  Non-destructively hooks Claude Desktop (EXE & Microsoft Store MSIX), Cursor, VS Code,
  Windsurf, Zed, OpenAI Codex, and Zero-NIC OpenSSH Remote-SSH (`~/.ssh/config`) into
  an Agent Vault microVM on Windows 11.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\scripts\setup-desktop-agents.ps1 -Repo C:\Dev\my-app
  powershell -ExecutionPolicy Bypass -File .\scripts\setup-desktop-agents.ps1 -Repo . -Agents all -DryRun
  powershell -ExecutionPolicy Bypass -File .\scripts\setup-desktop-agents.ps1 -Repo . -Uninstall
#>

[CmdletBinding()]
param(
    [Alias("C")]
    [string]$Repo = ".",
    [string]$Agents = "auto",
    [string]$Cli = "",
    [switch]$GlobalCursor,
    [switch]$Build,
    [switch]$Uninstall,
    [switch]$DryRun,
    [switch]$NoBackup
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectRoot = Split-Path -Parent $ScriptDir

function Get-Slug([string]$Name) {
    $clean = ($Name.ToLowerInvariant() -replace '[\s\.]+', '-') -replace '[^a-z0-9\-_]', ''
    $clean = $clean.Trim('-')
    if ([string]::IsNullOrEmpty($clean)) { return "repo" }
    return $clean
}

function Find-AgentVaultCli {
    if (-not [string]::IsNullOrWhiteSpace($Cli)) {
        if (Test-Path $Cli) { return (Resolve-Path $Cli).Path }
        return $Cli
    }
    $cmd = Get-Command "agent-vault.exe" -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }

    $candidates = @(
        (Join-Path $env:LOCALAPPDATA "AgentVault\agent-vault.exe"),
        (Join-Path $env:LOCALAPPDATA "Programs\Agent Vault\agent-vault.exe"),
        (Join-Path $env:ProgramFiles "Agent Vault\agent-vault.exe"),
        (Join-Path $ProjectRoot "target\release\agent-vault.exe"),
        (Join-Path $ProjectRoot "target\debug\agent-vault.exe")
    )
    foreach ($cand in $candidates) {
        if (Test-Path -PathType Leaf $cand) {
            return (Resolve-Path $cand).Path
        }
    }

    if ($Build -and (Test-Path (Join-Path $ProjectRoot "Cargo.toml"))) {
        Write-Host "==> Building agent-vault.exe CLI (release)..."
        Push-Location $ProjectRoot
        try {
            & cargo build --release -p vault-vmm --bin agent-vault
            $built = Join-Path $ProjectRoot "target\release\agent-vault.exe"
            if (Test-Path $built) { return (Resolve-Path $built).Path }
        } finally {
            Pop-Location
        }
    }

    return "agent-vault.exe"
}

function Backup-Once([string]$Path) {
    if ($DryRun -or $NoBackup -or -not (Test-Path $Path)) { return }
    $bak = "$Path.agentvault.bak"
    if (-not (Test-Path $bak)) {
        Copy-Item -LiteralPath $Path -Destination $bak -Force
    }
}

function Write-Utf8NoBom([string]$Path, [string]$Content) {
    if ($DryRun) { return }
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path $dir)) {
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
    }
    Backup-Once $Path
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $utf8NoBom)
}

function Strip-Jsonc([string]$Raw) {
    # Remove single-line // comments outside quotes and trailing commas for Zed settings.json
    $noLineComments = [regex]::Replace($Raw, '(?m)^(\s*)//.*$', '')
    return [regex]::Replace($noLineComments, ',(\s*[\}\]])', '$1')
}

function Update-McpJsonFile([string]$Path, [string]$TopKey, [string]$ServerKey, $EntryObj, [bool]$AllowJsonc = $false) {
    if ($null -eq $EntryObj -and -not (Test-Path $Path)) { return $false }

    $root = @{}
    if (Test-Path $Path) {
        $raw = [System.IO.File]::ReadAllText($Path)
        if (-not [string]::IsNullOrWhiteSpace($raw)) {
            $clean = if ($AllowJsonc) { Strip-Jsonc $raw } else { $raw }
            $parsed = ConvertFrom-Json $clean
            foreach ($prop in $parsed.PSObject.Properties) {
                $root[$prop.Name] = $prop.Value
            }
        }
    }

    $sec = @{}
    if ($root.ContainsKey($TopKey) -and $null -ne $root[$TopKey]) {
        foreach ($prop in $root[$TopKey].PSObject.Properties) {
            $sec[$prop.Name] = $prop.Value
        }
    } elseif ($null -eq $EntryObj) {
        return $false
    }

    if ($null -eq $EntryObj) {
        if (-not $sec.ContainsKey($ServerKey)) { return $false }
        $sec.Remove($ServerKey)
    } else {
        $sec[$ServerKey] = $EntryObj
    }

    $root[$TopKey] = [pscustomobject]$sec
    $jsonOut = ([pscustomobject]$root | ConvertTo-Json -Depth 12) + "`n"
    Write-Utf8NoBom $Path $jsonOut
    return $true
}

function Upsert-DelimitedBlock([string]$Path, [string]$BeginMarker, [string]$EndMarker, [string]$BlockBody) {
    if ([string]::IsNullOrEmpty($BlockBody) -and -not (Test-Path $Path)) { return $false }
    $existing = if (Test-Path $Path) { [System.IO.File]::ReadAllText($Path) } else { "" }

    $bIdx = $existing.IndexOf($BeginMarker)
    $eIdx = if ($bIdx -ge 0) { $existing.IndexOf($EndMarker, $bIdx) } else { -1 }

    if ([string]::IsNullOrEmpty($BlockBody)) {
        if ($bIdx -lt 0 -or $eIdx -lt 0) { return $false }
        $after = $eIdx + $EndMarker.Length
        while ($after -lt $existing.Length -and ($existing[$after] -eq "`r" -or $existing[$after] -eq "`n")) {
            $after++
        }
        $head = $existing.Substring(0, $bIdx).TrimEnd("`r", "`n")
        $tail = $existing.Substring($after)
        $updated = if ($head -and $tail) { "$head`n`n$tail" } elseif ($tail) { $tail } elseif ($head) { "$head`n" } else { "" }
        Write-Utf8NoBom $Path $updated
        return $true
    }

    $full = "$BeginMarker`n$($BlockBody.TrimEnd())`n$EndMarker`n"
    if ($bIdx -ge 0 -and $eIdx -ge 0) {
        $after = $eIdx + $EndMarker.Length
        while ($after -lt $existing.Length -and ($existing[$after] -eq "`r" -or $existing[$after] -eq "`n")) {
            $after++
        }
        $updated = $existing.Substring(0, $bIdx) + $full + $existing.Substring($after)
    } else {
        $prefix = $existing
        if ($prefix -and -not $prefix.EndsWith("`n")) { $prefix += "`n" }
        if ($prefix) { $prefix += "`n" }
        $updated = $prefix + $full
    }

    Write-Utf8NoBom $Path $updated
    return $true
}

$RepoFull = (Resolve-Path $Repo).Path
$RepoName = Split-Path -Leaf $RepoFull
$Slug = Get-Slug $RepoName
$ServerKey = "agent-vault-$Slug"
$TomlKey = "agent_vault_" + ($Slug -replace '-', '_')
$SshAlias = "vault-$Slug"
$CliBin = Find-AgentVaultCli

$HomePath = if ($env:USERPROFILE) { $env:USERPROFILE } else { $HOME }
$AppDataRoaming = if ($env:APPDATA) { $env:APPDATA } else { Join-Path $HomePath "AppData\Roaming" }
$AppDataLocal = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $HomePath "AppData\Local" }

$ClaudePaths = @((Join-Path $AppDataRoaming "Claude\claude_desktop_config.json"))
$StorePkgs = Join-Path $AppDataLocal "Packages"
if (Test-Path $StorePkgs) {
    Get-ChildItem -Path $StorePkgs -Filter "Claude_*" -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        $ClaudePaths += (Join-Path $_.FullName "LocalCache\Roaming\Claude\claude_desktop_config.json")
    }
}
$WindsurfPath = Join-Path $HomePath ".codeium\windsurf\mcp_config.json"
$ZedPath = Join-Path $AppDataRoaming "Zed\settings.json"
$CodexPath = Join-Path $HomePath ".codex\config.toml"
$SshConfigPath = Join-Path $HomePath ".ssh\config"

$AllTargets = @("claude", "cursor", "vscode", "windsurf", "zed", "codex", "ssh")
$Selected = @()
if ($Agents.ToLowerInvariant() -eq "all" -or ($Agents.ToLowerInvariant() -eq "auto" -and $Uninstall)) {
    $Selected = $AllTargets
} elseif ($Agents.ToLowerInvariant() -eq "auto") {
    $Selected = @("cursor", "vscode", "ssh")
    foreach ($cp in $ClaudePaths) {
        if ((Test-Path $cp) -or (Test-Path (Split-Path -Parent $cp))) { $Selected += "claude"; break }
    }
    if ((Test-Path $WindsurfPath) -or (Test-Path (Split-Path -Parent $WindsurfPath))) { $Selected += "windsurf" }
    if ((Test-Path $ZedPath) -or (Test-Path (Split-Path -Parent $ZedPath))) { $Selected += "zed" }
    if ((Test-Path $CodexPath) -or (Test-Path (Split-Path -Parent $CodexPath))) { $Selected += "codex" }
} else {
    $Selected = $Agents.ToLowerInvariant().Split(",") | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" }
}

$ModeLabel = if ($Uninstall) { "Uninstalling" } elseif ($DryRun) { "Previewing (dry-run)" } else { "Configuring" }
Write-Host "==> $ModeLabel Agent Vault desktop hooks (Windows)"
Write-Host "    Workspace : $RepoFull"
Write-Host "    CLI Binary: $CliBin"
Write-Host "    Server Key: $ServerKey  |  SSH Host: $SshAlias"
Write-Host ""

$StdEntry = if ($Uninstall) { $null } else { [pscustomobject]@{ command = $CliBin; args = @("mcp", "-C", $RepoFull) } }
$VsEntry = if ($Uninstall) { $null } else { [pscustomobject]@{ type = "stdio"; command = $CliBin; args = @("mcp", "-C", $RepoFull) } }
$ZedEntry = if ($Uninstall) { $null } else { [pscustomobject]@{ command = [pscustomobject]@{ path = $CliBin; args = @("mcp", "-C", $RepoFull) } } }

$Actions = @()

if ($Selected -contains "claude") {
    $existingClaude = $ClaudePaths | Where-Object { (Test-Path $_) -or (Test-Path (Split-Path -Parent $_)) }
    $targetsClaude = if ($existingClaude) { $existingClaude } else { @($ClaudePaths[0]) }
    foreach ($cp in $targetsClaude) {
        if (Update-McpJsonFile $cp "mcpServers" $ServerKey $StdEntry) {
            $Actions += [pscustomobject]@{ Label = "Claude Desktop (MCP)"; Path = $cp }
        }
    }
}

if ($Selected -contains "cursor") {
    $curWs = Join-Path $RepoFull ".cursor\mcp.json"
    if (Update-McpJsonFile $curWs "mcpServers" $ServerKey $StdEntry) {
        $Actions += [pscustomobject]@{ Label = "Cursor Workspace (MCP)"; Path = $curWs }
    }
    if ($GlobalCursor -or $Uninstall) {
        $curGl = Join-Path $HomePath ".cursor\mcp.json"
        if ($GlobalCursor -or (Test-Path $curGl)) {
            if (Update-McpJsonFile $curGl "mcpServers" $ServerKey $StdEntry) {
                $Actions += [pscustomobject]@{ Label = "Cursor Global (MCP)"; Path = $curGl }
            }
        }
    }
}

if ($Selected -contains "vscode") {
    $vsWs = Join-Path $RepoFull ".vscode\mcp.json"
    if (Update-McpJsonFile $vsWs "servers" $ServerKey $VsEntry) {
        $Actions += [pscustomobject]@{ Label = "VS Code Workspace (MCP)"; Path = $vsWs }
    }
}

if ($Selected -contains "windsurf") {
    if (Update-McpJsonFile $WindsurfPath "mcpServers" $ServerKey $StdEntry) {
        $Actions += [pscustomobject]@{ Label = "Windsurf Cascade (MCP)"; Path = $WindsurfPath }
    }
}

if ($Selected -contains "zed") {
    if (Update-McpJsonFile $ZedPath "context_servers" $ServerKey $ZedEntry $true) {
        $Actions += [pscustomobject]@{ Label = "Zed Editor (context_servers)"; Path = $ZedPath }
    }
}

if ($Selected -contains "codex") {
    $bMark = "# >>> agent-vault:$ServerKey >>>"
    $eMark = "# <<< agent-vault:$ServerKey <<<"
    $cliEsc = $CliBin.Replace('\', '\\')
    $repoEsc = $RepoFull.Replace('\', '\\')
    $tomlBody = if ($Uninstall) { "" } else { "[mcp_servers.$TomlKey]`ncommand = `"$cliEsc`"`nargs = [`"mcp`", `"-C`", `"$repoEsc`"]" }
    if (Upsert-DelimitedBlock $CodexPath $bMark $eMark $tomlBody) {
        $Actions += [pscustomobject]@{ Label = "OpenAI Codex (config.toml)"; Path = $CodexPath }
    }
}

if ($Selected -contains "ssh") {
    $bMark = "# >>> agent-vault:$SshAlias >>>"
    $eMark = "# <<< agent-vault:$SshAlias <<<"
    if ($Uninstall) {
        if (Upsert-DelimitedBlock $SshConfigPath $bMark $eMark "") {
            $Actions += [pscustomobject]@{ Label = "Zero-NIC Remote-SSH"; Path = $SshConfigPath }
        }
    } else {
        $sshKeyDir = Join-Path $HomePath ".config\agent-vault\ssh"
        $privKey = Join-Path $sshKeyDir "id_ed25519"
        if (-not $DryRun) {
            New-Item -ItemType Directory -Force -Path $sshKeyDir | Out-Null
            if (-not (Test-Path $privKey)) {
                $keygen = if (Test-Path "$env:WINDIR\System32\OpenSSH\ssh-keygen.exe") { "$env:WINDIR\System32\OpenSSH\ssh-keygen.exe" } else { "ssh-keygen" }
                & $keygen -q -t ed25519 -N "" -C "agent-vault-local" -f $privKey
                if ($env:USERNAME) {
                    & icacls $privKey /inheritance:r /grant:r "$($env:USERNAME):F" | Out-Null
                }
            }
        }
        $cliFwd = $CliBin.Replace('\', '/')
        $repoFwd = $RepoFull.Replace('\', '/')
        $keyFwd = $privKey.Replace('\', '/')
        $sshBody = @"
Host $SshAlias
  HostName localhost
  User root
  IdentityFile "$keyFwd"
  IdentitiesOnly yes
  StrictHostKeyChecking no
  UserKnownHostsFile NUL
  ProxyCommand "$cliFwd" ssh-stdio -C "$repoFwd"
"@
        if (Upsert-DelimitedBlock $SshConfigPath $bMark $eMark $sshBody) {
            $Actions += [pscustomobject]@{ Label = "Zero-NIC Remote-SSH"; Path = $SshConfigPath }
        }
    }
}

$sym = if ($Uninstall) { "-" } elseif ($DryRun) { "~" } else { "+" }
foreach ($act in $Actions) {
    Write-Host ("  [{0}] {1,-28} -> {2}" -f $sym, $act.Label, $act.Path)
}

if (-not $Uninstall) {
    Write-Host ""
    Write-Host "Next steps:"
    Write-Host "  * Cursor Remote-SSH : cursor --remote ssh-remote+$SshAlias /work"
    Write-Host "  * VS Code Remote-SSH: code --remote ssh-remote+$SshAlias /work"
    Write-Host "  * Restart Claude Desktop / Cursor / Windsurf if already open to reload MCP servers."
}
