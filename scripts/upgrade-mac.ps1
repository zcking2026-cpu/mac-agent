#requires -Version 5.1
[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [switch]$Force,
    [string]$SignIdentity,
    [string]$Config,
    [switch]$NoAuth,
    [int]$WaitSec = 25,
    [switch]$SkipWindowsInstall
)

$ErrorActionPreference = 'Stop'

function Install-BinaryWithRenameAside {
    param(
        [Parameter(Mandatory = $true)][string]$SourcePath,
        [Parameter(Mandatory = $true)][string]$TargetPath
    )

    $targetDir = Split-Path -Parent $TargetPath
    New-Item -ItemType Directory -Force -Path $targetDir | Out-Null

    $srcResolved = (Resolve-Path -LiteralPath $SourcePath).Path
    $dstResolved = $TargetPath
    if (Test-Path -LiteralPath $TargetPath) {
        $dstResolved = (Resolve-Path -LiteralPath $TargetPath).Path
    }
    if ([string]::Equals($srcResolved, $dstResolved, [System.StringComparison]::OrdinalIgnoreCase)) {
        return
    }

    $oldBin = "$TargetPath.old"
    $movedAsidePath = $null
    Remove-Item -LiteralPath $oldBin -Force -ErrorAction SilentlyContinue

    if (Test-Path -LiteralPath $TargetPath -PathType Leaf) {
        try {
            Move-Item -LiteralPath $TargetPath -Destination $oldBin -Force -ErrorAction Stop
            $movedAsidePath = $oldBin
        }
        catch {
            $fallbackOldBin = "$TargetPath.old.$([DateTime]::UtcNow.Ticks)"
            Move-Item -LiteralPath $TargetPath -Destination $fallbackOldBin -Force -ErrorAction Stop
            $movedAsidePath = $fallbackOldBin
        }
    }

    Copy-Item -LiteralPath $srcResolved -Destination $TargetPath -Force
    Remove-Item -LiteralPath $oldBin -Force -ErrorAction SilentlyContinue
    if ($movedAsidePath -and ($movedAsidePath -ne $oldBin)) {
        Remove-Item -LiteralPath $movedAsidePath -Force -ErrorAction SilentlyContinue
    }
}

$repoRoot = Split-Path -Parent $PSScriptRoot

if (-not $SkipBuild) {
    $buildScript = Join-Path $PSScriptRoot 'build.ps1'
    & $buildScript
    if ($LASTEXITCODE -ne 0) {
        throw "build.ps1 failed with exit code $LASTEXITCODE"
    }
}

$distMcpBin = Join-Path $repoRoot 'dist\mac-agent-mcp-windows-amd64.exe'
if (-not (Test-Path -LiteralPath $distMcpBin -PathType Leaf)) {
    throw "mac-agent-mcp binary not found at '$distMcpBin'. Run .\scripts\build.ps1 first or omit -SkipBuild."
}

if (-not $SkipWindowsInstall) {
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $targetBin = Join-Path $env:USERPROFILE '.local\bin\mac-agent-mcp.exe'
    Install-BinaryWithRenameAside -SourcePath $distMcpBin -TargetPath $targetBin
    Write-Host "Installed Windows binary: $targetBin"

    $pluginSrc = Join-Path $repoRoot 'plugin\mac-agent'
    if (-not (Test-Path -LiteralPath (Join-Path $pluginSrc 'plugin.json') -PathType Leaf)) {
        throw "Antigravity plugin source not found at '$pluginSrc'."
    }

    # Never read or modify ~/.gemini/config/config.json; Antigravity auto-discovers plugins here.
    # Copy files in-place without deleting $pluginDest itself because a running mac-agent-mcp.exe
    # spawned by Antigravity holds the directory handle open as its CWD on Windows.
    $pluginsRoot = Join-Path $env:USERPROFILE '.gemini\config\plugins'
    New-Item -ItemType Directory -Force -Path $pluginsRoot | Out-Null
    $pluginDest = Join-Path $pluginsRoot 'mac-agent'
    New-Item -ItemType Directory -Force -Path $pluginDest | Out-Null
    Get-ChildItem -LiteralPath $pluginSrc -Force | ForEach-Object {
        Copy-Item -LiteralPath $_.FullName -Destination $pluginDest -Recurse -Force
    }

    $mcpConfigPath = Join-Path $pluginDest 'mcp_config.json'
    $mcpTemplate = [System.IO.File]::ReadAllText($mcpConfigPath, $utf8NoBom)
    $quotedBin = ConvertTo-Json -InputObject $targetBin
    $escapedBin = $quotedBin.Substring(1, $quotedBin.Length - 2)
    $renderedMcp = $mcpTemplate.Replace('__MAC_AGENT_MCP_BIN__', $escapedBin)
    $null = $renderedMcp | ConvertFrom-Json
    [System.IO.File]::WriteAllText($mcpConfigPath, $renderedMcp, $utf8NoBom)
    Write-Host "Updated Antigravity plugin: $pluginDest"
}

$upgradeArgs = @()
if (-not [string]::IsNullOrWhiteSpace($Config)) {
    $upgradeArgs += @('--config', $Config.Trim())
}
if ($NoAuth) {
    $upgradeArgs += '--no-auth'
}
if ($Force) {
    $upgradeArgs += '--force'
}
if (-not [string]::IsNullOrWhiteSpace($SignIdentity)) {
    $upgradeArgs += @('--sign-identity', $SignIdentity.Trim())
}
$upgradeArgs += @('--wait-sec', "$WaitSec")

Write-Host "Upgrading remote mac-agentd via $distMcpBin..."
& $distMcpBin upgrade-mac @upgradeArgs
if ($LASTEXITCODE -ne 0) {
    throw "mac-agent-mcp upgrade-mac failed with exit code $LASTEXITCODE"
}
