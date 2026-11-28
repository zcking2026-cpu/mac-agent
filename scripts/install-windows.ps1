#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$MacUrl,
    [string]$Token,
    [switch]$NoAuth,
    [string]$TlsFingerprint,
    [string[]]$AllowedOutputDirs,
    [string]$BinaryPath,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'

$hasUrl = -not [string]::IsNullOrWhiteSpace($MacUrl)
$hasToken = -not [string]::IsNullOrWhiteSpace($Token)
if ($NoAuth -and $hasToken) {
    throw 'Cannot pass both -Token and -NoAuth.'
}
if ($NoAuth -and (-not $hasUrl)) {
    throw '-MacUrl is required when -NoAuth is specified.'
}
if ($hasToken -and (-not $hasUrl)) {
    throw '-MacUrl is required when -Token is specified.'
}
if ($hasUrl -and (-not $hasToken) -and (-not $NoAuth)) {
    throw 'Provide -Token (or pass -NoAuth to disable authentication) together with -MacUrl when configuring client.json.'
}

$repoRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($BinaryPath)) {
    $BinaryPath = Join-Path $repoRoot 'dist\mac-agent-mcp-windows-amd64.exe'
}
if (-not (Test-Path -LiteralPath $BinaryPath -PathType Leaf)) {
    throw "mac-agent-mcp binary not found at '$BinaryPath'. Run .\scripts\build.ps1 first or pass -BinaryPath."
}

$pluginSrc = Join-Path $repoRoot 'plugin\mac-agent'
if (-not (Test-Path -LiteralPath (Join-Path $pluginSrc 'plugin.json') -PathType Leaf)) {
    throw "Antigravity plugin source not found at '$pluginSrc'."
}

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

# 1. Install mac-agent-mcp.exe to %USERPROFILE%\.local\bin\mac-agent-mcp.exe
# Use NTFS rename-aside so a running binary held open by an IDE does not hit ERROR_SHARING_VIOLATION.
$binDir = Join-Path $env:USERPROFILE '.local\bin'
New-Item -ItemType Directory -Force -Path $binDir | Out-Null
$targetBin = Join-Path $binDir 'mac-agent-mcp.exe'

$srcResolved = (Resolve-Path -LiteralPath $BinaryPath).Path
$dstResolved = $targetBin
if (Test-Path -LiteralPath $targetBin) {
    $dstResolved = (Resolve-Path -LiteralPath $targetBin).Path
}
if (-not [string]::Equals($srcResolved, $dstResolved, [System.StringComparison]::OrdinalIgnoreCase)) {
    $oldBin = "$targetBin.old"
    $movedAsidePath = $null
    Remove-Item -LiteralPath $oldBin -Force -ErrorAction SilentlyContinue

    if (Test-Path -LiteralPath $targetBin -PathType Leaf) {
        try {
            Move-Item -LiteralPath $targetBin -Destination $oldBin -Force -ErrorAction Stop
            $movedAsidePath = $oldBin
        }
        catch {
            $fallbackOldBin = "$targetBin.old.$([DateTime]::UtcNow.Ticks)"
            Move-Item -LiteralPath $targetBin -Destination $fallbackOldBin -Force -ErrorAction Stop
            $movedAsidePath = $fallbackOldBin
        }
    }

    Copy-Item -LiteralPath $srcResolved -Destination $targetBin -Force
    Remove-Item -LiteralPath $oldBin -Force -ErrorAction SilentlyContinue
    if ($movedAsidePath -and ($movedAsidePath -ne $oldBin)) {
        Remove-Item -LiteralPath $movedAsidePath -Force -ErrorAction SilentlyContinue
    }
}
Write-Host "Installed binary: $targetBin"

# 2. Write %USERPROFILE%\.config\mac-agent\client.json (if -MacUrl and -Token/-NoAuth supplied)
$configDir = Join-Path $env:USERPROFILE '.config\mac-agent'
$clientConfigPath = Join-Path $configDir 'client.json'

if ($hasUrl -and ($hasToken -or $NoAuth)) {
    if ((Test-Path -LiteralPath $clientConfigPath) -and (-not $Force)) {
        Write-Host "Preserving existing client config at $clientConfigPath (pass -Force to overwrite)."
    }
    else {
        New-Item -ItemType Directory -Force -Path $configDir | Out-Null
        $cfg = [ordered]@{
            url = $MacUrl.Trim()
        }
        if ($NoAuth) {
            $cfg['no_auth'] = $true
            Write-Warning 'Configured client.json with no_auth=true (no Bearer token). Only use on a trusted LAN or loopback tunnel.'
        }
        else {
            $cfg['token'] = $Token.Trim()
        }
        if (-not [string]::IsNullOrWhiteSpace($TlsFingerprint)) {
            $cfg['tls_fingerprint'] = $TlsFingerprint.Trim()
        }
        if ($AllowedOutputDirs -and $AllowedOutputDirs.Count -gt 0) {
            $cleanDirs = @($AllowedOutputDirs | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() })
            if ($cleanDirs.Count -gt 0) {
                $cfg['allowed_output_dirs'] = [string[]]$cleanDirs
            }
        }
        $json = ($cfg | ConvertTo-Json -Depth 4) + "`n"
        [System.IO.File]::WriteAllText($clientConfigPath, $json, $utf8NoBom)
        Write-Host "Wrote client config: $clientConfigPath"
    }
}
elseif (Test-Path -LiteralPath $clientConfigPath) {
    Write-Host "Preserving existing client config at $clientConfigPath."
}
else {
    Write-Warning 'No client.json written because -MacUrl and -Token (or -NoAuth) were not provided.'
    Write-Host "Create $clientConfigPath or re-run with -MacUrl and -Token (or -NoAuth) before running checks."
}

# 3. Install Antigravity plugin bundle to %USERPROFILE%\.gemini\config\plugins\mac-agent\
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
Write-Host "Installed Antigravity plugin: $pluginDest"

# 4. Run connectivity/auth/toolchain check when client.json is present
if (Test-Path -LiteralPath $clientConfigPath -PathType Leaf) {
    Write-Host "Running connectivity check: $targetBin check"
    & $targetBin check --config $clientConfigPath
    if ($LASTEXITCODE -ne 0) {
        throw "mac-agent-mcp check failed with exit code $LASTEXITCODE"
    }
}
else {
    Write-Host "Skipping check (client.json not configured yet). After configuring, run:"
    Write-Host "  `"$targetBin`" check"
}
