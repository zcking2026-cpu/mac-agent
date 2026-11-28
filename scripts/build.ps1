#requires -Version 5.1
[CmdletBinding()]
param(
    [switch]$IncludeWindowsDaemon
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$distDir = Join-Path $repoRoot 'dist'
New-Item -ItemType Directory -Force -Path $distDir | Out-Null

$targets = @(
    @{ Name = 'mac-agent-mcp-windows-amd64.exe'; GOOS = 'windows'; GOARCH = 'amd64'; Pkg = './cmd/mac-agent-mcp' },
    @{ Name = 'mac-agentd-darwin-arm64';         GOOS = 'darwin';  GOARCH = 'arm64'; Pkg = './cmd/mac-agentd' },
    @{ Name = 'mac-agentd-darwin-amd64';         GOOS = 'darwin';  GOARCH = 'amd64'; Pkg = './cmd/mac-agentd' }
)

if ($IncludeWindowsDaemon) {
    $targets += @{ Name = 'mac-agentd-windows-amd64.exe'; GOOS = 'windows'; GOARCH = 'amd64'; Pkg = './cmd/mac-agentd' }
}

$prevGOOS = $env:GOOS
$prevGOARCH = $env:GOARCH
$prevCGO = $env:CGO_ENABLED

Push-Location $repoRoot
try {
    $env:CGO_ENABLED = '0'
    foreach ($t in $targets) {
        $outPath = Join-Path $distDir $t.Name
        $env:GOOS = $t.GOOS
        $env:GOARCH = $t.GOARCH
        Write-Host "Building $($t.Name) ($($t.GOOS)/$($t.GOARCH)) from $($t.Pkg)..."
        & go build -trimpath -ldflags '-s -w' -o $outPath $t.Pkg
        if ($LASTEXITCODE -ne 0) {
            throw "go build failed for $($t.Name) with exit code $LASTEXITCODE"
        }
        $item = Get-Item -LiteralPath $outPath
        Write-Host ("  -> {0} ({1:N0} bytes)" -f $outPath, $item.Length)
    }
}
finally {
    if ($null -eq $prevGOOS) { Remove-Item Env:GOOS -ErrorAction SilentlyContinue } else { $env:GOOS = $prevGOOS }
    if ($null -eq $prevGOARCH) { Remove-Item Env:GOARCH -ErrorAction SilentlyContinue } else { $env:GOARCH = $prevGOARCH }
    if ($null -eq $prevCGO) { Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue } else { $env:CGO_ENABLED = $prevCGO }
    Pop-Location
}
