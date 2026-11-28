# Mac Agent

`mac-agent` lets Antigravity on Windows build, test, package, and visually debug iOS (Xcode / Swift / CocoaPods / Simulator) and macOS (e.g., Tauri) projects using a Mac on your LAN—including while the Mac screen is locked.

## Architecture

- **`mac-agentd` (Mac)**: Lightweight Go daemon running as a logged-in `Aqua` `LaunchAgent` (`~/Library/LaunchAgents/com.macagent.daemon.plist`) with optional `caffeinate -s` keep-awake guard and login-shell `PATH` / UTF-8 locale hydration. Exposes a Bearer-token-authenticated HTTP(S) API on `0.0.0.0:7820`.
- **`mac-agent-mcp` (Windows)**: Local Stdio JSON-RPC 2.0 MCP server packaged as a native Antigravity plugin (`~/.gemini/config/plugins/mac-agent/`). Reads the local Windows workspace directly, runs two-phase origin-tracked incremental tar/gzip sync (no `rsync` required), streams logs, enforces Windows write containment, and returns iOS Simulator screenshots as native MCP images.

---

## Quick Start

### 1. Build Release Binaries on Windows

From the repository root on Windows (requires Go 1.27+; zero third-party Go dependencies):

```powershell
.\scripts\build.ps1
# If Windows PowerShell blocks local scripts (Restricted execution policy):
powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1
```

Outputs in `dist/`:
- `dist\mac-agent-mcp-windows-amd64.exe`
- `dist\mac-agentd-darwin-arm64` (Apple Silicon)
- `dist\mac-agentd-darwin-amd64` (Intel Mac)

### 2. Transfer & Install on Mac

Copy the matching `mac-agentd-darwin-*` binary and `scripts/install-mac.sh` to the Mac (for example via `scp`, AirDrop, or USB), then run:

```bash
chmod +x install-mac.sh
./install-mac.sh                # HTTP on 0.0.0.0:7820
# or enable self-signed TLS:
./install-mac.sh --tls
# or customize bind address:
./install-mac.sh --tls --listen 0.0.0.0:7820
```

`install-mac.sh` installs `~/.local/bin/mac-agentd`, initializes `~/.config/mac-agent/daemon.json` (`0600`) if absent, prints a ready-to-use `client.json` snippet (URL, 256-bit Bearer token, and `tls_fingerprint` if `--tls` was enabled), loads the `com.macagent.daemon` `LaunchAgent`, and runs `mac-agentd doctor`.

Useful Mac commands:
- `mac-agentd status` — check local daemon health, keep-awake state, and active jobs
- `mac-agentd doctor` — verify Xcode, `xcrun simctl`, `swift`, `cargo`, `node`, `pnpm`, `pod`, `pmset`, and `LaunchAgent`
- `mac-agentd uninstall-service` — unload and remove the `LaunchAgent` plist

### 3. Lock-Screen Power & Sleep Checklist (Mac)

macOS **screen lock** keeps the `Aqua` `LaunchAgent` and headless `xcrun simctl` working, whereas **system sleep** or **lid-close clamshell sleep** suspends networking and active builds:

- [ ] Connect the Mac to **AC power**.
- [ ] Disable system sleep on AC power (**System Settings → Energy / Battery**, or run `sudo pmset -c sleep 0`). Display sleep (`pmset -c displaysleep 10`) can stay enabled safely.
- [ ] Leave `keep_awake: true` in `~/.config/mac-agent/daemon.json` so `mac-agentd` runs `caffeinate -s -w <pid>`.
- [ ] For MacBooks, either keep the lid open (with the screen locked) or verify clamshell AC sleep settings (`pmset -g`).
- [ ] Ensure Xcode license and Simulator runtimes have been launched/accepted at least once (`sudo xcodebuild -license accept` if needed).

### 4. Install the Windows Antigravity Plugin

Run on Windows using the URL, token, and optional TLS fingerprint printed by `mac-agentd init`:

```powershell
.\scripts\install-windows.ps1 `
  -MacUrl "https://192.168.1.50:7820" `
  -Token "<64-hex-token>" `
  -TlsFingerprint "<sha256-fingerprint>"
# Or with ExecutionPolicy Bypass:
# powershell -ExecutionPolicy Bypass -File .\scripts\install-windows.ps1 -MacUrl "..." -Token "..."
```

Optional flags:
- `-AllowedOutputDirs @("$env:USERPROFILE\Downloads")` — permit `mac_artifacts` (`action="pull"`) and `mac_sim_screenshot` (`save_to`) to write outside the active project workspace into these directories.
- `-Force` — overwrite an existing `%USERPROFILE%\.config\mac-agent\client.json` (otherwise preserved).

The installer places `mac-agent-mcp.exe` at `%USERPROFILE%\.local\bin\mac-agent-mcp.exe`, installs the plugin into `%USERPROFILE%\.gemini\config\plugins\mac-agent\` (without modifying `%USERPROFILE%\.gemini\config\config.json`), and runs `mac-agent-mcp.exe check` to verify auth, TLS pinning, and Mac toolchains. Manage/toggle the plugin from Antigravity's Customizations UI.

---

## `.macagentignore` & Sync Behavior

Sync applies rules in ascending priority:
1. **Built-in excludes**: `.git/` (unless `include_git: true`), `node_modules/`, `target/`, `Pods/`, `DerivedData/`, `.build/`, `build/`, `dist/`, `.next/`, `.nuxt/`, `.svelte-kit/`, `.turbo/`, `.venv/`, `__pycache__/`, `.gradle/`, `.DS_Store`, `Thumbs.db`.
2. **`.gitignore`** (root and nested `.gitignore` files).
3. **`.macagentignore`** at workspace root (supports `!pattern` force-includes overriding `.gitignore` and built-in excludes).
4. **Per-call overrides**: `extra_excludes` and `extra_includes` on `mac_sync` / `mac_exec`.

Example `.macagentignore`:

```gitignore
# Force-include gitignored local secrets/config needed for Mac builds
!.env
!ios/Runner/GoogleService-Info.plist

# Force-include a file inside a normally excluded directory (must be anchored)
!build/signing.xcconfig

# Exclude bulky Windows-only assets from Mac sync
assets/raw-psd/
*.iso
```

Because deletions are **origin-tracked** (`delete_stale: true`), Mac-generated files that were never uploaded from Windows—such as `Podfile.lock`, `Cargo.lock`, `*.xcworkspace`, `DerivedData/`, `Pods/`, `target/`, and `node_modules/`—are preserved across `auto_sync` builds.

---

## Security & Path Containment

- **Authentication**: Every `/v1/*` endpoint requires `Authorization: Bearer <256-bit-token>` checked via constant-time comparison (`crypto/subtle`). Config files are written with mode `0600`.
- **Optional TLS Pinning**: `mac-agentd init --tls` generates an ECDSA P-256 certificate with LAN/hostname SANs; `mac-agent-mcp` verifies the exact leaf SHA-256 `tls_fingerprint` in constant time.
- **Mac Containment**: All sync paths, `mac_exec` `subdir`s, `mac_artifacts` pulls, and `mac_sim_run` `app_path`s are strictly confined to `~/mac-agent-workspaces/<workspace_id>` with deepest-existing-ancestor symlink checks.
- **Windows Containment**: `mac_artifacts(action="pull")` and `mac_sim_screenshot(save_to=...)` require explicit `workspace_path`, refuse writes outside `workspace_path` + `allowed_output_dirs`, write atomically, and leave `overwrite` as `false` by default.
- **Fail-Fast Locking**: Overlapping exclusive `mac_exec` or `mac_sync` calls fail immediately with `409 Conflict` (`workspace_busy`) and blocking job metadata rather than silently queueing stale builds.

---

## Phase 2 Roadmap

V1 reserves seams for physical iPhone/iPad workflows without re-architecting the daemon or MCP bridge:
- **Physical Device Debugging (`/v1/devices/*`, `DeviceDriver`)**: `xcrun devicectl` device discovery, app install, and console log streaming plugged directly into V1's job/log engine (`mac_job_logs` / `mac_job_cancel`).
- **Lock-Screen Signing (`/v1/signing/*`)**: Dedicated isolated build keychain (`mac-agent-build.keychain-db`) for unattended signing without interactive desktop prompts or modifying the login keychain.

In V1, `/v1/devices/*` and `/v1/signing/*` return HTTP `501` (`not_implemented`).
