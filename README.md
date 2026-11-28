# Mac Agent (v0.2.0)

`mac-agent` connects AI coding agents on Windows (Antigravity, Claude Code, Cursor, Codex, or any Stdio MCP client) to a Mac on your LAN to build, test, package, and visually debug iOS (Xcode / Swift / CocoaPods / Simulator), macOS / Tauri desktop apps, and physical Apple devices.

## Architecture

- **`mac-agentd` (Mac, `v0.2.0`)**: Zero-dependency Go daemon running in the logged-in user's `Aqua` `LaunchAgent` (`~/Library/LaunchAgents/com.macagent.daemon.plist`) with optional `caffeinate -s` keep-awake guard and login-shell `PATH` / UTF-8 locale hydration. Exposes a Bearer-token-authenticated HTTP(S) API on `0.0.0.0:7820`, compiles and caches an embedded Swift GUI helper (`gui_helper.swift`) on demand under `~/.local/state/mac-agent/bin/`, and coordinates builds, Simulators, recordings, physical devices, and isolated signing.
- **`mac-agent-mcp` (Windows, `v0.2.0`)**: Zero-dependency Go Stdio JSON-RPC 2.0 MCP server packaged as an Antigravity plugin (`~/.gemini/config/plugins/mac-agent/`) and configurable for any MCP client via `mac-agent-mcp print-config`. Exposes **21 MCP tools**, performs two-phase origin-tracked incremental tar/gzip workspace sync, streams logs, enforces Windows write containment, and returns screenshots and video keyframes as native MCP `image` blocks.

---

## MCP Tools Overview (21 Tools)

### Core Build, Sync & Environment (8)
| Tool | Purpose |
| :--- | :--- |
| `mac_status` | Quick check of daemon health, OS/arch, basic toolchains, disk free space, anti-sleep state, and active jobs. |
| `mac_env_doctor` | Deep audit of Mac toolchains (`xcode`, `simctl`, `swift`, `cargo`, `rustup_targets`, `node`, `pnpm`, `pod`, `axe`, `ffmpeg`, `pymobiledevice3`), Simulator runtimes, physical devices, signing status, screen lock, TCC permissions, and auto-install specs. |
| `mac_env_install` | Autonomously install missing dependencies via allowlisted managers (`brew`, `rustup`, `xcode`, `pipx`, `simctl`) as an async job and auto-refresh daemon `PATH` on success. |
| `mac_host_exec` | Run policy-controlled, non-sudo, audit-logged host diagnostics (`command` or `argv`) outside a workspace (defaults `cwd` to `$HOME`). |
| `mac_sync` | Incrementally sync a Windows `workspace_path` to the Mac while preserving Mac-generated caches and lockfiles. |
| `mac_exec` | Auto-sync and run a workspace command (`command` or `argv`, optional `subdir`, `exclusive`, `wait_ms`, `timeout_sec`). |
| `mac_job_logs` | Poll job status and stream incremental logs by byte `offset` or `tail_lines`. |
| `mac_job_cancel` | Terminate a running remote job and its process group. |

### Artifacts, iOS Simulator & Video Recording (9)
| Tool | Purpose |
| :--- | :--- |
| `mac_artifacts` | `list` remote build files by glob or `pull` a file/bundle (`.dmg`, `.app`, `.ipa`, `.xcresult`, lockfile) to a guarded Windows path. |
| `mac_sim_list` | List available Apple Simulators with UDID, device name, runtime, and state. |
| `mac_sim_run` | Headlessly boot a Simulator (auto-selecting an iPhone if `udid` omitted), install `.app`, and launch `bundle_id`. |
| `mac_sim_control` | Explicitly `boot`, `shutdown`, or `terminate` an app on an iOS Simulator. |
| `mac_sim_ui` | Interactive UI automation via AXe (`describe_ui`, `tap` by `id`/`label`/`value`/`x`+`y`, `swipe`, `type`, `button`). |
| `mac_sim_debug` | Native `xcrun simctl` debug actions (`openurl`, `push`, `privacy`, `appearance`, `pbcopy`, `location`). |
| `mac_sim_screenshot` | Capture Simulator PNG as an inline MCP `image` block (optionally saving to a guarded Windows path). |
| `mac_sim_logs` | Fetch Simulator unified console logs (`--last`) and `DiagnosticReports` crash summaries. |
| `mac_sim_record` | Record Simulator MP4 video headlessly (`start`, `stop`, `status`, `frames` returning `1..8` PNG keyframes, `pull` MP4 to Windows). |

### Mac Desktop GUI, Physical Devices & Signing (4)
| Tool | Purpose |
| :--- | :--- |
| `mac_desktop_capture` | For unlocked Mac displays (e.g., Tauri/macOS apps): `windows`, `screenshot` (window or display as MCP `image`), and video recording (`record_start`, `record_stop`, `record_status`, `record_frames`, `record_pull`). |
| `mac_desktop_control` | Inspect Accessibility UI trees (`ui_tree`), manage app lifecycle (`launch`, `activate`, `quit`), and send CGEvent input (`click`, `double_click`, `right_click`, `move`, `drag`, `scroll`, `type`, `hotkey`). |
| `mac_device` | Physical iPhone/iPad debugging via `xcrun devicectl` (`list`, `install`, `launch` with `console=true` job streaming, `terminate`, `copy_from`) and optional `pymobiledevice3` `screenshot`. |
| `mac_signing` | Inspect signing identities/profiles (`status`) and manage the isolated build keychain (`create_keychain`, `unlock_keychain`, `lock_keychain`). Never touches `login.keychain-db` or accepts passwords over MCP. |

---

## Quick Start

### 1. Build Release Binaries on Windows

From the repository root on Windows (requires Go 1.27+; zero third-party Go dependencies):

```powershell
.\scripts\build.ps1
# If PowerShell blocks local scripts (Restricted execution policy):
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
./install-mac.sh                # HTTP on 0.0.0.0:7820 with Bearer token auth (default)
# Enable self-signed TLS (recommended):
./install-mac.sh --tls
# Optional: disable TLS & Bearer token auth (WARNING: trusted private LAN or 127.0.0.1 SSH tunnel only):
./install-mac.sh --no-auth
# Optional custom listen address, TLS SANs, or codesign identity (recommended for TCC stability):
./install-mac.sh --tls --listen 0.0.0.0:7820 --sign-identity "Apple Development: Your Name (TEAMID)"
```

`install-mac.sh` installs `~/.local/bin/mac-agentd`, optionally codesigns it (`--sign-identity`), initializes `~/.config/mac-agent/daemon.json` (`0600`) if absent, prints a ready-to-use `client.json` snippet (URL, 256-bit Bearer token, and `tls_fingerprint` if `--tls` was enabled), loads the `com.macagent.daemon` `LaunchAgent`, and runs `mac-agentd doctor`.

Useful Mac commands:
- `mac-agentd status` — check local daemon health, keep-awake state, and active jobs
- `mac-agentd doctor` — verify Xcode, `xcrun simctl`, `swift`, `cargo`, `node`, `pnpm`, `pod`, `pmset`, and `LaunchAgent`
- `mac-agentd signing import-cert --p12 <file.p12> [--profile <file.mobileprovision>]` — import a signing certificate & provisioning profile into the isolated build keychain
- `mac-agentd install-service` / `mac-agentd uninstall-service` — install or remove the `Aqua` `LaunchAgent` plist

### 3. Lock-Screen Power & Sleep Checklist (Mac)

macOS **screen lock** keeps the `Aqua` `LaunchAgent`, headless `xcrun simctl` / `axe` UI & video recording, `mac_device`, and `mac_signing` working, whereas **system sleep** or **lid-close clamshell sleep** suspends networking and active builds:

- [ ] Connect the Mac to **AC power**.
- [ ] Disable system sleep on AC power (**System Settings → Energy / Battery**, or run `sudo pmset -c sleep 0`). Display sleep (`pmset -c displaysleep 10`) can stay enabled safely.
- [ ] Leave `keep_awake: true` in `~/.config/mac-agent/daemon.json` so `mac-agentd` runs `caffeinate -s -w <pid>`.
- [ ] For MacBooks, keep the lid open (with the screen locked) or verify clamshell AC sleep settings (`pmset -g`).
- [ ] Accept the Xcode license and install initial Simulator runtimes (`sudo xcodebuild -license accept` if prompted; missing iOS runtimes can also be downloaded via `mac_env_install`).

> **Note on Desktop GUI (`mac_desktop_capture` / `mac_desktop_control`):** macOS blocks WindowServer capture and CGEvent injection while the screen is locked (`409 screen_locked`). Unlock the Mac display when interactively debugging macOS/Tauri desktop windows.

### 4. One-Time macOS TCC Permissions Setup (Desktop GUI Only)

Headless iOS builds, `mac_sim_*`, `mac_device`, and `mac_signing` do **not** require desktop TCC grants. To capture or drive macOS/Tauri desktop windows with `mac_desktop_capture` and `mac_desktop_control`, grant one-time permissions on the Mac to `~/.local/bin/mac-agentd` (the responsible binary running in your `Aqua` `LaunchAgent`):

1. **Accessibility** (for `ui_tree`, `click`, `drag`, `scroll`, `type`, `hotkey`):
   - Open **System Settings → Privacy & Security → Accessibility** (or run `open 'x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility'`), click **+**, press `Cmd+Shift+G`, select `~/.local/bin/mac-agentd`, and enable it.
2. **Screen Recording** (for `screenshot` and `record_start`):
   - Open **System Settings → Privacy & Security → Screen Recording** (or run `open 'x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture'`), add `~/.local/bin/mac-agentd`, and enable it.
3. **Preserve grants across upgrades (`--sign-identity`)**:
   - Unsigned binaries can lose macOS TCC trust when replaced. Pass `--sign-identity "<name>"` (an Apple Development cert or a local Code Signing cert created in Keychain Access) to `./install-mac.sh` whenever installing or upgrading `mac-agentd` so the designated requirement stays stable.
   - Verify permissions remotely anytime with `mac_env_doctor`.

### 5. Isolated Build Keychain Setup (Physical Device Signing)

For physical iPhone/iPad builds (`xcodebuild` + `mac_device`), `mac-agentd` uses a dedicated keychain at `~/.local/state/mac-agent/keychains/mac-agent-build.keychain-db` with a Mac-local passphrase stored at `~/.config/mac-agent/signing.key` (`0600`). It **never** touches `login.keychain-db` and **never** accepts passwords over MCP.

Run once directly on the Mac to import your `.p12` certificate (and optional `.mobileprovision`):

```bash
mac-agentd signing import-cert --p12 ~/certs/dev.p12 --profile ~/certs/dev.mobileprovision
```

You will be prompted on stdin for the `.p12` password (or set `P12_PASSWORD` in the Mac terminal); `mac-agentd` creates/unlocks the build keychain, imports the certificate with `-T /usr/bin/codesign -T /usr/bin/security`, sets the key partition list (`apple-tool:,apple:,codesign:`), installs the provisioning profile, and redacts all secrets from errors and audit logs. From Windows, agents can then inspect status and unlock/lock the build keychain with `mac_signing`.

### 6. Install on Windows & Configure Any MCP Client

#### Option A: Antigravity Plugin (Automated Installer)

Run on Windows using the URL, token, and optional TLS fingerprint printed by `mac-agentd init`:

```powershell
.\scripts\install-windows.ps1 `
  -MacUrl "https://192.168.1.50:7820" `
  -Token "<64-hex-token>" `
  -TlsFingerprint "<sha256-fingerprint>"
# No-TLS + No-Token mode (matching `./install-mac.sh --no-auth` on a trusted LAN / loopback tunnel):
# .\scripts\install-windows.ps1 -MacUrl "http://192.168.1.50:7820" -NoAuth
# Or with ExecutionPolicy Bypass:
# powershell -ExecutionPolicy Bypass -File .\scripts\install-windows.ps1 -MacUrl "..." -Token "..."
```

Optional flags:
- `-NoAuth` — configure `client.json` with `"no_auth": true` (no Bearer token; requires `mac-agentd` started with `--no-auth` / `"allow_no_auth": true`).
- `-AllowedOutputDirs @("$env:USERPROFILE\Downloads")` — permit `mac_artifacts`, `mac_sim_screenshot`, `mac_sim_record(action="pull")`, `mac_desktop_capture`, and `mac_device(action="screenshot")` to write outside the active project workspace into these directories.
- `-Force` — overwrite an existing `%USERPROFILE%\.config\mac-agent\client.json` (otherwise preserved).

This installs `%USERPROFILE%\.local\bin\mac-agent-mcp.exe`, installs the plugin into `%USERPROFILE%\.gemini\config\plugins\mac-agent\`, and runs `mac-agent-mcp.exe check`.

#### Option B: Print Config for Antigravity, Claude Code, Cursor, Codex, or Generic MCP

Ensure `%USERPROFILE%\.config\mac-agent\client.json` is configured (or set `MAC_AGENT_URL` / `MAC_AGENT_TOKEN` / `MAC_AGENT_NO_AUTH` / `MAC_AGENT_TLS_FINGERPRINT`), verify connectivity with `mac-agent-mcp.exe check`, and print a ready-to-paste client configuration:

```powershell
# Antigravity (~/.gemini/antigravity/mcp_config.json or plugin mcp_config.json):
.\dist\mac-agent-mcp-windows-amd64.exe print-config --client antigravity

# Claude Code / Claude Desktop (.mcp.json or claude_desktop_config.json):
.\dist\mac-agent-mcp-windows-amd64.exe print-config --client claude

# Cursor (.cursor/mcp.json):
.\dist\mac-agent-mcp-windows-amd64.exe print-config --client cursor

# OpenAI Codex (~/.codex/config.toml — outputs TOML [mcp_servers.mac-agent]):
.\dist\mac-agent-mcp-windows-amd64.exe print-config --client codex

# Generic MCP JSON (override binary path with --bin if desired):
.\dist\mac-agent-mcp-windows-amd64.exe print-config --client generic --bin "$env:USERPROFILE\.local\bin\mac-agent-mcp.exe"
```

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

## Security, Policy Controls & Path Containment

- **Authentication**: By default (fail-closed), every `/v1/*` endpoint requires `Authorization: Bearer <256-bit-token>` checked via constant-time comparison (`crypto/subtle`). Config files are written with mode `0600`.
- **Optional No-Auth Mode**: For isolated trusted LANs or loopback SSH tunnels (`--listen 127.0.0.1:7820`), Bearer auth can be explicitly opted out on the Mac (`./install-mac.sh --no-auth`, `mac-agentd init --no-auth`, `mac-agentd serve --no-auth`, or `"allow_no_auth": true` in `daemon.json`) and Windows (`-NoAuth` in `install-windows.ps1`, `"no_auth": true` in `client.json`, `MAC_AGENT_NO_AUTH=1`, or `--no-auth` on `mac-agent-mcp`). Because `mac-agentd` can execute commands and control GUI apps, avoid binding `0.0.0.0` with `--no-auth` on shared or untrusted networks.
- **Optional TLS Pinning**: `mac-agentd init --tls` generates an ECDSA P-256 certificate with LAN/hostname SANs; `mac-agent-mcp` verifies the exact leaf SHA-256 `tls_fingerprint` in constant time.
- **No Sudo / Policy Controls (`daemon.json`)**:
  - `block_sudo` (default `true`): blocks `sudo`, `su`, `doas`, and `with administrator privileges` across `mac_exec` and `mac_host_exec` with HTTP `403 sudo_blocked`.
  - `allow_host_exec` (default `true`) and `allow_env_install` (default `true`): toggle `mac_host_exec` and `mac_env_install` (only allowlisted `brew`, `rustup`, `xcode`, `pipx`, `simctl` actions are accepted by `mac_env_install`, invoked without a shell).
  - `max_recording_sec` (default `120`, max `600`), `recording_retention_count` (default `20`), `recording_retention_days` (default `7`): bound MP4 video recording duration and disk retention.
- **Mac Containment**: All sync paths, `mac_exec` `subdir`s, `mac_artifacts` pulls, `mac_sim_run` `app_path`s, and `mac_device` `install`/`copy_from` workspace paths are strictly confined to `~/mac-agent-workspaces/<workspace_id>` with deepest-existing-ancestor symlink checks.
- **Windows Containment**: `mac_artifacts(action="pull")`, `mac_sim_screenshot(save_to=...)`, `mac_sim_record(action="pull")`, `mac_desktop_capture(action="screenshot"|"record_pull")`, and `mac_device(action="screenshot")` require explicit `workspace_path` when writing locally, refuse writes outside `workspace_path` + `allowed_output_dirs`, write atomically, and leave `overwrite` as `false` by default.
- **Fail-Fast Conflict Locking**: Overlapping exclusive `mac_exec`, `mac_sync`, or `mac_env_install` calls fail immediately with `409 workspace_busy`; overlapping recordings on the same target fail with `409 recording_busy`.
