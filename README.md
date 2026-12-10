# Mac Agent (`mac-agent` v0.3.0)

English | [简体中文](README_ZH.md)

[![Go](https://img.shields.io/badge/Go-1.27%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![Zero Dependencies](https://img.shields.io/badge/Go%20Dependencies-Zero%20(stdlib%20only)-brightgreen)](go.mod)
[![MCP](https://img.shields.io/badge/MCP-22%20Tools%20(Stdio)-6E56CF)](#mcp-tools-overview-22-tools)
[![Platform](https://img.shields.io/badge/Bridge-Windows%20%E2%86%92%20macOS%20LAN-blue)](#architecture)

**`mac-agent`** is a zero-dependency Go MCP plugin and LAN daemon that connects AI coding agents on Windows (**Antigravity**, **Claude Code**, **Cursor**, **OpenAI Codex**, or any Stdio MCP client) to a Mac on your local network—enabling autonomous **iOS / Xcode / Swift / CocoaPods / Tauri / macOS builds**, **environment self-healing**, **interactive iOS Simulator & macOS desktop UI debugging**, **MP4 screen recording + keyframe extraction**, **physical iPhone/iPad deployment**, **multi-agent build queueing & TTL hardware leases**, and **one-command remote hot-upgrades**.

---

## Key Highlights

- **Zero Third-Party Go Dependencies (`CGO_ENABLED=0`)**: Single static binaries for Windows (`mac-agent-mcp.exe`) and macOS (`mac-agentd` for Apple Silicon `arm64` & Intel `amd64`).
- **22 End-to-End MCP Tools**: Covers environment auditing/healing, origin-tracked incremental workspace sync, remote builds, iOS Simulator UI automation (`AXe`) & `simctl`, unlocked macOS/Tauri desktop GUI inspection & `CGEvent` control, physical iPhone/iPad (`devicectl`), isolated signing keychains, and hardware leases.
- **Visual Feedback Built In**: Screenshots (`mac_sim_screenshot`, `mac_desktop_capture`, `mac_device`) and MP4 recording keyframes (`mac_sim_record`, `mac_desktop_capture`) return directly as native MCP `image` blocks.
- **Multi-Agent Safe**: Global FIFO build concurrency slots among eligible queued jobs (`max_concurrent_jobs`, `queue_policy`) plus sliding-TTL exclusive hardware leases (`mac_lease`) for `desktop`, auto-allocated/targeted `simulator`, and physical `device`, with best-effort lease release on clean MCP stdio exit (and TTL expiry fallback).
- **Verified Remote Hot-Restarts**: `scripts/upgrade-mac.ps1` / `mac-agent-mcp upgrade-mac` streams, SHA-256-verifies, optionally codesigns (`com.macagent.daemon`), smoke-tests, atomically swaps, drains HTTP (with a brief API interruption returning `503` for mutating requests), and `syscall.Exec`-restarts `mac-agentd` over LAN, while updating Windows `mac-agent-mcp.exe` via NTFS rename-aside.
- **Defense-in-Depth Security**: Fail-closed 256-bit Bearer token auth (plus optional self-signed ECDSA P-256 TLS pinning, or explicit opt-in `--no-auth` for isolated LANs/loopback SSH tunnels), daemon-wide `block_sudo`, strict Mac & Windows path containment, isolated build keychain (mutating operations never modify `login.keychain-db`), and token/shell-aware audit log secret redaction (`~/.local/state/mac-agent/audit.jsonl`).

---

## Architecture

```text
┌─────────────────────────────────────────────────────────────────────────┐
│ Windows AI Coding Agents (Antigravity / Claude Code / Cursor / Codex)   │
└───────────────────────────────────┬─────────────────────────────────────┘
                                    │ Stdio JSON-RPC 2.0 (22 MCP tools)
                                    ▼
                     [ mac-agent-mcp.exe (Windows) ]
                     • Incremental origin-tracked tar/gzip sync
                     • Guarded local artifact/screenshot writes
                     • Best-effort session lease release on clean exit
                                    │
                                    │ HTTP / TLS-pinned HTTPS (:7820)
                                    │ Authorization: Bearer <256-bit> (or --no-auth)
                                    ▼
                     [ mac-agentd (Mac Aqua LaunchAgent) ]
                     • FIFO build slots & TTL hardware leases
                     • Embedded Swift GUI helper (AX UI tree + CGEvent)
                     • Xcode / Swift / simctl / AXe / ffmpeg / devicectl
                     • Isolated build keychain & redacted audit.jsonl
                     • Verified syscall.Exec hot-restart self-update
```

- **`mac-agentd` (Mac, `v0.3.0`)**: Runs in the logged-in user's `Aqua` `LaunchAgent` (`~/Library/LaunchAgents/com.macagent.daemon.plist`) with optional `caffeinate -s` keep-awake guard and login-shell `PATH` / UTF-8 locale hydration. Compiles and caches the embedded Swift GUI helper (`gui_helper.swift`) on demand under `~/.local/state/mac-agent/bin/`.
- **`mac-agent-mcp` (Windows, `v0.3.0`)**: Packaged as an Antigravity plugin (`~/.gemini/config/plugins/mac-agent/`) and ready for any MCP client via `mac-agent-mcp print-config`.

---

## MCP Tools Overview (22 Tools)

### Core Build, Sync & Environment (8)
| Tool | Purpose |
| :--- | :--- |
| `mac_status` | Quick check of daemon health, OS/arch, toolchains, disk free space, anti-sleep state, concurrency queue, and active leases. |
| `mac_env_doctor` | Deep audit of Mac toolchains (`xcode`, `simctl`, `swift`, `cargo`, `rustup_targets`, `node`, `pnpm`, `pod`, `axe`, `ffmpeg`, `pymobiledevice3`), Simulator runtimes, physical devices, signing status, screen lock, TCC permissions, and auto-install specs. |
| `mac_env_install` | Autonomously install missing dependencies via allowlisted managers (`brew`, `rustup`, `xcode`, `pipx`, `simctl`) as an async job (`queue_policy` supported) and auto-refresh daemon `PATH` on success. |
| `mac_host_exec` | Run policy-controlled, non-sudo, audit-logged host diagnostics (`command` or `argv`) outside a workspace (defaults `cwd` to `$HOME`; bypasses build slots and never queues). |
| `mac_sync` | Incrementally sync a Windows `workspace_path` to the Mac while preserving Mac-generated caches and lockfiles. |
| `mac_exec` | Auto-sync and run a workspace command (`command` or `argv`, optional `subdir`, `exclusive`, `queue_policy`, `wait_ms`, `timeout_sec`). |
| `mac_job_logs` | Poll job status (`queued`, `running`, terminal states) and stream incremental logs by byte `offset` or `tail_lines`. |
| `mac_job_cancel` | Cancel a queued or terminate a running remote job and its process group. |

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

### Mac Desktop GUI, Physical Devices, Signing & Leases (5)
| Tool | Purpose |
| :--- | :--- |
| `mac_desktop_capture` | For unlocked Mac displays (e.g., Tauri/macOS apps): `windows`, `screenshot` (window or display as MCP `image`; stale window IDs return `404 window_not_found` with a refresh hint), and MP4 video recording (`record_start`, `record_stop`, `record_status`, `record_frames`, `record_pull`) supervised with graceful `SIGINT` finalization. |
| `mac_desktop_control` | Inspect Accessibility UI trees (`ui_tree`), manage app lifecycle (`launch`, `activate`, `quit`), and send `CGEvent` input (`click`, `double_click`, `right_click`, `move`, `drag`, `scroll`, `type`, `hotkey`). |
| `mac_device` | Physical iPhone/iPad debugging via `xcrun devicectl` (`list`, `install`, `launch` with `console=true` job streaming, `terminate`, `copy_from`) and optional `pymobiledevice3` `screenshot`. |
| `mac_signing` | Inspect signing identities/profiles visible through the user's keychain search list (`status`) and manage the isolated build keychain (`create_keychain`, `unlock_keychain`, `lock_keychain`). Mutating operations never modify `login.keychain-db` and never accept passwords over MCP. |
| `mac_lease` | Acquire, renew, release, or list exclusive TTL hardware leases (`desktop`, auto-allocated or targeted `simulator`, or physical `device`) for multi-agent coordination. |

---

## Quick Start

### 1. Clone & Build Release Binaries on Windows

Requires **Go 1.27+** (zero third-party Go dependencies):

```powershell
git clone https://github.com/zcking2026-cpu/mac-agent.git
cd mac-agent

.\scripts\build.ps1
# If PowerShell blocks local scripts (Restricted execution policy):
powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1
```

Outputs in `dist/`:
- `dist\mac-agent-mcp-windows-amd64.exe`
- `dist\mac-agentd-darwin-arm64` (Apple Silicon)
- `dist\mac-agentd-darwin-amd64` (Intel Mac)

### 2. Transfer & Install on Mac

Copy the matching `mac-agentd-darwin-*` binary and `scripts/install-mac.sh` to your Mac (via `scp`, AirDrop, or USB), then run **one** of the following first-run setup modes (mutually exclusive on initial setup; append `--sign-identity "<name>"` or `--extra-hosts "<hosts>"` to any chosen mode as needed):

```bash
chmod +x install-mac.sh

# Mode 1 (Default): HTTP on 0.0.0.0:7820 with Bearer token auth
./install-mac.sh

# Mode 2 (Recommended): HTTPS with self-signed TLS + Bearer token auth
./install-mac.sh --tls
# (Optional: combine with a signing identity to preserve macOS TCC grants across upgrades)
# ./install-mac.sh --tls --listen 0.0.0.0:7820 --sign-identity "Apple Development: Your Name (TEAMID)"

# Mode 3 (Isolated trusted LAN only): HTTP on 0.0.0.0:7820 with auth disabled
./install-mac.sh --no-auth

# Mode 4 (Loopback SSH tunnel): HTTP bound to localhost only with auth disabled
./install-mac.sh --no-auth --listen 127.0.0.1:7820
```

`install-mac.sh` installs `~/.local/bin/mac-agentd`, optionally codesigns it (`--sign-identity`), initializes `~/.config/mac-agent/daemon.json` (`0600`) **if absent** (applying `--listen`, `--tls`, `--no-auth`, `--extra-hosts`, and persisting `codesign_identity` via `mac-agentd init --codesign-identity`), prints a ready-to-use `client.json` snippet (URL, 256-bit Bearer token, and `tls_fingerprint` when `--tls` is enabled), loads the `com.macagent.daemon` `LaunchAgent`, and runs `mac-agentd doctor`.

> **Reconfiguring an existing install:** Re-running `install-mac.sh` preserves an existing `~/.config/mac-agent/daemon.json` and ignores `--listen` / `--tls` / `--no-auth` / `--extra-hosts` / `codesign_identity` persistence (though `--sign-identity` still codesigns the binary). To change settings later, either edit `~/.config/mac-agent/daemon.json` directly or regenerate it with `~/.local/bin/mac-agentd init --force ...` (note: `init --force` rotates the Bearer token, so update Windows `client.json` to match), then reload via `~/.local/bin/mac-agentd install-service`.

Useful Mac CLI commands:
- `mac-agentd version` — print binary version and OS/arch (`mac-agentd 0.3.0 (darwin/...)`)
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

> **Note on Desktop GUI (`mac_desktop_capture` / `mac_desktop_control`):** macOS blocks WindowServer capture and `CGEvent` injection while the screen is locked (`409 screen_locked`). Unlock the Mac display when interactively debugging macOS/Tauri desktop windows.

### 4. One-Time macOS TCC Permissions Setup (Desktop GUI Only)

Headless iOS builds, `mac_sim_*`, `mac_device`, and `mac_signing` do **not** require desktop TCC grants. To capture or drive macOS/Tauri desktop windows with `mac_desktop_capture` and `mac_desktop_control`, grant one-time permissions on the Mac to `~/.local/bin/mac-agentd` (the responsible binary running in your `Aqua` `LaunchAgent`):

1. **Accessibility** (for `ui_tree`, `click`, `drag`, `scroll`, `type`, `hotkey`):
   - Open **System Settings → Privacy & Security → Accessibility** (or run `open 'x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility'`), click **+**, press `Cmd+Shift+G`, select `~/.local/bin/mac-agentd`, and enable it.
2. **Screen Recording** (for `screenshot` and `record_start`):
   - Open **System Settings → Privacy & Security → Screen Recording** (or run `open 'x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture'`), add `~/.local/bin/mac-agentd`, and enable it.
3. **Preserve grants across hot-upgrades (`--sign-identity`)**:
   - Ad-hoc signed binaries change their CDHash on rebuild, causing macOS TCC to invalidate previous grants. Pass `--sign-identity "<name>"` (an `Apple Development` cert or local Code Signing cert in Keychain Access) to `./install-mac.sh` or `-SignIdentity "<name>"` to `.\scripts\upgrade-mac.ps1` (or set `codesign_identity` in `~/.config/mac-agent/daemon.json`) so the binary keeps a stable designated requirement (`com.macagent.daemon`).
   - Verify permissions remotely anytime with `mac_env_doctor`.

### 5. Isolated Build Keychain Setup (Physical Device Signing)

For physical iPhone/iPad builds (`xcodebuild` + `mac_device`), `mac-agentd` uses a dedicated keychain at `~/.local/state/mac-agent/keychains/mac-agent-build.keychain-db` with a Mac-local passphrase stored at `~/.config/mac-agent/signing.key` (`0600`). Mutating operations (`create_keychain`, `unlock_keychain`, `lock_keychain`, `signing import-cert`) never modify `login.keychain-db` and never accept passwords over MCP; `create_keychain` preserves existing keychain search-list entries while adding the isolated build keychain, and `mac_signing(action="status")` also reports codesigning identities visible through the user's existing search list.

Run once directly on the Mac to import your `.p12` certificate (and optional `.mobileprovision`):

```bash
mac-agentd signing import-cert --p12 ~/certs/dev.p12 --profile ~/certs/dev.mobileprovision
```

You will be prompted on stdin for the `.p12` password (or set `P12_PASSWORD` in the Mac terminal); `mac-agentd` creates/unlocks the build keychain, imports the certificate with `-T /usr/bin/codesign -T /usr/bin/security`, sets the key partition list (`apple-tool:,apple:,codesign:`), installs the provisioning profile, and redacts all secrets from errors and audit logs. From Windows, agents can inspect status and unlock/lock the build keychain with `mac_signing`.

### 6. Install on Windows & Configure Any MCP Client

#### Option A: Antigravity Plugin (Automated Installer)

Run the Windows installer command matching the Mac install mode you chose in Step 2 (using the URL, token, and optional TLS fingerprint printed by `mac-agentd init`):

```powershell
# Matches Mac Mode 1 (default HTTP + Bearer token):
.\scripts\install-windows.ps1 `
  -MacUrl "http://192.168.1.50:7820" `
  -Token "<64-hex-token>"

# Matches Mac Mode 2 (`./install-mac.sh --tls` HTTPS + Bearer token + TLS pin):
# .\scripts\install-windows.ps1 `
#   -MacUrl "https://192.168.1.50:7820" `
#   -Token "<64-hex-token>" `
#   -TlsFingerprint "<sha256-fingerprint>"

# Matches Mac Mode 3 (`./install-mac.sh --no-auth`, isolated trusted LAN):
# .\scripts\install-windows.ps1 -MacUrl "http://192.168.1.50:7820" -NoAuth

# Matches Mac Mode 4 (`./install-mac.sh --no-auth --listen 127.0.0.1:7820` over local SSH tunnel):
# .\scripts\install-windows.ps1 -MacUrl "http://127.0.0.1:7820" -NoAuth

# With PowerShell ExecutionPolicy Bypass:
# powershell -ExecutionPolicy Bypass -File .\scripts\install-windows.ps1 -MacUrl "..." -Token "..."
```

Optional flags:
- `-NoAuth` — configure `client.json` with `"no_auth": true` (no Bearer token; requires `mac-agentd` started with `--no-auth` / `"allow_no_auth": true`).
- `-AllowedOutputDirs @("$env:USERPROFILE\Downloads")` — permit `mac_artifacts`, `mac_sim_screenshot`, `mac_sim_record(action="pull")`, `mac_desktop_capture`, and `mac_device(action="screenshot")` to write outside the active project workspace into these directories.
- `-Force` — overwrite an existing `%USERPROFILE%\.config\mac-agent\client.json` (otherwise preserved).

This installs `%USERPROFILE%\.local\bin\mac-agent-mcp.exe` (using NTFS rename-aside so active IDE MCP servers do not block replacement), installs the plugin into `%USERPROFILE%\.gemini\config\plugins\mac-agent\`, and runs `mac-agent-mcp.exe check`.

#### Option B: One-Command Remote Hot-Restart Upgrade (`upgrade-mac`)

When updating `mac-agent` on both Windows and the remote Mac after pulling or building a new release:

```powershell
# Standard upgrade (refuses to interrupt active jobs, leases, or recordings):
.\scripts\upgrade-mac.ps1

# Standard signed upgrade (recommended to preserve macOS TCC grants across upgrades):
# .\scripts\upgrade-mac.ps1 -SignIdentity "Apple Development: Your Name (TEAMID)"

# Opt in to interrupting active jobs/leases/recordings during upgrade:
# .\scripts\upgrade-mac.ps1 -Force

# Or invoke the CLI directly (uploads dist\mac-agentd-darwin-<arch> over HTTP/HTTPS):
# .\dist\mac-agent-mcp-windows-amd64.exe upgrade-mac [--sign-identity "..."] [--force] [--wait-sec 25]
```

`upgrade-mac.ps1` builds the binaries, updates `%USERPROFILE%\.local\bin\mac-agent-mcp.exe` (via NTFS rename-aside) and the Antigravity plugin, and runs `mac-agent-mcp upgrade-mac` to stream and SHA-256-verify the matching `mac-agentd` binary on the Mac, codesign it if configured (`codesign_identity` in `daemon.json` or `--sign-identity`), smoke-test and atomically replace `~/.local/bin/mac-agentd`, drain HTTP, and `syscall.Exec`-restart the daemon while verifying the new `instance_id` becomes healthy. During the brief restart window, mutating `POST`/`DELETE` requests return `503`. Without `--force`/`-Force`, upgrades are rejected when jobs, leases, or recordings are active; passing `--force`/`-Force` bypasses that guard and cancels active work during teardown.

#### Option C: Print Config for Antigravity, Claude Code, Cursor, Codex, or Generic MCP

Ensure `%USERPROFILE%\.config\mac-agent\client.json` is configured (or set `MAC_AGENT_URL` / `MAC_AGENT_TOKEN` / `MAC_AGENT_NO_AUTH` / `MAC_AGENT_TLS_FINGERPRINT`), verify connectivity using the built binary (`.\dist\mac-agent-mcp-windows-amd64.exe check`) or the installed binary (`& "$env:USERPROFILE\.local\bin\mac-agent-mcp.exe" check`), and print a ready-to-paste client configuration:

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

## Security, Multi-Agent Scheduling & Path Containment

- **Authentication**: By default (fail-closed), every `/v1/*` endpoint requires `Authorization: Bearer <256-bit-token>` checked via constant-time comparison (`crypto/subtle`). On macOS, `mac-agentd` writes `~/.config/mac-agent/daemon.json` and `~/.config/mac-agent/signing.key` with mode `0600`; on Windows, `install-windows.ps1` writes `%USERPROFILE%\.config\mac-agent\client.json` using the user profile directory's inherited Windows NTFS permissions.
- **Optional No-Auth Mode**: For isolated trusted LANs or loopback SSH tunnels (`./install-mac.sh --no-auth --listen 127.0.0.1:7820`), Bearer auth can be explicitly opted out on the Mac (`./install-mac.sh --no-auth`, `mac-agentd init --no-auth`, `mac-agentd serve --no-auth`, or `"allow_no_auth": true` in `daemon.json`) and Windows (`-NoAuth` in `install-windows.ps1`, `"no_auth": true` in `client.json`, `MAC_AGENT_NO_AUTH=1`, or `--no-auth` on `mac-agent-mcp`). Avoid binding `0.0.0.0` with `--no-auth` on shared or untrusted networks.
- **Optional TLS Pinning**: `mac-agentd init --tls` generates an ECDSA P-256 certificate with LAN/hostname SANs; `mac-agent-mcp` verifies the exact leaf SHA-256 `tls_fingerprint` in constant time.
- **No Sudo & Policy Controls (`daemon.json`)**:
  - `block_sudo` (default `true`): blocks `sudo`, `su`, `doas`, and `with administrator privileges` across `mac_exec` and `mac_host_exec` with HTTP `403 sudo_blocked`.
  - `allow_host_exec` (default `true`) and `allow_env_install` (default `true`): toggle `mac_host_exec` and `mac_env_install` (only allowlisted `brew`, `rustup`, `xcode`, `pipx`, `simctl` actions are accepted by `mac_env_install`, invoked without a shell).
  - `allow_self_update` (default `true`) and `codesign_identity`: control `POST /v1/daemon/upgrade` (`mac-agent-mcp upgrade-mac`) and persist the Mac codesign identity across remote self-updates.
  - `max_recording_sec` (default `120`, max `600`), `recording_retention_count` (default `20`), `recording_retention_days` (default `7`): bound MP4 video recording duration and disk retention.
- **Audit Logging (`~/.local/state/mac-agent/audit.jsonl`)**:
  - Records host/workspace actions, upgrades, and leases in JSONL format using a shell/argv-aware secret sanitizer (redacts passwords, tokens, `Authorization: Bearer`, env assignments, and here-doc/subshell secrets while keeping benign flags such as `xcode-select -p` readable, and logs lease release target/owner metadata instead of raw lease tokens).
- **Multi-Agent Build Queue & Hardware Leases (`daemon.json`)**:
  - **Build Queue (FIFO Among Eligible Jobs)**: `max_concurrent_jobs` (default `2`), `max_queued_jobs` (default `20`), `max_queue_wait_sec` (default `1800`). Only exclusive `mac_exec` (default `exclusive: true`) and `mac_env_install` use build slots and accept `queue_policy`: `"auto"` (default: queue behind global slot limit, fail fast on same-workspace lock), `"wait"` (queue behind both global slots and same-workspace locks; pair with `auto_sync: false` when queueing behind an active build on the same workspace), or `"fail_fast"` (return `409 workspace_busy` or `429 concurrency_busy`). Dispatch scans queued jobs in arrival order and starts the earliest eligible job whose workspace is unlocked (so a later job on an idle workspace can run while an earlier job waits on its workspace lock). When the queue reaches `max_queued_jobs`, submissions are rejected with `429 queue_full` even under `queue_policy="wait"`. `mac_host_exec` and non-exclusive `mac_exec` (`exclusive: false`) bypass build slots and never queue.
  - **TTL Hardware Leases (`mac_lease`)**: `default_lease_ttl_sec` (default `180`), `max_lease_ttl_sec` (default `1800`). Agents acquire exclusive leases for `desktop`, auto-allocated or targeted `simulator`, or physical `device`, and pass `lease_id` across lease-aware Simulator/desktop/device routes to prevent `409 resource_leased` and extend the sliding TTL (passive read-only endpoints such as `record_status`, `record_frames`, and `record_pull` do not touch the lease—call `mac_lease(action="renew")` during long passive waits). On clean stdio exit, `mac-agent-mcp` performs best-effort release of session-acquired leases (bounded by a 2s shutdown timeout), with TTL expiration as the fallback if a client crashes or disconnects abnormally.
- **Mac Containment**: All sync paths, `mac_exec` `subdir`s, `mac_artifacts` pulls, `mac_sim_run` `app_path`s, and `mac_device` `install`/`copy_from` workspace paths are strictly confined to `~/mac-agent-workspaces/<workspace_id>` with deepest-existing-ancestor symlink checks.
- **Windows Containment**: `mac_artifacts(action="pull")`, `mac_sim_screenshot(save_to=...)`, `mac_sim_record(action="pull")`, `mac_desktop_capture(action="screenshot"|"record_pull")`, and `mac_device(action="screenshot")` require explicit `workspace_path` when writing locally, refuse writes outside `workspace_path` + `allowed_output_dirs`, write atomically, and leave `overwrite` as `false` by default.

---

## Troubleshooting

| Symptom | Cause & Resolution |
| :--- | :--- |
| `403 tcc_permission_denied` after upgrading `mac-agentd` | Ad-hoc signed binaries change their CDHash on upgrade. Re-toggle **Screen Recording** / **Accessibility** for `~/.local/bin/mac-agentd`, and pass `--sign-identity` / `-SignIdentity` (or set `codesign_identity` in `daemon.json`) so future upgrades keep TCC permissions. |
| `409 screen_locked` on desktop capture/control | macOS WindowServer blocks screen capture and `CGEvent` injection on locked screens. Unlock the Mac display for desktop debugging (headless `mac_sim_*` and builds continue working while locked). |
| `404 window_not_found` on `mac_desktop_capture` | The target `window_id` closed or recreated. Call `mac_desktop_capture(action="windows")` to fetch fresh window IDs. |
| `409 workspace_busy` or `429 concurrency_busy` | Another exclusive job holds the workspace lock or all build slots are busy under `auto`/`fail_fast`. Retry with `queue_policy="wait"` (and `auto_sync=false` for same-workspace follow-ups); once accepted as `status: "queued"`, poll the returned `job_id` via `mac_job_logs`. |
| `429 queue_full` | The daemon's pending queue reached `max_queued_jobs` (applies even with `queue_policy="wait"`). No new job was queued, so wait for active/queued jobs to drain (`mac_status`) and retry submitting the command. |
| PowerShell blocks `.\scripts\*.ps1` | Run with `powershell -ExecutionPolicy Bypass -File .\scripts\<script>.ps1`. |
