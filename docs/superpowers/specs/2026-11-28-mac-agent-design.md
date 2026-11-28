# `mac-agent` Design Specification

**Date:** 2026-11-28  
**Status:** Ready for User Approval (Builder Check Completed)

---

## 1. Intent & Why

When developing Apple-ecosystem software from Windows using Antigravity—specifically **iOS apps** (Xcode / Swift / Simulator) and **macOS desktop GUI apps** (such as **Tauri**)—Antigravity frequently halts and reports that a macOS environment is required.

The user already owns a **Mac on the same LAN** and wants to keep their primary development workflow on Windows while letting Antigravity seamlessly delegate macOS-only operations to that Mac. Crucially, the Mac should run `mac-agent` as a **persistent background service** that remains usable even when the **Mac screen is locked**.

Over time, the user also wants to extend `mac-agent` to debug physical **iPhone / iPad** devices connected to that Mac.

---

## 2. Goals, Non-Goals, and Anti-Goals

### V1 Goals
1. **Seamless Antigravity Integration on Windows**: Package `mac-agent` as a native Antigravity Plugin (`plugin.json`, `mcp_config.json`, `rules/AGENTS.md`, `skills/mac-agent/SKILL.md`) so Antigravity automatically detects the remote Mac capability and routes iOS/macOS build, test, packaging, and Simulator tasks through `mac-agent` instead of refusing.
2. **Fast, Cache-Safe Incremental Workspace Sync (Windows → Mac)**: Sync source changes from Windows to an isolated workspace directory on the Mac without requiring `rsync` (not installed on Windows), respecting layered ignore/override rules while **strictly preserving Mac-side build caches and Mac-generated files** (`Podfile.lock`, `Cargo.lock`, `*.xcworkspace`, `DerivedData/`, `target/`, `Pods/`, `node_modules/`).
3. **Lock-Screen Persistent Mac Daemon**: Run `mac-agentd` as a user-session macOS `LaunchAgent` with optional AC-power anti-sleep (`caffeinate`) and login-shell environment/PATH hydration so builds and Simulator operations succeed reliably while the Mac screen is locked.
4. **Reliable Command & Long-Job Execution**: Support both fast synchronous commands and long-running builds (`xcodebuild`, `swift`, `cargo tauri build`, `pod install`) with fail-fast per-workspace concurrency locking, timeouts, process-tree cancellation, and offset/tail log retrieval that protects Antigravity's context window.
5. **Artifact & Generated File Retrieval**: Safely pull built artifacts (`.dmg`, zipped `.app`, `.ipa`, `.xcresult`) and Mac-generated files (e.g., `Podfile.lock`, `Cargo.lock`) from the Mac workspace back to Windows.
6. **Headless iOS Simulator Run & Visual Feedback**: List, boot, install, launch, inspect runtime/crash logs, and capture PNG screenshots (`xcrun simctl io <udid> screenshot`) on iOS Simulators while the Mac is screen-locked, returning screenshots natively as MCP image content so Antigravity can visually inspect and iterate on iOS UI.
7. **Phase 2 Readiness (Physical iPhone/iPad Debugging)**: Establish clean target/driver interfaces and reserved API namespaces so physical iPhone/iPad debugging (`xcrun devicectl`) and lock-screen Keychain signing plug into V1's job/log engine without re-architecting the system.

### Non-Goals (V1)
- Public-internet hosting, relay servers, or multi-tenant cloud deployment (LAN / private VPN such as Tailscale only).
- Bidirectional continuous file watching or automatic two-way merge conflict resolution (Windows is the source of truth for source code; pulling files back from Mac is explicit).
- macOS desktop WindowServer GUI automation or real macOS desktop window screenshots while screen-locked (blocked by macOS security architecture when locked).
- Physical iPhone/iPad deployment (`devicectl`), Apple Developer certificate management, and App Store notarization (explicitly deferred to Phase 2).

### Anti-Goals (Failure Modes to Prevent)
- Triggering Windows Antigravity terminal sandbox permission prompts on every sync or remote command (avoided by communicating over MCP, outside the terminal sandbox).
- Burning LLM tokens by serializing source files through tool call arguments (avoided by running a local Windows MCP bridge with direct disk access).
- Contaminating or deleting Mac-side `target/`, `node_modules/`, `Pods/`, `DerivedData/`, or Mac-generated files like `Podfile.lock` / `*.xcworkspace` during sync.
- Exposing unauthenticated remote code execution on the LAN, allowing path traversal outside the Mac workspace root, or allowing unrestricted arbitrary file writes on Windows from MCP tool calls.
- Requiring the user to physically unlock the Mac screen for V1 builds, tests, or iOS Simulator screenshots.

---

## 3. Constraints & Verified Platform Contracts

- **Windows Host Reconnaissance**: Verified installed tools: `Go 1.27.4` (`windows/amd64`), `Node.js`, `pnpm`, `Rust/Cargo`, `Python 3.11`, `Git`, `OpenSSH`. **`rsync` is NOT installed.**
- **Verified Antigravity Native Plugin Contract** (from Antigravity's built-in customization & plugin documentation):
  - **Auto-discovery**: Placing a plugin folder at `~/.gemini/config/plugins/mac-agent/` containing `plugin.json` is automatically discovered and enabled by default. Install scripts **must never hand-edit `~/.gemini/config/config.json`** (users toggle plugins in Antigravity's Customizations UI).
  - **Manifest (`plugin.json`)**: Uses only documented top-level fields (`name`, `displayName`, `description`, `version`, `suggestedPrompts`). Unknown fields are ignored.
  - **Always-on rules (`rules/AGENTS.md`)**: Plain Markdown with **no frontmatter**; automatically loaded and active whenever the plugin is enabled (24 KB per-file cap; keep concise < 1.5 KB to preserve rules token budget, placing detailed workflows in on-demand `skills/mac-agent/SKILL.md`).
  - **Plugin-local MCP (`mcp_config.json`)**: Uses the identical schema as global `mcp_config.json` (Stdio `command`/`args`/`env`). Server keys are globally namespaced—use `"mac-agent"` to avoid collisions. Antigravity injects `PLUGIN_ROOT` and `PLUGIN_DATA` env vars into plugin MCP servers, and `install-windows.ps1` additionally writes the resolved absolute path of `mac-agent-mcp.exe` directly into `command` so startup does not rely on shell variable expansion.
- **macOS Lock-Screen Realities**:
  - **Screen lock ≠ Sleep**: Background processes stay alive while locked, but system sleep or MacBook lid-close sleep suspends processes and drops LAN networking. AC-power sleep prevention (`caffeinate -s` + macOS battery/energy setting) is required.
  - **`LaunchAgent` Session Type**: Running in `~/Library/LaunchAgents/` under session type `Aqua` keeps the daemon in the logged-in user's context with access to Xcode, CoreSimulator, Homebrew, and user home directories even while locked.
  - **`launchd` Minimal Environment**: `launchd` starts with a stripped `PATH` (`/usr/bin:/bin:/usr/sbin:/sbin`) and no UTF-8 locale. `mac-agentd` must hydrate login-shell `PATH` and force `LANG=en_US.UTF-8` / `LC_ALL=en_US.UTF-8` (required by CocoaPods and other CLI tools).
  - **Windows → Mac POSIX Permissions**: Windows NTFS has no Unix executable bit; sync must detect executable scripts (e.g., `#!` shebang or `*.sh`, plus configurable patterns) and apply `0755` on Mac.

---

## 4. Approaches Considered

Three concrete approaches were evaluated before selecting the architecture:

### Approach A: Dual-Component Lightweight Architecture — Windows Local Stdio MCP Bridge + Mac Resident Daemon (**Selected**)
- **Shape**: A Mac daemon (`mac-agentd`) managed by `LaunchAgent` exposes a token-authenticated LAN HTTP API (with optional TLS) for incremental hash-based sync, structured async job/log management, artifact retrieval, and `simctl` simulator operations. A Windows local Stdio MCP server (`mac-agent-mcp`) packaged inside an Antigravity Plugin reads the Windows workspace directly, computes diffs, talks to `mac-agentd`, and returns logs and Simulator PNG screenshots natively to Antigravity.
- **Trade-offs**: Requires one-time installation of a lightweight daemon on the Mac, in exchange for fast cache-safe sync without `rsync`, resilient long-running build jobs with log pagination and process-group cancellation, native MCP image feedback, and a clean foundation for Phase 2 `devicectl` iPhone/iPad debugging.

### Approach B: Zero Mac Daemon — Windows Local Stdio MCP Bridge over SSH/SFTP
- **Shape**: Enable macOS built-in Remote Login (SSH) only; Windows MCP bridge connects via SSH/SFTP for file copy, commands, and `simctl`.
- **Trade-offs**: Minimal Mac setup and native SSH encryption, but weak long-job recovery if SSH drops, slower incremental sync on Windows without `rsync`, error-prone cache exclusion over SFTP/tar, and brittle shell orchestration when adding Phase 2 `devicectl` console log streams and signing workflows.

### Approach C: Remote Streamable HTTP MCP on Mac + SMB Share / Git Sync
- **Shape**: Run MCP directly on Mac over Streamable HTTP and configure Antigravity with a remote URL; share code via SMB mount or Git push/pull.
- **Trade-offs**: Single-side deployment, but SMB slows Windows IDE indexing/Git and causes Windows/Mac build directory (`node_modules/`, `target/`) collisions, while Git-per-iteration pollutes commit history and slows the edit-compile loop.

### Decision & Technology Stack Call
- **User Decision**: **Approach A**.
- **Design Call (Technology Stack — Go)**: Build both `mac-agentd` and `mac-agent-mcp` in **Go** (single Go module).
  - *Reason*: Windows already has Go 1.27.4 installed; Go natively cross-compiles static zero-dependency binaries for `windows/amd64`, `darwin/arm64`, and `darwin/amd64` right from Windows (`GOOS=darwin GOARCH=arm64 go build`), requires zero Node/Python runtime management on the Mac, uses minimal memory (~15–30 MB) for a 24/7 `LaunchAgent`, and excels at concurrent HTTP, tar/gzip streaming, hashing, and process-group control.
  - *Zero Third-Party Dependency Preference (Design Call)*: Implement using Go standard library for HTTP, TLS, tar/gzip, SHA-256, JSON-RPC 2.0 MCP Stdio framing, and gitignore matching so builds and tests run completely offline with zero supply-chain risk.

---

## 5. System Architecture & Component Design

```text
Windows (Antigravity)                              LAN (HTTP/HTTPS + Bearer Token)         Mac (Locked Screen, LaunchAgent)
┌───────────────────────────────────────────┐                                        ┌──────────────────────────────────────────┐
│ Antigravity                               │                                        │ mac-agentd (LaunchAgent, Aqua session)   │
│  ├─ Plugin: rules/AGENTS.md               │                                        │  ├─ Auth & TLS Middleware                │
│  ├─ Plugin: skills/mac-agent/SKILL.md     │                                        │  ├─ Workspace Sync Engine (origin-track) │
│  └─ MCP Client (Stdio)                    │                                        │  │   └─ ~/mac-agent-workspaces/<ws_id>   │
│       │                                   │                                        │  ├─ Job & Process-Group Manager          │
│       ▼                                   │                                        │  │   └─ ~/.local/state/mac-agent/jobs/   │
│  mac-agent-mcp.exe (outside sandbox)      │ ─────── REST + Tar/Gzip + PNG ───────► │  ├─ Artifact Server                      │
│   ├─ Local Workspace Scanner (.gitignore) │ ◄───────────────────────────────────── │  ├─ Simulator Driver (xcrun simctl)      │
│   ├─ Local Write Boundary Validator       │                                        │  ├─ Keep-Awake Guard (caffeinate -s)     │
│   ├─ Sync Diff & Archive Streamer         │                                        │  └─ [Phase 2] Device/Signing Drivers     │
│   └─ MCP Tool Router & Image Encoder      │                                        └──────────────────────────────────────────┘
└───────────────────────────────────────────┘
```

### 5.1 Deliverables & Packaging
1. **`mac-agentd`** (`darwin/arm64`, `darwin/amd64`):
   - `mac-agentd init`: Generates a 256-bit random Bearer token, writes `~/.config/mac-agent/daemon.json` (`0600`), creates workspace & state directories, optionally generates a self-signed TLS cert + prints SHA-256 fingerprint, and prints a ready-to-paste Windows client config snippet.
   - `mac-agentd serve`: Runs the HTTP(S) API server and optional `caffeinate -s` child guard.
   - `mac-agentd install-service` / `uninstall-service`: Installs/removes `~/Library/LaunchAgents/com.macagent.daemon.plist` (`RunAtLoad: true`, `KeepAlive: true`, `LimitLoadToSessionType: Aqua`) and bootstraps/boots-out via `launchctl`.
   - `mac-agentd doctor`: Checks macOS version, arch, Xcode/CLT, `xcrun simctl`, `swift`, `cargo`, `node`, `pnpm`, `pod`, `pmset -g` sleep settings, workspace root writability, LAN IPs / `.local` hostname, and `LaunchAgent` health.
   - `mac-agentd status`: Queries local daemon health and active jobs.
2. **`mac-agent-mcp`** (`windows/amd64`, plus `darwin`/`linux` for tests):
   - Default mode (`mac-agent-mcp` or `mac-agent-mcp serve`): Runs the MCP Stdio JSON-RPC 2.0 server for Antigravity.
   - `mac-agent-mcp check`: CLI diagnostic command verifying connectivity, auth, TLS fingerprint (if enabled), and Mac toolchain availability from Windows.
3. **Antigravity Plugin (`plugin/mac-agent/`)**:
   - `plugin.json`: Plugin manifest using only supported fields (`name: "mac-agent"`, `displayName`, `description`, `version`, `suggestedPrompts`).
   - `mcp_config.json`: Stdio entry named `"mac-agent"` launching `mac-agent-mcp.exe` (resolved absolute path written by `install-windows.ps1`). Client config is loaded from `~/.config/mac-agent/client.json` (or `MAC_AGENT_CONFIG` / `MAC_AGENT_URL` + `MAC_AGENT_TOKEN` env overrides).
   - `rules/AGENTS.md`: Concise (< 1.5 KB) plain-Markdown always-on rule (no frontmatter) telling Antigravity that a macOS build/simulator environment is connected via `mac-agent`, so it must not refuse iOS/macOS tasks on Windows, should check `mac_status` and use `mac-agent` tools, and must pass the active Windows workspace root as `workspace_path`.
   - `skills/mac-agent/SKILL.md`: Detailed operational runbooks for:
     - iOS build (`xcodebuild -derivedDataPath ./DerivedData ...`) → Simulator boot/install/launch → screenshot + log debugging loop.
     - Tauri macOS build (`cargo check` / `pnpm tauri build`) → compiler error loop → pulling `.dmg`/`.app` back.
     - Long-running job polling/tailing & conflict/cancellation handling.
     - Diagnosing offline Mac, sleep interruptions, or signing limitations.
4. **Release / Install Scripts (`scripts/`)**:
   - Windows PowerShell build script to cross-compile `windows/amd64`, `darwin/arm64`, and `darwin/amd64` binaries into `dist/`.
   - Windows setup script (`install-windows.ps1`) to install `mac-agent-mcp.exe`, write `~/.config/mac-agent/client.json`, copy the plugin bundle to `~/.gemini/config/plugins/mac-agent/` with the resolved binary path in `mcp_config.json`, and avoid touching `~/.gemini/config/config.json`.
   - Mac setup script (`install-mac.sh`) to install `mac-agentd` into `~/.local/bin/mac-agentd`, run `init`, install the `LaunchAgent`, and run `doctor`.

### 5.2 Configuration, Network & Security Model (Design Calls)
- **Binding**: Default `0.0.0.0:7820` on LAN (configurable via `listen_addr`, e.g., bind to a specific LAN/Tailscale IP).
- **Authentication**: Required `Authorization: Bearer <token>` on all `/v1/*` endpoints, verified with constant-time comparison (`crypto/subtle`). Config/token file permissions restricted to `0600`.
- **Transport Encryption (Design Call)**:
  - Default HTTP over trusted home LAN for zero-friction setup, with **built-in optional TLS** (`tls.enabled: true` with auto-generated self-signed cert on Mac and SHA-256 leaf cert fingerprint pinning on Windows client) so encrypted LAN/Wi-Fi usage works with zero external CA setup.
- **Mac-Side Uniform Workspace Containment (Design Call)**:
  - All remote operations—sync, command `subdir`, file listing, artifact pull, **and** `simctl install` `.app` paths—are strictly confined to `workspace_root/<workspace_id>` (default `~/mac-agent-workspaces/<workspace_id>`). No external host roots (such as global `~/Library/Developer/Xcode/DerivedData`) are exposed in V1; instead, `SKILL.md` standardizes iOS `xcodebuild` commands on `-derivedDataPath ./DerivedData` so Xcode build caches and `.app`/`.xcresult` outputs remain isolated per workspace and untouched by the user's local Mac projects.
  - Workspace ID is deterministically derived from `<sanitized-dir-name>-<8-char-sha256-of-normalized-windows-path>` (or an explicit `workspace_id` override).
  - Every relative path is normalized, verified non-absolute, rejected if containing `..`, and verified after resolving existing parent symlinks (`filepath.EvalSymlinks`) to remain strictly inside the workspace root. Symlinks escaping the workspace are rejected.
- **Windows-Side Write Containment & Overwrite Guard (Design Call)**:
  - Because `mac-agent-mcp.exe` runs outside Antigravity's terminal sandbox, local disk writes from `mac_artifacts(action="pull")` and `mac_sim_screenshot(save_to=...)` are restricted to **inside the active `workspace_path`** plus any optional user-configured `allowed_output_dirs` in `~/.config/mac-agent/client.json` (e.g., `~/Downloads` if the user wants installers dropped there). Path traversal and symlink escapes outside allowed roots are rejected.
  - Existing local files on Windows are **not overwritten by default** (`overwrite: false`); callers must pass `overwrite: true` explicitly to replace an existing file (e.g., updating `Cargo.lock` or `Podfile.lock`).
- **Execution Safety**:
  - Commands execute under the normal Mac user account (never root).
  - Commands always run with `cwd` inside the target workspace (or validated `subdir`).
  - Hard timeout enforcement (default 900s / 15 min, configurable per call up to 3600s / 60 min) and process-group termination (`Setpgid: true`, kill `-pgid` with `SIGTERM` → 5s grace → `SIGKILL`).

### 5.3 Incremental Workspace Sync Engine
1. **Layered Ignore & Force-Include Precedence (Design Call)**:
   Rules are evaluated from lowest to highest priority so projects can force-include gitignored secrets/configs (e.g., `.env`, `GoogleService-Info.plist`, local `.xcconfig`) or a committed `build/` directory:
   1. **Built-in OS/cache excludes**: `.git/` (unless `include_git: true`), `node_modules/`, `target/`, `Pods/`, `DerivedData/`, `.build/`, `build/`, `dist/`, `.next/`, `.nuxt/`, `.svelte-kit/`, `.turbo/`, `.venv/`, `__pycache__/`, `.gradle/`, `.DS_Store`, `Thumbs.db`.
   2. **Repository `.gitignore`** (root and nested `.gitignore` files).
   3. **Repository `.macagentignore`**: Supports standard exclude patterns **and** `!pattern` force-include negations that override both `.gitignore` and built-in excludes.
   4. **Per-call overrides**: Optional `extra_excludes` and `extra_includes` arrays on `mac_sync` / `mac_exec`.
2. **Origin-Tracked Stale Deletion & Cache Preservation (Design Call)**:
   - The Mac workspace state index (`<state_dir>/workspaces/<workspace_id>.json`) persists `tracked_files`: the exact set of relative paths uploaded from Windows (with last-synced size, mtime, and SHA-256).
   - When `delete_stale: true` (default), `sync/plan` **only proposes deleting paths that are in `tracked_files` AND missing from the current Windows manifest AND not matched by active excludes**.
   - **Consequence**: Files generated on the Mac itself—such as `Podfile.lock`, `Cargo.lock`, `<App>.xcworkspace`, `DerivedData/`, `target/`, `Pods/`, `node_modules/`—are **never** in `tracked_files` and therefore are **never deleted** by subsequent `auto_sync` calls (e.g., `pod install` followed by `xcodebuild` works seamlessly).
   - An explicit `delete_untracked: true` flag on `mac_sync` is available if the user intentionally wants to purge Mac-created non-ignored files (still strictly skipping all active excluded/cache directories).
3. **Two-Phase Diff & Streaming Tar Protocol**:
   - **Step 1 — Client Manifest (`mac-agent-mcp`)**: Walks the local Windows `workspace_path`, applies the layered include/exclude evaluator, normalizes paths to POSIX `/`, computes file size + SHA-256, and detects Unix executability (files starting with `#!` or matching `*.sh` / configured `executable_globs` get `executable: true`).
   - **Step 2 — Diff Plan (`POST /v1/workspaces/{id}/sync/plan`)**: Client posts `{files: [...], delete_stale: bool, delete_untracked: bool, exclude_rules: [...]}`. Mac daemon compares against disk + `tracked_files` index and returns `{plan_id, upload: [...], delete: [...], unchanged_count}`.
   - **Step 3 — Apply Batch (`POST /v1/workspaces/{id}/sync/apply`)**: Client streams a single gzipped `tar` archive containing only the `upload` files (plus `plan_id` metadata). Mac writes each file atomically (temp file in target dir + `chmod` + `rename`), removes approved `delete` paths (re-validating containment and exclusion guard), prunes empty non-ignored directories, and persists the updated `tracked_files` index.
   - **Concurrency**: Sync acquires the workspace's exclusive lock (fail-fast `409 Conflict` if an exclusive build is running).

### 5.4 Mac Execution & Job Engine
- **Environment Hydration**:
  - On startup (and refreshable via `doctor`), `mac-agentd` captures login-shell environment variables via `$SHELL -l -c 'env -0'` (with fallback standard paths `/opt/homebrew/bin`, `/usr/local/bin`, `~/.cargo/bin`, `/usr/bin`, `/bin`, `/usr/sbin`, `/sbin`), enforces `LANG=en_US.UTF-8` and `LC_ALL=en_US.UTF-8`, and merges optional user-configured `extra_env` / `extra_path` from `daemon.json`.
- **Per-Workspace Locking — Fail-Fast Semantics (Design Call)**:
  - Exclusive jobs (`exclusive: true`, default) and workspace syncs acquire a non-blocking per-workspace exclusive lock (`TryLock`).
  - If the workspace is already locked by an active exclusive job or sync, the daemon immediately responds **`409 Conflict`** with structured lock metadata (`{blocking_kind: "job"|"sync", blocking_job_id, command, started_at}`). This lets Antigravity deliberately wait on (`mac_job_logs`) or cancel (`mac_job_cancel`) the active job instead of silently piling up stale builds in a queue.
  - Non-exclusive inspection jobs (`exclusive: false`) run concurrently without acquiring the exclusive lock.
- **Job API (`/v1/jobs`)**:
  - `POST /v1/jobs`: Starts a command (`workspace_id`, `command` string run via `/bin/zsh -c` OR explicit `argv` array, optional `subdir`, `env`, `timeout_sec`, `exclusive` default `true`, `wait_ms` default `15000`, max `30000`).
  - **Hybrid Wait**: If the job finishes within `wait_ms`, the response immediately returns final `status`, `exit_code`, `duration_ms`, and output (capped to a safe inline limit, e.g., 32 KB tail, with full logs still stored on disk). If still running after `wait_ms`, returns `status: "running"`, `job_id`, current log tail, and `next_offset`.
  - `GET /v1/jobs/{id}`: Returns job metadata (`status`: `running | succeeded | failed | cancelled | timed_out`, `exit_code`, timestamps, log byte size).
  - `GET /v1/jobs/{id}/logs`: Supports incremental polling (`offset`, `limit`, optional `wait_ms` long-poll for new bytes or completion) OR `tail_lines` (default 200 lines) to avoid flooding Antigravity's context.
  - `POST /v1/jobs/{id}/cancel`: Terminates the job's entire process group cleanly (`SIGTERM` → 5s grace → `SIGKILL`).
  - **Log Persistence & Cleanup**: Logs persist under `~/.local/state/mac-agent/jobs/<job_id>.log` with automatic retention pruning (e.g., last 100 jobs or 7 days).

### 5.5 iOS Simulator Subsystem (V1, Lock-Screen Compatible)
All operations wrap `xcrun simctl` via an internal `SimulatorDriver` interface (testable with mocks):
- `GET /v1/simulators`: Parses `xcrun simctl list devices available -j` and `runtimes -j`, returning structured devices (`udid`, `name`, `runtime`, `state`, `is_available`).
- `POST /v1/simulators/{udid}/boot`: Runs `xcrun simctl boot <udid>` (ignoring already-booted) + `xcrun simctl bootstatus <udid> -b` (with timeout). Does **not** open `Simulator.app` GUI, keeping it reliable under screen lock.
- `POST /v1/simulators/{udid}/shutdown`: Runs `xcrun simctl shutdown <udid>`.
- `POST /v1/simulators/{udid}/install`: Accepts `{workspace_id, app_path}` where `app_path` is strictly relative to `workspace_id` (validated with the uniform single-root containment check, matching `-derivedDataPath ./DerivedData` builds) and runs `xcrun simctl install <udid> <resolved_app_path>`.
- `POST /v1/simulators/{udid}/launch`: Runs `xcrun simctl launch <udid> <bundle_id> [args...]` with optional `SIMCTL_CHILD_*` env vars; returns launched PID.
- `POST /v1/simulators/{udid}/terminate`: Runs `xcrun simctl terminate <udid> <bundle_id>`.
- `GET /v1/simulators/{udid}/screenshot`: Captures PNG via `xcrun simctl io <udid> screenshot --type=png <tmpfile>`, returns `image/png` bytes, and deletes `<tmpfile>`.
- `GET /v1/simulators/{udid}/logs`: Queries recent runtime logs via `xcrun simctl spawn <udid> log show --last <duration> --style compact` (filterable by `bundle_id` / `process_name`) and scans `~/Library/Logs/DiagnosticReports/` for recent matching `.ips` / `.crash` files.

### 5.6 Artifact & File Retrieval Subsystem (V1)
- `GET /v1/workspaces/{id}/files?glob=<pattern>`: Lists matching files/bundles inside the workspace (e.g., `src-tauri/target/release/bundle/**/*` or `DerivedData/**/*.app`) with size and mtime so Antigravity can discover exact artifact paths.
- `GET /v1/workspaces/{id}/artifacts?path=<relpath>&archive=<auto|zip|none>`:
  - Streams regular files directly (`.dmg`, `Podfile.lock`, `Cargo.lock`, `.ipa`, logs).
  - Automatically zips directories/bundles (`.app`, `.xcresult`) when `archive=auto|zip`.
  - Enforces Mac workspace containment and configurable max download size (default 2 GB).
  - Windows MCP bridge validates local destination against Windows write-containment rules (`workspace_path` + `allowed_output_dirs`) and `overwrite` flag, writes atomically, and returns path, size, and SHA-256.

### 5.7 MCP Tool Surface (`mac-agent-mcp`)
**Design Call (`workspace_path` Explicit & Required)**: All workspace-scoped tools require an explicit Windows `workspace_path` argument (never guessing from `os.Getwd()` or relying on client `roots/list`). This guarantees safety when Antigravity runs a global plugin server across multiple open projects. `rules/AGENTS.md` instructs Antigravity to always pass the active project root.

| Tool | Workspace Required? | Purpose | Key Behavior |
|---|---|---|---|
| `mac_status` | No | Health & environment check | Returns Mac OS/arch, Xcode/Swift/Rust/Node/Tauri/CocoaPods versions, sleep/caffeinate status, disk space, active jobs. |
| `mac_sync` | **Yes** (`workspace_path`) | Incremental sync Windows → Mac | Runs layered ignore + origin-tracked 2-phase diff + tar stream; returns `workspace_id`, uploaded/deleted/skipped counts, duration. Optional `include_git`, `delete_untracked`, `extra_excludes`, `extra_includes`. |
| `mac_exec` | **Yes** (`workspace_path`) | Run command on Mac | Optional `auto_sync: true` (default `true`), `command`, `subdir`, `timeout_sec`, `exclusive` (default `true`), `wait_ms`. Returns final output, running `job_id`, or `409` conflict info. |
| `mac_job_logs` | No (`job_id`) | Inspect / wait on running job | Poll status + read incremental `offset` or `tail_lines`, with optional `wait_ms` long-poll. |
| `mac_job_cancel` | No (`job_id`) | Cancel running job | Kills remote process group cleanly. |
| `mac_artifacts` | **Yes** (`workspace_path`) | List or pull files/bundles from Mac | `action: "list"` finds files by glob; `action: "pull"` downloads file or zipped `.app`/`.xcresult` to validated local Windows path (`overwrite` default `false`). |
| `mac_sim_list` | No | List iOS Simulators | Returns available devices, runtimes, and Booted/Shutdown state. |
| `mac_sim_run` | Conditional (`workspace_path` required if `app_path` given) | Boot / install / launch on Simulator | One-shot ergonomic flow: boots target UDID (or picks default/booted iPhone), installs workspace-relative `app_path` (if provided), launches `bundle_id`, returns PID. |
| `mac_sim_control` | No | Lifecycle control for Simulator | `action: "boot" \| "shutdown" \| "terminate"` for explicit management. |
| `mac_sim_screenshot` | Conditional (`workspace_path` required if `save_to` given) | Capture Simulator screen | Returns native MCP `image` (`image/png`, base64) directly to Antigravity so the model sees the UI, plus optional validated `save_to` Windows file path (`overwrite` default `false`). |
| `mac_sim_logs` | No | Fetch Simulator logs & crashes | Returns filtered recent console logs and latest matching crash report summary. |

### 5.8 Phase 2 Extensibility Seam: Real iPhone / iPad Debugging & Signing
V1 structures its internal packages and HTTP routing so Phase 2 is purely additive:
- **Driver Interfaces**: Keep `SimulatorDriver` separate from a reserved `DeviceDriver` interface (`ListDevices`, `InstallApp`, `LaunchWithConsole`, `FetchCrashReports`) backed in Phase 2 by `xcrun devicectl`.
- **Shared Streaming Log Pipeline**: Because `xcrun devicectl device process launch --device <id> --console <bundle_id>` behaves as a long-running streaming command, Phase 2 plugs directly into V1's Job/Log persistence and offset-polling engine with zero changes to `mac_job_logs` or `mac_job_cancel`.
- **Reserved Route Prefixes**: `/v1/devices/*` and `/v1/signing/*`.
- **Lock-Screen Signing Design Principle (for Phase 2)**: Never prompt interactively on the locked Mac desktop and never touch the user's primary login keychain automatically; Phase 2 will use a dedicated signing keychain (e.g., `mac-agent-build.keychain-db`) with explicit user opt-in and non-logged credential handling.

---

## 6. Verification & Testing Strategy

### Automated Tests (Runnable on Windows without Mac Hardware)
1. **Sync, Origin Tracking & Cache Safety Tests**:
   - Verify layered ignore precedence: built-in excludes < `.gitignore` (root + nested) < `.macagentignore` (`!pattern` force-include overrides both `.gitignore` and built-in excludes) < per-call overrides.
   - Verify origin-tracked deletion: removing a previously uploaded Windows file deletes it on Mac, whereas Mac-generated non-ignored files (`Podfile.lock`, `Cargo.lock`, `MyApp.xcworkspace`) and Mac caches (`target/`, `node_modules/`, `Pods/`, `DerivedData/`) survive `delete_stale: true`.
   - Verify `delete_untracked: true` removes Mac-generated non-ignored files while still preserving excluded cache directories.
   - Verify incremental diff skips unchanged files, uploads modified files, and marks `#!` / `*.sh` files executable.
2. **Security, Containment & Overwrite Tests**:
   - Reject unauthenticated / wrong Bearer token requests (`401`).
   - Reject `../` traversal and symlink escapes on Mac (sync, `mac_exec` `subdir`, `artifacts`, `simctl install`) and on Windows (`mac_artifacts` pull, `mac_sim_screenshot` `save_to`).
   - Verify Windows `overwrite: false` (default) refuses to clobber existing local files and `overwrite: true` replaces them atomically.
   - Verify optional TLS fingerprint pinning accepts matching cert and rejects mismatched cert.
3. **Job Engine & Locking Tests**:
   - Fast command finishes within `wait_ms`; slow command returns `running` then completes via long-poll `logs`.
   - Log offset pagination and `tail_lines` return exact output without truncation corruption.
   - Timeout and explicit `cancel` kill child processes cleanly.
   - Exclusive per-workspace lock fails fast with `409 Conflict` including blocking `job_id`, while `exclusive: false` jobs run concurrently.
4. **MCP Protocol & Simulator Unit Tests**:
   - End-to-end Stdio JSON-RPC tests for `initialize`, `tools/list`, `tools/call` (verifying required `workspace_path` validation), and binary PNG → base64 MCP `image` content block formatting.
   - `simctl` JSON output parsing and command argument generation via mocked command runner.

### Real Mac Acceptance Checklist (Manual / On-Hardware Validation)
1. Cross-compile `mac-agentd` (`darwin/arm64` / `darwin/amd64`) on Windows and install on LAN Mac via `install-mac.sh`.
2. Install plugin on Windows via `install-windows.ps1`, run `mac-agentd doctor` on Mac and `mac-agent-mcp check` on Windows.
3. **Lock the Mac screen** (with AC power + keep-awake active), wait 2+ minutes, then from Antigravity on Windows:
   - Run a Tauri macOS check/build (`cargo check` / `tauri build`) and pull the resulting artifact back to Windows.
   - Build a minimal iOS app (`xcodebuild -derivedDataPath ./DerivedData` for Simulator), run `mac_sim_run`, capture UI via `mac_sim_screenshot`, and verify Antigravity displays/inspects the screenshot and reads `mac_sim_logs`.

---

## 7. Decisions Made vs. Left to the Builder

### Decided by User
- **Goal**: Enable Windows Antigravity to develop iOS apps and macOS UI apps (e.g., Tauri) using a LAN Mac as a persistent service usable while screen-locked.
- **Scope**: V1 covers incremental sync, remote build/test/package, artifact retrieval, and iOS Simulator execution/screenshots/logs; Phase 2 extends to physical iPhone/iPad debugging connected to the Mac.
- **Architecture**: **Approach A** (Windows local Stdio MCP bridge + Mac resident daemon).

### Design Calls Made in This Spec (For User Review)
- **Implementation language**: Go (single module, zero third-party deps via Go stdlib, cross-compiled static binaries for Windows + Apple Silicon/Intel Mac).
- **Default transport & auth**: HTTP + 256-bit Bearer token on trusted LAN by default, with built-in optional self-signed TLS + client fingerprint pinning.
- **Origin-tracked stale deletion + `.macagentignore` overrides**: Normal sync only deletes files previously uploaded from Windows (so Mac-generated `Podfile.lock` / `Cargo.lock` / `*.xcworkspace` aren't wiped by `auto_sync`), and `.macagentignore` supports `!pattern` force-includes overriding `.gitignore` and built-in excludes.
- **Strict single-root containment on Mac**: All endpoints (including `simctl install`) stay inside `~/mac-agent-workspaces/<ws_id>`; iOS builds standardize on `-derivedDataPath ./DerivedData` rather than touching global `~/Library/Developer/Xcode/DerivedData`.
- **Fail-fast workspace locking**: Overlapping exclusive builds/syncs return `409 Conflict` with the blocking `job_id` instead of silently queuing.
- **Explicit `workspace_path` & Windows write guard**: Workspace-scoped MCP tools require explicit `workspace_path` (safe across multiple projects); local artifact/screenshot writes stay inside `workspace_path` (plus optional `allowed_output_dirs` in `client.json`) with `overwrite: false` by default.
- **Lock-screen anti-sleep & Plugin packaging**: `LaunchAgent` (`Aqua` session) + optional built-in `caffeinate -s` guard; standard Antigravity plugin dropped into `~/.gemini/config/plugins/mac-agent/` with `rules/AGENTS.md`, `skills/mac-agent/SKILL.md`, and absolute binary path in `mcp_config.json`.

### Left to the Builder
- Exact Go package layout under `cmd/` and `internal/`.
- Exact HTTP JSON error envelope structure and status code mapping.
- Exact `.gitignore` matching implementation details and workspace index JSON schema.
- Whether `mac_sim_run` and `mac_sim_control` are exposed as 2 tools or consolidated into 1 `mac_sim` action tool.
- Exact log retention caps, tar gzip compression level, and chunk buffer sizes.
