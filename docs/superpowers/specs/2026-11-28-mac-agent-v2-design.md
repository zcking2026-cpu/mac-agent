# `mac-agent` V2 Design Specification: Full Autonomous Mac Control, Debugging & Environment Management

**Date:** 2026-11-28  
**Status:** Ready for User Approval (Builder Check Completed)  
**Baseline:** `main` (`b2dd69f`, `mac-agent` V1 — all 11 packages passing)

---

## 1. Intent & Why

V1 established reliable Windows ↔ Mac incremental workspace sync, remote command/build execution, artifact pulling, and headless iOS Simulator run/screenshot/log basics.

The user wants to elevate `mac-agent` into a **complete, autonomous Mac takeover and debugging toolset** usable by **Antigravity as well as any other MCP-compatible AI client** (Claude Code, Cursor, Codex, Windsurf, etc.). Whenever an AI agent needs a macOS environment, it should be able to:
1. Deeply inspect the Mac environment and **automatically download/install missing development dependencies and runtimes**;
2. Fully drive and debug **iOS Simulators** interactively (read UI trees, tap/swipe/type, press hardware buttons, trigger deep links/push/permissions, record `.mp4` videos and pull them or keyframes back to Windows);
3. Build, sign, deploy, and debug on **physical iPhone / iPad** devices connected to the Mac (`xcrun devicectl` + isolated build Keychain + optional screenshot);
4. Visually inspect, record, and drive **macOS desktop GUI apps** (such as Tauri or native SwiftUI/AppKit apps) when the Mac screen is unlocked.

Screen-lock operation remains supported wherever macOS permits it (sync, builds, environment provisioning, iOS Simulator UI automation & video recording, `devicectl` real-device logs), while macOS desktop GUI tools automatically detect locked-screen / missing-TCC states and return clear actionable diagnostics rather than silent failures or black screenshots.

---

## 2. Goals, Non-Goals, and Anti-Goals

### V2 Goals
1. **Deep Environment Diagnostics & Autonomous Provisioning**:
   - Comprehensive `mac_env_doctor` inspecting macOS version/arch, screen-lock status, TCC Accessibility & Screen Recording permissions, Homebrew, Xcode + License + Command Line Tools, downloaded iOS Simulator Runtimes, `AXe`, `pymobiledevice3`, `ffmpeg`, `cliclick`, Rust + Apple targets (`aarch64-apple-darwin`, `aarch64-apple-ios`, `aarch64-apple-ios-sim`), Node/pnpm/CocoaPods, connected physical devices, code-signing identities, disk space, `pmset`, and `LaunchAgent` health—returning structured missing items and remediation actions.
   - Async job-backed `mac_env_install` supporting `brew`, `rustup`, `xcode` (`xcodebuild -downloadPlatform`), `pipx`/`pip`, and `simctl` runtime/device setup, streaming progress through V1's `mac_job_logs` and **automatically refreshing `mac-agentd`'s hydrated environment (`PATH`)** upon completion.
   - Policy-controlled, audit-logged `mac_host_exec` for non-`sudo` host-level Mac diagnostics and environment setup outside a specific workspace.
2. **Full Interactive iOS Simulator Automation & Video Recording**:
   - `mac_sim_ui` wrapping **`AXe`** (`cameroncooke/axe/axe`) for `describe-ui` accessibility hierarchy inspection plus `tap` (by `id`, `label`, `value`, or `(x, y)`), `swipe`/scroll, `type`, and hardware `button` (`home`, `lock`, `side-button`, `siri`, `apple-pay`).
   - `mac_sim_debug` wrapping native `xcrun simctl` for `openurl`, `push`, `privacy` (`grant`/`revoke`/`reset`), `appearance` (`light`/`dark`), `pbcopy`, and `location` (`set`/`clear`).
   - `mac_sim_record` managing headless `xcrun simctl io <udid> recordVideo --codec=h264` sessions (`start`/`stop`/`status`/`pull`/`frames`) with clean `SIGINT` MP4 finalization, guarded Windows `.mp4` download, and optional `ffmpeg` keyframe PNG extraction returned as native MCP `image` blocks.
3. **Physical iPhone / iPad Debugging & Isolated Build Keychain Signing**:
   - Replace V1's `/v1/devices/*` and `/v1/signing/*` `501` stubs with working drivers.
   - `mac_device` wrapping `xcrun devicectl` (`list`, `install`, `launch` with `--console` streamed through V1's `jobs.Manager`, `terminate`, `copy_from` app data containers) and optional `pymobiledevice3` physical-device screenshot.
   - `mac_signing` inspecting code-signing identities and provisioning profiles, and managing a **dedicated isolated build keychain** (`<state_dir>/keychains/mac-agent-build.keychain-db`) whose passphrase stays strictly Mac-local (`0600` file or env var, never passed through LLM tool arguments), paired with a Mac-local CLI helper `mac-agentd signing import-cert` for one-time `.p12`/`.mobileprovision` import + `set-key-partition-list`.
4. **macOS Desktop GUI Takeover & Recording (for Tauri / Native Mac Apps)**:
   - Embedded single-file Swift helper (`mac-agent-gui-helper`, embedded via Go `//go:embed` and auto-compiled on Mac via system `swiftc` to a **stable non-hashed path** `<state_dir>/bin/mac-agent-gui-helper` with a `.sha256` sidecar marker) providing fast native `CGWindowListCopyWindowInfo`, `CGSessionCopyCurrentDictionary` lock detection, `AXIsProcessTrusted()` / `CGPreflightScreenCaptureAccess()` TCC checks, `AXUIElement` UI tree inspection, and `CGEvent` mouse/keyboard/hotkey injection—with zero Windows cross-compilation impact.
   - `mac_desktop_capture` (`windows`, full/window `screenshot` via `screencapture -x -t png`, desktop `.mp4` `record_start`/`record_stop`/`record_status`/`record_pull`/`record_frames`).
   - `mac_desktop_control` (`ui_tree`, `activate`, `launch`, `quit`, `click`, `double_click`, `right_click`, `move`, `drag`, `scroll`, `type`, `hotkey`).
5. **Universal MCP Client Readiness**:
   - Keep `mac-agent-mcp` compliant with standard MCP Stdio JSON-RPC 2.0 (`2025-03-26` / `2024-11-05`) and keep total MCP tool count compact (**21 action-grouped tools total**: V1's 11 + 10 V2 tools).
   - Add `mac-agent-mcp print-config --client antigravity|claude|cursor|codex|generic` to emit ready-to-use config snippets for any AI tool.
   - Update `plugin/mac-agent/rules/AGENTS.md` (strictly `< 1536` bytes, no frontmatter) and `plugin/mac-agent/skills/mac-agent/SKILL.md` with V2 playbooks.

### Non-Goals (V2)
- Bypassing macOS TCC privacy prompts (`Accessibility`, `Screen Recording`) or interactive `sudo` passwords (macOS requires explicit one-time user approval).
- Sending `.p12` signing passwords or build-keychain passphrases over LLM/MCP tool arguments (all signing secrets remain Mac-local).
- Physical iPhone/iPad UI touch injection via Appium/WebDriverAgent (kept as a clean future option; V2 covers physical device build/sign/install/launch/console-logs/container-copy/screenshot).
- Public-internet relay server hosting (LAN / Tailscale private network + Bearer Token + optional TLS pinning only).

### Anti-Goals (Failure Modes to Prevent)
- Leaking signing keychain passphrases, bearer tokens, or env secrets into LLM conversation transcripts, job logs, HTTP responses, or `audit.jsonl`.
- Allowing `BlockSudo` on `mac_host_exec` to be bypassed via V1 `mac_exec` (`/v1/jobs`).
- Hanging MCP tool calls on multi-minute `brew install` / `xcodebuild -downloadPlatform` operations or interactive `sudo` password prompts.
- Producing corrupted `.mp4` recordings by killing `recordVideo`/`screencapture` with `SIGKILL` instead of clean `SIGINT` finalization, or allowing forgotten recordings to fill the Mac's disk.
- Bloating MCP tools into 40+ tiny tools that degrade tool selection across Antigravity, Claude Code, Cursor, and Codex.
- Breaking V1's zero-third-party-Go-dependency offline build or Windows → `darwin/{arm64,amd64}` cross-compilation.

---

## 3. Constraints & Verified Platform Realities

- **Zero Third-Party Go Dependencies**: Continue using Go 1.27 standard library only; `go test ./...`, `go vet ./...`, and `scripts/build.ps1` (`windows/amd64`, `darwin/arm64`, `darwin/amd64`) remain 100% offline-buildable on Windows.
- **Verified External CLI Contracts (Reconnaissance)**:
  - **`AXe`** (`brew install cameroncooke/axe/axe`): `axe describe-ui --udid <UDID>`, `axe tap (--id|--label|--value|-x X -y Y) --udid <UDID>`, `axe swipe <direction> [--inside-id|--inside-label] --udid <UDID>`, `axe type --stdin --udid <UDID>`, `axe button <home|lock|side-button|siri|apple-pay> [--duration <sec>] --udid <UDID>`. Works headlessly on simulators while screen-locked.
  - **`xcrun simctl` recording & debug**: `xcrun simctl io <udid> recordVideo --codec=h264 --force <path.mp4>` (stops cleanly on `SIGINT`), `simctl openurl`, `simctl push`, `simctl privacy`, `simctl ui <udid> appearance <light|dark>`, `simctl pbcopy`, `simctl location <udid> set <lat,lon>|clear`.
  - **`xcrun devicectl`**: `xcrun devicectl list devices --json-output <tmp.json>`, `xcrun devicectl device install app --device <id> <app>`, `xcrun devicectl device process launch --device <id> --console [--terminate-existing] <bundle_id> [args...]`, `xcrun devicectl device process terminate --device <id> --pid <pid>`, `xcrun devicectl device copy from --device <id> --domain-type appDataContainer --domain-identifier <bundle_id> --source <rel> --destination <dst>`.
  - **`pymobiledevice3`** (optional): `pymobiledevice3 developer dvt screenshot --udid <udid> <tmp.png>` (reports clear diagnostic when missing or Developer Mode / tunnel inactive).
  - **macOS Desktop GUI**: `screencapture -x -t png [-l <window_id>] <tmp.png>`, `screencapture -v -x [-l <window_id>] -V <max_sec> <tmp.mp4>` (stops cleanly on `SIGINT`), plus `//go:embed` Swift helper compiled on Mac via `swiftc` (uses `AppKit`, `CoreGraphics`, `ApplicationServices` for lock detection, TCC status, `CGWindowListCopyWindowInfo`, `AXUIElement`, `CGEvent`).
- **macOS TCC Attribution & Upgrade Behavior (Design Call)**:
  - Under macOS TCC, `LaunchAgent` child processes attribute responsibility to `~/.local/bin/mac-agentd`. Users grant one-time **Accessibility** and **Screen Recording** access to `~/.local/bin/mac-agentd` (and `<state_dir>/bin/mac-agent-gui-helper` if macOS prompts separately) in *System Settings → Privacy & Security*.
  - The Swift helper is installed at a **stable non-hashed path** `<state_dir>/bin/mac-agent-gui-helper` (with a separate `<state_dir>/bin/mac-agent-gui-helper.sha256` marker so recompiles only happen when embedded source changes, replacing atomically via temp + `mv`).
  - `scripts/install-mac.sh` supports an optional `--sign-identity <codesign-identity>` flag to re-sign `~/.local/bin/mac-agentd` with a stable local certificate on Mac so TCC grants survive upgrades; without `--sign-identity`, ad-hoc binaries may require re-toggling TCC after an upgrade (explicitly documented in `tcc_permission_denied` details, `mac_env_doctor`, and `README.md`).
  - Every `mac_desktop_*` capture/control route checks lock-screen and TCC first and returns structured `APIError` (`409 screen_locked` or `403 tcc_permission_denied` containing the exact binary path and System Settings guidance).

---

## 4. Approaches Considered

1. **Approach 1: Go Single-Binary Orchestration + Standard CLI Adapters (`AXe`, `simctl`, `devicectl`, `pymobiledevice3`) + Embedded On-Demand Swift Desktop Helper (`//go:embed`)** *(Selected by User)*
   - Preserves Windows-hosted cross-compilation and single-binary Mac deployment; lets AI auto-install optional CLIs (`AXe`, `ffmpeg`, `pymobiledevice3`) via `mac_env_install`; avoids maintaining brittle private `CoreSimulator` bindings while providing native-speed desktop GUI inspection & input via a tiny Mac-cached Swift helper.
2. **Approach 2: Go Daemon + Pre-Compiled Native Swift macOS Companion App**
   - Breaks Windows cross-compilation (Swift macOS App must be built on Mac first) and couples directly to undocumented Apple `CoreSimulator` private frameworks.
3. **Approach 3: Appium + WebDriverAgent (WDA) Unified iOS Driver**
   - Enables physical-device UI touch injection, but imposes heavy runtime/signing overhead (Node/Appium + signed WDA Xcode project + slow session startup) for routine simulator & build workflows.

---

## 5. V2 System Architecture & Component Design

```text
Any MCP Client (Antigravity / Claude Code / Cursor / Codex)        LAN (HTTP/HTTPS + Bearer Token)       Mac (mac-agentd, LaunchAgent)
┌──────────────────────────────────────────────────────────┐                                      ┌───────────────────────────────────────────────┐
│ mac-agent-mcp (Stdio MCP 2025-03-26/2024-11-05, 21 tools)│                                      │ mac-agentd                                    │
│  ├─ V1: Sync / Exec / Jobs / Artifacts / Sim Basic (11)  │                                      │  ├─ V1: Auth/TLS, Sync, Jobs, Artifacts, Sim  │
│  ├─ V2: Env Doctor / Install / Host Exec (3)             │ ───────── REST + Tar + PNG/MP4 ────► │  ├─ Dynamic EnvStore (RWMutex)                │
│  ├─ V2: Sim UI (AXe) / Sim Debug / Sim Record (3)        │ ◄─────────────────────────────────── │  ├─ Env Doctor & Async Installer + Audit Log  │
│  ├─ V2: Physical Device (devicectl) / Signing (2)        │                                      │  ├─ Sim UI (AXe) & Sim Debug (simctl)         │
│  ├─ V2: Desktop Capture / Desktop Control (2)            │                                      │  ├─ Recording Manager (SIGINT finalize + cap) │
│  └─ CLI: serve | check | print-config                    │                                      │  ├─ Device Driver (devicectl + pymobiledev3)  │
└──────────────────────────────────────────────────────────┘                                      │  ├─ Isolated Build Keychain Signing Manager   │
                                                                                                  │  └─ Desktop Driver (screencapture + Swift)  │
                                                                                                  └───────────────────────────────────────────────┘
```

### 5.1 Dynamic Environment Store, Daemon-Wide `BlockSudo`, Host Jobs & Audit Logging
- **Thread-Safe Dynamic `EnvStore`**:
  - Replace the static `[]string` env snapshot in `mac-agentd` with an `EnvStore` guarded by `sync.RWMutex` holding hydrated login-shell env (`HydrateEnv(cfg.ExtraPath, cfg.ExtraEnv)`).
  - `jobs.Manager`, `HostSysInfoProvider`, `OSCommandRunner`, and all V2 drivers read `EnvStore.Snapshot()` dynamically on each execution.
  - Exposes `POST /v1/env/refresh` and auto-invokes `EnvStore.Refresh()` whenever a `mac_env_install` job exits `0`.
- **Host-Scoped Job Execution (`jobs.Manager.StartHostJob`)**:
  - Extends `jobs.Manager` so non-workspace operations (`mac_env_install`, `mac_host_exec`, and streaming `devicectl --console` launches) reuse V1's exact hybrid `wait_ms`, log persistence, UTF-8 pagination/tailing, timeout, and `-pgid` cancellation engine.
  - Uses synthetic lock keys: `"__host_install__"` (exclusive lock for `mac_env_install` so concurrent `brew`/`rustup` installs fail fast with `409 Conflict`), `"__host_exec__"` (non-exclusive by default so host inspection commands never block workspace builds), and `"__device_<id>__"` (non-exclusive for `devicectl --console` streams).
  - Forces non-interactive environment variables (`NONINTERACTIVE=1`, `CI=1`, `HOMEBREW_NO_AUTO_UPDATE=1`, `GIT_TERMINAL_PROMPT=0`) and `cmd.Stdin = nil` (`/dev/null`) on host/install jobs so commands never hang waiting for TTY prompts.
- **Daemon-Wide `BlockSudo` Policy & Audit Log (`DaemonConfig` additions — Design Calls)**:
  - `AllowHostExec *bool` (default `true`; `false` returns `403 Forbidden` on `/v1/host/exec`).
  - `AllowEnvInstall *bool` (default `true`; `false` returns `403 Forbidden` on `/v1/env/install`).
  - `BlockSudo *bool` (default `true`): enforced **consistently across BOTH `POST /v1/host/exec` AND `POST /v1/jobs`** (closing any bypass path where an agent blocked on `mac_host_exec` could invoke `sudo` or `osascript ... with administrator privileges` through `mac_exec`). Checks both `argv` and shell-command tokens for `sudo`, `su`, `doas`, and `with administrator privileges`, returning `403 Forbidden` (`code: "sudo_blocked"`) with an actionable message instructing the agent to ask the user to run that privileged step on Mac. Users who explicitly want `sudo` allowed can set `"block_sudo": false` in `daemon.json`.
  - `MaxRecordingSec int` (default `120`, max `600`), `RecordingRetentionCount int` (default `20`), `RecordingRetentionDays int` (default `7`).
  - `AuditLogger`: appends timestamped JSONL entries (`0600`) to `<state_dir>/audit.jsonl` for every `mac_host_exec`, `mac_env_install`, and `mac_signing` action (recording timestamp, action, sanitized command/target, exit code, duration; **never** logging env values, bearer tokens, or keychain passwords).

### 5.2 Deep Environment Inspector & Autonomous Installer (`/v1/env/*`, `/v1/host/exec`)
- **`GET /v1/env/doctor`**:
  - Returns `EnvDoctorResponse`:
    - `host`: macOS product/version/build, arch, hostname, `screen_locked` (bool), `disk_free_bytes`, `launch_agent` status, `sleep` (`keep_awake_active`, `pmset_summary`).
    - `permissions`: `{accessibility_granted: bool, screen_recording_granted: bool, checked: bool, responsible_binary: string}` (queried via desktop helper on darwin).
    - `toolchains`: `homebrew`, `xcode`, `xcode_license_accepted` (bool), `clt_installed` (bool), `swift`, `simctl`, `devicectl`, `axe`, `pymobiledevice3`, `ffmpeg`, `cliclick`, `cargo`, `rustup_targets` (`[]string`), `node`, `pnpm`, `pod`.
    - `simulators`: `{available_count, booted_count, runtimes: []string}`.
    - `devices`: `{connected_count, paired_count}`.
    - `signing`: `{identities_count, build_keychain_exists, build_keychain_unlocked, build_keychain_identities_count}`.
    - `issues`: structured `[]EnvIssue` (`severity: "error"|"warning"|"info"`, `component`, `message`, `auto_installable: bool`, `install_spec` matching `EnvInstallRequest` OR `manual_command` for `sudo`/TCC/`mac-agentd signing import-cert` steps).
- **`POST /v1/env/install`**:
  - Structured request `{manager: "brew"|"rustup"|"xcode"|"pipx"|"simctl", action?: string, packages: []string, wait_ms?: int, timeout_sec?: int}`.
  - Strictly validates package/target names against `^[a-zA-Z0-9][a-zA-Z0-9._/@:+-]*$` (no leading `-`, no shell metacharacters) and constructs explicit **`argv` arrays** (never shell string interpolation):
    - `brew`: `install` (default; e.g., `cameroncooke/axe/axe`, `ffmpeg`, `cliclick`, `cocoapods`, `node`, `pnpm`, `pipx`), `upgrade`, `tap`.
    - `rustup`: `target add <targets...>` (e.g., `aarch64-apple-darwin`, `aarch64-apple-ios`, `aarch64-apple-ios-sim`).
    - `xcode`: `xcodebuild -downloadPlatform <iOS|macOS|visionOS|watchOS>`.
    - `pipx`: `pipx install <pkg>` (e.g., `pymobiledevice3`, falling back to `python3 -m pip install --user <pkg>` if `pipx` is absent).
    - `simctl`: `create` (`xcrun simctl create <name> <device_type> [runtime]`) or `runtime_list`.
  - Runs as an exclusive `"__host_install__"` job via `jobs.Manager` (default `timeout_sec: 1800`, hybrid `wait_ms` up to 30000 ms), refreshing `EnvStore` automatically upon `exit_code == 0`.
- **`POST /v1/host/exec`**:
  - Runs a non-workspace host command (`command` or `argv`, optional `cwd` defaulting to `$HOME`, `env`, `timeout_sec`, `wait_ms`), subject to `AllowHostExec`, `BlockSudo`, non-interactive stdio, and `AuditLogger`.

### 5.3 Interactive iOS Simulator Automation, Debug Actions & Video Recording
- **Simulator UI Driver (`/v1/simulators/{udid}/ui`) — `AXe` Adapter**:
  - Internal `SimUIDriver` interface (mock-testable via `CommandRunner`) wrapping `axe`:
    - `describe_ui`: `axe describe-ui --udid <udid>` (optional `--point x,y`), returning accessibility tree output (safely capped to protect context windows, configurable `max_bytes` default 64 KB).
    - `tap`: `axe tap --udid <udid>` with exactly one target mode: `--id <id>`, `--label <label>`, `--value <val>`, or `-x <x> -y <y>`, plus optional `--count`, `--hold`.
    - `swipe`: `axe swipe <direction> --udid <udid>` (`up|down|left|right|scroll-up|scroll-down`, optional `--inside-id`/`--inside-label`).
    - `type`: `axe type --stdin --udid <udid>` piping text via stdin (avoids shell/flag quoting bugs and preserves Unicode).
    - `button`: `axe button <home|lock|side-button|siri|apple-pay> --udid <udid>` (optional `--duration`).
  - If `axe` is missing from hydrated `PATH`, returns `424 Failed Dependency` with `APIError{Code: "missing_dependency", Message: "AXe CLI ('axe') is not installed", Details: {"dependency": "axe", "install_hint": {"manager": "brew", "packages": ["cameroncooke/axe/axe"]}}}` so any AI agent can immediately run `mac_env_install` and retry.
- **Simulator System Debug Actions (`/v1/simulators/{udid}/debug`) — Native `simctl`**:
  - `openurl`: `xcrun simctl openurl <udid> <url>`
  - `push`: writes JSON payload to temp file and runs `xcrun simctl push <udid> <bundle_id> <tmp.json>` (cleaning up temp file).
  - `privacy`: `xcrun simctl privacy <udid> <grant|revoke|reset> <service> [bundle_id]` (allowlisted services: `all`, `calendar`, `contacts-limited`, `contacts`, `location`, `location-always`, `photos-add`, `photos`, `media-library`, `microphone`, `motion`, `reminders`, `siri`, `camera`).
  - `appearance`: `xcrun simctl ui <udid> appearance <light|dark>`
  - `pbcopy`: pipes text via stdin to `xcrun simctl pbcopy <udid>`
  - `location`: `xcrun simctl location <udid> set <lat>,<lon>` or `clear`
- **Unified Recording Manager (`/v1/recordings/*`, shared by Simulator & Desktop)**:
  - Stores recordings strictly under `<state_dir>/recordings/<recording_id>.mp4` with retention pruning (keep last `RecordingRetentionCount` / `RecordingRetentionDays`, never deleting active recordings).
  - `POST /v1/simulators/{udid}/record/start` (and `POST /v1/desktop/record/start`): starts `xcrun simctl io <udid> recordVideo --codec=h264 --force <path.mp4>` (or `screencapture -v -x [-l <window_id>] -V <max_sec> <path.mp4>` for desktop), enforcing `max_duration_sec` timer (default 120s, max 600s) and one active recording per target (`409 Conflict` if already recording that target).
  - `POST /v1/recordings/{id}/stop`: sends **`SIGINT`** to finalize the MP4 container cleanly, waits up to 10s (falling back to `SIGTERM`/`SIGKILL`), returns final `RecordingInfo` (`recording_id`, `kind`, `target`, `status`, `size_bytes`, `duration_ms`).
  - `GET /v1/recordings/{id}`: returns current recording status/metadata.
  - `GET /v1/recordings/{id}/download`: streams finalized `.mp4` (bounded by `MaxArtifactBytes`; rejects `409` if still recording).
  - `GET /v1/recordings/{id}/frames?count=4`: when `ffmpeg` is available, extracts up to `count` (1..8, default 4) evenly spaced PNG frames into a temp dir, returns JSON with base64 PNGs (or `424 missing_dependency` with `brew install ffmpeg` hint if absent), and cleans up temp files.

### 5.4 Physical iPhone / iPad Debugging & Isolated Signing (`/v1/devices/*`, `/v1/signing/*`)
- **Physical Device Driver (`internal/device`, implementing V1's `DeviceDriver` seam)**:
  - `GET /v1/devices`: runs `xcrun devicectl list devices --json-output <tmp.json>` (cleaning up temp file), parses device identifier/UDID, name, model, OS version, connection type (`wired`/`localNetwork`), pairing & developer-mode state.
  - `POST /v1/devices/{id}/install`: enforces V1's single-root workspace containment (`{workspace_id, app_path}`) and runs `xcrun devicectl device install app --device <id> <canonical_app_path>`.
  - `POST /v1/devices/{id}/launch`: launches `xcrun devicectl device process launch --device <id> [--terminate-existing] [--console] <bundle_id> [args...]`. When `console: true`, starts it as a host-scoped streaming job in `jobs.Manager` returning `JobInfo` (`job_id` streamable via `mac_job_logs` and stoppable via `mac_job_cancel`). When `console: false`, parses launched PID via `--json-output`.
  - `POST /v1/devices/{id}/terminate`: runs `xcrun devicectl device process terminate --device <id> --pid <pid>`.
  - `POST /v1/devices/{id}/copy-from`: copies a file/directory from `appDataContainer` (`bundle_id`, `source_path`) into a validated destination inside `workspace_root/<workspace_id>/<dest_rel_path>` (strict containment) so it can be inspected or pulled to Windows via `mac_artifacts`.
  - `GET /v1/devices/{id}/screenshot`: runs `pymobiledevice3 developer dvt screenshot --udid <id> <tmp.png>` returning `image/png` bytes (or `424 missing_dependency` with `pipx` install hint if `pymobiledevice3` is missing).
- **Isolated Build Keychain & Signing Manager (`internal/signing`, `/v1/signing/*` + Mac CLI — Design Call)**:
  - **Secret Ownership Rule**: Build keychain passphrases NEVER travel through MCP tool arguments or LLM chat history. Passwords are stored strictly Mac-locally in `<config_dir>/signing.key` (`0600`, auto-generated 256-bit random hex when `create_keychain` runs if absent) or overridden via Mac-side env var `MAC_AGENT_BUILD_KEYCHAIN_PASSWORD`. Neither the HTTP server, `jobs`, nor `audit.jsonl` ever logs the password.
  - **Keychain Scope**: Strictly confined to `<state_dir>/keychains/mac-agent-build.keychain-db`; `login.keychain-db` is NEVER created, unlocked, modified, or locked by `mac-agentd`.
  - **HTTP Endpoints**:
    - `GET /v1/signing/status`: parses `security find-identity -v -p codesigning` (both default search list and build keychain specifically), lists provisioning profiles (name, UUID, team ID, expiry) from standard macOS profile dirs, and reports whether `mac-agent-build.keychain-db` exists, is unlocked, and has ≥1 signing identity.
    - `POST /v1/signing/keychain/create`: generates `<config_dir>/signing.key` (`0600`) if absent, creates `mac-agent-build.keychain-db`, adds it to user keychain search list (`security list-keychains -d user -s ...`), sets auto-lock timeout (default 1800s), and audits the action.
    - `POST /v1/signing/keychain/unlock`: unlocks `mac-agent-build.keychain-db` using the Mac-local password source (`MAC_AGENT_BUILD_KEYCHAIN_PASSWORD` or `<config_dir>/signing.key`) and applies `security set-keychain-settings -t <timeout_sec>` (default 1800s).
    - `POST /v1/signing/keychain/lock`: locks `mac-agent-build.keychain-db`.
  - **One-Time Mac-Local Certificate Import CLI (`cmd/mac-agentd`)**:
    - `mac-agentd signing import-cert --p12 <path.p12> [--profile <path.mobileprovision>] [--config <path>]`: prompts interactively on the Mac TTY (or reads `P12_PASSWORD` env var locally on Mac) to import the `.p12` into `mac-agent-build.keychain-db`, automatically runs `security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k <build_keychain_pass> <keychain_path>` so headless `codesign` never hangs on a GUI prompt, and copies any `.mobileprovision` into `~/Library/Developer/Xcode/UserData/Provisioning Profiles/<UUID>.mobileprovision`. When `mac_signing(status)` or `mac_env_doctor` detects an empty build keychain, it returns this exact one-line Mac command.

### 5.5 macOS Desktop GUI Takeover (`internal/desktop`, `/v1/desktop/*`)
- **Embedded On-Demand Swift Helper (`internal/desktop/helper/gui_helper.swift`, `//go:embed`)**:
  - Compiled on first use on macOS via `swiftc -O` into a temp file in `<state_dir>/bin/` and atomically renamed to the **stable path** `<state_dir>/bin/mac-agent-gui-helper`, accompanied by `<state_dir>/bin/mac-agent-gui-helper.sha256` (serialized via mutex so concurrent requests never race compilation).
  - Supports JSON-in/JSON-out subcommands:
    - `status`: returns `{screen_locked, accessibility_granted, screen_recording_granted}` via `CGSessionCopyCurrentDictionary`, `AXIsProcessTrusted`, and `CGPreflightScreenCaptureAccess`.
    - `windows`: enumerates on-screen windows via `CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID)` returning `window_id`, `pid`, `app_name`, `bundle_id`, `title`, `bounds {x, y, width, height}`, `layer`, `is_on_screen`.
    - `ui-tree`: queries `AXUIElementCreateApplication(pid)` up to configurable `max_depth` (default 6, max 12) and `max_nodes` (default 200, max 500) returning role, title, label/description, value, identifier, enabled, and frame bounds.
    - `app`: `activate` (`NSRunningApplication.activate`), `launch` (`open -b <bundle_id>` or `open -a <app_name>`), `quit` (`terminate`).
    - `input`: `click`, `double_click`, `right_click`, `move`, `drag`, `scroll`, `type` (Unicode `CGEventKeyboardSetUnicodeString`), `hotkey` (e.g., `["cmd", "r"]`, `["cmd", "shift", "p"]`) via `CGEvent`.
- **Desktop Capture & Control Routes (`/v1/desktop/*`)**:
  - Every capture/input route checks `status` first: if `screen_locked == true` → `409 Conflict` (`code: "screen_locked"`); if required TCC permission is missing → `403 Forbidden` (`code: "tcc_permission_denied"`, naming `~/.local/bin/mac-agentd` and exact System Settings → Privacy & Security path).
  - `GET /v1/desktop/windows`: lists open windows (optional `app_name` / `bundle_id` filter).
  - `GET /v1/desktop/screenshot?window_id=<id>&display=<idx>`: runs `screencapture -x -t png` (`-l <window_id>` when targeting a specific window such as a Tauri window) returning `image/png`.
  - `POST /v1/desktop/record/start`: starts `screencapture -v -x [-l <window_id>] -V <max_sec> <path.mp4>` managed by the shared `RecordingManager` (stopped/downloaded/keyframed via `/v1/recordings/{id}/*`).
  - `POST /v1/desktop/ui-tree`: returns bounded Accessibility tree JSON for a `pid` or `bundle_id` / `app_name`.
  - `POST /v1/desktop/control`: dispatches `activate`/`launch`/`quit` and mouse/keyboard/hotkey input actions.

### 5.6 Complete MCP Tool Surface (21 Tools Total) & Universal Client CLI
**V1 tools retained without breaking changes (11)**:
`mac_status`, `mac_sync`, `mac_exec`, `mac_job_logs`, `mac_job_cancel`, `mac_artifacts`, `mac_sim_list`, `mac_sim_run`, `mac_sim_control`, `mac_sim_screenshot`, `mac_sim_logs`.

**V2 tools added (10 — total 21)**:

| # | Tool | Workspace Required? | Actions / Purpose |
|---|---|---|---|
| 12 | `mac_env_doctor` | No | Deep audit of Mac toolchains, Xcode/runtimes, `AXe`/`pymobiledevice3`/`ffmpeg`, Rust targets, devices, signing, lock-screen & TCC permissions, plus structured remediation hints. |
| 13 | `mac_env_install` | No | Async allowlisted installer (`brew` / `rustup` / `xcode` / `pipx` / `simctl`) running via Job engine with `wait_ms`, auto-refreshing daemon `PATH` on success. |
| 14 | `mac_host_exec` | No | Policy-controlled non-`sudo` host diagnostic/setup command on Mac (`command`/`argv`, `cwd`, `timeout_sec`, `wait_ms`), audit-logged. |
| 15 | `mac_sim_ui` | No | Interactive iOS Simulator UI control via `AXe`: `describe_ui`, `tap` (`id`/`label`/`value`/`x`+`y`), `swipe`, `type`, `button` (`home`/`lock`/`side-button`/`siri`/`apple-pay`). |
| 16 | `mac_sim_debug` | No | Native `simctl` debug actions: `openurl`, `push`, `privacy`, `appearance`, `pbcopy`, `location`. |
| 17 | `mac_sim_record` | Conditional (`workspace_path` required on `pull`) | Headless `.mp4` iOS Simulator recording: `start`, `stop`, `status`, `pull` (Windows write-guarded, `overwrite` default `false`), `frames` (returns keyframe PNGs as native MCP `image` blocks). |
| 18 | `mac_device` | Conditional (`workspace_path` required on `install`, `copy_from`, or `screenshot` with `save_to`) | Physical iPhone/iPad via `xcrun devicectl` (+ optional `pymobiledevice3`): `list`, `install`, `launch` (`console: true` streams into `mac_job_logs`), `terminate`, `copy_from`, `screenshot` (MCP `image`). |
| 19 | `mac_signing` | No | Signing inspection & isolated build Keychain: `status`, `create_keychain`, `unlock_keychain`, `lock_keychain` (Mac-local password only; never takes secrets in MCP args). |
| 20 | `mac_desktop_capture` | Conditional (`workspace_path` required on `record_pull` or `screenshot` with `save_to`) | macOS Desktop/Tauri capture: `windows`, `screenshot` (full display or `window_id` as MCP `image`), `record_start`, `record_stop`, `record_status`, `record_pull`, `record_frames`. |
| 21 | `mac_desktop_control` | No | macOS Desktop/Tauri interaction: `ui_tree`, `activate`, `launch`, `quit`, `click`, `double_click`, `right_click`, `move`, `drag`, `scroll`, `type`, `hotkey`. |

**Universal MCP Client Setup (`cmd/mac-agent-mcp`)**:
- Add `mac-agent-mcp print-config --client antigravity|claude|cursor|codex|generic [--bin <path>]` printing valid JSON/TOML configuration snippets pointing to the local `mac-agent-mcp` binary so any AI client can attach in one paste.
- Update `plugin/mac-agent/rules/AGENTS.md` (< 1.5 KB, no frontmatter) and `plugin/mac-agent/skills/mac-agent/SKILL.md` so Antigravity knows the full self-healing + simulator UI/video + desktop GUI + physical device workflows.

---

## 6. Verification & Testing Strategy

### Automated Tests (Runnable on Windows without Mac Hardware)
1. **Dynamic Env, Host Jobs, Daemon-Wide `BlockSudo` & Audit Tests**:
   - `EnvStore.Refresh` updates env seen by subsequent jobs and `OSCommandRunner`.
   - `BlockSudo` rejects `sudo`, `su`, `doas`, and `osascript ... with administrator privileges` with `403 sudo_blocked` across **both** `/v1/host/exec` and `/v1/jobs`, and permits them only when `block_sudo: false`.
   - `mac_env_install` enforces `AllowEnvInstall`, strict package/target name validation (no flag/shell injection), exclusive `"__host_install__"` locking (`409 Conflict`), and `audit.jsonl` redaction (verifying no env secrets or tokens appear).
2. **Simulator UI (`AXe`), Debug (`simctl`), and Recording Manager Tests**:
   - Mock `CommandRunner` tests verifying exact `axe` CLI invocations (`describe-ui`, `tap`, `swipe`, `type` via stdin, `button`), structured `424 missing_dependency` response when `axe` is absent, and all 6 `simctl` debug actions (`openurl`, `push` temp-file cleanup, `privacy` allowlist, `appearance`, `pbcopy` stdin, `location`).
   - `RecordingManager` tests verifying active-recording conflict (`409`), clean stop & finalize, auto-stop on `max_duration_sec`, retention pruning never deleting active recordings, `download` rejecting active recordings (`409`) and enforcing `MaxArtifactBytes`, and `frames` PNG extraction via mock `ffmpeg`.
3. **Physical Device (`devicectl` + `pymobiledevice3`) & Isolated Signing Tests**:
   - Mock runner parsing real `devicectl list devices --json-output` JSON, verifying single-root workspace containment on `install` and `copy_from`, streaming `--console` launch integrated with `jobs.Manager`, `424` when `pymobiledevice3` is missing.
   - Isolated signing tests verifying keychain path is strictly confined to `<state_dir>/keychains/mac-agent-build.keychain-db`, `login.keychain-db` is never touched, `<config_dir>/signing.key` is `0600`, `import-cert` calls `set-key-partition-list`, and passwords never appear in logs, errors, or `audit.jsonl`.
4. **Desktop GUI Driver & Helper Contract Tests**:
   - Mock helper runner verifying lock-screen (`409 screen_locked`) and missing-TCC (`403 tcc_permission_denied` naming responsible binary) guards precede capture/input calls, exact `screencapture` args for full display vs `-l <window_id>`, `ui_tree` depth/node clamping, stable `<state_dir>/bin/mac-agent-gui-helper` + `.sha256` sidecar caching, and all `control` action validations.
   - Verify embedded `gui_helper.swift` is non-empty and hashes deterministically.
5. **Client, MCP (21 Tools), `print-config` & Cross-Compilation Tests**:
   - Verify `tools/list` exposes all 21 tools with valid JSON schemas, all Windows write paths (`mac_sim_record pull`, `mac_desktop_capture record_pull / screenshot save_to`, `mac_device screenshot save_to`) enforce `filepath.IsAbs(workspace_path)` + `ValidateWindowsWritePath` + `overwrite: false`, image tools return valid MCP `image` blocks, and `print-config` outputs valid JSON/TOML for all 5 targets.
   - Verify `go vet ./...`, `go test -count=1 ./...`, and `scripts/build.ps1` (`windows/amd64`, `darwin/arm64`, `darwin/amd64`) pass cleanly.

### Real Mac Hardware Acceptance Checklist
1. Deploy updated `mac-agentd` (`install-mac.sh [--sign-identity ...]`), run `mac_env_doctor` from Windows, and verify missing tools (e.g., `axe`, `ffmpeg`) are detected with structured install hints.
2. Run `mac_env_install(manager="brew", packages=["cameroncooke/axe/axe", "ffmpeg"])` from Windows and verify `mac-agentd` refreshes its `PATH` and immediately recognizes `axe` and `ffmpeg` without restarting the daemon.
3. On an iOS Simulator: run `mac_sim_ui(describe_ui)` → `tap` → `type` → `button(home)` while recording with `mac_sim_record(start/stop/pull/frames)` and verify both `.mp4` playback on Windows and keyframe PNG inspection in Antigravity.
4. With Mac unlocked + Accessibility & Screen Recording granted to `~/.local/bin/mac-agentd`: launch a Tauri Mac app, run `mac_desktop_capture(windows/screenshot)`, `mac_desktop_control(ui_tree/click/type/hotkey)`, and `mac_desktop_capture(record_start/stop/pull)`.
5. With a paired iPhone/iPad connected to the Mac: import cert once via `mac-agentd signing import-cert`, unlock via `mac_signing(unlock_keychain)`, run `mac_device(list/install/launch console=true)` and inspect live device logs via `mac_job_logs`.

---

## 7. Decisions Made vs. Left to the Builder

### Decided by User
- **Goal**: Full autonomous Mac takeover & debugging usable by Antigravity and other MCP-compatible AI clients (environment diagnosis + automatic dependency installation, iOS Simulator touch/button/UI-tree/recording, macOS desktop GUI control/recording for Tauri/native apps, physical iPhone/iPad debugging).
- **Screen-lock priority**: Lock-screen compatibility is retained for CLI/Simulator/`devicectl`, while unlocked desktop GUI control & capture are first-class capabilities.
- **Architecture**: **Approach 1** (Go single-binary orchestration + standard CLI adapters + embedded on-demand Swift desktop helper), built on top of V1 merged into `main`.

### Design Calls Made in This Spec (For User Review)
- **Daemon-wide `BlockSudo` & audit logging**: `AllowHostExec` and `AllowEnvInstall` default to `true`, while `BlockSudo` defaults to `true` across **both** `/v1/host/exec` and `/v1/jobs` (preventing bypass via `mac_exec`, configurable to `false` in `daemon.json`), and host/install/signing actions write redacted records to `<state_dir>/audit.jsonl`.
- **Mac-local signing secrets + CLI import helper**: Build keychain passphrases never travel over MCP/LLM tool arguments—they stay Mac-local in `<config_dir>/signing.key` (`0600`) or `MAC_AGENT_BUILD_KEYCHAIN_PASSWORD`, and one-time `.p12`/`.mobileprovision` import + `set-key-partition-list` runs via local `mac-agentd signing import-cert`.
- **Stable-path embedded Swift desktop helper & TCC upgrade option**: Embedded `gui_helper.swift` compiles on demand on Mac to stable `<state_dir>/bin/mac-agent-gui-helper` (+ `.sha256` sidecar), TCC guidance targets `~/.local/bin/mac-agentd`, and `install-mac.sh` supports optional `--sign-identity` so TCC grants can survive upgrades.
- **Recording safety**: Clean `SIGINT` MP4 finalization, `max_duration_sec` cap (default 120s, max 600s), one active recording per target (`409`), and retention pruning (20 recordings / 7 days).
- **Compact 21-tool MCP surface + universal `print-config`**: 10 action-grouped V2 tools alongside V1's 11 tools, plus `mac-agent-mcp print-config` for Antigravity, Claude Code, Cursor, Codex, and generic MCP clients.

### Left to the Builder
- Exact Go package/file decomposition under `internal/env`, `internal/recording`, `internal/device`, `internal/signing`, `internal/desktop`.
- Exact JSON wire field names for V2 request/response structs (consistent with V1 snake_case conventions in `internal/protocol/types.go`).
- Exact `ffmpeg` keyframe extraction filter flags and max base64 response cap for `frames`.
- Exact Swift helper CLI argument syntax and `AXUIElement` JSON serialization schema.
- Exact `print-config` formatting for Codex TOML vs JSON clients.
