---
name: mac-agent
description: Offloads iOS, Swift, Xcode, CocoaPods, and macOS/Tauri builds, autonomous Mac environment healing, incremental sync, interactive iOS Simulator UI & video debugging, macOS desktop GUI automation, and physical iPhone/iPad debugging + isolated signing to a LAN Mac daemon (`mac-agentd`). Use whenever working on Windows for Apple-ecosystem builds, Simulator testing, macOS desktop debugging, or physical device runs.
---

# Mac Agent V3 Runbook

Always pass the active Windows project root directory explicitly as an absolute `workspace_path` on workspace-scoped calls (`mac_sync`, `mac_exec`, `mac_artifacts`, `mac_sim_run` with `app_path`, `mac_sim_record` with `action="pull"`, `mac_desktop_capture` with `action="record_pull"`, `mac_device` with `install`/`copy_from`, and any `save_to` write).

## 0. Multi-Agent Scheduling & Hardware Leases (`mac_lease`)

1. **Acquire a hardware lease before shared device/GUI work**:
   - **Auto-allocated Simulator** (recommended for parallel agents): `mac_lease(action="acquire", resource="simulator")` (omit `target`; optional `device_name="iPhone 16"`, `boot=true`) picks an unleased Simulator, boots it if needed, and returns `lease_id` and `target` (UDID).
   - **Explicit target or Desktop/Device**: `mac_lease(action="acquire", resource="desktop")` or `resource="device", target="<device_id>"`. Pass `force: true` only when intentionally revoking and taking over an existing lease on `desktop` or an explicit `target`.
   - **Pass `lease_id` on hardware calls**: Include `lease_id` on `mac_sim_run`, `mac_sim_control`, `mac_sim_ui`, `mac_sim_debug`, `mac_sim_screenshot`, `mac_sim_logs`, `mac_sim_record`, `mac_desktop_capture`, `mac_desktop_control`, and `mac_device`. Passing `lease_id` prevents `409 resource_leased`, targets your leased Simulator even when `udid="booted"`, and auto-renews the sliding idle TTL (default `180`s).
   - **Manage & release**: Use `mac_lease(action="renew"|"release", lease_id=...)` or `mac_lease(action="list")`. Leases acquired in this MCP session are also auto-released on clean stdio exit.
2. **Global build concurrency & queued jobs (`queue_policy`)**:
   - Only exclusive `mac_exec` (default `exclusive: true`) and `mac_env_install` use build slots and accept `queue_policy`: `"auto"` (default: queue behind global build slot limit `max_concurrent_jobs`, fail fast on same-workspace lock), `"wait"` (also queue behind same-workspace lock; pair with `auto_sync: false` when queueing behind an active build on the same workspace), or `"fail_fast"` (return `409 workspace_busy` or `429 concurrency_busy` immediately if busy). `mac_host_exec` and non-exclusive `mac_exec` (`exclusive: false`) bypass build slots and never queue.
   - When a job returns `status: "queued"` (with `queue_position` and `queued_at`; `blocking` only appears in `409 workspace_busy` error details), poll `mac_job_logs(job_id=..., offset=0, wait_ms=15000)` until `status` leaves `"queued"`/`"running"` and `eof == true`, or cancel with `mac_job_cancel(job_id=...)`.

## 1. Self-Healing Environment Check & Host Setup

1. **Deep audit**: Call `mac_env_doctor` (no arguments). It returns `host`, `permissions` (`screen_locked`, `accessibility_granted`, `screen_recording_granted`, `responsible_binary`), `toolchains` (`xcode`, `simctl`, `swift`, `cargo`, `rustup_targets`, `node`, `pnpm`, `pod`, `axe`, `ffmpeg`, `pymobiledevice3`), `simulators`, `devices`, `signing`, and structured `issues` (often carrying `auto_installable: true` and a ready `install_spec`). Use `mac_status` when you only need quick connectivity, disk space, and active jobs.
2. **Install missing dependencies autonomously**: When `mac_env_doctor` reports an `install_spec` or any V2 tool returns `424 missing_dependency` with `install_hint`, call `mac_env_install`:
   - `axe` (for `mac_sim_ui`): `mac_env_install(manager="brew", packages=["cameroncooke/axe/axe"])`
   - `ffmpeg` (for `mac_sim_record` `frames` / `mac_desktop_capture` `record_frames` & desktop recording): `mac_env_install(manager="brew", packages=["ffmpeg"])`
   - Rust Apple targets (for Tauri/iOS Rust): `mac_env_install(manager="rustup", action="target_add", packages=["aarch64-apple-darwin", "aarch64-apple-ios", "aarch64-apple-ios-sim"])`
   - Missing iOS Simulator runtime: `mac_env_install(manager="xcode", action="download_platform", packages=["iOS"])`
   - Missing Simulator device: `mac_env_install(manager="simctl", action="create", packages=["iPhone 16", "com.apple.CoreSimulator.SimDeviceType.iPhone-16"])` (or inspect runtimes via `manager="simctl", action="runtime_list"`)
   - `pymobiledevice3` (for `mac_device(action="screenshot")`): `mac_env_install(manager="pipx", packages=["pymobiledevice3"])`
   - `mac_env_install` supports `manager` in `["brew", "rustup", "xcode", "pipx", "simctl"]` (`wait_ms` up to `30000`, `timeout_sec` up to `3600`). Stream long installs with `mac_job_logs(job_id=...)`. When an install succeeds (`exit_code == 0`), `mac-agentd` automatically refreshes its `PATH`.
3. **Host diagnostics outside a workspace**: Use `mac_host_exec(command=...)` or `mac_host_exec(argv=[...])` (optional `cwd` defaulting to `$HOME`, `env`, `timeout_sec`, `wait_ms`; bypasses build slots and never queues) for non-sudo Mac host checks (e.g., `xcodebuild -showsdks`, `rustup target list --installed`, `xcrun devicectl list devices`).
   - **Never attempt `sudo`**: `mac_host_exec` and `mac_exec` block `sudo`/`su`/`doas`/`with administrator privileges` (`sudo_blocked`). Ask the user directly when a privileged Mac command is genuinely required (such as `sudo pmset -c sleep 0`).

## 2. Interactive iOS Simulator Build, UI & Video Loop

1. **CocoaPods & Workspace Build**:
   - If `Podfile` exists, run `mac_exec(workspace_path=..., command="pod install")` (set `subdir` if nested, e.g., `"ios"`). Mac-generated `Pods/`, `Podfile.lock`, and `*.xcworkspace` are preserved across future `auto_sync` calls.
   - Always pass `-derivedDataPath ./DerivedData` so outputs stay inside the Mac workspace:
     `mac_exec(workspace_path="D:\\Path\\To\\Project", command="xcodebuild -scheme MyApp -destination 'generic/platform=iOS Simulator' -derivedDataPath ./DerivedData build")`
   - Discover built bundles if needed: `mac_artifacts(workspace_path=..., action="list", glob="DerivedData/Build/Products/**/*.app")`.
2. **Boot, Install & Launch**:
   - Call `mac_sim_list` to inspect `udid`s, or omit `udid` on `mac_sim_run` to auto-select a booted/available iPhone.
   - `mac_sim_run(workspace_path=..., app_path="DerivedData/Build/Products/Debug-iphonesimulator/MyApp.app", bundle_id="com.example.MyApp")` (optional `udid`, `args`, `env`).
   - Use `mac_sim_control(action="boot"|"shutdown"|"terminate", udid=..., bundle_id=...)` for lifecycle control.
3. **Interactive UI Automation (`mac_sim_ui`, powered by AXe)**:
   - **Inspect tree**: `mac_sim_ui(udid="booted", action="describe_ui")` (optional `x`, `y` point filter, `max_bytes` default `65536`).
   - **Tap**: `mac_sim_ui(udid="booted", action="tap", id="loginButton")` — pass **exactly one** selector (`id`, `label`, `value`, or `x` + `y`), with optional `count` and `hold` (seconds).
   - **Swipe**: `mac_sim_ui(udid="booted", action="swipe", direction="up")` (`direction`: `"up"`, `"down"`, `"left"`, `"right"`, `"scroll-up"`, `"scroll-down"`, `"scroll-left"`, `"scroll-right"` — mapped to `axe gesture <preset>`; optional `inside_id` or `inside_label`).
   - **Type text**: `mac_sim_ui(udid="booted", action="type", text="hello@example.com")`.
   - **Hardware buttons**: `mac_sim_ui(udid="booted", action="button", button="home")` (`"home"`, `"lock"`, `"side-button"`, `"siri"`, `"apple-pay"`; optional `duration`).
4. **Native Simulator Debug Triggers (`mac_sim_debug`)**:
   - Deep link: `mac_sim_debug(udid="booted", action="openurl", url="myapp://checkout/42")`
   - Push notification: `mac_sim_debug(udid="booted", action="push", bundle_id="com.example.MyApp", payload={"aps":{"alert":"New order"}})`
   - Privacy permissions: `mac_sim_debug(udid="booted", action="privacy", privacy_action="grant"|"revoke"|"reset", service="camera"|"location"|"photos"|..., bundle_id="com.example.MyApp")`
   - Appearance / Clipboard / GPS:
     - `mac_sim_debug(udid="booted", action="appearance", appearance="dark"|"light")`
     - `mac_sim_debug(udid="booted", action="pbcopy", text="...")`
     - `mac_sim_debug(udid="booted", action="location", location_action="set"|"clear", latitude=37.3349, longitude=-122.0090)`
5. **Screenshots, Video Recording & Logs**:
   - **Screenshot**: `mac_sim_screenshot(udid="booted")` returns an inline `image/png` block directly. Pass `save_to` + `workspace_path` (optional `overwrite`) only when persisting a PNG on Windows.
   - **Video recording**:
     1. `mac_sim_record(action="start", udid="booted", max_duration_sec=120)` -> returns `recording_id`.
     2. Drive UI with `mac_sim_ui` / `mac_sim_debug`.
     3. `mac_sim_record(action="stop", recording_id=...)` (check `action="status"` if still finalizing).
     4. Inspect `1..8` evenly spaced PNG keyframes directly in-context: `mac_sim_record(action="frames", recording_id=..., count=4)` (requires `ffmpeg`).
     5. Optionally download the MP4 to Windows: `mac_sim_record(action="pull", recording_id=..., workspace_path=..., save_to="artifacts/sim-run.mp4", overwrite=false)`.
   - **Logs & crashes**: `mac_sim_logs(udid="booted", last="5m", bundle_id="com.example.MyApp")` (or `process_name`).

## 3. Tauri / macOS Desktop Build & GUI Debugging Loop

1. **Build & Pull Artifacts**:
   - Fast compile check: `mac_exec(workspace_path=..., command="cargo check", subdir="src-tauri")`.
   - Release/debug bundle: `mac_exec(workspace_path=..., command="pnpm tauri build", timeout_sec=1800)` (or `--debug` / `cargo tauri build`).
   - List & pull: `mac_artifacts(workspace_path=..., action="list", glob="src-tauri/target/**/bundle/**/*")`, then `mac_artifacts(workspace_path=..., action="pull", remote_path="...", save_to="dist/MyApp.dmg")` (or `archive="zip"` for `.app`/`.xcresult`).
2. **Capture Windows, Screenshots & Video (`mac_desktop_capture`)**:
   - Find target window: `mac_desktop_capture(action="windows", app_name="MyApp")` (or `bundle_id`). Use returned `window_id` and `pid`.
   - Screenshot: `mac_desktop_capture(action="screenshot", window_id=1234)` (or `display=1`; `window_id` and `display` are mutually exclusive). Returns an inline `image/png` block; pass `save_to` + `workspace_path` (+ `overwrite`) to save locally.
   - Video recording: `mac_desktop_capture(action="record_start", window_id=1234, max_duration_sec=120)` -> `record_stop` -> `record_frames(recording_id=..., count=4)` -> optional `record_pull(recording_id=..., workspace_path=..., save_to="artifacts/desktop.mp4", overwrite=false)`.
3. **Inspect UI Tree & Automate Input (`mac_desktop_control`)**:
   - App lifecycle: `mac_desktop_control(action="launch", bundle_id="com.example.MyApp")` (or `app_name`); `activate` / `quit` accept `pid`, `bundle_id`, or `app_name`.
   - Accessibility tree: `mac_desktop_control(action="ui_tree", bundle_id="com.example.MyApp", max_depth=6, max_nodes=200)` (accepts `pid`, `bundle_id`, or `app_name`; `max_depth` `1..12`, `max_nodes` `1..500`).
   - Mouse & keyboard (coordinates in logical screen points):
     - `click`, `double_click`, `right_click`, `move` (`x`, `y`)
     - `drag` (`x`, `y`, `to_x`, `to_y`, optional `duration_ms` `0..30000`)
     - `scroll` (`delta_x`, `delta_y`, optional `x`, `y`)
     - `type` (`text`)
     - `hotkey` (`keys`: modifiers from `["cmd", "ctrl", "alt", "opt", "shift", "fn"]` plus one primary key, e.g., `["cmd", "k"]`).
4. **Handling `screen_locked` and `tcc_permission_denied`**:
   - **`409 screen_locked`**: macOS desktop capture and GUI input cannot run while the display is locked. Ask the user to unlock the Mac screen, or continue headless workflows (`mac_exec`, `mac_sim_*`, `mac_device`, `mac_signing`) which work while locked.
   - **`403 tcc_permission_denied`**: Read `permission` (`accessibility` or `screen_recording`), `responsible_binary`, and `instructions` from the structured error response and instruct the user to enable that exact binary in **System Settings → Privacy & Security → Accessibility** or **Screen Recording**.

## 4. Physical iPhone/iPad & Isolated Signing Loop

1. **Isolated Build Keychain (`mac_signing`)**:
   - Never pass passwords or passphrases over MCP (`mac_signing` strictly accepts only `action` and optional `timeout_sec` and rejects unknown fields).
   - Check signing readiness: `mac_signing(action="status")`.
   - If `build_keychain_identities` is empty, ask the user to perform the one-time Mac-local import directly on the Mac:
     `mac-agentd signing import-cert --p12 <path.p12> [--profile <path.mobileprovision>]`
   - Before device code-signing builds: `mac_signing(action="create_keychain")` (if not created) or `mac_signing(action="unlock_keychain", timeout_sec=1800)`. Optionally lock afterward via `mac_signing(action="lock_keychain")`.
2. **Physical Device Lifecycle (`mac_device`)**:
   - Discover devices: `mac_device(action="list")` -> pick paired/connected `device_id`.
   - Install signed `.app`/`.ipa`: `mac_device(action="install", device_id=..., workspace_path=..., app_path="DerivedData/Build/Products/Debug-iphoneos/MyApp.app")`.
   - Launch & stream logs: `mac_device(action="launch", device_id=..., bundle_id="com.example.MyApp", console=true, terminate_existing=true)` -> returns `job_id` when `console=true`; poll with `mac_job_logs(job_id=...)` and stop via `mac_job_cancel` or `mac_device(action="terminate", device_id=..., pid=...)`.
   - Pull container files to Mac workspace: `mac_device(action="copy_from", device_id=..., workspace_path=..., bundle_id=..., source_path="Documents/app.log", dest_path="device-logs/app.log")` (then read/pull via `mac_artifacts`).
   - Device screenshot (optional, requires `pymobiledevice3`): `mac_device(action="screenshot", device_id=...)` (optional `save_to` + `workspace_path` + `overwrite`).

## 5. Long-Running Jobs, Queued Jobs, `409` Conflicts, `.macagentignore` & Containment

- **Streaming & queued jobs**: `mac_exec`, `mac_env_install`, `mac_host_exec`, and `mac_device(action="launch", console=true)` wait up to `wait_ms` (default `15000`, max `30000`) and return `status: "running"` (or `"queued"` for exclusive `mac_exec` / `mac_env_install` waiting in the FIFO scheduler; `mac_host_exec`, non-exclusive `mac_exec`, and `mac_device` bypass build slots and never queue), `job_id`, initial `output`, and `next_offset`. Poll `mac_job_logs(job_id=..., offset=next_offset, wait_ms=15000)` until `status` is terminal (`"succeeded"`/`"failed"`/`"cancelled"`/`"timed_out"`) and `eof == true`, or cancel with `mac_job_cancel(job_id=...)`.
- **`409` conflicts & `413` size limits**:
  - `workspace_busy`: Poll `blocking.blocking_job_id` via `mac_job_logs`, pair `queue_policy: "wait"` with `auto_sync: false` when queueing a follow-up `mac_exec` behind an active build on the **same** workspace (because `auto_sync: true` still runs `mac_sync` first, which fails fast with `409 workspace_busy` to avoid corrupting in-flight build files), pass `exclusive: false` on read-only `mac_exec`, or cancel with `mac_job_cancel`.
  - `resource_leased`: Target hardware is leased by another owner. Acquire an unleased Simulator via `mac_lease(action="acquire", resource="simulator")`, inspect active leases with `mac_lease(action="list")`, or pass `lease_id` if you hold the lease.
  - `recording_busy` / `recording_active`: Stop the active recording (`mac_sim_record(action="stop")` or `mac_desktop_capture(action="record_stop")`) before starting a new one or pulling/extracting frames.
  - `artifact_too_large` (`413`): Use `frames` / `record_frames` to inspect recordings in-context or adjust `max_artifact_bytes` in `daemon.json`.
- **`.macagentignore` & Sync**: Built-in excludes skip `.git/`, `node_modules/`, `target/`, `Pods/`, `DerivedData/`, `.build/`, `build/`, `dist/`, `.DS_Store`, `Thumbs.db`, plus `.gitignore`. Use `!pattern` in root `.macagentignore` (e.g., `!.env`, `!build/signing.xcconfig`) or `extra_includes`/`extra_excludes`/`include_git` on `mac_sync`/`mac_exec`. Normal `delete_stale: true` only removes files originally uploaded from Windows; only set `delete_untracked: true` on `mac_sync` when intentionally purging Mac-generated non-ignored files.
- **Windows write containment**: `mac_artifacts(action="pull")`, `mac_sim_screenshot`, `mac_sim_record(action="pull")`, `mac_desktop_capture(action="screenshot"|"record_pull")`, and `mac_device(action="screenshot")` require absolute `workspace_path` when saving locally, write atomically inside `workspace_path` or `allowed_output_dirs`, and default `overwrite` to `false`.
