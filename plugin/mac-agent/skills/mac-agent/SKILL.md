---
name: mac-agent
description: Offloads iOS, Swift, Xcode, CocoaPods, and macOS/Tauri builds, incremental workspace sync, artifact retrieval, and headless iOS Simulator testing/screenshots to a LAN Mac daemon (`mac-agentd`). Use whenever working on Windows for Apple-ecosystem builds, Simulator runs, or macOS packaging.
---

# Mac Agent Remote Build & Simulator Runbook

Always start by checking `mac_status` (verifies connectivity, `toolchains`, `disk_free_bytes`, `sleep`, and `active_jobs`). Every workspace-scoped call (`mac_sync`, `mac_exec`, `mac_artifacts`, `mac_sim_run` with `app_path`, `mac_sim_screenshot` with `save_to`) requires the active Windows project root directory as `workspace_path`.

## 1. iOS Xcode Build & Visual Simulator Debug Loop

1. **Pre-flight**: Call `mac_status` to confirm `toolchains.xcode` and `toolchains.simctl` are present.
2. **CocoaPods (if `Podfile` exists)**: Run `mac_exec` with `command: "pod install"` (set `subdir` if inside a subfolder such as `"ios"`). Mac-generated `Pods/`, `Podfile.lock`, and `*.xcworkspace` are preserved automatically across future `auto_sync` calls.
3. **Build with workspace-local DerivedData**: Always pass `-derivedDataPath ./DerivedData` so `.app` and `.xcresult` outputs stay inside the contained Mac workspace:
   - `mac_exec(workspace_path="D:\\Path\\To\\Project", command="xcodebuild -scheme MyApp -destination 'generic/platform=iOS Simulator' -derivedDataPath ./DerivedData build")` (use `-workspace MyApp.xcworkspace` or `-project MyApp.xcodeproj`).
4. **Locate `.app` if needed**: `mac_artifacts(workspace_path=..., action="list", glob="DerivedData/Build/Products/**/*.app")`.
5. **Boot, install, and launch headlessly**:
   - Optionally call `mac_sim_list` to pick a specific simulator `udid`, or omit `udid` on `mac_sim_run` to auto-select a booted/available iPhone.
   - `mac_sim_run(workspace_path=..., app_path="DerivedData/Build/Products/Debug-iphonesimulator/MyApp.app", bundle_id="com.example.MyApp")` (supports optional `udid`, `args`, `env`).
6. **Visual inspection & log debugging**:
   - Call `mac_sim_screenshot(udid="booted")` — returns an inline `image/png` block directly for visual inspection without needing to save a file. Only pass `save_to` (+ `workspace_path`, optional `overwrite`) when asked to persist a PNG on Windows.
   - Call `mac_sim_logs(udid="booted", last="5m", bundle_id="com.example.MyApp")` (or `process_name`) to inspect recent console output and `DiagnosticReports` crash summaries.
7. **Iterate**: Edit code on Windows, re-run `mac_exec` (`auto_sync: true` by default uploads only changed files), use `mac_sim_control(action="terminate", udid="booted", bundle_id=...)` if needed, then re-run `mac_sim_run` and `mac_sim_screenshot`.

## 2. Tauri / macOS Build & Artifact Retrieval Loop

1. **Fast compile check**: `mac_exec(workspace_path=..., command="cargo check", subdir="src-tauri")` (or `pnpm tauri build --debug`). Fix compiler errors on Windows; subsequent `mac_exec` calls incrementally sync edits while preserving Mac `target/` and `node_modules/`.
2. **Release bundle**: `mac_exec(workspace_path=..., command="pnpm tauri build", timeout_sec=1800)` (or `cargo tauri build`; `timeout_sec` max is `3600`).
3. **Discover outputs**: `mac_artifacts(workspace_path=..., action="list", glob="src-tauri/target/release/bundle/**/*")`.
4. **Pull to Windows**:
   - Single file (`.dmg`, `Cargo.lock`, `Podfile.lock`): `mac_artifacts(workspace_path=..., action="pull", remote_path="src-tauri/target/release/bundle/dmg/MyApp.dmg", save_to="dist/MyApp.dmg")`.
   - Directory bundle (`.app`, `.xcresult`): `archive: "auto"` (default) or `"zip"` downloads a zip archive cleanly (`save_to="dist/MyApp.app.zip"`).
   - `save_to` must resolve inside `workspace_path` or `allowed_output_dirs` in `~/.config/mac-agent/client.json`. `overwrite` defaults to `false`; pass `overwrite: true` explicitly to replace an existing file.

## 3. Long-Running Jobs, `409` Conflicts & Cancellation

- `mac_exec` waits up to `wait_ms` (default `15000`, max `30000`). If the build is still running, it returns `status: "running"`, `job_id`, initial `output`, and `next_offset`.
- **Stream logs**: Poll `mac_job_logs(job_id=..., offset=next_offset, wait_ms=15000)` repeatedly until `status != "running"` and `eof == true`. Omit `offset` to use `tail_lines` (defaults to `200` when both `offset` and `tail_lines` are omitted; `limit` defaults to `32768`).
- **`409` `workspace_busy` conflict**: Exclusive `mac_exec` (`exclusive: true` default) and `mac_sync` fail fast when an active exclusive job or sync holds the workspace lock, returning `blocking` (`blocking_kind`, `blocking_job_id`, `command`, `started_at`). Either poll `blocking_job_id` via `mac_job_logs`, pass `exclusive: false` on read-only commands, or cancel with `mac_job_cancel(job_id=...)`.

## 4. Troubleshooting & V1 Boundaries

- **Unreachable Mac / sleep drops**: Screen lock keeps the `Aqua` `LaunchAgent` and `xcrun simctl` working, but system sleep or lid-close sleep pauses networking. Verify AC power, `keep_awake` (`caffeinate -s`), `pmset` (`sleep 0` on AC), and `mac-agentd doctor` / `mac-agentd status` on Mac, or `mac-agent-mcp.exe check` on Windows.
- **Missing files on Mac (`.macagentignore`)**: Built-in excludes skip `.git/`, `node_modules/`, `target/`, `Pods/`, `DerivedData/`, `.build/`, `build/`, `dist/`, `.DS_Store`, `Thumbs.db`, plus `.gitignore` entries. Add `!pattern` force-include lines to root `.macagentignore` (e.g., `!.env`, `!ios/GoogleService-Info.plist`, or anchored `!build/keep.txt` to pierce an excluded folder) or pass `extra_includes` / `extra_excludes` on `mac_sync` / `mac_exec`. Pass `include_git: true` if a build script needs `.git/`.
- **Stale Mac-generated files**: Normal sync (`delete_stale: true`) only deletes files previously synced from Windows. Only pass `delete_untracked: true` on `mac_sync` when intentionally purging Mac-generated non-ignored files (caches remain preserved).
- **V1 vs Phase 2 boundaries**: Headless iOS Simulators work while the Mac screen is locked; real macOS desktop GUI window screenshots/automation while screen-locked are unsupported in V1. Physical iPhone/iPad debugging (`xcrun devicectl`) and isolated build-keychain signing (`/v1/devices/*`, `/v1/signing/*`, returning `501` `not_implemented`) are reserved for Phase 2.
