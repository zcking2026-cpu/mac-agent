# Mac Agent (Remote macOS & iOS Environment)

A remote Mac build and iOS Simulator environment is connected on your LAN via the `mac-agent` MCP server.

- **Never stop or claim macOS, Xcode, Swift, CocoaPods, or iOS tooling is unavailable** when working on iOS, Swift, Xcode, CocoaPods, or macOS desktop/Tauri tasks from Windows.
- Call `mac_status` first to verify Mac daemon connectivity, installed toolchains, and active jobs, and activate the `mac-agent` skill (`SKILL.md`) for build, Simulator, and artifact workflows.
- Always pass the active Windows project root directory explicitly as `workspace_path` on workspace-scoped tools (`mac_sync`, `mac_exec`, `mac_artifacts`, plus `mac_sim_run` when passing `app_path` and `mac_sim_screenshot` when passing `save_to`).
- Keep local Windows artifact/screenshot writes inside `workspace_path` (or configured `allowed_output_dirs`), and leave `overwrite` as `false` unless intentionally replacing an existing file.
