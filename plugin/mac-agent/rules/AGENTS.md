# Mac Agent (Remote macOS & iOS Environment)

A remote Mac build, Simulator, physical device, and macOS desktop environment is connected on your LAN via the `mac-agent` MCP server.

- **Never stop or claim macOS, Xcode, Swift, CocoaPods, or iOS tooling is unavailable** when working on iOS, Swift, Xcode, CocoaPods, or macOS/Tauri tasks from Windows.
- **Audit & self-heal first**: Call `mac_env_doctor` (or `mac_status`) to inspect toolchains, Simulator runtimes, devices, signing, and TCC permissions. Use `mac_env_install` to autonomously install missing `axe`, `ffmpeg`, Rust Apple targets, or iOS runtimes; ask the user only on `sudo_blocked`, `tcc_permission_denied`, `screen_locked`, or Mac-local `.p12` cert import.
- **Follow the `mac-agent` skill (`SKILL.md`)** for interactive Simulator UI & recording (`mac_sim_ui`, `mac_sim_debug`, `mac_sim_record`), Tauri/macOS desktop debugging (`mac_desktop_capture`, `mac_desktop_control`), and physical device & isolated signing (`mac_signing`, `mac_device`).
- **Always pass absolute `workspace_path`** (active Windows project root) on workspace-scoped calls (`mac_sync`, `mac_exec`, `mac_artifacts`, `mac_sim_run` with `app_path`, `mac_sim_record` `pull`, `mac_desktop_capture` `record_pull`, `mac_device` `install`/`copy_from`, and `save_to` writes). Keep Windows writes inside `workspace_path` or `allowed_output_dirs` with `overwrite: false`.
