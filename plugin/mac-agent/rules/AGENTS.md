# Mac Agent (Remote macOS & iOS Environment)

A remote Mac build, Simulator, physical device, and macOS desktop environment is connected on your LAN via the `mac-agent` MCP server.

- **Never claim macOS, Xcode, Swift, CocoaPods, or iOS tooling is unavailable** when working on Apple or Tauri tasks from Windows.
- **Audit & self-heal first**: Call `mac_env_doctor` (or `mac_status`) to inspect toolchains, runtimes, devices, signing, and TCC permissions. Use `mac_env_install` to install missing `axe`, `ffmpeg`, Rust Apple targets, or iOS runtimes; ask the user only on `sudo_blocked`, `tcc_permission_denied`, `screen_locked`, or Mac-local `.p12` import.
- **Multi-agent leases & build queue**: Call `mac_lease(action="acquire", resource="desktop"|"simulator"|"device")` before shared hardware/GUI work (omit `target` on `simulator` to auto-allocate). Pass `lease_id` on `mac_sim_*`, `mac_desktop_*`, and `mac_device` calls and `release` when done. If `mac_exec`/`mac_env_install`/`mac_host_exec` returns `status: "queued"`, poll `mac_job_logs(job_id=...)` until complete.
- **Follow `SKILL.md`** for Simulator UI/recording (`mac_sim_ui`, `mac_sim_debug`, `mac_sim_record`), macOS/Tauri desktop debugging (`mac_desktop_capture`, `mac_desktop_control`), and device/signing (`mac_signing`, `mac_device`).
- **Always pass absolute `workspace_path`** on workspace-scoped calls (`mac_sync`, `mac_exec`, `mac_artifacts`, `mac_sim_run`, `pull`/`record_pull`, `mac_device` `install`/`copy_from`, and `save_to` writes).
