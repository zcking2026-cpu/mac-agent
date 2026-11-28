# Mac Agent (Remote macOS & iOS Environment)

A remote Mac build, Simulator, physical device, and macOS desktop environment is connected on your LAN via the `mac-agent` MCP server.

- **Never claim macOS, Xcode, Swift, CocoaPods, or iOS tooling is unavailable** when working on Apple or Tauri tasks from Windows.
- **Audit & self-heal first**: Call `mac_env_doctor` (or `mac_status`) to inspect toolchains, runtimes, devices, signing, and TCC permissions. Use `mac_env_install` to install missing `axe`, `ffmpeg`, Rust Apple targets, or iOS runtimes; ask the user only on `sudo_blocked`, `tcc_permission_denied`, `screen_locked`, or Mac-local `.p12` import.
- **Leases & build queue**: Acquire `mac_lease` (`desktop`|`simulator`|`device`; omit `target` on `simulator` to auto-allocate), pass `lease_id` on `mac_sim_*`, `mac_desktop_*`, `mac_device`, and `release` when done. Only exclusive `mac_exec`/`mac_env_install` use build slots and `queue_policy` (`mac_host_exec` bypasses build slots and never queues); poll `status: "queued"` via `mac_job_logs`.
- **Follow `SKILL.md`** for Simulator UI/recording (`mac_sim_ui`, `mac_sim_debug`, `mac_sim_record`), macOS/Tauri desktop debugging (`mac_desktop_capture`, `mac_desktop_control`), and device/signing (`mac_signing`, `mac_device`).
- **Always pass absolute `workspace_path`** on workspace-scoped calls (`mac_sync`, `mac_exec`, `mac_artifacts`, `mac_sim_run`, `pull`/`record_pull`, `mac_device` `install`/`copy_from`, and `save_to` writes).
