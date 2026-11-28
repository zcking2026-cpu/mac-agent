package mcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/mac-agent/mac-agent/internal/client"
	"github.com/mac-agent/mac-agent/internal/protocol"
	"github.com/mac-agent/mac-agent/internal/security"
)

// RegisterMacAgentTools registers all 22 mac_* MCP tools (11 V1 + 10 V2 + 1 V3) on srv backed by cli.
func RegisterMacAgentTools(srv *Server, cli *client.Client) {
	if srv == nil || cli == nil {
		return
	}

	registerStatusTool(srv, cli)
	registerSyncTool(srv, cli)
	registerExecTool(srv, cli)
	registerJobLogsTool(srv, cli)
	registerJobCancelTool(srv, cli)
	registerArtifactsTool(srv, cli)
	registerSimListTool(srv, cli)
	registerSimRunTool(srv, cli)
	registerSimControlTool(srv, cli)
	registerSimScreenshotTool(srv, cli)
	registerSimLogsTool(srv, cli)
	registerV2Tools(srv, cli)
	registerV3Tools(srv, cli)
}

func registerStatusTool(srv *Server, cli *client.Client) {
	srv.RegisterTool(ToolDef{
		Name:        "mac_status",
		Description: "Check Mac daemon connectivity, OS/arch, Xcode/Swift/Rust/Node/CocoaPods toolchains, disk space, anti-sleep status, active/queued jobs, build concurrency, and active leases.",
		InputSchema: objectSchema(map[string]any{}, nil),
	}, func(ctx context.Context, _ json.RawMessage) (CallToolResult, error) {
		health, err := cli.Health(ctx)
		if err != nil {
			return CallToolResult{}, err
		}
		info, err := cli.Info(ctx)
		if err != nil {
			return CallToolResult{}, err
		}
		activeJobs := info.ActiveJobs
		if activeJobs == nil {
			activeJobs = []protocol.JobInfo{}
		}
		queuedJobs := info.QueuedJobs
		if queuedJobs == nil {
			queuedJobs = []protocol.JobInfo{}
		}
		activeLeases := info.ActiveLeases
		if activeLeases == nil {
			activeLeases = []protocol.LeaseInfo{}
		}
		return jsonResult(struct {
			OK            bool                      `json:"ok"`
			Version       string                    `json:"version"`
			OS            string                    `json:"os"`
			Arch          string                    `json:"arch"`
			Hostname      string                    `json:"hostname"`
			WorkspaceRoot string                    `json:"workspace_root"`
			DiskFreeBytes uint64                    `json:"disk_free_bytes"`
			Toolchains    protocol.ToolchainInfo    `json:"toolchains"`
			Sleep         protocol.SleepStatus      `json:"sleep"`
			ActiveJobs    []protocol.JobInfo        `json:"active_jobs"`
			QueuedJobs    []protocol.JobInfo        `json:"queued_jobs"`
			Concurrency   *protocol.ConcurrencyInfo `json:"concurrency,omitempty"`
			ActiveLeases  []protocol.LeaseInfo      `json:"active_leases"`
		}{
			OK:            health.OK,
			Version:       info.Version,
			OS:            info.OS,
			Arch:          info.Arch,
			Hostname:      info.Hostname,
			WorkspaceRoot: info.WorkspaceRoot,
			DiskFreeBytes: info.DiskFreeBytes,
			Toolchains:    info.Toolchains,
			Sleep:         info.Sleep,
			ActiveJobs:    activeJobs,
			QueuedJobs:    queuedJobs,
			Concurrency:   info.Concurrency,
			ActiveLeases:  activeLeases,
		})
	})
}

func registerSyncTool(srv *Server, cli *client.Client) {
	srv.RegisterTool(ToolDef{
		Name:        "mac_sync",
		Description: "Incrementally sync a local Windows workspace to the Mac daemon while preserving Mac-generated caches and lockfiles.",
		InputSchema: objectSchema(map[string]any{
			"workspace_path":   stringProp("Absolute path to the active Windows project root directory."),
			"workspace_id":     stringProp("Optional override for the Mac workspace ID."),
			"include_git":      boolProp("Include .git/ directory in sync (default false)."),
			"delete_stale":     boolProp("Delete files previously uploaded from Windows that no longer exist locally (default true)."),
			"delete_untracked": boolProp("Delete non-ignored Mac-generated files absent from Windows (still preserves excluded caches; default false)."),
			"extra_excludes":   stringArrayProp("Additional ignore patterns for this sync."),
			"extra_includes":   stringArrayProp("Additional force-include patterns (e.g. .env) overriding ignore rules."),
		}, []string{"workspace_path"}),
	}, func(ctx context.Context, raw json.RawMessage) (CallToolResult, error) {
		var args struct {
			WorkspacePath   string   `json:"workspace_path"`
			WorkspaceID     string   `json:"workspace_id"`
			IncludeGit      bool     `json:"include_git"`
			DeleteStale     *bool    `json:"delete_stale"`
			DeleteUntracked bool     `json:"delete_untracked"`
			ExtraExcludes   []string `json:"extra_excludes"`
			ExtraIncludes   []string `json:"extra_includes"`
		}
		if err := json.Unmarshal(raw, &args); err != nil {
			return toolErrorResult("invalid arguments: " + err.Error()), nil
		}
		wsPath, err := validateAbsWorkspacePath(args.WorkspacePath)
		if err != nil {
			return toolErrorResult(err.Error()), nil
		}
		res, err := cli.SyncWorkspace(ctx, wsPath, client.SyncOptions{
			WorkspaceID:     args.WorkspaceID,
			IncludeGit:      args.IncludeGit,
			DeleteStale:     args.DeleteStale,
			DeleteUntracked: args.DeleteUntracked,
			ExtraExcludes:   args.ExtraExcludes,
			ExtraIncludes:   args.ExtraIncludes,
		})
		if err != nil {
			return CallToolResult{}, err
		}
		return jsonResult(res)
	})
}

func registerExecTool(srv *Server, cli *client.Client) {
	srv.RegisterTool(ToolDef{
		Name:        "mac_exec",
		Description: "Run a build, test, or shell command inside the remote Mac workspace (optionally auto-syncing local changes first).",
		InputSchema: objectSchema(map[string]any{
			"workspace_path": stringProp("Absolute path to the active Windows project root directory."),
			"workspace_id":   stringProp("Optional override for the Mac workspace ID."),
			"command":        stringProp("Shell command string executed via Mac login shell (/bin/zsh -c). Mutually exclusive with argv."),
			"argv":           stringArrayProp("Explicit executable and argument list run without a shell. Mutually exclusive with command."),
			"subdir":         stringProp("Workspace-relative subdirectory to use as the working directory."),
			"env": map[string]any{
				"type":                 "object",
				"description":          "Optional environment variables for the command.",
				"additionalProperties": map[string]any{"type": "string"},
			},
			"timeout_sec":    intProp("Command timeout in seconds (default 900, max 3600)."),
			"exclusive":      boolProp("Hold exclusive per-workspace lock (default true; set false for read-only inspection)."),
			"wait_ms":        intProp("Milliseconds to wait before returning a running job_id (default 15000, max 30000)."),
			"queue_policy":   enumProp("Global build concurrency queue policy: 'auto' (default), 'wait', or 'fail_fast'.", []string{"auto", "wait", "fail_fast"}),
			"auto_sync":      boolProp("Run incremental mac_sync before executing the command (default true)."),
			"include_git":    boolProp("Include .git/ when auto_sync is enabled (default false)."),
			"extra_excludes": stringArrayProp("Additional ignore patterns passed to auto_sync."),
			"extra_includes": stringArrayProp("Additional force-include patterns passed to auto_sync."),
		}, []string{"workspace_path"}),
	}, func(ctx context.Context, raw json.RawMessage) (CallToolResult, error) {
		var args struct {
			WorkspacePath string            `json:"workspace_path"`
			WorkspaceID   string            `json:"workspace_id"`
			Command       string            `json:"command"`
			Argv          []string          `json:"argv"`
			Subdir        string            `json:"subdir"`
			Env           map[string]string `json:"env"`
			TimeoutSec    int               `json:"timeout_sec"`
			Exclusive     *bool             `json:"exclusive"`
			WaitMs        *int              `json:"wait_ms"`
			QueuePolicy   string            `json:"queue_policy"`
			AutoSync      *bool             `json:"auto_sync"`
			IncludeGit    bool              `json:"include_git"`
			ExtraExcludes []string          `json:"extra_excludes"`
			ExtraIncludes []string          `json:"extra_includes"`
		}
		if err := json.Unmarshal(raw, &args); err != nil {
			return toolErrorResult("invalid arguments: " + err.Error()), nil
		}

		wsID, err := requireWorkspaceID(args.WorkspacePath, args.WorkspaceID)
		if err != nil {
			return toolErrorResult(err.Error()), nil
		}

		hasCmd := strings.TrimSpace(args.Command) != ""
		hasArgv := len(args.Argv) > 0
		if !hasCmd && !hasArgv {
			return toolErrorResult("either command or argv is required"), nil
		}
		if hasCmd && hasArgv {
			return toolErrorResult("command and argv are mutually exclusive"), nil
		}

		autoSync := true
		if args.AutoSync != nil {
			autoSync = *args.AutoSync
		}

		waitMs := 15000
		if args.WaitMs != nil {
			waitMs = *args.WaitMs
		}

		var syncRes *protocol.SyncApplyResult
		if autoSync {
			res, syncErr := cli.SyncWorkspace(ctx, args.WorkspacePath, client.SyncOptions{
				WorkspaceID:   wsID,
				IncludeGit:    args.IncludeGit,
				ExtraExcludes: args.ExtraExcludes,
				ExtraIncludes: args.ExtraIncludes,
			})
			if syncErr != nil {
				return CallToolResult{}, syncErr
			}
			syncRes = &res
		}

		jobInfo, err := cli.StartJob(ctx, protocol.JobStartRequest{
			WorkspaceID: wsID,
			Command:     args.Command,
			Argv:        args.Argv,
			Subdir:      args.Subdir,
			Env:         args.Env,
			TimeoutSec:  args.TimeoutSec,
			Exclusive:   args.Exclusive,
			WaitMs:      waitMs,
			QueuePolicy: args.QueuePolicy,
		})
		if err != nil {
			return CallToolResult{}, err
		}

		return jsonResult(struct {
			Sync *protocol.SyncApplyResult `json:"sync,omitempty"`
			protocol.JobInfo
		}{
			Sync:    syncRes,
			JobInfo: jobInfo,
		})
	})
}

func registerJobLogsTool(srv *Server, cli *client.Client) {
	srv.RegisterTool(ToolDef{
		Name:        "mac_job_logs",
		Description: "Poll a remote job's status (including queued jobs reporting status='queued' and queue_position) and read incremental logs by byte offset or trailing line count.",
		InputSchema: objectSchema(map[string]any{
			"job_id":     stringProp("Job ID returned by mac_exec."),
			"offset":     intProp("Byte offset to read incrementally from."),
			"limit":      intProp("Maximum bytes to return (default 32768)."),
			"tail_lines": intProp("Return the trailing N lines (defaults to 200 when both offset and tail_lines are omitted)."),
			"wait_ms":    intProp("Long-poll duration in milliseconds waiting for new output or job completion (max 30000)."),
		}, []string{"job_id"}),
	}, func(ctx context.Context, raw json.RawMessage) (CallToolResult, error) {
		var args struct {
			JobID     string `json:"job_id"`
			Offset    *int64 `json:"offset"`
			Limit     *int   `json:"limit"`
			TailLines *int   `json:"tail_lines"`
			WaitMs    int    `json:"wait_ms"`
		}
		if err := json.Unmarshal(raw, &args); err != nil {
			return toolErrorResult("invalid arguments: " + err.Error()), nil
		}
		if strings.TrimSpace(args.JobID) == "" {
			return toolErrorResult("job_id is required"), nil
		}

		limit := 32768
		if args.Limit != nil {
			limit = *args.Limit
		}
		var offset int64
		if args.Offset != nil {
			offset = *args.Offset
		}
		tailLines := 0
		if args.TailLines != nil {
			tailLines = *args.TailLines
		} else if args.Offset == nil {
			tailLines = 200
		}

		resp, err := cli.GetJobLogs(ctx, args.JobID, offset, limit, tailLines, args.WaitMs)
		if err != nil {
			return CallToolResult{}, err
		}
		return jsonResult(resp)
	})
}

func registerJobCancelTool(srv *Server, cli *client.Client) {
	srv.RegisterTool(ToolDef{
		Name:        "mac_job_cancel",
		Description: "Cancel a queued or running remote job and terminate its process group.",
		InputSchema: objectSchema(map[string]any{
			"job_id": stringProp("Job ID to cancel."),
		}, []string{"job_id"}),
	}, func(ctx context.Context, raw json.RawMessage) (CallToolResult, error) {
		var args struct {
			JobID string `json:"job_id"`
		}
		if err := json.Unmarshal(raw, &args); err != nil {
			return toolErrorResult("invalid arguments: " + err.Error()), nil
		}
		if strings.TrimSpace(args.JobID) == "" {
			return toolErrorResult("job_id is required"), nil
		}
		resp, err := cli.CancelJob(ctx, args.JobID)
		if err != nil {
			return CallToolResult{}, err
		}
		return jsonResult(resp)
	})
}

func registerArtifactsTool(srv *Server, cli *client.Client) {
	srv.RegisterTool(ToolDef{
		Name:        "mac_artifacts",
		Description: "List remote build artifacts by glob or pull a file/bundle (.dmg, .app, .ipa, .xcresult, lockfile) to a guarded Windows path.",
		InputSchema: objectSchema(map[string]any{
			"workspace_path": stringProp("Absolute path to the active Windows project root directory."),
			"workspace_id":   stringProp("Optional override for the Mac workspace ID."),
			"action":         enumProp("Operation to perform: 'list' or 'pull'.", []string{"list", "pull"}),
			"glob":           stringProp("Workspace-relative glob pattern for action='list' (supports **, default '**/*')."),
			"remote_path":    stringProp("Workspace-relative file or directory path on Mac for action='pull'."),
			"save_to":        stringProp("Local Windows destination path inside workspace_path or allowed_output_dirs for action='pull'."),
			"archive":        enumProp("Archive mode for action='pull': 'auto' (default), 'zip', or 'none'.", []string{"auto", "zip", "none"}),
			"overwrite":      boolProp("Allow overwriting an existing local file at save_to (default false)."),
		}, []string{"workspace_path", "action"}),
	}, func(ctx context.Context, raw json.RawMessage) (CallToolResult, error) {
		var args struct {
			WorkspacePath string `json:"workspace_path"`
			WorkspaceID   string `json:"workspace_id"`
			Action        string `json:"action"`
			Glob          string `json:"glob"`
			RemotePath    string `json:"remote_path"`
			SaveTo        string `json:"save_to"`
			Archive       string `json:"archive"`
			Overwrite     bool   `json:"overwrite"`
		}
		if err := json.Unmarshal(raw, &args); err != nil {
			return toolErrorResult("invalid arguments: " + err.Error()), nil
		}

		wsID, err := requireWorkspaceID(args.WorkspacePath, args.WorkspaceID)
		if err != nil {
			return toolErrorResult(err.Error()), nil
		}

		switch strings.ToLower(strings.TrimSpace(args.Action)) {
		case "list":
			files, err := cli.ListFiles(ctx, wsID, args.Glob)
			if err != nil {
				return CallToolResult{}, err
			}
			return jsonResult(struct {
				WorkspaceID string                       `json:"workspace_id"`
				Files       []protocol.WorkspaceFileInfo `json:"files"`
			}{
				WorkspaceID: wsID,
				Files:       files,
			})
		case "pull":
			if strings.TrimSpace(args.RemotePath) == "" {
				return toolErrorResult("remote_path is required for action='pull'"), nil
			}
			if strings.TrimSpace(args.SaveTo) == "" {
				return toolErrorResult("save_to is required for action='pull'"), nil
			}
			meta, err := cli.PullArtifact(ctx, wsID, args.RemotePath, args.Archive, args.SaveTo, args.WorkspacePath, args.Overwrite)
			if err != nil {
				return CallToolResult{}, err
			}
			return jsonResult(meta)
		default:
			return toolErrorResult("action must be 'list' or 'pull'"), nil
		}
	})
}

func registerSimListTool(srv *Server, cli *client.Client) {
	srv.RegisterTool(ToolDef{
		Name:        "mac_sim_list",
		Description: "List available Apple Simulators on the Mac with UDID, device name, iOS runtime, and Booted/Shutdown state.",
		InputSchema: objectSchema(map[string]any{}, nil),
	}, func(ctx context.Context, _ json.RawMessage) (CallToolResult, error) {
		devices, err := cli.SimList(ctx)
		if err != nil {
			return CallToolResult{}, err
		}
		return jsonResult(struct {
			Devices []protocol.SimulatorDevice `json:"devices"`
		}{
			Devices: devices,
		})
	})
}

func registerSimRunTool(srv *Server, cli *client.Client) {
	srv.RegisterTool(ToolDef{
		Name:        "mac_sim_run",
		Description: "Boot an iOS Simulator headlessly (auto-selecting a booted or available iPhone if udid is omitted), optionally install a workspace .app, and launch bundle_id.",
		InputSchema: objectSchema(map[string]any{
			"udid":           stringProp("Target Simulator UDID. When omitted, auto-targets the leased simulator if lease_id is set, or prefers an unleased Booted/available iPhone."),
			"lease_id":       stringProp("Optional hardware lease ID from mac_lease (auto-renews lease TTL and prevents 409 resource_leased conflicts)."),
			"workspace_path": stringProp("Absolute Windows workspace path (required when app_path is provided)."),
			"workspace_id":   stringProp("Optional override for the Mac workspace ID when app_path is provided."),
			"app_path":       stringProp("Workspace-relative path to the .app bundle on Mac (e.g. DerivedData/Build/Products/Debug-iphonesimulator/MyApp.app)."),
			"bundle_id":      stringProp("iOS application bundle identifier to launch."),
			"args":           stringArrayProp("Optional launch arguments passed to the app."),
			"env": map[string]any{
				"type":                 "object",
				"description":          "Optional environment variables forwarded to the app (SIMCTL_CHILD_*).",
				"additionalProperties": map[string]any{"type": "string"},
			},
		}, []string{"bundle_id"}),
	}, func(ctx context.Context, raw json.RawMessage) (CallToolResult, error) {
		var args struct {
			UDID          string            `json:"udid"`
			LeaseID       string            `json:"lease_id"`
			WorkspacePath string            `json:"workspace_path"`
			WorkspaceID   string            `json:"workspace_id"`
			AppPath       string            `json:"app_path"`
			BundleID      string            `json:"bundle_id"`
			Args          []string          `json:"args"`
			Env           map[string]string `json:"env"`
		}
		if err := json.Unmarshal(raw, &args); err != nil {
			return toolErrorResult("invalid arguments: " + err.Error()), nil
		}
		ctx = client.WithLeaseID(ctx, args.LeaseID)
		if strings.TrimSpace(args.BundleID) == "" {
			return toolErrorResult("bundle_id is required"), nil
		}

		hasAppPath := strings.TrimSpace(args.AppPath) != ""
		var wsID string
		if hasAppPath {
			var err error
			wsID, err = requireWorkspaceID(args.WorkspacePath, args.WorkspaceID)
			if err != nil {
				return toolErrorResult(err.Error()), nil
			}
		} else if strings.TrimSpace(args.WorkspacePath) != "" {
			if _, err := validateAbsWorkspacePath(args.WorkspacePath); err != nil {
				return toolErrorResult(err.Error()), nil
			}
		}

		udid := strings.TrimSpace(args.UDID)
		var chosenDevice *protocol.SimulatorDevice
		if udid == "" {
			if strings.TrimSpace(args.LeaseID) != "" {
				udid = "booted"
			} else {
				devices, err := cli.SimList(ctx)
				if err != nil {
					return CallToolResult{}, err
				}
				chosen, err := selectUnleasedSimulator(ctx, cli, devices)
				if err != nil {
					return CallToolResult{}, err
				}
				udid = chosen.UDID
				chosenDevice = &chosen
			}
		}

		if err := cli.SimBoot(ctx, udid); err != nil {
			return CallToolResult{}, err
		}
		if hasAppPath {
			if err := cli.SimInstall(ctx, udid, wsID, args.AppPath); err != nil {
				return CallToolResult{}, err
			}
		}
		launchResp, err := cli.SimLaunch(ctx, udid, protocol.SimLaunchRequest{
			BundleID: args.BundleID,
			Args:     args.Args,
			Env:      args.Env,
		})
		if err != nil {
			return CallToolResult{}, err
		}

		summary := struct {
			UDID       string `json:"udid"`
			DeviceName string `json:"device_name,omitempty"`
			Runtime    string `json:"runtime,omitempty"`
			Installed  bool   `json:"installed"`
			AppPath    string `json:"app_path,omitempty"`
			BundleID   string `json:"bundle_id"`
			PID        int    `json:"pid"`
		}{
			UDID:      launchResp.UDID,
			Installed: hasAppPath,
			AppPath:   args.AppPath,
			BundleID:  launchResp.BundleID,
			PID:       launchResp.PID,
		}
		if chosenDevice != nil {
			summary.DeviceName = chosenDevice.Name
			summary.Runtime = chosenDevice.Runtime
		}
		return jsonResult(summary)
	})
}

func registerSimControlTool(srv *Server, cli *client.Client) {
	srv.RegisterTool(ToolDef{
		Name:        "mac_sim_control",
		Description: "Explicitly boot, shutdown, or terminate an app on an iOS Simulator.",
		InputSchema: objectSchema(map[string]any{
			"action":    enumProp("Lifecycle action: 'boot', 'shutdown', or 'terminate'.", []string{"boot", "shutdown", "terminate"}),
			"udid":      stringProp("Target Simulator UDID or 'booted'."),
			"bundle_id": stringProp("App bundle ID (required when action='terminate')."),
			"lease_id":  stringProp("Optional hardware lease ID from mac_lease (auto-renews lease TTL and prevents 409 resource_leased conflicts)."),
		}, []string{"action", "udid"}),
	}, func(ctx context.Context, raw json.RawMessage) (CallToolResult, error) {
		var args struct {
			Action   string `json:"action"`
			UDID     string `json:"udid"`
			BundleID string `json:"bundle_id"`
			LeaseID  string `json:"lease_id"`
		}
		if err := json.Unmarshal(raw, &args); err != nil {
			return toolErrorResult("invalid arguments: " + err.Error()), nil
		}
		ctx = client.WithLeaseID(ctx, args.LeaseID)
		udid := strings.TrimSpace(args.UDID)
		if udid == "" {
			return toolErrorResult("udid is required"), nil
		}

		action := strings.ToLower(strings.TrimSpace(args.Action))
		switch action {
		case "boot":
			if err := cli.SimBoot(ctx, udid); err != nil {
				return CallToolResult{}, err
			}
		case "shutdown":
			if err := cli.SimShutdown(ctx, udid); err != nil {
				return CallToolResult{}, err
			}
		case "terminate":
			if strings.TrimSpace(args.BundleID) == "" {
				return toolErrorResult("bundle_id is required when action='terminate'"), nil
			}
			if err := cli.SimTerminate(ctx, udid, args.BundleID); err != nil {
				return CallToolResult{}, err
			}
		default:
			return toolErrorResult("action must be 'boot', 'shutdown', or 'terminate'"), nil
		}

		return jsonResult(struct {
			OK       bool   `json:"ok"`
			Action   string `json:"action"`
			UDID     string `json:"udid"`
			BundleID string `json:"bundle_id,omitempty"`
		}{
			OK:       true,
			Action:   action,
			UDID:     udid,
			BundleID: args.BundleID,
		})
	})
}

func registerSimScreenshotTool(srv *Server, cli *client.Client) {
	srv.RegisterTool(ToolDef{
		Name:        "mac_sim_screenshot",
		Description: "Capture a PNG screenshot from an iOS Simulator (returning an MCP image block and optionally saving to a guarded Windows path).",
		InputSchema: objectSchema(map[string]any{
			"udid":           stringProp("Target Simulator UDID (defaults to 'booted')."),
			"lease_id":       stringProp("Optional hardware lease ID from mac_lease (auto-renews lease TTL and targets leased simulator when udid is 'booted')."),
			"save_to":        stringProp("Optional local Windows path to save the PNG (must be inside workspace_path or allowed_output_dirs)."),
			"workspace_path": stringProp("Absolute Windows workspace path (required when save_to is provided)."),
			"overwrite":      boolProp("Allow overwriting an existing file at save_to (default false)."),
		}, nil),
	}, func(ctx context.Context, raw json.RawMessage) (CallToolResult, error) {
		var args struct {
			UDID          string `json:"udid"`
			LeaseID       string `json:"lease_id"`
			SaveTo        string `json:"save_to"`
			WorkspacePath string `json:"workspace_path"`
			Overwrite     bool   `json:"overwrite"`
		}
		if err := json.Unmarshal(raw, &args); err != nil {
			return toolErrorResult("invalid arguments: " + err.Error()), nil
		}
		ctx = client.WithLeaseID(ctx, args.LeaseID)

		udid := strings.TrimSpace(args.UDID)
		if udid == "" {
			udid = "booted"
		}
		var wsPath string
		if strings.TrimSpace(args.SaveTo) != "" || strings.TrimSpace(args.WorkspacePath) != "" {
			var err error
			wsPath, err = validateAbsWorkspacePath(args.WorkspacePath)
			if err != nil {
				return toolErrorResult(err.Error()), nil
			}
		}

		pngBytes, savedPath, err := cli.SimScreenshot(ctx, udid, args.SaveTo, wsPath, args.Overwrite)
		if err != nil {
			return CallToolResult{}, err
		}

		return imageResult([][]byte{pngBytes}, struct {
			UDID    string `json:"udid"`
			Bytes   int    `json:"bytes"`
			SavedTo string `json:"saved_to,omitempty"`
		}{
			UDID:    udid,
			Bytes:   len(pngBytes),
			SavedTo: savedPath,
		})
	})
}

func registerSimLogsTool(srv *Server, cli *client.Client) {
	srv.RegisterTool(ToolDef{
		Name:        "mac_sim_logs",
		Description: "Fetch recent iOS Simulator unified console logs and matching crash report summaries.",
		InputSchema: objectSchema(map[string]any{
			"udid":         stringProp("Target Simulator UDID (defaults to 'booted')."),
			"lease_id":     stringProp("Optional hardware lease ID from mac_lease (auto-renews lease TTL and targets leased simulator when udid is 'booted')."),
			"last":         stringProp("Duration passed to `log show --last` (e.g. '2m', '5m', '1h'; defaults to '5m')."),
			"bundle_id":    stringProp("Optional app bundle ID filter for logs and crash reports."),
			"process_name": stringProp("Optional process name filter for logs and crash reports."),
		}, nil),
	}, func(ctx context.Context, raw json.RawMessage) (CallToolResult, error) {
		var args struct {
			UDID        string `json:"udid"`
			LeaseID     string `json:"lease_id"`
			Last        string `json:"last"`
			BundleID    string `json:"bundle_id"`
			ProcessName string `json:"process_name"`
		}
		if err := json.Unmarshal(raw, &args); err != nil {
			return toolErrorResult("invalid arguments: " + err.Error()), nil
		}
		ctx = client.WithLeaseID(ctx, args.LeaseID)
		udid := strings.TrimSpace(args.UDID)
		if udid == "" {
			udid = "booted"
		}
		resp, err := cli.SimLogs(ctx, udid, args.Last, args.BundleID, args.ProcessName)
		if err != nil {
			return CallToolResult{}, err
		}
		return jsonResult(resp)
	})
}

func selectDefaultSimulator(devices []protocol.SimulatorDevice) (protocol.SimulatorDevice, error) {
	available := make([]protocol.SimulatorDevice, 0, len(devices))
	for _, d := range devices {
		if d.IsAvailable {
			available = append(available, d)
		}
	}
	if len(available) == 0 {
		return protocol.SimulatorDevice{}, errors.New("no available iOS simulators found on Mac")
	}

	isIPhone := func(d protocol.SimulatorDevice) bool {
		return strings.Contains(strings.ToLower(d.Name), "iphone")
	}
	isBooted := func(d protocol.SimulatorDevice) bool {
		return strings.EqualFold(d.State, "Booted")
	}

	for _, d := range available {
		if isBooted(d) && isIPhone(d) {
			return d, nil
		}
	}
	for _, d := range available {
		if isIPhone(d) {
			return d, nil
		}
	}
	for _, d := range available {
		if isBooted(d) {
			return d, nil
		}
	}
	return available[0], nil
}

func validateAbsWorkspacePath(workspacePath string) (string, error) {
	trimmed := strings.TrimSpace(workspacePath)
	if trimmed == "" {
		return "", errors.New("workspace_path is required")
	}
	if !filepath.IsAbs(trimmed) {
		return "", fmt.Errorf("workspace_path %q must be an absolute path", workspacePath)
	}
	return trimmed, nil
}

func requireWorkspaceID(workspacePath, workspaceID string) (string, error) {
	wsPath, err := validateAbsWorkspacePath(workspacePath)
	if err != nil {
		return "", err
	}
	wsID := strings.TrimSpace(workspaceID)
	if wsID != "" {
		if err := security.ValidateWorkspaceID(wsID); err != nil {
			return "", err
		}
		return wsID, nil
	}
	return security.DeriveWorkspaceID(wsPath), nil
}

func jsonResult(v any) (CallToolResult, error) {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return CallToolResult{}, fmt.Errorf("marshal tool result: %w", err)
	}
	return CallToolResult{
		Content: []ContentBlock{
			{Type: "text", Text: string(raw)},
		},
	}, nil
}

func toolErrorResult(msg string) CallToolResult {
	return CallToolResult{
		IsError: true,
		Content: []ContentBlock{
			{Type: "text", Text: msg},
		},
	}
}

func clientErrorResult(err error) CallToolResult {
	var httpErr *client.HTTPError
	if errors.As(err, &httpErr) {
		if structured, ok := formatV3HTTPError(httpErr); ok {
			return toolErrorResult(structured)
		}
		if structured, ok := formatV2HTTPError(httpErr); ok {
			return toolErrorResult(structured)
		}
	}
	return toolErrorResult(err.Error())
}

func imageResult(pngBlobs [][]byte, summary any) (CallToolResult, error) {
	blocks := make([]ContentBlock, 0, len(pngBlobs)+1)
	for _, pngBytes := range pngBlobs {
		if len(pngBytes) == 0 {
			continue
		}
		blocks = append(blocks, ContentBlock{
			Type:     "image",
			Data:     base64.StdEncoding.EncodeToString(pngBytes),
			MimeType: "image/png",
		})
	}
	return imageBlocksResult(blocks, summary)
}

func imageBlocksResult(imageBlocks []ContentBlock, summary any) (CallToolResult, error) {
	metaJSON, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return CallToolResult{}, fmt.Errorf("marshal tool summary: %w", err)
	}
	blocks := make([]ContentBlock, 0, len(imageBlocks)+1)
	blocks = append(blocks, imageBlocks...)
	blocks = append(blocks, ContentBlock{
		Type: "text",
		Text: string(metaJSON),
	})
	return CallToolResult{Content: blocks}, nil
}

func objectSchema(props map[string]any, required []string) map[string]any {
	s := map[string]any{
		"type":       "object",
		"properties": props,
	}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func stringProp(desc string) map[string]any {
	return map[string]any{
		"type":        "string",
		"description": desc,
	}
}

func boolProp(desc string) map[string]any {
	return map[string]any{
		"type":        "boolean",
		"description": desc,
	}
}

func intProp(desc string) map[string]any {
	return map[string]any{
		"type":        "integer",
		"description": desc,
	}
}

func numberProp(desc string) map[string]any {
	return map[string]any{
		"type":        "number",
		"description": desc,
	}
}

func objectProp(desc string) map[string]any {
	return map[string]any{
		"type":                 "object",
		"description":          desc,
		"additionalProperties": true,
	}
}

func stringMapProp(desc string) map[string]any {
	return map[string]any{
		"type":                 "object",
		"description":          desc,
		"additionalProperties": map[string]any{"type": "string"},
	}
}

func enumProp(desc string, values []string) map[string]any {
	return map[string]any{
		"type":        "string",
		"description": desc,
		"enum":        values,
	}
}

func stringArrayProp(desc string) map[string]any {
	return map[string]any{
		"type":        "array",
		"description": desc,
		"items":       map[string]any{"type": "string"},
	}
}
