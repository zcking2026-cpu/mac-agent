package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/mac-agent/mac-agent/internal/client"
	"github.com/mac-agent/mac-agent/internal/protocol"
)

func registerV2Tools(srv *Server, cli *client.Client) {
	registerEnvDoctorTool(srv, cli)
	registerEnvInstallTool(srv, cli)
	registerHostExecTool(srv, cli)
	registerSimUITool(srv, cli)
	registerSimDebugTool(srv, cli)
	registerSimRecordTool(srv, cli)
	registerDeviceTool(srv, cli)
	registerSigningTool(srv, cli)
	registerDesktopCaptureTool(srv, cli)
	registerDesktopControlTool(srv, cli)
}

func registerEnvDoctorTool(srv *Server, cli *client.Client) {
	srv.RegisterTool(ToolDef{
		Name:        "mac_env_doctor",
		Description: "Run a deep audit of Mac toolchains, Xcode/SDKs/simulators, AXe/pymobiledevice3/ffmpeg, Rust Apple targets, physical devices, signing identities/build keychain, screen lock, TCC permissions, and actionable remediation specs.",
		InputSchema: objectSchema(map[string]any{}, nil),
	}, func(ctx context.Context, _ json.RawMessage) (CallToolResult, error) {
		resp, err := cli.EnvDoctor(ctx)
		if err != nil {
			return CallToolResult{}, err
		}
		return jsonResult(resp)
	})
}

func registerEnvInstallTool(srv *Server, cli *client.Client) {
	srv.RegisterTool(ToolDef{
		Name:        "mac_env_install",
		Description: "Autonomously install or provision Mac developer dependencies via allowlisted managers (brew, rustup, xcode, pipx, simctl) as an async job and auto-refresh daemon PATH on success.",
		InputSchema: objectSchema(map[string]any{
			"manager":     enumProp("Package manager or provisioning tool.", []string{"brew", "rustup", "xcode", "pipx", "simctl"}),
			"action":      stringProp("Optional manager action: brew ('install'|'upgrade'|'tap', default 'install'), rustup ('target_add'|'add'), xcode ('download_platform'), pipx ('install'), simctl ('create'|'runtime_list')."),
			"packages":    stringArrayProp("Packages, targets, Xcode platforms (iOS/macOS/visionOS/watchOS), or simctl arguments. Omit for simctl action='runtime_list'."),
			"wait_ms":      intProp("Milliseconds to wait before returning a running job_id (default 15000, max 30000)."),
			"timeout_sec":  intProp("Install timeout in seconds (default 1800, max 3600)."),
			"queue_policy": enumProp("Global build concurrency queue policy: 'auto' (default), 'wait', or 'fail_fast'.", []string{"auto", "wait", "fail_fast"}),
		}, []string{"manager"}),
	}, func(ctx context.Context, raw json.RawMessage) (CallToolResult, error) {
		var args struct {
			Manager     string   `json:"manager"`
			Action      string   `json:"action"`
			Packages    []string `json:"packages"`
			WaitMs      *int     `json:"wait_ms"`
			TimeoutSec  int      `json:"timeout_sec"`
			QueuePolicy string   `json:"queue_policy"`
		}
		if err := json.Unmarshal(raw, &args); err != nil {
			return toolErrorResult("invalid arguments: " + err.Error()), nil
		}
		if strings.TrimSpace(args.Manager) == "" {
			return toolErrorResult("manager is required"), nil
		}
		waitMs := 15000
		if args.WaitMs != nil {
			waitMs = *args.WaitMs
		}
		info, err := cli.EnvInstall(ctx, protocol.EnvInstallRequest{
			Manager:     args.Manager,
			Action:      args.Action,
			Packages:    args.Packages,
			WaitMs:      waitMs,
			TimeoutSec:  args.TimeoutSec,
			QueuePolicy: args.QueuePolicy,
		})
		if err != nil {
			return CallToolResult{}, err
		}
		return jsonResult(info)
	})
}

func registerHostExecTool(srv *Server, cli *client.Client) {
	srv.RegisterTool(ToolDef{
		Name:        "mac_host_exec",
		Description: "Run a policy-controlled, non-sudo, audit-logged diagnostic or host setup command on the Mac outside a project workspace (defaults cwd to $HOME).",
		InputSchema: objectSchema(map[string]any{
			"command":     stringProp("Shell command string executed via Mac login shell (/bin/zsh -c). Mutually exclusive with argv."),
			"argv":        stringArrayProp("Explicit executable and argument list run without a shell. Mutually exclusive with command."),
			"cwd":         stringProp("Optional working directory on the Mac (defaults to $HOME)."),
			"env":         stringMapProp("Optional environment variables for the command."),
			"timeout_sec": intProp("Command timeout in seconds (default 900, max 3600)."),
			"wait_ms":     intProp("Milliseconds to wait before returning a running job_id (default 15000, max 30000)."),
		}, nil),
	}, func(ctx context.Context, raw json.RawMessage) (CallToolResult, error) {
		var args struct {
			Command    string            `json:"command"`
			Argv       []string          `json:"argv"`
			Cwd        string            `json:"cwd"`
			Env        map[string]string `json:"env"`
			TimeoutSec int               `json:"timeout_sec"`
			WaitMs     *int              `json:"wait_ms"`
		}
		if err := json.Unmarshal(raw, &args); err != nil {
			return toolErrorResult("invalid arguments: " + err.Error()), nil
		}
		hasCmd := strings.TrimSpace(args.Command) != ""
		hasArgv := len(args.Argv) > 0
		if !hasCmd && !hasArgv {
			return toolErrorResult("either command or argv is required"), nil
		}
		if hasCmd && hasArgv {
			return toolErrorResult("command and argv are mutually exclusive"), nil
		}
		waitMs := 15000
		if args.WaitMs != nil {
			waitMs = *args.WaitMs
		}
		info, err := cli.HostExec(ctx, protocol.HostExecRequest{
			Command:    args.Command,
			Argv:       args.Argv,
			Cwd:        args.Cwd,
			Env:        args.Env,
			TimeoutSec: args.TimeoutSec,
			WaitMs:     waitMs,
		})
		if err != nil {
			return CallToolResult{}, err
		}
		return jsonResult(info)
	})
}

func registerSimUITool(srv *Server, cli *client.Client) {
	srv.RegisterTool(ToolDef{
		Name:        "mac_sim_ui",
		Description: "Interact with an iOS Simulator UI via AXe: read accessibility tree (describe_ui), tap by id/label/value/coordinates, swipe, type Unicode text, or press hardware buttons.",
		InputSchema: objectSchema(map[string]any{
			"udid":         stringProp("Target Simulator UDID (defaults to 'booted')."),
			"lease_id":     stringProp("Optional hardware lease ID from mac_lease (auto-renews lease TTL and prevents 409 resource_leased conflicts)."),
			"action":       enumProp("UI action to perform.", []string{"describe_ui", "tap", "swipe", "type", "button"}),
			"id":           stringProp("Accessibility identifier target for action='tap'."),
			"label":        stringProp("Accessibility label target for action='tap'."),
			"value":        stringProp("Accessibility value target for action='tap'."),
			"x":            numberProp("X coordinate in points (with y for action='tap', or optional point for action='describe_ui')."),
			"y":            numberProp("Y coordinate in points (with x for action='tap', or optional point for action='describe_ui')."),
			"count":        intProp("Optional tap count for action='tap'."),
			"hold":         numberProp("Optional press-and-hold duration in seconds for action='tap'."),
			"direction":    enumProp("Swipe direction or AXe scroll preset for action='swipe'.", []string{"up", "down", "left", "right", "scroll-up", "scroll-down", "scroll-left", "scroll-right"}),
			"inside_id":    stringProp("Optional container accessibility identifier for action='swipe'."),
			"inside_label": stringProp("Optional container accessibility label for action='swipe'."),
			"text":         stringProp("Text to type safely via stdin for action='type'."),
			"button":       enumProp("Hardware button for action='button'.", []string{"home", "lock", "side-button", "siri", "apple-pay"}),
			"duration":     numberProp("Optional button hold duration in seconds for action='button'."),
			"max_bytes":    intProp("Maximum UTF-8 bytes returned by action='describe_ui' (default 65536)."),
		}, []string{"action"}),
	}, func(ctx context.Context, raw json.RawMessage) (CallToolResult, error) {
		var args struct {
			UDID        string   `json:"udid"`
			LeaseID     string   `json:"lease_id"`
			Action      string   `json:"action"`
			ID          string   `json:"id"`
			Label       string   `json:"label"`
			Value       string   `json:"value"`
			X           *float64 `json:"x"`
			Y           *float64 `json:"y"`
			Count       int      `json:"count"`
			Hold        float64  `json:"hold"`
			Direction   string   `json:"direction"`
			InsideID    string   `json:"inside_id"`
			InsideLabel string   `json:"inside_label"`
			Text        string   `json:"text"`
			Button      string   `json:"button"`
			Duration    float64  `json:"duration"`
			MaxBytes    int      `json:"max_bytes"`
		}
		if err := json.Unmarshal(raw, &args); err != nil {
			return toolErrorResult("invalid arguments: " + err.Error()), nil
		}
		ctx = client.WithLeaseID(ctx, args.LeaseID)
		udid := defaultBootedUDID(args.UDID)
		if strings.TrimSpace(args.Action) == "" {
			return toolErrorResult("action is required"), nil
		}
		resp, err := cli.SimUI(ctx, udid, protocol.SimUIRequest{
			Action:      args.Action,
			ID:          args.ID,
			Label:       args.Label,
			Value:       args.Value,
			X:           args.X,
			Y:           args.Y,
			Count:       args.Count,
			Hold:        args.Hold,
			Direction:   args.Direction,
			InsideID:    args.InsideID,
			InsideLabel: args.InsideLabel,
			Text:        args.Text,
			Button:      args.Button,
			Duration:    args.Duration,
			MaxBytes:    args.MaxBytes,
		})
		if err != nil {
			return CallToolResult{}, err
		}
		return jsonResult(resp)
	})
}

func registerSimDebugTool(srv *Server, cli *client.Client) {
	srv.RegisterTool(ToolDef{
		Name:        "mac_sim_debug",
		Description: "Run native xcrun simctl debugging actions on an iOS Simulator: open deep-link URLs, simulate push notifications, grant/revoke/reset privacy permissions, toggle light/dark appearance, set clipboard, or simulate GPS location.",
		InputSchema: objectSchema(map[string]any{
			"udid":     stringProp("Target Simulator UDID (defaults to 'booted')."),
			"lease_id": stringProp("Optional hardware lease ID from mac_lease (auto-renews lease TTL and prevents 409 resource_leased conflicts)."),
			"action":   enumProp("Debug action to perform.", []string{"openurl", "push", "privacy", "appearance", "pbcopy", "location"}),
			"url":      stringProp("URL or deep link to open for action='openurl'."),
			"bundle_id": stringProp("App bundle ID (required for action='push', optional for action='privacy')."),
			"payload": objectProp("JSON push notification payload object (e.g. {'aps': {'alert': 'Hi'}}) for action='push'."),
			"privacy_action": enumProp("Permission operation for action='privacy'.", []string{"grant", "revoke", "reset"}),
			"service": enumProp("Privacy service for action='privacy'.", []string{
				"all", "calendar", "contacts-limited", "contacts", "location", "location-always",
				"photos-add", "photos", "media-library", "microphone", "motion", "reminders", "siri", "camera",
			}),
			"appearance":      enumProp("Simulator UI appearance for action='appearance'.", []string{"light", "dark"}),
			"text":            stringProp("Clipboard text to copy for action='pbcopy'."),
			"location_action": enumProp("Simulated location action for action='location'.", []string{"set", "clear"}),
			"latitude":        numberProp("Latitude in [-90, 90] for action='location' with location_action='set'."),
			"longitude":       numberProp("Longitude in [-180, 180] for action='location' with location_action='set'."),
		}, []string{"action"}),
	}, func(ctx context.Context, raw json.RawMessage) (CallToolResult, error) {
		var args struct {
			UDID           string         `json:"udid"`
			LeaseID        string         `json:"lease_id"`
			Action         string         `json:"action"`
			URL            string         `json:"url"`
			BundleID       string         `json:"bundle_id"`
			Payload        map[string]any `json:"payload"`
			PrivacyAction  string         `json:"privacy_action"`
			Service        string         `json:"service"`
			Appearance     string         `json:"appearance"`
			Text           string         `json:"text"`
			LocationAction string         `json:"location_action"`
			Latitude       *float64       `json:"latitude"`
			Longitude      *float64       `json:"longitude"`
		}
		if err := json.Unmarshal(raw, &args); err != nil {
			return toolErrorResult("invalid arguments: " + err.Error()), nil
		}
		ctx = client.WithLeaseID(ctx, args.LeaseID)
		udid := defaultBootedUDID(args.UDID)
		if strings.TrimSpace(args.Action) == "" {
			return toolErrorResult("action is required"), nil
		}
		resp, err := cli.SimDebug(ctx, udid, protocol.SimDebugRequest{
			Action:         args.Action,
			URL:            args.URL,
			BundleID:       args.BundleID,
			Payload:        args.Payload,
			PrivacyAction:  args.PrivacyAction,
			Service:        args.Service,
			Appearance:     args.Appearance,
			Text:           args.Text,
			LocationAction: args.LocationAction,
			Latitude:       args.Latitude,
			Longitude:      args.Longitude,
		})
		if err != nil {
			return CallToolResult{}, err
		}
		return jsonResult(resp)
	})
}

func registerSimRecordTool(srv *Server, cli *client.Client) {
	srv.RegisterTool(ToolDef{
		Name:        "mac_sim_record",
		Description: "Record iOS Simulator video headlessly to MP4 (start/stop/status), pull the finalized MP4 to a guarded Windows path (pull), or extract PNG keyframes as native MCP image blocks (frames).",
		InputSchema: objectSchema(map[string]any{
			"action":           enumProp("Recording operation to perform.", []string{"start", "stop", "status", "pull", "frames"}),
			"udid":             stringProp("Target Simulator UDID for action='start' (defaults to 'booted')."),
			"lease_id":         stringProp("Optional hardware lease ID from mac_lease (required for 'start'/'stop' when simulator is leased)."),
			"max_duration_sec": intProp("Maximum recording duration in seconds for action='start' (default 120, max 600)."),
			"recording_id":     stringProp("Recording ID returned by action='start' (required for 'stop', 'status', 'pull', 'frames')."),
			"workspace_path":   stringProp("Absolute Windows workspace path (required for action='pull')."),
			"save_to":          stringProp("Local Windows destination .mp4 path inside workspace_path or allowed_output_dirs (required for action='pull')."),
			"overwrite":        boolProp("Allow overwriting an existing local file at save_to for action='pull' (default false)."),
			"count":            intProp("Number of evenly spaced PNG keyframes to extract for action='frames' (1..8, default 4)."),
		}, []string{"action"}),
	}, func(ctx context.Context, raw json.RawMessage) (CallToolResult, error) {
		var args recordingToolArgs
		if err := json.Unmarshal(raw, &args); err != nil {
			return toolErrorResult("invalid arguments: " + err.Error()), nil
		}
		ctx = client.WithLeaseID(ctx, args.LeaseID)
		action := strings.ToLower(strings.TrimSpace(args.Action))
		if action == "start" {
			info, err := cli.SimRecordStart(ctx, defaultBootedUDID(args.UDID), args.MaxDurationSec)
			if err != nil {
				return CallToolResult{}, err
			}
			return jsonResult(info)
		}
		return handleRecordingLifecycleAction(ctx, cli, action, args)
	})
}

func registerDeviceTool(srv *Server, cli *client.Client) {
	srv.RegisterTool(ToolDef{
		Name:        "mac_device",
		Description: "List and debug physical iPhone/iPad devices connected to the Mac via xcrun devicectl (list, install, launch with optional console streaming to mac_job_logs, terminate, copy_from app data container) and optional pymobiledevice3 screenshot.",
		InputSchema: objectSchema(map[string]any{
			"action":             enumProp("Device operation to perform.", []string{"list", "install", "launch", "terminate", "copy_from", "screenshot"}),
			"device_id":          stringProp("Device identifier or UDID from action='list' (required for all actions except 'list')."),
			"lease_id":           stringProp("Optional hardware lease ID from mac_lease (auto-renews lease TTL and prevents 409 resource_leased conflicts)."),
			"workspace_path":     stringProp("Absolute Windows workspace path (required for 'install', 'copy_from', and 'screenshot' when save_to is set)."),
			"workspace_id":       stringProp("Optional override for the Mac workspace ID."),
			"app_path":           stringProp("Workspace-relative path to the signed .app or .ipa bundle on Mac for action='install'."),
			"bundle_id":          stringProp("App bundle ID (required for 'launch' and 'copy_from')."),
			"args":               stringArrayProp("Optional launch arguments for action='launch'."),
			"env":                stringMapProp("Optional environment variables for action='launch'."),
			"console":            boolProp("Stream console logs as an async job readable via mac_job_logs for action='launch' (default false)."),
			"terminate_existing": boolProp("Terminate an existing running instance before launching for action='launch'."),
			"wait_ms":            intProp("Milliseconds to wait when console=true for action='launch'."),
			"timeout_sec":        intProp("Timeout in seconds when console=true for action='launch'."),
			"pid":                intProp("Process ID to terminate for action='terminate'."),
			"source_path":        stringProp("Relative file/directory path inside appDataContainer for action='copy_from'."),
			"dest_path":          stringProp("Workspace-relative destination path on Mac for action='copy_from'."),
			"save_to":            stringProp("Optional local Windows path to save the PNG screenshot (inside workspace_path or allowed_output_dirs)."),
			"overwrite":          boolProp("Allow overwriting an existing local file at save_to for action='screenshot' (default false)."),
		}, []string{"action"}),
	}, func(ctx context.Context, raw json.RawMessage) (CallToolResult, error) {
		var args struct {
			Action            string            `json:"action"`
			DeviceID          string            `json:"device_id"`
			LeaseID           string            `json:"lease_id"`
			WorkspacePath     string            `json:"workspace_path"`
			WorkspaceID       string            `json:"workspace_id"`
			AppPath           string            `json:"app_path"`
			BundleID          string            `json:"bundle_id"`
			Args              []string          `json:"args"`
			Env               map[string]string `json:"env"`
			Console           bool              `json:"console"`
			TerminateExisting bool              `json:"terminate_existing"`
			WaitMs            int               `json:"wait_ms"`
			TimeoutSec        int               `json:"timeout_sec"`
			PID               int               `json:"pid"`
			SourcePath        string            `json:"source_path"`
			DestPath          string            `json:"dest_path"`
			SaveTo            string            `json:"save_to"`
			Overwrite         bool              `json:"overwrite"`
		}
		if err := json.Unmarshal(raw, &args); err != nil {
			return toolErrorResult("invalid arguments: " + err.Error()), nil
		}
		ctx = client.WithLeaseID(ctx, args.LeaseID)

		action := strings.ToLower(strings.TrimSpace(args.Action))
		if action == "list" {
			devs, err := cli.DeviceList(ctx)
			if err != nil {
				return CallToolResult{}, err
			}
			return jsonResult(struct {
				Devices []protocol.PhysicalDeviceInfo `json:"devices"`
			}{
				Devices: devs,
			})
		}

		deviceID := strings.TrimSpace(args.DeviceID)
		if deviceID == "" {
			return toolErrorResult(fmt.Sprintf("device_id is required for action=%q", action)), nil
		}

		switch action {
		case "install":
			wsID, err := requireWorkspaceID(args.WorkspacePath, args.WorkspaceID)
			if err != nil {
				return toolErrorResult(err.Error()), nil
			}
			if strings.TrimSpace(args.AppPath) == "" {
				return toolErrorResult("app_path is required for action='install'"), nil
			}
			resp, err := cli.DeviceInstall(ctx, deviceID, wsID, args.AppPath)
			if err != nil {
				return CallToolResult{}, err
			}
			return jsonResult(resp)

		case "launch":
			if strings.TrimSpace(args.BundleID) == "" {
				return toolErrorResult("bundle_id is required for action='launch'"), nil
			}
			resp, err := cli.DeviceLaunch(ctx, deviceID, protocol.DeviceLaunchRequest{
				BundleID:          args.BundleID,
				Args:              args.Args,
				Env:               args.Env,
				Console:           args.Console,
				TerminateExisting: args.TerminateExisting,
				WaitMs:            args.WaitMs,
				TimeoutSec:        args.TimeoutSec,
			})
			if err != nil {
				return CallToolResult{}, err
			}
			return jsonResult(resp)

		case "terminate":
			if args.PID <= 0 {
				return toolErrorResult("pid must be positive for action='terminate'"), nil
			}
			resp, err := cli.DeviceTerminate(ctx, deviceID, args.PID)
			if err != nil {
				return CallToolResult{}, err
			}
			return jsonResult(resp)

		case "copy_from":
			wsID, err := requireWorkspaceID(args.WorkspacePath, args.WorkspaceID)
			if err != nil {
				return toolErrorResult(err.Error()), nil
			}
			if strings.TrimSpace(args.BundleID) == "" {
				return toolErrorResult("bundle_id is required for action='copy_from'"), nil
			}
			if strings.TrimSpace(args.SourcePath) == "" {
				return toolErrorResult("source_path is required for action='copy_from'"), nil
			}
			if strings.TrimSpace(args.DestPath) == "" {
				return toolErrorResult("dest_path is required for action='copy_from'"), nil
			}
			resp, err := cli.DeviceCopyFrom(ctx, deviceID, protocol.DeviceCopyFromRequest{
				WorkspaceID: wsID,
				BundleID:    args.BundleID,
				SourcePath:  args.SourcePath,
				DestPath:    args.DestPath,
			})
			if err != nil {
				return CallToolResult{}, err
			}
			return jsonResult(resp)

		case "screenshot":
			wsPath, err := optionalSaveWorkspacePath(args.SaveTo, args.WorkspacePath)
			if err != nil {
				return toolErrorResult(err.Error()), nil
			}
			pngBytes, savedPath, err := cli.DeviceScreenshot(ctx, deviceID, args.SaveTo, wsPath, args.Overwrite)
			if err != nil {
				return CallToolResult{}, err
			}
			return imageResult([][]byte{pngBytes}, struct {
				DeviceID string `json:"device_id"`
				Bytes    int    `json:"bytes"`
				SavedTo  string `json:"saved_to,omitempty"`
			}{
				DeviceID: deviceID,
				Bytes:    len(pngBytes),
				SavedTo:  savedPath,
			})

		default:
			return toolErrorResult("action must be 'list', 'install', 'launch', 'terminate', 'copy_from', or 'screenshot'"), nil
		}
	})
}

func registerSigningTool(srv *Server, cli *client.Client) {
	srv.RegisterTool(ToolDef{
		Name:        "mac_signing",
		Description: "Inspect macOS code-signing identities and provisioning profiles, and manage the isolated mac-agent build keychain (Mac-local passphrase only; never touches login.keychain-db or accepts password parameters).",
		InputSchema: objectSchema(map[string]any{
			"action":      enumProp("Signing operation to perform.", []string{"status", "create_keychain", "unlock_keychain", "lock_keychain"}),
			"timeout_sec": intProp("Auto-lock timeout in seconds for 'create_keychain' or 'unlock_keychain' (default 1800)."),
		}, []string{"action"}),
	}, func(ctx context.Context, raw json.RawMessage) (CallToolResult, error) {
		var args struct {
			Action     string `json:"action"`
			TimeoutSec int    `json:"timeout_sec"`
		}
		// Reject any unexpected fields (especially password/passphrase) at the MCP boundary.
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&args); err != nil {
			return toolErrorResult("invalid arguments: " + err.Error()), nil
		}
		if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
			return toolErrorResult("invalid arguments: expected a single JSON object"), nil
		}

		action := strings.ToLower(strings.TrimSpace(args.Action))
		switch action {
		case "status":
			resp, err := cli.SigningStatus(ctx)
			if err != nil {
				return CallToolResult{}, err
			}
			return jsonResult(resp)
		case "create_keychain":
			resp, err := cli.SigningCreateKeychain(ctx, args.TimeoutSec)
			if err != nil {
				return CallToolResult{}, err
			}
			return jsonResult(resp)
		case "unlock_keychain":
			resp, err := cli.SigningUnlockKeychain(ctx, args.TimeoutSec)
			if err != nil {
				return CallToolResult{}, err
			}
			return jsonResult(resp)
		case "lock_keychain":
			resp, err := cli.SigningLockKeychain(ctx)
			if err != nil {
				return CallToolResult{}, err
			}
			return jsonResult(resp)
		default:
			return toolErrorResult("action must be 'status', 'create_keychain', 'unlock_keychain', or 'lock_keychain'"), nil
		}
	})
}

func registerDesktopCaptureTool(srv *Server, cli *client.Client) {
	srv.RegisterTool(ToolDef{
		Name:        "mac_desktop_capture",
		Description: "List on-screen macOS windows, capture display or window screenshots as MCP images, and record macOS desktop/window MP4 videos (for Tauri or native macOS apps when the screen is unlocked).",
		InputSchema: objectSchema(map[string]any{
			"action":           enumProp("Desktop capture operation to perform.", []string{"windows", "screenshot", "record_start", "record_stop", "record_status", "record_pull", "record_frames"}),
			"lease_id":         stringProp("Optional hardware lease ID from mac_lease (auto-renews lease TTL and required for mutating/recording actions when desktop is leased)."),
			"app_name":         stringProp("Optional case-insensitive app name filter for action='windows'."),
			"bundle_id":        stringProp("Optional case-insensitive bundle ID filter for action='windows'."),
			"window_id":        intProp("Target window ID from action='windows' for 'screenshot' or 'record_start' (mutually exclusive with display)."),
			"display":          intProp("Optional 1-based display index for action='screenshot' (mutually exclusive with window_id)."),
			"workspace_path":   stringProp("Absolute Windows workspace path (required for 'record_pull' and for 'screenshot' when save_to is set)."),
			"save_to":          stringProp("Local Windows path inside workspace_path or allowed_output_dirs (required for 'record_pull', optional for 'screenshot')."),
			"overwrite":        boolProp("Allow overwriting an existing local file at save_to (default false)."),
			"max_duration_sec": intProp("Maximum recording duration in seconds for action='record_start' (default 120, max 600)."),
			"recording_id":     stringProp("Recording ID returned by action='record_start' (required for 'record_stop', 'record_status', 'record_pull', 'record_frames')."),
			"count":            intProp("Number of evenly spaced PNG keyframes to extract for action='record_frames' (1..8, default 4)."),
		}, []string{"action"}),
	}, func(ctx context.Context, raw json.RawMessage) (CallToolResult, error) {
		var args struct {
			Action         string `json:"action"`
			LeaseID        string `json:"lease_id"`
			AppName        string `json:"app_name"`
			BundleID       string `json:"bundle_id"`
			WindowID       int    `json:"window_id"`
			Display        int    `json:"display"`
			WorkspacePath  string `json:"workspace_path"`
			SaveTo         string `json:"save_to"`
			Overwrite      bool   `json:"overwrite"`
			MaxDurationSec int    `json:"max_duration_sec"`
			RecordingID    string `json:"recording_id"`
			Count          int    `json:"count"`
		}
		if err := json.Unmarshal(raw, &args); err != nil {
			return toolErrorResult("invalid arguments: " + err.Error()), nil
		}
		ctx = client.WithLeaseID(ctx, args.LeaseID)

		action := strings.ToLower(strings.TrimSpace(args.Action))
		switch action {
		case "windows":
			wins, err := cli.DesktopWindows(ctx, args.AppName, args.BundleID)
			if err != nil {
				return CallToolResult{}, err
			}
			return jsonResult(struct {
				Windows []protocol.DesktopWindow `json:"windows"`
			}{
				Windows: wins,
			})

		case "screenshot":
			wsPath, err := optionalSaveWorkspacePath(args.SaveTo, args.WorkspacePath)
			if err != nil {
				return toolErrorResult(err.Error()), nil
			}
			pngBytes, savedPath, err := cli.DesktopScreenshot(ctx, args.WindowID, args.Display, args.SaveTo, wsPath, args.Overwrite)
			if err != nil {
				return CallToolResult{}, err
			}
			return imageResult([][]byte{pngBytes}, struct {
				WindowID int    `json:"window_id,omitempty"`
				Display  int    `json:"display,omitempty"`
				Bytes    int    `json:"bytes"`
				SavedTo  string `json:"saved_to,omitempty"`
			}{
				WindowID: args.WindowID,
				Display:  args.Display,
				Bytes:    len(pngBytes),
				SavedTo:  savedPath,
			})

		case "record_start":
			info, err := cli.DesktopRecordStart(ctx, protocol.DesktopRecordStartRequest{
				WindowID:       args.WindowID,
				MaxDurationSec: args.MaxDurationSec,
			})
			if err != nil {
				return CallToolResult{}, err
			}
			return jsonResult(info)

		case "record_stop", "record_status", "record_pull", "record_frames":
			return handleRecordingLifecycleAction(ctx, cli, strings.TrimPrefix(action, "record_"), recordingToolArgs{
				RecordingID:   args.RecordingID,
				WorkspacePath: args.WorkspacePath,
				SaveTo:        args.SaveTo,
				Overwrite:     args.Overwrite,
				Count:         args.Count,
			})

		default:
			return toolErrorResult("action must be 'windows', 'screenshot', 'record_start', 'record_stop', 'record_status', 'record_pull', or 'record_frames'"), nil
		}
	})
}

func registerDesktopControlTool(srv *Server, cli *client.Client) {
	srv.RegisterTool(ToolDef{
		Name:        "mac_desktop_control",
		Description: "Inspect macOS app Accessibility UI trees and automate desktop app lifecycle or mouse/keyboard events (requires unlocked Mac display and Accessibility TCC for UI tree and input actions).",
		InputSchema: objectSchema(map[string]any{
			"action":      enumProp("Desktop control action to perform.", []string{"ui_tree", "activate", "launch", "quit", "click", "double_click", "right_click", "move", "drag", "scroll", "type", "hotkey"}),
			"lease_id":    stringProp("Optional hardware lease ID from mac_lease (auto-renews lease TTL and prevents 409 resource_leased conflicts)."),
			"pid":         intProp("Target process PID (for 'ui_tree', 'activate', 'quit')."),
			"bundle_id":   stringProp("Target app bundle ID (for 'ui_tree', 'activate', 'launch', 'quit')."),
			"app_name":    stringProp("Target app name (for 'ui_tree', 'activate', 'launch', 'quit')."),
			"max_depth":   intProp("Maximum Accessibility tree depth for action='ui_tree' (1..12, default 6)."),
			"max_nodes":   intProp("Maximum Accessibility nodes for action='ui_tree' (1..500, default 200)."),
			"x":           numberProp("Screen-space X coordinate in logical points (required for click/double_click/right_click/move/drag start; optional for scroll)."),
			"y":           numberProp("Screen-space Y coordinate in logical points (required for click/double_click/right_click/move/drag start; optional for scroll)."),
			"to_x":        numberProp("Destination X coordinate in logical points for action='drag'."),
			"to_y":        numberProp("Destination Y coordinate in logical points for action='drag'."),
			"delta_x":     numberProp("Horizontal scroll delta for action='scroll'."),
			"delta_y":     numberProp("Vertical scroll delta for action='scroll'."),
			"text":        stringProp("UTF-8 text to type for action='type'."),
			"keys":        stringArrayProp("Key combination for action='hotkey' (modifiers: cmd, ctrl, alt, opt, shift, fn; plus one primary key)."),
			"duration_ms": intProp("Optional drag duration in milliseconds (0..30000) for action='drag'."),
		}, []string{"action"}),
	}, func(ctx context.Context, raw json.RawMessage) (CallToolResult, error) {
		var args struct {
			Action     string   `json:"action"`
			LeaseID    string   `json:"lease_id"`
			PID        int      `json:"pid"`
			BundleID   string   `json:"bundle_id"`
			AppName    string   `json:"app_name"`
			MaxDepth   int      `json:"max_depth"`
			MaxNodes   int      `json:"max_nodes"`
			X          *float64 `json:"x"`
			Y          *float64 `json:"y"`
			ToX        *float64 `json:"to_x"`
			ToY        *float64 `json:"to_y"`
			DeltaX     float64  `json:"delta_x"`
			DeltaY     float64  `json:"delta_y"`
			Text       string   `json:"text"`
			Keys       []string `json:"keys"`
			DurationMs int      `json:"duration_ms"`
		}
		if err := json.Unmarshal(raw, &args); err != nil {
			return toolErrorResult("invalid arguments: " + err.Error()), nil
		}
		ctx = client.WithLeaseID(ctx, args.LeaseID)

		action := strings.ToLower(strings.TrimSpace(args.Action))
		if action == "" {
			return toolErrorResult("action is required"), nil
		}
		if action == "ui_tree" {
			resp, err := cli.DesktopUITree(ctx, protocol.DesktopUITreeRequest{
				PID:      args.PID,
				BundleID: args.BundleID,
				AppName:  args.AppName,
				MaxDepth: args.MaxDepth,
				MaxNodes: args.MaxNodes,
			})
			if err != nil {
				return CallToolResult{}, err
			}
			return jsonResult(resp)
		}

		resp, err := cli.DesktopControl(ctx, protocol.DesktopControlRequest{
			Action:     action,
			PID:        args.PID,
			BundleID:   args.BundleID,
			AppName:    args.AppName,
			X:          args.X,
			Y:          args.Y,
			ToX:        args.ToX,
			ToY:        args.ToY,
			DeltaX:     args.DeltaX,
			DeltaY:     args.DeltaY,
			Text:       args.Text,
			Keys:       args.Keys,
			DurationMs: args.DurationMs,
		})
		if err != nil {
			return CallToolResult{}, err
		}
		return jsonResult(resp)
	})
}

type recordingToolArgs struct {
	Action         string `json:"action"`
	UDID           string `json:"udid"`
	LeaseID        string `json:"lease_id"`
	MaxDurationSec int    `json:"max_duration_sec"`
	RecordingID    string `json:"recording_id"`
	WorkspacePath  string `json:"workspace_path"`
	SaveTo         string `json:"save_to"`
	Overwrite      bool   `json:"overwrite"`
	Count          int    `json:"count"`
}

func handleRecordingLifecycleAction(ctx context.Context, cli *client.Client, op string, args recordingToolArgs) (CallToolResult, error) {
	recID := strings.TrimSpace(args.RecordingID)
	if recID == "" && (op == "stop" || op == "status" || op == "pull" || op == "frames") {
		return toolErrorResult(fmt.Sprintf("recording_id is required for action=%q", op)), nil
	}

	switch op {
	case "stop":
		info, err := cli.RecordingStop(ctx, recID)
		if err != nil {
			return CallToolResult{}, err
		}
		return jsonResult(info)

	case "status":
		info, err := cli.RecordingGet(ctx, recID)
		if err != nil {
			return CallToolResult{}, err
		}
		return jsonResult(info)

	case "pull":
		wsPath, err := validateAbsWorkspacePath(args.WorkspacePath)
		if err != nil {
			return toolErrorResult(err.Error()), nil
		}
		if strings.TrimSpace(args.SaveTo) == "" {
			return toolErrorResult("save_to is required for pull"), nil
		}
		res, err := cli.RecordingDownload(ctx, recID, args.SaveTo, wsPath, args.Overwrite)
		if err != nil {
			return CallToolResult{}, err
		}
		return jsonResult(res)

	case "frames":
		resp, err := cli.RecordingFrames(ctx, recID, args.Count)
		if err != nil {
			return CallToolResult{}, err
		}
		type frameMeta struct {
			Index        int     `json:"index"`
			TimestampSec float64 `json:"timestamp_sec,omitempty"`
			MimeType     string  `json:"mime_type"`
		}
		blocks := make([]ContentBlock, 0, len(resp.Frames))
		metas := make([]frameMeta, 0, len(resp.Frames))
		for _, f := range resp.Frames {
			mime := f.MIMEType
			if strings.TrimSpace(mime) == "" {
				mime = "image/png"
			}
			if strings.TrimSpace(f.DataBase64) != "" {
				blocks = append(blocks, ContentBlock{
					Type:     "image",
					Data:     f.DataBase64,
					MimeType: mime,
				})
			}
			metas = append(metas, frameMeta{
				Index:        f.Index,
				TimestampSec: f.TimestampSec,
				MimeType:     mime,
			})
		}
		return imageBlocksResult(blocks, struct {
			RecordingID string      `json:"recording_id"`
			FrameCount  int         `json:"frame_count"`
			Frames      []frameMeta `json:"frames"`
		}{
			RecordingID: resp.RecordingID,
			FrameCount:  len(resp.Frames),
			Frames:      metas,
		})

	default:
		return toolErrorResult("unsupported recording action: " + op), nil
	}
}

func defaultBootedUDID(udid string) string {
	trimmed := strings.TrimSpace(udid)
	if trimmed == "" {
		return "booted"
	}
	return trimmed
}

func optionalSaveWorkspacePath(saveTo, workspacePath string) (string, error) {
	if strings.TrimSpace(saveTo) == "" && strings.TrimSpace(workspacePath) == "" {
		return "", nil
	}
	return validateAbsWorkspacePath(workspacePath)
}

func formatV2HTTPError(httpErr *client.HTTPError) (string, bool) {
	if httpErr == nil {
		return "", false
	}

	type errorEnvelope struct {
		Error             string                      `json:"error"`
		Code              string                      `json:"code"`
		Hint              string                      `json:"hint,omitempty"`
		Blocking          *protocol.BlockingInfo      `json:"blocking,omitempty"`
		Active            *protocol.RecordingInfo     `json:"active,omitempty"`
		Dependency        string                      `json:"dependency,omitempty"`
		InstallHint       *protocol.EnvInstallRequest `json:"install_hint,omitempty"`
		Permission        string                      `json:"permission,omitempty"`
		ResponsibleBinary string                      `json:"responsible_binary,omitempty"`
		Instructions      string                      `json:"instructions,omitempty"`
	}

	env := errorEnvelope{
		Error: httpErr.Error(),
		Code:  httpErr.APIError.Code,
	}

	switch {
	case httpErr.StatusCode == http.StatusFailedDependency && httpErr.APIError.Code == "missing_dependency":
		dep, hint, hasDep := httpErr.MissingDependencyInfo()
		env.Dependency = dep
		if hasDep && strings.TrimSpace(hint.Manager) != "" {
			env.InstallHint = &hint
		}
		if dep != "" {
			env.Hint = fmt.Sprintf("Missing Mac dependency %q. Install it by calling mac_env_install with the provided install_hint, then retry.", dep)
		} else {
			env.Hint = "Missing Mac dependency. Call mac_env_install with install_hint (or run mac_env_doctor), then retry."
		}

	case httpErr.StatusCode == http.StatusForbidden && httpErr.APIError.Code == "sudo_blocked":
		env.Hint = "Privileged command blocked by Mac daemon policy (block_sudo=true). Ask the user to run this privileged step directly on the Mac."

	case httpErr.StatusCode == http.StatusForbidden && httpErr.APIError.Code == "tcc_permission_denied":
		perm, bin, instr, _ := httpErr.TCCDeniedInfo()
		env.Permission = perm
		env.ResponsibleBinary = bin
		env.Instructions = instr
		if bin != "" {
			env.Hint = fmt.Sprintf("macOS TCC permission (%s) is missing for %s. Ask the user to grant it in System Settings -> Privacy & Security.", perm, bin)
		} else {
			env.Hint = "macOS TCC permission denied. Ask the user to grant Accessibility / Screen Recording in System Settings -> Privacy & Security."
		}

	case httpErr.StatusCode == http.StatusForbidden && httpErr.APIError.Code == "forbidden":
		env.Hint = "Operation denied by Mac daemon policy. Check allow_host_exec / allow_env_install in daemon.json."

	case httpErr.StatusCode == http.StatusConflict && httpErr.APIError.Code == "screen_locked":
		env.Hint = "macOS screen is locked. Unlock the Mac display to capture or drive desktop GUI, or use headless tools (mac_exec, mac_sim_ui, mac_sim_record, mac_device) instead."

	case httpErr.StatusCode == http.StatusNotFound && httpErr.APIError.Code == "window_not_found":
		env.Hint = "Target desktop window no longer exists or cannot be captured. Call mac_desktop_capture(action='windows') to refresh window_id, or omit window_id / specify display to capture the full display."

	case httpErr.StatusCode == http.StatusConflict && httpErr.APIError.Code == "recording_busy":
		if active, ok := httpErr.ActiveRecordingInfo(); ok {
			env.Active = &active
		}
		env.Hint = "A recording is already active on this target. Stop it with mac_sim_record(action='stop') or mac_desktop_capture(action='record_stop') before starting a new recording."

	case httpErr.StatusCode == http.StatusConflict && httpErr.APIError.Code == "recording_active":
		env.Hint = "Recording is still active and not yet finalized. Call mac_sim_record(action='stop') or mac_desktop_capture(action='record_stop') first, then retry."

	case httpErr.StatusCode == http.StatusConflict:
		if blocking, hasBlocking := httpErr.BlockingInfo(); hasBlocking {
			env.Blocking = &blocking
		}
		env.Hint = "Workspace is locked by an active operation. Poll with mac_job_logs or stop it with mac_job_cancel."

	case httpErr.StatusCode == http.StatusRequestEntityTooLarge:
		env.Hint = "Artifact exceeds daemon max_artifact_bytes limit. Use action='frames'/'record_frames' to inspect keyframes or increase max_artifact_bytes in daemon.json."

	default:
		return "", false
	}

	raw, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return "", false
	}
	return string(raw), true
}
