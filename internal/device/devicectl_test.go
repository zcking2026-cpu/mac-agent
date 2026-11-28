package device

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/mac-agent/mac-agent/internal/jobs"
	"github.com/mac-agent/mac-agent/internal/protocol"
	"github.com/mac-agent/mac-agent/internal/simulator"
)

type recordedCall struct {
	name string
	args []string
}

type mockRunner struct {
	calls   []recordedCall
	handler func(call recordedCall) (stdout, stderr []byte, err error)
}

func (m *mockRunner) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	argsCopy := append([]string(nil), args...)
	call := recordedCall{name: name, args: argsCopy}
	m.calls = append(m.calls, call)
	if m.handler != nil {
		return m.handler(call)
	}
	return nil, nil, nil
}

func TestDevicectlListParsesJSONAndCleansTempFile(t *testing.T) {
	const sampleJSON = `{
  "info": {
    "outcome": "success"
  },
  "result": {
    "devices": [
      {
        "identifier": "11111111-2222-3333-4444-555555555555",
        "hardwareProperties": {
          "udid": "00008130-001122334455001E",
          "marketingName": "iPhone 15 Pro",
          "productType": "iPhone16,1",
          "platform": "iOS"
        },
        "deviceProperties": {
          "name": "Dev iPhone",
          "osVersionNumber": "17.5.1",
          "developerModeStatus": "enabled"
        },
        "connectionProperties": {
          "transportType": "wired",
          "pairingState": "paired"
        }
      },
      {
        "identifier": "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
        "hardwareProperties": {
          "udid": "00008112-00AABBCCDD112233",
          "productType": "iPad14,3",
          "platform": "iOS"
        },
        "deviceProperties": {
          "name": "Lab iPad",
          "osVersionNumber": "18.0",
          "developerModeStatus": "disabled"
        },
        "connectionProperties": {
          "transportType": "localNetwork",
          "pairingState": "unpaired"
        }
      }
    ]
  }
}`

	var jsonOutPath string
	runner := &mockRunner{
		handler: func(call recordedCall) ([]byte, []byte, error) {
			if call.name != "xcrun" {
				return nil, nil, fmt.Errorf("unexpected binary %q", call.name)
			}
			if len(call.args) != 5 || call.args[0] != "devicectl" || call.args[1] != "list" || call.args[2] != "devices" || call.args[3] != "--json-output" {
				return nil, nil, fmt.Errorf("unexpected args: %v", call.args)
			}
			jsonOutPath = call.args[4]
			if err := os.WriteFile(jsonOutPath, []byte(sampleJSON), 0o600); err != nil {
				return nil, nil, err
			}
			return nil, nil, nil
		},
	}

	drv := NewExecDriver(t.TempDir(), runner, nil, nil)
	devices, err := drv.List(context.Background())
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}

	want := []protocol.PhysicalDeviceInfo{
		{
			Identifier:     "11111111-2222-3333-4444-555555555555",
			UDID:           "00008130-001122334455001E",
			Name:           "Dev iPhone",
			Model:          "iPhone 15 Pro",
			OSVersion:      "17.5.1",
			ConnectionType: "wired",
			PairingState:   "paired",
			DeveloperMode:  "enabled",
		},
		{
			Identifier:     "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
			UDID:           "00008112-00AABBCCDD112233",
			Name:           "Lab iPad",
			Model:          "iPad14,3",
			OSVersion:      "18.0",
			ConnectionType: "localNetwork",
			PairingState:   "unpaired",
			DeveloperMode:  "disabled",
		},
	}
	if !reflect.DeepEqual(devices, want) {
		t.Fatalf("List() = %#v, want %#v", devices, want)
	}
	if jsonOutPath == "" {
		t.Fatal("expected --json-output temp file path to be passed")
	}
	if _, statErr := os.Stat(jsonOutPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("temp json file %q was not cleaned up (stat err = %v)", jsonOutPath, statErr)
	}

	// Verify temp file is also cleaned up on command failure, and ValidateDeviceID guards hold.
	var errOutPath string
	failRunner := &mockRunner{
		handler: func(call recordedCall) ([]byte, []byte, error) {
			errOutPath = call.args[4]
			return nil, []byte("devicectl failed"), errors.New("exit status 1")
		},
	}
	failDrv := NewExecDriver(t.TempDir(), failRunner, nil, nil)
	if _, err := failDrv.List(context.Background()); err == nil || !strings.Contains(err.Error(), "devicectl failed") {
		t.Fatalf("expected stderr in List failure, got %v", err)
	}
	if _, statErr := os.Stat(errOutPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("temp json file %q was not cleaned up on error", errOutPath)
	}

	for _, validID := range []string{"00008130-001122334455001E", "11111111-2222-3333-4444-555555555555", "abc123"} {
		if err := ValidateDeviceID(validID); err != nil {
			t.Errorf("ValidateDeviceID(%q) unexpected error: %v", validID, err)
		}
	}
	for _, invalidID := range []string{"", "-flag", "../escape", "id with spaces", "id_underscore", strings.Repeat("a", 129)} {
		if err := ValidateDeviceID(invalidID); err == nil {
			t.Errorf("ValidateDeviceID(%q) expected error, got nil", invalidID)
		}
	}
}

func TestDevicectlInstallAndCopyFromEnforceContainment(t *testing.T) {
	const deviceID = "00008130-001122334455001E"
	const wsID = "ios-app-12345678"
	const bundleID = "com.example.MyApp"

	wsRoot := t.TempDir()
	wsDir := filepath.Join(wsRoot, wsID)
	appDir := filepath.Join(wsDir, "DerivedData", "MyApp.app")
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatalf("MkdirAll appDir: %v", err)
	}

	outsideDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(outsideDir, "secret.txt"), []byte("secret"), 0o600); err != nil {
		t.Fatalf("WriteFile outside: %v", err)
	}
	escapeLink := filepath.Join(wsDir, "escape-link")
	if symErr := os.Symlink(outsideDir, escapeLink); symErr != nil && runtime.GOOS != "windows" {
		t.Fatalf("Symlink: %v", symErr)
	}

	runner := &mockRunner{}
	drv := NewExecDriver(wsRoot, runner, nil, nil)
	ctx := context.Background()

	// Valid Install resolves canonical path inside workspace_root/<workspace_id>.
	if err := drv.Install(ctx, deviceID, protocol.DeviceInstallRequest{
		WorkspaceID: wsID,
		AppPath:     "DerivedData/MyApp.app",
	}); err != nil {
		t.Fatalf("Install valid failed: %v", err)
	}
	wantAppPath, err := filepath.EvalSymlinks(appDir)
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	if len(runner.calls) != 1 {
		t.Fatalf("runner calls = %d, want 1", len(runner.calls))
	}
	wantInstallArgs := []string{"devicectl", "device", "install", "app", "--device", deviceID, wantAppPath}
	if runner.calls[0].name != "xcrun" || !reflect.DeepEqual(runner.calls[0].args, wantInstallArgs) {
		t.Fatalf("Install call = %+v, want xcrun %v", runner.calls[0], wantInstallArgs)
	}

	// Install rejects traversal, absolute paths, workspace root itself, bad workspace_id, bad deviceID.
	badInstallReqs := []struct {
		name     string
		deviceID string
		req      protocol.DeviceInstallRequest
	}{
		{"traversal", deviceID, protocol.DeviceInstallRequest{WorkspaceID: wsID, AppPath: "../outside/Evil.app"}},
		{"deep traversal", deviceID, protocol.DeviceInstallRequest{WorkspaceID: wsID, AppPath: "DerivedData/../../outside.app"}},
		{"absolute path", deviceID, protocol.DeviceInstallRequest{WorkspaceID: wsID, AppPath: filepath.Join(outsideDir, "Evil.app")}},
		{"dot workspace root", deviceID, protocol.DeviceInstallRequest{WorkspaceID: wsID, AppPath: "."}},
		{"bad workspace id", deviceID, protocol.DeviceInstallRequest{WorkspaceID: "../evil", AppPath: "MyApp.app"}},
		{"bad device id", "-bad", protocol.DeviceInstallRequest{WorkspaceID: wsID, AppPath: "DerivedData/MyApp.app"}},
	}
	if _, lerr := os.Lstat(escapeLink); lerr == nil {
		badInstallReqs = append(badInstallReqs, struct {
			name     string
			deviceID string
			req      protocol.DeviceInstallRequest
		}{"symlink escape", deviceID, protocol.DeviceInstallRequest{WorkspaceID: wsID, AppPath: "escape-link/Evil.app"}})
	}
	for _, tc := range badInstallReqs {
		if err := drv.Install(ctx, tc.deviceID, tc.req); err == nil {
			t.Errorf("Install(%s) expected error, got nil", tc.name)
		}
	}
	if len(runner.calls) != 1 {
		t.Fatalf("Install should not invoke runner on rejected inputs; calls=%d", len(runner.calls))
	}

	// Valid CopyFrom resolves contained destination, creates parent dir inside workspace, and invokes devicectl copy from.
	copyResp, err := drv.CopyFrom(ctx, deviceID, protocol.DeviceCopyFromRequest{
		WorkspaceID: wsID,
		BundleID:    bundleID,
		SourcePath:  "Documents/logs/app.log",
		DestPath:    "artifacts/device/app.log",
	})
	if err != nil {
		t.Fatalf("CopyFrom valid failed: %v", err)
	}
	wantDestParent, err := filepath.EvalSymlinks(filepath.Join(wsDir, "artifacts", "device"))
	if err != nil {
		t.Fatalf("CopyFrom did not create parent dir inside workspace: %v", err)
	}
	wantDest := filepath.Join(wantDestParent, "app.log")
	if len(runner.calls) != 2 {
		t.Fatalf("runner calls = %d, want 2", len(runner.calls))
	}
	wantCopyArgs := []string{
		"devicectl", "device", "copy", "from",
		"--device", deviceID,
		"--domain-type", "appDataContainer",
		"--domain-identifier", bundleID,
		"--source", "Documents/logs/app.log",
		"--destination", wantDest,
	}
	if runner.calls[1].name != "xcrun" || !reflect.DeepEqual(runner.calls[1].args, wantCopyArgs) {
		t.Fatalf("CopyFrom call = %+v, want xcrun %v", runner.calls[1], wantCopyArgs)
	}
	if copyResp.DeviceID != deviceID || copyResp.WorkspaceID != wsID || copyResp.BundleID != bundleID ||
		copyResp.SourcePath != "Documents/logs/app.log" || copyResp.DestPath != "artifacts/device/app.log" {
		t.Fatalf("CopyFrom response = %+v", copyResp)
	}

	// CopyFrom rejects traversal/leading-slash/flag injection in source_path and dest_path.
	badCopyReqs := []struct {
		name string
		req  protocol.DeviceCopyFromRequest
	}{
		{"dest traversal", protocol.DeviceCopyFromRequest{WorkspaceID: wsID, BundleID: bundleID, SourcePath: "Documents/a.log", DestPath: "../../outside.log"}},
		{"dest abs", protocol.DeviceCopyFromRequest{WorkspaceID: wsID, BundleID: bundleID, SourcePath: "Documents/a.log", DestPath: filepath.Join(outsideDir, "a.log")}},
		{"dest dot", protocol.DeviceCopyFromRequest{WorkspaceID: wsID, BundleID: bundleID, SourcePath: "Documents/a.log", DestPath: "."}},
		{"source traversal", protocol.DeviceCopyFromRequest{WorkspaceID: wsID, BundleID: bundleID, SourcePath: "../Library/secret", DestPath: "artifacts/a.log"}},
		{"source nested traversal", protocol.DeviceCopyFromRequest{WorkspaceID: wsID, BundleID: bundleID, SourcePath: "Documents/../../etc/passwd", DestPath: "artifacts/a.log"}},
		{"source leading slash", protocol.DeviceCopyFromRequest{WorkspaceID: wsID, BundleID: bundleID, SourcePath: "/etc/passwd", DestPath: "artifacts/a.log"}},
		{"source leading backslash", protocol.DeviceCopyFromRequest{WorkspaceID: wsID, BundleID: bundleID, SourcePath: `\etc\passwd`, DestPath: "artifacts/a.log"}},
		{"source flag injection", protocol.DeviceCopyFromRequest{WorkspaceID: wsID, BundleID: bundleID, SourcePath: "--help", DestPath: "artifacts/a.log"}},
		{"source empty", protocol.DeviceCopyFromRequest{WorkspaceID: wsID, BundleID: bundleID, SourcePath: "", DestPath: "artifacts/a.log"}},
		{"bad workspace id", protocol.DeviceCopyFromRequest{WorkspaceID: "../ws", BundleID: bundleID, SourcePath: "Documents/a.log", DestPath: "artifacts/a.log"}},
		{"bad bundle id", protocol.DeviceCopyFromRequest{WorkspaceID: wsID, BundleID: "-bad", SourcePath: "Documents/a.log", DestPath: "artifacts/a.log"}},
	}
	if _, lerr := os.Lstat(escapeLink); lerr == nil {
		badCopyReqs = append(badCopyReqs, struct {
			name string
			req  protocol.DeviceCopyFromRequest
		}{"dest symlink escape", protocol.DeviceCopyFromRequest{WorkspaceID: wsID, BundleID: bundleID, SourcePath: "Documents/a.log", DestPath: "escape-link/out.log"}})
	}
	for _, tc := range badCopyReqs {
		if _, err := drv.CopyFrom(ctx, deviceID, tc.req); err == nil {
			t.Errorf("CopyFrom(%s) expected error, got nil", tc.name)
		}
	}
	if len(runner.calls) != 2 {
		t.Fatalf("CopyFrom must not invoke runner on rejected inputs; calls=%d", len(runner.calls))
	}
}

func TestDevicectlLaunchConsoleAndNonConsole(t *testing.T) {
	const deviceID = "00008130-001122334455001E"
	const bundleID = "com.example.MyApp"

	// 1) Non-console launch parses result.process.processIdentifier and cleans temp JSON.
	var launchJSONPath string
	runner := &mockRunner{
		handler: func(call recordedCall) ([]byte, []byte, error) {
			if len(call.args) >= 4 && call.args[3] == "launch" {
				for i := 0; i < len(call.args)-1; i++ {
					if call.args[i] == "--json-output" {
						launchJSONPath = call.args[i+1]
						break
					}
				}
				if launchJSONPath == "" {
					return nil, nil, errors.New("missing --json-output flag")
				}
				if err := os.WriteFile(launchJSONPath, []byte(`{"result":{"process":{"processIdentifier":49152}}}`), 0o600); err != nil {
					return nil, nil, err
				}
				return nil, nil, nil
			}
			return nil, nil, nil
		},
	}

	wsRoot := t.TempDir()
	stateDir := t.TempDir()
	binDir := t.TempDir()
	if runtime.GOOS == "windows" {
		stub := filepath.Join(binDir, "xcrun.cmd")
		if err := os.WriteFile(stub, []byte("@echo off\r\necho xcrun-console-args: %*\r\n"), 0o644); err != nil {
			t.Fatalf("write xcrun.cmd: %v", err)
		}
	} else {
		stub := filepath.Join(binDir, "xcrun")
		if err := os.WriteFile(stub, []byte("#!/bin/sh\necho \"xcrun-console-args: $*\"\n"), 0o755); err != nil {
			t.Fatalf("write xcrun stub: %v", err)
		}
	}

	jobMgr := jobs.NewManager(
		wsRoot,
		stateDir,
		jobs.NewLockManager(),
		[]string{"PATH=" + binDir + string(os.PathListSeparator) + os.Getenv("PATH")},
		30,
		60,
		10,
		1,
	)

	drv := NewExecDriver(wsRoot, runner, jobMgr, nil)
	ctx := context.Background()

	nonConsoleResp, err := drv.Launch(ctx, deviceID, protocol.DeviceLaunchRequest{
		BundleID:          bundleID,
		Args:              []string{"-AppleLanguages", "(en)"},
		Env:               map[string]string{"DEMO": "1"},
		Console:           false,
		TerminateExisting: true,
	})
	if err != nil {
		t.Fatalf("Launch(console=false) failed: %v", err)
	}
	if nonConsoleResp.DeviceID != deviceID || nonConsoleResp.BundleID != bundleID || nonConsoleResp.PID != 49152 || nonConsoleResp.Job != nil {
		t.Fatalf("Launch(console=false) = %+v", nonConsoleResp)
	}
	if _, statErr := os.Stat(launchJSONPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("launch temp json %q was not cleaned up", launchJSONPath)
	}
	if len(runner.calls) != 1 {
		t.Fatalf("runner calls = %d, want 1", len(runner.calls))
	}
	wantEnvJSON, _ := json.Marshal(map[string]string{"DEMO": "1"})
	wantNonConsoleArgs := []string{
		"devicectl", "device", "process", "launch",
		"--device", deviceID,
		"--terminate-existing",
		"--json-output", launchJSONPath,
		"--environment-variables", string(wantEnvJSON),
		bundleID, "-AppleLanguages", "(en)",
	}
	if !reflect.DeepEqual(runner.calls[0].args, wantNonConsoleArgs) {
		t.Fatalf("Launch(console=false) args = %v, want %v", runner.calls[0].args, wantNonConsoleArgs)
	}

	// 2) Console launch starts a streaming host job via jobs.Manager.StartHostJob.
	consoleResp, err := drv.Launch(ctx, deviceID, protocol.DeviceLaunchRequest{
		BundleID:          bundleID,
		Args:              []string{"--verbose"},
		Console:           true,
		TerminateExisting: true,
		WaitMs:            5000,
		TimeoutSec:        15,
	})
	if err != nil {
		t.Fatalf("Launch(console=true) failed: %v", err)
	}
	if consoleResp.Job == nil {
		t.Fatalf("Launch(console=true) expected Job != nil, got %+v", consoleResp)
	}
	wantLockKey := "__device_" + deviceID + "__"
	if consoleResp.Job.WorkspaceID != wantLockKey {
		t.Errorf("console Job.WorkspaceID = %q, want %q", consoleResp.Job.WorkspaceID, wantLockKey)
	}
	if !strings.Contains(consoleResp.Job.Command, "devicectl device process launch --device "+deviceID+" --terminate-existing --console "+bundleID+" --verbose") {
		t.Errorf("console Job.Command = %q", consoleResp.Job.Command)
	}
	if !strings.Contains(consoleResp.Job.Output, "xcrun-console-args:") || !strings.Contains(consoleResp.Job.Output, "--console") {
		t.Errorf("console Job.Output missing streamed stub output: %q", consoleResp.Job.Output)
	}

	// 3) Terminate validates PID > 0 and invokes devicectl device process terminate.
	if err := drv.Terminate(ctx, deviceID, protocol.DeviceTerminateRequest{PID: 0}); err == nil {
		t.Fatal("Terminate(pid=0) expected error, got nil")
	}
	if err := drv.Terminate(ctx, deviceID, protocol.DeviceTerminateRequest{PID: 49152}); err != nil {
		t.Fatalf("Terminate valid failed: %v", err)
	}
	if len(runner.calls) != 2 {
		t.Fatalf("runner calls = %d, want 2", len(runner.calls))
	}
	wantTermArgs := []string{"devicectl", "device", "process", "terminate", "--device", deviceID, "--pid", "49152"}
	if runner.calls[1].name != "xcrun" || !reflect.DeepEqual(runner.calls[1].args, wantTermArgs) {
		t.Fatalf("Terminate call = %+v, want xcrun %v", runner.calls[1], wantTermArgs)
	}
}

func TestDeviceScreenshotViaPymobiledevice3AndMissingDep(t *testing.T) {
	const deviceID = "00008130-001122334455001E"
	wantPNG := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0x00, 0x01, 0x02}

	t.Run("captures png and removes temp file", func(t *testing.T) {
		var tmpShotPath string
		runner := &mockRunner{
			handler: func(call recordedCall) ([]byte, []byte, error) {
				if call.name != "/opt/homebrew/bin/pymobiledevice3" {
					return nil, nil, fmt.Errorf("unexpected bin %q", call.name)
				}
				if len(call.args) != 6 || call.args[0] != "developer" || call.args[1] != "dvt" ||
					call.args[2] != "screenshot" || call.args[3] != "--udid" || call.args[4] != deviceID {
					return nil, nil, fmt.Errorf("unexpected args: %v", call.args)
				}
				tmpShotPath = call.args[5]
				if err := os.WriteFile(tmpShotPath, wantPNG, 0o600); err != nil {
					return nil, nil, err
				}
				return nil, nil, nil
			},
		}

		drv := NewExecDriver(t.TempDir(), runner, nil, func(bin string) string {
			if bin == "pymobiledevice3" {
				return "/opt/homebrew/bin/pymobiledevice3"
			}
			return ""
		})

		got, err := drv.Screenshot(context.Background(), deviceID)
		if err != nil {
			t.Fatalf("Screenshot failed: %v", err)
		}
		if !reflect.DeepEqual(got, wantPNG) {
			t.Fatalf("Screenshot bytes = %x, want %x", got, wantPNG)
		}
		if _, statErr := os.Stat(tmpShotPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("temp screenshot %q was not cleaned up", tmpShotPath)
		}
	})

	t.Run("missing binary returns MissingDependencyError", func(t *testing.T) {
		runner := &mockRunner{}
		drv := NewExecDriver(t.TempDir(), runner, nil, func(string) string { return "" })

		_, err := drv.Screenshot(context.Background(), deviceID)
		if err == nil {
			t.Fatal("expected error when pymobiledevice3 missing")
		}
		if !errors.Is(err, simulator.ErrMissingDependency) {
			t.Fatalf("expected ErrMissingDependency, got %v", err)
		}
		var depErr *simulator.MissingDependencyError
		if !errors.As(err, &depErr) {
			t.Fatalf("expected *MissingDependencyError, got %T", err)
		}
		if depErr.Dependency != "pymobiledevice3" {
			t.Errorf("Dependency = %q, want pymobiledevice3", depErr.Dependency)
		}
		wantHint := protocol.EnvInstallRequest{
			Manager:  "pipx",
			Packages: []string{"pymobiledevice3"},
		}
		if !reflect.DeepEqual(depErr.InstallHint, wantHint) {
			t.Errorf("InstallHint = %#v, want %#v", depErr.InstallHint, wantHint)
		}
		if len(runner.calls) != 0 {
			t.Errorf("expected 0 runner calls, got %d", len(runner.calls))
		}
	})

	t.Run("exec.ErrNotFound returns MissingDependencyError", func(t *testing.T) {
		var tmpShotPath string
		runner := &mockRunner{
			handler: func(call recordedCall) ([]byte, []byte, error) {
				tmpShotPath = call.args[5]
				return nil, nil, exec.ErrNotFound
			},
		}
		drv := NewExecDriver(t.TempDir(), runner, nil, func(string) string { return "pymobiledevice3" })

		_, err := drv.Screenshot(context.Background(), deviceID)
		var depErr *simulator.MissingDependencyError
		if !errors.As(err, &depErr) {
			t.Fatalf("expected *MissingDependencyError, got %T (%v)", err, err)
		}
		if depErr.Dependency != "pymobiledevice3" || depErr.InstallHint.Manager != "pipx" {
			t.Fatalf("unexpected MissingDependencyError: %+v", depErr)
		}
		if _, statErr := os.Stat(tmpShotPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("temp screenshot %q was not cleaned up on ErrNotFound", tmpShotPath)
		}
	})
}
