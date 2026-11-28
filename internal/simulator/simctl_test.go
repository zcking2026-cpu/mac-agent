package simulator

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mac-agent/mac-agent/internal/protocol"
)

type recordedCall struct {
	name     string
	args     []string
	extraEnv map[string]string
}

type mockRunner struct {
	calls   []recordedCall
	handler func(call recordedCall) (stdout, stderr []byte, err error)
}

func (m *mockRunner) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	return m.RunWithEnv(ctx, nil, name, args...)
}

func (m *mockRunner) RunWithEnv(ctx context.Context, extraEnv map[string]string, name string, args ...string) ([]byte, []byte, error) {
	var envCopy map[string]string
	if len(extraEnv) > 0 {
		envCopy = make(map[string]string, len(extraEnv))
		for k, v := range extraEnv {
			envCopy[k] = v
		}
	}
	argsCopy := make([]string, len(args))
	copy(argsCopy, args)
	call := recordedCall{
		name:     name,
		args:     argsCopy,
		extraEnv: envCopy,
	}
	m.calls = append(m.calls, call)
	if m.handler != nil {
		return m.handler(call)
	}
	return nil, nil, nil
}

func TestSimctlListParsesRuntimesAndDevices(t *testing.T) {
	const devicesJSON = `{
  "devices": {
    "com.apple.CoreSimulator.SimRuntime.iOS-17-5": [
      {
        "udid": "11111111-2222-3333-4444-555555555555",
        "isAvailable": true,
        "state": "Booted",
        "name": "iPhone 15 Pro"
      },
      {
        "udid": "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
        "isAvailable": true,
        "state": "Shutdown",
        "name": "iPhone 15"
      }
    ],
    "com.apple.CoreSimulator.SimRuntime.iOS-18-0": [
      {
        "udid": "99999999-8888-7777-6666-555555555555",
        "isAvailable": true,
        "state": "Shutdown",
        "name": "iPhone 16 Pro"
      }
    ]
  }
}`
	const runtimesJSON = `{
  "runtimes": [
    {
      "identifier": "com.apple.CoreSimulator.SimRuntime.iOS-17-5",
      "name": "iOS 17.5",
      "isAvailable": true
    },
    {
      "identifier": "com.apple.CoreSimulator.SimRuntime.iOS-18-0",
      "name": "iOS 18.0",
      "isAvailable": true
    }
  ]
}`

	runner := &mockRunner{
		handler: func(call recordedCall) ([]byte, []byte, error) {
			if call.name != "xcrun" {
				return nil, nil, fmt.Errorf("unexpected binary %q", call.name)
			}
			switch strings.Join(call.args, " ") {
			case "simctl list devices available -j":
				return []byte(devicesJSON), nil, nil
			case "simctl list runtimes -j":
				return []byte(runtimesJSON), nil, nil
			default:
				return nil, nil, fmt.Errorf("unexpected args: %v", call.args)
			}
		},
	}

	drv := NewExecSimulatorDriver(runner, t.TempDir())
	devices, err := drv.List(context.Background())
	if err != nil {
		t.Fatalf("List returned error: %v", err)
	}

	want := []protocol.SimulatorDevice{
		{
			UDID:        "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
			Name:        "iPhone 15",
			Runtime:     "iOS 17.5",
			State:       "Shutdown",
			IsAvailable: true,
		},
		{
			UDID:        "11111111-2222-3333-4444-555555555555",
			Name:        "iPhone 15 Pro",
			Runtime:     "iOS 17.5",
			State:       "Booted",
			IsAvailable: true,
		},
		{
			UDID:        "99999999-8888-7777-6666-555555555555",
			Name:        "iPhone 16 Pro",
			Runtime:     "iOS 18.0",
			State:       "Shutdown",
			IsAvailable: true,
		},
	}
	if !reflect.DeepEqual(devices, want) {
		t.Fatalf("List mismatch:\ngot:  %+v\nwant: %+v", devices, want)
	}
}

func TestSimctlBootHeadlessAndIgnoresAlreadyBooted(t *testing.T) {
	const udid = "11111111-2222-3333-4444-555555555555"

	t.Run("normal boot", func(t *testing.T) {
		runner := &mockRunner{}
		drv := NewExecSimulatorDriver(runner, t.TempDir())

		if err := drv.Boot(context.Background(), udid); err != nil {
			t.Fatalf("Boot returned error: %v", err)
		}

		if len(runner.calls) != 2 {
			t.Fatalf("expected 2 calls, got %d: %+v", len(runner.calls), runner.calls)
		}
		if runner.calls[0].name != "xcrun" || !reflect.DeepEqual(runner.calls[0].args, []string{"simctl", "boot", udid}) {
			t.Fatalf("unexpected boot call: %+v", runner.calls[0])
		}
		if runner.calls[1].name != "xcrun" || !reflect.DeepEqual(runner.calls[1].args, []string{"simctl", "bootstatus", udid, "-b"}) {
			t.Fatalf("unexpected bootstatus call: %+v", runner.calls[1])
		}
		for _, c := range runner.calls {
			if c.name == "open" {
				t.Fatalf("Boot must never invoke open -a Simulator")
			}
		}
	})

	t.Run("already booted", func(t *testing.T) {
		runner := &mockRunner{
			handler: func(call recordedCall) ([]byte, []byte, error) {
				if len(call.args) >= 2 && call.args[1] == "boot" {
					return nil, []byte("An error was encountered processing the command (domain=com.apple.CoreSimulator.SimError, code=405):\nUnable to boot device in current state: Booted\n"), errors.New("exit status 149")
				}
				return nil, nil, nil
			},
		}
		drv := NewExecSimulatorDriver(runner, t.TempDir())

		if err := drv.Boot(context.Background(), udid); err != nil {
			t.Fatalf("Boot should succeed when already booted, got: %v", err)
		}
		if len(runner.calls) != 2 {
			t.Fatalf("expected boot + bootstatus calls, got %d", len(runner.calls))
		}
		if !reflect.DeepEqual(runner.calls[1].args, []string{"simctl", "bootstatus", udid, "-b"}) {
			t.Fatalf("expected bootstatus after already-booted, got: %+v", runner.calls[1])
		}
	})

	t.Run("real boot failure", func(t *testing.T) {
		runner := &mockRunner{
			handler: func(call recordedCall) ([]byte, []byte, error) {
				return nil, []byte("Invalid device: " + udid), errors.New("exit status 1")
			},
		}
		drv := NewExecSimulatorDriver(runner, t.TempDir())

		if err := drv.Boot(context.Background(), udid); err == nil {
			t.Fatalf("expected Boot to fail on non-Booted error")
		}
		if len(runner.calls) != 1 {
			t.Fatalf("expected bootstatus not to run after hard boot error, got %d calls", len(runner.calls))
		}
	})
}

func TestSimctlInstallLaunchTerminate(t *testing.T) {
	const udid = "11111111-2222-3333-4444-555555555555"
	const appPath = "/Users/dev/mac-agent-workspaces/ws/DerivedData/MyApp.app"
	const bundleID = "com.example.MyApp"

	runner := &mockRunner{
		handler: func(call recordedCall) ([]byte, []byte, error) {
			if len(call.args) >= 2 && call.args[1] == "launch" {
				return []byte("com.example.MyApp: 48291\n"), nil, nil
			}
			return nil, nil, nil
		},
	}
	drv := NewExecSimulatorDriver(runner, t.TempDir())

	if err := drv.Install(context.Background(), udid, appPath); err != nil {
		t.Fatalf("Install failed: %v", err)
	}

	launchResp, err := drv.Launch(context.Background(), udid, protocol.SimLaunchRequest{
		BundleID: bundleID,
		Args:     []string{"--uitesting", "1"},
		Env: map[string]string{
			"API_BASE":                "http://localhost:8080",
			"SIMCTL_CHILD_PRE_PREFIX": "kept",
		},
	})
	if err != nil {
		t.Fatalf("Launch failed: %v", err)
	}
	if launchResp.PID != 48291 || launchResp.UDID != udid || launchResp.BundleID != bundleID {
		t.Fatalf("unexpected Launch response: %+v", launchResp)
	}

	if err := drv.Terminate(context.Background(), udid, bundleID); err != nil {
		t.Fatalf("Terminate failed: %v", err)
	}

	if err := drv.Shutdown(context.Background(), udid); err != nil {
		t.Fatalf("Shutdown failed: %v", err)
	}

	if len(runner.calls) != 4 {
		t.Fatalf("expected 4 calls, got %d", len(runner.calls))
	}

	if !reflect.DeepEqual(runner.calls[0].args, []string{"simctl", "install", udid, appPath}) {
		t.Fatalf("unexpected install args: %v", runner.calls[0].args)
	}
	if !reflect.DeepEqual(runner.calls[1].args, []string{"simctl", "launch", udid, bundleID, "--uitesting", "1"}) {
		t.Fatalf("unexpected launch args: %v", runner.calls[1].args)
	}
	wantEnv := map[string]string{
		"SIMCTL_CHILD_API_BASE":   "http://localhost:8080",
		"SIMCTL_CHILD_PRE_PREFIX": "kept",
	}
	if !reflect.DeepEqual(runner.calls[1].extraEnv, wantEnv) {
		t.Fatalf("unexpected launch env: got %v, want %v", runner.calls[1].extraEnv, wantEnv)
	}
	if !reflect.DeepEqual(runner.calls[2].args, []string{"simctl", "terminate", udid, bundleID}) {
		t.Fatalf("unexpected terminate args: %v", runner.calls[2].args)
	}
	if !reflect.DeepEqual(runner.calls[3].args, []string{"simctl", "shutdown", udid}) {
		t.Fatalf("unexpected shutdown args: %v", runner.calls[3].args)
	}

	t.Run("shutdown ignores already shutdown", func(t *testing.T) {
		shutRunner := &mockRunner{
			handler: func(call recordedCall) ([]byte, []byte, error) {
				return nil, []byte("Unable to shutdown device in current state: Shutdown"), errors.New("exit status 149")
			},
		}
		shutDrv := NewExecSimulatorDriver(shutRunner, t.TempDir())
		if err := shutDrv.Shutdown(context.Background(), udid); err != nil {
			t.Fatalf("expected already-shutdown to succeed, got: %v", err)
		}
	})

	t.Run("plain CommandRunner fallback vs env error", func(t *testing.T) {
		var plainCalls int
		plain := plainCommandRunnerFunc(func(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
			plainCalls++
			return []byte(bundleID + ": 101\n"), nil, nil
		})
		plainDrv := NewExecSimulatorDriver(plain, t.TempDir())

		resp, err := plainDrv.Launch(context.Background(), udid, protocol.SimLaunchRequest{BundleID: bundleID})
		if err != nil || resp.PID != 101 || plainCalls != 1 {
			t.Fatalf("expected Launch without env to fall back to Run, got resp=%+v err=%v calls=%d", resp, err, plainCalls)
		}

		if _, err := plainDrv.Launch(context.Background(), udid, protocol.SimLaunchRequest{
			BundleID: bundleID,
			Env:      map[string]string{"FOO": "bar"},
		}); err == nil {
			t.Fatalf("expected error when Env is passed to plain CommandRunner")
		}
	})
}

type plainCommandRunnerFunc func(ctx context.Context, name string, args ...string) ([]byte, []byte, error)

func (f plainCommandRunnerFunc) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	return f(ctx, name, args...)
}

func TestSimctlScreenshotReturnsPNGAndCleansTempFile(t *testing.T) {
	const udid = "booted"
	pngBytes := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0x00, 0x00, 0x00, 0x0d, 'I', 'H', 'D', 'R'}

	var capturedTmpPath string
	runner := &mockRunner{
		handler: func(call recordedCall) ([]byte, []byte, error) {
			if call.name != "xcrun" || len(call.args) != 6 {
				return nil, nil, fmt.Errorf("unexpected command: %s %v", call.name, call.args)
			}
			wantPrefix := []string{"simctl", "io", udid, "screenshot", "--type=png"}
			if !reflect.DeepEqual(call.args[:5], wantPrefix) {
				return nil, nil, fmt.Errorf("unexpected screenshot args: %v", call.args)
			}
			capturedTmpPath = call.args[5]
			if err := os.WriteFile(capturedTmpPath, pngBytes, 0o600); err != nil {
				return nil, nil, err
			}
			return nil, nil, nil
		},
	}

	drv := NewExecSimulatorDriver(runner, t.TempDir())
	got, err := drv.Screenshot(context.Background(), udid)
	if err != nil {
		t.Fatalf("Screenshot failed: %v", err)
	}
	if !bytes.Equal(got, pngBytes) {
		t.Fatalf("Screenshot bytes mismatch: got %x, want %x", got, pngBytes)
	}
	if capturedTmpPath == "" {
		t.Fatalf("temp path was not passed to simctl")
	}
	if _, err := os.Stat(capturedTmpPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected temp file %q to be deleted, stat err: %v", capturedTmpPath, err)
	}

	t.Run("cleans temp file on failure", func(t *testing.T) {
		var failTmpPath string
		failRunner := &mockRunner{
			handler: func(call recordedCall) ([]byte, []byte, error) {
				failTmpPath = call.args[5]
				return nil, []byte("No booted devices"), errors.New("exit status 1")
			},
		}
		failDrv := NewExecSimulatorDriver(failRunner, t.TempDir())
		if _, err := failDrv.Screenshot(context.Background(), udid); err == nil {
			t.Fatalf("expected Screenshot error")
		}
		if _, err := os.Stat(failTmpPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected temp file %q to be deleted on error, stat err: %v", failTmpPath, err)
		}
	})
}

func TestSimctlLogsAndCrashReportScan(t *testing.T) {
	const udid = "11111111-2222-3333-4444-555555555555"
	crashDir := t.TempDir()

	olderTime := time.Now().Add(-10 * time.Minute)
	newerTime := time.Now().Add(-2 * time.Minute)

	ipsPath := filepath.Join(crashDir, "MyApp-2026-11-28-120000.ips")
	ipsContent := `{"app_name":"MyApp","bundleID":"com.example.MyApp","timestamp":"2026-11-28 12:00:00"}
{"exception":{"type":"EXC_CRASH","signal":"SIGABRT"}}`
	if err := os.WriteFile(ipsPath, []byte(ipsContent), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(ipsPath, newerTime, newerTime); err != nil {
		t.Fatal(err)
	}

	crashPath := filepath.Join(crashDir, "crash-report-generic.crash")
	crashContent := "Process:               MyApp [9912]\nIdentifier:            com.example.MyApp\nException Type:        EXC_BAD_ACCESS\n"
	if err := os.WriteFile(crashPath, []byte(crashContent), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(crashPath, olderTime, olderTime); err != nil {
		t.Fatal(err)
	}

	unrelatedPath := filepath.Join(crashDir, "OtherApp-2026-11-28-120000.ips")
	if err := os.WriteFile(unrelatedPath, []byte(`{"app_name":"OtherApp","bundleID":"com.other.App"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	nonCrashPath := filepath.Join(crashDir, "MyApp-notes.txt")
	if err := os.WriteFile(nonCrashPath, []byte("not a crash report"), 0o600); err != nil {
		t.Fatal(err)
	}

	const logOutput = "2026-11-28 12:00:01.123 MyApp[9912:1234] Hello simulator\n"
	runner := &mockRunner{
		handler: func(call recordedCall) ([]byte, []byte, error) {
			return []byte(logOutput), nil, nil
		},
	}

	drv := NewExecSimulatorDriver(runner, crashDir)
	resp, err := drv.Logs(context.Background(), udid, SimLogsRequest{
		BundleID:    "com.example.MyApp",
		ProcessName: "MyApp",
		Last:        "10m",
	})
	if err != nil {
		t.Fatalf("Logs failed: %v", err)
	}

	if len(runner.calls) != 1 {
		t.Fatalf("expected 1 call, got %d", len(runner.calls))
	}
	gotArgs := runner.calls[0].args
	wantPrefix := []string{"simctl", "spawn", udid, "log", "show", "--last", "10m", "--style", "compact"}
	if len(gotArgs) < len(wantPrefix) || !reflect.DeepEqual(gotArgs[:len(wantPrefix)], wantPrefix) {
		t.Fatalf("unexpected log show args: %v", gotArgs)
	}
	if len(gotArgs) != len(wantPrefix)+2 || gotArgs[len(wantPrefix)] != "--predicate" {
		t.Fatalf("expected --predicate flag in log show args: %v", gotArgs)
	}

	if resp.UDID != udid || resp.Logs != logOutput {
		t.Fatalf("unexpected Logs response: %+v", resp)
	}
	if len(resp.CrashReports) != 2 {
		t.Fatalf("expected 2 matching crash reports, got %d: %+v", len(resp.CrashReports), resp.CrashReports)
	}
	if resp.CrashReports[0].FileName != "MyApp-2026-11-28-120000.ips" {
		t.Fatalf("expected newest crash report first, got %s", resp.CrashReports[0].FileName)
	}
	if resp.CrashReports[1].FileName != "crash-report-generic.crash" {
		t.Fatalf("expected older matching .crash second, got %s", resp.CrashReports[1].FileName)
	}
	if !strings.Contains(resp.CrashReports[0].Excerpt, "EXC_CRASH") {
		t.Fatalf("expected excerpt from .ips file, got %q", resp.CrashReports[0].Excerpt)
	}
	if resp.CrashReports[0].Path != ipsPath {
		t.Fatalf("unexpected crash path: got %q, want %q", resp.CrashReports[0].Path, ipsPath)
	}

	t.Run("missing crash reports dir returns empty slice", func(t *testing.T) {
		missingDrv := NewExecSimulatorDriver(runner, filepath.Join(t.TempDir(), "does-not-exist"))
		missingResp, err := missingDrv.Logs(context.Background(), udid, SimLogsRequest{})
		if err != nil {
			t.Fatalf("Logs with missing crashReportsDir failed: %v", err)
		}
		if len(missingResp.CrashReports) != 0 {
			t.Fatalf("expected 0 crash reports, got %d", len(missingResp.CrashReports))
		}
	})
}

func TestSimctlValidationRejectsInvalidInputs(t *testing.T) {
	runner := &mockRunner{}
	drv := NewExecSimulatorDriver(runner, t.TempDir())
	ctx := context.Background()

	invalidUDIDs := []string{"", "   ", "../etc", "-rf", "--help", "abc def", "1234/5678", "udid\x00"}
	for _, udid := range invalidUDIDs {
		if err := drv.Boot(ctx, udid); err == nil {
			t.Errorf("Boot(%q) expected error, got nil", udid)
		}
		if err := drv.Shutdown(ctx, udid); err == nil {
			t.Errorf("Shutdown(%q) expected error, got nil", udid)
		}
		if err := drv.Install(ctx, udid, "/tmp/App.app"); err == nil {
			t.Errorf("Install(%q) expected error, got nil", udid)
		}
		if _, err := drv.Launch(ctx, udid, protocol.SimLaunchRequest{BundleID: "com.example.App"}); err == nil {
			t.Errorf("Launch(%q) expected error, got nil", udid)
		}
		if err := drv.Terminate(ctx, udid, "com.example.App"); err == nil {
			t.Errorf("Terminate(%q) expected error, got nil", udid)
		}
		if _, err := drv.Screenshot(ctx, udid); err == nil {
			t.Errorf("Screenshot(%q) expected error, got nil", udid)
		}
		if _, err := drv.Logs(ctx, udid, SimLogsRequest{}); err == nil {
			t.Errorf("Logs(%q) expected error, got nil", udid)
		}
	}

	if len(runner.calls) != 0 {
		t.Fatalf("expected zero commands invoked for invalid UDIDs, got %d", len(runner.calls))
	}

	if err := drv.Install(ctx, "booted", ""); err == nil {
		t.Errorf("Install with empty appPath expected error")
	}
	if _, err := drv.Launch(ctx, "booted", protocol.SimLaunchRequest{}); err == nil {
		t.Errorf("Launch with empty bundleID expected error")
	}
	if err := drv.Terminate(ctx, "booted", ""); err == nil {
		t.Errorf("Terminate with empty bundleID expected error")
	}
}

func TestPlaceholderDeviceDriverReturnsErrNotImplemented(t *testing.T) {
	var drv DeviceDriver = &PlaceholderDeviceDriver{}
	ctx := context.Background()

	if _, err := drv.ListDevices(ctx); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("ListDevices err = %v, want ErrNotImplemented", err)
	}
	if err := drv.InstallApp(ctx, "00008110-001", "/tmp/App.ipa"); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("InstallApp err = %v, want ErrNotImplemented", err)
	}
	if _, err := drv.LaunchConsole(ctx, "00008110-001", protocol.SimLaunchRequest{BundleID: "com.example.App"}); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("LaunchConsole err = %v, want ErrNotImplemented", err)
	}
	if _, err := drv.FetchCrashReports(ctx, "00008110-001", "MyApp"); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("FetchCrashReports err = %v, want ErrNotImplemented", err)
	}
}

func TestHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	fmt.Fprintf(os.Stdout, "BASE=%s|CHILD=%s", os.Getenv("SIM_TEST_BASE"), os.Getenv("SIMCTL_CHILD_MODE"))
	if os.Getenv("SIM_TEST_ECHO_STDIN") == "1" {
		b, _ := io.ReadAll(os.Stdin)
		fmt.Fprintf(os.Stdout, "|STDIN=%s", string(b))
	}
	fmt.Fprintf(os.Stderr, "helper-stderr")
	if os.Getenv("SIM_TEST_FAIL") == "1" {
		os.Exit(2)
	}
	os.Exit(0)
}

func TestOSCommandRunnerCapturesOutputAndMergesEnv(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	runner := NewOSCommandRunner([]string{
		"GO_WANT_HELPER_PROCESS=1",
		"SIM_TEST_BASE=from-base",
	})

	stdout, stderr, err := runner.RunWithEnv(
		context.Background(),
		map[string]string{"SIMCTL_CHILD_MODE": "ui-test"},
		exe,
		"-test.run=^TestHelperProcess$",
	)
	if err != nil {
		t.Fatalf("RunWithEnv failed: %v (stderr=%q)", err, string(stderr))
	}
	if got, want := string(stdout), "BASE=from-base|CHILD=ui-test"; got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
	if got, want := string(stderr), "helper-stderr"; got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}

	_, stderr, err = runner.RunWithEnv(
		context.Background(),
		map[string]string{"SIM_TEST_FAIL": "1"},
		exe,
		"-test.run=^TestHelperProcess$",
	)
	if err == nil {
		t.Fatalf("expected non-zero exit error")
	}
	if string(stderr) != "helper-stderr" {
		t.Fatalf("expected stderr on failure, got %q", string(stderr))
	}
}

func TestOSCommandRunnerEnvProviderAndStdin(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	dynamicVal := "v1-env"
	runner := NewOSCommandRunner([]string{"SIM_TEST_BASE=stale-static"})
	runner.EnvProvider = func() []string {
		return []string{
			"GO_WANT_HELPER_PROCESS=1",
			"SIM_TEST_BASE=" + dynamicVal,
		}
	}

	var stdinRunner StdinCommandRunner = runner
	stdout, stderr, err := stdinRunner.RunWithStdin(
		context.Background(),
		strings.NewReader("hello-from-stdin-你好"),
		map[string]string{
			"SIMCTL_CHILD_MODE":   "dynamic",
			"SIM_TEST_ECHO_STDIN": "1",
		},
		exe,
		"-test.run=^TestHelperProcess$",
	)
	if err != nil {
		t.Fatalf("RunWithStdin v1 failed: %v (stderr=%q)", err, string(stderr))
	}
	if got, want := string(stdout), "BASE=v1-env|CHILD=dynamic|STDIN=hello-from-stdin-你好"; got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}

	dynamicVal = "v2-env"
	stdout, stderr, err = stdinRunner.RunWithStdin(
		context.Background(),
		nil,
		map[string]string{"SIMCTL_CHILD_MODE": "refreshed"},
		exe,
		"-test.run=^TestHelperProcess$",
	)
	if err != nil {
		t.Fatalf("RunWithStdin v2 failed: %v (stderr=%q)", err, string(stderr))
	}
	if got, want := string(stdout), "BASE=v2-env|CHILD=refreshed"; got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
}
