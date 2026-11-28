package envmgr

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mac-agent/mac-agent/internal/config"
	"github.com/mac-agent/mac-agent/internal/jobs"
	"github.com/mac-agent/mac-agent/internal/protocol"
	"github.com/mac-agent/mac-agent/internal/security"
	"github.com/mac-agent/mac-agent/internal/simulator"
)

const helperEnvKey = "GO_WANT_ENVMGR_HELPER"

func TestMain(m *testing.M) {
	if os.Getenv(helperEnvKey) == "1" {
		args := os.Args[1:]
		fmt.Printf("ARGV:%s\n", strings.Join(args, "|"))
		for _, a := range args {
			if a == "sleep-pkg" {
				time.Sleep(800 * time.Millisecond)
			}
			if a == "fail-pkg" {
				fmt.Fprintln(os.Stderr, "simulated package install failure")
				os.Exit(3)
			}
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

type mockCommandRunner struct {
	calls   []string
	handler func(name string, args ...string) ([]byte, []byte, error)
}

func (m *mockCommandRunner) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	key := name
	if len(args) > 0 {
		key += " " + strings.Join(args, " ")
	}
	m.calls = append(m.calls, key)
	if m.handler != nil {
		return m.handler(name, args...)
	}
	return nil, nil, exec.ErrNotFound
}

func copySelfAsBinary(t *testing.T, dir, name string) string {
	t.Helper()
	srcPath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	ext := ""
	if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(name), ".exe") {
		ext = ".exe"
	}
	dstPath := filepath.Join(dir, name+ext)

	in, err := os.Open(srcPath)
	if err != nil {
		t.Fatalf("open executable %q: %v", srcPath, err)
	}
	defer in.Close()

	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		t.Fatalf("create helper binary %q: %v", dstPath, err)
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		t.Fatalf("copy helper binary %q: %v", dstPath, err)
	}
	if err := out.Close(); err != nil {
		t.Fatalf("close helper binary %q: %v", dstPath, err)
	}
	return dstPath
}

func findIssue(issues []protocol.EnvIssue, component string) (protocol.EnvIssue, bool) {
	for _, iss := range issues {
		if iss.Component == component {
			return iss, true
		}
	}
	return protocol.EnvIssue{}, false
}

func TestDoctorReportsMissingToolsPermissionsAndRemediationSpecs(t *testing.T) {
	devicesJSON := `{
  "devices": {
    "com.apple.CoreSimulator.SimRuntime.iOS-18-2": [
      {"udid": "SIM-1", "name": "iPhone 16", "state": "Booted", "isAvailable": true},
      {"udid": "SIM-2", "name": "iPhone 16 Pro", "state": "Shutdown", "isAvailable": true}
    ]
  }
}`
	runtimesJSON := `{
  "runtimes": [
    {"identifier": "com.apple.CoreSimulator.SimRuntime.iOS-18-2", "name": "iOS 18.2", "isAvailable": true}
  ]
}`

	runner := &mockCommandRunner{
		handler: func(name string, args ...string) ([]byte, []byte, error) {
			cmd := name
			if len(args) > 0 {
				cmd += " " + strings.Join(args, " ")
			}
			switch cmd {
			case "sw_vers":
				return []byte("ProductName:\t\tmacOS\nProductVersion:\t\t15.2\nBuildVersion:\t\t24C101\n"), nil, nil
			case "pmset -g":
				return []byte("System-wide power settings:\n sleep\t\t0\n displaysleep\t10\n"), nil, nil
			case "brew --version":
				return []byte("Homebrew 4.4.12\n"), nil, nil
			case "xcodebuild -version":
				return []byte("Xcode 16.2\nBuild version 16C5032a\n"), nil, nil
			case "xcodebuild -checkFirstLaunchStatus":
				return nil, []byte("Agreeing to the Xcode/iOS license requires admin privileges, please run \"sudo xcodebuild -license\" and then retry this command.\n"), errors.New("exit status 69")
			case "xcode-select -p":
				return []byte("/Applications/Xcode.app/Contents/Developer\n"), nil, nil
			case "swift --version":
				return []byte("swift-driver version: 1.115 Apple Swift version 6.0.3\n"), nil, nil
			case "xcrun simctl help":
				return []byte("usage: simctl\n"), nil, nil
			case "xcrun devicectl --version":
				return []byte("443.19\n"), nil, nil
			case "xcrun simctl list devices available -j":
				return []byte(devicesJSON), nil, nil
			case "xcrun simctl list runtimes -j":
				return []byte(runtimesJSON), nil, nil
			case "axe --version":
				return nil, nil, exec.ErrNotFound
			case "pymobiledevice3 version":
				return []byte("4.14.0\n"), nil, nil
			case "ffmpeg -version":
				return nil, nil, exec.ErrNotFound
			case "cliclick -V":
				return []byte("cliclick 5.1\n"), nil, nil
			case "cargo --version":
				return []byte("cargo 1.84.0\n"), nil, nil
			case "rustup --version":
				return []byte("rustup 1.27.1\n"), nil, nil
			case "rustup target list --installed":
				return []byte("aarch64-apple-darwin (default)\naarch64-apple-ios\n"), nil, nil
			case "node --version":
				return []byte("v22.12.0\n"), nil, nil
			case "pnpm --version":
				return []byte("9.15.0\n"), nil, nil
			case "pod --version":
				return []byte("1.16.2\n"), nil, nil
			default:
				return nil, nil, exec.ErrNotFound
			}
		},
	}

	simDriver := simulator.NewExecSimulatorDriver(runner, t.TempDir())
	cfg := config.DefaultDaemonConfig()
	cfg.WorkspaceRoot = t.TempDir()
	cfg.StateDir = t.TempDir()
	cfg.KeepAwake = true

	envStore := jobs.NewEnvStore(nil, nil)
	desktopProbe := func(context.Context) (protocol.DesktopStatus, bool) {
		return protocol.DesktopStatus{
			ScreenLocked:           false,
			AccessibilityGranted:   false,
			ScreenRecordingGranted: true,
			ResponsibleBinary:      "/Users/dev/.local/bin/mac-agentd",
		}, true
	}
	deviceProbe := func(context.Context) (int, int) {
		return 1, 2
	}
	signingProbe := func(context.Context) protocol.EnvSigningSummary {
		return protocol.EnvSigningSummary{
			IdentitiesCount:              2,
			BuildKeychainExists:          true,
			BuildKeychainUnlocked:        true,
			BuildKeychainIdentitiesCount: 1,
		}
	}

	doc := NewDoctor(cfg, envStore, runner, simDriver, desktopProbe, deviceProbe, signingProbe)
	doc.DiskFreeFn = func(string) uint64 { return 120 << 30 }

	resp := doc.Inspect(context.Background())

	if resp.Host.ProductName != "macOS" || resp.Host.ProductVersion != "15.2" || resp.Host.BuildVersion != "24C101" {
		t.Fatalf("unexpected host product info: %+v", resp.Host)
	}
	if resp.Host.DiskFreeBytes != 120<<30 {
		t.Fatalf("DiskFreeBytes = %d, want %d", resp.Host.DiskFreeBytes, uint64(120<<30))
	}
	if !resp.Host.Sleep.KeepAwakeActive || !strings.Contains(resp.Host.Sleep.PmsetSummary, "sleep=0") {
		t.Fatalf("unexpected sleep status: %+v", resp.Host.Sleep)
	}

	if !resp.Permissions.Checked || resp.Permissions.AccessibilityGranted || !resp.Permissions.ScreenRecordingGranted {
		t.Fatalf("unexpected permissions: %+v", resp.Permissions)
	}
	if resp.Permissions.ResponsibleBinary != "/Users/dev/.local/bin/mac-agentd" {
		t.Fatalf("ResponsibleBinary = %q", resp.Permissions.ResponsibleBinary)
	}

	tc := resp.Toolchains
	if tc.Homebrew != "Homebrew 4.4.12" || !strings.Contains(tc.Xcode, "Xcode 16.2") {
		t.Fatalf("unexpected homebrew/xcode: %+v", tc)
	}
	if tc.XcodeLicenseAccepted {
		t.Fatalf("expected XcodeLicenseAccepted=false")
	}
	if !tc.CLTInstalled || !tc.Simctl || !tc.Devicectl {
		t.Fatalf("expected CLT/Simctl/Devicectl true: %+v", tc)
	}
	if tc.Axe != "" || tc.FFmpeg != "" {
		t.Fatalf("expected missing Axe and FFmpeg, got axe=%q ffmpeg=%q", tc.Axe, tc.FFmpeg)
	}
	if tc.Pymobiledevice3 != "4.14.0" || tc.Cliclick != "cliclick 5.1" {
		t.Fatalf("unexpected pymobiledevice3/cliclick: %+v", tc)
	}
	wantTargets := []string{"aarch64-apple-darwin", "aarch64-apple-ios"}
	if !reflect.DeepEqual(tc.RustupTargets, wantTargets) {
		t.Fatalf("RustupTargets = %v, want %v", tc.RustupTargets, wantTargets)
	}

	if resp.Simulators.AvailableCount != 2 || resp.Simulators.BootedCount != 1 {
		t.Fatalf("unexpected simulator counts: %+v", resp.Simulators)
	}
	if !reflect.DeepEqual(resp.Simulators.Runtimes, []string{"iOS 18.2"}) {
		t.Fatalf("Simulators.Runtimes = %v, want [iOS 18.2]", resp.Simulators.Runtimes)
	}
	if resp.Devices.ConnectedCount != 1 || resp.Devices.PairedCount != 2 {
		t.Fatalf("unexpected devices summary: %+v", resp.Devices)
	}
	if resp.Signing.IdentitiesCount != 2 || !resp.Signing.BuildKeychainExists || !resp.Signing.BuildKeychainUnlocked || resp.Signing.BuildKeychainIdentitiesCount != 1 {
		t.Fatalf("unexpected signing summary: %+v", resp.Signing)
	}

	// Verify structured EnvIssue remediation entries.
	axeIssue, ok := findIssue(resp.Issues, "axe")
	if !ok || !axeIssue.AutoInstallable || axeIssue.InstallSpec == nil ||
		axeIssue.InstallSpec.Manager != "brew" || !reflect.DeepEqual(axeIssue.InstallSpec.Packages, []string{"cameroncooke/axe/axe"}) {
		t.Fatalf("unexpected axe issue: ok=%v issue=%+v", ok, axeIssue)
	}

	ffmpegIssue, ok := findIssue(resp.Issues, "ffmpeg")
	if !ok || !ffmpegIssue.AutoInstallable || ffmpegIssue.InstallSpec == nil ||
		ffmpegIssue.InstallSpec.Manager != "brew" || !reflect.DeepEqual(ffmpegIssue.InstallSpec.Packages, []string{"ffmpeg"}) {
		t.Fatalf("unexpected ffmpeg issue: ok=%v issue=%+v", ok, ffmpegIssue)
	}

	rustIssue, ok := findIssue(resp.Issues, "rustup")
	if !ok || !rustIssue.AutoInstallable || rustIssue.InstallSpec == nil ||
		rustIssue.InstallSpec.Manager != "rustup" || !reflect.DeepEqual(rustIssue.InstallSpec.Packages, []string{"aarch64-apple-ios-sim"}) {
		t.Fatalf("unexpected rustup issue: ok=%v issue=%+v", ok, rustIssue)
	}

	licenseIssue, ok := findIssue(resp.Issues, "xcode_license")
	if !ok || licenseIssue.AutoInstallable || licenseIssue.InstallSpec != nil ||
		licenseIssue.ManualCommand != "sudo xcodebuild -license accept" {
		t.Fatalf("unexpected xcode_license issue: ok=%v issue=%+v", ok, licenseIssue)
	}

	accIssue, ok := findIssue(resp.Issues, "accessibility")
	if !ok || accIssue.AutoInstallable || !strings.Contains(accIssue.Message, "/Users/dev/.local/bin/mac-agentd") {
		t.Fatalf("unexpected accessibility issue: ok=%v issue=%+v", ok, accIssue)
	}
}

func TestInstallerRejectsFlagAndShellInjection(t *testing.T) {
	badPackages := []string{
		"",
		"-v",
		"--evil",
		"--force=yes",
		"-",
		"axe;rm -rf /",
		"$(whoami)",
		"`id`",
		"foo && bar",
		"foo | cat",
		"foo bar",
		"foo'bar",
		`foo"bar`,
		"foo..bar",
		"../secret",
		".hidden",
		"/abs/path",
		"pkg\nrm",
		strings.Repeat("a", 129),
	}
	for _, pkg := range badPackages {
		if err := ValidatePackageName(pkg); err == nil {
			t.Fatalf("ValidatePackageName(%q) unexpectedly succeeded", pkg)
		}
	}

	goodPackages := []string{
		"cameroncooke/axe/axe",
		"ffmpeg",
		"python@3.12",
		"aarch64-apple-ios-sim",
		"com.apple.CoreSimulator.SimDeviceType.iPhone-16",
		"com.apple.CoreSimulator.SimRuntime.iOS-18-2",
		"iOS",
		strings.Repeat("a", 128),
	}
	for _, pkg := range goodPackages {
		if err := ValidatePackageName(pkg); err != nil {
			t.Fatalf("ValidatePackageName(%q) unexpectedly failed: %v", pkg, err)
		}
	}

	stateDir := t.TempDir()
	wsRoot := t.TempDir()
	locks := jobs.NewLockManager()
	envStore := jobs.NewEnvStore(nil, nil)
	jobMgr := jobs.NewManager(wsRoot, stateDir, locks, nil, 60, 1800, 20, 7)
	audit := security.NewAuditLogger(stateDir)
	inst := NewInstaller(config.DefaultDaemonConfig(), envStore, jobMgr, audit, func(name string) string { return name })

	badReqs := []struct {
		name string
		req  protocol.EnvInstallRequest
	}{
		{name: "flag --evil", req: protocol.EnvInstallRequest{Manager: "brew", Packages: []string{"--evil"}}},
		{name: "flag -v", req: protocol.EnvInstallRequest{Manager: "brew", Packages: []string{"-v"}}},
		{name: "semicolon injection", req: protocol.EnvInstallRequest{Manager: "brew", Packages: []string{"axe;rm -rf /"}}},
		{name: "subshell injection", req: protocol.EnvInstallRequest{Manager: "brew", Packages: []string{"$(whoami)"}}},
		{name: "empty packages", req: protocol.EnvInstallRequest{Manager: "brew", Packages: nil}},
		{name: "unknown manager", req: protocol.EnvInstallRequest{Manager: "apt", Packages: []string{"curl"}}},
		{name: "unknown brew action", req: protocol.EnvInstallRequest{Manager: "brew", Action: "uninstall", Packages: []string{"ffmpeg"}}},
		{name: "unsupported xcode platform", req: protocol.EnvInstallRequest{Manager: "xcode", Packages: []string{"Android"}}},
		{name: "lowercase xcode platform", req: protocol.EnvInstallRequest{Manager: "xcode", Packages: []string{"ios"}}},
		{name: "multiple xcode platforms", req: protocol.EnvInstallRequest{Manager: "xcode", Packages: []string{"iOS", "macOS"}}},
		{name: "simctl create bad name flag", req: protocol.EnvInstallRequest{Manager: "simctl", Action: "create", Packages: []string{"--evil", "com.apple.CoreSimulator.SimDeviceType.iPhone-16"}}},
		{name: "simctl create bad name shell", req: protocol.EnvInstallRequest{Manager: "simctl", Action: "create", Packages: []string{"Phone;id", "com.apple.CoreSimulator.SimDeviceType.iPhone-16"}}},
		{name: "simctl create bad device type", req: protocol.EnvInstallRequest{Manager: "simctl", Action: "create", Packages: []string{"iPhone 16", "--evil"}}},
		{name: "simctl create bad runtime", req: protocol.EnvInstallRequest{Manager: "simctl", Action: "create", Packages: []string{"iPhone 16", "com.apple.CoreSimulator.SimDeviceType.iPhone-16", "com.apple.SimRuntime;id"}}},
		{name: "simctl create too few args", req: protocol.EnvInstallRequest{Manager: "simctl", Action: "create", Packages: []string{"iPhone 16"}}},
		{name: "simctl create too many args", req: protocol.EnvInstallRequest{Manager: "simctl", Action: "create", Packages: []string{"iPhone 16", "a", "b", "c"}}},
		{name: "simctl create name over 64 chars", req: protocol.EnvInstallRequest{Manager: "simctl", Action: "create", Packages: []string{strings.Repeat("a", 65), "com.apple.CoreSimulator.SimDeviceType.iPhone-16"}}},
		{name: "simctl create name trailing space", req: protocol.EnvInstallRequest{Manager: "simctl", Action: "create", Packages: []string{"iPhone 16 ", "com.apple.CoreSimulator.SimDeviceType.iPhone-16"}}},
		{name: "simctl create name dotdot", req: protocol.EnvInstallRequest{Manager: "simctl", Action: "create", Packages: []string{"iPhone..16", "com.apple.CoreSimulator.SimDeviceType.iPhone-16"}}},
		{name: "simctl empty action", req: protocol.EnvInstallRequest{Manager: "simctl", Packages: []string{"iPhone 16", "com.apple.CoreSimulator.SimDeviceType.iPhone-16"}}},
		{name: "simctl runtime_list with unexpected args", req: protocol.EnvInstallRequest{Manager: "simctl", Action: "runtime_list", Packages: []string{"extra"}}},
	}

	for _, tc := range badReqs {
		t.Run(tc.name, func(t *testing.T) {
			_, err := inst.Install(context.Background(), tc.req)
			if !errors.Is(err, ErrInvalidInstallRequest) {
				t.Fatalf("Install(%+v) err = %v, want ErrInvalidInstallRequest", tc.req, err)
			}
		})
	}

	// Disabled policy returns ErrEnvInstallDisabled.
	disabled := false
	disabledCfg := config.DefaultDaemonConfig()
	disabledCfg.AllowEnvInstall = &disabled
	disabledInst := NewInstaller(disabledCfg, envStore, jobMgr, audit, func(name string) string { return name })

	_, err := disabledInst.Install(context.Background(), protocol.EnvInstallRequest{
		Manager:  "brew",
		Packages: []string{"ffmpeg"},
	})
	if !errors.Is(err, ErrEnvInstallDisabled) {
		t.Fatalf("Install with AllowEnvInstall=false err = %v, want ErrEnvInstallDisabled", err)
	}
}

func TestInstallerRunsExclusiveHostJobRefreshesEnvAndAudits(t *testing.T) {
	stateDir := t.TempDir()
	wsRoot := t.TempDir()
	binDir := t.TempDir()
	brewBin := copySelfAsBinary(t, binDir, "brew")

	locks := jobs.NewLockManager()
	envStore := jobs.NewEnvStore(nil, map[string]string{
		helperEnvKey:      "1",
		"SECRET_API_KEY":  "secret-should-not-audit-12345",
		"MAC_AGENT_TOKEN": "bearer-secret-99999",
	})
	jobMgr := jobs.NewManager(wsRoot, stateDir, locks, envStore.Snapshot(), 60, 1800, 20, 7)
	jobMgr.SetEnvStore(envStore)
	audit := security.NewAuditLogger(stateDir)

	inst := NewInstaller(config.DefaultDaemonConfig(), envStore, jobMgr, audit, func(name string) string {
		if name == "brew" {
			return brewBin
		}
		return ""
	})

	ctx := context.Background()

	// 1. Successful install runs exact argv ["install", "cameroncooke/axe/axe"] and refreshes EnvStore on exit 0.
	t.Setenv("ENVMGR_POST_INSTALL_MARKER", "installed-axe-ready")
	if strings.Contains(strings.Join(envStore.Snapshot(), "\n"), "ENVMGR_POST_INSTALL_MARKER=installed-axe-ready") {
		t.Fatalf("expected ENVMGR_POST_INSTALL_MARKER absent before Refresh")
	}

	info, err := inst.Install(ctx, protocol.EnvInstallRequest{
		Manager:  "brew",
		Packages: []string{"cameroncooke/axe/axe"},
		WaitMs:   5000,
	})
	if err != nil {
		t.Fatalf("Install success err = %v", err)
	}
	if info.Status != protocol.JobSucceeded || info.ExitCode == nil || *info.ExitCode != 0 {
		t.Fatalf("unexpected install job info: %+v", info)
	}
	if !strings.Contains(info.Output, "ARGV:install|cameroncooke/axe/axe") {
		t.Fatalf("unexpected brew argv output: %q", info.Output)
	}
	if !strings.Contains(strings.Join(envStore.Snapshot(), "\n"), "ENVMGR_POST_INSTALL_MARKER=installed-axe-ready") {
		t.Fatalf("expected EnvStore.Refresh() to update snapshot after exit 0")
	}

	// 2. Non-zero exit must NOT call EnvStore.Refresh().
	envStore.SetForTest([]string{
		helperEnvKey + "=1",
		"PATH=" + os.Getenv("PATH"),
	})
	t.Setenv("ENVMGR_SHOULD_NOT_REFRESH", "nope-on-fail")

	failInfo, err := inst.Install(ctx, protocol.EnvInstallRequest{
		Manager:  "brew",
		Packages: []string{"fail-pkg"},
		WaitMs:   5000,
	})
	if err != nil {
		t.Fatalf("Install fail-pkg start err = %v", err)
	}
	if failInfo.Status != protocol.JobFailed || failInfo.ExitCode == nil || *failInfo.ExitCode != 3 {
		t.Fatalf("expected failed exit code 3, got %+v", failInfo)
	}
	if strings.Contains(strings.Join(envStore.Snapshot(), "\n"), "ENVMGR_SHOULD_NOT_REFRESH=nope-on-fail") {
		t.Fatalf("EnvStore.Refresh() must NOT be called on non-zero exit")
	}

	// 3. Concurrent install hits jobs.ErrWorkspaceBusy on "__host_install__".
	envStore.SetForTest([]string{
		helperEnvKey + "=1",
		"PATH=" + os.Getenv("PATH"),
	})
	slowJob, err := inst.Install(ctx, protocol.EnvInstallRequest{
		Manager:  "brew",
		Packages: []string{"sleep-pkg"},
		WaitMs:   10,
	})
	if err != nil {
		t.Fatalf("Install slowJob err = %v", err)
	}
	defer func() {
		_, _ = jobMgr.Cancel(slowJob.JobID)
	}()

	_, err = inst.Install(ctx, protocol.EnvInstallRequest{
		Manager:  "brew",
		Packages: []string{"ffmpeg"},
		WaitMs:   100,
	})
	if !errors.Is(err, jobs.ErrWorkspaceBusy) {
		t.Fatalf("concurrent Install err = %v, want jobs.ErrWorkspaceBusy", err)
	}
	var busyErr *jobs.WorkspaceBusyError
	if !errors.As(err, &busyErr) || busyErr.WorkspaceID != "__host_install__" {
		t.Fatalf("expected WorkspaceBusyError on __host_install__, got %v", err)
	}

	// Cancel slowJob before reading audit and cleaning up temp dir.
	_, _ = jobMgr.Cancel(slowJob.JobID)

	// 4. audit.jsonl records install actions without leaking env values.
	rawAudit, err := os.ReadFile(audit.Path())
	if err != nil {
		t.Fatalf("read audit.jsonl: %v", err)
	}
	auditText := string(rawAudit)
	if strings.Contains(auditText, "secret-should-not-audit-12345") || strings.Contains(auditText, "bearer-secret-99999") {
		t.Fatalf("audit.jsonl leaked env secret values:\n%s", auditText)
	}

	lines := strings.Split(strings.TrimSpace(auditText), "\n")
	if len(lines) < 3 {
		t.Fatalf("expected >= 3 audit entries, got %d:\n%s", len(lines), auditText)
	}
	var first security.AuditEntry
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatalf("unmarshal audit entry: %v", err)
	}
	if first.Action != "env_install" || !strings.Contains(first.Command, "cameroncooke/axe/axe") || first.Outcome != "succeeded" {
		t.Fatalf("unexpected first audit entry: %+v", first)
	}
}

func TestInstallerArgvBuildersForAllManagers(t *testing.T) {
	allPresent := func(name string) string { return "/opt/bin/" + name }
	pipxMissing := func(name string) string {
		if name == "pipx" {
			return ""
		}
		return "/opt/bin/" + name
	}

	cases := []struct {
		name      string
		req       protocol.EnvInstallRequest
		lookupBin func(string) string
		wantArgv  []string
	}{
		{
			name:      "brew default install",
			req:       protocol.EnvInstallRequest{Manager: "brew", Packages: []string{"cameroncooke/axe/axe", "ffmpeg"}},
			lookupBin: allPresent,
			wantArgv:  []string{"/opt/bin/brew", "install", "cameroncooke/axe/axe", "ffmpeg"},
		},
		{
			name:      "brew upgrade",
			req:       protocol.EnvInstallRequest{Manager: "brew", Action: "upgrade", Packages: []string{"ffmpeg"}},
			lookupBin: allPresent,
			wantArgv:  []string{"/opt/bin/brew", "upgrade", "ffmpeg"},
		},
		{
			name:      "brew tap",
			req:       protocol.EnvInstallRequest{Manager: "brew", Action: "tap", Packages: []string{"cameroncooke/axe"}},
			lookupBin: allPresent,
			wantArgv:  []string{"/opt/bin/brew", "tap", "cameroncooke/axe"},
		},
		{
			name:      "rustup default target add",
			req:       protocol.EnvInstallRequest{Manager: "rustup", Packages: []string{"aarch64-apple-ios", "aarch64-apple-ios-sim"}},
			lookupBin: allPresent,
			wantArgv:  []string{"/opt/bin/rustup", "target", "add", "aarch64-apple-ios", "aarch64-apple-ios-sim"},
		},
		{
			name:      "rustup explicit target_add",
			req:       protocol.EnvInstallRequest{Manager: "rustup", Action: "target_add", Packages: []string{"aarch64-apple-darwin"}},
			lookupBin: allPresent,
			wantArgv:  []string{"/opt/bin/rustup", "target", "add", "aarch64-apple-darwin"},
		},
		{
			name:      "rustup add alias",
			req:       protocol.EnvInstallRequest{Manager: "rustup", Action: "add", Packages: []string{"aarch64-apple-darwin"}},
			lookupBin: allPresent,
			wantArgv:  []string{"/opt/bin/rustup", "target", "add", "aarch64-apple-darwin"},
		},
		{
			name:      "xcode downloadPlatform iOS",
			req:       protocol.EnvInstallRequest{Manager: "xcode", Packages: []string{"iOS"}},
			lookupBin: allPresent,
			wantArgv:  []string{"/opt/bin/xcodebuild", "-downloadPlatform", "iOS"},
		},
		{
			name:      "xcode downloadPlatform macOS",
			req:       protocol.EnvInstallRequest{Manager: "xcode", Action: "download_platform", Packages: []string{"macOS"}},
			lookupBin: allPresent,
			wantArgv:  []string{"/opt/bin/xcodebuild", "-downloadPlatform", "macOS"},
		},
		{
			name:      "xcode downloadPlatform visionOS",
			req:       protocol.EnvInstallRequest{Manager: "xcode", Packages: []string{"visionOS"}},
			lookupBin: allPresent,
			wantArgv:  []string{"/opt/bin/xcodebuild", "-downloadPlatform", "visionOS"},
		},
		{
			name:      "xcode downloadPlatform watchOS",
			req:       protocol.EnvInstallRequest{Manager: "xcode", Packages: []string{"watchOS"}},
			lookupBin: allPresent,
			wantArgv:  []string{"/opt/bin/xcodebuild", "-downloadPlatform", "watchOS"},
		},
		{
			name:      "pipx present",
			req:       protocol.EnvInstallRequest{Manager: "pipx", Packages: []string{"pymobiledevice3"}},
			lookupBin: allPresent,
			wantArgv:  []string{"/opt/bin/pipx", "install", "pymobiledevice3"},
		},
		{
			name:      "simctl create without runtime",
			req:       protocol.EnvInstallRequest{Manager: "simctl", Action: "create", Packages: []string{"iPhone 16", "com.apple.CoreSimulator.SimDeviceType.iPhone-16"}},
			lookupBin: allPresent,
			wantArgv:  []string{"/opt/bin/xcrun", "simctl", "create", "iPhone 16", "com.apple.CoreSimulator.SimDeviceType.iPhone-16"},
		},
		{
			name:      "simctl create with runtime",
			req:       protocol.EnvInstallRequest{Manager: "simctl", Action: "create", Packages: []string{"iPhone 16 Pro", "com.apple.CoreSimulator.SimDeviceType.iPhone-16-Pro", "com.apple.CoreSimulator.SimRuntime.iOS-18-2"}},
			lookupBin: allPresent,
			wantArgv:  []string{"/opt/bin/xcrun", "simctl", "create", "iPhone 16 Pro", "com.apple.CoreSimulator.SimDeviceType.iPhone-16-Pro", "com.apple.CoreSimulator.SimRuntime.iOS-18-2"},
		},
		{
			name:      "simctl runtime_list",
			req:       protocol.EnvInstallRequest{Manager: "simctl", Action: "runtime_list"},
			lookupBin: allPresent,
			wantArgv:  []string{"/opt/bin/xcrun", "simctl", "runtime", "list"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inst := NewInstaller(config.DefaultDaemonConfig(), nil, nil, nil, tc.lookupBin)
			got, err := inst.buildInstallArgv(tc.req)
			if err != nil {
				t.Fatalf("buildInstallArgv(%+v) unexpected err: %v", tc.req, err)
			}
			if !reflect.DeepEqual(got, tc.wantArgv) {
				t.Fatalf("buildInstallArgv(%+v) = %v, want %v", tc.req, got, tc.wantArgv)
			}
		})
	}

	t.Run("pipx absent returns clear brew install pipx dependency error", func(t *testing.T) {
		inst := NewInstaller(config.DefaultDaemonConfig(), nil, nil, nil, pipxMissing)
		_, err := inst.buildInstallArgv(protocol.EnvInstallRequest{
			Manager:  "pipx",
			Packages: []string{"pymobiledevice3"},
		})
		if !errors.Is(err, simulator.ErrMissingDependency) {
			t.Fatalf("expected simulator.ErrMissingDependency, got %v", err)
		}
		var depErr *simulator.MissingDependencyError
		if !errors.As(err, &depErr) {
			t.Fatalf("expected *simulator.MissingDependencyError, got %T", err)
		}
		if depErr.Dependency != "pipx" || depErr.InstallHint.Manager != "brew" || !reflect.DeepEqual(depErr.InstallHint.Packages, []string{"pipx"}) {
			t.Fatalf("unexpected MissingDependencyError: %+v", depErr)
		}
		if !strings.Contains(err.Error(), "brew") || !strings.Contains(err.Error(), "pipx") {
			t.Fatalf("expected actionable brew install pipx guidance, got %q", err.Error())
		}
	})

	t.Run("nil lookupBin does not panic and avoids pip install --user", func(t *testing.T) {
		inst := &Installer{cfg: config.DefaultDaemonConfig()}
		got, err := inst.buildInstallArgv(protocol.EnvInstallRequest{
			Manager:  "pipx",
			Packages: []string{"pymobiledevice3"},
		})
		if err != nil {
			t.Fatalf("unexpected err with nil lookupBin: %v", err)
		}
		want := []string{"pipx", "install", "pymobiledevice3"}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	})
}

func TestDoctorHealthyEnvAndEdgeCases(t *testing.T) {
	runner := &mockCommandRunner{
		handler: func(name string, args ...string) ([]byte, []byte, error) {
			cmd := name
			if len(args) > 0 {
				cmd += " " + strings.Join(args, " ")
			}
			switch cmd {
			case "sw_vers":
				return []byte("ProductName: macOS\nProductVersion: 15.2\nBuildVersion: 24C101\n"), nil, nil
			case "pmset -g":
				return []byte(" sleep 0\n"), nil, nil
			case "brew --version":
				return []byte("Homebrew 4.4.12\n"), nil, nil
			case "xcodebuild -version":
				return []byte("Xcode 16.2\nBuild version 16C5032a\n"), nil, nil
			case "xcodebuild -checkFirstLaunchStatus":
				return nil, nil, nil
			case "xcode-select -p":
				return []byte("/Applications/Xcode.app/Contents/Developer\n"), nil, nil
			case "swift --version":
				return []byte("Apple Swift version 6.0.3\n"), nil, nil
			case "xcrun simctl help":
				return []byte("usage: simctl\n"), nil, nil
			case "xcrun devicectl --version":
				return []byte("443.19\n"), nil, nil
			case "xcrun simctl list devices available -j":
				return []byte(`{"devices":{"com.apple.CoreSimulator.SimRuntime.iOS-18-2":[{"udid":"S1","name":"iPhone 16","state":"Shutdown","isAvailable":true}]}}`), nil, nil
			case "xcrun simctl list runtimes -j":
				return []byte(`{"runtimes":[{"identifier":"com.apple.CoreSimulator.SimRuntime.iOS-18-2","name":"iOS 18.2","isAvailable":true}]}`), nil, nil
			case "axe --version":
				return []byte("1.0.0\n"), nil, nil
			case "pymobiledevice3 version":
				return []byte("4.14.0\n"), nil, nil
			case "ffmpeg -version":
				return []byte("ffmpeg version 7.1\n"), nil, nil
			case "cliclick -V":
				return []byte("cliclick 5.1\n"), nil, nil
			case "cargo --version":
				return []byte("cargo 1.84.0\n"), nil, nil
			case "rustup --version":
				return []byte("rustup 1.27.1\n"), nil, nil
			case "rustup target list --installed":
				return []byte("aarch64-apple-darwin (default)\naarch64-apple-ios\naarch64-apple-ios-sim\n"), nil, nil
			case "node --version":
				return []byte("v22.12.0\n"), nil, nil
			case "pnpm --version":
				return []byte("9.15.0\n"), nil, nil
			case "pod --version":
				return []byte("1.16.2\n"), nil, nil
			default:
				return nil, nil, exec.ErrNotFound
			}
		},
	}

	cfg := config.DefaultDaemonConfig()
	cfg.WorkspaceRoot = t.TempDir()
	doc := NewDoctor(
		cfg,
		nil,
		runner,
		nil, // exercise direct xcrun simctl JSON fallback when sim driver is nil
		func(context.Context) (protocol.DesktopStatus, bool) {
			return protocol.DesktopStatus{
				ScreenLocked:           true,
				AccessibilityGranted:   true,
				ScreenRecordingGranted: true,
				ResponsibleBinary:      "/Users/dev/.local/bin/mac-agentd",
			}, true
		},
		nil,
		func(context.Context) protocol.EnvSigningSummary {
			return protocol.EnvSigningSummary{
				IdentitiesCount:              1,
				BuildKeychainExists:          true,
				BuildKeychainUnlocked:        true,
				BuildKeychainIdentitiesCount: 1,
			}
		},
	)
	doc.DiskFreeFn = func(string) uint64 { return 512 << 20 } // 512 MiB triggers low-disk warning
	doc.LaunchAgentFn = func(context.Context) string { return "loaded" }

	resp := doc.Inspect(context.Background())
	if !resp.Toolchains.XcodeLicenseAccepted {
		t.Fatalf("expected XcodeLicenseAccepted=true")
	}
	if resp.Host.LaunchAgent != "loaded" || !resp.Host.ScreenLocked {
		t.Fatalf("unexpected host fields: %+v", resp.Host)
	}
	if resp.Simulators.AvailableCount != 1 || !reflect.DeepEqual(resp.Simulators.Runtimes, []string{"iOS 18.2"}) {
		t.Fatalf("unexpected simulators with nil SimulatorDriver: %+v", resp.Simulators)
	}
	if _, ok := findIssue(resp.Issues, "disk"); !ok {
		t.Fatalf("expected low disk warning issue, got %+v", resp.Issues)
	}
	if _, ok := findIssue(resp.Issues, "screen_locked"); !ok {
		t.Fatalf("expected screen_locked info issue, got %+v", resp.Issues)
	}
	for _, unexpected := range []string{"axe", "ffmpeg", "rustup", "xcode_license", "accessibility", "screen_recording"} {
		if iss, ok := findIssue(resp.Issues, unexpected); ok {
			t.Fatalf("did not expect issue %q in healthy environment, got %+v", unexpected, iss)
		}
	}
}

func TestInstallerDefaultLookupBinUsesEnvStorePath(t *testing.T) {
	binDir := t.TempDir()
	pipxPath := copySelfAsBinary(t, binDir, "pipx")

	store := jobs.NewEnvStore(nil, nil)
	store.SetForTest([]string{"PATH=" + binDir})

	inst := NewInstaller(config.DefaultDaemonConfig(), store, nil, nil, nil)
	gotPresent, err := inst.buildInstallArgv(protocol.EnvInstallRequest{
		Manager:  "pipx",
		Packages: []string{"pymobiledevice3"},
	})
	if err != nil {
		t.Fatalf("buildInstallArgv pipx present err = %v", err)
	}
	wantPresent := []string{pipxPath, "install", "pymobiledevice3"}
	if len(gotPresent) != len(wantPresent) || !pathsEqual(gotPresent[0], wantPresent[0]) || !reflect.DeepEqual(gotPresent[1:], wantPresent[1:]) {
		t.Fatalf("got %v, want %v", gotPresent, wantPresent)
	}

	// Clearing PATH triggers MissingDependencyError recommending brew install pipx instead of PEP 668 pip install --user.
	store.SetForTest([]string{"PATH=" + t.TempDir()})
	_, err = inst.buildInstallArgv(protocol.EnvInstallRequest{
		Manager:  "pipx",
		Packages: []string{"pymobiledevice3"},
	})
	if !errors.Is(err, simulator.ErrMissingDependency) {
		t.Fatalf("buildInstallArgv with missing pipx err = %v, want simulator.ErrMissingDependency", err)
	}
	var depErr *simulator.MissingDependencyError
	if !errors.As(err, &depErr) || depErr.Dependency != "pipx" ||
		depErr.InstallHint.Manager != "brew" || !reflect.DeepEqual(depErr.InstallHint.Packages, []string{"pipx"}) {
		t.Fatalf("unexpected MissingDependencyError: %+v", depErr)
	}
}

func TestDoctorSigningIssuePriority(t *testing.T) {
	baseCfg := config.DefaultDaemonConfig()
	baseCfg.WorkspaceRoot = t.TempDir()
	healthyRunner := &mockCommandRunner{
		handler: func(name string, args ...string) ([]byte, []byte, error) {
			return nil, nil, nil
		},
	}

	cases := []struct {
		name             string
		summary          protocol.EnvSigningSummary
		wantSeverity     string
		wantMsgContains  string
		wantManualImport bool
		wantNoSigningIss bool
	}{
		{
			name: "missing build keychain",
			summary: protocol.EnvSigningSummary{
				BuildKeychainExists:          false,
				BuildKeychainUnlocked:        false,
				BuildKeychainIdentitiesCount: 0,
			},
			wantSeverity:     "info",
			wantMsgContains:  "create_keychain",
			wantManualImport: true,
		},
		{
			name: "locked build keychain with 0 reported identities recommends unlock_keychain NOT import-cert",
			summary: protocol.EnvSigningSummary{
				BuildKeychainExists:          true,
				BuildKeychainUnlocked:        false,
				BuildKeychainIdentitiesCount: 0,
			},
			wantSeverity:     "warning",
			wantMsgContains:  "unlock_keychain",
			wantManualImport: false,
		},
		{
			name: "unlocked build keychain with 0 identities recommends import-cert",
			summary: protocol.EnvSigningSummary{
				BuildKeychainExists:          true,
				BuildKeychainUnlocked:        true,
				BuildKeychainIdentitiesCount: 0,
			},
			wantSeverity:     "warning",
			wantMsgContains:  "no code-signing identities",
			wantManualImport: true,
		},
		{
			name: "unlocked build keychain with identities produces no signing issue",
			summary: protocol.EnvSigningSummary{
				BuildKeychainExists:          true,
				BuildKeychainUnlocked:        true,
				BuildKeychainIdentitiesCount: 1,
			},
			wantNoSigningIss: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := NewDoctor(
				baseCfg,
				nil,
				healthyRunner,
				nil,
				nil,
				nil,
				func(context.Context) protocol.EnvSigningSummary { return tc.summary },
			)
			doc.DiskFreeFn = func(string) uint64 { return 100 << 30 }
			doc.LaunchAgentFn = func(context.Context) string { return "loaded" }

			resp := doc.Inspect(context.Background())
			iss, ok := findIssue(resp.Issues, "signing")
			if tc.wantNoSigningIss {
				if ok {
					t.Fatalf("expected no signing issue, got %+v", iss)
				}
				return
			}
			if !ok {
				t.Fatalf("expected signing issue, got none (all issues=%+v)", resp.Issues)
			}
			if iss.Severity != tc.wantSeverity {
				t.Errorf("Severity = %q, want %q", iss.Severity, tc.wantSeverity)
			}
			if !strings.Contains(iss.Message, tc.wantMsgContains) {
				t.Errorf("Message = %q, want substring %q", iss.Message, tc.wantMsgContains)
			}
			hasImport := strings.Contains(iss.ManualCommand, "import-cert")
			if hasImport != tc.wantManualImport {
				t.Errorf("ManualCommand = %q (hasImport=%v), wantManualImport=%v", iss.ManualCommand, hasImport, tc.wantManualImport)
			}
		})
	}
}

func pathsEqual(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func TestEnvInstallerQueuePolicyWait(t *testing.T) {
	stateDir := t.TempDir()
	wsRoot := t.TempDir()
	binDir := t.TempDir()
	brewBin := copySelfAsBinary(t, binDir, "brew")

	locks := jobs.NewLockManager()
	envStore := jobs.NewEnvStore(nil, map[string]string{
		helperEnvKey: "1",
		"PATH":       os.Getenv("PATH"),
	})
	jobMgr := jobs.NewManager(wsRoot, stateDir, locks, envStore.Snapshot(), 60, 1800, 20, 7)
	jobMgr.SetQueueConfig(2, 5, 60)
	jobMgr.SetEnvStore(envStore)
	audit := security.NewAuditLogger(stateDir)

	inst := NewInstaller(config.DefaultDaemonConfig(), envStore, jobMgr, audit, func(name string) string {
		if name == "brew" {
			return brewBin
		}
		return ""
	})

	ctx := context.Background()
	first, err := inst.Install(ctx, protocol.EnvInstallRequest{
		Manager:  "brew",
		Packages: []string{"sleep-pkg"},
		WaitMs:   10,
	})
	if err != nil || first.Status != protocol.JobRunning {
		t.Fatalf("first Install = %+v err=%v", first, err)
	}
	defer func() {
		_, _ = jobMgr.Cancel(first.JobID)
	}()

	// Default QueuePolicy "" must still fail fast with ErrWorkspaceBusy when __host_install__ is active.
	_, err = inst.Install(ctx, protocol.EnvInstallRequest{
		Manager:  "brew",
		Packages: []string{"ffmpeg"},
		WaitMs:   50,
	})
	if !errors.Is(err, jobs.ErrWorkspaceBusy) {
		t.Fatalf("default QueuePolicy concurrent Install err = %v, want jobs.ErrWorkspaceBusy", err)
	}

	// QueuePolicy "wait" queues behind active __host_install__ and runs after first finishes.
	queued, err := inst.Install(ctx, protocol.EnvInstallRequest{
		Manager:     "brew",
		Packages:    []string{"cameroncooke/axe/axe"},
		WaitMs:      0,
		QueuePolicy: "wait",
	})
	if err != nil {
		t.Fatalf("Install with QueuePolicy=wait err = %v", err)
	}
	if queued.Status != protocol.JobQueued || queued.QueuePosition != 1 {
		t.Fatalf("Install with QueuePolicy=wait = %+v, want queued pos=1", queued)
	}

	var combined strings.Builder
	var off int64
	var logs protocol.JobLogsResponse
	for i := 0; i < 20; i++ {
		resp, rerr := jobMgr.ReadLogs(ctx, queued.JobID, off, 0, 0, 5000)
		if rerr != nil {
			t.Fatalf("ReadLogs queued install: %v", rerr)
		}
		combined.WriteString(resp.Content)
		off = resp.NextOffset
		logs = resp
		if resp.EOF {
			break
		}
	}
	if logs.Status != protocol.JobSucceeded || !logs.EOF || !strings.Contains(combined.String(), "ARGV:install|cameroncooke/axe/axe") {
		t.Fatalf("queued install logs = %+v content=%q, want succeeded with axe argv", logs, combined.String())
	}
}
