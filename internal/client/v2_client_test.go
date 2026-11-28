package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/mac-agent/mac-agent/internal/config"
	"github.com/mac-agent/mac-agent/internal/daemon"
	"github.com/mac-agent/mac-agent/internal/desktop"
	"github.com/mac-agent/mac-agent/internal/envmgr"
	"github.com/mac-agent/mac-agent/internal/jobs"
	"github.com/mac-agent/mac-agent/internal/protocol"
	"github.com/mac-agent/mac-agent/internal/recording"
	"github.com/mac-agent/mac-agent/internal/security"
	"github.com/mac-agent/mac-agent/internal/signing"
	"github.com/mac-agent/mac-agent/internal/simulator"
	"github.com/mac-agent/mac-agent/internal/syncer"
)

const clientHelperEnvKey = "GO_WANT_CLIENT_V2_HELPER"

func TestMain(m *testing.M) {
	if os.Getenv(clientHelperEnvKey) == "1" {
		base := strings.TrimSuffix(strings.ToLower(filepath.Base(os.Args[0])), ".exe")
		switch base {
		case "xcrun", "screencapture":
			runFakeClientRecorderProcess()
			return
		case "brew":
			fmt.Printf("brew %s\n", strings.Join(os.Args[1:], " "))
			os.Exit(0)
		}
	}
	os.Exit(m.Run())
}

func runFakeClientRecorderProcess() {
	if len(os.Args) < 2 {
		os.Exit(2)
	}
	outPath := os.Args[len(os.Args)-1]
	var sigCh chan os.Signal
	if runtime.GOOS != "windows" {
		sigCh = make(chan os.Signal, 2)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	}
	f, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		os.Exit(3)
	}
	if _, err := f.WriteString("FTYPMP42-CLIENT-VIDEO\n"); err != nil {
		_ = f.Close()
		os.Exit(4)
	}
	_ = f.Sync()
	if runtime.GOOS == "windows" {
		_, _ = io.Copy(io.Discard, os.Stdin)
	} else {
		<-sigCh
	}
	if _, err := f.WriteString("MOOV-FINALIZED\n"); err != nil {
		_ = f.Close()
		os.Exit(5)
	}
	_ = f.Sync()
	_ = f.Close()
	os.Exit(0)
}

func installClientTestTool(t *testing.T, binDir, name string) string {
	t.Helper()
	srcPath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	ext := ""
	if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(name), ".exe") {
		ext = ".exe"
	}
	dstPath := filepath.Join(binDir, name+ext)
	in, err := os.Open(srcPath)
	if err != nil {
		t.Fatalf("open executable: %v", err)
	}
	defer in.Close()
	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		t.Fatalf("create tool %q: %v", dstPath, err)
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		t.Fatalf("copy tool %q: %v", dstPath, err)
	}
	if err := out.Close(); err != nil {
		t.Fatalf("close tool %q: %v", dstPath, err)
	}
	return dstPath
}

type mockV2SimUI struct {
	mu    sync.Mutex
	calls []struct {
		udid string
		req  protocol.SimUIRequest
	}
	resp protocol.SimUIResponse
	err  error
}

func (m *mockV2SimUI) Execute(_ context.Context, udid string, req protocol.SimUIRequest) (protocol.SimUIResponse, error) {
	m.mu.Lock()
	m.calls = append(m.calls, struct {
		udid string
		req  protocol.SimUIRequest
	}{udid: udid, req: req})
	err := m.err
	resp := m.resp
	m.mu.Unlock()
	if err != nil {
		return protocol.SimUIResponse{}, err
	}
	resp.UDID = udid
	resp.Action = req.Action
	return resp, nil
}

type mockV2SimDebug struct {
	mu    sync.Mutex
	calls []struct {
		udid string
		req  protocol.SimDebugRequest
	}
	resp protocol.SimDebugResponse
	err  error
}

func (m *mockV2SimDebug) Execute(_ context.Context, udid string, req protocol.SimDebugRequest) (protocol.SimDebugResponse, error) {
	m.mu.Lock()
	m.calls = append(m.calls, struct {
		udid string
		req  protocol.SimDebugRequest
	}{udid: udid, req: req})
	err := m.err
	resp := m.resp
	m.mu.Unlock()
	if err != nil {
		return protocol.SimDebugResponse{}, err
	}
	resp.UDID = udid
	resp.Action = req.Action
	return resp, nil
}

type mockV2DeviceDriver struct {
	mu             sync.Mutex
	devices        []protocol.PhysicalDeviceInfo
	launchResp     protocol.DeviceLaunchResponse
	screenshotData []byte
	screenshotErr  error
}

func (m *mockV2DeviceDriver) List(_ context.Context) ([]protocol.PhysicalDeviceInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.devices, nil
}

func (m *mockV2DeviceDriver) Install(_ context.Context, _ string, _ protocol.DeviceInstallRequest) error {
	return nil
}

func (m *mockV2DeviceDriver) Launch(_ context.Context, deviceID string, req protocol.DeviceLaunchRequest) (protocol.DeviceLaunchResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	resp := m.launchResp
	resp.DeviceID = deviceID
	resp.BundleID = req.BundleID
	return resp, nil
}

func (m *mockV2DeviceDriver) Terminate(_ context.Context, _ string, _ protocol.DeviceTerminateRequest) error {
	return nil
}

func (m *mockV2DeviceDriver) CopyFrom(_ context.Context, deviceID string, req protocol.DeviceCopyFromRequest) (protocol.DeviceCopyFromResponse, error) {
	return protocol.DeviceCopyFromResponse{
		DeviceID:    deviceID,
		WorkspaceID: req.WorkspaceID,
		BundleID:    req.BundleID,
		SourcePath:  req.SourcePath,
		DestPath:    req.DestPath,
	}, nil
}

func (m *mockV2DeviceDriver) Screenshot(_ context.Context, _ string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.screenshotErr != nil {
		return nil, m.screenshotErr
	}
	return m.screenshotData, nil
}

type mockV2SigningManager struct {
	statusResp protocol.SigningStatusResponse
	createRes  protocol.SigningKeychainResult
	unlockRes  protocol.SigningKeychainResult
	lockRes    protocol.SigningKeychainResult
}

func (m *mockV2SigningManager) Status(_ context.Context) (protocol.SigningStatusResponse, error) {
	return m.statusResp, nil
}

func (m *mockV2SigningManager) CreateKeychain(_ context.Context, req protocol.SigningKeychainRequest) (protocol.SigningKeychainResult, error) {
	res := m.createRes
	if req.TimeoutSec > 0 {
		res.TimeoutSec = req.TimeoutSec
	}
	return res, nil
}

func (m *mockV2SigningManager) UnlockKeychain(_ context.Context, req protocol.SigningKeychainRequest) (protocol.SigningKeychainResult, error) {
	res := m.unlockRes
	if req.TimeoutSec > 0 {
		res.TimeoutSec = req.TimeoutSec
	}
	return res, nil
}

func (m *mockV2SigningManager) LockKeychain(_ context.Context) (protocol.SigningKeychainResult, error) {
	return m.lockRes, nil
}

func (m *mockV2SigningManager) ImportCert(_ context.Context, _, _, _ string) error {
	return nil
}

type mockV2DesktopDriver struct {
	mu             sync.Mutex
	status         protocol.DesktopStatus
	windows        []protocol.DesktopWindow
	screenshotData []byte
	screenshotErr  error
	uiTreeResp     protocol.DesktopUITreeResponse
	controlResp    protocol.DesktopControlResponse
}

func (m *mockV2DesktopDriver) Status(_ context.Context) (protocol.DesktopStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.status, nil
}

func (m *mockV2DesktopDriver) Windows(_ context.Context, appName, bundleID string) ([]protocol.DesktopWindow, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []protocol.DesktopWindow
	for _, w := range m.windows {
		if appName != "" && !strings.EqualFold(w.AppName, appName) {
			continue
		}
		if bundleID != "" && !strings.EqualFold(w.BundleID, bundleID) {
			continue
		}
		out = append(out, w)
	}
	return out, nil
}

func (m *mockV2DesktopDriver) Screenshot(_ context.Context, _, _ int) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.screenshotErr != nil {
		return nil, m.screenshotErr
	}
	if m.status.ScreenLocked {
		return nil, desktop.ErrScreenLocked
	}
	if !m.status.ScreenRecordingGranted {
		return nil, &desktop.TCCDeniedError{
			Permission:        "screen_recording",
			ResponsibleBinary: "~/.local/bin/mac-agentd",
			Instructions:      "grant Screen Recording to ~/.local/bin/mac-agentd",
		}
	}
	return m.screenshotData, nil
}

func (m *mockV2DesktopDriver) UITree(_ context.Context, _ protocol.DesktopUITreeRequest) (protocol.DesktopUITreeResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.uiTreeResp, nil
}

func (m *mockV2DesktopDriver) Control(_ context.Context, req protocol.DesktopControlRequest) (protocol.DesktopControlResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	res := m.controlResp
	res.Action = req.Action
	return res, nil
}

type mockV2DoctorRunner struct {
	outs map[string][]byte
}

func (m *mockV2DoctorRunner) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	key := name
	if len(args) > 0 {
		key += " " + strings.Join(args, " ")
	}
	if out, ok := m.outs[key]; ok {
		return out, nil, nil
	}
	return nil, nil, exec.ErrNotFound
}

type mockV2FFmpegRunner struct {
	pngData []byte
}

func (m *mockV2FFmpegRunner) Run(_ context.Context, _ string, args ...string) ([]byte, []byte, error) {
	if len(args) > 0 {
		outDir := filepath.Dir(args[len(args)-1])
		for i := 1; i <= 2; i++ {
			p := filepath.Join(outDir, fmt.Sprintf("frame-%03d.png", i))
			if err := os.WriteFile(p, m.pngData, 0o644); err != nil {
				return nil, nil, err
			}
		}
	}
	return nil, nil, nil
}

type v2ClientHarness struct {
	daemonCfg config.DaemonConfig
	simUI     *mockV2SimUI
	devices   *mockV2DeviceDriver
	desktop   *mockV2DesktopDriver
	client    *Client
	allowed   string
}

func newV2ClientHarness(t *testing.T) *v2ClientHarness {
	t.Helper()
	base := t.TempDir()
	wsRoot := filepath.Join(base, "mac-workspaces")
	stateDir := filepath.Join(base, "mac-state")
	binDir := filepath.Join(base, "bin")
	allowedDir := filepath.Join(base, "win-allowed-out")
	for _, d := range []string{wsRoot, stateDir, binDir, allowedDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("MkdirAll(%q): %v", d, err)
		}
	}

	installClientTestTool(t, binDir, "xcrun")
	installClientTestTool(t, binDir, "screencapture")
	installClientTestTool(t, binDir, "brew")

	dcfg := config.DaemonConfig{
		ListenAddr:              "127.0.0.1:0",
		Token:                   testToken,
		WorkspaceRoot:           wsRoot,
		StateDir:                stateDir,
		MaxArtifactBytes:        10 << 20,
		DefaultTimeoutSec:       30,
		MaxTimeoutSec:           60,
		JobRetentionCount:       20,
		JobRetentionDays:        7,
		ExtraPath:               []string{binDir},
		ExtraEnv:                map[string]string{clientHelperEnvKey: "1"},
		MaxRecordingSec:         30,
		RecordingRetentionCount: 10,
		RecordingRetentionDays:  7,
	}

	envStore := jobs.NewEnvStore(dcfg.ExtraPath, dcfg.ExtraEnv)
	audit := security.NewAuditLogger(stateDir)
	locks := jobs.NewLockManager()
	store := syncer.NewStore(wsRoot, stateDir)
	jobMgr := jobs.NewManager(wsRoot, stateDir, locks, envStore.Snapshot(), dcfg.DefaultTimeoutSec, dcfg.MaxTimeoutSec, dcfg.JobRetentionCount, dcfg.JobRetentionDays)
	jobMgr.SetEnvStore(envStore)

	sim := &mockSimulator{
		devices: []protocol.SimulatorDevice{
			{UDID: "11111111-2222-3333-4444-555555555555", Name: "iPhone 16", Runtime: "iOS 18.2", State: "Booted", IsAvailable: true},
		},
		screenshotBytes: []byte("\x89PNG\r\n\x1a\nsim-png"),
	}
	docRunner := &mockV2DoctorRunner{
		outs: map[string][]byte{
			"brew --version":                []byte("Homebrew 4.4.0\n"),
			"xcodebuild -version":           []byte("Xcode 16.2\nBuild version 16C5032a\n"),
			"xcode-select -p":               []byte("/Applications/Xcode.app/Contents/Developer\n"),
			"xcrun simctl help":             []byte("usage: simctl\n"),
			"xcrun devicectl --version":     []byte("devicectl 397.28\n"),
			"xcrun simctl list runtimes -j": []byte(`{"runtimes":[{"identifier":"com.apple.CoreSimulator.SimRuntime.iOS-18-2","name":"iOS 18.2","isAvailable":true}]}`),
		},
	}
	doctor := envmgr.NewDoctor(dcfg, envStore, docRunner, sim, nil, nil, nil)
	installer := envmgr.NewInstaller(dcfg, envStore, jobMgr, audit, func(name string) string {
		if name == "brew" {
			ext := ""
			if runtime.GOOS == "windows" {
				ext = ".exe"
			}
			return filepath.Join(binDir, "brew"+ext)
		}
		return ""
	})
	simUI := &mockV2SimUI{resp: protocol.SimUIResponse{Output: `{"role":"Application"}`}}
	simDebug := &mockV2SimDebug{resp: protocol.SimDebugResponse{Output: "ok"}}
	recordings := recording.NewManager(stateDir, envStore, &mockV2FFmpegRunner{
		pngData: []byte("\x89PNG\r\n\x1a\nframe-png-payload"),
	}, dcfg.MaxRecordingSec, dcfg.RecordingRetentionCount, dcfg.RecordingRetentionDays)
	devices := &mockV2DeviceDriver{
		devices: []protocol.PhysicalDeviceInfo{
			{Identifier: "DEV-1", UDID: "00008130-00112233", Name: "Lab iPhone", Model: "iPhone 15 Pro", OSVersion: "18.1", ConnectionType: "wired", PairingState: "paired", DeveloperMode: "enabled"},
		},
		launchResp:     protocol.DeviceLaunchResponse{PID: 4321},
		screenshotData: []byte("\x89PNG\r\n\x1a\ndevice-png-payload"),
	}
	signingMgr := &mockV2SigningManager{
		statusResp: protocol.SigningStatusResponse{
			Identities:              []protocol.SigningIdentity{{SHA1: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", Name: "Apple Development: Test", Valid: true}},
			BuildKeychainIdentities: []protocol.SigningIdentity{},
			Profiles:                []protocol.ProvisioningProfile{},
			BuildKeychainPath:       signing.BuildKeychainPath(stateDir),
			BuildKeychainExists:     true,
			BuildKeychainUnlocked:   false,
		},
		createRes: protocol.SigningKeychainResult{Action: "create", KeychainPath: signing.BuildKeychainPath(stateDir), Exists: true, Unlocked: true, TimeoutSec: 1800},
		unlockRes: protocol.SigningKeychainResult{Action: "unlock", KeychainPath: signing.BuildKeychainPath(stateDir), Exists: true, Unlocked: true, TimeoutSec: 1800},
		lockRes:   protocol.SigningKeychainResult{Action: "lock", KeychainPath: signing.BuildKeychainPath(stateDir), Exists: true, Unlocked: false},
	}
	desk := &mockV2DesktopDriver{
		status: protocol.DesktopStatus{
			ScreenLocked:           false,
			AccessibilityGranted:   true,
			ScreenRecordingGranted: true,
			ResponsibleBinary:      "~/.local/bin/mac-agentd",
		},
		windows: []protocol.DesktopWindow{
			{WindowID: 101, PID: 777, AppName: "TauriDemo", BundleID: "com.example.tauri", Title: "Main", IsOnScreen: true},
		},
		screenshotData: []byte("\x89PNG\r\n\x1a\ndesktop-png-payload"),
		uiTreeResp: protocol.DesktopUITreeResponse{
			PID:       777,
			AppName:   "TauriDemo",
			NodeCount: 1,
			Root:      &protocol.DesktopUINode{Role: "AXApplication", Title: "TauriDemo", Enabled: true},
		},
		controlResp: protocol.DesktopControlResponse{OK: true},
	}

	sys := daemon.NewHostSysInfoProviderWithEnvStore(daemon.Version, wsRoot, false, envStore)
	handler := daemon.NewServerWithDeps(dcfg, store, jobMgr, locks, sim, sys, daemon.V2Deps{
		EnvStore:   envStore,
		Audit:      audit,
		Doctor:     doctor,
		Installer:  installer,
		SimUI:      simUI,
		SimDebug:   simDebug,
		Recordings: recordings,
		Devices:    devices,
		Signing:    signingMgr,
		Desktop:    desk,
	})
	hc := &http.Client{Transport: &handlerRoundTripper{handler: handler}}
	cli := NewWithHTTPClient(config.ClientConfig{
		URL:               "http://mac-host.local:7820",
		Token:             testToken,
		AllowedOutputDirs: []string{allowedDir},
	}, hc)

	return &v2ClientHarness{
		daemonCfg: dcfg,
		simUI:     simUI,
		devices:   devices,
		desktop:   desk,
		client:    cli,
		allowed:   allowedDir,
	}
}

func TestV2ClientEndToEndAndWriteGuards(t *testing.T) {
	h := newV2ClientHarness(t)
	ctx := context.Background()

	winWS := filepath.Join(t.TempDir(), "V2Workspace")
	if err := os.MkdirAll(winWS, 0o755); err != nil {
		t.Fatalf("MkdirAll winWS: %v", err)
	}
	wsID := security.DeriveWorkspaceID(winWS)
	macAppDir := filepath.Join(h.daemonCfg.WorkspaceRoot, wsID, "build", "MyApp.app")
	if err := os.MkdirAll(macAppDir, 0o755); err != nil {
		t.Fatalf("MkdirAll macAppDir: %v", err)
	}

	// 1. EnvDoctor, EnvInstall, EnvRefresh, HostExec
	doc, err := h.client.EnvDoctor(ctx)
	if err != nil {
		t.Fatalf("EnvDoctor: %v", err)
	}
	if !doc.Toolchains.Simctl || doc.Simulators.AvailableCount != 1 {
		t.Fatalf("unexpected EnvDoctor response: %+v", doc)
	}

	installJob, err := h.client.EnvInstall(ctx, protocol.EnvInstallRequest{
		Manager:  "brew",
		Packages: []string{"cameroncooke/axe/axe"},
		WaitMs:   5000,
	})
	if err != nil {
		t.Fatalf("EnvInstall: %v", err)
	}
	if installJob.Status != protocol.JobSucceeded {
		t.Fatalf("expected EnvInstall succeeded, got %+v", installJob)
	}

	refreshRes, err := h.client.EnvRefresh(ctx)
	if err != nil || !refreshRes.OK || refreshRes.EnvCount <= 0 {
		t.Fatalf("EnvRefresh failed: err=%v res=%+v", err, refreshRes)
	}

	hostCmd := "echo hello-host"
	hostJob, err := h.client.HostExec(ctx, protocol.HostExecRequest{
		Command: hostCmd,
		WaitMs:  5000,
	})
	if err != nil || hostJob.Status != protocol.JobSucceeded || !strings.Contains(hostJob.Output, "hello-host") {
		t.Fatalf("HostExec failed: err=%v job=%+v", err, hostJob)
	}

	if _, err := h.client.HostExec(ctx, protocol.HostExecRequest{Command: "sudo id"}); err == nil {
		t.Fatalf("expected sudo HostExec to fail")
	} else {
		var httpErr *HTTPError
		if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusForbidden || httpErr.APIError.Code != "sudo_blocked" {
			t.Fatalf("expected 403 sudo_blocked, got %v", err)
		}
	}

	// 2. SimUI (success + 424 missing_dependency) and SimDebug
	uiResp, err := h.client.SimUI(ctx, "11111111-2222-3333-4444-555555555555", protocol.SimUIRequest{
		Action: "describe_ui",
	})
	if err != nil || uiResp.Output == "" {
		t.Fatalf("SimUI failed: err=%v resp=%+v", err, uiResp)
	}

	h.simUI.mu.Lock()
	h.simUI.err = &simulator.MissingDependencyError{
		Dependency: "axe",
		Message:    "AXe CLI ('axe') is not installed",
		InstallHint: protocol.EnvInstallRequest{
			Manager:  "brew",
			Packages: []string{"cameroncooke/axe/axe"},
		},
	}
	h.simUI.mu.Unlock()
	if _, err := h.client.SimUI(ctx, "booted", protocol.SimUIRequest{Action: "describe_ui"}); err == nil {
		t.Fatalf("expected 424 missing_dependency from SimUI")
	} else {
		var httpErr *HTTPError
		if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusFailedDependency || httpErr.APIError.Code != "missing_dependency" {
			t.Fatalf("expected 424 missing_dependency, got %v", err)
		}
		dep, hint, ok := httpErr.MissingDependencyInfo()
		if !ok || dep != "axe" || hint.Manager != "brew" || len(hint.Packages) != 1 {
			t.Fatalf("unexpected MissingDependencyInfo: ok=%v dep=%q hint=%+v", ok, dep, hint)
		}
	}
	h.simUI.mu.Lock()
	h.simUI.err = nil
	h.simUI.mu.Unlock()

	dbgResp, err := h.client.SimDebug(ctx, "11111111-2222-3333-4444-555555555555", protocol.SimDebugRequest{
		Action: "openurl",
		URL:    "myapp://home",
	})
	if err != nil || dbgResp.Action != "openurl" {
		t.Fatalf("SimDebug failed: err=%v resp=%+v", err, dbgResp)
	}

	// 3. SimRecordStart -> RecordingGet -> RecordingStop -> RecordingFrames -> RecordingDownload + write guards
	recStart, err := h.client.SimRecordStart(ctx, "11111111-2222-3333-4444-555555555555", 30)
	if err != nil || recStart.RecordingID == "" {
		t.Fatalf("SimRecordStart failed: err=%v rec=%+v", err, recStart)
	}
	recGot, err := h.client.RecordingGet(ctx, recStart.RecordingID)
	if err != nil || recGot.RecordingID != recStart.RecordingID {
		t.Fatalf("RecordingGet failed: err=%v rec=%+v", err, recGot)
	}
	recStop, err := h.client.RecordingStop(ctx, recStart.RecordingID)
	if err != nil || recStop.Status != protocol.RecordingStopped {
		t.Fatalf("RecordingStop failed: err=%v rec=%+v", err, recStop)
	}
	frames, err := h.client.RecordingFrames(ctx, recStart.RecordingID, 2)
	if err != nil || len(frames.Frames) != 2 {
		t.Fatalf("RecordingFrames failed: err=%v frames=%+v", err, frames)
	}

	// RecordingDownload rejects relative workspace_path.
	for _, relWS := range []string{".", "rel/dir"} {
		if _, err := h.client.RecordingDownload(ctx, recStart.RecordingID, filepath.Join(winWS, "video.mp4"), relWS, false); err == nil || !strings.Contains(strings.ToLower(err.Error()), "absolute") {
			t.Fatalf("RecordingDownload with rel workspace_path=%q expected absolute error, got %v", relWS, err)
		}
	}
	// RecordingDownload rejects escape outside workspace_path & allowed_output_dirs.
	outsideVideo := filepath.Join(t.TempDir(), "escape.mp4")
	if _, err := h.client.RecordingDownload(ctx, recStart.RecordingID, outsideVideo, winWS, false); err == nil {
		t.Fatalf("expected RecordingDownload outside boundary to fail")
	}
	if _, statErr := os.Stat(outsideVideo); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("outside video file must not be created, statErr=%v", statErr)
	}

	// RecordingDownload writes atomically inside workspace_path and respects overwrite flag.
	inWSVideo := filepath.Join(winWS, "recordings", "sim.mp4")
	dlMeta, err := h.client.RecordingDownload(ctx, recStart.RecordingID, inWSVideo, winWS, false)
	if err != nil {
		t.Fatalf("RecordingDownload in workspace: %v", err)
	}
	rawVideo, err := os.ReadFile(inWSVideo)
	if err != nil || !bytes.Contains(rawVideo, []byte("FTYPMP42-CLIENT-VIDEO")) {
		t.Fatalf("downloaded video content mismatch: err=%v data=%q", err, string(rawVideo))
	}
	wantSum := sha256.Sum256(rawVideo)
	if dlMeta.SHA256 != hex.EncodeToString(wantSum[:]) || dlMeta.LocalPath != inWSVideo {
		t.Fatalf("unexpected RecordingDownload metadata: %+v", dlMeta)
	}

	sentinel := []byte("keep-existing-video")
	if err := os.WriteFile(inWSVideo, sentinel, 0o644); err != nil {
		t.Fatalf("write sentinel video: %v", err)
	}
	if _, err := h.client.RecordingDownload(ctx, recStart.RecordingID, inWSVideo, winWS, false); err == nil {
		t.Fatalf("expected overwrite=false to refuse clobbering existing video")
	}
	if kept, _ := os.ReadFile(inWSVideo); !bytes.Equal(kept, sentinel) {
		t.Fatalf("existing video overwritten despite overwrite=false")
	}
	if _, err := h.client.RecordingDownload(ctx, recStart.RecordingID, inWSVideo, winWS, true); err != nil {
		t.Fatalf("expected overwrite=true to succeed: %v", err)
	}
	if replaced, _ := os.ReadFile(inWSVideo); !bytes.Contains(replaced, []byte("FTYPMP42-CLIENT-VIDEO")) {
		t.Fatalf("overwritten video content mismatch: %q", string(replaced))
	}

	// RecordingDownload into allowed_output_dirs also succeeds.
	allowedVideo := filepath.Join(h.allowed, "allowed-sim.mp4")
	if _, err := h.client.RecordingDownload(ctx, recStart.RecordingID, allowedVideo, winWS, false); err != nil {
		t.Fatalf("RecordingDownload into allowed_output_dirs: %v", err)
	}

	// 4. Device methods + guarded DeviceScreenshot(saveTo)
	devs, err := h.client.DeviceList(ctx)
	if err != nil || len(devs) != 1 || devs[0].Identifier != "DEV-1" {
		t.Fatalf("DeviceList failed: err=%v devs=%+v", err, devs)
	}
	instRes, err := h.client.DeviceInstall(ctx, "DEV-1", wsID, "build/MyApp.app")
	if err != nil || !instRes.OK {
		t.Fatalf("DeviceInstall failed: err=%v res=%+v", err, instRes)
	}
	launchRes, err := h.client.DeviceLaunch(ctx, "DEV-1", protocol.DeviceLaunchRequest{BundleID: "com.example.App"})
	if err != nil || launchRes.PID != 4321 {
		t.Fatalf("DeviceLaunch failed: err=%v res=%+v", err, launchRes)
	}
	termRes, err := h.client.DeviceTerminate(ctx, "DEV-1", 4321)
	if err != nil || !termRes.OK {
		t.Fatalf("DeviceTerminate failed: err=%v res=%+v", err, termRes)
	}
	copyRes, err := h.client.DeviceCopyFrom(ctx, "DEV-1", protocol.DeviceCopyFromRequest{
		WorkspaceID: wsID,
		BundleID:    "com.example.App",
		SourcePath:  "Documents/log.txt",
		DestPath:    "copied/log.txt",
	})
	if err != nil || copyRes.DestPath != "copied/log.txt" {
		t.Fatalf("DeviceCopyFrom failed: err=%v res=%+v", err, copyRes)
	}

	devShotDest := filepath.Join(winWS, "shots", "device.png")
	if _, _, err := h.client.DeviceScreenshot(ctx, "DEV-1", filepath.Join(t.TempDir(), "escape.png"), winWS, false); err == nil {
		t.Fatalf("expected DeviceScreenshot outside boundary to fail")
	}
	if _, _, err := h.client.DeviceScreenshot(ctx, "DEV-1", devShotDest, "relative/ws", false); err == nil {
		t.Fatalf("expected DeviceScreenshot with relative workspace_path to fail")
	}
	devPNG, savedDevPath, err := h.client.DeviceScreenshot(ctx, "DEV-1", devShotDest, winWS, false)
	if err != nil || savedDevPath != devShotDest || !bytes.Equal(devPNG, h.devices.screenshotData) {
		t.Fatalf("DeviceScreenshot failed: err=%v saved=%q len=%d", err, savedDevPath, len(devPNG))
	}
	if _, _, err := h.client.DeviceScreenshot(ctx, "DEV-1", devShotDest, winWS, false); err == nil {
		t.Fatalf("expected DeviceScreenshot overwrite=false to fail on existing file")
	}

	// 5. Signing methods
	sigStatus, err := h.client.SigningStatus(ctx)
	if err != nil || len(sigStatus.Identities) != 1 {
		t.Fatalf("SigningStatus failed: err=%v res=%+v", err, sigStatus)
	}
	if res, err := h.client.SigningCreateKeychain(ctx, 900); err != nil || res.Action != "create" || res.TimeoutSec != 900 {
		t.Fatalf("SigningCreateKeychain failed: err=%v res=%+v", err, res)
	}
	if res, err := h.client.SigningUnlockKeychain(ctx, 600); err != nil || res.Action != "unlock" || res.TimeoutSec != 600 {
		t.Fatalf("SigningUnlockKeychain failed: err=%v res=%+v", err, res)
	}
	if res, err := h.client.SigningLockKeychain(ctx); err != nil || res.Action != "lock" || res.Unlocked {
		t.Fatalf("SigningLockKeychain failed: err=%v res=%+v", err, res)
	}

	// 6. Desktop methods + guarded DesktopScreenshot(saveTo) + screen_locked/TCC errors
	wins, err := h.client.DesktopWindows(ctx, "TauriDemo", "")
	if err != nil || len(wins) != 1 || wins[0].WindowID != 101 {
		t.Fatalf("DesktopWindows failed: err=%v wins=%+v", err, wins)
	}
	deskShotDest := filepath.Join(winWS, "shots", "desktop.png")
	if _, _, err := h.client.DesktopScreenshot(ctx, 101, 0, filepath.Join(t.TempDir(), "escape.png"), winWS, false); err == nil {
		t.Fatalf("expected DesktopScreenshot outside boundary to fail")
	}
	if _, _, err := h.client.DesktopScreenshot(ctx, 101, 0, deskShotDest, "relative/ws", false); err == nil {
		t.Fatalf("expected DesktopScreenshot with relative workspace_path to fail")
	}
	deskPNG, savedDeskPath, err := h.client.DesktopScreenshot(ctx, 101, 0, deskShotDest, winWS, false)
	if err != nil || savedDeskPath != deskShotDest || !bytes.Equal(deskPNG, h.desktop.screenshotData) {
		t.Fatalf("DesktopScreenshot failed: err=%v saved=%q len=%d", err, savedDeskPath, len(deskPNG))
	}
	if _, _, err := h.client.DesktopScreenshot(ctx, 101, 0, deskShotDest, winWS, false); err == nil {
		t.Fatalf("expected DesktopScreenshot overwrite=false to fail on existing file")
	}

	// Verify 403 tcc_permission_denied detail helper
	h.desktop.mu.Lock()
	h.desktop.status.ScreenRecordingGranted = false
	h.desktop.mu.Unlock()
	if _, _, err := h.client.DesktopScreenshot(ctx, 0, 0, "", "", false); err == nil {
		t.Fatalf("expected 403 tcc_permission_denied")
	} else {
		var httpErr *HTTPError
		if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusForbidden || httpErr.APIError.Code != "tcc_permission_denied" {
			t.Fatalf("expected 403 tcc_permission_denied, got %v", err)
		}
		perm, bin, instr, ok := httpErr.TCCDeniedInfo()
		if !ok || perm != "screen_recording" || bin == "" || instr == "" {
			t.Fatalf("unexpected TCCDeniedInfo: ok=%v perm=%q bin=%q instr=%q", ok, perm, bin, instr)
		}
	}
	h.desktop.mu.Lock()
	h.desktop.status.ScreenRecordingGranted = true
	h.desktop.mu.Unlock()

	deskRec, err := h.client.DesktopRecordStart(ctx, protocol.DesktopRecordStartRequest{WindowID: 101, MaxDurationSec: 20})
	if err != nil || deskRec.RecordingID == "" {
		t.Fatalf("DesktopRecordStart failed: err=%v rec=%+v", err, deskRec)
	}
	if _, err := h.client.RecordingStop(ctx, deskRec.RecordingID); err != nil {
		t.Fatalf("RecordingStop desktop failed: %v", err)
	}

	tree, err := h.client.DesktopUITree(ctx, protocol.DesktopUITreeRequest{BundleID: "com.example.tauri"})
	if err != nil || tree.NodeCount != 1 {
		t.Fatalf("DesktopUITree failed: err=%v tree=%+v", err, tree)
	}
	ctrl, err := h.client.DesktopControl(ctx, protocol.DesktopControlRequest{Action: "hotkey", Keys: []string{"cmd", "r"}})
	if err != nil || !ctrl.OK || ctrl.Action != "hotkey" {
		t.Fatalf("DesktopControl failed: err=%v ctrl=%+v", err, ctrl)
	}
}
