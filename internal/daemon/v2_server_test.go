package daemon

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/mac-agent/mac-agent/internal/config"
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

const daemonHelperEnvKey = "GO_WANT_DAEMON_V2_HELPER"

func TestMain(m *testing.M) {
	if os.Getenv(daemonHelperEnvKey) == "1" {
		base := strings.TrimSuffix(strings.ToLower(filepath.Base(os.Args[0])), ".exe")
		switch base {
		case "xcrun", "screencapture":
			runFakeRecorderProcess()
			return
		case "brew":
			fmt.Printf("brew %s\n", strings.Join(os.Args[1:], " "))
			os.Exit(0)
		case "node":
			fmt.Println("v22.0.0")
			os.Exit(0)
		}
	}
	os.Exit(m.Run())
}

func runFakeRecorderProcess() {
	if len(os.Args) < 2 {
		os.Exit(2)
	}
	base := strings.TrimSuffix(strings.ToLower(filepath.Base(os.Args[0])), ".exe")
	outPath := os.Args[len(os.Args)-1]
	isLarge := false
	isEmptyDiagnostic := false
	for i, a := range os.Args[1:] {
		if a == "99999999-9999-9999-9999-999999999999" {
			isLarge = true
		}
		if base == "screencapture" && a == "-V" {
			fmt.Fprintln(os.Stderr, "screencapture: -V conflicts with SIGINT finalization")
			os.Exit(2)
		}
		if base == "screencapture" && a == "-l" && i+2 < len(os.Args) && os.Args[i+2] == "9998" {
			isEmptyDiagnostic = true
		}
	}
	if isEmptyDiagnostic {
		fmt.Fprintln(os.Stderr, "screencapture: could not create movie for window 9998")
		os.Exit(0)
	}

	var sigCh chan os.Signal
	if runtime.GOOS != "windows" {
		sigCh = make(chan os.Signal, 2)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	}

	f, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open output %q: %v\n", outPath, err)
		os.Exit(3)
	}
	payload := "FTYPMP42-HEADER\n"
	if isLarge {
		payload = strings.Repeat("X", 2048)
	}
	if _, err := f.WriteString(payload); err != nil {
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

func installDaemonTestTool(t *testing.T, binDir, name string) string {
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

type mockSimUI struct {
	mu    sync.Mutex
	calls []struct {
		udid string
		req  protocol.SimUIRequest
	}
	resp protocol.SimUIResponse
	err  error
}

func (m *mockSimUI) Execute(_ context.Context, udid string, req protocol.SimUIRequest) (protocol.SimUIResponse, error) {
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

type mockSimDebug struct {
	mu    sync.Mutex
	calls []struct {
		udid string
		req  protocol.SimDebugRequest
	}
	resp protocol.SimDebugResponse
	err  error
}

func (m *mockSimDebug) Execute(_ context.Context, udid string, req protocol.SimDebugRequest) (protocol.SimDebugResponse, error) {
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

type mockDeviceDriver struct {
	mu             sync.Mutex
	listDevices    []protocol.PhysicalDeviceInfo
	listErr        error
	installCalls   []struct{ id string; req protocol.DeviceInstallRequest }
	installErr     error
	launchCalls    []struct{ id string; req protocol.DeviceLaunchRequest }
	launchResp     protocol.DeviceLaunchResponse
	launchErr      error
	terminateCalls []struct{ id string; req protocol.DeviceTerminateRequest }
	terminateErr   error
	copyFromCalls  []struct{ id string; req protocol.DeviceCopyFromRequest }
	copyFromResp   protocol.DeviceCopyFromResponse
	copyFromErr    error
	screenshotData []byte
	screenshotErr  error
}

func (m *mockDeviceDriver) List(_ context.Context) ([]protocol.PhysicalDeviceInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.listDevices, m.listErr
}

func (m *mockDeviceDriver) Install(_ context.Context, deviceID string, req protocol.DeviceInstallRequest) error {
	m.mu.Lock()
	m.installCalls = append(m.installCalls, struct {
		id  string
		req protocol.DeviceInstallRequest
	}{id: deviceID, req: req})
	err := m.installErr
	m.mu.Unlock()
	return err
}

func (m *mockDeviceDriver) Launch(_ context.Context, deviceID string, req protocol.DeviceLaunchRequest) (protocol.DeviceLaunchResponse, error) {
	m.mu.Lock()
	m.launchCalls = append(m.launchCalls, struct {
		id  string
		req protocol.DeviceLaunchRequest
	}{id: deviceID, req: req})
	resp := m.launchResp
	err := m.launchErr
	m.mu.Unlock()
	if err != nil {
		return protocol.DeviceLaunchResponse{}, err
	}
	resp.DeviceID = deviceID
	resp.BundleID = req.BundleID
	return resp, nil
}

func (m *mockDeviceDriver) Terminate(_ context.Context, deviceID string, req protocol.DeviceTerminateRequest) error {
	m.mu.Lock()
	m.terminateCalls = append(m.terminateCalls, struct {
		id  string
		req protocol.DeviceTerminateRequest
	}{id: deviceID, req: req})
	err := m.terminateErr
	m.mu.Unlock()
	return err
}

func (m *mockDeviceDriver) CopyFrom(_ context.Context, deviceID string, req protocol.DeviceCopyFromRequest) (protocol.DeviceCopyFromResponse, error) {
	m.mu.Lock()
	m.copyFromCalls = append(m.copyFromCalls, struct {
		id  string
		req protocol.DeviceCopyFromRequest
	}{id: deviceID, req: req})
	resp := m.copyFromResp
	err := m.copyFromErr
	m.mu.Unlock()
	if err != nil {
		return protocol.DeviceCopyFromResponse{}, err
	}
	resp.DeviceID = deviceID
	resp.WorkspaceID = req.WorkspaceID
	resp.BundleID = req.BundleID
	resp.SourcePath = req.SourcePath
	resp.DestPath = req.DestPath
	return resp, nil
}

func (m *mockDeviceDriver) Screenshot(_ context.Context, _ string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.screenshotData, m.screenshotErr
}

type mockSigningManager struct {
	mu          sync.Mutex
	statusResp  protocol.SigningStatusResponse
	statusErr   error
	createCalls []protocol.SigningKeychainRequest
	createRes   protocol.SigningKeychainResult
	createErr   error
	unlockCalls []protocol.SigningKeychainRequest
	unlockRes   protocol.SigningKeychainResult
	unlockErr   error
	lockCalls   int
	lockRes     protocol.SigningKeychainResult
	lockErr     error
}

func (m *mockSigningManager) Status(_ context.Context) (protocol.SigningStatusResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.statusResp, m.statusErr
}

func (m *mockSigningManager) CreateKeychain(_ context.Context, req protocol.SigningKeychainRequest) (protocol.SigningKeychainResult, error) {
	m.mu.Lock()
	m.createCalls = append(m.createCalls, req)
	res, err := m.createRes, m.createErr
	m.mu.Unlock()
	return res, err
}

func (m *mockSigningManager) UnlockKeychain(_ context.Context, req protocol.SigningKeychainRequest) (protocol.SigningKeychainResult, error) {
	m.mu.Lock()
	m.unlockCalls = append(m.unlockCalls, req)
	res, err := m.unlockRes, m.unlockErr
	m.mu.Unlock()
	return res, err
}

func (m *mockSigningManager) LockKeychain(_ context.Context) (protocol.SigningKeychainResult, error) {
	m.mu.Lock()
	m.lockCalls++
	res, err := m.lockRes, m.lockErr
	m.mu.Unlock()
	return res, err
}

func (m *mockSigningManager) ImportCert(_ context.Context, _, _, _ string) error {
	return nil
}

type mockDesktopDriver struct {
	mu             sync.Mutex
	status         protocol.DesktopStatus
	statusErr      error
	windows        []protocol.DesktopWindow
	windowsErr     error
	windowsCalls   []struct{ appName, bundleID string }
	screenshotData []byte
	screenshotErr  error
	shotCalls      []struct{ windowID, display int }
	uiTreeResp     protocol.DesktopUITreeResponse
	uiTreeErr      error
	uiTreeCalls    []protocol.DesktopUITreeRequest
	controlResp    protocol.DesktopControlResponse
	controlErr     error
	controlCalls   []protocol.DesktopControlRequest
}

func (m *mockDesktopDriver) Status(_ context.Context) (protocol.DesktopStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.status, m.statusErr
}

func (m *mockDesktopDriver) Windows(_ context.Context, appName, bundleID string) ([]protocol.DesktopWindow, error) {
	m.mu.Lock()
	m.windowsCalls = append(m.windowsCalls, struct{ appName, bundleID string }{appName: appName, bundleID: bundleID})
	wins, err := m.windows, m.windowsErr
	m.mu.Unlock()
	return wins, err
}

func (m *mockDesktopDriver) Screenshot(_ context.Context, windowID, display int) ([]byte, error) {
	m.mu.Lock()
	m.shotCalls = append(m.shotCalls, struct{ windowID, display int }{windowID: windowID, display: display})
	data, err := m.screenshotData, m.screenshotErr
	m.mu.Unlock()
	return data, err
}

func (m *mockDesktopDriver) UITree(_ context.Context, req protocol.DesktopUITreeRequest) (protocol.DesktopUITreeResponse, error) {
	m.mu.Lock()
	m.uiTreeCalls = append(m.uiTreeCalls, req)
	resp, err := m.uiTreeResp, m.uiTreeErr
	m.mu.Unlock()
	return resp, err
}

func (m *mockDesktopDriver) Control(_ context.Context, req protocol.DesktopControlRequest) (protocol.DesktopControlResponse, error) {
	m.mu.Lock()
	m.controlCalls = append(m.controlCalls, req)
	resp, err := m.controlResp, m.controlErr
	m.mu.Unlock()
	return resp, err
}

type mockEnvDoctorRunner struct {
	mu   sync.Mutex
	outs map[string][]byte
}

func (m *mockEnvDoctorRunner) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	key := name
	if len(args) > 0 {
		key += " " + strings.Join(args, " ")
	}
	m.mu.Lock()
	out, ok := m.outs[key]
	m.mu.Unlock()
	if ok {
		return out, nil, nil
	}
	return nil, nil, exec.ErrNotFound
}

type mockFFmpegRunner struct {
	mu      sync.Mutex
	missing bool
	err     error
	pngData []byte
}

func (m *mockFFmpegRunner) Run(_ context.Context, _ string, args ...string) ([]byte, []byte, error) {
	m.mu.Lock()
	missing := m.missing
	err := m.err
	pngData := m.pngData
	m.mu.Unlock()

	if missing {
		return nil, nil, exec.ErrNotFound
	}
	if err != nil {
		return nil, []byte("ffmpeg failed"), err
	}
	if len(args) > 0 {
		outPattern := args[len(args)-1]
		outDir := filepath.Dir(outPattern)
		for i := 1; i <= 2; i++ {
			p := filepath.Join(outDir, fmt.Sprintf("frame-%03d.png", i))
			if werr := os.WriteFile(p, pngData, 0o644); werr != nil {
				return nil, nil, werr
			}
		}
	}
	return nil, nil, nil
}

type v2TestHarness struct {
	cfg        config.DaemonConfig
	store      *syncer.Store
	locks      *jobs.LockManager
	jobMgr     *jobs.Manager
	sim        *mockSimulator
	sys        SysInfoProvider
	envStore   *jobs.EnvStore
	audit      *security.AuditLogger
	doctor     *envmgr.Doctor
	installer  *envmgr.Installer
	simUI      *mockSimUI
	simDebug   *mockSimDebug
	ffmpegRun  *mockFFmpegRunner
	recordings *recording.Manager
	devices    *mockDeviceDriver
	signing    *mockSigningManager
	desktop    *mockDesktopDriver
	handler    http.Handler
}

func newV2TestHarness(t *testing.T, cfgMod func(*config.DaemonConfig)) *v2TestHarness {
	t.Helper()
	base := t.TempDir()
	wsRoot := filepath.Join(base, "workspaces")
	stateDir := filepath.Join(base, "state")
	binDir := filepath.Join(base, "bin")
	for _, d := range []string{wsRoot, stateDir, binDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("MkdirAll(%q): %v", d, err)
		}
	}

	installDaemonTestTool(t, binDir, "xcrun")
	installDaemonTestTool(t, binDir, "screencapture")
	installDaemonTestTool(t, binDir, "brew")

	cfg := config.DaemonConfig{
		ListenAddr:              "127.0.0.1:0",
		Token:                   testToken,
		WorkspaceRoot:           wsRoot,
		StateDir:                stateDir,
		MaxArtifactBytes:        1024,
		DefaultTimeoutSec:       60,
		MaxTimeoutSec:           120,
		JobRetentionCount:       50,
		JobRetentionDays:        7,
		ExtraPath:               []string{binDir},
		ExtraEnv:                map[string]string{daemonHelperEnvKey: "1"},
		MaxRecordingSec:         30,
		RecordingRetentionCount: 10,
		RecordingRetentionDays:  7,
	}
	if cfgMod != nil {
		cfgMod(&cfg)
	}

	envStore := jobs.NewEnvStore(cfg.ExtraPath, cfg.ExtraEnv)
	audit := security.NewAuditLogger(cfg.StateDir)
	locks := jobs.NewLockManager()
	store := syncer.NewStore(cfg.WorkspaceRoot, cfg.StateDir)
	jobMgr := jobs.NewManager(cfg.WorkspaceRoot, cfg.StateDir, locks, envStore.Snapshot(), cfg.DefaultTimeoutSec, cfg.MaxTimeoutSec, cfg.JobRetentionCount, cfg.JobRetentionDays)
	jobMgr.SetEnvStore(envStore)

	sim := &mockSimulator{
		devices: []protocol.SimulatorDevice{
			{UDID: "11111111-2222-3333-4444-555555555555", Name: "iPhone 16", Runtime: "iOS 18.0", State: "Booted", IsAvailable: true},
		},
		screenshotBytes: []byte("\x89PNG\r\n\x1a\nfake-png"),
	}
	docRunner := &mockEnvDoctorRunner{
		outs: map[string][]byte{
			"brew --version":        []byte("Homebrew 4.4.0\n"),
			"xcodebuild -version":   []byte("Xcode 16.2\nBuild version 16C5032a\n"),
			"xcode-select -p":       []byte("/Applications/Xcode.app/Contents/Developer\n"),
			"xcrun simctl help":     []byte("usage: simctl\n"),
			"xcrun devicectl --version": []byte("devicectl 397.28\n"),
			"xcrun simctl list runtimes -j": []byte(`{"runtimes":[{"identifier":"com.apple.CoreSimulator.SimRuntime.iOS-18-0","name":"iOS 18.0","isAvailable":true}]}`),
		},
	}
	doctor := envmgr.NewDoctor(cfg, envStore, docRunner, sim, nil, nil, nil)
	installer := envmgr.NewInstaller(cfg, envStore, jobMgr, audit, func(name string) string {
		if name == "brew" {
			return filepath.Join(binDir, "brew"+exeExt())
		}
		return ""
	})
	simUI := &mockSimUI{
		resp: protocol.SimUIResponse{Output: "tree-json"},
	}
	simDebug := &mockSimDebug{
		resp: protocol.SimDebugResponse{Output: "debug-ok"},
	}
	ffmpegRun := &mockFFmpegRunner{
		pngData: []byte("\x89PNG\r\n\x1a\nframe-png"),
	}
	recordings := recording.NewManager(cfg.StateDir, envStore, ffmpegRun, cfg.MaxRecordingSec, cfg.RecordingRetentionCount, cfg.RecordingRetentionDays)
	devices := &mockDeviceDriver{
		listDevices: []protocol.PhysicalDeviceInfo{
			{Identifier: "DEV-1", UDID: "00008130-00112233", Name: "Lab iPhone", Model: "iPhone 15 Pro", OSVersion: "18.1", ConnectionType: "wired", PairingState: "paired", DeveloperMode: "enabled"},
		},
		launchResp: protocol.DeviceLaunchResponse{PID: 9001},
		screenshotData: []byte("\x89PNG\r\n\x1a\ndevice-png"),
	}
	signingMgr := &mockSigningManager{
		statusResp: protocol.SigningStatusResponse{
			Identities: []protocol.SigningIdentity{
				{SHA1: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", Name: "Apple Development: Test", Valid: true},
			},
			BuildKeychainIdentities: []protocol.SigningIdentity{},
			Profiles:                []protocol.ProvisioningProfile{},
			BuildKeychainPath:       signing.BuildKeychainPath(cfg.StateDir),
			BuildKeychainExists:     true,
			BuildKeychainUnlocked:   false,
		},
		createRes: protocol.SigningKeychainResult{
			Action:       "create",
			KeychainPath: signing.BuildKeychainPath(cfg.StateDir),
			Exists:       true,
			Unlocked:     true,
			TimeoutSec:   1800,
		},
		unlockRes: protocol.SigningKeychainResult{
			Action:       "unlock",
			KeychainPath: signing.BuildKeychainPath(cfg.StateDir),
			Exists:       true,
			Unlocked:     true,
			TimeoutSec:   1800,
		},
		lockRes: protocol.SigningKeychainResult{
			Action:       "lock",
			KeychainPath: signing.BuildKeychainPath(cfg.StateDir),
			Exists:       true,
			Unlocked:     false,
		},
	}
	desk := &mockDesktopDriver{
		status: protocol.DesktopStatus{
			ScreenLocked:           false,
			AccessibilityGranted:   true,
			ScreenRecordingGranted: true,
			ResponsibleBinary:      "~/.local/bin/mac-agentd",
		},
		windows: []protocol.DesktopWindow{
			{WindowID: 101, PID: 777, AppName: "TauriDemo", BundleID: "com.example.tauri", Title: "Main", IsOnScreen: true},
		},
		screenshotData: []byte("\x89PNG\r\n\x1a\ndesktop-png"),
		uiTreeResp: protocol.DesktopUITreeResponse{
			PID:       777,
			AppName:   "TauriDemo",
			NodeCount: 1,
			Root:      &protocol.DesktopUINode{Role: "AXApplication", Title: "TauriDemo", Enabled: true},
		},
		controlResp: protocol.DesktopControlResponse{
			Action: "click",
			OK:     true,
		},
	}
	sys := NewHostSysInfoProviderWithEnvStore(Version, cfg.WorkspaceRoot, false, envStore)

	handler := NewServerWithDeps(cfg, store, jobMgr, locks, sim, sys, V2Deps{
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

	return &v2TestHarness{
		cfg:        cfg,
		store:      store,
		locks:      locks,
		jobMgr:     jobMgr,
		sim:        sim,
		sys:        sys,
		envStore:   envStore,
		audit:      audit,
		doctor:     doctor,
		installer:  installer,
		simUI:      simUI,
		simDebug:   simDebug,
		ffmpegRun:  ffmpegRun,
		recordings: recordings,
		devices:    devices,
		signing:    signingMgr,
		desktop:    desk,
		handler:    handler,
	}
}

func exeExt() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}

func (h *v2TestHarness) doReq(t *testing.T, method, target, token string, body io.Reader, contentType string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, body)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	return rec
}

func (h *v2TestHarness) doJSON(t *testing.T, method, target string, payload any) *httptest.ResponseRecorder {
	t.Helper()
	var body io.Reader
	var ct string
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("json.Marshal(%T): %v", payload, err)
		}
		body = bytes.NewReader(raw)
		ct = "application/json"
	}
	return h.doReq(t, method, target, testToken, body, ct)
}

func assertAPIErrorCode(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int, wantCode string) protocol.APIError {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("status = %d, want %d (body=%s)", rec.Code, wantStatus, rec.Body.String())
	}
	var apiErr protocol.APIError
	if err := json.Unmarshal(rec.Body.Bytes(), &apiErr); err != nil {
		t.Fatalf("invalid APIError JSON: %v (body=%s)", err, rec.Body.String())
	}
	if apiErr.Code != wantCode {
		t.Fatalf("APIError.Code = %q, want %q (body=%s)", apiErr.Code, wantCode, rec.Body.String())
	}
	return apiErr
}

func TestV2AuthEnforcedAndBlockSudoAcrossJobsAndHostExec(t *testing.T) {
	h := newV2TestHarness(t, nil)
	udid := "11111111-2222-3333-4444-555555555555"

	v2Routes := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/v1/env/doctor"},
		{http.MethodPost, "/v1/env/install"},
		{http.MethodPost, "/v1/env/refresh"},
		{http.MethodPost, "/v1/host/exec"},
		{http.MethodPost, "/v1/simulators/" + udid + "/ui"},
		{http.MethodPost, "/v1/simulators/" + udid + "/debug"},
		{http.MethodPost, "/v1/simulators/" + udid + "/record/start"},
		{http.MethodGet, "/v1/recordings/rec-1234"},
		{http.MethodPost, "/v1/recordings/rec-1234/stop"},
		{http.MethodGet, "/v1/recordings/rec-1234/download"},
		{http.MethodGet, "/v1/recordings/rec-1234/frames"},
		{http.MethodGet, "/v1/devices"},
		{http.MethodPost, "/v1/devices/DEV-1/install"},
		{http.MethodPost, "/v1/devices/DEV-1/launch"},
		{http.MethodPost, "/v1/devices/DEV-1/terminate"},
		{http.MethodPost, "/v1/devices/DEV-1/copy-from"},
		{http.MethodGet, "/v1/devices/DEV-1/screenshot"},
		{http.MethodGet, "/v1/signing/status"},
		{http.MethodPost, "/v1/signing/keychain/create"},
		{http.MethodPost, "/v1/signing/keychain/unlock"},
		{http.MethodPost, "/v1/signing/keychain/lock"},
		{http.MethodGet, "/v1/desktop/windows"},
		{http.MethodGet, "/v1/desktop/screenshot"},
		{http.MethodPost, "/v1/desktop/record/start"},
		{http.MethodPost, "/v1/desktop/ui-tree"},
		{http.MethodPost, "/v1/desktop/control"},
	}

	for _, tc := range v2Routes {
		rec := h.doReq(t, tc.method, tc.path, "", nil, "")
		assertAPIErrorCode(t, rec, http.StatusUnauthorized, "unauthorized")

		recWrong := h.doReq(t, tc.method, tc.path, "wrong-token", nil, "")
		assertAPIErrorCode(t, recWrong, http.StatusUnauthorized, "unauthorized")
	}

	// BlockSudo (default true) enforced across BOTH POST /v1/jobs AND POST /v1/host/exec.
	wsID := "sudo-check-ws-1234"
	recJobSudo := h.doJSON(t, http.MethodPost, "/v1/jobs", protocol.JobStartRequest{
		WorkspaceID: wsID,
		Command:     "sudo ls",
	})
	assertAPIErrorCode(t, recJobSudo, http.StatusForbidden, "sudo_blocked")

	recHostSudo := h.doJSON(t, http.MethodPost, "/v1/host/exec", protocol.HostExecRequest{
		Command: "sudo ls",
	})
	assertAPIErrorCode(t, recHostSudo, http.StatusForbidden, "sudo_blocked")

	recHostAdmin := h.doJSON(t, http.MethodPost, "/v1/host/exec", protocol.HostExecRequest{
		Argv: []string{"osascript", "-e", `do shell script "id" with administrator privileges`},
	})
	assertAPIErrorCode(t, recHostAdmin, http.StatusForbidden, "sudo_blocked")

	// Normal command with "pseudo" and secret env var executes and redacts audit.jsonl.
	recHostOK := h.doJSON(t, http.MethodPost, "/v1/host/exec", protocol.HostExecRequest{
		Command: "echo pseudo result issue",
		Env:     map[string]string{"API_TOKEN": "super-secret-host-token"},
		WaitMs:  5000,
	})
	if recHostOK.Code != http.StatusOK {
		t.Fatalf("POST /v1/host/exec valid command status = %d, want 200 (body=%s)", recHostOK.Code, recHostOK.Body.String())
	}
	var hostJob protocol.JobInfo
	if err := json.Unmarshal(recHostOK.Body.Bytes(), &hostJob); err != nil {
		t.Fatalf("decode host exec job: %v", err)
	}
	if hostJob.WorkspaceID != "__host_exec__" || hostJob.Status != protocol.JobSucceeded || !strings.Contains(hostJob.Output, "pseudo") {
		t.Fatalf("unexpected host exec job: %+v", hostJob)
	}

	auditBytes, err := os.ReadFile(h.audit.Path())
	if err != nil {
		t.Fatalf("read audit.jsonl: %v", err)
	}
	auditStr := string(auditBytes)
	if !strings.Contains(auditStr, `"action":"host_exec"`) {
		t.Fatalf("expected host_exec entry in audit.jsonl, got:\n%s", auditStr)
	}
	if strings.Contains(auditStr, "super-secret-host-token") {
		t.Fatalf("audit.jsonl leaked env secret:\n%s", auditStr)
	}

	// Host exec argv with metacharacters inside secret values (e.g. '&', '=') redacts full tokens on both failed & succeeded paths.
	_ = h.doJSON(t, http.MethodPost, "/v1/host/exec", protocol.HostExecRequest{
		Argv:   []string{"/usr/bin/security", "unlock-keychain", "-p", "sample&suffix", "build.keychain-db"},
		WaitMs: 2000,
	})
	recArgvOK := h.doJSON(t, http.MethodPost, "/v1/host/exec", protocol.HostExecRequest{
		Argv:   []string{"brew", "--token", "c2FtcGxl="},
		WaitMs: 5000,
	})
	if recArgvOK.Code != http.StatusOK {
		t.Fatalf("POST /v1/host/exec brew argv status = %d, want 200 (body=%s)", recArgvOK.Code, recArgvOK.Body.String())
	}
	// Quoted shell script passed through command (including `bash -c --`) must redact nested P12 password in persisted audit.jsonl.
	_ = h.doJSON(t, http.MethodPost, "/v1/host/exec", protocol.HostExecRequest{
		Command: `sh -c 'security import cert.p12 -k build.keychain-db -P dummy-p12-nested'`,
		WaitMs:  2000,
	})
	_ = h.doJSON(t, http.MethodPost, "/v1/host/exec", protocol.HostExecRequest{
		Command: `bash -c -- 'security import cert.p12 -k build.keychain-db -P dummy-p12-dashdash'`,
		WaitMs:  2000,
	})
	_ = h.doJSON(t, http.MethodPost, "/v1/host/exec", protocol.HostExecRequest{
		Command: `if security unlock-keychain -p dummy-cond-pass build.keychain-db; then mkdir -p /tmp/cond-ok; fi`,
		WaitMs:  2000,
	})
	_ = h.doJSON(t, http.MethodPost, "/v1/host/exec", protocol.HostExecRequest{
		Argv:   []string{"brew", "notes; security unlock-keychain", "-p", "benign-docs"},
		WaitMs: 5000,
	})
	auditBytes2, err := os.ReadFile(h.audit.Path())
	if err != nil {
		t.Fatalf("re-read audit.jsonl: %v", err)
	}
	auditStr2 := string(auditBytes2)
	for _, leak := range []string{"sample&suffix", "suffix", "c2FtcGxl", "dummy-p12-nested", "dummy-p12-dashdash", "dummy-cond-pass"} {
		if strings.Contains(auditStr2, leak) {
			t.Fatalf("audit.jsonl leaked secret %q:\n%s", leak, auditStr2)
		}
	}
	if !strings.Contains(auditStr2, "unlock-keychain -p [REDACTED] build.keychain-db") ||
		!strings.Contains(auditStr2, "brew --token [REDACTED]") ||
		!strings.Contains(auditStr2, "import cert.p12 -k build.keychain-db -P [REDACTED]") ||
		!strings.Contains(auditStr2, "mkdir -p /tmp/cond-ok") ||
		!strings.Contains(auditStr2, "brew notes; security unlock-keychain -p benign-docs") {
		t.Fatalf("expected redacted audit entries in:\n%s", auditStr2)
	}

	// allow_host_exec: false returns 403 forbidden.
	disabled := false
	hDisabled := newV2TestHarness(t, func(c *config.DaemonConfig) {
		c.AllowHostExec = &disabled
	})
	recDisabled := hDisabled.doJSON(t, http.MethodPost, "/v1/host/exec", protocol.HostExecRequest{Command: "echo hi"})
	assertAPIErrorCode(t, recDisabled, http.StatusForbidden, "forbidden")

	// block_sudo: false allows non-blocked checks through NewServerWithDeps (not silently overridden).
	hUnblocked := newV2TestHarness(t, func(c *config.DaemonConfig) {
		c.BlockSudo = &disabled
	})
	recAllow := hUnblocked.doJSON(t, http.MethodPost, "/v1/host/exec", protocol.HostExecRequest{
		Argv:   []string{"nonexistent-doas-binary-mac-agent-test"},
		WaitMs: 2000,
	})
	if recAllow.Code == http.StatusForbidden {
		t.Fatalf("expected block_sudo=false not to return 403, got body=%s", recAllow.Body.String())
	}
}

func TestV2EnvDoctorInstallRefreshAndSimUIDebugRoutes(t *testing.T) {
	h := newV2TestHarness(t, nil)
	udid := "11111111-2222-3333-4444-555555555555"

	// 1. GET /v1/env/doctor
	recDoc := h.doJSON(t, http.MethodGet, "/v1/env/doctor", nil)
	if recDoc.Code != http.StatusOK {
		t.Fatalf("GET /v1/env/doctor status = %d, want 200 (body=%s)", recDoc.Code, recDoc.Body.String())
	}
	var docResp protocol.EnvDoctorResponse
	if err := json.Unmarshal(recDoc.Body.Bytes(), &docResp); err != nil {
		t.Fatalf("decode doctor: %v", err)
	}
	if docResp.Toolchains.Xcode == "" || !docResp.Toolchains.Simctl {
		t.Fatalf("unexpected doctor toolchains: %+v", docResp.Toolchains)
	}

	// 2. POST /v1/env/install -> 400 on invalid package, 200 on valid package
	recBadInstall := h.doJSON(t, http.MethodPost, "/v1/env/install", protocol.EnvInstallRequest{
		Manager:  "brew",
		Packages: []string{"--bad-flag"},
	})
	assertAPIErrorCode(t, recBadInstall, http.StatusBadRequest, "invalid_request")

	recGoodInstall := h.doJSON(t, http.MethodPost, "/v1/env/install", protocol.EnvInstallRequest{
		Manager:  "brew",
		Packages: []string{"ffmpeg"},
		WaitMs:   5000,
	})
	if recGoodInstall.Code != http.StatusOK {
		t.Fatalf("POST /v1/env/install valid status = %d, want 200 (body=%s)", recGoodInstall.Code, recGoodInstall.Body.String())
	}
	var installJob protocol.JobInfo
	if err := json.Unmarshal(recGoodInstall.Body.Bytes(), &installJob); err != nil {
		t.Fatalf("decode install job: %v", err)
	}
	if installJob.Status != protocol.JobSucceeded {
		t.Fatalf("install job status = %q, want succeeded (output=%q)", installJob.Status, installJob.Output)
	}

	// allow_env_install: false -> 403 forbidden
	disabled := false
	hNoInstall := newV2TestHarness(t, func(c *config.DaemonConfig) {
		c.AllowEnvInstall = &disabled
	})
	recForbiddenInstall := hNoInstall.doJSON(t, http.MethodPost, "/v1/env/install", protocol.EnvInstallRequest{
		Manager:  "brew",
		Packages: []string{"ffmpeg"},
	})
	assertAPIErrorCode(t, recForbiddenInstall, http.StatusForbidden, "forbidden")

	// 3. POST /v1/env/refresh
	recRefresh := h.doJSON(t, http.MethodPost, "/v1/env/refresh", nil)
	if recRefresh.Code != http.StatusOK {
		t.Fatalf("POST /v1/env/refresh status = %d, want 200 (body=%s)", recRefresh.Code, recRefresh.Body.String())
	}
	var refreshResp map[string]any
	if err := json.Unmarshal(recRefresh.Body.Bytes(), &refreshResp); err != nil || refreshResp["ok"] != true {
		t.Fatalf("unexpected refresh response: err=%v body=%s", err, recRefresh.Body.String())
	}

	// 4. POST /v1/simulators/{udid}/ui -> 424 missing_dependency with install_hint, then 200
	h.simUI.err = &simulator.MissingDependencyError{
		Dependency: "axe",
		Message:    "AXe CLI ('axe') is not installed",
		InstallHint: protocol.EnvInstallRequest{
			Manager:  "brew",
			Packages: []string{"cameroncooke/axe/axe"},
		},
	}
	recUIMissing := h.doJSON(t, http.MethodPost, "/v1/simulators/"+udid+"/ui", protocol.SimUIRequest{Action: "describe_ui"})
	apiErr := assertAPIErrorCode(t, recUIMissing, http.StatusFailedDependency, "missing_dependency")
	if apiErr.Details["dependency"] != "axe" || apiErr.Details["install_hint"] == nil {
		t.Fatalf("expected dependency=axe and install_hint in 424 details, got: %+v", apiErr.Details)
	}

	h.simUI.err = nil
	recUIOK := h.doJSON(t, http.MethodPost, "/v1/simulators/"+udid+"/ui", protocol.SimUIRequest{Action: "tap", Label: "Continue"})
	if recUIOK.Code != http.StatusOK {
		t.Fatalf("POST /ui status = %d, want 200 (body=%s)", recUIOK.Code, recUIOK.Body.String())
	}
	var uiResp protocol.SimUIResponse
	if err := json.Unmarshal(recUIOK.Body.Bytes(), &uiResp); err != nil || uiResp.Action != "tap" || uiResp.UDID != udid {
		t.Fatalf("unexpected /ui response: err=%v resp=%+v", err, uiResp)
	}

	// 5. POST /v1/simulators/{udid}/debug
	recDebug := h.doJSON(t, http.MethodPost, "/v1/simulators/"+udid+"/debug", protocol.SimDebugRequest{
		Action: "openurl",
		URL:    "myapp://home",
	})
	if recDebug.Code != http.StatusOK {
		t.Fatalf("POST /debug status = %d, want 200 (body=%s)", recDebug.Code, recDebug.Body.String())
	}
	var debugResp protocol.SimDebugResponse
	if err := json.Unmarshal(recDebug.Body.Bytes(), &debugResp); err != nil || debugResp.Action != "openurl" || debugResp.UDID != udid {
		t.Fatalf("unexpected /debug response: err=%v resp=%+v", err, debugResp)
	}
}

func TestV2RecordingLifecycleDownloadAndFramesRoutes(t *testing.T) {
	h := newV2TestHarness(t, nil)
	udid := "11111111-2222-3333-4444-555555555555"

	// 1. Start simulator recording
	recStart := h.doJSON(t, http.MethodPost, "/v1/simulators/"+udid+"/record/start", protocol.RecordingStartRequest{MaxDurationSec: 30})
	if recStart.Code != http.StatusOK {
		t.Fatalf("record/start status = %d, want 200 (body=%s)", recStart.Code, recStart.Body.String())
	}
	var recInfo protocol.RecordingInfo
	if err := json.Unmarshal(recStart.Body.Bytes(), &recInfo); err != nil {
		t.Fatalf("decode RecordingInfo: %v", err)
	}
	if recInfo.Status != protocol.RecordingActive || recInfo.RecordingID == "" {
		t.Fatalf("unexpected active RecordingInfo: %+v", recInfo)
	}

	// 2. Duplicate start on same UDID returns 409
	recDup := h.doJSON(t, http.MethodPost, "/v1/simulators/"+udid+"/record/start", protocol.RecordingStartRequest{})
	assertAPIErrorCode(t, recDup, http.StatusConflict, "recording_busy")

	// 3. Early download while active returns 409
	recEarlyDL := h.doJSON(t, http.MethodGet, "/v1/recordings/"+recInfo.RecordingID+"/download", nil)
	assertAPIErrorCode(t, recEarlyDL, http.StatusConflict, "recording_active")

	// 4. GET /v1/recordings/{id}
	recStatus := h.doJSON(t, http.MethodGet, "/v1/recordings/"+recInfo.RecordingID, nil)
	if recStatus.Code != http.StatusOK {
		t.Fatalf("GET /recordings/{id} status = %d, want 200 (body=%s)", recStatus.Code, recStatus.Body.String())
	}

	// Ensure subprocess has written initial header bytes before Stop.
	waitForRecordingBytes(t, h, recInfo.RecordingID)

	// 5. Stop recording
	recStop := h.doJSON(t, http.MethodPost, "/v1/recordings/"+recInfo.RecordingID+"/stop", nil)
	if recStop.Code != http.StatusOK {
		t.Fatalf("POST /recordings/{id}/stop status = %d, want 200 (body=%s)", recStop.Code, recStop.Body.String())
	}
	var stopped protocol.RecordingInfo
	if err := json.Unmarshal(recStop.Body.Bytes(), &stopped); err != nil {
		t.Fatalf("decode stopped RecordingInfo: %v", err)
	}
	if stopped.Status != protocol.RecordingStopped || stopped.SizeBytes == 0 {
		t.Fatalf("unexpected stopped RecordingInfo: %+v", stopped)
	}

	// 6. Download finalized MP4 (Content-Type: video/mp4)
	recDL := h.doJSON(t, http.MethodGet, "/v1/recordings/"+recInfo.RecordingID+"/download", nil)
	if recDL.Code != http.StatusOK {
		t.Fatalf("download status = %d, want 200 (body=%s)", recDL.Code, recDL.Body.String())
	}
	if ct := recDL.Header().Get("Content-Type"); ct != "video/mp4" {
		t.Fatalf("download Content-Type = %q, want video/mp4", ct)
	}
	if !strings.Contains(recDL.Body.String(), "MOOV-FINALIZED") {
		t.Fatalf("downloaded MP4 missing finalized footer: %q", recDL.Body.String())
	}

	// 7. Missing ffmpeg -> 424 missing_dependency with install_hint
	h.ffmpegRun.mu.Lock()
	h.ffmpegRun.missing = true
	h.ffmpegRun.mu.Unlock()
	recFramesMissing := h.doJSON(t, http.MethodGet, "/v1/recordings/"+recInfo.RecordingID+"/frames?count=2", nil)
	framesErr := assertAPIErrorCode(t, recFramesMissing, http.StatusFailedDependency, "missing_dependency")
	if framesErr.Details["dependency"] != "ffmpeg" || framesErr.Details["install_hint"] == nil {
		t.Fatalf("expected ffmpeg install_hint in 424 details, got: %+v", framesErr.Details)
	}

	// 8. Working ffmpeg -> 200 RecordingFramesResponse with base64 PNGs
	h.ffmpegRun.mu.Lock()
	h.ffmpegRun.missing = false
	h.ffmpegRun.mu.Unlock()
	recFramesOK := h.doJSON(t, http.MethodGet, "/v1/recordings/"+recInfo.RecordingID+"/frames?count=2", nil)
	if recFramesOK.Code != http.StatusOK {
		t.Fatalf("GET /frames status = %d, want 200 (body=%s)", recFramesOK.Code, recFramesOK.Body.String())
	}
	var framesResp protocol.RecordingFramesResponse
	if err := json.Unmarshal(recFramesOK.Body.Bytes(), &framesResp); err != nil {
		t.Fatalf("decode framesResp: %v", err)
	}
	if len(framesResp.Frames) != 2 || framesResp.Frames[0].MIMEType != "image/png" {
		t.Fatalf("unexpected framesResp: %+v", framesResp)
	}
	decodedFrame, err := base64.StdEncoding.DecodeString(framesResp.Frames[0].DataBase64)
	if err != nil || !bytes.HasPrefix(decodedFrame, []byte("\x89PNG")) {
		t.Fatalf("invalid frame base64 PNG: err=%v", err)
	}

	// 9. Oversized MP4 (> MaxArtifactBytes=1024) returns 413 Request Entity Too Large
	largeUDID := "99999999-9999-9999-9999-999999999999"
	recLargeStart := h.doJSON(t, http.MethodPost, "/v1/simulators/"+largeUDID+"/record/start", protocol.RecordingStartRequest{MaxDurationSec: 30})
	if recLargeStart.Code != http.StatusOK {
		t.Fatalf("large start status = %d, want 200 (body=%s)", recLargeStart.Code, recLargeStart.Body.String())
	}
	var largeRec protocol.RecordingInfo
	if err := json.Unmarshal(recLargeStart.Body.Bytes(), &largeRec); err != nil {
		t.Fatalf("decode largeRec: %v", err)
	}
	waitForRecordingBytes(t, h, largeRec.RecordingID)
	if recStop2 := h.doJSON(t, http.MethodPost, "/v1/recordings/"+largeRec.RecordingID+"/stop", nil); recStop2.Code != http.StatusOK {
		t.Fatalf("large stop status = %d, want 200", recStop2.Code)
	}
	recTooLarge := h.doJSON(t, http.MethodGet, "/v1/recordings/"+largeRec.RecordingID+"/download", nil)
	assertAPIErrorCode(t, recTooLarge, http.StatusRequestEntityTooLarge, "artifact_too_large")
}

func TestV2DeviceAndSigningRoutes(t *testing.T) {
	h := newV2TestHarness(t, nil)
	wsID := "dev-ws-11223344"

	// 1. GET /v1/devices
	recList := h.doJSON(t, http.MethodGet, "/v1/devices", nil)
	if recList.Code != http.StatusOK {
		t.Fatalf("GET /v1/devices status = %d, want 200 (body=%s)", recList.Code, recList.Body.String())
	}
	var devs []protocol.PhysicalDeviceInfo
	if err := json.Unmarshal(recList.Body.Bytes(), &devs); err != nil || len(devs) != 1 || devs[0].Identifier != "DEV-1" {
		t.Fatalf("unexpected devices: err=%v devs=%+v", err, devs)
	}

	// 2. POST /v1/devices/{id}/install containment 400 vs 200
	recInstallBad := h.doJSON(t, http.MethodPost, "/v1/devices/DEV-1/install", protocol.DeviceInstallRequest{
		WorkspaceID: wsID,
		AppPath:     "../../etc",
	})
	assertAPIErrorCode(t, recInstallBad, http.StatusBadRequest, "invalid_app_path")
	if len(h.devices.installCalls) != 0 {
		t.Fatalf("device.Install must not be called on traversal")
	}

	recInstallOK := h.doJSON(t, http.MethodPost, "/v1/devices/DEV-1/install", protocol.DeviceInstallRequest{
		WorkspaceID: wsID,
		AppPath:     "build/MyApp.app",
	})
	if recInstallOK.Code != http.StatusOK {
		t.Fatalf("POST /devices/DEV-1/install status = %d, want 200 (body=%s)", recInstallOK.Code, recInstallOK.Body.String())
	}

	// 3. POST /v1/devices/{id}/launch (non-console and console)
	recLaunch := h.doJSON(t, http.MethodPost, "/v1/devices/DEV-1/launch", protocol.DeviceLaunchRequest{
		BundleID: "com.example.App",
	})
	if recLaunch.Code != http.StatusOK {
		t.Fatalf("POST /launch status = %d, want 200 (body=%s)", recLaunch.Code, recLaunch.Body.String())
	}
	var launchResp protocol.DeviceLaunchResponse
	if err := json.Unmarshal(recLaunch.Body.Bytes(), &launchResp); err != nil || launchResp.PID != 9001 {
		t.Fatalf("unexpected launch response: err=%v resp=%+v", err, launchResp)
	}

	h.devices.mu.Lock()
	h.devices.launchResp = protocol.DeviceLaunchResponse{
		Job: &protocol.JobInfo{JobID: "job-console-1", WorkspaceID: "__device_DEV-1__", Status: protocol.JobRunning},
	}
	h.devices.mu.Unlock()
	recLaunchConsole := h.doJSON(t, http.MethodPost, "/v1/devices/DEV-1/launch", protocol.DeviceLaunchRequest{
		BundleID: "com.example.App",
		Console:  true,
	})
	if recLaunchConsole.Code != http.StatusOK {
		t.Fatalf("POST /launch console status = %d, want 200 (body=%s)", recLaunchConsole.Code, recLaunchConsole.Body.String())
	}
	var launchConsoleResp protocol.DeviceLaunchResponse
	if err := json.Unmarshal(recLaunchConsole.Body.Bytes(), &launchConsoleResp); err != nil || launchConsoleResp.Job == nil || launchConsoleResp.Job.JobID != "job-console-1" {
		t.Fatalf("unexpected console launch response: err=%v resp=%+v", err, launchConsoleResp)
	}

	// 4. POST /v1/devices/{id}/terminate
	recTerm := h.doJSON(t, http.MethodPost, "/v1/devices/DEV-1/terminate", protocol.DeviceTerminateRequest{PID: 9001})
	if recTerm.Code != http.StatusOK {
		t.Fatalf("POST /terminate status = %d, want 200 (body=%s)", recTerm.Code, recTerm.Body.String())
	}

	// 5. POST /v1/devices/{id}/copy-from (containment 400 and 200)
	recCopyBad := h.doJSON(t, http.MethodPost, "/v1/devices/DEV-1/copy-from", protocol.DeviceCopyFromRequest{
		WorkspaceID: wsID,
		BundleID:    "com.example.App",
		SourcePath:  "Documents/out.json",
		DestPath:    "../../escape.json",
	})
	assertAPIErrorCode(t, recCopyBad, http.StatusBadRequest, "invalid_dest_path")

	recCopyOK := h.doJSON(t, http.MethodPost, "/v1/devices/DEV-1/copy-from", protocol.DeviceCopyFromRequest{
		WorkspaceID: wsID,
		BundleID:    "com.example.App",
		SourcePath:  "Documents/out.json",
		DestPath:    "pulled/out.json",
	})
	if recCopyOK.Code != http.StatusOK {
		t.Fatalf("POST /copy-from status = %d, want 200 (body=%s)", recCopyOK.Code, recCopyOK.Body.String())
	}

	// 6. GET /v1/devices/{id}/screenshot (424 missing dependency and 200 PNG)
	h.devices.mu.Lock()
	h.devices.screenshotErr = &simulator.MissingDependencyError{
		Dependency:  "pymobiledevice3",
		Message:     "pymobiledevice3 is not installed",
		InstallHint: protocol.EnvInstallRequest{Manager: "pipx", Packages: []string{"pymobiledevice3"}},
	}
	h.devices.mu.Unlock()
	recDevShotMissing := h.doJSON(t, http.MethodGet, "/v1/devices/DEV-1/screenshot", nil)
	assertAPIErrorCode(t, recDevShotMissing, http.StatusFailedDependency, "missing_dependency")

	h.devices.mu.Lock()
	h.devices.screenshotErr = nil
	h.devices.mu.Unlock()
	recDevShotOK := h.doJSON(t, http.MethodGet, "/v1/devices/DEV-1/screenshot", nil)
	if recDevShotOK.Code != http.StatusOK || recDevShotOK.Header().Get("Content-Type") != "image/png" {
		t.Fatalf("device screenshot mismatch: code=%d ct=%q", recDevShotOK.Code, recDevShotOK.Header().Get("Content-Type"))
	}

	// 7. Signing routes (/v1/signing/status, create, unlock, lock) and secret rejection
	recSigStatus := h.doJSON(t, http.MethodGet, "/v1/signing/status", nil)
	if recSigStatus.Code != http.StatusOK {
		t.Fatalf("GET /signing/status = %d, want 200 (body=%s)", recSigStatus.Code, recSigStatus.Body.String())
	}
	var sigStatus protocol.SigningStatusResponse
	if err := json.Unmarshal(recSigStatus.Body.Bytes(), &sigStatus); err != nil || !sigStatus.BuildKeychainExists {
		t.Fatalf("unexpected signing status: err=%v resp=%+v", err, sigStatus)
	}

	// Reject unexpected secret fields on signing endpoints.
	recSecretInject := h.doReq(t, http.MethodPost, "/v1/signing/keychain/unlock", testToken, strings.NewReader(`{"password":"secret-password","timeout_sec":600}`), "application/json")
	assertAPIErrorCode(t, recSecretInject, http.StatusBadRequest, "invalid_request")
	if strings.Contains(recSecretInject.Body.String(), "secret-password") {
		t.Fatalf("signing error response leaked password value: %s", recSecretInject.Body.String())
	}

	recCreate := h.doJSON(t, http.MethodPost, "/v1/signing/keychain/create", protocol.SigningKeychainRequest{TimeoutSec: 900})
	if recCreate.Code != http.StatusOK {
		t.Fatalf("POST /signing/keychain/create = %d, want 200 (body=%s)", recCreate.Code, recCreate.Body.String())
	}
	recUnlock := h.doJSON(t, http.MethodPost, "/v1/signing/keychain/unlock", protocol.SigningKeychainRequest{})
	if recUnlock.Code != http.StatusOK {
		t.Fatalf("POST /signing/keychain/unlock = %d, want 200 (body=%s)", recUnlock.Code, recUnlock.Body.String())
	}
	recLock := h.doJSON(t, http.MethodPost, "/v1/signing/keychain/lock", nil)
	if recLock.Code != http.StatusOK {
		t.Fatalf("POST /signing/keychain/lock = %d, want 200 (body=%s)", recLock.Code, recLock.Body.String())
	}
}

func TestV2DesktopRoutesAndGuards(t *testing.T) {
	h := newV2TestHarness(t, nil)

	// 1. GET /v1/desktop/windows
	recWins := h.doJSON(t, http.MethodGet, "/v1/desktop/windows?app_name=TauriDemo&bundle_id=com.example.tauri", nil)
	if recWins.Code != http.StatusOK {
		t.Fatalf("GET /desktop/windows = %d, want 200 (body=%s)", recWins.Code, recWins.Body.String())
	}
	var wins []protocol.DesktopWindow
	if err := json.Unmarshal(recWins.Body.Bytes(), &wins); err != nil || len(wins) != 1 || wins[0].WindowID != 101 {
		t.Fatalf("unexpected desktop windows: err=%v wins=%+v", err, wins)
	}
	if len(h.desktop.windowsCalls) != 1 || h.desktop.windowsCalls[0].appName != "TauriDemo" || h.desktop.windowsCalls[0].bundleID != "com.example.tauri" {
		t.Fatalf("windows filter forwarding mismatch: %+v", h.desktop.windowsCalls)
	}

	// 2. GET /v1/desktop/screenshot: 409 screen_locked, 403 tcc_permission_denied, 200 image/png
	h.desktop.mu.Lock()
	h.desktop.screenshotErr = desktop.ErrScreenLocked
	h.desktop.mu.Unlock()
	recShotLocked := h.doJSON(t, http.MethodGet, "/v1/desktop/screenshot", nil)
	assertAPIErrorCode(t, recShotLocked, http.StatusConflict, "screen_locked")

	h.desktop.mu.Lock()
	h.desktop.screenshotErr = &desktop.TCCDeniedError{
		Permission:        "screen_recording",
		ResponsibleBinary: "/Users/dev/.local/bin/mac-agentd",
		Instructions:      "enable Screen Recording",
	}
	h.desktop.mu.Unlock()
	recShotTCC := h.doJSON(t, http.MethodGet, "/v1/desktop/screenshot", nil)
	tccErr := assertAPIErrorCode(t, recShotTCC, http.StatusForbidden, "tcc_permission_denied")
	if tccErr.Details["permission"] != "screen_recording" || tccErr.Details["responsible_binary"] != "/Users/dev/.local/bin/mac-agentd" {
		t.Fatalf("unexpected TCC error details: %+v", tccErr.Details)
	}

	h.desktop.mu.Lock()
	h.desktop.screenshotErr = desktop.ErrWindowNotFound
	h.desktop.mu.Unlock()
	recShotMissingWin := h.doJSON(t, http.MethodGet, "/v1/desktop/screenshot?window_id=9999", nil)
	assertAPIErrorCode(t, recShotMissingWin, http.StatusNotFound, "window_not_found")

	h.desktop.mu.Lock()
	h.desktop.screenshotErr = nil
	h.desktop.mu.Unlock()
	recShotOK := h.doJSON(t, http.MethodGet, "/v1/desktop/screenshot?window_id=101", nil)
	if recShotOK.Code != http.StatusOK || recShotOK.Header().Get("Content-Type") != "image/png" {
		t.Fatalf("desktop screenshot mismatch: code=%d ct=%q", recShotOK.Code, recShotOK.Header().Get("Content-Type"))
	}

	// 3. POST /v1/desktop/record/start checks Desktop.Status FIRST before starting recording!
	h.desktop.mu.Lock()
	h.desktop.status.ScreenLocked = true
	h.desktop.mu.Unlock()
	recRecLocked := h.doJSON(t, http.MethodPost, "/v1/desktop/record/start", protocol.DesktopRecordStartRequest{WindowID: 101})
	assertAPIErrorCode(t, recRecLocked, http.StatusConflict, "screen_locked")

	h.desktop.mu.Lock()
	h.desktop.status.ScreenLocked = false
	h.desktop.status.ScreenRecordingGranted = false
	h.desktop.mu.Unlock()
	recRecTCC := h.doJSON(t, http.MethodPost, "/v1/desktop/record/start", protocol.DesktopRecordStartRequest{WindowID: 101})
	recTCCErr := assertAPIErrorCode(t, recRecTCC, http.StatusForbidden, "tcc_permission_denied")
	if recTCCErr.Details["permission"] != "screen_recording" {
		t.Fatalf("expected permission=screen_recording on record/start TCC error, got %+v", recTCCErr.Details)
	}

	h.desktop.mu.Lock()
	h.desktop.status.ScreenRecordingGranted = true
	h.desktop.mu.Unlock()
	recRecOK := h.doJSON(t, http.MethodPost, "/v1/desktop/record/start", protocol.DesktopRecordStartRequest{WindowID: 101, MaxDurationSec: 30})
	if recRecOK.Code != http.StatusOK {
		t.Fatalf("desktop record/start = %d, want 200 (body=%s)", recRecOK.Code, recRecOK.Body.String())
	}
	var deskRec protocol.RecordingInfo
	if err := json.Unmarshal(recRecOK.Body.Bytes(), &deskRec); err != nil || deskRec.Kind != "desktop" || deskRec.Target != "window:101" {
		t.Fatalf("unexpected desktop RecordingInfo: err=%v info=%+v", err, deskRec)
	}
	waitForRecordingBytes(t, h, deskRec.RecordingID)
	recDeskStop := h.doJSON(t, http.MethodPost, "/v1/recordings/"+deskRec.RecordingID+"/stop", nil)
	if recDeskStop.Code != http.StatusOK {
		t.Fatalf("desktop stop = %d, want 200 (body=%s)", recDeskStop.Code, recDeskStop.Body.String())
	}
	var deskStopped protocol.RecordingInfo
	if err := json.Unmarshal(recDeskStop.Body.Bytes(), &deskStopped); err != nil || deskStopped.Status != protocol.RecordingStopped {
		t.Fatalf("unexpected stopped desktop RecordingInfo: err=%v info=%+v", err, deskStopped)
	}

	// Empty desktop recording must fail and surface screencapture stderr through the recording status API.
	recEmptyStart := h.doJSON(t, http.MethodPost, "/v1/desktop/record/start", protocol.DesktopRecordStartRequest{WindowID: 9998, MaxDurationSec: 30})
	if recEmptyStart.Code != http.StatusOK {
		t.Fatalf("desktop empty record/start = %d, want 200 (body=%s)", recEmptyStart.Code, recEmptyStart.Body.String())
	}
	var emptyRec protocol.RecordingInfo
	if err := json.Unmarshal(recEmptyStart.Body.Bytes(), &emptyRec); err != nil {
		t.Fatalf("decode empty desktop RecordingInfo: %v", err)
	}
	waitForRecordingBytes(t, h, emptyRec.RecordingID)
	recEmptyStatus := h.doJSON(t, http.MethodGet, "/v1/recordings/"+emptyRec.RecordingID, nil)
	if recEmptyStatus.Code != http.StatusOK {
		t.Fatalf("GET empty recording = %d, want 200 (body=%s)", recEmptyStatus.Code, recEmptyStatus.Body.String())
	}
	var emptyFinal protocol.RecordingInfo
	if err := json.Unmarshal(recEmptyStatus.Body.Bytes(), &emptyFinal); err != nil {
		t.Fatalf("decode empty recording final status: %v", err)
	}
	if emptyFinal.Status != protocol.RecordingFailed || emptyFinal.SizeBytes != 0 || !strings.Contains(emptyFinal.Error, "could not create movie for window 9998") {
		t.Fatalf("unexpected empty recording failure: %+v", emptyFinal)
	}

	// 4. POST /v1/desktop/ui-tree & POST /v1/desktop/control
	recTree := h.doJSON(t, http.MethodPost, "/v1/desktop/ui-tree", protocol.DesktopUITreeRequest{PID: 777})
	if recTree.Code != http.StatusOK {
		t.Fatalf("POST /desktop/ui-tree = %d, want 200 (body=%s)", recTree.Code, recTree.Body.String())
	}
	var treeResp protocol.DesktopUITreeResponse
	if err := json.Unmarshal(recTree.Body.Bytes(), &treeResp); err != nil || treeResp.PID != 777 {
		t.Fatalf("unexpected ui-tree response: err=%v resp=%+v", err, treeResp)
	}

	x, y := 100.0, 200.0
	recCtrl := h.doJSON(t, http.MethodPost, "/v1/desktop/control", protocol.DesktopControlRequest{Action: "click", X: &x, Y: &y})
	if recCtrl.Code != http.StatusOK {
		t.Fatalf("POST /desktop/control = %d, want 200 (body=%s)", recCtrl.Code, recCtrl.Body.String())
	}
	var ctrlResp protocol.DesktopControlResponse
	if err := json.Unmarshal(recCtrl.Body.Bytes(), &ctrlResp); err != nil || !ctrlResp.OK {
		t.Fatalf("unexpected control response: err=%v resp=%+v", err, ctrlResp)
	}
}

func waitForRecordingBytes(t *testing.T, h *v2TestHarness, recID string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		r := h.doJSON(t, http.MethodGet, "/v1/recordings/"+recID, nil)
		var cur protocol.RecordingInfo
		if json.Unmarshal(r.Body.Bytes(), &cur) == nil && (cur.SizeBytes > 0 || cur.Status != protocol.RecordingActive) {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for recording %s to write initial bytes", recID)
}

func TestHostSysInfoProviderReflectsEnvStoreRefresh(t *testing.T) {
	tmpDir := t.TempDir()
	binDir := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	buildIsolatedEnv := func(pathDir string) []string {
		var env []string
		for _, entry := range os.Environ() {
			k, _, ok := strings.Cut(entry, "=")
			if !ok || strings.EqualFold(k, "PATH") {
				continue
			}
			env = append(env, entry)
		}
		env = append(env, "PATH="+pathDir, daemonHelperEnvKey+"=1")
		return env
	}

	envStore := jobs.NewEnvStore(nil, nil)
	envStore.SetForTest(buildIsolatedEnv(tmpDir))
	sys := NewHostSysInfoProviderWithEnvStore(Version, tmpDir, false, envStore)

	before := sys.Collect(context.Background())
	if before.Toolchains.Node != "" {
		t.Fatalf("expected empty node before install, got %q", before.Toolchains.Node)
	}

	installDaemonTestTool(t, binDir, "node")
	envStore.SetForTest(buildIsolatedEnv(binDir))

	after := sys.Collect(context.Background())
	if after.Toolchains.Node != "v22.0.0" {
		t.Fatalf("after EnvStore update, Node = %q, want v22.0.0", after.Toolchains.Node)
	}
}
