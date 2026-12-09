package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mac-agent/mac-agent/internal/config"
	"github.com/mac-agent/mac-agent/internal/envmgr"
	"github.com/mac-agent/mac-agent/internal/jobs"
	"github.com/mac-agent/mac-agent/internal/lease"
	"github.com/mac-agent/mac-agent/internal/protocol"
	"github.com/mac-agent/mac-agent/internal/recording"
	"github.com/mac-agent/mac-agent/internal/security"
	"github.com/mac-agent/mac-agent/internal/simulator"
	"github.com/mac-agent/mac-agent/internal/syncer"
)

type v3Simulator struct {
	mu              sync.Mutex
	devices         []protocol.SimulatorDevice
	listErr         error
	bootErr         error
	bootCalls       []string
	shutdownCalls   []string
	installCalls    []struct{ udid, appPath string }
	launchCalls     []struct{ udid string; req protocol.SimLaunchRequest }
	terminateCalls  []struct{ udid, bundleID string }
	screenshotBytes []byte
	logsCalls       []struct{ udid string; req simulator.SimLogsRequest }
}

func (s *v3Simulator) List(_ context.Context) ([]protocol.SimulatorDevice, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listErr != nil {
		return nil, s.listErr
	}
	out := make([]protocol.SimulatorDevice, len(s.devices))
	copy(out, s.devices)
	return out, nil
}

func (s *v3Simulator) Boot(_ context.Context, udid string) error {
	s.mu.Lock()
	s.bootCalls = append(s.bootCalls, udid)
	err := s.bootErr
	if err == nil {
		for i := range s.devices {
			if s.devices[i].UDID == udid {
				s.devices[i].State = "Booted"
			}
		}
	}
	s.mu.Unlock()
	return err
}

func (s *v3Simulator) Shutdown(_ context.Context, udid string) error {
	s.mu.Lock()
	s.shutdownCalls = append(s.shutdownCalls, udid)
	s.mu.Unlock()
	return nil
}

func (s *v3Simulator) Install(_ context.Context, udid, appPath string) error {
	s.mu.Lock()
	s.installCalls = append(s.installCalls, struct{ udid, appPath string }{udid: udid, appPath: appPath})
	s.mu.Unlock()
	return nil
}

func (s *v3Simulator) Launch(_ context.Context, udid string, req protocol.SimLaunchRequest) (protocol.SimLaunchResponse, error) {
	s.mu.Lock()
	s.launchCalls = append(s.launchCalls, struct {
		udid string
		req  protocol.SimLaunchRequest
	}{udid: udid, req: req})
	s.mu.Unlock()
	return protocol.SimLaunchResponse{UDID: udid, BundleID: req.BundleID, PID: 5151}, nil
}

func (s *v3Simulator) Terminate(_ context.Context, udid, bundleID string) error {
	s.mu.Lock()
	s.terminateCalls = append(s.terminateCalls, struct{ udid, bundleID string }{udid: udid, bundleID: bundleID})
	s.mu.Unlock()
	return nil
}

func (s *v3Simulator) Screenshot(_ context.Context, _ string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.screenshotBytes, nil
}

func (s *v3Simulator) Logs(_ context.Context, udid string, req simulator.SimLogsRequest) (protocol.SimLogsResponse, error) {
	s.mu.Lock()
	s.logsCalls = append(s.logsCalls, struct {
		udid string
		req  simulator.SimLogsRequest
	}{udid: udid, req: req})
	s.mu.Unlock()
	return protocol.SimLogsResponse{UDID: udid, Logs: "ok\n", CrashReports: []protocol.CrashReportSummary{}}, nil
}

type v3TestHarness struct {
	*v2TestHarness
	v3Sim     *v3Simulator
	leases    *lease.Manager
	upgrader  *Upgrader
	restartCh chan UpgradeRestartRequest
}

func newV3TestHarness(t *testing.T, cfgMod func(*config.DaemonConfig), depsMod func(*V2Deps, *Upgrader)) *v3TestHarness {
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
		MaxArtifactBytes:        1024 * 1024,
		DefaultTimeoutSec:       60,
		MaxTimeoutSec:           120,
		JobRetentionCount:       50,
		JobRetentionDays:        7,
		ExtraPath:               []string{binDir},
		ExtraEnv:                map[string]string{daemonHelperEnvKey: "1"},
		MaxRecordingSec:         30,
		RecordingRetentionCount: 10,
		RecordingRetentionDays:  7,
		MaxConcurrentJobs:       2,
		MaxQueuedJobs:           20,
		MaxQueueWaitSec:         60,
		DefaultLeaseTTLSec:      180,
		MaxLeaseTTLSec:          1800,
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

	sim := &v3Simulator{
		devices: []protocol.SimulatorDevice{
			{UDID: "SIM-11111111-1111-1111-1111-111111111111", Name: "iPhone 16", Runtime: "iOS 18.2", State: "Booted", IsAvailable: true},
			{UDID: "SIM-22222222-2222-2222-2222-222222222222", Name: "iPhone 15", Runtime: "iOS 17.5", State: "Shutdown", IsAvailable: true},
		},
		screenshotBytes: []byte("\x89PNG\r\n\x1a\nfake-sim-png"),
	}
	docRunner := &mockEnvDoctorRunner{
		outs: map[string][]byte{
			"brew --version": []byte("Homebrew 4.4.0\n"),
		},
	}
	doctor := envmgr.NewDoctor(cfg, envStore, docRunner, sim, nil, nil, nil)
	installer := envmgr.NewInstaller(cfg, envStore, jobMgr, audit, func(name string) string {
		if name == "brew" {
			return filepath.Join(binDir, "brew"+exeExt())
		}
		return ""
	})
	simUI := &mockSimUI{resp: protocol.SimUIResponse{Output: "tree-json"}}
	simDebug := &mockSimDebug{resp: protocol.SimDebugResponse{Output: "debug-ok"}}
	ffmpegRun := &mockFFmpegRunner{pngData: []byte("\x89PNG\r\n\x1a\nframe-png")}
	recordings := recording.NewManager(cfg.StateDir, envStore, ffmpegRun, cfg.MaxRecordingSec, cfg.RecordingRetentionCount, cfg.RecordingRetentionDays)
	devices := &mockDeviceDriver{
		listDevices: []protocol.PhysicalDeviceInfo{
			{Identifier: "DEV-1", UDID: "00008130-00112233", Name: "Lab iPhone", Model: "iPhone 15 Pro", OSVersion: "18.1", ConnectionType: "wired", PairingState: "paired", DeveloperMode: "enabled"},
		},
		launchResp:     protocol.DeviceLaunchResponse{PID: 9001},
		screenshotData: []byte("\x89PNG\r\n\x1a\ndevice-png"),
	}
	signingMgr := &mockSigningManager{}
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
		},
		controlResp: protocol.DesktopControlResponse{Action: "click", OK: true},
	}
	sys := NewHostSysInfoProviderWithEnvStore(Version, cfg.WorkspaceRoot, false, envStore)
	leases := lease.NewManager(cfg.DefaultLeaseTTLSec, cfg.MaxLeaseTTLSec)
	restartCh := make(chan UpgradeRestartRequest, 1)
	upgrader := NewUpgrader(cfg, restartCh)

	deps := V2Deps{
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
		Leases:     leases,
		Upgrader:   upgrader,
	}
	if depsMod != nil {
		depsMod(&deps, upgrader)
	}

	handler := NewServerWithDeps(cfg, store, jobMgr, locks, sim, sys, deps)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		jobMgr.CancelAllActiveAndQueued(ctx)
		recordings.StopAllActive(ctx)
	})

	v2 := &v2TestHarness{
		cfg:        cfg,
		store:      store,
		locks:      locks,
		jobMgr:     jobMgr,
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
	return &v3TestHarness{
		v2TestHarness: v2,
		v3Sim:         sim,
		leases:        leases,
		upgrader:      upgrader,
		restartCh:     restartCh,
	}
}

func (h *v3TestHarness) doJSONWithHeaders(t *testing.T, method, target string, payload any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var body []byte
	if payload != nil {
		var err error
		body, err = json.Marshal(payload)
		if err != nil {
			t.Fatalf("json.Marshal(%T): %v", payload, err)
		}
	}
	req := httptest.NewRequest(method, target, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+testToken)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	return rec
}

func slowSleepCommand() string {
	if runtime.GOOS == "windows" {
		return "ping -n 6 127.0.0.1 >nul"
	}
	return "sleep 5"
}

func TestV3HealthInstanceIDAndInfoSchedulingVisibility(t *testing.T) {
	if Version != "0.3.0" {
		t.Fatalf("daemon.Version = %q, want 0.3.0", Version)
	}

	h1 := newV3TestHarness(t, func(c *config.DaemonConfig) {
		c.MaxConcurrentJobs = 1
		c.MaxQueuedJobs = 5
	}, nil)
	h2 := newV3TestHarness(t, nil, nil)

	// 1. GET /v1/health returns Version == "0.3.0" and unique inst_<16hex> InstanceID.
	recH1 := h1.doJSON(t, http.MethodGet, "/v1/health", nil)
	if recH1.Code != http.StatusOK {
		t.Fatalf("GET /v1/health = %d, want 200 (body=%s)", recH1.Code, recH1.Body.String())
	}
	var health1 protocol.HealthResponse
	if err := json.Unmarshal(recH1.Body.Bytes(), &health1); err != nil {
		t.Fatalf("decode health1: %v", err)
	}
	if !health1.OK || health1.Version != "0.3.0" {
		t.Fatalf("health1 = %+v, want OK=true Version=0.3.0", health1)
	}
	if !strings.HasPrefix(health1.InstanceID, "inst_") || len(health1.InstanceID) != 21 {
		t.Fatalf("health1.InstanceID = %q, want inst_<16hex>", health1.InstanceID)
	}

	recH2 := h2.doJSON(t, http.MethodGet, "/v1/health", nil)
	var health2 protocol.HealthResponse
	if err := json.Unmarshal(recH2.Body.Bytes(), &health2); err != nil {
		t.Fatalf("decode health2: %v", err)
	}
	if health2.InstanceID == "" || health2.InstanceID == health1.InstanceID {
		t.Fatalf("expected distinct instance IDs, got %q and %q", health1.InstanceID, health2.InstanceID)
	}

	// Custom V2Deps.InstanceID is preserved.
	hCustom := newV3TestHarness(t, nil, func(deps *V2Deps, _ *Upgrader) {
		deps.InstanceID = "inst_custom_12345"
	})
	recHC := hCustom.doJSON(t, http.MethodGet, "/v1/health", nil)
	var healthC protocol.HealthResponse
	if err := json.Unmarshal(recHC.Body.Bytes(), &healthC); err != nil || healthC.InstanceID != "inst_custom_12345" {
		t.Fatalf("custom InstanceID mismatch: err=%v health=%+v", err, healthC)
	}

	// 2. Saturate build slot + queue a 2nd job + acquire a lease -> verify GET /v1/info visibility & lease redaction.
	recJ1 := h1.doJSON(t, http.MethodPost, "/v1/jobs", protocol.JobStartRequest{
		WorkspaceID: "ws-info-1",
		Command:     slowSleepCommand(),
		WaitMs:      20,
	})
	if recJ1.Code != http.StatusOK {
		t.Fatalf("job 1 start = %d, want 200 (body=%s)", recJ1.Code, recJ1.Body.String())
	}

	recJ2 := h1.doJSON(t, http.MethodPost, "/v1/jobs", protocol.JobStartRequest{
		WorkspaceID: "ws-info-2",
		Command:     "echo queued-job",
		WaitMs:      0,
	})
	if recJ2.Code != http.StatusOK {
		t.Fatalf("job 2 start = %d, want 200 (body=%s)", recJ2.Code, recJ2.Body.String())
	}
	var job2 protocol.JobInfo
	if err := json.Unmarshal(recJ2.Body.Bytes(), &job2); err != nil || job2.Status != protocol.JobQueued {
		t.Fatalf("expected queued job2, got err=%v job=%+v", err, job2)
	}

	recLease := h1.doJSON(t, http.MethodPost, "/v1/leases", protocol.LeaseAcquireRequest{
		Resource: "desktop",
		Owner:    "agent-alpha",
		TTLSec:   120,
	})
	if recLease.Code != http.StatusOK {
		t.Fatalf("acquire lease = %d, want 200 (body=%s)", recLease.Code, recLease.Body.String())
	}
	var acquiredLease protocol.LeaseInfo
	if err := json.Unmarshal(recLease.Body.Bytes(), &acquiredLease); err != nil || acquiredLease.LeaseID == "" {
		t.Fatalf("decode acquired lease failed: err=%v lease=%+v", err, acquiredLease)
	}

	recInfo := h1.doJSON(t, http.MethodGet, "/v1/info", nil)
	if recInfo.Code != http.StatusOK {
		t.Fatalf("GET /v1/info = %d, want 200 (body=%s)", recInfo.Code, recInfo.Body.String())
	}
	var info protocol.HostInfoResponse
	if err := json.Unmarshal(recInfo.Body.Bytes(), &info); err != nil {
		t.Fatalf("decode info: %v", err)
	}
	if info.Version != "0.3.0" {
		t.Fatalf("info.Version = %q, want 0.3.0", info.Version)
	}
	if info.Concurrency == nil || info.Concurrency.MaxConcurrentJobs != 1 || info.Concurrency.RunningSlots != 1 || info.Concurrency.QueuedCount != 1 || info.Concurrency.MaxQueuedJobs != 5 {
		t.Fatalf("unexpected info.Concurrency: %+v", info.Concurrency)
	}
	if len(info.ActiveJobs) != 1 || len(info.QueuedJobs) != 1 || info.QueuedJobs[0].JobID != job2.JobID || info.QueuedJobs[0].QueuePosition != 1 {
		t.Fatalf("unexpected jobs visibility: active=%+v queued=%+v", info.ActiveJobs, info.QueuedJobs)
	}
	if len(info.ActiveLeases) != 1 || info.ActiveLeases[0].Resource != "desktop" || info.ActiveLeases[0].Owner != "agent-alpha" {
		t.Fatalf("unexpected info.ActiveLeases: %+v", info.ActiveLeases)
	}
	if info.ActiveLeases[0].LeaseID != "" || strings.Contains(recInfo.Body.String(), acquiredLease.LeaseID) {
		t.Fatalf("GET /v1/info leaked lease_id! body=%s", recInfo.Body.String())
	}
}

func TestV3JobQueueHTTPResponses(t *testing.T) {
	h := newV3TestHarness(t, func(c *config.DaemonConfig) {
		c.MaxConcurrentJobs = 1
		c.MaxQueuedJobs = 1
		c.MaxQueueWaitSec = 60
	}, nil)

	// 1. Occupy the single build slot.
	rec1 := h.doJSON(t, http.MethodPost, "/v1/jobs", protocol.JobStartRequest{
		WorkspaceID: "ws-q-1",
		Command:     slowSleepCommand(),
		WaitMs:      20,
	})
	if rec1.Code != http.StatusOK {
		t.Fatalf("job 1 = %d, want 200 (body=%s)", rec1.Code, rec1.Body.String())
	}

	// 2. fail_fast returns 429 concurrency_busy.
	recFF := h.doJSON(t, http.MethodPost, "/v1/jobs", protocol.JobStartRequest{
		WorkspaceID: "ws-q-ff",
		Command:     "echo hi",
		QueuePolicy: "fail_fast",
	})
	assertAPIErrorCode(t, recFF, http.StatusTooManyRequests, "concurrency_busy")

	// 3. Invalid queue_policy returns 400 invalid_request.
	recBad := h.doJSON(t, http.MethodPost, "/v1/jobs", protocol.JobStartRequest{
		WorkspaceID: "ws-q-bad",
		Command:     "echo hi",
		QueuePolicy: "bogus",
	})
	assertAPIErrorCode(t, recBad, http.StatusBadRequest, "invalid_request")

	// 4. Default (auto) queues 2nd job -> 200 status=queued.
	recQ := h.doJSON(t, http.MethodPost, "/v1/jobs", protocol.JobStartRequest{
		WorkspaceID: "ws-q-2",
		Command:     "echo two",
		WaitMs:      0,
	})
	if recQ.Code != http.StatusOK {
		t.Fatalf("queued job = %d, want 200 (body=%s)", recQ.Code, recQ.Body.String())
	}
	var jobQ protocol.JobInfo
	if err := json.Unmarshal(recQ.Body.Bytes(), &jobQ); err != nil || jobQ.Status != protocol.JobQueued || jobQ.QueuePosition != 1 {
		t.Fatalf("unexpected queued job: err=%v job=%+v", err, jobQ)
	}

	// 5. Queue overflow returns 429 queue_full.
	recFull := h.doJSON(t, http.MethodPost, "/v1/jobs", protocol.JobStartRequest{
		WorkspaceID: "ws-q-3",
		Command:     "echo three",
		WaitMs:      0,
	})
	assertAPIErrorCode(t, recFull, http.StatusTooManyRequests, "queue_full")

	// 6. Queue error mapping on POST /v1/env/install as well.
	recEnvBad := h.doJSON(t, http.MethodPost, "/v1/env/install", protocol.EnvInstallRequest{
		Manager:     "brew",
		Packages:    []string{"ffmpeg"},
		QueuePolicy: "bogus",
	})
	assertAPIErrorCode(t, recEnvBad, http.StatusBadRequest, "invalid_request")

	recEnvFF := h.doJSON(t, http.MethodPost, "/v1/env/install", protocol.EnvInstallRequest{
		Manager:     "brew",
		Packages:    []string{"ffmpeg"},
		QueuePolicy: "fail_fast",
	})
	assertAPIErrorCode(t, recEnvFF, http.StatusTooManyRequests, "concurrency_busy")

	recEnvFull := h.doJSON(t, http.MethodPost, "/v1/env/install", protocol.EnvInstallRequest{
		Manager:     "brew",
		Packages:    []string{"ffmpeg"},
		QueuePolicy: "wait",
	})
	assertAPIErrorCode(t, recEnvFull, http.StatusTooManyRequests, "queue_full")
}

func TestV3LeaseEndpointsAndEnforcement(t *testing.T) {
	h := newV3TestHarness(t, nil, nil)

	// 1. Empty GET /v1/leases returns [] (never null).
	recEmpty := h.doJSON(t, http.MethodGet, "/v1/leases", nil)
	if recEmpty.Code != http.StatusOK || strings.TrimSpace(recEmpty.Body.String()) != "[]" {
		t.Fatalf("empty GET /v1/leases = (%d, %q), want (200, [])", recEmpty.Code, recEmpty.Body.String())
	}

	// 2. Desktop lease acquire, conflict redaction, read-only bypass, renew, release, and 409 lease_expired.
	recAcq := h.doJSON(t, http.MethodPost, "/v1/leases", protocol.LeaseAcquireRequest{
		Resource: "desktop",
		Owner:    "desktop-agent",
		TTLSec:   120,
	})
	if recAcq.Code != http.StatusOK {
		t.Fatalf("POST /v1/leases desktop = %d, want 200 (body=%s)", recAcq.Code, recAcq.Body.String())
	}
	var deskLease protocol.LeaseInfo
	if err := json.Unmarshal(recAcq.Body.Bytes(), &deskLease); err != nil || !strings.HasPrefix(deskLease.LeaseID, "ls_") {
		t.Fatalf("unexpected desktop lease: err=%v lease=%+v", err, deskLease)
	}

	recList := h.doJSON(t, http.MethodGet, "/v1/leases", nil)
	if recList.Code != http.StatusOK {
		t.Fatalf("GET /v1/leases = %d, want 200", recList.Code)
	}
	var listed []protocol.LeaseInfo
	if err := json.Unmarshal(recList.Body.Bytes(), &listed); err != nil || len(listed) != 1 || listed[0].LeaseID != "" {
		t.Fatalf("GET /v1/leases must redact lease_id: err=%v listed=%+v", err, listed)
	}

	// Unleased desktop control -> 409 resource_leased with redacted holder details.
	x, y := 50.0, 60.0
	recCtrlConflict := h.doJSON(t, http.MethodPost, "/v1/desktop/control", protocol.DesktopControlRequest{Action: "click", X: &x, Y: &y})
	conflictErr := assertAPIErrorCode(t, recCtrlConflict, http.StatusConflict, "resource_leased")
	if strings.Contains(recCtrlConflict.Body.String(), deskLease.LeaseID) {
		t.Fatalf("409 resource_leased leaked lease_id: %s", recCtrlConflict.Body.String())
	}
	if _, hasID := conflictErr.Details["lease_id"]; hasID {
		t.Fatalf("409 resource_leased details contained lease_id key: %+v", conflictErr.Details)
	}
	if conflictErr.Details["resource"] != "desktop" || conflictErr.Details["owner"] != "desktop-agent" {
		t.Fatalf("unexpected conflict details: %+v", conflictErr.Details)
	}

	// Valid header -> 200 OK.
	recCtrlOK := h.doJSONWithHeaders(t, http.MethodPost, "/v1/desktop/control", protocol.DesktopControlRequest{Action: "click", X: &x, Y: &y}, map[string]string{
		lease.HeaderName: deskLease.LeaseID,
	})
	if recCtrlOK.Code != http.StatusOK {
		t.Fatalf("holder desktop control = %d, want 200 (body=%s)", recCtrlOK.Code, recCtrlOK.Body.String())
	}

	// Read-only desktop routes allow empty lease header, reject bogus lease header.
	if rec := h.doJSON(t, http.MethodGet, "/v1/desktop/windows", nil); rec.Code != http.StatusOK {
		t.Fatalf("read-only GET /v1/desktop/windows = %d, want 200", rec.Code)
	}
	if rec := h.doJSON(t, http.MethodGet, "/v1/desktop/screenshot", nil); rec.Code != http.StatusOK {
		t.Fatalf("read-only GET /v1/desktop/screenshot = %d, want 200", rec.Code)
	}
	if rec := h.doJSON(t, http.MethodPost, "/v1/desktop/ui-tree", protocol.DesktopUITreeRequest{PID: 777}); rec.Code != http.StatusOK {
		t.Fatalf("read-only POST /v1/desktop/ui-tree = %d, want 200", rec.Code)
	}
	recROBad := h.doJSONWithHeaders(t, http.MethodGet, "/v1/desktop/screenshot", nil, map[string]string{
		lease.HeaderName: "ls_wrong_token",
	})
	assertAPIErrorCode(t, recROBad, http.StatusConflict, "lease_expired")

	// Recording stop lease enforcement: start desktop recording under deskLease, block unleased stop, allow holder stop.
	recDeskRec := h.doJSONWithHeaders(t, http.MethodPost, "/v1/desktop/record/start", protocol.DesktopRecordStartRequest{WindowID: 101}, map[string]string{
		lease.HeaderName: deskLease.LeaseID,
	})
	if recDeskRec.Code != http.StatusOK {
		t.Fatalf("desktop record/start with lease = %d, want 200 (body=%s)", recDeskRec.Code, recDeskRec.Body.String())
	}
	var deskRecInfo protocol.RecordingInfo
	if err := json.Unmarshal(recDeskRec.Body.Bytes(), &deskRecInfo); err != nil {
		t.Fatalf("decode deskRecInfo: %v", err)
	}
	waitForRecordingBytes(t, h.v2TestHarness, deskRecInfo.RecordingID)

	recStopConflict := h.doJSON(t, http.MethodPost, "/v1/recordings/"+deskRecInfo.RecordingID+"/stop", nil)
	assertAPIErrorCode(t, recStopConflict, http.StatusConflict, "resource_leased")

	recStopOK := h.doJSONWithHeaders(t, http.MethodPost, "/v1/recordings/"+deskRecInfo.RecordingID+"/stop", nil, map[string]string{
		lease.HeaderName: deskLease.LeaseID,
	})
	if recStopOK.Code != http.StatusOK {
		t.Fatalf("holder stop recording = %d, want 200 (body=%s)", recStopOK.Code, recStopOK.Body.String())
	}

	// Renew & Release desktop lease; stale ID fails closed with 409 lease_expired.
	recRenew := h.doJSON(t, http.MethodPost, "/v1/leases/"+deskLease.LeaseID+"/renew", protocol.LeaseRenewRequest{TTLSec: 240})
	if recRenew.Code != http.StatusOK {
		t.Fatalf("renew lease = %d, want 200 (body=%s)", recRenew.Code, recRenew.Body.String())
	}
	var renewed protocol.LeaseInfo
	if err := json.Unmarshal(recRenew.Body.Bytes(), &renewed); err != nil || renewed.TTLSec != 240 || renewed.LeaseID != deskLease.LeaseID {
		t.Fatalf("unexpected renewed lease: err=%v lease=%+v", err, renewed)
	}
	assertAPIErrorCode(t, h.doJSON(t, http.MethodPost, "/v1/leases/ls_missing/renew", nil), http.StatusNotFound, "not_found")

	recDel := h.doJSON(t, http.MethodDelete, "/v1/leases/"+deskLease.LeaseID, nil)
	if recDel.Code != http.StatusOK {
		t.Fatalf("DELETE /v1/leases = %d, want 200 (body=%s)", recDel.Code, recDel.Body.String())
	}
	assertAPIErrorCode(t, h.doJSON(t, http.MethodDelete, "/v1/leases/"+deskLease.LeaseID, nil), http.StatusNotFound, "not_found")

	// Verify lease_release audit record decodes with exact target & owner and never leaks raw lease_id.
	assertLeaseReleaseAudited := func(expectedTarget, expectedOwner, leakedID string) {
		t.Helper()
		auditRaw, readErr := os.ReadFile(h.audit.Path())
		if readErr != nil {
			t.Fatalf("read audit.jsonl after lease_release: %v", readErr)
		}
		if strings.Contains(string(auditRaw), leakedID) {
			t.Fatalf("audit.jsonl leaked raw lease_id %q:\n%s", leakedID, string(auditRaw))
		}
		found := false
		for _, line := range strings.Split(strings.TrimSpace(string(auditRaw)), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			var entry security.AuditEntry
			if uerr := json.Unmarshal([]byte(line), &entry); uerr != nil {
				t.Fatalf("unmarshal audit line %q: %v", line, uerr)
			}
			if entry.Action == "lease_release" && entry.Target == expectedTarget && entry.Command == "owner="+expectedOwner && entry.Outcome == "succeeded" {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing lease_release audit record for target=%q owner=%q in:\n%s", expectedTarget, expectedOwner, string(auditRaw))
		}
	}
	assertLeaseReleaseAudited("desktop", "desktop-agent", deskLease.LeaseID)

	recStale := h.doJSONWithHeaders(t, http.MethodPost, "/v1/desktop/control", protocol.DesktopControlRequest{Action: "click", X: &x, Y: &y}, map[string]string{
		lease.HeaderName: deskLease.LeaseID,
	})
	assertAPIErrorCode(t, recStale, http.StatusConflict, "lease_expired")

	// 3. Simulator auto-allocation, force=true empty target rejection, "booted" protection & auto-targeting, boot failure rollback.
	recSimBadForce := h.doJSON(t, http.MethodPost, "/v1/leases", protocol.LeaseAcquireRequest{
		Resource: "simulator",
		Force:    true,
	})
	assertAPIErrorCode(t, recSimBadForce, http.StatusBadRequest, "invalid_request")

	// First auto-allocate picks Booted SIM-1.
	recSim1 := h.doJSON(t, http.MethodPost, "/v1/leases", protocol.LeaseAcquireRequest{
		Resource: "simulator",
		Owner:    "sim-agent-1",
	})
	if recSim1.Code != http.StatusOK {
		t.Fatalf("auto-alloc sim1 = %d, want 200 (body=%s)", recSim1.Code, recSim1.Body.String())
	}
	var simLease1 protocol.LeaseInfo
	if err := json.Unmarshal(recSim1.Body.Bytes(), &simLease1); err != nil {
		t.Fatalf("decode simLease1: %v", err)
	}
	if simLease1.Target != "SIM-11111111-1111-1111-1111-111111111111" {
		t.Fatalf("simLease1.Target = %q, want SIM-1", simLease1.Target)
	}

	// Unleased "booted" mutating calls fail with 409 resource_leased; read-only passes.
	assertAPIErrorCode(t, h.doJSON(t, http.MethodPost, "/v1/simulators/booted/ui", protocol.SimUIRequest{Action: "describe_ui"}), http.StatusConflict, "resource_leased")
	assertAPIErrorCode(t, h.doJSON(t, http.MethodPost, "/v1/simulators/booted/launch", protocol.SimLaunchRequest{BundleID: "com.example.App"}), http.StatusConflict, "resource_leased")
	if rec := h.doJSON(t, http.MethodGet, "/v1/simulators/booted/screenshot", nil); rec.Code != http.StatusOK {
		t.Fatalf("read-only GET /simulators/booted/screenshot = %d, want 200", rec.Code)
	}

	// Passing simLease1 on "booted" auto-targets SIM-1!
	recBootedAuto := h.doJSONWithHeaders(t, http.MethodPost, "/v1/simulators/booted/ui", protocol.SimUIRequest{Action: "describe_ui"}, map[string]string{
		lease.HeaderName: simLease1.LeaseID,
	})
	if recBootedAuto.Code != http.StatusOK {
		t.Fatalf("holder /simulators/booted/ui = %d, want 200 (body=%s)", recBootedAuto.Code, recBootedAuto.Body.String())
	}
	if len(h.simUI.calls) == 0 || h.simUI.calls[len(h.simUI.calls)-1].udid != simLease1.Target {
		t.Fatalf("expected booted auto-target to call %q, got calls=%+v", simLease1.Target, h.simUI.calls)
	}
	// Passing wrong/non-sim lease on "booted" fails closed with 409 lease_expired.
	assertAPIErrorCode(t, h.doJSONWithHeaders(t, http.MethodPost, "/v1/simulators/booted/ui", protocol.SimUIRequest{Action: "describe_ui"}, map[string]string{
		lease.HeaderName: "ls_wrong",
	}), http.StatusConflict, "lease_expired")

	// Boot failure during auto-allocation rolls back the reserved lease!
	h.v3Sim.mu.Lock()
	h.v3Sim.bootErr = errors.New("core simulator failed to boot")
	h.v3Sim.mu.Unlock()
	recBootFail := h.doJSON(t, http.MethodPost, "/v1/leases", protocol.LeaseAcquireRequest{
		Resource: "simulator",
		Owner:    "sim-agent-2",
	})
	assertAPIErrorCode(t, recBootFail, http.StatusInternalServerError, "simulator_error")
	if gotCount := h.leases.ActiveCount(); gotCount != 1 {
		t.Fatalf("expected failed boot lease rollback leaving ActiveCount=1, got %d", gotCount)
	}

	// Clear bootErr: 2nd auto-allocate succeeds, boots SIM-2, and 3rd returns 409 with active + hint.
	h.v3Sim.mu.Lock()
	h.v3Sim.bootErr = nil
	h.v3Sim.mu.Unlock()
	recSim2 := h.doJSON(t, http.MethodPost, "/v1/leases", protocol.LeaseAcquireRequest{
		Resource: "simulator",
		Owner:    "sim-agent-2",
	})
	if recSim2.Code != http.StatusOK {
		t.Fatalf("auto-alloc sim2 = %d, want 200 (body=%s)", recSim2.Code, recSim2.Body.String())
	}
	var simLease2 protocol.LeaseInfo
	if err := json.Unmarshal(recSim2.Body.Bytes(), &simLease2); err != nil || simLease2.Target != "SIM-22222222-2222-2222-2222-222222222222" {
		t.Fatalf("expected SIM-2, got err=%v lease=%+v", err, simLease2)
	}
	if simLease2.Simulator == nil || simLease2.Simulator.State != "Booted" {
		t.Fatalf("expected post-boot Simulator.State=Booted, got %+v", simLease2.Simulator)
	}

	recPoolExhausted := h.doJSON(t, http.MethodPost, "/v1/leases", protocol.LeaseAcquireRequest{
		Resource: "simulator",
		Owner:    "sim-agent-3",
	})
	poolErr := assertAPIErrorCode(t, recPoolExhausted, http.StatusConflict, "resource_leased")
	if poolErr.Details["hint"] == nil || !strings.Contains(fmt.Sprint(poolErr.Details["hint"]), "simctl") {
		t.Fatalf("expected simctl create hint on pool exhaustion, got %+v", poolErr.Details)
	}
	if poolErr.Details["active"] == nil {
		t.Fatalf("expected active simulator leases list in details, got %+v", poolErr.Details)
	}

	// 4. Physical device lease by CoreDevice identifier enforces both identifier and hardware UDID.
	recDevLease := h.doJSON(t, http.MethodPost, "/v1/leases", protocol.LeaseAcquireRequest{
		Resource: "device",
		Target:   "DEV-1",
		Owner:    "device-agent",
	})
	if recDevLease.Code != http.StatusOK {
		t.Fatalf("acquire device DEV-1 = %d, want 200 (body=%s)", recDevLease.Code, recDevLease.Body.String())
	}
	var devLease protocol.LeaseInfo
	if err := json.Unmarshal(recDevLease.Body.Bytes(), &devLease); err != nil || devLease.Target != "00008130-00112233" {
		t.Fatalf("expected canonical hardware UDID target, got err=%v lease=%+v", err, devLease)
	}

	// Unleased call via hardware UDID and CoreDevice identifier both return 409 resource_leased.
	assertAPIErrorCode(t, h.doJSON(t, http.MethodPost, "/v1/devices/00008130-00112233/launch", protocol.DeviceLaunchRequest{BundleID: "com.example.App"}), http.StatusConflict, "resource_leased")
	assertAPIErrorCode(t, h.doJSON(t, http.MethodPost, "/v1/devices/DEV-1/terminate", protocol.DeviceTerminateRequest{PID: 9001}), http.StatusConflict, "resource_leased")

	// Holder call via hardware UDID succeeds on both screenshot and launch.
	recDevShot := h.doJSONWithHeaders(t, http.MethodGet, "/v1/devices/00008130-00112233/screenshot", nil, map[string]string{
		lease.HeaderName: devLease.LeaseID,
	})
	if recDevShot.Code != http.StatusOK {
		t.Fatalf("holder device screenshot = %d, want 200 (body=%s)", recDevShot.Code, recDevShot.Body.String())
	}
	recDevLaunch := h.doJSONWithHeaders(t, http.MethodPost, "/v1/devices/00008130-00112233/launch", protocol.DeviceLaunchRequest{BundleID: "com.example.App"}, map[string]string{
		lease.HeaderName: devLease.LeaseID,
	})
	if recDevLaunch.Code != http.StatusOK {
		t.Fatalf("holder device launch = %d, want 200 (body=%s)", recDevLaunch.Code, recDevLaunch.Body.String())
	}

	// 5. Simulator record/start via "booted" + leaseID binds simulator:<target> to recording stop.
	recSimRec := h.doJSONWithHeaders(t, http.MethodPost, "/v1/simulators/booted/record/start", protocol.RecordingStartRequest{}, map[string]string{
		lease.HeaderName: simLease1.LeaseID,
	})
	if recSimRec.Code != http.StatusOK {
		t.Fatalf("sim booted record/start = %d, want 200 (body=%s)", recSimRec.Code, recSimRec.Body.String())
	}
	var simRecInfo protocol.RecordingInfo
	if err := json.Unmarshal(recSimRec.Body.Bytes(), &simRecInfo); err != nil || simRecInfo.Target != simLease1.Target {
		t.Fatalf("expected simulator recording bound to %q, got err=%v info=%+v", simLease1.Target, err, simRecInfo)
	}
	waitForRecordingBytes(t, h.v2TestHarness, simRecInfo.RecordingID)
	assertAPIErrorCode(t, h.doJSON(t, http.MethodPost, "/v1/recordings/"+simRecInfo.RecordingID+"/stop", nil), http.StatusConflict, "resource_leased")
	if recSimStopOK := h.doJSONWithHeaders(t, http.MethodPost, "/v1/recordings/"+simRecInfo.RecordingID+"/stop", nil, map[string]string{
		lease.HeaderName: simLease1.LeaseID,
	}); recSimStopOK.Code != http.StatusOK {
		t.Fatalf("holder sim recording stop = %d, want 200 (body=%s)", recSimStopOK.Code, recSimStopOK.Body.String())
	}

	// Releasing a targeted simulator lease records resource:target + owner in audit.jsonl without leaking lease_id.
	if recSimDel := h.doJSON(t, http.MethodDelete, "/v1/leases/"+simLease1.LeaseID, nil); recSimDel.Code != http.StatusOK {
		t.Fatalf("DELETE simulator lease = %d, want 200 (body=%s)", recSimDel.Code, recSimDel.Body.String())
	}
	assertLeaseReleaseAudited("simulator:"+simLease1.Target, "sim-agent-1", simLease1.LeaseID)

	// 6. Explicit simulator acquire with boot=true rolls back lease if Boot fails.
	_ = h.leases.Release(simLease2.LeaseID)
	bootTrue := true
	h.v3Sim.mu.Lock()
	h.v3Sim.bootErr = errors.New("explicit boot failed")
	h.v3Sim.mu.Unlock()
	recExpBootFail := h.doJSON(t, http.MethodPost, "/v1/leases", protocol.LeaseAcquireRequest{
		Resource: "simulator",
		Target:   simLease2.Target,
		Boot:     &bootTrue,
	})
	assertAPIErrorCode(t, recExpBootFail, http.StatusInternalServerError, "simulator_error")
	if err := h.leases.CheckAndTouch("simulator", simLease2.Target, ""); err != nil {
		t.Fatalf("expected rolled back explicit simulator lease to allow idle access, got %v", err)
	}
	h.v3Sim.mu.Lock()
	h.v3Sim.bootErr = nil
	h.v3Sim.mu.Unlock()
}

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestV3DaemonUpgradeSafeSwapPipeline(t *testing.T) {
	// 1. allow_self_update=false -> 403 forbidden.
	disabled := false
	hForbidden := newV3TestHarness(t, func(c *config.DaemonConfig) {
		c.AllowSelfUpdate = &disabled
	}, nil)
	payload := append([]byte{0xcf, 0xfa, 0xed, 0xfe}, []byte("NEW-MACHO-BINARY")...)
	sumHex := sha256HexBytes(payload)
	recForb := hForbidden.doReq(t, http.MethodPost, "/v1/daemon/upgrade?sha256="+sumHex, testToken, bytes.NewReader(payload), "application/octet-stream")
	assertAPIErrorCode(t, recForb, http.StatusForbidden, "forbidden")

	// 2. Full pipeline error paths and success swap with hooks.
	targetDir := t.TempDir()
	targetExe := filepath.Join(targetDir, "mac-agentd")
	oldBytes := []byte("OLD-DAEMON-BINARY-BYTES")
	if err := os.WriteFile(targetExe, oldBytes, 0o755); err != nil {
		t.Fatalf("write initial targetExe: %v", err)
	}

	var mu sync.Mutex
	var hookOrder []string
	var codesignCalls []string
	codesignErr := error(nil)
	verifyVer := "0.3.1"
	verifyOS := "darwin"
	verifyArch := "arm64"
	verifyErr := error(nil)
	var verifyBlockCh chan struct{}
	var verifyStartedCh chan struct{}

	h := newV3TestHarness(t, func(c *config.DaemonConfig) {
		c.CodesignIdentity = "Apple Development: Default"
	}, func(_ *V2Deps, u *Upgrader) {
		u.TargetGOOS = "darwin"
		u.TargetGOARCH = "arm64"
		u.ResolveExe = func() (string, error) { return targetExe, nil }
		u.CodesignBinary = func(_ context.Context, identity, path string) error {
			mu.Lock()
			hookOrder = append(hookOrder, "codesign")
			codesignCalls = append(codesignCalls, identity+":"+filepath.Base(path))
			err := codesignErr
			mu.Unlock()
			return err
		}
		u.VerifyBinary = func(ctx context.Context, _ string) (string, string, string, error) {
			mu.Lock()
			hookOrder = append(hookOrder, "verify")
			startedCh := verifyStartedCh
			blockCh := verifyBlockCh
			v, osName, archName, err := verifyVer, verifyOS, verifyArch, verifyErr
			mu.Unlock()
			if startedCh != nil {
				close(startedCh)
			}
			if blockCh != nil {
				select {
				case <-blockCh:
				case <-ctx.Done():
					return "", "", "", ctx.Err()
				}
			}
			return v, osName, archName, err
		}
	})

	// 2a. Query parameter validation & empty body.
	assertAPIErrorCode(t, h.doReq(t, http.MethodPost, "/v1/daemon/upgrade", testToken, bytes.NewReader(payload), "application/octet-stream"), http.StatusBadRequest, "invalid_request")
	assertAPIErrorCode(t, h.doReq(t, http.MethodPost, "/v1/daemon/upgrade?sha256="+sumHex+"&sign_identity=-badflag", testToken, bytes.NewReader(payload), "application/octet-stream"), http.StatusBadRequest, "invalid_request")
	assertAPIErrorCode(t, h.doReq(t, http.MethodPost, "/v1/daemon/upgrade?sha256="+sumHex, testToken, bytes.NewReader(nil), "application/octet-stream"), http.StatusBadRequest, "invalid_request")

	// 2b. Busy check (409 daemon_busy with structured counts) when force=false.
	recLease := h.doJSON(t, http.MethodPost, "/v1/leases", protocol.LeaseAcquireRequest{Resource: "desktop", Owner: "busy-agent"})
	if recLease.Code != http.StatusOK {
		t.Fatalf("acquire busy lease = %d", recLease.Code)
	}
	var busyLease protocol.LeaseInfo
	_ = json.Unmarshal(recLease.Body.Bytes(), &busyLease)

	recBusy := h.doReq(t, http.MethodPost, "/v1/daemon/upgrade?sha256="+sumHex, testToken, bytes.NewReader(payload), "application/octet-stream")
	busyErr := assertAPIErrorCode(t, recBusy, http.StatusConflict, "daemon_busy")
	if fmt.Sprint(busyErr.Details["active_leases"]) != "1" {
		t.Fatalf("expected active_leases=1 in daemon_busy details, got %+v", busyErr.Details)
	}
	_ = h.leases.Release(busyLease.LeaseID)

	// 2c. Checksum mismatch -> 400 checksum_mismatch.
	wrongSum := strings.Repeat("a", 64)
	assertAPIErrorCode(t, h.doReq(t, http.MethodPost, "/v1/daemon/upgrade?sha256="+wrongSum, testToken, bytes.NewReader(payload), "application/octet-stream"), http.StatusBadRequest, "checksum_mismatch")

	// 2d. Non-Mach-O payload -> 400 invalid_binary BEFORE codesign runs.
	badMagicPayload := []byte("NOT-A-MACHO-ELF-OR-TEXT-PAYLOAD")
	badMagicSum := sha256HexBytes(badMagicPayload)
	assertAPIErrorCode(t, h.doReq(t, http.MethodPost, "/v1/daemon/upgrade?sha256="+badMagicSum, testToken, bytes.NewReader(badMagicPayload), "application/octet-stream"), http.StatusBadRequest, "invalid_binary")
	mu.Lock()
	if len(codesignCalls) != 0 {
		t.Fatalf("codesign must not run before Mach-O check; got calls=%v", codesignCalls)
	}
	mu.Unlock()

	// 2e. Codesign failure -> 500 codesign_failed (verify never runs).
	mu.Lock()
	codesignErr = errors.New("errSecInternalComponent")
	hookOrder = nil
	mu.Unlock()
	assertAPIErrorCode(t, h.doReq(t, http.MethodPost, "/v1/daemon/upgrade?sha256="+sumHex, testToken, bytes.NewReader(payload), "application/octet-stream"), http.StatusInternalServerError, "codesign_failed")
	mu.Lock()
	if len(hookOrder) != 1 || hookOrder[0] != "codesign" {
		t.Fatalf("expected only codesign hook on codesign failure, got %v", hookOrder)
	}
	codesignErr = nil
	mu.Unlock()

	// 2f. Wrong arch (darwin/amd64 on darwin/arm64) -> 400 invalid_binary, AND codesign ran BEFORE verify!
	mu.Lock()
	verifyArch = "amd64"
	hookOrder = nil
	mu.Unlock()
	assertAPIErrorCode(t, h.doReq(t, http.MethodPost, "/v1/daemon/upgrade?sha256="+sumHex, testToken, bytes.NewReader(payload), "application/octet-stream"), http.StatusBadRequest, "invalid_binary")
	mu.Lock()
	if len(hookOrder) != 2 || hookOrder[0] != "codesign" || hookOrder[1] != "verify" {
		t.Fatalf("expected [codesign verify] hook order, got %v", hookOrder)
	}
	verifyArch = "arm64"
	mu.Unlock()

	// Verify live binary is completely untouched after all rejected upgrades.
	gotOld, err := os.ReadFile(targetExe)
	if err != nil || !bytes.Equal(gotOld, oldBytes) {
		t.Fatalf("targetExe modified on failed upgrades: err=%v bytes=%q", err, gotOld)
	}

	// 2g. Concurrent upload while staging -> 409 upgrade_in_progress, then 1st completes swap + latches 503.
	recHealthBefore := h.doJSON(t, http.MethodGet, "/v1/health", nil)
	var healthBefore protocol.HealthResponse
	_ = json.Unmarshal(recHealthBefore.Body.Bytes(), &healthBefore)

	mu.Lock()
	verifyStartedCh = make(chan struct{})
	verifyBlockCh = make(chan struct{})
	hookOrder = nil
	mu.Unlock()

	firstDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		firstDone <- h.doReq(t, http.MethodPost, "/v1/daemon/upgrade?sha256="+sumHex+"&sign_identity=Apple+Development:+Custom", testToken, bytes.NewReader(payload), "application/octet-stream")
	}()

	<-verifyStartedCh
	recConcurrent := h.doReq(t, http.MethodPost, "/v1/daemon/upgrade?sha256="+sumHex, testToken, bytes.NewReader(payload), "application/octet-stream")
	assertAPIErrorCode(t, recConcurrent, http.StatusConflict, "upgrade_in_progress")

	close(verifyBlockCh)
	recSuccess := <-firstDone
	if recSuccess.Code != http.StatusOK {
		t.Fatalf("upgrade success status = %d, want 200 (body=%s)", recSuccess.Code, recSuccess.Body.String())
	}
	if conn := recSuccess.Header().Get("Connection"); !strings.EqualFold(conn, "close") {
		t.Fatalf("upgrade Connection header = %q, want close", conn)
	}

	var upResp protocol.DaemonUpgradeResponse
	if err := json.Unmarshal(recSuccess.Body.Bytes(), &upResp); err != nil {
		t.Fatalf("decode DaemonUpgradeResponse: %v", err)
	}
	if !upResp.OK || upResp.OldVersion != "0.3.0" || upResp.NewVersion != "0.3.1" || upResp.OldInstanceID != healthBefore.InstanceID || upResp.SHA256 != sumHex || upResp.BinaryPath != targetExe || !upResp.Restarting {
		t.Fatalf("unexpected DaemonUpgradeResponse: %+v", upResp)
	}

	// Verify .prev backup and atomic swap on disk.
	gotPrev, err := os.ReadFile(targetExe + ".prev")
	if err != nil || !bytes.Equal(gotPrev, oldBytes) {
		t.Fatalf(".prev backup mismatch: err=%v bytes=%q", err, gotPrev)
	}
	gotNew, err := os.ReadFile(targetExe)
	if err != nil || !bytes.Equal(gotNew, payload) {
		t.Fatalf("swapped targetExe mismatch: err=%v bytes=%q", err, gotNew)
	}

	// Verify restartCh was signaled.
	select {
	case req := <-h.restartCh:
		if req.TargetExe != targetExe {
			t.Fatalf("restartCh TargetExe = %q, want %q", req.TargetExe, targetExe)
		}
	case <-time.After(time.Second):
		t.Fatalf("expected restartCh signal after committed upgrade")
	}

	// Verify audit log recorded daemon_upgrade.
	auditBytes, err := os.ReadFile(h.audit.Path())
	if err != nil || !strings.Contains(string(auditBytes), `"action":"daemon_upgrade"`) {
		t.Fatalf("expected daemon_upgrade in audit.jsonl, err=%v content=%s", err, string(auditBytes))
	}

	// Verify custom sign_identity overrode default.
	mu.Lock()
	lastCS := codesignCalls[len(codesignCalls)-1]
	mu.Unlock()
	if !strings.HasPrefix(lastCS, "Apple Development: Custom:") {
		t.Fatalf("expected custom sign_identity override, got %q", lastCS)
	}

	// Verify restart latch guard: mutating routes immediately return 503 daemon_restarting, while /v1/health stays 200.
	assertAPIErrorCode(t, h.doJSON(t, http.MethodPost, "/v1/jobs", protocol.JobStartRequest{WorkspaceID: "ws-post", Command: "echo hi"}), http.StatusServiceUnavailable, "daemon_restarting")
	assertAPIErrorCode(t, h.doJSON(t, http.MethodPost, "/v1/leases", protocol.LeaseAcquireRequest{Resource: "desktop"}), http.StatusServiceUnavailable, "daemon_restarting")
	assertAPIErrorCode(t, h.doJSON(t, http.MethodDelete, "/v1/leases/ls_1234", nil), http.StatusServiceUnavailable, "daemon_restarting")
	assertAPIErrorCode(t, h.doReq(t, http.MethodPost, "/v1/daemon/upgrade?sha256="+sumHex, testToken, bytes.NewReader(payload), "application/octet-stream"), http.StatusServiceUnavailable, "daemon_restarting")
	if recHealthAfter := h.doJSON(t, http.MethodGet, "/v1/health", nil); recHealthAfter.Code != http.StatusOK {
		t.Fatalf("GET /v1/health while restarting = %d, want 200", recHealthAfter.Code)
	}

	// Verify rollback retry helper semantics.
	var execTargets []string
	var renamedFrom, renamedTo string
	rbErr := execOrRollbackWith(
		targetExe,
		[]string{"mac-agentd", "serve"},
		[]string{"A=1"},
		func(exe string, _ []string, _ []string) error {
			execTargets = append(execTargets, exe)
			if len(execTargets) == 1 {
				return errors.New("bad cpu type in executable")
			}
			return nil
		},
		func(oldPath, newPath string) error {
			renamedFrom = oldPath
			renamedTo = newPath
			return nil
		},
	)
	if rbErr != nil {
		t.Fatalf("execOrRollbackWith failed: %v", rbErr)
	}
	if renamedFrom != targetExe+".prev" || renamedTo != targetExe || len(execTargets) != 2 {
		t.Fatalf("unexpected rollback calls: from=%q to=%q execs=%v", renamedFrom, renamedTo, execTargets)
	}
	rbFailErr := execOrRollbackWith(
		targetExe,
		[]string{"mac-agentd", "serve"},
		nil,
		func(string, []string, []string) error { return errors.New("exec boom") },
		func(string, string) error { return errors.New("rename denied") },
	)
	if rbFailErr == nil || !strings.Contains(rbFailErr.Error(), "exec boom") || !strings.Contains(rbFailErr.Error(), "rename denied") {
		t.Fatalf("expected execOrRollbackWith to include both exec and rename errors, got: %v", rbFailErr)
	}

	// 3. Verify force=true bypasses daemon_busy, plus parseVersionBanner & defaultCheckMachO helpers.
	forceDir := t.TempDir()
	forceExe := filepath.Join(forceDir, "mac-agentd")
	if err := os.WriteFile(forceExe, []byte("OLD"), 0o755); err != nil {
		t.Fatalf("write forceExe: %v", err)
	}
	hForce := newV3TestHarness(t, nil, func(_ *V2Deps, u *Upgrader) {
		u.TargetGOOS = "darwin"
		u.TargetGOARCH = "amd64"
		u.ResolveExe = func() (string, error) { return forceExe, nil }
		u.VerifyBinary = func(_ context.Context, _ string) (string, string, string, error) {
			return "0.3.2", "darwin", "amd64", nil
		}
	})
	if rec := hForce.doJSON(t, http.MethodPost, "/v1/leases", protocol.LeaseAcquireRequest{Resource: "desktop", Owner: "busy"}); rec.Code != http.StatusOK {
		t.Fatalf("acquire busy lease for force test = %d", rec.Code)
	}
	fatMachO := append([]byte{0xca, 0xfe, 0xba, 0xbe}, []byte("FAT-MACHO")...)
	fatSum := sha256HexBytes(fatMachO)
	recForceOK := hForce.doReq(t, http.MethodPost, "/v1/daemon/upgrade?sha256="+fatSum+"&force=true", testToken, bytes.NewReader(fatMachO), "application/octet-stream")
	if recForceOK.Code != http.StatusOK {
		t.Fatalf("force=true upgrade = %d, want 200 (body=%s)", recForceOK.Code, recForceOK.Body.String())
	}

	ver, goos, goarch, err := parseVersionBanner("mac-agentd 0.3.0 (darwin/arm64)\n")
	if err != nil || ver != "0.3.0" || goos != "darwin" || goarch != "arm64" {
		t.Fatalf("parseVersionBanner valid = (%q, %q, %q, %v)", ver, goos, goarch, err)
	}
	if _, _, _, err := parseVersionBanner("bad-banner\n"); err == nil {
		t.Fatalf("expected parseVersionBanner to reject bad banner")
	}
	shortFile := filepath.Join(forceDir, "short.bin")
	_ = os.WriteFile(shortFile, []byte{0xcf, 0xfa}, 0o644)
	if err := defaultCheckMachO("darwin", shortFile); err == nil {
		t.Fatalf("expected defaultCheckMachO to reject <4 byte file")
	}
}

func TestV3UnleasedBootedSimulatorRecordingStop(t *testing.T) {
	h := newV3TestHarness(t, nil, nil)

	recStart := h.doJSON(t, http.MethodPost, "/v1/simulators/booted/record/start", protocol.RecordingStartRequest{MaxDurationSec: 30})
	if recStart.Code != http.StatusOK {
		t.Fatalf("unleased /simulators/booted/record/start = %d, want 200 (body=%s)", recStart.Code, recStart.Body.String())
	}
	var recInfo protocol.RecordingInfo
	if err := json.Unmarshal(recStart.Body.Bytes(), &recInfo); err != nil {
		t.Fatalf("decode RecordingInfo: %v", err)
	}
	if recInfo.Target != "booted" {
		t.Fatalf("recInfo.Target = %q, want booted", recInfo.Target)
	}

	waitForRecordingBytes(t, h.v2TestHarness, recInfo.RecordingID)

	recStop := h.doJSON(t, http.MethodPost, "/v1/recordings/"+recInfo.RecordingID+"/stop", nil)
	if recStop.Code != http.StatusOK {
		t.Fatalf("unleased POST /recordings/%s/stop = %d, want 200 (body=%s)", recInfo.RecordingID, recStop.Code, recStop.Body.String())
	}
	var stopped protocol.RecordingInfo
	if err := json.Unmarshal(recStop.Body.Bytes(), &stopped); err != nil || stopped.Status != protocol.RecordingStopped {
		t.Fatalf("unexpected stopped RecordingInfo: err=%v info=%+v", err, stopped)
	}
}
