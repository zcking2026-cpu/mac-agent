package client

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mac-agent/mac-agent/internal/config"
	"github.com/mac-agent/mac-agent/internal/daemon"
	"github.com/mac-agent/mac-agent/internal/jobs"
	"github.com/mac-agent/mac-agent/internal/protocol"
	"github.com/mac-agent/mac-agent/internal/security"
	"github.com/mac-agent/mac-agent/internal/simulator"
	"github.com/mac-agent/mac-agent/internal/syncer"
)

const testToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

type handlerRoundTripper struct {
	handler http.Handler
}

func (rt *handlerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	var bodyReader io.Reader
	if req.Body != nil {
		data, err := io.ReadAll(req.Body)
		_ = req.Body.Close()
		if err != nil {
			return nil, err
		}
		bodyReader = bytes.NewReader(data)
	}
	cloned := req.Clone(req.Context())
	if bodyReader != nil {
		cloned.Body = io.NopCloser(bodyReader)
	}
	rec := httptest.NewRecorder()
	rt.handler.ServeHTTP(rec, cloned)
	return rec.Result(), nil
}

type mockSysInfo struct {
	resp protocol.HostInfoResponse
}

func (m *mockSysInfo) Collect(_ context.Context) protocol.HostInfoResponse {
	return m.resp
}

type mockSimulator struct {
	devices       []protocol.SimulatorDevice
	bootCalls     []string
	shutdownCalls []string
	installCalls  []struct{ udid, appPath string }
	launchCalls   []struct {
		udid string
		req  protocol.SimLaunchRequest
	}
	terminateCalls  []struct{ udid, bundleID string }
	screenshotBytes []byte
	logsCalls       []struct {
		udid string
		req  simulator.SimLogsRequest
	}
	logsResp protocol.SimLogsResponse
	err      error
}

func (m *mockSimulator) List(_ context.Context) ([]protocol.SimulatorDevice, error) {
	if m.err != nil {
		return nil, m.err
	}
	return m.devices, nil
}

func (m *mockSimulator) Boot(_ context.Context, udid string) error {
	m.bootCalls = append(m.bootCalls, udid)
	return m.err
}

func (m *mockSimulator) Shutdown(_ context.Context, udid string) error {
	m.shutdownCalls = append(m.shutdownCalls, udid)
	return m.err
}

func (m *mockSimulator) Install(_ context.Context, udid, appPath string) error {
	m.installCalls = append(m.installCalls, struct{ udid, appPath string }{udid: udid, appPath: appPath})
	return m.err
}

func (m *mockSimulator) Launch(_ context.Context, udid string, req protocol.SimLaunchRequest) (protocol.SimLaunchResponse, error) {
	m.launchCalls = append(m.launchCalls, struct {
		udid string
		req  protocol.SimLaunchRequest
	}{udid: udid, req: req})
	if m.err != nil {
		return protocol.SimLaunchResponse{}, m.err
	}
	return protocol.SimLaunchResponse{UDID: udid, BundleID: req.BundleID, PID: 7777}, nil
}

func (m *mockSimulator) Terminate(_ context.Context, udid, bundleID string) error {
	m.terminateCalls = append(m.terminateCalls, struct{ udid, bundleID string }{udid: udid, bundleID: bundleID})
	return m.err
}

func (m *mockSimulator) Screenshot(_ context.Context, _ string) ([]byte, error) {
	if m.err != nil {
		return nil, m.err
	}
	return m.screenshotBytes, nil
}

func (m *mockSimulator) Logs(_ context.Context, udid string, req simulator.SimLogsRequest) (protocol.SimLogsResponse, error) {
	m.logsCalls = append(m.logsCalls, struct {
		udid string
		req  simulator.SimLogsRequest
	}{udid: udid, req: req})
	if m.err != nil {
		return protocol.SimLogsResponse{}, m.err
	}
	resp := m.logsResp
	resp.UDID = udid
	return resp, nil
}

type testHarness struct {
	daemonCfg config.DaemonConfig
	locks     *jobs.LockManager
	sim       *mockSimulator
	client    *Client
	allowed   string
}

func newTestHarness(t *testing.T) *testHarness {
	t.Helper()
	base := t.TempDir()
	wsRoot := filepath.Join(base, "mac-workspaces")
	stateDir := filepath.Join(base, "mac-state")
	allowedDir := filepath.Join(base, "win-allowed-out")
	for _, d := range []string{wsRoot, stateDir, allowedDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("MkdirAll(%q): %v", d, err)
		}
	}

	dcfg := config.DaemonConfig{
		ListenAddr:        "127.0.0.1:0",
		Token:             testToken,
		WorkspaceRoot:     wsRoot,
		StateDir:          stateDir,
		MaxArtifactBytes:  10 << 20,
		DefaultTimeoutSec: 30,
		MaxTimeoutSec:     60,
		JobRetentionCount: 20,
		JobRetentionDays:  7,
	}

	store := syncer.NewStore(wsRoot, stateDir)
	locks := jobs.NewLockManager()
	jobMgr := jobs.NewManager(wsRoot, stateDir, locks, nil, dcfg.DefaultTimeoutSec, dcfg.MaxTimeoutSec, dcfg.JobRetentionCount, dcfg.JobRetentionDays)
	sim := &mockSimulator{
		devices: []protocol.SimulatorDevice{
			{UDID: "11111111-2222-3333-4444-555555555555", Name: "iPhone 16", Runtime: "iOS 18.2", State: "Booted", IsAvailable: true},
		},
		screenshotBytes: []byte("\x89PNG\r\n\x1a\nfake-png-content"),
		logsResp: protocol.SimLogsResponse{
			Logs: "sim log line 1\n",
		},
	}
	sys := &mockSysInfo{
		resp: protocol.HostInfoResponse{
			Version:       daemon.Version,
			OS:            "darwin",
			Arch:          "arm64",
			Hostname:      "mac-mini.local",
			WorkspaceRoot: wsRoot,
			DiskFreeBytes: 100 << 30,
			Toolchains: protocol.ToolchainInfo{
				Xcode:  "Xcode 16.2",
				Swift:  "Swift 6.0",
				Simctl: true,
			},
			Sleep: protocol.SleepStatus{
				KeepAwakeActive: true,
				PmsetSummary:    "sleep=0",
			},
		},
	}

	handler := daemon.NewServer(dcfg, store, jobMgr, locks, sim, sys)
	hc := &http.Client{Transport: &handlerRoundTripper{handler: handler}}

	ccfg := config.ClientConfig{
		URL:               "http://mac-host.local:7820",
		Token:             testToken,
		AllowedOutputDirs: []string{allowedDir},
	}
	cli := NewWithHTTPClient(ccfg, hc)

	return &testHarness{
		daemonCfg: dcfg,
		locks:     locks,
		sim:       sim,
		client:    cli,
		allowed:   allowedDir,
	}
}

func TestClientSyncAndExecEndToEnd(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()

	health, err := h.client.Health(ctx)
	if err != nil {
		t.Fatalf("Health: %v", err)
	}
	if !health.OK {
		t.Fatalf("Health.OK = false")
	}

	info, err := h.client.Info(ctx)
	if err != nil {
		t.Fatalf("Info: %v", err)
	}
	if info.Hostname != "mac-mini.local" || !info.Toolchains.Simctl {
		t.Fatalf("unexpected HostInfoResponse: %+v", info)
	}

	// Prepare local Windows workspace.
	winWS := filepath.Join(t.TempDir(), "MyApp")
	if err := os.MkdirAll(filepath.Join(winWS, "scripts"), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(filepath.Join(winWS, ".gitignore"), []byte("ignored.txt\r\n"), 0o644); err != nil {
		t.Fatalf("write .gitignore: %v", err)
	}
	if err := os.WriteFile(filepath.Join(winWS, "ignored.txt"), []byte("secret"), 0o644); err != nil {
		t.Fatalf("write ignored.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(winWS, "main.txt"), []byte("hello-from-windows\n"), 0o644); err != nil {
		t.Fatalf("write main.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(winWS, "scripts", "run.sh"), []byte("#!/bin/sh\r\necho hi\r\n"), 0o644); err != nil {
		t.Fatalf("write run.sh: %v", err)
	}

	syncRes, err := h.client.SyncWorkspace(ctx, winWS, SyncOptions{})
	if err != nil {
		t.Fatalf("SyncWorkspace #1: %v", err)
	}
	if syncRes.Uploaded != 3 { // .gitignore, main.txt, scripts/run.sh
		t.Fatalf("Uploaded = %d, want 3 (res=%+v)", syncRes.Uploaded, syncRes)
	}

	wsID := syncRes.WorkspaceID
	if wsID != security.DeriveWorkspaceID(winWS) {
		t.Fatalf("WorkspaceID = %q, want %q", wsID, security.DeriveWorkspaceID(winWS))
	}
	if _, err := os.Stat(filepath.Join(h.daemonCfg.WorkspaceRoot, wsID, "ignored.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ignored.txt should not exist on Mac, err=%v", err)
	}

	// Execute a command inside the synced Mac workspace.
	cmdStr := "cat main.txt"
	if runtime.GOOS == "windows" {
		cmdStr = "type main.txt"
	}
	jobRes, err := h.client.StartJob(ctx, protocol.JobStartRequest{
		WorkspaceID: wsID,
		Command:     cmdStr,
		WaitMs:      5000,
	})
	if err != nil {
		t.Fatalf("StartJob: %v", err)
	}
	if jobRes.Status != protocol.JobSucceeded || !strings.Contains(jobRes.Output, "hello-from-windows") {
		t.Fatalf("unexpected job result: %+v", jobRes)
	}

	// Incremental re-sync uploads 0 files.
	resync, err := h.client.SyncWorkspace(ctx, winWS, SyncOptions{})
	if err != nil {
		t.Fatalf("SyncWorkspace #2: %v", err)
	}
	if resync.Uploaded != 0 || resync.Deleted != 0 || resync.Unchanged != 3 {
		t.Fatalf("expected 0 uploads, 0 deletes, 3 unchanged on re-sync; got %+v", resync)
	}

	// Verify 409 Conflict surfaces structured HTTPError with BlockingInfo.
	release, err := h.locks.TryAcquire(wsID, protocol.BlockingInfo{
		BlockingKind:  "job",
		BlockingJobID: "job-active-42",
		Command:       "xcodebuild",
		StartedAt:     time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("TryAcquire: %v", err)
	}
	defer release()

	_, err = h.client.StartJob(ctx, protocol.JobStartRequest{
		WorkspaceID: wsID,
		Command:     "echo blocked",
		WaitMs:      1000,
	})
	if err == nil {
		t.Fatalf("expected 409 conflict error")
	}
	var httpErr *HTTPError
	if !errors.As(err, &httpErr) {
		t.Fatalf("expected *HTTPError, got %T (%v)", err, err)
	}
	if httpErr.StatusCode != http.StatusConflict || httpErr.APIError.Code != "workspace_busy" {
		t.Fatalf("unexpected HTTPError: %+v", httpErr)
	}
	blocking, ok := httpErr.BlockingInfo()
	if !ok || blocking.BlockingJobID != "job-active-42" || blocking.Command != "xcodebuild" {
		t.Fatalf("unexpected BlockingInfo: ok=%v blocking=%+v", ok, blocking)
	}
}

func TestClientPullArtifactEnforcesWindowsBoundaryAndOverwrite(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()

	winWS := filepath.Join(t.TempDir(), "TauriApp")
	if err := os.MkdirAll(winWS, 0o755); err != nil {
		t.Fatalf("MkdirAll winWS: %v", err)
	}
	wsID := security.DeriveWorkspaceID(winWS)
	macWS := filepath.Join(h.daemonCfg.WorkspaceRoot, wsID)
	if err := os.MkdirAll(filepath.Join(macWS, "MyApp.app", "Contents"), 0o755); err != nil {
		t.Fatalf("MkdirAll macWS: %v", err)
	}

	dmgPayload := []byte("real-dmg-binary-bytes-1234567890")
	dmgSumBytes := sha256.Sum256(dmgPayload)
	wantDMGSHA := hex.EncodeToString(dmgSumBytes[:])
	if err := os.MkdirAll(filepath.Join(macWS, "dist"), 0o755); err != nil {
		t.Fatalf("MkdirAll dist: %v", err)
	}
	if err := os.WriteFile(filepath.Join(macWS, "dist", "app.dmg"), dmgPayload, 0o644); err != nil {
		t.Fatalf("write app.dmg: %v", err)
	}
	plistPayload := []byte("<plist>com.example.App</plist>")
	if err := os.WriteFile(filepath.Join(macWS, "MyApp.app", "Contents", "Info.plist"), plistPayload, 0o644); err != nil {
		t.Fatalf("write Info.plist: %v", err)
	}

	// 1. ListFiles finds *.dmg
	listed, err := h.client.ListFiles(ctx, wsID, "**/*.dmg")
	if err != nil {
		t.Fatalf("ListFiles: %v", err)
	}
	if len(listed) != 1 || listed[0].Path != "dist/app.dmg" {
		t.Fatalf("unexpected ListFiles: %+v", listed)
	}

	// 2. Pull into <workspace>/out/app.dmg succeeds and matches SHA-256.
	destInWS := filepath.Join(winWS, "out", "app.dmg")
	meta, err := h.client.PullArtifact(ctx, wsID, "dist/app.dmg", "auto", destInWS, winWS, false)
	if err != nil {
		t.Fatalf("PullArtifact into workspace: %v", err)
	}
	if meta.Archived || meta.SHA256 != wantDMGSHA || meta.Size != int64(len(dmgPayload)) || meta.LocalPath != destInWS {
		t.Fatalf("unexpected ArtifactMeta: %+v", meta)
	}
	gotBytes, err := os.ReadFile(destInWS)
	if err != nil || !bytes.Equal(gotBytes, dmgPayload) {
		t.Fatalf("downloaded file content mismatch: err=%v len=%d", err, len(gotBytes))
	}

	// 3. Pulling directory MyApp.app auto-zips and extracts cleanly.
	destZip := filepath.Join(h.allowed, "MyApp.app.zip")
	zipMeta, err := h.client.PullArtifact(ctx, wsID, "MyApp.app", "auto", destZip, winWS, false)
	if err != nil {
		t.Fatalf("PullArtifact dir into allowed output dir: %v", err)
	}
	if !zipMeta.Archived {
		t.Fatalf("expected Archived=true for directory pull")
	}
	zr, err := zip.OpenReader(destZip)
	if err != nil {
		t.Fatalf("zip.OpenReader(%q): %v", destZip, err)
	}
	_ = zr.Close()

	// 4. Pulling to a path outside <workspace> and AllowedOutputDirs fails without creating the file.
	outsideDir := t.TempDir()
	outsidePath := filepath.Join(outsideDir, "escaped.dmg")
	if _, err := h.client.PullArtifact(ctx, wsID, "dist/app.dmg", "auto", outsidePath, winWS, false); err == nil {
		t.Fatalf("expected outside path %q to be rejected", outsidePath)
	}
	if _, statErr := os.Stat(outsidePath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("outside path must not be created, statErr=%v", statErr)
	}

	relEscape := filepath.Join("..", "escaped-rel.dmg")
	if _, err := h.client.PullArtifact(ctx, wsID, "dist/app.dmg", "auto", relEscape, winWS, false); err == nil {
		t.Fatalf("expected traversal path %q to be rejected", relEscape)
	}

	// 5. Overwrite guard: existing file fails when overwrite==false, succeeds when overwrite==true.
	sentinel := []byte("original-do-not-clobber")
	if err := os.WriteFile(destInWS, sentinel, 0o644); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}
	if _, err := h.client.PullArtifact(ctx, wsID, "dist/app.dmg", "auto", destInWS, winWS, false); err == nil {
		t.Fatalf("expected PullArtifact to refuse overwrite when overwrite=false")
	}
	stillSentinel, err := os.ReadFile(destInWS)
	if err != nil || !bytes.Equal(stillSentinel, sentinel) {
		t.Fatalf("existing file was clobbered when overwrite=false")
	}

	metaOverwrite, err := h.client.PullArtifact(ctx, wsID, "dist/app.dmg", "auto", destInWS, winWS, true)
	if err != nil {
		t.Fatalf("PullArtifact with overwrite=true failed: %v", err)
	}
	if metaOverwrite.SHA256 != wantDMGSHA {
		t.Fatalf("overwrite SHA256 = %q, want %q", metaOverwrite.SHA256, wantDMGSHA)
	}
	replaced, err := os.ReadFile(destInWS)
	if err != nil || !bytes.Equal(replaced, dmgPayload) {
		t.Fatalf("overwritten content mismatch")
	}
}

func TestClientJobLifecycleAndSimulatorMethods(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()

	winWS := filepath.Join(t.TempDir(), "SimApp")
	if err := os.MkdirAll(winWS, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	wsID := security.DeriveWorkspaceID(winWS)
	macApp := filepath.Join(h.daemonCfg.WorkspaceRoot, wsID, "DerivedData", "MyApp.app")
	if err := os.MkdirAll(macApp, 0o755); err != nil {
		t.Fatalf("MkdirAll macApp: %v", err)
	}

	// Job cancel + logs check
	sleepCmd := "sleep 5"
	if runtime.GOOS == "windows" {
		sleepCmd = "ping -n 6 127.0.0.1 >nul"
	}
	started, err := h.client.StartJob(ctx, protocol.JobStartRequest{
		WorkspaceID: wsID,
		Command:     sleepCmd,
		WaitMs:      20,
	})
	if err != nil {
		t.Fatalf("StartJob sleep: %v", err)
	}
	if started.Status != protocol.JobRunning {
		t.Fatalf("expected running job, got %s", started.Status)
	}
	gotJob, err := h.client.GetJob(ctx, started.JobID)
	if err != nil || gotJob.JobID != started.JobID {
		t.Fatalf("GetJob: err=%v job=%+v", err, gotJob)
	}
	logs, err := h.client.GetJobLogs(ctx, started.JobID, 0, 4096, 10, 0)
	if err != nil || logs.JobID != started.JobID {
		t.Fatalf("GetJobLogs: err=%v logs=%+v", err, logs)
	}
	cancelled, err := h.client.CancelJob(ctx, started.JobID)
	if err != nil || cancelled.Status != protocol.JobCancelled {
		t.Fatalf("CancelJob: err=%v job=%+v", err, cancelled)
	}

	// Simulator methods
	devs, err := h.client.SimList(ctx)
	if err != nil || len(devs) != 1 {
		t.Fatalf("SimList: err=%v devs=%+v", err, devs)
	}
	udid := devs[0].UDID
	if err := h.client.SimBoot(ctx, udid); err != nil {
		t.Fatalf("SimBoot: %v", err)
	}
	if err := h.client.SimInstall(ctx, udid, wsID, "DerivedData/MyApp.app"); err != nil {
		t.Fatalf("SimInstall: %v", err)
	}
	launchResp, err := h.client.SimLaunch(ctx, udid, protocol.SimLaunchRequest{BundleID: "com.example.App"})
	if err != nil || launchResp.PID != 7777 {
		t.Fatalf("SimLaunch: err=%v resp=%+v", err, launchResp)
	}
	if err := h.client.SimTerminate(ctx, udid, "com.example.App"); err != nil {
		t.Fatalf("SimTerminate: %v", err)
	}
	simLogs, err := h.client.SimLogs(ctx, udid, "5m", "com.example.App", "App")
	if err != nil || !strings.Contains(simLogs.Logs, "sim log line 1") {
		t.Fatalf("SimLogs: err=%v logs=%+v", err, simLogs)
	}
	if err := h.client.SimShutdown(ctx, udid); err != nil {
		t.Fatalf("SimShutdown: %v", err)
	}

	shotSave := filepath.Join(winWS, "shots", "screen.png")
	pngBytes, savedPath, err := h.client.SimScreenshot(ctx, udid, shotSave, winWS, false)
	if err != nil {
		t.Fatalf("SimScreenshot: %v", err)
	}
	if !bytes.Equal(pngBytes, h.sim.screenshotBytes) || savedPath != shotSave {
		t.Fatalf("SimScreenshot mismatch: len=%d saved=%q", len(pngBytes), savedPath)
	}
	if _, _, err := h.client.SimScreenshot(ctx, udid, shotSave, winWS, false); err == nil {
		t.Fatalf("expected SimScreenshot overwrite=false to fail on existing file")
	}

	// Verify client.New configures TLS fingerprint pinning when fingerprint is supplied.
	pinned := New(config.ClientConfig{
		URL:            "https://127.0.0.1:7820",
		Token:          testToken,
		TLSFingerprint: strings.Repeat("aa", 32),
	})
	tr, ok := pinned.httpClient.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil || tr.TLSClientConfig.VerifyPeerCertificate == nil {
		t.Fatalf("expected client.New to configure TLS fingerprint pinning transport")
	}
}

func TestClientRejectsRelativeWorkspacePath(t *testing.T) {
	h := newTestHarness(t)
	ctx := context.Background()

	winWS := filepath.Join(t.TempDir(), "AbsApp")
	if err := os.MkdirAll(winWS, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	wsID := security.DeriveWorkspaceID(winWS)

	for _, relWS := range []string{".", "rel/dir", "subdir"} {
		if _, err := h.client.SyncWorkspace(ctx, relWS, SyncOptions{}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "absolute") {
			t.Fatalf("SyncWorkspace(%q) err = %v, want absolute-path error", relWS, err)
		}
		if _, err := h.client.SyncWorkspace(ctx, relWS, SyncOptions{WorkspaceID: wsID}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "absolute") {
			t.Fatalf("SyncWorkspace(%q, explicit workspace_id) err = %v, want absolute-path error", relWS, err)
		}
		dest := filepath.Join(winWS, "out.dmg")
		if _, err := h.client.PullArtifact(ctx, wsID, "out.dmg", "auto", dest, relWS, false); err == nil || !strings.Contains(strings.ToLower(err.Error()), "absolute") {
			t.Fatalf("PullArtifact(..., workspacePath=%q) err = %v, want absolute-path error", relWS, err)
		}
		shotDest := filepath.Join(winWS, "shot.png")
		if _, _, err := h.client.SimScreenshot(ctx, "booted", shotDest, relWS, false); err == nil || !strings.Contains(strings.ToLower(err.Error()), "absolute") {
			t.Fatalf("SimScreenshot(..., workspacePath=%q) err = %v, want absolute-path error", relWS, err)
		}
	}
}

func TestClientNoAuthOmitsAuthorizationHeader(t *testing.T) {
	var seenAuth string
	base := t.TempDir()
	dcfg := config.DaemonConfig{
		ListenAddr:        "127.0.0.1:0",
		AllowNoAuth:       true,
		WorkspaceRoot:     filepath.Join(base, "workspaces"),
		StateDir:          filepath.Join(base, "state"),
		MaxArtifactBytes:  10 << 20,
		DefaultTimeoutSec: 30,
		MaxTimeoutSec:     60,
	}
	inner := daemon.NewServer(dcfg, nil, nil, nil, nil, &mockSysInfo{})
	spyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		inner.ServeHTTP(w, r)
	})

	cli := NewWithHTTPClient(config.ClientConfig{
		URL:    "http://mac-mini.local:7820",
		Token:  "should-not-be-sent",
		NoAuth: true,
	}, &http.Client{
		Transport: &handlerRoundTripper{handler: spyHandler},
	})

	health, err := cli.Health(context.Background())
	if err != nil {
		t.Fatalf("Health() with NoAuth=true failed: %v", err)
	}
	if !health.OK {
		t.Fatalf("Health().OK = false, want true")
	}
	if seenAuth != "" {
		t.Fatalf("Authorization header = %q, want empty when NoAuth=true", seenAuth)
	}
}
