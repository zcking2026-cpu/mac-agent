package daemon

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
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
	"github.com/mac-agent/mac-agent/internal/jobs"
	"github.com/mac-agent/mac-agent/internal/protocol"
	"github.com/mac-agent/mac-agent/internal/security"
	"github.com/mac-agent/mac-agent/internal/simulator"
	"github.com/mac-agent/mac-agent/internal/syncer"
)

const testToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

type mockSysInfo struct {
	resp protocol.HostInfoResponse
}

func (m *mockSysInfo) Collect(_ context.Context) protocol.HostInfoResponse {
	return m.resp
}

type mockSimulator struct {
	devices         []protocol.SimulatorDevice
	bootCalls       []string
	shutdownCalls   []string
	installCalls    []struct{ udid, appPath string }
	launchCalls     []struct{ udid string; req protocol.SimLaunchRequest }
	terminateCalls  []struct{ udid, bundleID string }
	screenshotBytes []byte
	logsCalls       []struct{ udid string; req simulator.SimLogsRequest }
	logsResp        protocol.SimLogsResponse
	err             error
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
	return protocol.SimLaunchResponse{UDID: udid, BundleID: req.BundleID, PID: 4242}, nil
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

type daemonTestHarness struct {
	cfg     config.DaemonConfig
	store   *syncer.Store
	locks   *jobs.LockManager
	jobMgr  *jobs.Manager
	sim     *mockSimulator
	sys     *mockSysInfo
	handler http.Handler
}

func newTestHarness(t *testing.T, maxArtifactBytes int64) *daemonTestHarness {
	t.Helper()
	base := t.TempDir()
	wsRoot := filepath.Join(base, "workspaces")
	stateDir := filepath.Join(base, "state")
	if err := os.MkdirAll(wsRoot, 0o755); err != nil {
		t.Fatalf("MkdirAll wsRoot: %v", err)
	}
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatalf("MkdirAll stateDir: %v", err)
	}

	if maxArtifactBytes == 0 {
		maxArtifactBytes = 10 << 20
	}
	cfg := config.DaemonConfig{
		ListenAddr:        "127.0.0.1:0",
		Token:             testToken,
		WorkspaceRoot:     wsRoot,
		StateDir:          stateDir,
		MaxArtifactBytes:  maxArtifactBytes,
		DefaultTimeoutSec: 60,
		MaxTimeoutSec:     120,
		JobRetentionCount: 50,
		JobRetentionDays:  7,
	}

	store := syncer.NewStore(wsRoot, stateDir)
	locks := jobs.NewLockManager()
	jobMgr := jobs.NewManager(wsRoot, stateDir, locks, nil, cfg.DefaultTimeoutSec, cfg.MaxTimeoutSec, cfg.JobRetentionCount, cfg.JobRetentionDays)
	sim := &mockSimulator{
		devices: []protocol.SimulatorDevice{
			{UDID: "11111111-2222-3333-4444-555555555555", Name: "iPhone 16", Runtime: "iOS 18.0", State: "Booted", IsAvailable: true},
		},
		screenshotBytes: []byte("\x89PNG\r\n\x1a\nfake-png-data"),
		logsResp: protocol.SimLogsResponse{
			Logs: "2026-11-28 App started\n",
		},
	}
	sys := &mockSysInfo{
		resp: protocol.HostInfoResponse{
			Version:       "0.1.0",
			OS:            "darwin",
			Arch:          "arm64",
			Hostname:      "mac-mini.local",
			WorkspaceRoot: wsRoot,
			DiskFreeBytes: 1024 * 1024 * 1024,
			Toolchains: protocol.ToolchainInfo{
				Xcode:  "Xcode 16.2",
				Simctl: true,
			},
			Sleep: protocol.SleepStatus{
				KeepAwakeActive: true,
				PmsetSummary:    "sleep=0",
			},
		},
	}

	handler := NewServer(cfg, store, jobMgr, locks, sim, sys)
	return &daemonTestHarness{
		cfg:     cfg,
		store:   store,
		locks:   locks,
		jobMgr:  jobMgr,
		sim:     sim,
		sys:     sys,
		handler: handler,
	}
}

func (h *daemonTestHarness) doReq(t *testing.T, method, target, token string, body io.Reader, contentType string) *httptest.ResponseRecorder {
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

func TestAuthEnforcedOnAllV1Routes(t *testing.T) {
	h := newTestHarness(t, 0)

	routes := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/v1/health"},
		{http.MethodGet, "/v1/info"},
		{http.MethodPost, "/v1/jobs"},
		{http.MethodGet, "/v1/simulators"},
		{http.MethodGet, "/v1/workspaces/app-12345678/files?glob=*"},
		{http.MethodGet, "/v1/devices"},
	}

	for _, tc := range routes {
		rec := h.doReq(t, tc.method, tc.path, "", nil, "")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s missing auth status = %d, want 401 (body=%s)", tc.method, tc.path, rec.Code, rec.Body.String())
		}

		recWrong := h.doReq(t, tc.method, tc.path, "wrong-token", nil, "")
		if recWrong.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s wrong auth status = %d, want 401 (body=%s)", tc.method, tc.path, recWrong.Code, recWrong.Body.String())
		}

		var apiErr protocol.APIError
		if err := json.Unmarshal(recWrong.Body.Bytes(), &apiErr); err != nil {
			t.Fatalf("%s %s 401 body invalid JSON: %v", tc.method, tc.path, err)
		}
		if apiErr.Code != "unauthorized" {
			t.Fatalf("%s %s APIError.Code = %q, want unauthorized", tc.method, tc.path, apiErr.Code)
		}
	}

	// Valid bearer token passes auth on /v1/health and /v1/info.
	recHealth := h.doReq(t, http.MethodGet, "/v1/health", testToken, nil, "")
	if recHealth.Code != http.StatusOK {
		t.Fatalf("GET /v1/health status = %d, want 200", recHealth.Code)
	}
	var health protocol.HealthResponse
	if err := json.Unmarshal(recHealth.Body.Bytes(), &health); err != nil || !health.OK {
		t.Fatalf("unexpected /v1/health response: err=%v body=%s", err, recHealth.Body.String())
	}

	recInfo := h.doReq(t, http.MethodGet, "/v1/info", testToken, nil, "")
	if recInfo.Code != http.StatusOK {
		t.Fatalf("GET /v1/info status = %d, want 200", recInfo.Code)
	}
	var info protocol.HostInfoResponse
	if err := json.Unmarshal(recInfo.Body.Bytes(), &info); err != nil || info.Hostname != "mac-mini.local" {
		t.Fatalf("unexpected /v1/info response: err=%v body=%s", err, recInfo.Body.String())
	}
}

func TestSyncExecAndConflictFlow(t *testing.T) {
	h := newTestHarness(t, 0)
	wsID := "demo-app-1234abcd"

	// Prepare a local source directory to build a real tar.gz sync payload.
	srcDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(srcDir, "hello.txt"), []byte("hello mac\n"), 0o644); err != nil {
		t.Fatalf("write source file: %v", err)
	}
	entries, err := syncer.ScanWorkspace(srcDir, nil, nil)
	if err != nil {
		t.Fatalf("ScanWorkspace: %v", err)
	}
	entryMap := make(map[string]protocol.FileEntry, len(entries))
	for _, e := range entries {
		entryMap[e.Path] = e
	}

	// 1. POST /v1/workspaces/{id}/sync/plan
	planReqBytes, _ := json.Marshal(protocol.SyncPlanRequest{Files: entries})
	recPlan := h.doReq(t, http.MethodPost, "/v1/workspaces/"+wsID+"/sync/plan", testToken, bytes.NewReader(planReqBytes), "application/json")
	if recPlan.Code != http.StatusOK {
		t.Fatalf("sync/plan status = %d, want 200 (body=%s)", recPlan.Code, recPlan.Body.String())
	}
	var planResp protocol.SyncPlanResponse
	if err := json.Unmarshal(recPlan.Body.Bytes(), &planResp); err != nil {
		t.Fatalf("decode sync/plan response: %v", err)
	}
	if planResp.PlanID == "" || len(planResp.Upload) != 1 || planResp.Upload[0] != "hello.txt" {
		t.Fatalf("unexpected plan response: %+v", planResp)
	}

	// 2. POST /v1/workspaces/{id}/sync/apply
	var tarBuf bytes.Buffer
	if err := syncer.BuildTarGzip(srcDir, planResp.Upload, entryMap, &tarBuf); err != nil {
		t.Fatalf("BuildTarGzip: %v", err)
	}
	recApply := h.doReq(t, http.MethodPost, "/v1/workspaces/"+wsID+"/sync/apply?plan_id="+planResp.PlanID, testToken, &tarBuf, "application/gzip")
	if recApply.Code != http.StatusOK {
		t.Fatalf("sync/apply status = %d, want 200 (body=%s)", recApply.Code, recApply.Body.String())
	}
	var applyResp protocol.SyncApplyResult
	if err := json.Unmarshal(recApply.Body.Bytes(), &applyResp); err != nil {
		t.Fatalf("decode sync/apply response: %v", err)
	}
	if applyResp.Uploaded != 1 || applyResp.WorkspaceID != wsID {
		t.Fatalf("unexpected apply response: %+v", applyResp)
	}
	syncedData, err := os.ReadFile(filepath.Join(h.cfg.WorkspaceRoot, wsID, "hello.txt"))
	if err != nil || string(syncedData) != "hello mac\n" {
		t.Fatalf("synced file mismatch: err=%v data=%q", err, string(syncedData))
	}

	// 3. POST /v1/jobs (fast command)
	cmdStr := "echo job-ok"
	if runtime.GOOS == "windows" {
		cmdStr = "echo job-ok"
	}
	jobReqBytes, _ := json.Marshal(protocol.JobStartRequest{
		WorkspaceID: wsID,
		Command:     cmdStr,
		WaitMs:      5000,
	})
	recJob := h.doReq(t, http.MethodPost, "/v1/jobs", testToken, bytes.NewReader(jobReqBytes), "application/json")
	if recJob.Code != http.StatusOK {
		t.Fatalf("POST /v1/jobs status = %d, want 200 (body=%s)", recJob.Code, recJob.Body.String())
	}
	var jobResp protocol.JobInfo
	if err := json.Unmarshal(recJob.Body.Bytes(), &jobResp); err != nil {
		t.Fatalf("decode job response: %v", err)
	}
	if jobResp.Status != protocol.JobSucceeded || !strings.Contains(jobResp.Output, "job-ok") {
		t.Fatalf("unexpected job response: %+v", jobResp)
	}

	// 4. Verify 409 Conflict with BlockingInfo when workspace lock is held.
	startedAt := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	release, err := h.locks.TryAcquire(wsID, protocol.BlockingInfo{
		BlockingKind:  "job",
		BlockingJobID: "job-holder-99",
		Command:       "xcodebuild build",
		StartedAt:     startedAt,
	})
	if err != nil {
		t.Fatalf("TryAcquire: %v", err)
	}
	defer release()

	assertConflict := func(name string, rec *httptest.ResponseRecorder) {
		t.Helper()
		if rec.Code != http.StatusConflict {
			t.Fatalf("%s status = %d, want 409 (body=%s)", name, rec.Code, rec.Body.String())
		}
		var apiErr protocol.APIError
		if err := json.Unmarshal(rec.Body.Bytes(), &apiErr); err != nil {
			t.Fatalf("%s invalid 409 JSON: %v", name, err)
		}
		if apiErr.Code != "workspace_busy" {
			t.Fatalf("%s APIError.Code = %q, want workspace_busy", name, apiErr.Code)
		}
		rawBlocking, err := json.Marshal(apiErr.Details["blocking"])
		if err != nil {
			t.Fatalf("%s missing details.blocking: %v", name, err)
		}
		var blocking protocol.BlockingInfo
		if err := json.Unmarshal(rawBlocking, &blocking); err != nil {
			t.Fatalf("%s invalid details.blocking: %v", name, err)
		}
		if blocking.BlockingKind != "job" || blocking.BlockingJobID != "job-holder-99" || blocking.Command != "xcodebuild build" {
			t.Fatalf("%s unexpected blocking info: %+v", name, blocking)
		}
	}

	assertConflict("POST /v1/jobs while locked", h.doReq(t, http.MethodPost, "/v1/jobs", testToken, bytes.NewReader(jobReqBytes), "application/json"))
	assertConflict("POST /sync/plan while locked", h.doReq(t, http.MethodPost, "/v1/workspaces/"+wsID+"/sync/plan", testToken, bytes.NewReader(planReqBytes), "application/json"))
	assertConflict("POST /sync/apply while locked", h.doReq(t, http.MethodPost, "/v1/workspaces/"+wsID+"/sync/apply?plan_id=dummy", testToken, bytes.NewReader([]byte("x")), "application/gzip"))
}

func TestFilesGlobAndArtifactPullRawAndZipped(t *testing.T) {
	const maxBytes = 1024
	h := newTestHarness(t, maxBytes)
	wsID := "artifacts-ws-00112233"
	wsDir := filepath.Join(h.cfg.WorkspaceRoot, wsID)

	plistPath := filepath.Join(wsDir, "MyApp.app", "Contents", "Info.plist")
	if err := os.MkdirAll(filepath.Dir(plistPath), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	dmgBytes := []byte("fake-dmg-binary-payload")
	if err := os.WriteFile(filepath.Join(wsDir, "out.dmg"), dmgBytes, 0o644); err != nil {
		t.Fatalf("write out.dmg: %v", err)
	}
	plistBytes := []byte("<plist><dict><key>CFBundleIdentifier</key><string>com.example.MyApp</string></dict></plist>")
	if err := os.WriteFile(plistPath, plistBytes, 0o644); err != nil {
		t.Fatalf("write Info.plist: %v", err)
	}
	oversized := bytes.Repeat([]byte("A"), maxBytes+1)
	if err := os.WriteFile(filepath.Join(wsDir, "huge.bin"), oversized, 0o644); err != nil {
		t.Fatalf("write huge.bin: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(wsDir, "hugedir"), 0o755); err != nil {
		t.Fatalf("MkdirAll hugedir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "hugedir", "part1.bin"), bytes.Repeat([]byte("B"), 600), 0o644); err != nil {
		t.Fatalf("write part1.bin: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "hugedir", "part2.bin"), bytes.Repeat([]byte("C"), 600), 0o644); err != nil {
		t.Fatalf("write part2.bin: %v", err)
	}

	// 1. GET /v1/workspaces/{id}/files?glob=**/*.dmg
	recFiles := h.doReq(t, http.MethodGet, "/v1/workspaces/"+wsID+"/files?glob=**/*.dmg", testToken, nil, "")
	if recFiles.Code != http.StatusOK {
		t.Fatalf("files glob status = %d, want 200 (body=%s)", recFiles.Code, recFiles.Body.String())
	}
	var files []protocol.WorkspaceFileInfo
	if err := json.Unmarshal(recFiles.Body.Bytes(), &files); err != nil {
		t.Fatalf("decode files response: %v", err)
	}
	if len(files) != 1 || files[0].Path != "out.dmg" || files[0].IsDir || files[0].Size != int64(len(dmgBytes)) {
		t.Fatalf("unexpected files glob result: %+v", files)
	}

	// 2. GET /v1/workspaces/{id}/artifacts?path=out.dmg -> raw bytes
	recRaw := h.doReq(t, http.MethodGet, "/v1/workspaces/"+wsID+"/artifacts?path=out.dmg", testToken, nil, "")
	if recRaw.Code != http.StatusOK {
		t.Fatalf("raw artifact status = %d, want 200 (body=%s)", recRaw.Code, recRaw.Body.String())
	}
	if got := recRaw.Header().Get("X-Mac-Agent-Archived"); got != "false" {
		t.Fatalf("raw X-Mac-Agent-Archived = %q, want false", got)
	}
	if got := recRaw.Header().Get("Content-Type"); got != "application/octet-stream" {
		t.Fatalf("raw Content-Type = %q, want application/octet-stream", got)
	}
	if !bytes.Equal(recRaw.Body.Bytes(), dmgBytes) {
		t.Fatalf("raw body mismatch: got %q, want %q", recRaw.Body.Bytes(), dmgBytes)
	}

	// 3. GET /v1/workspaces/{id}/artifacts?path=MyApp.app&archive=auto -> valid zip
	recZip := h.doReq(t, http.MethodGet, "/v1/workspaces/"+wsID+"/artifacts?path=MyApp.app&archive=auto", testToken, nil, "")
	if recZip.Code != http.StatusOK {
		t.Fatalf("zip artifact status = %d, want 200 (body=%s)", recZip.Code, recZip.Body.String())
	}
	if got := recZip.Header().Get("X-Mac-Agent-Archived"); got != "true" {
		t.Fatalf("zip X-Mac-Agent-Archived = %q, want true", got)
	}
	if got := recZip.Header().Get("Content-Type"); got != "application/zip" {
		t.Fatalf("zip Content-Type = %q, want application/zip", got)
	}
	zr, err := zip.NewReader(bytes.NewReader(recZip.Body.Bytes()), int64(recZip.Body.Len()))
	if err != nil {
		t.Fatalf("zip.NewReader failed: %v", err)
	}
	foundPlist := false
	for _, f := range zr.File {
		if f.Name == "MyApp.app/Contents/Info.plist" {
			rc, err := f.Open()
			if err != nil {
				t.Fatalf("open zipped Info.plist: %v", err)
			}
			got, _ := io.ReadAll(rc)
			_ = rc.Close()
			if !bytes.Equal(got, plistBytes) {
				t.Fatalf("zipped Info.plist content mismatch: got %q", got)
			}
			foundPlist = true
		}
	}
	if !foundPlist {
		t.Fatalf("zip missing MyApp.app/Contents/Info.plist; entries=%d", len(zr.File))
	}

	// 4. Traversal ../secret returns 400
	recTraversal := h.doReq(t, http.MethodGet, "/v1/workspaces/"+wsID+"/artifacts?path=../secret", testToken, nil, "")
	if recTraversal.Code != http.StatusBadRequest {
		t.Fatalf("traversal status = %d, want 400 (body=%s)", recTraversal.Code, recTraversal.Body.String())
	}

	// 5. Oversized regular file returns 413 cleanly
	recTooLargeFile := h.doReq(t, http.MethodGet, "/v1/workspaces/"+wsID+"/artifacts?path=huge.bin", testToken, nil, "")
	if recTooLargeFile.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized file status = %d, want 413 (body=%s)", recTooLargeFile.Code, recTooLargeFile.Body.String())
	}

	// 6. Oversized directory returns 413 cleanly
	recTooLargeDir := h.doReq(t, http.MethodGet, "/v1/workspaces/"+wsID+"/artifacts?path=hugedir&archive=auto", testToken, nil, "")
	if recTooLargeDir.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized dir status = %d, want 413 (body=%s)", recTooLargeDir.Code, recTooLargeDir.Body.String())
	}

	// 7. Symlink escaping workspace root is skipped in /files and rejected with 400 in /artifacts.
	t.Run("SymlinkEscape", func(t *testing.T) {
		outside := t.TempDir()
		secretDmg := filepath.Join(outside, "secret.dmg")
		if err := os.WriteFile(secretDmg, []byte("secret"), 0o644); err != nil {
			t.Fatalf("write outside secret: %v", err)
		}
		escapeLink := filepath.Join(wsDir, "escape.dmg")
		if err := os.Symlink(secretDmg, escapeLink); err != nil {
			if errors.Is(err, os.ErrPermission) {
				t.Skipf("symlink creation not permitted: %v", err)
			}
			t.Skipf("symlink skipped on this host: %v", err)
		}

		recFilesSym := h.doReq(t, http.MethodGet, "/v1/workspaces/"+wsID+"/files?glob=**/*.dmg", testToken, nil, "")
		if recFilesSym.Code != http.StatusOK {
			t.Fatalf("files glob with symlink status = %d", recFilesSym.Code)
		}
		var symFiles []protocol.WorkspaceFileInfo
		if err := json.Unmarshal(recFilesSym.Body.Bytes(), &symFiles); err != nil {
			t.Fatalf("decode files: %v", err)
		}
		for _, fi := range symFiles {
			if fi.Path == "escape.dmg" {
				t.Fatalf("escaping symlink escape.dmg must not be listed in /files")
			}
		}

		recArtSym := h.doReq(t, http.MethodGet, "/v1/workspaces/"+wsID+"/artifacts?path=escape.dmg", testToken, nil, "")
		if recArtSym.Code != http.StatusBadRequest {
			t.Fatalf("escaping symlink artifact status = %d, want 400", recArtSym.Code)
		}
	})
}

func TestSimInstallEnforcesSingleRootContainment(t *testing.T) {
	h := newTestHarness(t, 0)
	wsID := "ios-app-abcdef12"
	udid := "11111111-2222-3333-4444-555555555555"

	appDir := filepath.Join(h.cfg.WorkspaceRoot, wsID, "DerivedData", "MyApp.app")
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	wantCanonical, err := security.ResolveContainedPath(filepath.Join(h.cfg.WorkspaceRoot, wsID), "DerivedData/MyApp.app")
	if err != nil {
		t.Fatalf("ResolveContainedPath: %v", err)
	}

	// Valid contained path succeeds and passes canonical path to SimulatorDriver.Install.
	bodyOK, _ := json.Marshal(protocol.SimInstallRequest{
		WorkspaceID: wsID,
		AppPath:     "DerivedData/MyApp.app",
	})
	recOK := h.doReq(t, http.MethodPost, "/v1/simulators/"+udid+"/install", testToken, bytes.NewReader(bodyOK), "application/json")
	if recOK.Code != http.StatusOK {
		t.Fatalf("valid sim install status = %d, want 200 (body=%s)", recOK.Code, recOK.Body.String())
	}
	if len(h.sim.installCalls) != 1 {
		t.Fatalf("Install calls = %d, want 1", len(h.sim.installCalls))
	}
	if h.sim.installCalls[0].udid != udid || h.sim.installCalls[0].appPath != wantCanonical {
		t.Fatalf("Install call = %+v, want udid=%q appPath=%q", h.sim.installCalls[0], udid, wantCanonical)
	}

	// Traversal path ../../etc is rejected with 400 and does NOT call SimulatorDriver.Install.
	bodyBad, _ := json.Marshal(protocol.SimInstallRequest{
		WorkspaceID: wsID,
		AppPath:     "../../etc",
	})
	recBad := h.doReq(t, http.MethodPost, "/v1/simulators/"+udid+"/install", testToken, bytes.NewReader(bodyBad), "application/json")
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("traversal sim install status = %d, want 400 (body=%s)", recBad.Code, recBad.Body.String())
	}
	if len(h.sim.installCalls) != 1 {
		t.Fatalf("Install must not be called on traversal; calls=%d", len(h.sim.installCalls))
	}

	// Also verify screenshot PNG & logs query forwarding.
	recShot := h.doReq(t, http.MethodGet, "/v1/simulators/"+udid+"/screenshot", testToken, nil, "")
	if recShot.Code != http.StatusOK || recShot.Header().Get("Content-Type") != "image/png" || !bytes.Equal(recShot.Body.Bytes(), h.sim.screenshotBytes) {
		t.Fatalf("screenshot response mismatch: code=%d ct=%q len=%d", recShot.Code, recShot.Header().Get("Content-Type"), recShot.Body.Len())
	}

	recLogs := h.doReq(t, http.MethodGet, "/v1/simulators/"+udid+"/logs?last=10m&bundle_id=com.example.App&process_name=App", testToken, nil, "")
	if recLogs.Code != http.StatusOK {
		t.Fatalf("sim logs status = %d, want 200", recLogs.Code)
	}
	if len(h.sim.logsCalls) != 1 || h.sim.logsCalls[0].req.Last != "10m" || h.sim.logsCalls[0].req.BundleID != "com.example.App" || h.sim.logsCalls[0].req.ProcessName != "App" {
		t.Fatalf("sim logs forwarding mismatch: %+v", h.sim.logsCalls)
	}
}

func TestPhase2ReservedEndpointsReturn501(t *testing.T) {
	h := newTestHarness(t, 0)

	cases := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/v1/devices"},
		{http.MethodGet, "/v1/devices/00008130-00112233/logs"},
		{http.MethodPost, "/v1/signing"},
		{http.MethodPost, "/v1/signing/unlock"},
	}

	for _, tc := range cases {
		rec := h.doReq(t, tc.method, tc.path, testToken, nil, "")
		if rec.Code != http.StatusNotImplemented {
			t.Fatalf("%s %s status = %d, want 501 (body=%s)", tc.method, tc.path, rec.Code, rec.Body.String())
		}
		var apiErr protocol.APIError
		if err := json.Unmarshal(rec.Body.Bytes(), &apiErr); err != nil {
			t.Fatalf("%s %s invalid 501 JSON: %v", tc.method, tc.path, err)
		}
		if apiErr.Code != "not_implemented" {
			t.Fatalf("%s %s APIError.Code = %q, want not_implemented", tc.method, tc.path, apiErr.Code)
		}
	}
}

func TestRenderLaunchAgentPlistContainsAquaSession(t *testing.T) {
	plist := RenderLaunchAgentPlist(
		"/Users/dev/.local/bin/mac-agentd",
		"/Users/dev/.config/mac-agent/daemon.json",
		"/Users/dev/.local/state/mac-agent/logs",
	)

	required := []string{
		"com.macagent.daemon",
		"<string>Aqua</string>",
		"RunAtLoad",
		"KeepAlive",
		"serve",
		"/Users/dev/.local/bin/mac-agentd",
		"/Users/dev/.config/mac-agent/daemon.json",
	}
	for _, want := range required {
		if !strings.Contains(plist, want) {
			t.Fatalf("RenderLaunchAgentPlist missing %q:\n%s", want, plist)
		}
	}

	var parsed any
	if err := xml.Unmarshal([]byte(plist), &parsed); err != nil {
		t.Fatalf("RenderLaunchAgentPlist produced invalid XML: %v\n%s", err, plist)
	}

	if runtime.GOOS != "darwin" {
		stop, active := StartKeepAwakeGuard()
		if active {
			t.Fatalf("StartKeepAwakeGuard active = true on %s, want false", runtime.GOOS)
		}
		stop()
	}
}

func TestJobsLifecycleLogsCancelAndErrors(t *testing.T) {
	h := newTestHarness(t, 0)
	wsID := "jobs-ws-11223344"

	// Start a longer-running job with tiny wait_ms so it returns status=running.
	var cmdStr string
	if runtime.GOOS == "windows" {
		cmdStr = "ping -n 6 127.0.0.1 >nul"
	} else {
		cmdStr = "sleep 5"
	}
	startBody, _ := json.Marshal(protocol.JobStartRequest{
		WorkspaceID: wsID,
		Command:     cmdStr,
		WaitMs:      20,
	})
	recStart := h.doReq(t, http.MethodPost, "/v1/jobs", testToken, bytes.NewReader(startBody), "application/json")
	if recStart.Code != http.StatusOK {
		t.Fatalf("start long job status = %d, want 200 (body=%s)", recStart.Code, recStart.Body.String())
	}
	var started protocol.JobInfo
	if err := json.Unmarshal(recStart.Body.Bytes(), &started); err != nil {
		t.Fatalf("decode start job: %v", err)
	}
	if started.Status != protocol.JobRunning || started.JobID == "" {
		t.Fatalf("expected running job, got %+v", started)
	}

	// GET /v1/jobs/{id}
	recGet := h.doReq(t, http.MethodGet, "/v1/jobs/"+started.JobID, testToken, nil, "")
	if recGet.Code != http.StatusOK {
		t.Fatalf("GET /v1/jobs/{id} status = %d, want 200", recGet.Code)
	}

	// GET /v1/jobs/{id}/logs
	recLogs := h.doReq(t, http.MethodGet, "/v1/jobs/"+started.JobID+"/logs?offset=0&tail_lines=10", testToken, nil, "")
	if recLogs.Code != http.StatusOK {
		t.Fatalf("GET /v1/jobs/{id}/logs status = %d, want 200 (body=%s)", recLogs.Code, recLogs.Body.String())
	}

	// POST /v1/jobs/{id}/cancel
	recCancel := h.doReq(t, http.MethodPost, "/v1/jobs/"+started.JobID+"/cancel", testToken, nil, "")
	if recCancel.Code != http.StatusOK {
		t.Fatalf("POST /v1/jobs/{id}/cancel status = %d, want 200 (body=%s)", recCancel.Code, recCancel.Body.String())
	}
	var cancelled protocol.JobInfo
	if err := json.Unmarshal(recCancel.Body.Bytes(), &cancelled); err != nil {
		t.Fatalf("decode cancelled job: %v", err)
	}
	if cancelled.Status != protocol.JobCancelled {
		t.Fatalf("cancelled status = %q, want cancelled", cancelled.Status)
	}

	// Unknown job ID returns 404.
	recMissing := h.doReq(t, http.MethodGet, "/v1/jobs/job-does-not-exist", testToken, nil, "")
	if recMissing.Code != http.StatusNotFound {
		t.Fatalf("unknown job status = %d, want 404", recMissing.Code)
	}

	// Subdir traversal returns 400.
	badSubdirBody, _ := json.Marshal(protocol.JobStartRequest{
		WorkspaceID: wsID,
		Command:     "echo hi",
		Subdir:      "../outside",
	})
	recBadSubdir := h.doReq(t, http.MethodPost, "/v1/jobs", testToken, bytes.NewReader(badSubdirBody), "application/json")
	if recBadSubdir.Code != http.StatusBadRequest {
		t.Fatalf("subdir traversal status = %d, want 400 (body=%s)", recBadSubdir.Code, recBadSubdir.Body.String())
	}
}

func TestSimulatorLifecycleRoutesAndSysInfoProbe(t *testing.T) {
	h := newTestHarness(t, 0)
	udid := "11111111-2222-3333-4444-555555555555"

	recList := h.doReq(t, http.MethodGet, "/v1/simulators", testToken, nil, "")
	if recList.Code != http.StatusOK {
		t.Fatalf("GET /v1/simulators status = %d, want 200", recList.Code)
	}
	var devs []protocol.SimulatorDevice
	if err := json.Unmarshal(recList.Body.Bytes(), &devs); err != nil || len(devs) != 1 {
		t.Fatalf("decode simulators failed: err=%v devs=%+v", err, devs)
	}

	if rec := h.doReq(t, http.MethodPost, "/v1/simulators/"+udid+"/boot", testToken, nil, ""); rec.Code != http.StatusOK {
		t.Fatalf("boot status = %d, want 200", rec.Code)
	}
	if rec := h.doReq(t, http.MethodPost, "/v1/simulators/"+udid+"/shutdown", testToken, nil, ""); rec.Code != http.StatusOK {
		t.Fatalf("shutdown status = %d, want 200", rec.Code)
	}

	launchBody, _ := json.Marshal(protocol.SimLaunchRequest{BundleID: "com.example.App", Args: []string{"-test"}})
	recLaunch := h.doReq(t, http.MethodPost, "/v1/simulators/"+udid+"/launch", testToken, bytes.NewReader(launchBody), "application/json")
	if recLaunch.Code != http.StatusOK {
		t.Fatalf("launch status = %d, want 200", recLaunch.Code)
	}
	var launchResp protocol.SimLaunchResponse
	if err := json.Unmarshal(recLaunch.Body.Bytes(), &launchResp); err != nil || launchResp.PID != 4242 {
		t.Fatalf("unexpected launchResp: err=%v resp=%+v", err, launchResp)
	}

	termBody := `{"bundle_id":"com.example.App"}`
	if rec := h.doReq(t, http.MethodPost, "/v1/simulators/"+udid+"/terminate", testToken, strings.NewReader(termBody), "application/json"); rec.Code != http.StatusOK {
		t.Fatalf("terminate status = %d, want 200", rec.Code)
	}

	// HostSysInfoProvider gracefully probes without panicking even for missing tools.
	sys := NewHostSysInfoProvider(Version, h.cfg.WorkspaceRoot, false, nil)
	collected := sys.Collect(context.Background())
	if collected.OS != runtime.GOOS || collected.Arch != runtime.GOARCH || collected.DiskFreeBytes == 0 {
		t.Fatalf("unexpected collected sysinfo: %+v", collected)
	}
}

func TestInstallLaunchAgentUpgradeSequence(t *testing.T) {
	if runtime.GOOS != "darwin" {
		if _, err := InstallLaunchAgent("/tmp/mac-agentd", "/tmp/daemon.json", "/tmp/logs"); err == nil {
			t.Fatalf("expected InstallLaunchAgent to fail on %s", runtime.GOOS)
		}
	}

	tmpDir := t.TempDir()
	plistPath := filepath.Join(tmpDir, "Library", "LaunchAgents", LaunchAgentLabel+".plist")
	logDir := filepath.Join(tmpDir, "logs")
	binPath := "/Users/dev/.local/bin/mac-agentd"
	configPath := "/Users/dev/.config/mac-agent/daemon.json"
	domain := "gui/501"
	serviceTarget := domain + "/" + LaunchAgentLabel

	var calls []string
	var sleeps []time.Duration
	printCalls := 0
	ops := launchctlOps{
		pollInterval: 50 * time.Millisecond,
		bootoutWait:  3 * time.Second,
		sleep: func(d time.Duration) {
			sleeps = append(sleeps, d)
		},
		run: func(args ...string) ([]byte, error) {
			calls = append(calls, strings.Join(args, " "))
			if len(args) >= 2 && args[0] == "print" {
				printCalls++
				if printCalls <= 2 {
					return []byte("state = waiting for teardown"), nil
				}
				return []byte("Could not find service"), errors.New("exit status 113")
			}
			return nil, nil
		},
	}

	gotPath, err := installLaunchAgentAt(plistPath, binPath, configPath, logDir, domain, ops)
	if err != nil {
		t.Fatalf("installLaunchAgentAt failed: %v", err)
	}
	if gotPath != plistPath {
		t.Fatalf("gotPath = %q, want %q", gotPath, plistPath)
	}
	if _, statErr := os.Stat(plistPath); statErr != nil {
		t.Fatalf("plist not written at %q: %v", plistPath, statErr)
	}

	wantCalls := []string{
		"bootout " + serviceTarget,
		"unload " + plistPath,
		"print " + serviceTarget,
		"print " + serviceTarget,
		"print " + serviceTarget,
		"enable " + serviceTarget,
		"bootstrap " + domain + " " + plistPath,
		"kickstart -k " + serviceTarget,
	}
	if len(calls) != len(wantCalls) {
		t.Fatalf("launchctl call count = %d, want %d\ngot:  %v\nwant: %v", len(calls), len(wantCalls), calls, wantCalls)
	}
	for i := range wantCalls {
		if calls[i] != wantCalls[i] {
			t.Fatalf("launchctl call[%d] = %q, want %q (all=%v)", i, calls[i], wantCalls[i], calls)
		}
	}
	if len(sleeps) != 2 || sleeps[0] != 50*time.Millisecond || sleeps[1] != 50*time.Millisecond {
		t.Fatalf("unexpected poll sleeps = %v, want [50ms 50ms]", sleeps)
	}

	// Verify bootstrap failure falls back cleanly to load -w while preserving enable/poll order.
	var fbCalls []string
	fbOps := launchctlOps{
		pollInterval: 10 * time.Millisecond,
		bootoutWait:  50 * time.Millisecond,
		sleep:        func(time.Duration) {},
		run: func(args ...string) ([]byte, error) {
			fbCalls = append(fbCalls, strings.Join(args, " "))
			if len(args) > 0 && args[0] == "print" {
				return nil, errors.New("not loaded")
			}
			if len(args) > 0 && args[0] == "bootstrap" {
				return []byte("Bootstrap failed: 5"), errors.New("exit status 5")
			}
			return nil, nil
		},
	}
	if _, err := installLaunchAgentAt(plistPath, binPath, configPath, logDir, domain, fbOps); err != nil {
		t.Fatalf("fallback installLaunchAgentAt failed: %v", err)
	}
	wantFBCalls := []string{
		"bootout " + serviceTarget,
		"unload " + plistPath,
		"print " + serviceTarget,
		"enable " + serviceTarget,
		"bootstrap " + domain + " " + plistPath,
		"load -w " + plistPath,
		"kickstart -k " + serviceTarget,
	}
	if len(fbCalls) != len(wantFBCalls) {
		t.Fatalf("fallback calls = %v, want %v", fbCalls, wantFBCalls)
	}
	for i := range wantFBCalls {
		if fbCalls[i] != wantFBCalls[i] {
			t.Fatalf("fallback call[%d] = %q, want %q", i, fbCalls[i], wantFBCalls[i])
		}
	}
}

func TestNoAuthOptInAndFailClosedDefault(t *testing.T) {
	// 1. Fail-closed default: AllowNoAuth=false with empty Token still rejects with 401.
	hClosed := newTestHarness(t, 0)
	closedCfg := hClosed.cfg
	closedCfg.Token = ""
	closedCfg.AllowNoAuth = false
	closedHandler := NewServer(closedCfg, hClosed.store, hClosed.jobMgr, hClosed.locks, hClosed.sim, hClosed.sys)

	for _, path := range []string{"/v1/health", "/v1/info", "/v1/simulators"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		closedHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("fail-closed GET %s status = %d, want 401", path, rec.Code)
		}
	}

	// 2. Explicit opt-in: AllowNoAuth=true with empty Token allows unauthenticated requests.
	noAuthCfg := hClosed.cfg
	noAuthCfg.Token = ""
	noAuthCfg.AllowNoAuth = true
	noAuthHandler := NewServer(noAuthCfg, hClosed.store, hClosed.jobMgr, hClosed.locks, hClosed.sim, hClosed.sys)

	for _, path := range []string{"/v1/health", "/v1/info", "/v1/simulators"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		noAuthHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("allow_no_auth GET %s status = %d, want 200 (body=%s)", path, rec.Code, rec.Body.String())
		}
	}

	// 3. Explicit opt-in also bypasses auth even if a legacy token remains in config.
	legacyCfg := hClosed.cfg
	legacyCfg.Token = testToken
	legacyCfg.AllowNoAuth = true
	legacyHandler := NewServer(legacyCfg, hClosed.store, hClosed.jobMgr, hClosed.locks, hClosed.sim, hClosed.sys)

	req := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	rec := httptest.NewRecorder()
	legacyHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("allow_no_auth (with leftover token) GET /v1/health status = %d, want 200", rec.Code)
	}
}
