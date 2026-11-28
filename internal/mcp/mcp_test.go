package mcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/mac-agent/mac-agent/internal/client"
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
	return protocol.SimLaunchResponse{UDID: udid, BundleID: req.BundleID, PID: 8888}, nil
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

type mcpHarness struct {
	daemonCfg config.DaemonConfig
	locks     *jobs.LockManager
	sim       *mockSimulator
	cli       *client.Client
	srv       *Server
	logBuf    bytes.Buffer
}

func newMCPHarness(t *testing.T) *mcpHarness {
	t.Helper()
	base := t.TempDir()
	wsRoot := filepath.Join(base, "mac-workspaces")
	stateDir := filepath.Join(base, "mac-state")
	for _, d := range []string{wsRoot, stateDir} {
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
			{UDID: "AAAAAAAA-0000-0000-0000-000000000001", Name: "iPad Pro", Runtime: "iOS 18.2", State: "Booted", IsAvailable: true},
			{UDID: "BBBBBBBB-1111-1111-1111-111111111111", Name: "iPhone 15", Runtime: "iOS 18.0", State: "Shutdown", IsAvailable: true},
			{UDID: "CCCCCCCC-2222-2222-2222-222222222222", Name: "iPhone 16 Pro", Runtime: "iOS 18.2", State: "Booted", IsAvailable: true},
		},
		screenshotBytes: []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRfake-png-payload"),
		logsResp: protocol.SimLogsResponse{
			Logs: "2026-11-28 App launched\n",
			CrashReports: []protocol.CrashReportSummary{
				{FileName: "MyApp-2026-11-28.ips", Excerpt: "Exception Type: EXC_CRASH"},
			},
		},
	}
	sys := &mockSysInfo{
		resp: protocol.HostInfoResponse{
			Version:       daemon.Version,
			OS:            "darwin",
			Arch:          "arm64",
			Hostname:      "mac-studio.local",
			WorkspaceRoot: wsRoot,
			DiskFreeBytes: 256 << 30,
			Toolchains: protocol.ToolchainInfo{
				Xcode:  "Xcode 16.2",
				Swift:  "Swift 6.0",
				Cargo:  "cargo 1.84.0",
				Node:   "v22.11.0",
				Pnpm:   "9.12.0",
				Pod:    "1.16.2",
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
	cli := client.NewWithHTTPClient(config.ClientConfig{
		URL:   "http://mac-studio.local:7820",
		Token: testToken,
	}, hc)

	h := &mcpHarness{
		daemonCfg: dcfg,
		locks:     locks,
		sim:       sim,
		cli:       cli,
	}
	h.srv = NewServer("mac-agent", "0.1.0", &h.logBuf)
	RegisterMacAgentTools(h.srv, cli)
	return h
}

type rawRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func runSession(t *testing.T, srv *Server, lines ...string) []rawRPCResponse {
	t.Helper()
	input := strings.Join(lines, "\n") + "\n"
	var out bytes.Buffer
	if err := srv.Serve(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	rawLines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if strings.TrimSpace(out.String()) == "" {
		return nil
	}
	resps := make([]rawRPCResponse, 0, len(rawLines))
	for i, line := range rawLines {
		var r rawRPCResponse
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("response line %d invalid JSON %q: %v", i, line, err)
		}
		resps = append(resps, r)
	}
	return resps
}

func callToolJSON(t *testing.T, srv *Server, id int, toolName string, args any) CallToolResult {
	t.Helper()
	reqObj := map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      toolName,
			"arguments": args,
		},
	}
	raw, err := json.Marshal(reqObj)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	resps := runSession(t, srv, string(raw))
	if len(resps) != 1 {
		t.Fatalf("expected 1 response for %s, got %d", toolName, len(resps))
	}
	if resps[0].Error != nil {
		t.Fatalf("%s returned JSON-RPC error: %+v", toolName, resps[0].Error)
	}
	var res CallToolResult
	if err := json.Unmarshal(resps[0].Result, &res); err != nil {
		t.Fatalf("decode CallToolResult for %s: %v (raw=%s)", toolName, err, string(resps[0].Result))
	}
	return res
}

func TestMCPProtocolInitializeNotificationAndToolsList(t *testing.T) {
	h := newMCPHarness(t)

	resps := runSession(t, h.srv,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"antigravity","version":"1.0"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
	)

	// notifications/initialized MUST emit zero bytes, so exactly 3 responses.
	if len(resps) != 3 {
		t.Fatalf("expected exactly 3 response lines (0 for notification), got %d", len(resps))
	}

	if string(resps[0].ID) != "1" || resps[0].Error != nil {
		t.Fatalf("unexpected initialize response: %+v", resps[0])
	}
	var initRes struct {
		ProtocolVersion string         `json:"protocolVersion"`
		Capabilities    map[string]any `json:"capabilities"`
		ServerInfo      struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"serverInfo"`
	}
	if err := json.Unmarshal(resps[0].Result, &initRes); err != nil {
		t.Fatalf("decode initialize result: %v", err)
	}
	if initRes.ProtocolVersion != "2025-03-26" || initRes.Capabilities["tools"] == nil || initRes.ServerInfo.Name != "mac-agent" {
		t.Fatalf("unexpected initialize payload: %+v", initRes)
	}

	// Unsupported version falls back to 2024-11-05.
	fallbackResps := runSession(t, h.srv,
		`{"jsonrpc":"2.0","id":99,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}`,
	)
	if len(fallbackResps) != 1 || !strings.Contains(string(fallbackResps[0].Result), `"2024-11-05"`) {
		t.Fatalf("expected fallback protocol version 2024-11-05, got %+v", fallbackResps)
	}

	// Ping response
	if string(resps[1].ID) != "2" || resps[1].Error != nil {
		t.Fatalf("unexpected ping response: %+v", resps[1])
	}

	// tools/list returns all 22 mac_* tools (11 V1 + 10 V2 + 1 V3).
	if string(resps[2].ID) != "3" || resps[2].Error != nil {
		t.Fatalf("unexpected tools/list response: %+v", resps[2])
	}
	var listRes struct {
		Tools []ToolDef `json:"tools"`
	}
	if err := json.Unmarshal(resps[2].Result, &listRes); err != nil {
		t.Fatalf("decode tools/list: %v", err)
	}

	expected := []string{
		"mac_artifacts",
		"mac_desktop_capture",
		"mac_desktop_control",
		"mac_device",
		"mac_env_doctor",
		"mac_env_install",
		"mac_exec",
		"mac_host_exec",
		"mac_job_cancel",
		"mac_job_logs",
		"mac_lease",
		"mac_signing",
		"mac_sim_control",
		"mac_sim_debug",
		"mac_sim_list",
		"mac_sim_logs",
		"mac_sim_record",
		"mac_sim_run",
		"mac_sim_screenshot",
		"mac_sim_ui",
		"mac_status",
		"mac_sync",
	}
	gotNames := make([]string, 0, len(listRes.Tools))
	for _, tool := range listRes.Tools {
		gotNames = append(gotNames, tool.Name)
		if tool.InputSchema == nil || tool.InputSchema["type"] != "object" {
			t.Fatalf("tool %s missing object inputSchema: %+v", tool.Name, tool.InputSchema)
		}
	}
	sort.Strings(gotNames)
	if len(gotNames) != len(expected) {
		t.Fatalf("tool count = %d, want %d (%v)", len(gotNames), len(expected), gotNames)
	}
	for i := range expected {
		if gotNames[i] != expected[i] {
			t.Fatalf("tools[%d] = %q, want %q (all=%v)", i, gotNames[i], expected[i], gotNames)
		}
	}

	// Verify > 64 KB single-line JSON-RPC request works without bufio.Scanner limit.
	hugeArg := strings.Repeat("a", 128*1024)
	hugeReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      42,
		"method":  "initialize",
		"params": map[string]any{
			"protocolVersion": "2025-03-26",
			"clientInfo":      map[string]any{"name": hugeArg, "version": "1.0"},
		},
	})
	hugeResps := runSession(t, h.srv, string(hugeReq))
	if len(hugeResps) != 1 || string(hugeResps[0].ID) != "42" || hugeResps[0].Error != nil {
		t.Fatalf("large (>64KB) JSON-RPC message failed: %+v", hugeResps)
	}
}

func TestMCPWorkspacePathRequiredOnWorkspaceTools(t *testing.T) {
	h := newMCPHarness(t)

	for i, tc := range []struct {
		name string
		args map[string]any
	}{
		{"mac_sync", map[string]any{}},
		{"mac_exec", map[string]any{"command": "echo hi"}},
		{"mac_artifacts", map[string]any{"action": "list"}},
		{"mac_sim_run", map[string]any{"bundle_id": "com.example.App", "app_path": "DerivedData/MyApp.app"}},
		{"mac_sim_screenshot", map[string]any{"save_to": "screen.png"}},
	} {
		res := callToolJSON(t, h.srv, 10+i, tc.name, tc.args)
		if !res.IsError {
			t.Fatalf("%s without workspace_path should return isError=true, got %+v", tc.name, res)
		}
		if len(res.Content) == 0 || !strings.Contains(strings.ToLower(res.Content[0].Text), "workspace_path") {
			t.Fatalf("%s error should mention workspace_path, got %+v", tc.name, res)
		}
	}
}

func TestMCPRelativeWorkspacePathRejected(t *testing.T) {
	h := newMCPHarness(t)

	for _, relWS := range []string{".", "rel/dir"} {
		cases := []struct {
			name string
			args map[string]any
		}{
			{"mac_sync", map[string]any{"workspace_path": relWS}},
			{"mac_exec", map[string]any{"workspace_path": relWS, "command": "echo hi"}},
			{"mac_exec_with_id", map[string]any{"workspace_path": relWS, "workspace_id": "app-1234abcd", "command": "echo hi"}},
			{"mac_artifacts_list", map[string]any{"workspace_path": relWS, "action": "list"}},
			{"mac_artifacts_pull", map[string]any{"workspace_path": relWS, "action": "pull", "remote_path": "out.dmg", "save_to": "out.dmg"}},
			{"mac_sim_run_app", map[string]any{"workspace_path": relWS, "bundle_id": "com.example.App", "app_path": "DerivedData/MyApp.app"}},
			{"mac_sim_run_ws_only", map[string]any{"workspace_path": relWS, "bundle_id": "com.example.App"}},
			{"mac_sim_screenshot_save", map[string]any{"workspace_path": relWS, "save_to": "screen.png"}},
			{"mac_sim_screenshot_ws_only", map[string]any{"workspace_path": relWS}},
		}
		for i, tc := range cases {
			toolName := tc.name
			switch toolName {
			case "mac_exec_with_id":
				toolName = "mac_exec"
			case "mac_artifacts_list", "mac_artifacts_pull":
				toolName = "mac_artifacts"
			case "mac_sim_run_app", "mac_sim_run_ws_only":
				toolName = "mac_sim_run"
			case "mac_sim_screenshot_save", "mac_sim_screenshot_ws_only":
				toolName = "mac_sim_screenshot"
			}
			res := callToolJSON(t, h.srv, 100+i, toolName, tc.args)
			if !res.IsError {
				t.Fatalf("%s (%s) with relative workspace_path=%q should return isError=true, got %+v", tc.name, toolName, relWS, res)
			}
			if len(res.Content) == 0 || !strings.Contains(strings.ToLower(res.Content[0].Text), "absolute") {
				t.Fatalf("%s (%s) error should mention absolute path, got %+v", tc.name, toolName, res)
			}
		}
	}
}

func TestMCPSimScreenshotReturnsBase64ImageAndHonorsSaveToGuard(t *testing.T) {
	h := newMCPHarness(t)
	winWS := filepath.Join(t.TempDir(), "iOSApp")
	if err := os.MkdirAll(winWS, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	// 1. Screenshot without save_to returns native image content block.
	res := callToolJSON(t, h.srv, 1, "mac_sim_screenshot", map[string]any{
		"udid": "CCCCCCCC-2222-2222-2222-222222222222",
	})
	if res.IsError {
		t.Fatalf("mac_sim_screenshot failed: %+v", res)
	}
	var imgBlock *ContentBlock
	for i := range res.Content {
		if res.Content[i].Type == "image" {
			imgBlock = &res.Content[i]
			break
		}
	}
	if imgBlock == nil {
		t.Fatalf("missing image content block in %+v", res.Content)
	}
	if imgBlock.MimeType != "image/png" {
		t.Fatalf("mimeType = %q, want image/png", imgBlock.MimeType)
	}
	decoded, err := base64.StdEncoding.DecodeString(imgBlock.Data)
	if err != nil {
		t.Fatalf("invalid base64 image data: %v", err)
	}
	if !bytes.Equal(decoded, h.sim.screenshotBytes) {
		t.Fatalf("decoded PNG bytes mismatch: got %q, want %q", decoded, h.sim.screenshotBytes)
	}

	// 2. save_to outside workspace_path is rejected without creating the file.
	outside := filepath.Join(t.TempDir(), "escape.png")
	errOutside := callToolJSON(t, h.srv, 2, "mac_sim_screenshot", map[string]any{
		"udid":           "booted",
		"workspace_path": winWS,
		"save_to":        outside,
	})
	if !errOutside.IsError {
		t.Fatalf("expected save_to outside workspace_path to return isError=true")
	}
	if _, statErr := os.Stat(outside); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("outside screenshot file must not be created, statErr=%v", statErr)
	}

	// 3. save_to inside workspace_path succeeds, then overwrite=false refuses clobbering.
	inWS := filepath.Join(winWS, "artifacts", "sim.png")
	okSave := callToolJSON(t, h.srv, 3, "mac_sim_screenshot", map[string]any{
		"udid":           "booted",
		"workspace_path": winWS,
		"save_to":        inWS,
	})
	if okSave.IsError {
		t.Fatalf("expected valid save_to to succeed, got %+v", okSave)
	}
	if savedData, err := os.ReadFile(inWS); err != nil || !bytes.Equal(savedData, h.sim.screenshotBytes) {
		t.Fatalf("saved screenshot mismatch: err=%v len=%d", err, len(savedData))
	}

	if err := os.WriteFile(inWS, []byte("keep-me"), 0o644); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}
	refuseOverwrite := callToolJSON(t, h.srv, 4, "mac_sim_screenshot", map[string]any{
		"udid":           "booted",
		"workspace_path": winWS,
		"save_to":        inWS,
	})
	if !refuseOverwrite.IsError {
		t.Fatalf("expected overwrite=false default to refuse overwriting existing file")
	}
	if kept, _ := os.ReadFile(inWS); string(kept) != "keep-me" {
		t.Fatalf("existing screenshot was overwritten when overwrite=false")
	}
}

func TestMCPAutoSyncThenExecAndRemainingTools(t *testing.T) {
	h := newMCPHarness(t)
	winWS := filepath.Join(t.TempDir(), "ProjectX")
	if err := os.MkdirAll(filepath.Join(winWS, "DerivedData", "MyApp.app"), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(filepath.Join(winWS, "hello.txt"), []byte("synced-value\n"), 0o644); err != nil {
		t.Fatalf("write hello.txt: %v", err)
	}

	// 1. mac_status
	statusRes := callToolJSON(t, h.srv, 1, "mac_status", map[string]any{})
	if statusRes.IsError || !strings.Contains(statusRes.Content[0].Text, "mac-studio.local") {
		t.Fatalf("mac_status failed: %+v", statusRes)
	}

	// 2. mac_exec with auto_sync=true (omitted, defaults to true) syncs hello.txt then reads it on Mac.
	cmdStr := "cat hello.txt"
	if runtime.GOOS == "windows" {
		cmdStr = "type hello.txt"
	}
	execRes := callToolJSON(t, h.srv, 2, "mac_exec", map[string]any{
		"workspace_path": winWS,
		"command":        cmdStr,
		"wait_ms":        5000,
	})
	if execRes.IsError {
		t.Fatalf("mac_exec failed: %+v", execRes)
	}
	var execPayload struct {
		Sync   *protocol.SyncApplyResult `json:"sync"`
		Status protocol.JobStatus        `json:"status"`
		Output string                    `json:"output"`
		JobID  string                    `json:"job_id"`
	}
	if err := json.Unmarshal([]byte(execRes.Content[0].Text), &execPayload); err != nil {
		t.Fatalf("decode mac_exec JSON: %v (raw=%s)", err, execRes.Content[0].Text)
	}
	if execPayload.Sync == nil || execPayload.Sync.Uploaded != 1 {
		t.Fatalf("expected auto_sync to upload 1 file, got %+v", execPayload.Sync)
	}
	if execPayload.Status != protocol.JobSucceeded || !strings.Contains(execPayload.Output, "synced-value") {
		t.Fatalf("unexpected mac_exec payload: %+v", execPayload)
	}

	// 3. mac_job_logs and mac_job_cancel on a running job.
	sleepCmd := "sleep 5"
	if runtime.GOOS == "windows" {
		sleepCmd = "ping -n 6 127.0.0.1 >nul"
	}
	bgExec := callToolJSON(t, h.srv, 3, "mac_exec", map[string]any{
		"workspace_path": winWS,
		"command":        sleepCmd,
		"auto_sync":      false,
		"wait_ms":        10,
	})
	if bgExec.IsError {
		t.Fatalf("bg mac_exec failed: %+v", bgExec)
	}
	var bgJob protocol.JobInfo
	if err := json.Unmarshal([]byte(bgExec.Content[0].Text), &bgJob); err != nil {
		t.Fatalf("decode bg job: %v", err)
	}
	if bgJob.Status != protocol.JobRunning {
		t.Fatalf("expected running status, got %s", bgJob.Status)
	}

	// 409 Conflict via mac_exec while bg job holds workspace lock.
	conflictRes := callToolJSON(t, h.srv, 4, "mac_exec", map[string]any{
		"workspace_path": winWS,
		"command":        "echo busy",
		"auto_sync":      false,
	})
	if !conflictRes.IsError || !strings.Contains(conflictRes.Content[0].Text, bgJob.JobID) {
		t.Fatalf("expected 409 conflict referencing %s, got %+v", bgJob.JobID, conflictRes)
	}

	logsRes := callToolJSON(t, h.srv, 5, "mac_job_logs", map[string]any{
		"job_id": bgJob.JobID,
	})
	if logsRes.IsError {
		t.Fatalf("mac_job_logs failed: %+v", logsRes)
	}

	cancelRes := callToolJSON(t, h.srv, 6, "mac_job_cancel", map[string]any{
		"job_id": bgJob.JobID,
	})
	if cancelRes.IsError || !strings.Contains(cancelRes.Content[0].Text, "cancelled") {
		t.Fatalf("mac_job_cancel failed: %+v", cancelRes)
	}

	// 4. mac_artifacts list + pull
	wsID := security.DeriveWorkspaceID(winWS)
	if err := os.WriteFile(filepath.Join(h.daemonCfg.WorkspaceRoot, wsID, "build.dmg"), []byte("dmg-bytes"), 0o644); err != nil {
		t.Fatalf("write remote dmg: %v", err)
	}
	artList := callToolJSON(t, h.srv, 7, "mac_artifacts", map[string]any{
		"workspace_path": winWS,
		"action":         "list",
		"glob":           "**/*.dmg",
	})
	if artList.IsError || !strings.Contains(artList.Content[0].Text, "build.dmg") {
		t.Fatalf("mac_artifacts list failed: %+v", artList)
	}
	artPull := callToolJSON(t, h.srv, 8, "mac_artifacts", map[string]any{
		"workspace_path": winWS,
		"action":         "pull",
		"remote_path":    "build.dmg",
		"save_to":        filepath.Join(winWS, "pulled.dmg"),
	})
	if artPull.IsError {
		t.Fatalf("mac_artifacts pull failed: %+v", artPull)
	}
	if pulled, err := os.ReadFile(filepath.Join(winWS, "pulled.dmg")); err != nil || string(pulled) != "dmg-bytes" {
		t.Fatalf("pulled artifact mismatch: err=%v data=%q", err, string(pulled))
	}

	// 5. mac_sim_list, mac_sim_run (auto-selects Booted iPhone 16 Pro over Booted iPad Pro & Shutdown iPhone 15), mac_sim_control, mac_sim_logs
	simList := callToolJSON(t, h.srv, 9, "mac_sim_list", map[string]any{})
	if simList.IsError || !strings.Contains(simList.Content[0].Text, "iPhone 16 Pro") {
		t.Fatalf("mac_sim_list failed: %+v", simList)
	}

	// Prepare dummy .app dir on Mac workspace for install.
	if err := os.MkdirAll(filepath.Join(h.daemonCfg.WorkspaceRoot, wsID, "DerivedData", "MyApp.app"), 0o755); err != nil {
		t.Fatalf("MkdirAll MyApp.app: %v", err)
	}
	simRun := callToolJSON(t, h.srv, 10, "mac_sim_run", map[string]any{
		"workspace_path": winWS,
		"app_path":       "DerivedData/MyApp.app",
		"bundle_id":      "com.example.MyApp",
	})
	if simRun.IsError {
		t.Fatalf("mac_sim_run failed: %+v", simRun)
	}
	var runSummary struct {
		UDID     string `json:"udid"`
		BundleID string `json:"bundle_id"`
		PID      int    `json:"pid"`
	}
	if err := json.Unmarshal([]byte(simRun.Content[0].Text), &runSummary); err != nil {
		t.Fatalf("decode mac_sim_run summary: %v", err)
	}
	if runSummary.UDID != "CCCCCCCC-2222-2222-2222-222222222222" || runSummary.PID != 8888 {
		t.Fatalf("expected Booted iPhone 16 Pro UDID and PID 8888, got %+v", runSummary)
	}

	simCtrl := callToolJSON(t, h.srv, 11, "mac_sim_control", map[string]any{
		"action":    "terminate",
		"udid":      runSummary.UDID,
		"bundle_id": "com.example.MyApp",
	})
	if simCtrl.IsError {
		t.Fatalf("mac_sim_control failed: %+v", simCtrl)
	}

	simLogs := callToolJSON(t, h.srv, 12, "mac_sim_logs", map[string]any{
		"udid":      runSummary.UDID,
		"bundle_id": "com.example.MyApp",
	})
	if simLogs.IsError || !strings.Contains(simLogs.Content[0].Text, "App launched") || !strings.Contains(simLogs.Content[0].Text, "MyApp-2026-11-28.ips") {
		t.Fatalf("mac_sim_logs failed: %+v", simLogs)
	}

	// 6. Verify mac_sim_run falls back to first available Shutdown iPhone when no iPhone is Booted.
	h.sim.devices = []protocol.SimulatorDevice{
		{UDID: "AAAAAAAA-0000-0000-0000-000000000001", Name: "iPad Pro", Runtime: "iOS 18.2", State: "Booted", IsAvailable: true},
		{UDID: "BBBBBBBB-1111-1111-1111-111111111111", Name: "iPhone 15", Runtime: "iOS 18.0", State: "Shutdown", IsAvailable: true},
	}
	fallbackRun := callToolJSON(t, h.srv, 13, "mac_sim_run", map[string]any{
		"bundle_id": "com.example.MyApp",
	})
	if fallbackRun.IsError {
		t.Fatalf("mac_sim_run fallback failed: %+v", fallbackRun)
	}
	var fallbackSummary struct {
		UDID      string `json:"udid"`
		Installed bool   `json:"installed"`
	}
	if err := json.Unmarshal([]byte(fallbackRun.Content[0].Text), &fallbackSummary); err != nil {
		t.Fatalf("decode fallback summary: %v", err)
	}
	if fallbackSummary.UDID != "BBBBBBBB-1111-1111-1111-111111111111" || fallbackSummary.Installed {
		t.Fatalf("expected Shutdown iPhone 15 fallback with Installed=false, got %+v", fallbackSummary)
	}
}
