package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/mac-agent/mac-agent/internal/client"
	"github.com/mac-agent/mac-agent/internal/config"
	"github.com/mac-agent/mac-agent/internal/daemon"
	"github.com/mac-agent/mac-agent/internal/envmgr"
	"github.com/mac-agent/mac-agent/internal/jobs"
	"github.com/mac-agent/mac-agent/internal/lease"
	"github.com/mac-agent/mac-agent/internal/protocol"
	"github.com/mac-agent/mac-agent/internal/recording"
	"github.com/mac-agent/mac-agent/internal/security"
	"github.com/mac-agent/mac-agent/internal/syncer"
)

type headerCaptureRoundTripper struct {
	base    http.RoundTripper
	mu      sync.Mutex
	headers []http.Header
	paths   []string
}

func (rt *headerCaptureRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.mu.Lock()
	rt.headers = append(rt.headers, req.Header.Clone())
	rt.paths = append(rt.paths, req.Method+" "+req.URL.Path)
	rt.mu.Unlock()
	return rt.base.RoundTrip(req)
}

func (rt *headerCaptureRoundTripper) reset() {
	rt.mu.Lock()
	rt.headers = nil
	rt.paths = nil
	rt.mu.Unlock()
}

func (rt *headerCaptureRoundTripper) lastHeader() (string, http.Header) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if len(rt.headers) == 0 {
		return "", nil
	}
	return rt.paths[len(rt.paths)-1], rt.headers[len(rt.headers)-1]
}

type v3MCPHarness struct {
	daemonCfg config.DaemonConfig
	sim       *mockSimulator
	leases    *lease.Manager
	jobMgr    *jobs.Manager
	cli       *client.Client
	srv       *Server
	capture   *headerCaptureRoundTripper
	logBuf    syncBuffer
}

func newV3MCPHarness(t *testing.T, cfgMod func(*config.DaemonConfig), sims []protocol.SimulatorDevice) *v3MCPHarness {
	t.Helper()
	base := t.TempDir()
	wsRoot := filepath.Join(base, "mac-workspaces")
	stateDir := filepath.Join(base, "mac-state")
	binDir := filepath.Join(base, "bin")
	for _, d := range []string{wsRoot, stateDir, binDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("MkdirAll(%q): %v", d, err)
		}
	}
	installMCPTestTool(t, binDir, "xcrun")
	installMCPTestTool(t, binDir, "screencapture")
	installMCPTestTool(t, binDir, "brew")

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
		ExtraEnv:                map[string]string{mcpHelperEnvKey: "1"},
		MaxRecordingSec:         30,
		RecordingRetentionCount: 10,
		RecordingRetentionDays:  7,
		MaxConcurrentJobs:       2,
		MaxQueuedJobs:           5,
		MaxQueueWaitSec:         60,
		DefaultLeaseTTLSec:      180,
		MaxLeaseTTLSec:          1800,
	}
	if cfgMod != nil {
		cfgMod(&dcfg)
	}

	envStore := jobs.NewEnvStore(dcfg.ExtraPath, dcfg.ExtraEnv)
	audit := security.NewAuditLogger(stateDir)
	locks := jobs.NewLockManager()
	store := syncer.NewStore(wsRoot, stateDir)
	jobMgr := jobs.NewManager(wsRoot, stateDir, locks, envStore.Snapshot(), dcfg.DefaultTimeoutSec, dcfg.MaxTimeoutSec, dcfg.JobRetentionCount, dcfg.JobRetentionDays)
	jobMgr.SetEnvStore(envStore)

	if sims == nil {
		sims = []protocol.SimulatorDevice{
			{UDID: "SIM-AAAA1111-1111-1111-1111-111111111111", Name: "iPhone 16 Pro", Runtime: "iOS 18.2", State: "Booted", IsAvailable: true},
			{UDID: "SIM-BBBB2222-2222-2222-2222-222222222222", Name: "iPhone 15", Runtime: "iOS 18.0", State: "Shutdown", IsAvailable: true},
		}
	}
	sim := &mockSimulator{
		devices:         sims,
		screenshotBytes: []byte("\x89PNG\r\n\x1a\nv3-sim-shot"),
		logsResp:        protocol.SimLogsResponse{Logs: "v3-logs\n"},
	}

	doctor := envmgr.NewDoctor(dcfg, envStore, &mockMCPDoctorRunner{}, sim, nil, nil, nil)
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
	simUI := &mockMCPSimUI{}
	simDebug := &mockMCPSimDebug{}
	recordings := recording.NewManager(stateDir, envStore, &mockMCPFFmpegRunner{
		pngData: []byte("\x89PNG\r\n\x1a\nv3-frame"),
	}, dcfg.MaxRecordingSec, dcfg.RecordingRetentionCount, dcfg.RecordingRetentionDays)
	devices := &mockMCPDeviceDriver{
		screenshotData: []byte("\x89PNG\r\n\x1a\nv3-device"),
	}
	signingMgr := &mockMCPSigningManager{stateDir: stateDir}
	desk := &mockMCPDesktopDriver{
		status: protocol.DesktopStatus{
			ScreenLocked:           false,
			AccessibilityGranted:   true,
			ScreenRecordingGranted: true,
			ResponsibleBinary:      "~/.local/bin/mac-agentd",
		},
		screenshotData: []byte("\x89PNG\r\n\x1a\nv3-desktop"),
	}
	leases := lease.NewManager(dcfg.DefaultLeaseTTLSec, dcfg.MaxLeaseTTLSec)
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
		Leases:     leases,
	})

	t.Cleanup(func() {
		jobMgr.CancelAllActiveAndQueued(context.Background())
		recordings.StopAllActive(context.Background())
	})

	capture := &headerCaptureRoundTripper{base: &handlerRoundTripper{handler: handler}}
	cli := client.NewWithHTTPClient(config.ClientConfig{
		URL:   "http://mac-studio.local:7820",
		Token: testToken,
	}, &http.Client{Transport: capture})

	h := &v3MCPHarness{
		daemonCfg: dcfg,
		sim:       sim,
		leases:    leases,
		jobMgr:    jobMgr,
		cli:       cli,
		capture:   capture,
	}
	h.srv = NewServer("mac-agent", "0.3.0", &h.logBuf)
	RegisterMacAgentTools(h.srv, cli)
	return h
}

func TestV3MCPToolsListIncludesMacLeaseAndV3Parameters(t *testing.T) {
	h := newV3MCPHarness(t, nil, nil)

	resps := runSession(t, h.srv, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if len(resps) != 1 || resps[0].Error != nil {
		t.Fatalf("tools/list failed: %+v", resps)
	}
	var listPayload struct {
		Tools []ToolDef `json:"tools"`
	}
	if err := json.Unmarshal(resps[0].Result, &listPayload); err != nil {
		t.Fatalf("decode tools/list: %v", err)
	}

	if len(listPayload.Tools) != 22 {
		t.Fatalf("tool count = %d, want 22", len(listPayload.Tools))
	}

	byName := make(map[string]ToolDef, len(listPayload.Tools))
	names := make([]string, 0, len(listPayload.Tools))
	for _, tool := range listPayload.Tools {
		byName[tool.Name] = tool
		names = append(names, tool.Name)
	}
	sort.Strings(names)

	leaseTool, ok := byName["mac_lease"]
	if !ok {
		t.Fatalf("missing mac_lease tool in tools/list: %v", names)
	}
	leaseProps, _ := leaseTool.InputSchema["properties"].(map[string]any)
	for _, reqProp := range []string{"action", "resource", "target", "owner", "ttl_sec", "boot", "device_name", "force", "lease_id"} {
		if _, exists := leaseProps[reqProp]; !exists {
			t.Fatalf("mac_lease schema missing property %q", reqProp)
		}
	}

	hardwareTools := []string{
		"mac_sim_run",
		"mac_sim_control",
		"mac_sim_screenshot",
		"mac_sim_logs",
		"mac_sim_ui",
		"mac_sim_debug",
		"mac_sim_record",
		"mac_device",
		"mac_desktop_capture",
		"mac_desktop_control",
	}
	for _, toolName := range hardwareTools {
		tool, exists := byName[toolName]
		if !exists {
			t.Fatalf("missing hardware tool %q", toolName)
		}
		props, _ := tool.InputSchema["properties"].(map[string]any)
		lidProp, hasLID := props["lease_id"].(map[string]any)
		if !hasLID || lidProp["type"] != "string" {
			t.Fatalf("tool %q missing string lease_id property: %+v", toolName, props["lease_id"])
		}
	}

	for _, queuedToolName := range []string{"mac_exec", "mac_env_install"} {
		tool := byName[queuedToolName]
		props, _ := tool.InputSchema["properties"].(map[string]any)
		qpProp, hasQP := props["queue_policy"].(map[string]any)
		if !hasQP || qpProp["type"] != "string" {
			t.Fatalf("tool %q missing queue_policy property: %+v", queuedToolName, props["queue_policy"])
		}
	}

	if !strings.Contains(strings.ToLower(byName["mac_job_logs"].Description), "queued") {
		t.Fatalf("mac_job_logs description should mention queued jobs, got %q", byName["mac_job_logs"].Description)
	}
}

func TestV3MCPLeaseLifecycleForwardingAndErrorFormatting(t *testing.T) {
	h := newV3MCPHarness(t, nil, nil)

	// 1. mac_lease list initially empty
	listRes0 := callToolJSON(t, h.srv, 1, "mac_lease", map[string]any{"action": "list"})
	if listRes0.IsError {
		t.Fatalf("mac_lease list failed: %+v", listRes0)
	}
	var listPayload0 struct {
		Leases []protocol.LeaseInfo `json:"leases"`
	}
	if err := json.Unmarshal([]byte(listRes0.Content[0].Text), &listPayload0); err != nil || len(listPayload0.Leases) != 0 {
		t.Fatalf("unexpected initial list payload: err=%v text=%s", err, listRes0.Content[0].Text)
	}

	// 2. mac_lease acquire desktop (defaults owner to mcp-client-<pid>)
	acqDesk := callToolJSON(t, h.srv, 2, "mac_lease", map[string]any{
		"action":   "acquire",
		"resource": "desktop",
	})
	if acqDesk.IsError {
		t.Fatalf("mac_lease acquire desktop failed: %+v", acqDesk)
	}
	var deskLease protocol.LeaseInfo
	if err := json.Unmarshal([]byte(acqDesk.Content[0].Text), &deskLease); err != nil {
		t.Fatalf("decode deskLease: %v", err)
	}
	if deskLease.LeaseID == "" || deskLease.Resource != "desktop" || !strings.HasPrefix(deskLease.Owner, "mcp-client-") {
		t.Fatalf("unexpected deskLease: %+v", deskLease)
	}

	// 3. Unleased mac_desktop_control -> structured 409 resource_leased error with details + hint (no lease_id leak)
	unleasedCtrl := callToolJSON(t, h.srv, 3, "mac_desktop_control", map[string]any{
		"action": "click",
		"x":      10.0,
		"y":      20.0,
	})
	if !unleasedCtrl.IsError {
		t.Fatalf("expected unleased mac_desktop_control to fail")
	}
	if strings.Contains(unleasedCtrl.Content[0].Text, deskLease.LeaseID) {
		t.Fatalf("409 resource_leased leaked secret lease_id!")
	}
	var errPayload struct {
		Code    string         `json:"code"`
		Message string         `json:"message"`
		Details map[string]any `json:"details"`
		Hint    string         `json:"hint"`
	}
	if err := json.Unmarshal([]byte(unleasedCtrl.Content[0].Text), &errPayload); err != nil {
		t.Fatalf("expected JSON error payload, got %q (%v)", unleasedCtrl.Content[0].Text, err)
	}
	if errPayload.Code != "resource_leased" || errPayload.Details["resource"] != "desktop" || errPayload.Hint == "" {
		t.Fatalf("unexpected 409 resource_leased payload: %+v", errPayload)
	}

	// 4. mac_desktop_control with lease_id forwards header and succeeds
	h.capture.reset()
	leasedCtrl := callToolJSON(t, h.srv, 4, "mac_desktop_control", map[string]any{
		"action":   "click",
		"x":        10.0,
		"y":        20.0,
		"lease_id": deskLease.LeaseID,
	})
	if leasedCtrl.IsError {
		t.Fatalf("leased mac_desktop_control failed: %+v", leasedCtrl)
	}
	_, lastHdr := h.capture.lastHeader()
	if got := lastHdr.Get(lease.HeaderName); got != deskLease.LeaseID {
		t.Fatalf("desktop_control header %s = %q, want %q", lease.HeaderName, got, deskLease.LeaseID)
	}

	// 5. Renew & release desktop lease; passing released lease_id fails closed with structured 409 lease_expired.
	renewRes := callToolJSON(t, h.srv, 5, "mac_lease", map[string]any{
		"action":   "renew",
		"lease_id": deskLease.LeaseID,
		"ttl_sec":  300,
	})
	if renewRes.IsError {
		t.Fatalf("mac_lease renew failed: %+v", renewRes)
	}
	var renewed protocol.LeaseInfo
	if err := json.Unmarshal([]byte(renewRes.Content[0].Text), &renewed); err != nil || renewed.TTLSec != 300 {
		t.Fatalf("unexpected renew result: err=%v text=%s", err, renewRes.Content[0].Text)
	}

	relRes := callToolJSON(t, h.srv, 6, "mac_lease", map[string]any{
		"action":   "release",
		"lease_id": deskLease.LeaseID,
	})
	if relRes.IsError || !strings.Contains(relRes.Content[0].Text, `"ok": true`) {
		t.Fatalf("mac_lease release failed: %+v", relRes)
	}

	expiredCtrl := callToolJSON(t, h.srv, 7, "mac_desktop_control", map[string]any{
		"action":   "click",
		"x":        10.0,
		"y":        20.0,
		"lease_id": deskLease.LeaseID,
	})
	if !expiredCtrl.IsError || !strings.Contains(expiredCtrl.Content[0].Text, `"lease_expired"`) || !strings.Contains(expiredCtrl.Content[0].Text, `"hint"`) {
		t.Fatalf("expected 409 lease_expired structured error after release, got %+v", expiredCtrl)
	}

	// Verify mac_desktop_capture also forwards lease_id.
	acqDesk2 := callToolJSON(t, h.srv, 701, "mac_lease", map[string]any{
		"action":   "acquire",
		"resource": "desktop",
		"owner":    "desk-cap-agent",
	})
	if acqDesk2.IsError {
		t.Fatalf("mac_lease acquire desktop 2 failed: %+v", acqDesk2)
	}
	var deskLease2 protocol.LeaseInfo
	_ = json.Unmarshal([]byte(acqDesk2.Content[0].Text), &deskLease2)
	h.capture.reset()
	if capRes := callToolJSON(t, h.srv, 702, "mac_desktop_capture", map[string]any{
		"action":   "windows",
		"lease_id": deskLease2.LeaseID,
	}); capRes.IsError {
		t.Fatalf("mac_desktop_capture with lease_id failed: %+v", capRes)
	}
	if _, capHdr := h.capture.lastHeader(); capHdr.Get(lease.HeaderName) != deskLease2.LeaseID {
		t.Fatalf("mac_desktop_capture header %s = %q, want %q", lease.HeaderName, capHdr.Get(lease.HeaderName), deskLease2.LeaseID)
	}
	_ = callToolJSON(t, h.srv, 703, "mac_lease", map[string]any{"action": "release", "lease_id": deskLease2.LeaseID})

	// 7. Simulator auto-allocate lease -> mac_sim_ui & mac_sim_run (omitting udid!) forward lease_id and auto-target SIM-1
	acqSim1 := callToolJSON(t, h.srv, 8, "mac_lease", map[string]any{
		"action":   "acquire",
		"resource": "simulator",
		"owner":    "agent-sim-1",
	})
	if acqSim1.IsError {
		t.Fatalf("mac_lease acquire sim1 failed: %+v", acqSim1)
	}
	var simLease1 protocol.LeaseInfo
	if err := json.Unmarshal([]byte(acqSim1.Content[0].Text), &simLease1); err != nil {
		t.Fatalf("decode simLease1: %v", err)
	}
	if simLease1.Target != "SIM-AAAA1111-1111-1111-1111-111111111111" {
		t.Fatalf("simLease1.Target = %q, want SIM-AAAA", simLease1.Target)
	}

	h.capture.reset()
	uiRes := callToolJSON(t, h.srv, 9, "mac_sim_ui", map[string]any{
		"action":   "describe_ui",
		"lease_id": simLease1.LeaseID,
	})
	if uiRes.IsError {
		t.Fatalf("mac_sim_ui with lease_id failed: %+v", uiRes)
	}
	_, uiHdr := h.capture.lastHeader()
	if got := uiHdr.Get(lease.HeaderName); got != simLease1.LeaseID {
		t.Fatalf("mac_sim_ui header %s = %q, want %q", lease.HeaderName, got, simLease1.LeaseID)
	}

	// mac_sim_run WITH lease_id and WITHOUT udid targets simLease1.Target via "booted"!
	h.capture.reset()
	simRunLeased := callToolJSON(t, h.srv, 10, "mac_sim_run", map[string]any{
		"bundle_id": "com.example.App",
		"lease_id":  simLease1.LeaseID,
	})
	if simRunLeased.IsError {
		t.Fatalf("mac_sim_run with lease_id failed: %+v", simRunLeased)
	}
	var runLeasedSummary struct {
		UDID string `json:"udid"`
	}
	if err := json.Unmarshal([]byte(simRunLeased.Content[0].Text), &runLeasedSummary); err != nil {
		t.Fatalf("decode runLeasedSummary: %v", err)
	}
	if runLeasedSummary.UDID != simLease1.Target {
		t.Fatalf("mac_sim_run with lease_id ran on %q, want leased %q", runLeasedSummary.UDID, simLease1.Target)
	}
	_, runHdr := h.capture.lastHeader()
	if got := runHdr.Get(lease.HeaderName); got != simLease1.LeaseID {
		t.Fatalf("mac_sim_run header %s = %q, want %q", lease.HeaderName, got, simLease1.LeaseID)
	}

	// Verify remaining simulator hardware tools forward lease_id cleanly.
	for _, tc := range []struct {
		name string
		args map[string]any
	}{
		{"mac_sim_control", map[string]any{"action": "boot", "udid": "booted", "lease_id": simLease1.LeaseID}},
		{"mac_sim_screenshot", map[string]any{"udid": "booted", "lease_id": simLease1.LeaseID}},
		{"mac_sim_logs", map[string]any{"udid": "booted", "lease_id": simLease1.LeaseID}},
		{"mac_sim_debug", map[string]any{"udid": "booted", "action": "appearance", "appearance": "dark", "lease_id": simLease1.LeaseID}},
	} {
		h.capture.reset()
		res := callToolJSON(t, h.srv, 1001, tc.name, tc.args)
		if res.IsError {
			t.Fatalf("%s with lease_id failed: %+v", tc.name, res)
		}
		if _, hdr := h.capture.lastHeader(); hdr.Get(lease.HeaderName) != simLease1.LeaseID {
			t.Fatalf("%s header %s = %q, want %q", tc.name, lease.HeaderName, hdr.Get(lease.HeaderName), simLease1.LeaseID)
		}
	}
	recStart := callToolJSON(t, h.srv, 1002, "mac_sim_record", map[string]any{
		"action":   "start",
		"udid":     "booted",
		"lease_id": simLease1.LeaseID,
	})
	if recStart.IsError {
		t.Fatalf("mac_sim_record start with lease_id failed: %+v", recStart)
	}
	var simRec protocol.RecordingInfo
	_ = json.Unmarshal([]byte(recStart.Content[0].Text), &simRec)
	h.capture.reset()
	recStop := callToolJSON(t, h.srv, 1003, "mac_sim_record", map[string]any{
		"action":       "stop",
		"recording_id": simRec.RecordingID,
		"lease_id":     simLease1.LeaseID,
	})
	if recStop.IsError {
		t.Fatalf("mac_sim_record stop with lease_id failed: %+v", recStop)
	}
	if _, stopHdr := h.capture.lastHeader(); stopHdr.Get(lease.HeaderName) != simLease1.LeaseID {
		t.Fatalf("mac_sim_record stop header %s = %q, want %q", lease.HeaderName, stopHdr.Get(lease.HeaderName), simLease1.LeaseID)
	}

	// 8. Unleased mac_sim_run WITHOUT udid avoids leased SIM-1 and picks unleased SIM-2!
	simRunUnleased := callToolJSON(t, h.srv, 11, "mac_sim_run", map[string]any{
		"bundle_id": "com.example.Other",
	})
	if simRunUnleased.IsError {
		t.Fatalf("unleased mac_sim_run avoiding SIM-1 failed: %+v", simRunUnleased)
	}
	var runUnleasedSummary struct {
		UDID string `json:"udid"`
	}
	if err := json.Unmarshal([]byte(simRunUnleased.Content[0].Text), &runUnleasedSummary); err != nil {
		t.Fatalf("decode runUnleasedSummary: %v", err)
	}
	if runUnleasedSummary.UDID != "SIM-BBBB2222-2222-2222-2222-222222222222" {
		t.Fatalf("unleased mac_sim_run chose %q, want unleased SIM-BBBB", runUnleasedSummary.UDID)
	}

	// 9. Acquire 2nd simulator lease; 3rd acquire hits pool exhaustion with details.active & details.hint
	acqSim2 := callToolJSON(t, h.srv, 12, "mac_lease", map[string]any{
		"action":   "acquire",
		"resource": "simulator",
		"owner":    "agent-sim-2",
	})
	if acqSim2.IsError {
		t.Fatalf("mac_lease acquire sim2 failed: %+v", acqSim2)
	}
	acqSim3 := callToolJSON(t, h.srv, 13, "mac_lease", map[string]any{
		"action":   "acquire",
		"resource": "simulator",
		"owner":    "agent-sim-3",
	})
	if !acqSim3.IsError {
		t.Fatalf("expected 3rd simulator lease acquire to fail with pool exhausted")
	}
	var poolErr struct {
		Code    string         `json:"code"`
		Details map[string]any `json:"details"`
		Hint    string         `json:"hint"`
	}
	if err := json.Unmarshal([]byte(acqSim3.Content[0].Text), &poolErr); err != nil {
		t.Fatalf("decode poolErr: %v (%s)", err, acqSim3.Content[0].Text)
	}
	if poolErr.Code != "resource_leased" || poolErr.Details["active"] == nil || poolErr.Details["hint"] == nil || poolErr.Hint == "" {
		t.Fatalf("pool exhaustion must include code, details.active, details.hint, and top-level hint; got %+v", poolErr)
	}

	// Unleased mac_sim_run when EVERY simulator is leased surfaces 409 resource_leased cleanly.
	allLeasedRun := callToolJSON(t, h.srv, 14, "mac_sim_run", map[string]any{
		"bundle_id": "com.example.App",
	})
	if !allLeasedRun.IsError || !strings.Contains(allLeasedRun.Content[0].Text, `"resource_leased"`) {
		t.Fatalf("expected 409 resource_leased when all simulators are leased, got %+v", allLeasedRun)
	}

	// 10. Physical device lease + lease_id forwarding on mac_device
	acqDev := callToolJSON(t, h.srv, 15, "mac_lease", map[string]any{
		"action":   "acquire",
		"resource": "device",
		"target":   "DEV-1",
		"owner":    "agent-dev",
	})
	if acqDev.IsError {
		t.Fatalf("mac_lease acquire device failed: %+v", acqDev)
	}
	var devLease protocol.LeaseInfo
	if err := json.Unmarshal([]byte(acqDev.Content[0].Text), &devLease); err != nil {
		t.Fatalf("decode devLease: %v", err)
	}
	if unleasedDev := callToolJSON(t, h.srv, 16, "mac_device", map[string]any{
		"action":    "launch",
		"device_id": "DEV-1",
		"bundle_id": "com.example.App",
	}); !unleasedDev.IsError || !strings.Contains(unleasedDev.Content[0].Text, `"resource_leased"`) {
		t.Fatalf("expected 409 resource_leased on unleased mac_device, got %+v", unleasedDev)
	}
	h.capture.reset()
	leasedDev := callToolJSON(t, h.srv, 17, "mac_device", map[string]any{
		"action":    "launch",
		"device_id": "DEV-1",
		"bundle_id": "com.example.App",
		"lease_id":  devLease.LeaseID,
	})
	if leasedDev.IsError {
		t.Fatalf("leased mac_device launch failed: %+v", leasedDev)
	}
	_, devHdr := h.capture.lastHeader()
	if got := devHdr.Get(lease.HeaderName); got != devLease.LeaseID {
		t.Fatalf("mac_device header %s = %q, want %q", lease.HeaderName, got, devLease.LeaseID)
	}
}

func TestV3MCPQueuePolicyAndStatusVisibility(t *testing.T) {
	h := newV3MCPHarness(t, func(c *config.DaemonConfig) {
		c.MaxConcurrentJobs = 1
		c.MaxQueuedJobs = 1
		c.MaxQueueWaitSec = 60
	}, nil)

	ws1 := filepath.Join(t.TempDir(), "ws1")
	ws2 := filepath.Join(t.TempDir(), "ws2")
	ws3 := filepath.Join(t.TempDir(), "ws3")
	for _, ws := range []string{ws1, ws2, ws3} {
		if err := os.MkdirAll(ws, 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
	}

	sleepCmd := "sleep 5"
	if runtime.GOOS == "windows" {
		sleepCmd = "ping -n 6 127.0.0.1 >nul"
	}

	// 1. Occupy the single concurrent build slot.
	j1Res := callToolJSON(t, h.srv, 1, "mac_exec", map[string]any{
		"workspace_path": ws1,
		"command":        sleepCmd,
		"auto_sync":      false,
		"wait_ms":        10,
	})
	if j1Res.IsError {
		t.Fatalf("job 1 mac_exec failed: %+v", j1Res)
	}

	// 2. fail_fast returns structured 429 concurrency_busy.
	ffRes := callToolJSON(t, h.srv, 2, "mac_exec", map[string]any{
		"workspace_path": ws2,
		"command":        "echo ff",
		"auto_sync":      false,
		"queue_policy":   "fail_fast",
	})
	if !ffRes.IsError || !strings.Contains(ffRes.Content[0].Text, `"concurrency_busy"`) {
		t.Fatalf("expected structured concurrency_busy error, got %+v", ffRes)
	}

	envFF := callToolJSON(t, h.srv, 3, "mac_env_install", map[string]any{
		"manager":      "brew",
		"packages":     []string{"ffmpeg"},
		"queue_policy": "fail_fast",
	})
	if !envFF.IsError || !strings.Contains(envFF.Content[0].Text, `"concurrency_busy"`) {
		t.Fatalf("expected structured concurrency_busy from mac_env_install, got %+v", envFF)
	}

	// 3. queue_policy="wait" queues job 2 with status="queued", queue_position=1.
	qRes := callToolJSON(t, h.srv, 4, "mac_exec", map[string]any{
		"workspace_path": ws2,
		"command":        "echo queued-ok",
		"auto_sync":      false,
		"queue_policy":   "wait",
		"wait_ms":        0,
	})
	if qRes.IsError {
		t.Fatalf("queued mac_exec failed: %+v", qRes)
	}
	var queuedJob protocol.JobInfo
	if err := json.Unmarshal([]byte(qRes.Content[0].Text), &queuedJob); err != nil {
		t.Fatalf("decode queuedJob: %v", err)
	}
	if queuedJob.Status != protocol.JobQueued || queuedJob.QueuePosition != 1 {
		t.Fatalf("unexpected queuedJob: %+v", queuedJob)
	}

	// 4. Queue overflow -> structured 429 queue_full.
	fullRes := callToolJSON(t, h.srv, 5, "mac_exec", map[string]any{
		"workspace_path": ws3,
		"command":        "echo overflow",
		"auto_sync":      false,
		"queue_policy":   "wait",
		"wait_ms":        0,
	})
	if !fullRes.IsError || !strings.Contains(fullRes.Content[0].Text, `"queue_full"`) {
		t.Fatalf("expected structured queue_full error, got %+v", fullRes)
	}

	// 5. Acquire a lease and verify mac_status returns queued_jobs, concurrency, active_leases (redacted).
	acq := callToolJSON(t, h.srv, 6, "mac_lease", map[string]any{
		"action":   "acquire",
		"resource": "desktop",
		"owner":    "status-agent",
	})
	if acq.IsError {
		t.Fatalf("mac_lease acquire failed: %+v", acq)
	}
	var acqLease protocol.LeaseInfo
	_ = json.Unmarshal([]byte(acq.Content[0].Text), &acqLease)

	statusRes := callToolJSON(t, h.srv, 7, "mac_status", map[string]any{})
	if statusRes.IsError {
		t.Fatalf("mac_status failed: %+v", statusRes)
	}
	if strings.Contains(statusRes.Content[0].Text, acqLease.LeaseID) {
		t.Fatalf("mac_status leaked lease_id!")
	}
	var statusPayload struct {
		OK           bool                      `json:"ok"`
		QueuedJobs   []protocol.JobInfo        `json:"queued_jobs"`
		Concurrency  *protocol.ConcurrencyInfo `json:"concurrency"`
		ActiveLeases []protocol.LeaseInfo      `json:"active_leases"`
	}
	if err := json.Unmarshal([]byte(statusRes.Content[0].Text), &statusPayload); err != nil {
		t.Fatalf("decode mac_status: %v", err)
	}
	if len(statusPayload.QueuedJobs) != 1 || statusPayload.QueuedJobs[0].JobID != queuedJob.JobID {
		t.Fatalf("mac_status queued_jobs = %+v, want [%s]", statusPayload.QueuedJobs, queuedJob.JobID)
	}
	if statusPayload.Concurrency == nil || statusPayload.Concurrency.RunningSlots != 1 || statusPayload.Concurrency.QueuedCount != 1 {
		t.Fatalf("mac_status concurrency = %+v", statusPayload.Concurrency)
	}
	if len(statusPayload.ActiveLeases) != 1 || statusPayload.ActiveLeases[0].Owner != "status-agent" {
		t.Fatalf("mac_status active_leases = %+v", statusPayload.ActiveLeases)
	}

	// 6. mac_job_logs on queued job reports status="queued" and queue_position=1.
	logsRes := callToolJSON(t, h.srv, 8, "mac_job_logs", map[string]any{
		"job_id": queuedJob.JobID,
	})
	if logsRes.IsError {
		t.Fatalf("mac_job_logs queued failed: %+v", logsRes)
	}
	var logsPayload protocol.JobLogsResponse
	if err := json.Unmarshal([]byte(logsRes.Content[0].Text), &logsPayload); err != nil {
		t.Fatalf("decode mac_job_logs: %v", err)
	}
	if logsPayload.Status != protocol.JobQueued || logsPayload.QueuePosition != 1 {
		t.Fatalf("unexpected queued job logs response: %+v", logsPayload)
	}

	// 7. Verify formatV3HTTPError handles 503 daemon_restarting and 409 daemon_busy.
	for _, tc := range []struct {
		httpErr  *client.HTTPError
		wantCode string
	}{
		{
			httpErr: &client.HTTPError{
				StatusCode: http.StatusServiceUnavailable,
				APIError:   protocol.APIError{Code: "daemon_restarting", Message: "restarting"},
			},
			wantCode: `"daemon_restarting"`,
		},
		{
			httpErr: &client.HTTPError{
				StatusCode: http.StatusConflict,
				APIError: protocol.APIError{
					Code:    "daemon_busy",
					Message: "busy",
					Details: map[string]any{"active_jobs": 1},
				},
			},
			wantCode: `"daemon_busy"`,
		},
	} {
		res := clientErrorResult(tc.httpErr)
		if !res.IsError || !strings.Contains(res.Content[0].Text, tc.wantCode) || !strings.Contains(res.Content[0].Text, `"hint"`) {
			t.Fatalf("clientErrorResult(%v) = %+v, want %s with hint", tc.httpErr, res, tc.wantCode)
		}
	}
}
