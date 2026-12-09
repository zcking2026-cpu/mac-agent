package mcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/mac-agent/mac-agent/internal/client"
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

const mcpHelperEnvKey = "GO_WANT_MCP_V2_HELPER"

func TestMain(m *testing.M) {
	if os.Getenv(mcpHelperEnvKey) == "1" {
		base := strings.TrimSuffix(strings.ToLower(filepath.Base(os.Args[0])), ".exe")
		switch base {
		case "xcrun", "screencapture":
			runFakeMCPRecorderProcess()
			return
		case "brew":
			fmt.Printf("brew %s\n", strings.Join(os.Args[1:], " "))
			os.Exit(0)
		}
	}
	os.Exit(m.Run())
}

func runFakeMCPRecorderProcess() {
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
	if _, err := f.WriteString("FTYPMP42-MCP-VIDEO\n"); err != nil {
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

func installMCPTestTool(t *testing.T, binDir, name string) string {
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

type mockMCPSimUI struct {
	mu  sync.Mutex
	err error
}

func (m *mockMCPSimUI) Execute(_ context.Context, udid string, req protocol.SimUIRequest) (protocol.SimUIResponse, error) {
	m.mu.Lock()
	err := m.err
	m.mu.Unlock()
	if err != nil {
		return protocol.SimUIResponse{}, err
	}
	return protocol.SimUIResponse{UDID: udid, Action: req.Action, Output: "ui-ok"}, nil
}

type mockMCPSimDebug struct{}

func (m *mockMCPSimDebug) Execute(_ context.Context, udid string, req protocol.SimDebugRequest) (protocol.SimDebugResponse, error) {
	return protocol.SimDebugResponse{UDID: udid, Action: req.Action, Output: "debug-ok"}, nil
}

type mockMCPDeviceDriver struct {
	mu             sync.Mutex
	screenshotData []byte
	screenshotErr  error
}

func (m *mockMCPDeviceDriver) List(_ context.Context) ([]protocol.PhysicalDeviceInfo, error) {
	return []protocol.PhysicalDeviceInfo{
		{Identifier: "DEV-1", UDID: "00008130-00112233", Name: "Lab iPhone", Model: "iPhone 15 Pro", OSVersion: "18.1", ConnectionType: "wired", PairingState: "paired", DeveloperMode: "enabled"},
	}, nil
}

func (m *mockMCPDeviceDriver) Install(_ context.Context, _ string, _ protocol.DeviceInstallRequest) error {
	return nil
}

func (m *mockMCPDeviceDriver) Launch(_ context.Context, deviceID string, req protocol.DeviceLaunchRequest) (protocol.DeviceLaunchResponse, error) {
	return protocol.DeviceLaunchResponse{DeviceID: deviceID, BundleID: req.BundleID, PID: 5555}, nil
}

func (m *mockMCPDeviceDriver) Terminate(_ context.Context, _ string, _ protocol.DeviceTerminateRequest) error {
	return nil
}

func (m *mockMCPDeviceDriver) CopyFrom(_ context.Context, deviceID string, req protocol.DeviceCopyFromRequest) (protocol.DeviceCopyFromResponse, error) {
	return protocol.DeviceCopyFromResponse{
		DeviceID:    deviceID,
		WorkspaceID: req.WorkspaceID,
		BundleID:    req.BundleID,
		SourcePath:  req.SourcePath,
		DestPath:    req.DestPath,
	}, nil
}

func (m *mockMCPDeviceDriver) Screenshot(_ context.Context, _ string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.screenshotErr != nil {
		return nil, m.screenshotErr
	}
	if m.screenshotErr != nil {
		return nil, m.screenshotErr
	}
	return m.screenshotData, nil
}

type mockMCPSigningManager struct {
	stateDir string
}

func (m *mockMCPSigningManager) Status(_ context.Context) (protocol.SigningStatusResponse, error) {
	return protocol.SigningStatusResponse{
		Identities:              []protocol.SigningIdentity{{SHA1: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", Name: "Apple Development", Valid: true}},
		BuildKeychainIdentities: []protocol.SigningIdentity{},
		Profiles:                []protocol.ProvisioningProfile{},
		BuildKeychainPath:       signing.BuildKeychainPath(m.stateDir),
		BuildKeychainExists:     true,
	}, nil
}

func (m *mockMCPSigningManager) CreateKeychain(_ context.Context, req protocol.SigningKeychainRequest) (protocol.SigningKeychainResult, error) {
	return protocol.SigningKeychainResult{Action: "create", KeychainPath: signing.BuildKeychainPath(m.stateDir), Exists: true, Unlocked: true, TimeoutSec: req.TimeoutSec}, nil
}

func (m *mockMCPSigningManager) UnlockKeychain(_ context.Context, req protocol.SigningKeychainRequest) (protocol.SigningKeychainResult, error) {
	return protocol.SigningKeychainResult{Action: "unlock", KeychainPath: signing.BuildKeychainPath(m.stateDir), Exists: true, Unlocked: true, TimeoutSec: req.TimeoutSec}, nil
}

func (m *mockMCPSigningManager) LockKeychain(_ context.Context) (protocol.SigningKeychainResult, error) {
	return protocol.SigningKeychainResult{Action: "lock", KeychainPath: signing.BuildKeychainPath(m.stateDir), Exists: true, Unlocked: false}, nil
}

func (m *mockMCPSigningManager) ImportCert(_ context.Context, _, _, _ string) error {
	return nil
}

type mockMCPDesktopDriver struct {
	mu             sync.Mutex
	status         protocol.DesktopStatus
	screenshotData []byte
	screenshotErr  error
}

func (m *mockMCPDesktopDriver) Status(_ context.Context) (protocol.DesktopStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.status, nil
}

func (m *mockMCPDesktopDriver) Windows(_ context.Context, _, _ string) ([]protocol.DesktopWindow, error) {
	return []protocol.DesktopWindow{{WindowID: 202, PID: 888, AppName: "TauriDemo", BundleID: "com.example.tauri", Title: "Main", IsOnScreen: true}}, nil
}

func (m *mockMCPDesktopDriver) Screenshot(_ context.Context, _, _ int) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.status.ScreenLocked {
		return nil, desktop.ErrScreenLocked
	}
	if !m.status.ScreenRecordingGranted {
		return nil, &desktop.TCCDeniedError{
			Permission:        "screen_recording",
			ResponsibleBinary: "~/.local/bin/mac-agentd",
			Instructions:      "Enable Screen Recording for ~/.local/bin/mac-agentd",
		}
	}
	if m.screenshotErr != nil {
		return nil, m.screenshotErr
	}
	return m.screenshotData, nil
}

func (m *mockMCPDesktopDriver) UITree(_ context.Context, req protocol.DesktopUITreeRequest) (protocol.DesktopUITreeResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.status.ScreenLocked {
		return protocol.DesktopUITreeResponse{}, desktop.ErrScreenLocked
	}
	if !m.status.AccessibilityGranted {
		return protocol.DesktopUITreeResponse{}, &desktop.TCCDeniedError{
			Permission:        "accessibility",
			ResponsibleBinary: "~/.local/bin/mac-agentd",
			Instructions:      "Enable Accessibility for ~/.local/bin/mac-agentd",
		}
	}
	return protocol.DesktopUITreeResponse{
		PID:       888,
		AppName:   req.AppName,
		NodeCount: 1,
		Root:      &protocol.DesktopUINode{Role: "AXApplication", Title: "TauriDemo", Enabled: true},
	}, nil
}

func (m *mockMCPDesktopDriver) Control(_ context.Context, req protocol.DesktopControlRequest) (protocol.DesktopControlResponse, error) {
	return protocol.DesktopControlResponse{Action: req.Action, OK: true}, nil
}

type mockMCPDoctorRunner struct{}

func (m *mockMCPDoctorRunner) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	key := name
	if len(args) > 0 {
		key += " " + strings.Join(args, " ")
	}
	switch key {
	case "brew --version":
		return []byte("Homebrew 4.4.0\n"), nil, nil
	case "xcodebuild -version":
		return []byte("Xcode 16.2\nBuild version 16C5032a\n"), nil, nil
	case "xcode-select -p":
		return []byte("/Applications/Xcode.app/Contents/Developer\n"), nil, nil
	case "xcrun simctl help":
		return []byte("usage: simctl\n"), nil, nil
	case "xcrun devicectl --version":
		return []byte("devicectl 397.28\n"), nil, nil
	default:
		return nil, nil, exec.ErrNotFound
	}
}

type mockMCPFFmpegRunner struct {
	pngData []byte
}

func (m *mockMCPFFmpegRunner) Run(_ context.Context, _ string, args ...string) ([]byte, []byte, error) {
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

type v2MCPHarness struct {
	daemonCfg config.DaemonConfig
	simUI     *mockMCPSimUI
	devices   *mockMCPDeviceDriver
	desktop   *mockMCPDesktopDriver
	srv       *Server
	logBuf    syncBuffer
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func newV2MCPHarness(t *testing.T) *v2MCPHarness {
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
		screenshotBytes: []byte("\x89PNG\r\n\x1a\nsim-shot"),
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
		pngData: []byte("\x89PNG\r\n\x1a\nmcp-frame-png"),
	}, dcfg.MaxRecordingSec, dcfg.RecordingRetentionCount, dcfg.RecordingRetentionDays)
	devices := &mockMCPDeviceDriver{
		screenshotData: []byte("\x89PNG\r\n\x1a\nmcp-device-png"),
	}
	signingMgr := &mockMCPSigningManager{stateDir: stateDir}
	desk := &mockMCPDesktopDriver{
		status: protocol.DesktopStatus{
			ScreenLocked:           false,
			AccessibilityGranted:   true,
			ScreenRecordingGranted: true,
			ResponsibleBinary:      "~/.local/bin/mac-agentd",
		},
		screenshotData: []byte("\x89PNG\r\n\x1a\nmcp-desktop-png"),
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
	cli := client.NewWithHTTPClient(config.ClientConfig{
		URL:   "http://mac-studio.local:7820",
		Token: testToken,
	}, hc)

	h := &v2MCPHarness{
		daemonCfg: dcfg,
		simUI:     simUI,
		devices:   devices,
		desktop:   desk,
	}
	h.srv = NewServer("mac-agent", "0.2.0", &h.logBuf)
	RegisterMacAgentTools(h.srv, cli)
	return h
}

func assertImageBlocksValid(t *testing.T, res CallToolResult, wantPNG []byte) {
	t.Helper()
	if res.IsError {
		t.Fatalf("expected non-error image result, got %+v", res)
	}
	var imgCount, textCount int
	for _, b := range res.Content {
		switch b.Type {
		case "image":
			imgCount++
			if b.MimeType != "image/png" {
				t.Fatalf("image mimeType = %q, want image/png", b.MimeType)
			}
			decoded, err := base64.StdEncoding.DecodeString(b.Data)
			if err != nil {
				t.Fatalf("invalid base64 image data: %v", err)
			}
			if !bytes.Equal(decoded, wantPNG) {
				t.Fatalf("decoded PNG mismatch: got %q, want %q", decoded, wantPNG)
			}
		case "text":
			textCount++
		}
	}
	if imgCount == 0 {
		t.Fatalf("expected at least 1 image content block, got %+v", res.Content)
	}
	if textCount == 0 {
		t.Fatalf("expected concise text summary block alongside image blocks, got %+v", res.Content)
	}
}

func TestMCPListsAll22ToolsAndRoutesV2Tools(t *testing.T) {
	h := newV2MCPHarness(t)

	// 1. tools/list returns exactly 22 unique mac_* tools.
	listResps := runSession(t, h.srv, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if len(listResps) != 1 || listResps[0].Error != nil {
		t.Fatalf("tools/list failed: %+v", listResps)
	}
	var listPayload struct {
		Tools []ToolDef `json:"tools"`
	}
	if err := json.Unmarshal(listResps[0].Result, &listPayload); err != nil {
		t.Fatalf("decode tools/list: %v", err)
	}

	expectedTools := []string{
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
	seen := make(map[string]ToolDef, len(listPayload.Tools))
	var gotNames []string
	for _, tool := range listPayload.Tools {
		gotNames = append(gotNames, tool.Name)
		seen[tool.Name] = tool
	}
	sort.Strings(gotNames)
	if len(gotNames) != 22 || len(seen) != 22 {
		t.Fatalf("tool count = %d (unique=%d), want 22 (%v)", len(gotNames), len(seen), gotNames)
	}
	for i := range expectedTools {
		if gotNames[i] != expectedTools[i] {
			t.Fatalf("tools[%d] = %q, want %q", i, gotNames[i], expectedTools[i])
		}
	}

	// 2. mac_signing schema accepts NO password/passphrase parameter and rejects unexpected password fields.
	signingTool := seen["mac_signing"]
	props, _ := signingTool.InputSchema["properties"].(map[string]any)
	for propName := range props {
		lower := strings.ToLower(propName)
		if strings.Contains(lower, "pass") || strings.Contains(lower, "secret") {
			t.Fatalf("mac_signing schema must NEVER expose password/secret parameter %q", propName)
		}
	}
	badSign := callToolJSON(t, h.srv, 2, "mac_signing", map[string]any{
		"action":   "unlock_keychain",
		"password": "leaked-password",
	})
	if !badSign.IsError {
		t.Fatalf("mac_signing must reject unexpected password field")
	}

	// 3. mac_env_doctor, mac_env_install, mac_host_exec
	docRes := callToolJSON(t, h.srv, 3, "mac_env_doctor", map[string]any{})
	if docRes.IsError || !strings.Contains(docRes.Content[0].Text, "simctl") {
		t.Fatalf("mac_env_doctor failed: %+v", docRes)
	}
	instRes := callToolJSON(t, h.srv, 4, "mac_env_install", map[string]any{
		"manager":  "brew",
		"packages": []string{"cameroncooke/axe/axe"},
		"wait_ms":  5000,
	})
	if instRes.IsError || !strings.Contains(instRes.Content[0].Text, `"succeeded"`) {
		t.Fatalf("mac_env_install failed: %+v", instRes)
	}
	pipxMissingRes := callToolJSON(t, h.srv, 4001, "mac_env_install", map[string]any{
		"manager":  "pipx",
		"packages": []string{"pymobiledevice3"},
	})
	if !pipxMissingRes.IsError ||
		!strings.Contains(pipxMissingRes.Content[0].Text, "missing_dependency") ||
		!strings.Contains(pipxMissingRes.Content[0].Text, `"pipx"`) {
		t.Fatalf("mac_env_install with missing pipx should return 424 missing_dependency with brew pipx hint, got %+v", pipxMissingRes)
	}
	hostRes := callToolJSON(t, h.srv, 5, "mac_host_exec", map[string]any{
		"command": "echo v2-host",
		"wait_ms": 5000,
	})
	if hostRes.IsError || !strings.Contains(hostRes.Content[0].Text, "v2-host") {
		t.Fatalf("mac_host_exec failed: %+v", hostRes)
	}
	sudoRes := callToolJSON(t, h.srv, 6, "mac_host_exec", map[string]any{
		"command": "sudo whoami",
	})
	if !sudoRes.IsError || !strings.Contains(sudoRes.Content[0].Text, "sudo_blocked") {
		t.Fatalf("mac_host_exec sudo should surface sudo_blocked, got %+v", sudoRes)
	}

	// 4. mac_sim_ui (schema direction enum + normal + 424 missing_dependency actionable hint) and mac_sim_debug
	simUIProps, _ := seen["mac_sim_ui"].InputSchema["properties"].(map[string]any)
	dirProp, _ := simUIProps["direction"].(map[string]any)
	dirEnum, _ := dirProp["enum"].([]any)
	dirSet := make(map[string]bool, len(dirEnum))
	for _, v := range dirEnum {
		if s, ok := v.(string); ok {
			dirSet[s] = true
		}
	}
	for _, wantDir := range []string{"up", "down", "left", "right", "scroll-up", "scroll-down", "scroll-left", "scroll-right"} {
		if !dirSet[wantDir] {
			t.Fatalf("mac_sim_ui direction enum %v missing %q", dirEnum, wantDir)
		}
	}
	uiRes := callToolJSON(t, h.srv, 7, "mac_sim_ui", map[string]any{
		"action": "tap",
		"label":  "Sign In",
	})
	if uiRes.IsError || !strings.Contains(uiRes.Content[0].Text, "ui-ok") {
		t.Fatalf("mac_sim_ui failed: %+v", uiRes)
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
	uiMissing := callToolJSON(t, h.srv, 8, "mac_sim_ui", map[string]any{"action": "describe_ui"})
	if !uiMissing.IsError ||
		!strings.Contains(uiMissing.Content[0].Text, "mac_env_install") ||
		!strings.Contains(uiMissing.Content[0].Text, "cameroncooke/axe/axe") {
		t.Fatalf("mac_sim_ui missing dependency should surface mac_env_install hint, got %+v", uiMissing)
	}
	h.simUI.mu.Lock()
	h.simUI.err = nil
	h.simUI.mu.Unlock()

	dbgRes := callToolJSON(t, h.srv, 9, "mac_sim_debug", map[string]any{
		"action":     "appearance",
		"appearance": "dark",
	})
	if dbgRes.IsError || !strings.Contains(dbgRes.Content[0].Text, "debug-ok") {
		t.Fatalf("mac_sim_debug failed: %+v", dbgRes)
	}

	// 5. mac_sim_record (start -> status -> stop -> frames -> pull + write guards)
	winWS := filepath.Join(t.TempDir(), "MCPV2App")
	if err := os.MkdirAll(winWS, 0o755); err != nil {
		t.Fatalf("MkdirAll winWS: %v", err)
	}
	wsID := security.DeriveWorkspaceID(winWS)
	if err := os.MkdirAll(filepath.Join(h.daemonCfg.WorkspaceRoot, wsID, "build", "MyApp.app"), 0o755); err != nil {
		t.Fatalf("MkdirAll remote app: %v", err)
	}

	recStartRes := callToolJSON(t, h.srv, 10, "mac_sim_record", map[string]any{
		"action": "start",
		"udid":   "11111111-2222-3333-4444-555555555555",
	})
	if recStartRes.IsError {
		t.Fatalf("mac_sim_record start failed: %+v", recStartRes)
	}
	var simRecInfo protocol.RecordingInfo
	if err := json.Unmarshal([]byte(recStartRes.Content[0].Text), &simRecInfo); err != nil {
		t.Fatalf("decode simRecInfo: %v", err)
	}
	if statRes := callToolJSON(t, h.srv, 11, "mac_sim_record", map[string]any{
		"action":       "status",
		"recording_id": simRecInfo.RecordingID,
	}); statRes.IsError {
		t.Fatalf("mac_sim_record status failed: %+v", statRes)
	}
	if stopRes := callToolJSON(t, h.srv, 12, "mac_sim_record", map[string]any{
		"action":       "stop",
		"recording_id": simRecInfo.RecordingID,
	}); stopRes.IsError || !strings.Contains(stopRes.Content[0].Text, `"stopped"`) {
		t.Fatalf("mac_sim_record stop failed: %+v", stopRes)
	}

	framesRes := callToolJSON(t, h.srv, 13, "mac_sim_record", map[string]any{
		"action":       "frames",
		"recording_id": simRecInfo.RecordingID,
		"count":        2,
	})
	assertImageBlocksValid(t, framesRes, []byte("\x89PNG\r\n\x1a\nmcp-frame-png"))

	simPullDest := filepath.Join(winWS, "videos", "sim.mp4")
	for _, badWS := range []string{"", ".", "rel/ws"} {
		badPull := callToolJSON(t, h.srv, 14, "mac_sim_record", map[string]any{
			"action":         "pull",
			"recording_id":   simRecInfo.RecordingID,
			"workspace_path": badWS,
			"save_to":        simPullDest,
		})
		if !badPull.IsError {
			t.Fatalf("mac_sim_record pull with workspace_path=%q should fail", badWS)
		}
	}
	outsideSimPull := filepath.Join(t.TempDir(), "escape.mp4")
	if badEsc := callToolJSON(t, h.srv, 14, "mac_sim_record", map[string]any{
		"action":         "pull",
		"recording_id":   simRecInfo.RecordingID,
		"workspace_path": winWS,
		"save_to":        outsideSimPull,
	}); !badEsc.IsError {
		t.Fatalf("mac_sim_record pull outside boundary should fail")
	}
	if _, statErr := os.Stat(outsideSimPull); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("outside video must not be created, statErr=%v", statErr)
	}
	if okPull := callToolJSON(t, h.srv, 15, "mac_sim_record", map[string]any{
		"action":         "pull",
		"recording_id":   simRecInfo.RecordingID,
		"workspace_path": winWS,
		"save_to":        simPullDest,
	}); okPull.IsError {
		t.Fatalf("mac_sim_record pull failed: %+v", okPull)
	}
	if err := os.WriteFile(simPullDest, []byte("keep-sim-video"), 0o644); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}
	if clashPull := callToolJSON(t, h.srv, 16, "mac_sim_record", map[string]any{
		"action":         "pull",
		"recording_id":   simRecInfo.RecordingID,
		"workspace_path": winWS,
		"save_to":        simPullDest,
	}); !clashPull.IsError {
		t.Fatalf("mac_sim_record pull overwrite=false should fail")
	}

	// 6. mac_device (list, install, launch, terminate, copy_from, screenshot + write guards)
	if devList := callToolJSON(t, h.srv, 17, "mac_device", map[string]any{"action": "list"}); devList.IsError || !strings.Contains(devList.Content[0].Text, "DEV-1") {
		t.Fatalf("mac_device list failed: %+v", devList)
	}
	for _, badWS := range []string{"", "rel/dir"} {
		if r := callToolJSON(t, h.srv, 18, "mac_device", map[string]any{
			"action":         "install",
			"device_id":      "DEV-1",
			"workspace_path": badWS,
			"app_path":       "build/MyApp.app",
		}); !r.IsError {
			t.Fatalf("mac_device install with workspace_path=%q should fail", badWS)
		}
		if r := callToolJSON(t, h.srv, 19, "mac_device", map[string]any{
			"action":         "copy_from",
			"device_id":      "DEV-1",
			"workspace_path": badWS,
			"bundle_id":      "com.example.App",
			"source_path":    "Documents/a.txt",
			"dest_path":      "out/a.txt",
		}); !r.IsError {
			t.Fatalf("mac_device copy_from with workspace_path=%q should fail", badWS)
		}
		if r := callToolJSON(t, h.srv, 20, "mac_device", map[string]any{
			"action":         "screenshot",
			"device_id":      "DEV-1",
			"workspace_path": badWS,
			"save_to":        filepath.Join(winWS, "dev.png"),
		}); !r.IsError {
			t.Fatalf("mac_device screenshot save_to with workspace_path=%q should fail", badWS)
		}
	}
	if r := callToolJSON(t, h.srv, 21, "mac_device", map[string]any{
		"action":         "install",
		"device_id":      "DEV-1",
		"workspace_path": winWS,
		"app_path":       "build/MyApp.app",
	}); r.IsError {
		t.Fatalf("mac_device install failed: %+v", r)
	}
	if r := callToolJSON(t, h.srv, 22, "mac_device", map[string]any{
		"action":    "launch",
		"device_id": "DEV-1",
		"bundle_id": "com.example.App",
	}); r.IsError || !strings.Contains(r.Content[0].Text, "5555") {
		t.Fatalf("mac_device launch failed: %+v", r)
	}
	if r := callToolJSON(t, h.srv, 23, "mac_device", map[string]any{
		"action":    "terminate",
		"device_id": "DEV-1",
		"pid":       5555,
	}); r.IsError {
		t.Fatalf("mac_device terminate failed: %+v", r)
	}
	if r := callToolJSON(t, h.srv, 24, "mac_device", map[string]any{
		"action":         "copy_from",
		"device_id":      "DEV-1",
		"workspace_path": winWS,
		"bundle_id":      "com.example.App",
		"source_path":    "Documents/a.txt",
		"dest_path":      "out/a.txt",
	}); r.IsError {
		t.Fatalf("mac_device copy_from failed: %+v", r)
	}
	devShotPath := filepath.Join(winWS, "shots", "dev.png")
	devShotRes := callToolJSON(t, h.srv, 25, "mac_device", map[string]any{
		"action":         "screenshot",
		"device_id":      "DEV-1",
		"workspace_path": winWS,
		"save_to":        devShotPath,
	})
	assertImageBlocksValid(t, devShotRes, []byte("\x89PNG\r\n\x1a\nmcp-device-png"))
	if clash := callToolJSON(t, h.srv, 26, "mac_device", map[string]any{
		"action":         "screenshot",
		"device_id":      "DEV-1",
		"workspace_path": winWS,
		"save_to":        devShotPath,
	}); !clash.IsError {
		t.Fatalf("mac_device screenshot overwrite=false should refuse clobbering existing file")
	}

	// 7. mac_signing
	for i, act := range []string{"status", "create_keychain", "unlock_keychain", "lock_keychain"} {
		if r := callToolJSON(t, h.srv, 30+i, "mac_signing", map[string]any{"action": act}); r.IsError {
			t.Fatalf("mac_signing(%s) failed: %+v", act, r)
		}
	}

	// 8. mac_desktop_capture (windows, screenshot, record_*, TCC & screen_locked hints) + mac_desktop_control
	if r := callToolJSON(t, h.srv, 40, "mac_desktop_capture", map[string]any{
		"action":   "windows",
		"app_name": "TauriDemo",
	}); r.IsError || !strings.Contains(r.Content[0].Text, "TauriDemo") {
		t.Fatalf("mac_desktop_capture windows failed: %+v", r)
	}

	deskShotPath := filepath.Join(winWS, "shots", "desk.png")
	for _, badWS := range []string{"", "rel/dir"} {
		if r := callToolJSON(t, h.srv, 41, "mac_desktop_capture", map[string]any{
			"action":         "screenshot",
			"window_id":      202,
			"workspace_path": badWS,
			"save_to":        deskShotPath,
		}); !r.IsError {
			t.Fatalf("mac_desktop_capture screenshot save_to with workspace_path=%q should fail", badWS)
		}
	}
	deskShotRes := callToolJSON(t, h.srv, 42, "mac_desktop_capture", map[string]any{
		"action":         "screenshot",
		"window_id":      202,
		"workspace_path": winWS,
		"save_to":        deskShotPath,
	})
	assertImageBlocksValid(t, deskShotRes, []byte("\x89PNG\r\n\x1a\nmcp-desktop-png"))
	if clash := callToolJSON(t, h.srv, 43, "mac_desktop_capture", map[string]any{
		"action":         "screenshot",
		"window_id":      202,
		"workspace_path": winWS,
		"save_to":        deskShotPath,
	}); !clash.IsError {
		t.Fatalf("mac_desktop_capture screenshot overwrite=false should fail")
	}

	// Verify 409 screen_locked and 403 tcc_permission_denied rich hints
	h.desktop.mu.Lock()
	h.desktop.status.ScreenLocked = true
	h.desktop.mu.Unlock()
	if lockedRes := callToolJSON(t, h.srv, 44, "mac_desktop_capture", map[string]any{"action": "screenshot"}); !lockedRes.IsError || !strings.Contains(lockedRes.Content[0].Text, "screen_locked") {
		t.Fatalf("expected screen_locked error hint, got %+v", lockedRes)
	}
	h.desktop.mu.Lock()
	h.desktop.status.ScreenLocked = false
	h.desktop.status.ScreenRecordingGranted = false
	h.desktop.mu.Unlock()
	if tccRes := callToolJSON(t, h.srv, 45, "mac_desktop_capture", map[string]any{"action": "screenshot"}); !tccRes.IsError || !strings.Contains(tccRes.Content[0].Text, "tcc_permission_denied") || !strings.Contains(tccRes.Content[0].Text, "~/.local/bin/mac-agentd") {
		t.Fatalf("expected tcc_permission_denied with responsible_binary, got %+v", tccRes)
	}
	h.desktop.mu.Lock()
	h.desktop.status.ScreenRecordingGranted = true
	h.desktop.screenshotErr = desktop.ErrWindowNotFound
	h.desktop.mu.Unlock()
	if winMissRes := callToolJSON(t, h.srv, 450, "mac_desktop_capture", map[string]any{"action": "screenshot", "window_id": 9999}); !winMissRes.IsError || !strings.Contains(winMissRes.Content[0].Text, "window_not_found") || !strings.Contains(winMissRes.Content[0].Text, "action='windows'") {
		t.Fatalf("expected window_not_found with refresh hint, got %+v", winMissRes)
	}
	h.desktop.mu.Lock()
	h.desktop.screenshotErr = nil
	h.desktop.mu.Unlock()

	deskRecStart := callToolJSON(t, h.srv, 46, "mac_desktop_capture", map[string]any{
		"action":    "record_start",
		"window_id": 202,
	})
	if deskRecStart.IsError {
		t.Fatalf("mac_desktop_capture record_start failed: %+v", deskRecStart)
	}
	var deskRecInfo protocol.RecordingInfo
	if err := json.Unmarshal([]byte(deskRecStart.Content[0].Text), &deskRecInfo); err != nil {
		t.Fatalf("decode deskRecInfo: %v", err)
	}
	if r := callToolJSON(t, h.srv, 47, "mac_desktop_capture", map[string]any{
		"action":       "record_status",
		"recording_id": deskRecInfo.RecordingID,
	}); r.IsError {
		t.Fatalf("mac_desktop_capture record_status failed: %+v", r)
	}
	if r := callToolJSON(t, h.srv, 48, "mac_desktop_capture", map[string]any{
		"action":       "record_stop",
		"recording_id": deskRecInfo.RecordingID,
	}); r.IsError {
		t.Fatalf("mac_desktop_capture record_stop failed: %+v", r)
	}
	deskFrames := callToolJSON(t, h.srv, 49, "mac_desktop_capture", map[string]any{
		"action":       "record_frames",
		"recording_id": deskRecInfo.RecordingID,
		"count":        2,
	})
	assertImageBlocksValid(t, deskFrames, []byte("\x89PNG\r\n\x1a\nmcp-frame-png"))

	deskPullDest := filepath.Join(winWS, "videos", "desk.mp4")
	for _, badWS := range []string{"", ".", "rel/ws"} {
		if r := callToolJSON(t, h.srv, 50, "mac_desktop_capture", map[string]any{
			"action":         "record_pull",
			"recording_id":   deskRecInfo.RecordingID,
			"workspace_path": badWS,
			"save_to":        deskPullDest,
		}); !r.IsError {
			t.Fatalf("mac_desktop_capture record_pull with workspace_path=%q should fail", badWS)
		}
	}
	if r := callToolJSON(t, h.srv, 51, "mac_desktop_capture", map[string]any{
		"action":         "record_pull",
		"recording_id":   deskRecInfo.RecordingID,
		"workspace_path": winWS,
		"save_to":        deskPullDest,
	}); r.IsError {
		t.Fatalf("mac_desktop_capture record_pull failed: %+v", r)
	}
	if clash := callToolJSON(t, h.srv, 52, "mac_desktop_capture", map[string]any{
		"action":         "record_pull",
		"recording_id":   deskRecInfo.RecordingID,
		"workspace_path": winWS,
		"save_to":        deskPullDest,
	}); !clash.IsError {
		t.Fatalf("mac_desktop_capture record_pull overwrite=false should fail")
	}

	// 9. mac_desktop_control
	if r := callToolJSON(t, h.srv, 53, "mac_desktop_control", map[string]any{
		"action":   "ui_tree",
		"app_name": "TauriDemo",
	}); r.IsError || !strings.Contains(r.Content[0].Text, "AXApplication") {
		t.Fatalf("mac_desktop_control ui_tree failed: %+v", r)
	}
	if r := callToolJSON(t, h.srv, 54, "mac_desktop_control", map[string]any{
		"action": "click",
		"x":      120.5,
		"y":      240.0,
	}); r.IsError || !strings.Contains(r.Content[0].Text, `"ok": true`) {
		t.Fatalf("mac_desktop_control click failed: %+v", r)
	}
}

func TestMCPConcurrentLoggingIsMutexProtected(t *testing.T) {
	var logBuf syncBuffer
	srv := NewServer("mac-agent", "0.2.0", &logBuf)
	srv.RegisterTool(ToolDef{
		Name:        "panic_tool",
		InputSchema: objectSchema(map[string]any{}, nil),
	}, func(_ context.Context, _ json.RawMessage) (CallToolResult, error) {
		panic("boom")
	})

	var lines []string
	for i := 1; i <= 20; i++ {
		lines = append(lines, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
		lines = append(lines, fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"panic_tool","arguments":{}}}`, i))
	}
	resps := runSession(t, srv, lines...)
	if len(resps) != 20 {
		t.Fatalf("expected 20 responses, got %d", len(resps))
	}
	if !strings.Contains(logBuf.String(), "panic in tool panic_tool") {
		t.Fatalf("expected panic log entries, got %q", logBuf.String())
	}
}
