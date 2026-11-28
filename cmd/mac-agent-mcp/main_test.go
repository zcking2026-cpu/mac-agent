package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mac-agent/mac-agent/internal/client"
	"github.com/mac-agent/mac-agent/internal/config"
	"github.com/mac-agent/mac-agent/internal/daemon"
	"github.com/mac-agent/mac-agent/internal/jobs"
	"github.com/mac-agent/mac-agent/internal/protocol"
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

func newTestServerHandler(t *testing.T) http.Handler {
	t.Helper()
	base := t.TempDir()
	wsRoot := filepath.Join(base, "workspaces")
	stateDir := filepath.Join(base, "state")
	for _, d := range []string{wsRoot, stateDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("MkdirAll(%q): %v", d, err)
		}
	}

	dcfg := config.DaemonConfig{
		ListenAddr:        "127.0.0.1:7820",
		Token:             testToken,
		WorkspaceRoot:     wsRoot,
		StateDir:          stateDir,
		MaxArtifactBytes:  10 << 20,
		DefaultTimeoutSec: 30,
		MaxTimeoutSec:     60,
	}
	store := syncer.NewStore(wsRoot, stateDir)
	locks := jobs.NewLockManager()
	jobMgr := jobs.NewManager(wsRoot, stateDir, locks, nil, dcfg.DefaultTimeoutSec, dcfg.MaxTimeoutSec, 20, 7)
	sys := &mockSysInfo{
		resp: protocol.HostInfoResponse{
			Version:       daemon.Version,
			OS:            "darwin",
			Arch:          "arm64",
			Hostname:      "mac-mini.local",
			WorkspaceRoot: wsRoot,
			DiskFreeBytes: 120 << 30,
			Toolchains: protocol.ToolchainInfo{
				Xcode:  "Xcode 16.2",
				Swift:  "Swift 6.0",
				Cargo:  "cargo 1.84.0",
				Simctl: true,
			},
			Sleep: protocol.SleepStatus{
				KeepAwakeActive: true,
				PmsetSummary:    "sleep=0",
			},
		},
	}
	return daemon.NewServer(dcfg, store, jobMgr, locks, nil, sys)
}

func TestCLICheckAndServe(t *testing.T) {
	handler := newTestServerHandler(t)
	origNewClient := newClientFn
	t.Cleanup(func() { newClientFn = origNewClient })
	newClientFn = func(cfg config.ClientConfig) *client.Client {
		return client.NewWithHTTPClient(cfg, &http.Client{
			Transport: &handlerRoundTripper{handler: handler},
		})
	}

	cfgPath := filepath.Join(t.TempDir(), "client.json")
	if err := config.SaveClientConfig(cfgPath, config.ClientConfig{
		URL:            "https://mac-mini.local:7820",
		Token:          testToken,
		TLSFingerprint: "AA:BB:CC",
	}); err != nil {
		t.Fatalf("SaveClientConfig: %v", err)
	}

	// 1. `check --config ...` prints full diagnostic summary and exits 0.
	var stdout, stderr bytes.Buffer
	code := run([]string{"check", "--config", cfgPath}, nil, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("check exit = %d, want 0 (stderr=%s)", code, stderr.String())
	}
	outStr := stdout.String()
	for _, want := range []string{
		"Auth & Health:  OK",
		"pinned (AA:BB:CC, verified)",
		"mac-mini.local (darwin/arm64)",
		"Xcode 16.2",
		"xcrun simctl: true",
		"Keep-Awake:     true",
	} {
		if !strings.Contains(outStr, want) {
			t.Fatalf("check output missing %q:\n%s", want, outStr)
		}
	}

	// 2. Bad token fails check with non-zero exit code.
	badCfgPath := filepath.Join(t.TempDir(), "bad.json")
	if err := config.SaveClientConfig(badCfgPath, config.ClientConfig{
		URL:   "http://mac-mini.local:7820",
		Token: "wrong-token",
	}); err != nil {
		t.Fatalf("SaveClientConfig bad: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"check", "--config", badCfgPath}, nil, &stdout, &stderr); code == 0 {
		t.Fatalf("expected check with wrong token to exit non-zero")
	}

	// 3. Default / serve subcommand serves Stdio MCP with zero logs on stdout.
	stdin := strings.NewReader(strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
	}, "\n") + "\n")
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"--config", cfgPath}, stdin, &stdout, &stderr); code != 0 {
		t.Fatalf("serve exit = %d, want 0 (stderr=%s)", code, stderr.String())
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 JSON-RPC response lines on stdout, got %d:\n%s", len(lines), stdout.String())
	}
	for i, line := range lines {
		var parsed map[string]any
		if err := json.Unmarshal([]byte(line), &parsed); err != nil {
			t.Fatalf("stdout line %d is not valid JSON %q: %v", i, line, err)
		}
	}
	if !strings.Contains(stderr.String(), "serving Stdio MCP") {
		t.Fatalf("expected startup diagnostics on stderr, got %q", stderr.String())
	}

	// 4. Env-only fallback (MAC_AGENT_URL + MAC_AGENT_TOKEN) when default client.json does not exist.
	t.Setenv("USERPROFILE", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	t.Setenv("MAC_AGENT_CONFIG", "")
	t.Setenv("MAC_AGENT_URL", "http://mac-mini.local:7820")
	t.Setenv("MAC_AGENT_TOKEN", testToken)
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"check"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("check with env vars exit = %d, want 0 (stderr=%s)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Auth & Health:  OK") {
		t.Fatalf("env-based check output missing OK:\n%s", stdout.String())
	}
}

func TestCLIPrintConfigAllClientsValid(t *testing.T) {
	if Version != "0.2.0" {
		t.Fatalf("Version = %q, want 0.2.0", Version)
	}

	winExe := `C:\Users\Alice Smith\.local\bin\mac-agent-mcp.exe`

	for _, clientName := range []string{"antigravity", "claude", "cursor", "generic"} {
		var stdout, stderr bytes.Buffer
		code := run([]string{"print-config", "--client", clientName, "--bin", winExe}, nil, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("print-config --client %s exit=%d stderr=%s", clientName, code, stderr.String())
		}
		if stderr.Len() != 0 {
			t.Fatalf("print-config --client %s wrote unexpected stderr: %s", clientName, stderr.String())
		}
		raw := stdout.String()
		if !strings.Contains(raw, `"C:\\Users\\Alice Smith\\.local\\bin\\mac-agent-mcp.exe"`) {
			t.Fatalf("print-config --client %s missing escaped Windows exe path:\n%s", clientName, raw)
		}

		var parsed struct {
			MCPServers map[string]struct {
				Command string   `json:"command"`
				Args    []string `json:"args"`
			} `json:"mcpServers"`
		}
		if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
			t.Fatalf("print-config --client %s emitted invalid JSON: %v\n%s", clientName, err, raw)
		}
		entry, ok := parsed.MCPServers["mac-agent"]
		if !ok {
			t.Fatalf("print-config --client %s missing mcpServers.mac-agent: %+v", clientName, parsed)
		}
		if entry.Command != winExe {
			t.Fatalf("print-config --client %s command=%q, want %q", clientName, entry.Command, winExe)
		}
		if len(entry.Args) != 1 || entry.Args[0] != "serve" {
			t.Fatalf("print-config --client %s args=%v, want [serve]", clientName, entry.Args)
		}
	}

	// Codex emits valid TOML [mcp_servers.mac-agent] with TOML-escaped Windows path.
	var codexOut, codexErr bytes.Buffer
	code := run([]string{"print-config", "--client", "codex", "--bin", winExe}, nil, &codexOut, &codexErr)
	if code != 0 {
		t.Fatalf("print-config --client codex exit=%d stderr=%s", code, codexErr.String())
	}
	tomlText := codexOut.String()
	for _, want := range []string{
		"[mcp_servers.mac-agent]",
		`command = "C:\\Users\\Alice Smith\\.local\\bin\\mac-agent-mcp.exe"`,
		`args = ["serve"]`,
	} {
		if !strings.Contains(tomlText, want) {
			t.Fatalf("codex TOML missing %q:\n%s", want, tomlText)
		}
	}

	// Default --bin resolves os.Executable() (or falls back to %USERPROFILE%\.local\bin\mac-agent-mcp.exe).
	var defOut, defErr bytes.Buffer
	if code := run([]string{"print-config", "--client", "generic"}, nil, &defOut, &defErr); code != 0 {
		t.Fatalf("print-config default --bin failed: exit=%d stderr=%s", code, defErr.String())
	}
	var defParsed struct {
		MCPServers map[string]struct {
			Command string   `json:"command"`
			Args    []string `json:"args"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal(defOut.Bytes(), &defParsed); err != nil {
		t.Fatalf("default --bin emitted invalid JSON: %v\n%s", err, defOut.String())
	}
	if strings.TrimSpace(defParsed.MCPServers["mac-agent"].Command) == "" {
		t.Fatalf("default --bin resolved empty command")
	}

	// Missing or invalid --client returns non-zero exit code.
	for _, badArgs := range [][]string{
		{"print-config"},
		{"print-config", "--client", "unknown"},
	} {
		var badOut, badErr bytes.Buffer
		if code := run(badArgs, nil, &badOut, &badErr); code == 0 {
			t.Fatalf("expected non-zero exit for %v", badArgs)
		}
	}
}

func newTestNoAuthServerHandler(t *testing.T) http.Handler {
	t.Helper()
	base := t.TempDir()
	wsRoot := filepath.Join(base, "workspaces")
	stateDir := filepath.Join(base, "state")
	for _, d := range []string{wsRoot, stateDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("MkdirAll(%q): %v", d, err)
		}
	}

	dcfg := config.DaemonConfig{
		ListenAddr:        "127.0.0.1:7820",
		AllowNoAuth:       true,
		WorkspaceRoot:     wsRoot,
		StateDir:          stateDir,
		MaxArtifactBytes:  10 << 20,
		DefaultTimeoutSec: 30,
		MaxTimeoutSec:     60,
	}
	store := syncer.NewStore(wsRoot, stateDir)
	locks := jobs.NewLockManager()
	jobMgr := jobs.NewManager(wsRoot, stateDir, locks, nil, dcfg.DefaultTimeoutSec, dcfg.MaxTimeoutSec, 20, 7)
	sys := &mockSysInfo{
		resp: protocol.HostInfoResponse{
			Version:       daemon.Version,
			OS:            "darwin",
			Arch:          "arm64",
			Hostname:      "mac-mini.local",
			WorkspaceRoot: wsRoot,
			DiskFreeBytes: 120 << 30,
		},
	}
	return daemon.NewServer(dcfg, store, jobMgr, locks, nil, sys)
}

func TestCLINoAuthCheckAndServe(t *testing.T) {
	handler := newTestNoAuthServerHandler(t)
	origNewClient := newClientFn
	t.Cleanup(func() { newClientFn = origNewClient })
	newClientFn = func(cfg config.ClientConfig) *client.Client {
		return client.NewWithHTTPClient(cfg, &http.Client{
			Transport: &handlerRoundTripper{handler: handler},
		})
	}

	// 1. Missing token without no_auth=true still fails closed.
	urlOnlyPath := filepath.Join(t.TempDir(), "url-only.json")
	if err := config.SaveClientConfig(urlOnlyPath, config.ClientConfig{
		URL: "http://mac-mini.local:7820",
	}); err != nil {
		t.Fatalf("SaveClientConfig url-only: %v", err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"check", "--config", urlOnlyPath}, nil, &stdout, &stderr); code == 0 {
		t.Fatalf("expected check with empty token and no_auth=false to fail")
	}

	// 2. Passing --no-auth CLI flag allows connecting with url-only client.json.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"check", "--config", urlOnlyPath, "--no-auth"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("check --no-auth exit = %d, want 0 (stderr=%s)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "auth disabled via no_auth=true") {
		t.Fatalf("check --no-auth output missing disabled auth indicator:\n%s", stdout.String())
	}

	// 3. client.json with no_auth: true works for both check and serve.
	noAuthCfgPath := filepath.Join(t.TempDir(), "noauth.json")
	if err := config.SaveClientConfig(noAuthCfgPath, config.ClientConfig{
		URL:    "http://mac-mini.local:7820",
		NoAuth: true,
	}); err != nil {
		t.Fatalf("SaveClientConfig noauth: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"check", "--config", noAuthCfgPath}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("check(noauth.json) exit = %d, want 0 (stderr=%s)", code, stderr.String())
	}

	stdin := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}` + "\n")
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"serve", "--config", noAuthCfgPath}, stdin, &stdout, &stderr); code != 0 {
		t.Fatalf("serve(noauth.json) exit = %d, want 0 (stderr=%s)", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "no_auth=true") {
		t.Fatalf("expected no_auth warning on stderr, got: %q", stderr.String())
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout.String())), &parsed); err != nil {
		t.Fatalf("serve stdout invalid JSON: %v\n%s", err, stdout.String())
	}

	// 4. Env-only fallback with MAC_AGENT_URL + MAC_AGENT_NO_AUTH=1 succeeds.
	t.Setenv("USERPROFILE", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	t.Setenv("MAC_AGENT_CONFIG", "")
	t.Setenv("MAC_AGENT_URL", "http://mac-mini.local:7820")
	t.Setenv("MAC_AGENT_TOKEN", "")
	t.Setenv("MAC_AGENT_NO_AUTH", "1")
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"check"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("check(env MAC_AGENT_NO_AUTH=1) exit = %d, want 0 (stderr=%s)", code, stderr.String())
	}
}
