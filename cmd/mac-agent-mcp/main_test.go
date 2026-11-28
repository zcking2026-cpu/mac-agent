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
