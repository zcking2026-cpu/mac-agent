package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mac-agent/mac-agent/internal/config"
	"github.com/mac-agent/mac-agent/internal/daemon"
	"github.com/mac-agent/mac-agent/internal/protocol"
	"github.com/mac-agent/mac-agent/internal/security"
	"github.com/mac-agent/mac-agent/internal/signing"
	"github.com/mac-agent/mac-agent/internal/simulator"
)

func TestCLIInitAndDoctor(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "cfg", "daemon.json")
	wsRoot := filepath.Join(tmp, "workspaces")
	stateDir := filepath.Join(tmp, "state")

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"init",
		"--config", cfgPath,
		"--listen", "127.0.0.1:7821",
		"--workspace-root", wsRoot,
		"--state-dir", stateDir,
		"--tls",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("init exit = %d, want 0 (stderr=%s)", code, stderr.String())
	}

	cfg, err := config.LoadDaemonConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadDaemonConfig: %v", err)
	}
	if len(cfg.Token) != 64 || !cfg.TLS.Enabled || cfg.ListenAddr != "127.0.0.1:7821" {
		t.Fatalf("unexpected initialized config: %+v", cfg)
	}
	if _, err := os.Stat(cfg.TLS.CertPath); err != nil {
		t.Fatalf("expected cert.pem at %q: %v", cfg.TLS.CertPath, err)
	}
	if _, err := os.Stat(cfg.TLS.KeyPath); err != nil {
		t.Fatalf("expected key.pem at %q: %v", cfg.TLS.KeyPath, err)
	}
	if !strings.Contains(stdout.String(), cfg.Token) || !strings.Contains(stdout.String(), "https://127.0.0.1:7821") {
		t.Fatalf("expected client.json snippet in init stdout, got:\n%s", stdout.String())
	}
	if _, err := json.Marshal(cfg); err != nil {
		t.Fatalf("marshal cfg: %v", err)
	}

	// Re-running init without --force refuses to clobber existing config.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"init", "--config", cfgPath}, &stdout, &stderr); code == 0 {
		t.Fatalf("expected second init without --force to fail")
	}

	// Re-running with --force overwrites cleanly.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{
		"init",
		"--config", cfgPath,
		"--workspace-root", wsRoot,
		"--state-dir", stateDir,
		"--force",
	}, &stdout, &stderr); code != 0 {
		t.Fatalf("init --force exit = %d, stderr=%s", code, stderr.String())
	}

	// Doctor succeeds against the initialized workspace root.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"doctor", "--config", cfgPath}, &stdout, &stderr); code != 0 {
		t.Fatalf("doctor exit = %d, want 0 (stderr=%s)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "mac-agentd doctor") || !strings.Contains(stdout.String(), "[writable]") {
		t.Fatalf("unexpected doctor output:\n%s", stdout.String())
	}
}

func TestCLIInitRelativePathsAndTLSLocalCert(t *testing.T) {
	tmp := t.TempDir()
	t.Chdir(tmp)

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"init",
		"--config", "daemon.json",
		"--workspace-root", "./ws",
		"--state-dir", "./state",
		"--tls",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("init with relative paths exit = %d, want 0 (stderr=%s)", code, stderr.String())
	}

	cfgPath := filepath.Join(tmp, "daemon.json")
	cfg, err := config.LoadDaemonConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadDaemonConfig(%q): %v", cfgPath, err)
	}

	wantWS := filepath.Join(tmp, "ws")
	wantState := filepath.Join(tmp, "state")
	wantCert := filepath.Join(tmp, "cert.pem")
	wantKey := filepath.Join(tmp, "key.pem")

	if !filepath.IsAbs(cfg.WorkspaceRoot) || cfg.WorkspaceRoot != wantWS {
		t.Fatalf("WorkspaceRoot = %q, want absolute %q", cfg.WorkspaceRoot, wantWS)
	}
	if !filepath.IsAbs(cfg.StateDir) || cfg.StateDir != wantState {
		t.Fatalf("StateDir = %q, want absolute %q", cfg.StateDir, wantState)
	}
	if !filepath.IsAbs(cfg.TLS.CertPath) || cfg.TLS.CertPath != wantCert {
		t.Fatalf("TLS.CertPath = %q, want absolute %q", cfg.TLS.CertPath, wantCert)
	}
	if !filepath.IsAbs(cfg.TLS.KeyPath) || cfg.TLS.KeyPath != wantKey {
		t.Fatalf("TLS.KeyPath = %q, want absolute %q", cfg.TLS.KeyPath, wantKey)
	}
	if _, err := os.Stat(wantCert); err != nil {
		t.Fatalf("expected cert.pem next to daemon.json at %q: %v", wantCert, err)
	}
	if _, err := os.Stat(wantKey); err != nil {
		t.Fatalf("expected key.pem next to daemon.json at %q: %v", wantKey, err)
	}
}

func TestCLIInstallServiceNormalizesRelativePathsForPlist(t *testing.T) {
	tmp := t.TempDir()
	t.Chdir(tmp)

	var stdout, stderr bytes.Buffer
	if code := run([]string{
		"init",
		"--config", "./cfg/daemon.json",
		"--workspace-root", "./ws",
		"--state-dir", "./state",
	}, &stdout, &stderr); code != 0 {
		t.Fatalf("init exit = %d, stderr=%s", code, stderr.String())
	}

	origInstaller := installLaunchAgentFn
	t.Cleanup(func() { installLaunchAgentFn = origInstaller })

	var gotBin, gotCfg, gotLogDir string
	installLaunchAgentFn = func(binPath, configPath, logDir string) (string, error) {
		gotBin = binPath
		gotCfg = configPath
		gotLogDir = logDir
		return "/Users/dev/Library/LaunchAgents/com.macagent.daemon.plist", nil
	}

	// Explicit relative --bin, --config, --log-dir must all become absolute.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{
		"install-service",
		"--bin", "./bin/mac-agentd",
		"--config", "./cfg/daemon.json",
		"--log-dir", "./logs",
	}, &stdout, &stderr); code != 0 {
		t.Fatalf("install-service exit = %d, want 0 (stderr=%s)", code, stderr.String())
	}

	wantBin := filepath.Join(tmp, "bin", "mac-agentd")
	wantCfg := filepath.Join(tmp, "cfg", "daemon.json")
	wantLogDir := filepath.Join(tmp, "logs")

	if !filepath.IsAbs(gotBin) || gotBin != wantBin {
		t.Fatalf("binPath = %q, want absolute %q", gotBin, wantBin)
	}
	if !filepath.IsAbs(gotCfg) || gotCfg != wantCfg {
		t.Fatalf("configPath = %q, want absolute %q", gotCfg, wantCfg)
	}
	if !filepath.IsAbs(gotLogDir) || gotLogDir != wantLogDir {
		t.Fatalf("logDir = %q, want absolute %q", gotLogDir, wantLogDir)
	}

	plist := daemon.RenderLaunchAgentPlist(gotBin, gotCfg, gotLogDir)
	if !strings.Contains(plist, wantBin) || !strings.Contains(plist, wantCfg) || strings.Contains(plist, "./bin") || strings.Contains(plist, "./cfg") {
		t.Fatalf("rendered plist did not embed normalized absolute paths:\n%s", plist)
	}

	// Omitted --log-dir falls back to absolute <state_dir>/logs.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{
		"install-service",
		"--bin", "./bin/mac-agentd",
		"--config", "./cfg/daemon.json",
	}, &stdout, &stderr); code != 0 {
		t.Fatalf("install-service (default log-dir) exit = %d, want 0 (stderr=%s)", code, stderr.String())
	}
	wantDefaultLogDir := filepath.Join(tmp, "state", "logs")
	if !filepath.IsAbs(gotLogDir) || gotLogDir != wantDefaultLogDir {
		t.Fatalf("default logDir = %q, want absolute %q", gotLogDir, wantDefaultLogDir)
	}

	// Home tilde expansion produces an absolute path.
	homeExpanded, err := resolveAbsCLIPath("~/mac-agent-test-bin")
	if err != nil {
		t.Fatalf("resolveAbsCLIPath(~/...): %v", err)
	}
	home, _ := os.UserHomeDir()
	wantHome := filepath.Join(home, "mac-agent-test-bin")
	if !filepath.IsAbs(homeExpanded) || homeExpanded != wantHome {
		t.Fatalf("resolveAbsCLIPath(~/...) = %q, want %q", homeExpanded, wantHome)
	}
}

type fakeSigningMgr struct {
	calls []struct {
		p12Path     string
		p12Password string
		profilePath string
	}
	err error
}

func (f *fakeSigningMgr) Status(context.Context) (protocol.SigningStatusResponse, error) {
	return protocol.SigningStatusResponse{}, nil
}

func (f *fakeSigningMgr) CreateKeychain(context.Context, protocol.SigningKeychainRequest) (protocol.SigningKeychainResult, error) {
	return protocol.SigningKeychainResult{}, nil
}

func (f *fakeSigningMgr) UnlockKeychain(context.Context, protocol.SigningKeychainRequest) (protocol.SigningKeychainResult, error) {
	return protocol.SigningKeychainResult{}, nil
}

func (f *fakeSigningMgr) LockKeychain(context.Context) (protocol.SigningKeychainResult, error) {
	return protocol.SigningKeychainResult{}, nil
}

func (f *fakeSigningMgr) ImportCert(_ context.Context, p12Path, p12Password, profilePath string) error {
	f.calls = append(f.calls, struct {
		p12Path     string
		p12Password string
		profilePath string
	}{p12Path: p12Path, p12Password: p12Password, profilePath: profilePath})
	return f.err
}

func TestCLISigningImportCertWiring(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "cfg", "daemon.json")
	wsRoot := filepath.Join(tmp, "ws")
	stateDir := filepath.Join(tmp, "state")

	var stdout, stderr bytes.Buffer
	if code := run([]string{
		"init",
		"--config", cfgPath,
		"--workspace-root", wsRoot,
		"--state-dir", stateDir,
	}, &stdout, &stderr); code != 0 {
		t.Fatalf("init exit = %d, stderr=%s", code, stderr.String())
	}

	p12Path := filepath.Join(tmp, "dev.p12")
	profPath := filepath.Join(tmp, "dev.mobileprovision")
	if err := os.WriteFile(p12Path, []byte("fake-p12"), 0o600); err != nil {
		t.Fatalf("write p12: %v", err)
	}
	if err := os.WriteFile(profPath, []byte("fake-profile"), 0o644); err != nil {
		t.Fatalf("write profile: %v", err)
	}

	// Missing --p12 returns non-zero.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"signing", "import-cert", "--config", cfgPath}, &stdout, &stderr); code == 0 {
		t.Fatalf("expected missing --p12 to fail")
	}

	origFactory := newSigningManagerFn
	t.Cleanup(func() { newSigningManagerFn = origFactory })

	fake := &fakeSigningMgr{}
	var gotConfigDir, gotStateDir string
	newSigningManagerFn = func(configDir, stateDirArg string, _ simulator.CommandRunner, _ *security.AuditLogger) signing.Manager {
		gotConfigDir = configDir
		gotStateDir = stateDirArg
		return fake
	}

	// 1. Reads P12_PASSWORD env var and never echoes secret.
	t.Setenv("P12_PASSWORD", "env-super-secret-p12")
	stdout.Reset()
	stderr.Reset()
	code := run([]string{
		"signing", "import-cert",
		"--p12", p12Path,
		"--profile", profPath,
		"--config", cfgPath,
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("signing import-cert (env) exit = %d, stderr=%s", code, stderr.String())
	}
	if gotConfigDir != filepath.Dir(cfgPath) || gotStateDir != stateDir {
		t.Fatalf("signing manager dirs = (%q, %q), want (%q, %q)", gotConfigDir, gotStateDir, filepath.Dir(cfgPath), stateDir)
	}
	if len(fake.calls) != 1 || fake.calls[0].p12Path != p12Path || fake.calls[0].p12Password != "env-super-secret-p12" || fake.calls[0].profilePath != profPath {
		t.Fatalf("unexpected ImportCert calls: %+v", fake.calls)
	}
	if strings.Contains(stdout.String()+stderr.String(), "env-super-secret-p12") {
		t.Fatalf("CLI output leaked P12_PASSWORD")
	}

	// 2. Prompts stdin cleanly when P12_PASSWORD is unset.
	if err := os.Unsetenv("P12_PASSWORD"); err != nil {
		t.Fatalf("Unsetenv: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	code = runWithIO(
		[]string{"signing", "import-cert", "--p12", p12Path, "--config", cfgPath},
		strings.NewReader("stdin-secret-p12\n"),
		&stdout,
		&stderr,
	)
	if code != 0 {
		t.Fatalf("signing import-cert (stdin) exit = %d, stderr=%s", code, stderr.String())
	}
	if len(fake.calls) != 2 || fake.calls[1].p12Password != "stdin-secret-p12" {
		t.Fatalf("expected second ImportCert call with stdin password, got %+v", fake.calls)
	}
	if strings.Contains(stdout.String()+stderr.String(), "stdin-secret-p12") {
		t.Fatalf("CLI output leaked stdin password")
	}

	// 3. Verify daemon.Version is bumped to 0.2.0.
	if daemon.Version != "0.2.0" {
		t.Fatalf("daemon.Version = %q, want 0.2.0", daemon.Version)
	}
}

func TestBuildDaemonHandlerWiring(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "cfg", "daemon.json")
	cfg := config.DaemonConfig{
		ListenAddr:        "127.0.0.1:0",
		Token:             "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		WorkspaceRoot:     filepath.Join(tmp, "workspaces"),
		StateDir:          filepath.Join(tmp, "state"),
		MaxArtifactBytes:  1024 * 1024,
		DefaultTimeoutSec: 30,
		MaxTimeoutSec:     60,
	}

	handler := buildDaemonHandler(cfg, cfgPath, false)

	// Verify V2 routes are wired and BlockSudo is enforced on both /v1/jobs and /v1/host/exec.
	doAuthed := func(method, target, body string) (int, string) {
		t.Helper()
		var rBody *strings.Reader
		if body != "" {
			rBody = strings.NewReader(body)
		} else {
			rBody = strings.NewReader("")
		}
		req := httptest.NewRequest(method, target, rBody)
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	if code, body := doAuthed(http.MethodPost, "/v1/jobs", `{"workspace_id":"ws-1","command":"sudo ls"}`); code != http.StatusForbidden || !strings.Contains(body, "sudo_blocked") {
		t.Fatalf("POST /v1/jobs sudo = %d %s, want 403 sudo_blocked", code, body)
	}
	if code, body := doAuthed(http.MethodPost, "/v1/host/exec", `{"command":"sudo ls"}`); code != http.StatusForbidden || !strings.Contains(body, "sudo_blocked") {
		t.Fatalf("POST /v1/host/exec sudo = %d %s, want 403 sudo_blocked", code, body)
	}
	if code, body := doAuthed(http.MethodGet, "/v1/env/doctor", ""); code != http.StatusOK || !strings.Contains(body, `"toolchains"`) {
		t.Fatalf("GET /v1/env/doctor = %d %s, want 200", code, body)
	}
	if code, body := doAuthed(http.MethodPost, "/v1/env/refresh", ""); code != http.StatusOK || !strings.Contains(body, `"ok":true`) {
		t.Fatalf("POST /v1/env/refresh = %d %s, want 200", code, body)
	}
	// Verify /v1/signing and /v1/devices are wired (not 501 Phase 2 placeholder).
	if code, _ := doAuthed(http.MethodGet, "/v1/signing/status", ""); code == http.StatusNotImplemented {
		t.Fatalf("GET /v1/signing/status returned 501, expected V2 handler")
	}
	if code, _ := doAuthed(http.MethodGet, "/v1/devices", ""); code == http.StatusNotImplemented {
		t.Fatalf("GET /v1/devices returned 501, expected V2 handler")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestCLIInitNoAuthDoctorAndServeValidation(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "cfg", "daemon.json")
	wsRoot := filepath.Join(tmp, "ws")
	stateDir := filepath.Join(tmp, "state")

	// 1. `mac-agentd init --no-auth` disables auth cleanly and prints no_auth client snippet.
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"init",
		"--config", cfgPath,
		"--listen", "127.0.0.1:7822",
		"--workspace-root", wsRoot,
		"--state-dir", stateDir,
		"--no-auth",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("init --no-auth exit = %d, want 0 (stderr=%s)", code, stderr.String())
	}

	cfg, err := config.LoadDaemonConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadDaemonConfig: %v", err)
	}
	if !cfg.AllowNoAuth || cfg.Token != "" || cfg.TLS.Enabled {
		t.Fatalf("unexpected --no-auth config: %+v", cfg)
	}
	outStr := stdout.String()
	for _, want := range []string{`"no_auth": true`, "http://127.0.0.1:7822", "WARNING"} {
		if !strings.Contains(outStr, want) {
			t.Fatalf("init --no-auth stdout missing %q:\n%s", want, outStr)
		}
	}

	// 2. `mac-agentd doctor` succeeds and notes allow_no_auth=true clearly.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"doctor", "--config", cfgPath}, &stdout, &stderr); code != 0 {
		t.Fatalf("doctor exit = %d, want 0 (stderr=%s)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "allow_no_auth=true") {
		t.Fatalf("doctor output missing allow_no_auth=true warning:\n%s", stdout.String())
	}

	// 3. Fail-closed: `mac-agentd serve` rejects empty token when allow_no_auth is false.
	emptyTokPath := filepath.Join(tmp, "empty-token.json")
	emptyCfg := config.DefaultDaemonConfig()
	emptyCfg.WorkspaceRoot = wsRoot
	emptyCfg.StateDir = stateDir
	emptyCfg.Token = ""
	emptyCfg.AllowNoAuth = false
	if err := config.SaveDaemonConfig(emptyTokPath, emptyCfg); err != nil {
		t.Fatalf("SaveDaemonConfig: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"serve", "--config", emptyTokPath}, &stdout, &stderr); code == 0 {
		t.Fatalf("expected serve with empty token and allow_no_auth=false to fail")
	}

	// 4. getJSONWithBearer omits Authorization header when token is empty.
	var seenAuth string
	cli := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			seenAuth = r.Header.Get("Authorization")
			rec := httptest.NewRecorder()
			rec.Header().Set("Content-Type", "application/json")
			_, _ = rec.WriteString(`{"ok":true,"version":"0.2.0"}`)
			return rec.Result(), nil
		}),
	}
	var health protocol.HealthResponse
	if err := getJSONWithBearer(cli, "http://127.0.0.1:7822/v1/health", "", &health); err != nil {
		t.Fatalf("getJSONWithBearer(empty token) failed: %v", err)
	}
	if seenAuth != "" {
		t.Fatalf("Authorization header = %q, want empty when token is empty", seenAuth)
	}
}

