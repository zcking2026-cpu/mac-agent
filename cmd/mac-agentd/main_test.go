package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mac-agent/mac-agent/internal/config"
	"github.com/mac-agent/mac-agent/internal/daemon"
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
