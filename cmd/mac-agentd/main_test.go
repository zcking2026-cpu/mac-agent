package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mac-agent/mac-agent/internal/config"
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
