package config

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestDaemonConfigSaveLoadDefaults(t *testing.T) {
	def := DefaultDaemonConfig()
	if def.ListenAddr != "0.0.0.0:7820" {
		t.Fatalf("ListenAddr = %q, want 0.0.0.0:7820", def.ListenAddr)
	}
	if def.DefaultTimeoutSec != 900 {
		t.Fatalf("DefaultTimeoutSec = %d, want 900", def.DefaultTimeoutSec)
	}
	if def.MaxTimeoutSec != 3600 {
		t.Fatalf("MaxTimeoutSec = %d, want 3600", def.MaxTimeoutSec)
	}
	if def.MaxArtifactBytes != 2<<30 {
		t.Fatalf("MaxArtifactBytes = %d, want %d", def.MaxArtifactBytes, int64(2<<30))
	}
	if def.JobRetentionCount != 100 {
		t.Fatalf("JobRetentionCount = %d, want 100", def.JobRetentionCount)
	}
	if def.JobRetentionDays != 7 {
		t.Fatalf("JobRetentionDays = %d, want 7", def.JobRetentionDays)
	}
	if !def.KeepAwake {
		t.Fatalf("KeepAwake = false, want true")
	}
	if def.WorkspaceRoot == "" || def.StateDir == "" {
		t.Fatalf("WorkspaceRoot (%q) and StateDir (%q) must be populated", def.WorkspaceRoot, def.StateDir)
	}

	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "daemon.json")

	want := def
	want.Token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	want.KeepAwake = false
	want.ExtraPath = []string{"/opt/custom/bin"}
	want.ExtraEnv = map[string]string{"FOO": "bar"}
	want.TLS = TLSConfig{
		Enabled:  true,
		CertPath: filepath.Join(tmpDir, "cert.pem"),
		KeyPath:  filepath.Join(tmpDir, "key.pem"),
	}

	if err := SaveDaemonConfig(cfgPath, want); err != nil {
		t.Fatalf("SaveDaemonConfig failed: %v", err)
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(cfgPath)
		if err != nil {
			t.Fatalf("stat daemon.json: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("daemon.json mode = %o, want 0600", perm)
		}
	}

	got, err := LoadDaemonConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadDaemonConfig failed: %v", err)
	}
	if got.Token != want.Token {
		t.Fatalf("Token = %q, want %q", got.Token, want.Token)
	}
	if got.KeepAwake != false {
		t.Fatalf("KeepAwake = %v, want false", got.KeepAwake)
	}
	if got.ListenAddr != want.ListenAddr || got.DefaultTimeoutSec != 900 || got.MaxTimeoutSec != 3600 {
		t.Fatalf("loaded defaults mismatch: %+v", got)
	}
	if len(got.ExtraPath) != 1 || got.ExtraPath[0] != "/opt/custom/bin" {
		t.Fatalf("ExtraPath = %v, want [/opt/custom/bin]", got.ExtraPath)
	}
	if got.ExtraEnv["FOO"] != "bar" {
		t.Fatalf("ExtraEnv = %v, want FOO=bar", got.ExtraEnv)
	}
	if !got.TLS.Enabled || got.TLS.CertPath != want.TLS.CertPath || got.TLS.KeyPath != want.TLS.KeyPath {
		t.Fatalf("TLS = %+v, want %+v", got.TLS, want.TLS)
	}

	// Partial JSON should inherit defaults.
	partialPath := filepath.Join(tmpDir, "partial.json")
	if err := os.WriteFile(partialPath, []byte(`{"token":"tok-only"}`), 0o600); err != nil {
		t.Fatalf("write partial.json: %v", err)
	}
	partial, err := LoadDaemonConfig(partialPath)
	if err != nil {
		t.Fatalf("LoadDaemonConfig(partial) failed: %v", err)
	}
	if partial.Token != "tok-only" {
		t.Fatalf("partial.Token = %q, want tok-only", partial.Token)
	}
	if partial.ListenAddr != "0.0.0.0:7820" || partial.MaxArtifactBytes != 2<<30 || partial.JobRetentionCount != 100 {
		t.Fatalf("partial defaults not preserved: %+v", partial)
	}
}

func TestClientConfigEnvOverrides(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "client.json")

	saved := ClientConfig{
		URL:               "http://192.168.1.50:7820",
		Token:             "file-token",
		TLSFingerprint:    "AA:BB:CC",
		AllowedOutputDirs: []string{filepath.Join(tmpDir, "downloads")},
		ExecutableGlobs:   []string{"*.sh", "bin/*"},
	}
	if err := SaveClientConfig(cfgPath, saved); err != nil {
		t.Fatalf("SaveClientConfig failed: %v", err)
	}

	t.Setenv("MAC_AGENT_URL", "")
	t.Setenv("MAC_AGENT_TOKEN", "")
	t.Setenv("MAC_AGENT_TLS_FINGERPRINT", "")
	t.Setenv("MAC_AGENT_CONFIG", "")

	loaded, err := LoadClientConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadClientConfig without env overrides failed: %v", err)
	}
	if loaded.URL != saved.URL || loaded.Token != saved.Token || loaded.TLSFingerprint != saved.TLSFingerprint {
		t.Fatalf("loaded = %+v, want %+v", loaded, saved)
	}

	t.Setenv("MAC_AGENT_URL", "https://mac-mini.local:7820")
	t.Setenv("MAC_AGENT_TOKEN", "env-token-override")
	t.Setenv("MAC_AGENT_TLS_FINGERPRINT", "11:22:33:44")
	t.Setenv("MAC_AGENT_CONFIG", cfgPath)

	overridden, err := LoadClientConfig("")
	if err != nil {
		t.Fatalf("LoadClientConfig(\"\") with MAC_AGENT_CONFIG failed: %v", err)
	}
	if overridden.URL != "https://mac-mini.local:7820" {
		t.Fatalf("URL = %q, want https://mac-mini.local:7820", overridden.URL)
	}
	if overridden.Token != "env-token-override" {
		t.Fatalf("Token = %q, want env-token-override", overridden.Token)
	}
	if overridden.TLSFingerprint != "11:22:33:44" {
		t.Fatalf("TLSFingerprint = %q, want 11:22:33:44", overridden.TLSFingerprint)
	}
	if len(overridden.AllowedOutputDirs) != 1 || overridden.AllowedOutputDirs[0] != saved.AllowedOutputDirs[0] {
		t.Fatalf("AllowedOutputDirs = %v, want %v", overridden.AllowedOutputDirs, saved.AllowedOutputDirs)
	}
	if len(overridden.ExecutableGlobs) != 2 || overridden.ExecutableGlobs[0] != "*.sh" {
		t.Fatalf("ExecutableGlobs = %v, want %v", overridden.ExecutableGlobs, saved.ExecutableGlobs)
	}
}
