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

func TestDaemonConfigV2DefaultsAndExplicitFalse(t *testing.T) {
	def := DefaultDaemonConfig()
	if !def.IsHostExecAllowed() {
		t.Fatalf("IsHostExecAllowed() = false, want true")
	}
	if !def.IsEnvInstallAllowed() {
		t.Fatalf("IsEnvInstallAllowed() = false, want true")
	}
	if !def.IsSudoBlocked() {
		t.Fatalf("IsSudoBlocked() = false, want true")
	}
	if def.MaxRecordingSec != 120 {
		t.Fatalf("MaxRecordingSec = %d, want 120", def.MaxRecordingSec)
	}
	if def.RecordingRetentionCount != 20 {
		t.Fatalf("RecordingRetentionCount = %d, want 20", def.RecordingRetentionCount)
	}
	if def.RecordingRetentionDays != 7 {
		t.Fatalf("RecordingRetentionDays = %d, want 7", def.RecordingRetentionDays)
	}

	tmpDir := t.TempDir()
	partialPath := filepath.Join(tmpDir, "partial-v2.json")
	if err := os.WriteFile(partialPath, []byte(`{"token":"tok"}`), 0o600); err != nil {
		t.Fatalf("write partial-v2.json: %v", err)
	}
	partial, err := LoadDaemonConfig(partialPath)
	if err != nil {
		t.Fatalf("LoadDaemonConfig(partial-v2) failed: %v", err)
	}
	if !partial.IsHostExecAllowed() || !partial.IsEnvInstallAllowed() || !partial.IsSudoBlocked() {
		t.Fatalf("expected V2 *bool policies to default true on partial JSON")
	}
	if partial.MaxRecordingSec != 120 || partial.RecordingRetentionCount != 20 || partial.RecordingRetentionDays != 7 {
		t.Fatalf("unexpected V2 defaults on partial JSON: %+v", partial)
	}

	overridePath := filepath.Join(tmpDir, "override-v2.json")
	overrideJSON := `{
  "token": "tok",
  "allow_host_exec": false,
  "allow_env_install": false,
  "block_sudo": false,
  "max_recording_sec": 999,
  "recording_retention_count": 50,
  "recording_retention_days": 14
}`
	if err := os.WriteFile(overridePath, []byte(overrideJSON), 0o600); err != nil {
		t.Fatalf("write override-v2.json: %v", err)
	}
	loaded, err := LoadDaemonConfig(overridePath)
	if err != nil {
		t.Fatalf("LoadDaemonConfig(override-v2) failed: %v", err)
	}
	if loaded.IsHostExecAllowed() {
		t.Fatalf("IsHostExecAllowed() = true, want false")
	}
	if loaded.IsEnvInstallAllowed() {
		t.Fatalf("IsEnvInstallAllowed() = true, want false")
	}
	if loaded.IsSudoBlocked() {
		t.Fatalf("IsSudoBlocked() = true, want false")
	}
	if loaded.MaxRecordingSec != 600 {
		t.Fatalf("MaxRecordingSec = %d, want clamped 600", loaded.MaxRecordingSec)
	}
	if loaded.RecordingRetentionCount != 50 || loaded.RecordingRetentionDays != 14 {
		t.Fatalf("unexpected recording retention overrides: count=%d days=%d", loaded.RecordingRetentionCount, loaded.RecordingRetentionDays)
	}
}

func TestNoAuthConfigAndEnvOverrides(t *testing.T) {
	def := DefaultDaemonConfig()
	if def.AllowNoAuth {
		t.Fatalf("DefaultDaemonConfig().AllowNoAuth = true, want false (fail-closed default)")
	}

	tmpDir := t.TempDir()
	daemonPath := filepath.Join(tmpDir, "daemon-noauth.json")
	wantDaemon := def
	wantDaemon.Token = ""
	wantDaemon.AllowNoAuth = true
	if err := SaveDaemonConfig(daemonPath, wantDaemon); err != nil {
		t.Fatalf("SaveDaemonConfig failed: %v", err)
	}
	gotDaemon, err := LoadDaemonConfig(daemonPath)
	if err != nil {
		t.Fatalf("LoadDaemonConfig failed: %v", err)
	}
	if !gotDaemon.AllowNoAuth || gotDaemon.Token != "" {
		t.Fatalf("loaded daemon no-auth config = (allow_no_auth=%v, token=%q), want (true, \"\")", gotDaemon.AllowNoAuth, gotDaemon.Token)
	}

	clientPath := filepath.Join(tmpDir, "client-noauth.json")
	if err := SaveClientConfig(clientPath, ClientConfig{
		URL:    "http://192.168.1.50:7820",
		NoAuth: true,
	}); err != nil {
		t.Fatalf("SaveClientConfig failed: %v", err)
	}

	t.Setenv("MAC_AGENT_URL", "")
	t.Setenv("MAC_AGENT_TOKEN", "")
	t.Setenv("MAC_AGENT_TLS_FINGERPRINT", "")
	t.Setenv("MAC_AGENT_NO_AUTH", "")
	t.Setenv("MAC_AGENT_CONFIG", "")

	gotClient, err := LoadClientConfig(clientPath)
	if err != nil {
		t.Fatalf("LoadClientConfig(no_auth) failed: %v", err)
	}
	if !gotClient.NoAuth || gotClient.Token != "" || gotClient.URL != "http://192.168.1.50:7820" {
		t.Fatalf("gotClient = %+v, want NoAuth=true Token=\"\" URL=http://192.168.1.50:7820", gotClient)
	}

	// MAC_AGENT_NO_AUTH=false overrides no_auth=true in client.json.
	t.Setenv("MAC_AGENT_NO_AUTH", "false")
	gotFalse, err := LoadClientConfig(clientPath)
	if err != nil {
		t.Fatalf("LoadClientConfig(MAC_AGENT_NO_AUTH=false) failed: %v", err)
	}
	if gotFalse.NoAuth {
		t.Fatalf("expected MAC_AGENT_NO_AUTH=false to override file no_auth=true")
	}

	// Invalid MAC_AGENT_NO_AUTH returns an error.
	t.Setenv("MAC_AGENT_NO_AUTH", "maybe")
	if _, err := LoadClientConfig(clientPath); err == nil {
		t.Fatalf("expected invalid MAC_AGENT_NO_AUTH value to fail")
	}

	// Env-only fallback works with MAC_AGENT_URL + MAC_AGENT_NO_AUTH=1 and no client.json.
	t.Setenv("USERPROFILE", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	t.Setenv("MAC_AGENT_URL", "http://mac-mini.local:7820")
	t.Setenv("MAC_AGENT_TOKEN", "")
	t.Setenv("MAC_AGENT_NO_AUTH", "1")
	envOnly, err := LoadClientConfig("")
	if err != nil {
		t.Fatalf("LoadClientConfig env-only no-auth failed: %v", err)
	}
	if envOnly.URL != "http://mac-mini.local:7820" || !envOnly.NoAuth || envOnly.Token != "" {
		t.Fatalf("envOnly = %+v, want URL+NoAuth=true", envOnly)
	}
}
