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

func TestDaemonConfigV3DefaultsClampingAndPolicy(t *testing.T) {
	def := DefaultDaemonConfig()
	if def.MaxConcurrentJobs != 2 {
		t.Fatalf("MaxConcurrentJobs = %d, want 2", def.MaxConcurrentJobs)
	}
	if def.MaxQueuedJobs != 20 {
		t.Fatalf("MaxQueuedJobs = %d, want 20", def.MaxQueuedJobs)
	}
	if def.MaxQueueWaitSec != 1800 {
		t.Fatalf("MaxQueueWaitSec = %d, want 1800", def.MaxQueueWaitSec)
	}
	if def.DefaultLeaseTTLSec != 180 {
		t.Fatalf("DefaultLeaseTTLSec = %d, want 180", def.DefaultLeaseTTLSec)
	}
	if def.MaxLeaseTTLSec != 1800 {
		t.Fatalf("MaxLeaseTTLSec = %d, want 1800", def.MaxLeaseTTLSec)
	}
	if !def.IsSelfUpdateAllowed() {
		t.Fatalf("IsSelfUpdateAllowed() = false, want true")
	}
	if def.CodesignIdentity != "" {
		t.Fatalf("CodesignIdentity = %q, want empty", def.CodesignIdentity)
	}

	tmpDir := t.TempDir()

	// Partial JSON should inherit V3 defaults.
	partialPath := filepath.Join(tmpDir, "partial-v3.json")
	if err := os.WriteFile(partialPath, []byte(`{"token":"tok"}`), 0o600); err != nil {
		t.Fatalf("write partial-v3.json: %v", err)
	}
	partial, err := LoadDaemonConfig(partialPath)
	if err != nil {
		t.Fatalf("LoadDaemonConfig(partial-v3) failed: %v", err)
	}
	if partial.MaxConcurrentJobs != 2 || partial.MaxQueuedJobs != 20 || partial.MaxQueueWaitSec != 1800 ||
		partial.DefaultLeaseTTLSec != 180 || partial.MaxLeaseTTLSec != 1800 || !partial.IsSelfUpdateAllowed() {
		t.Fatalf("partial V3 defaults not preserved: %+v", partial)
	}

	// Zero / negative values reset to defaults.
	zeroPath := filepath.Join(tmpDir, "zero-v3.json")
	zeroJSON := `{
  "token": "tok",
  "max_concurrent_jobs": 0,
  "max_queued_jobs": -5,
  "max_queue_wait_sec": 0,
  "default_lease_ttl_sec": -10,
  "max_lease_ttl_sec": 0
}`
	if err := os.WriteFile(zeroPath, []byte(zeroJSON), 0o600); err != nil {
		t.Fatalf("write zero-v3.json: %v", err)
	}
	zeroCfg, err := LoadDaemonConfig(zeroPath)
	if err != nil {
		t.Fatalf("LoadDaemonConfig(zero-v3) failed: %v", err)
	}
	if zeroCfg.MaxConcurrentJobs != 2 || zeroCfg.MaxQueuedJobs != 20 || zeroCfg.MaxQueueWaitSec != 1800 ||
		zeroCfg.DefaultLeaseTTLSec != 180 || zeroCfg.MaxLeaseTTLSec != 1800 {
		t.Fatalf("zero/negative values should fallback to defaults, got: %+v", zeroCfg)
	}

	// Low out-of-bounds values clamp to minimums.
	lowPath := filepath.Join(tmpDir, "low-v3.json")
	lowJSON := `{
  "token": "tok",
  "max_concurrent_jobs": 1,
  "max_queued_jobs": 1,
  "max_queue_wait_sec": 5,
  "default_lease_ttl_sec": 5,
  "max_lease_ttl_sec": 10
}`
	if err := os.WriteFile(lowPath, []byte(lowJSON), 0o600); err != nil {
		t.Fatalf("write low-v3.json: %v", err)
	}
	lowCfg, err := LoadDaemonConfig(lowPath)
	if err != nil {
		t.Fatalf("LoadDaemonConfig(low-v3) failed: %v", err)
	}
	if lowCfg.MaxConcurrentJobs != 1 || lowCfg.MaxQueuedJobs != 1 || lowCfg.MaxQueueWaitSec != 30 ||
		lowCfg.DefaultLeaseTTLSec != 15 || lowCfg.MaxLeaseTTLSec != 15 {
		t.Fatalf("low clamping mismatch: %+v", lowCfg)
	}

	// High out-of-bounds values clamp to maximums.
	highPath := filepath.Join(tmpDir, "high-v3.json")
	highJSON := `{
  "token": "tok",
  "max_concurrent_jobs": 100,
  "max_queued_jobs": 999,
  "max_queue_wait_sec": 99999,
  "default_lease_ttl_sec": 9999,
  "max_lease_ttl_sec": 99999
}`
	if err := os.WriteFile(highPath, []byte(highJSON), 0o600); err != nil {
		t.Fatalf("write high-v3.json: %v", err)
	}
	highCfg, err := LoadDaemonConfig(highPath)
	if err != nil {
		t.Fatalf("LoadDaemonConfig(high-v3) failed: %v", err)
	}
	if highCfg.MaxConcurrentJobs != 32 || highCfg.MaxQueuedJobs != 200 || highCfg.MaxQueueWaitSec != 7200 ||
		highCfg.DefaultLeaseTTLSec != 1800 || highCfg.MaxLeaseTTLSec != 7200 {
		t.Fatalf("high clamping mismatch: %+v", highCfg)
	}

	// MaxLeaseTTLSec < DefaultLeaseTTLSec clamps up to DefaultLeaseTTLSec.
	relPath := filepath.Join(tmpDir, "rel-v3.json")
	relJSON := `{
  "token": "tok",
  "default_lease_ttl_sec": 600,
  "max_lease_ttl_sec": 300,
  "allow_self_update": false,
  "codesign_identity": "Developer ID Application: Test (TEAMID)"
}`
	if err := os.WriteFile(relPath, []byte(relJSON), 0o600); err != nil {
		t.Fatalf("write rel-v3.json: %v", err)
	}
	relCfg, err := LoadDaemonConfig(relPath)
	if err != nil {
		t.Fatalf("LoadDaemonConfig(rel-v3) failed: %v", err)
	}
	if relCfg.DefaultLeaseTTLSec != 600 || relCfg.MaxLeaseTTLSec != 600 {
		t.Fatalf("MaxLeaseTTLSec < DefaultLeaseTTLSec clamping failed: default=%d max=%d", relCfg.DefaultLeaseTTLSec, relCfg.MaxLeaseTTLSec)
	}
	if relCfg.IsSelfUpdateAllowed() {
		t.Fatalf("IsSelfUpdateAllowed() = true, want false")
	}
	if relCfg.CodesignIdentity != "Developer ID Application: Test (TEAMID)" {
		t.Fatalf("CodesignIdentity = %q, want Developer ID Application: Test (TEAMID)", relCfg.CodesignIdentity)
	}

	// Round-trip save & load preserves codesign_identity and allow_self_update=false.
	rtPath := filepath.Join(tmpDir, "roundtrip-v3.json")
	if err := SaveDaemonConfig(rtPath, relCfg); err != nil {
		t.Fatalf("SaveDaemonConfig(relCfg) failed: %v", err)
	}
	rtCfg, err := LoadDaemonConfig(rtPath)
	if err != nil {
		t.Fatalf("LoadDaemonConfig(roundtrip-v3) failed: %v", err)
	}
	if rtCfg.CodesignIdentity != relCfg.CodesignIdentity || rtCfg.IsSelfUpdateAllowed() {
		t.Fatalf("roundtrip mismatch: %+v", rtCfg)
	}
}
