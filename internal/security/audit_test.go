package security

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAuditLoggerWritesJSONL0600AndRedactsNothingSensitive(t *testing.T) {
	stateDir := t.TempDir()
	logger := NewAuditLogger(stateDir)

	code0 := 0
	code1 := 1
	fixedTime := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)

	if err := logger.Log(AuditEntry{
		Timestamp:  fixedTime,
		Action:     "host_exec",
		Target:     "__host_exec__",
		Command:    "brew --version",
		Outcome:    "succeeded",
		ExitCode:   &code0,
		DurationMs: 42,
	}); err != nil {
		t.Fatalf("Log(host_exec) error = %v", err)
	}

	// Sensitive inline secrets/flags/env values must be sanitized while empty optional fields are omitted.
	if err := logger.Log(AuditEntry{
		Action:   "signing_import",
		Target:   "build.keychain-db",
		Command:  "P12_PASSWORD=super-secret-p12 security import cert.p12 -k build.keychain-db -P my-p12-pass",
		Outcome:  "failed",
		ExitCode: &code1,
		Error:    "Authorization: Bearer tok_secret_12345 failed with MAC_AGENT_BUILD_KEYCHAIN_PASSWORD=keychain-pass-xyz",
	}); err != nil {
		t.Fatalf("Log(signing_import) error = %v", err)
	}

	// Concurrent appends must produce valid independent JSONL lines without corruption.
	const workers = 12
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c := idx % 2
			err := logger.Log(AuditEntry{
				Action:   "env_install",
				Target:   "brew",
				Command:  "brew install ffmpeg",
				Outcome:  "succeeded",
				ExitCode: &c,
			})
			if err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Log error = %v", err)
	}

	auditPath := filepath.Join(stateDir, "audit.jsonl")
	if runtime.GOOS != "windows" {
		info, err := os.Stat(auditPath)
		if err != nil {
			t.Fatalf("stat audit.jsonl: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("audit.jsonl mode = %o, want 0600", perm)
		}
	}

	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit.jsonl: %v", err)
	}
	content := string(raw)
	for _, secret := range []string{"super-secret-p12", "my-p12-pass", "tok_secret_12345", "keychain-pass-xyz"} {
		if strings.Contains(content, secret) {
			t.Fatalf("audit.jsonl leaked secret %q in:\n%s", secret, content)
		}
	}

	lines := strings.Split(strings.TrimSpace(content), "\n")
	if len(lines) != 2+workers {
		t.Fatalf("got %d JSONL lines, want %d", len(lines), 2+workers)
	}

	var firstRaw map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &firstRaw); err != nil {
		t.Fatalf("unmarshal line 0: %v", err)
	}
	if _, hasErr := firstRaw["error"]; hasErr {
		t.Fatalf("expected empty error field to be omitted, got %v", firstRaw)
	}

	var first AuditEntry
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatalf("unmarshal AuditEntry line 0: %v", err)
	}
	if !first.Timestamp.Equal(fixedTime) || first.Action != "host_exec" || first.Command != "brew --version" {
		t.Fatalf("unexpected first entry: %+v", first)
	}

	for i, line := range lines {
		var entry AuditEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("line %d is invalid JSON (%q): %v", i, line, err)
		}
		if entry.Timestamp.IsZero() {
			t.Fatalf("line %d missing timestamp", i)
		}
	}
}
