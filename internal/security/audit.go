package security

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	auditRedactedMarker = "[REDACTED]"
	maxAuditFieldBytes  = 4096
)

// AuditEntry describes a single security-relevant host, install, or signing action.
type AuditEntry struct {
	Timestamp  time.Time `json:"timestamp"`
	Action     string    `json:"action"`
	Target     string    `json:"target,omitempty"`
	Command    string    `json:"command,omitempty"`
	Outcome    string    `json:"outcome"`
	ExitCode   *int      `json:"exit_code,omitempty"`
	DurationMs int64     `json:"duration_ms,omitempty"`
	Error      string    `json:"error,omitempty"`
}

// AuditLogger appends concurrency-safe, secret-sanitized JSONL entries to <stateDir>/audit.jsonl with mode 0600.
type AuditLogger struct {
	mu   sync.Mutex
	path string
}

// NewAuditLogger constructs an AuditLogger writing to <stateDir>/audit.jsonl.
func NewAuditLogger(stateDir string) *AuditLogger {
	trimmed := strings.TrimSpace(stateDir)
	if trimmed == "" {
		return &AuditLogger{}
	}
	return &AuditLogger{
		path: filepath.Join(trimmed, "audit.jsonl"),
	}
}

// Path returns the target audit.jsonl file path.
func (a *AuditLogger) Path() string {
	if a == nil {
		return ""
	}
	return a.path
}

// Log sanitizes entry fields and atomically appends one JSON line to <stateDir>/audit.jsonl.
func (a *AuditLogger) Log(entry AuditEntry) error {
	if a == nil {
		return nil
	}
	if a.path == "" {
		return errors.New("audit logger stateDir is required")
	}

	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now().UTC()
	} else {
		entry.Timestamp = entry.Timestamp.UTC()
	}
	entry.Action = sanitizeAuditField(entry.Action)
	entry.Target = sanitizeAuditField(entry.Target)
	entry.Command = sanitizeAuditField(entry.Command)
	entry.Outcome = sanitizeAuditField(entry.Outcome)
	entry.Error = sanitizeAuditField(entry.Error)

	line, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshal audit entry: %w", err)
	}
	line = append(line, '\n')

	a.mu.Lock()
	defer a.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(a.path), 0o700); err != nil {
		return fmt.Errorf("create audit dir: %w", err)
	}
	f, err := os.OpenFile(a.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open audit log %q: %w", a.path, err)
	}
	_, writeErr := f.Write(line)
	chmodErr := f.Chmod(0o600)
	closeErr := f.Close()

	if writeErr != nil {
		return fmt.Errorf("write audit log %q: %w", a.path, writeErr)
	}
	if chmodErr != nil {
		return fmt.Errorf("chmod audit log %q: %w", a.path, chmodErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close audit log %q: %w", a.path, closeErr)
	}
	return nil
}

var (
	reBearerToken     = regexp.MustCompile(`(?i)\bBearer\s+[^\s"';]+`)
	reSecretEnvAssign = regexp.MustCompile(`(?i)\b([A-Z0-9_]*(?:PASSWORD|PASSPHRASE|TOKEN|SECRET|API_KEY|AUTH_KEY|SIGNING_KEY|KEYCHAIN_PASS)[A-Z0-9_]*)=("[^"]*"|'[^']*'|[^\s"';]+)`)
	reSecretFlagValue = regexp.MustCompile(`(?i)(^|\s)(--password|--passphrase|--token|-P|-k)(?:\s+|=)("[^"]*"|'[^']*'|[^\s"';]+)`)
)

func sanitizeAuditField(s string) string {
	if s == "" {
		return ""
	}
	cleaned := strings.NewReplacer("\r", " ", "\n", " ", "\x00", "").Replace(s)
	cleaned = reBearerToken.ReplaceAllString(cleaned, "Bearer "+auditRedactedMarker)
	cleaned = reSecretEnvAssign.ReplaceAllString(cleaned, "$1="+auditRedactedMarker)
	cleaned = reSecretFlagValue.ReplaceAllStringFunc(cleaned, func(match string) string {
		trimmed := strings.TrimLeft(match, " \t")
		lead := match[:len(match)-len(trimmed)]
		if eqIdx := strings.IndexByte(trimmed, '='); eqIdx > 0 {
			return lead + trimmed[:eqIdx+1] + auditRedactedMarker
		}
		if spIdx := strings.IndexAny(trimmed, " \t"); spIdx > 0 {
			return lead + trimmed[:spIdx] + " " + auditRedactedMarker
		}
		return match
	})
	if len(cleaned) > maxAuditFieldBytes {
		cleaned = cleaned[:maxAuditFieldBytes]
	}
	return strings.TrimSpace(cleaned)
}
