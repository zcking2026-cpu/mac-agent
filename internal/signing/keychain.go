package signing

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mac-agent/mac-agent/internal/protocol"
	"github.com/mac-agent/mac-agent/internal/security"
	"github.com/mac-agent/mac-agent/internal/simulator"
)

const (
	defaultKeychainTimeoutSec = 1800
	buildKeychainFileName     = "mac-agent-build.keychain-db"
	signingKeyFileName        = "signing.key"
	keychainPasswordEnvVar    = "MAC_AGENT_BUILD_KEYCHAIN_PASSWORD"
	manualImportHint          = "mac-agentd signing import-cert --p12 <path.p12> --profile <path.mobileprovision>"
)

// Manager inspects code signing identities/profiles and manages the isolated mac-agent build keychain.
// It never creates, unlocks, modifies, or locks login.keychain-db.
type Manager interface {
	Status(ctx context.Context) (protocol.SigningStatusResponse, error)
	CreateKeychain(ctx context.Context, req protocol.SigningKeychainRequest) (protocol.SigningKeychainResult, error)
	UnlockKeychain(ctx context.Context, req protocol.SigningKeychainRequest) (protocol.SigningKeychainResult, error)
	LockKeychain(ctx context.Context) (protocol.SigningKeychainResult, error)
	ImportCert(ctx context.Context, p12Path, p12Password, profilePath string) error
}

// ExecManager implements Manager by invoking macOS `security` strictly against the isolated build keychain.
type ExecManager struct {
	configDir   string
	stateDir    string
	runner      simulator.CommandRunner
	audit       *security.AuditLogger
	profileDirs []string
}

var _ Manager = (*ExecManager)(nil)

// BuildKeychainPath returns the fixed isolated build keychain path under stateDir.
func BuildKeychainPath(stateDir string) string {
	trimmed := strings.TrimSpace(stateDir)
	if trimmed == "" {
		return ""
	}
	return filepath.Join(trimmed, "keychains", buildKeychainFileName)
}

// SigningKeyPath returns the fixed build keychain passphrase file path under configDir.
func SigningKeyPath(configDir string) string {
	trimmed := strings.TrimSpace(configDir)
	if trimmed == "" {
		return ""
	}
	return filepath.Join(trimmed, signingKeyFileName)
}

// NewExecManager constructs an ExecManager rooted at configDir and stateDir.
// When profileDirs is empty, standard Xcode and MobileDevice provisioning profile directories are scanned.
func NewExecManager(
	configDir, stateDir string,
	runner simulator.CommandRunner,
	audit *security.AuditLogger,
	profileDirs []string,
) *ExecManager {
	if runner == nil {
		runner = simulator.NewOSCommandRunner(nil)
	}
	var dirs []string
	for _, d := range profileDirs {
		if trimmed := strings.TrimSpace(d); trimmed != "" {
			dirs = append(dirs, trimmed)
		}
	}
	if len(dirs) == 0 {
		if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
			dirs = []string{
				filepath.Join(home, "Library", "Developer", "Xcode", "UserData", "Provisioning Profiles"),
				filepath.Join(home, "Library", "MobileDevice", "Provisioning Profiles"),
			}
		}
	}
	return &ExecManager{
		configDir:   strings.TrimSpace(configDir),
		stateDir:    strings.TrimSpace(stateDir),
		runner:      runner,
		audit:       audit,
		profileDirs: dirs,
	}
}

func redactSecrets(text string, secrets ...string) string {
	if text == "" {
		return ""
	}
	unique := make([]string, 0, len(secrets))
	seen := make(map[string]struct{}, len(secrets))
	for _, s := range secrets {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			unique = append(unique, s)
		}
	}
	// Replace longer secrets first so substring collisions still redact fully.
	sort.Slice(unique, func(i, j int) bool {
		return len(unique[i]) > len(unique[j])
	})
	out := text
	for _, s := range unique {
		out = strings.ReplaceAll(out, s, "[REDACTED]")
	}
	return out
}

func formatRedactedCmdError(op string, err error, stderr []byte, secrets ...string) error {
	var msg string
	stderrMsg := strings.TrimSpace(string(stderr))
	if stderrMsg != "" {
		msg = fmt.Sprintf("signing: %s: %v: %s", op, err, stderrMsg)
	} else {
		msg = fmt.Sprintf("signing: %s: %v", op, err)
	}
	return errors.New(redactSecrets(msg, secrets...))
}

func extractExitCode(err error) int {
	if err == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode()
	}
	return 1
}

func (m *ExecManager) logAudit(
	action, target, command, outcome string,
	exitCode int,
	started time.Time,
	err error,
	secrets ...string,
) {
	if m.audit == nil {
		return
	}
	code := exitCode
	var errMsg string
	if err != nil {
		errMsg = redactSecrets(err.Error(), secrets...)
	}
	_ = m.audit.Log(security.AuditEntry{
		Action:     action,
		Target:     redactSecrets(target, secrets...),
		Command:    redactSecrets(command, secrets...),
		Outcome:    outcome,
		ExitCode:   &code,
		DurationMs: time.Since(started).Milliseconds(),
		Error:      errMsg,
	})
}

func (m *ExecManager) requireBuildKeychainPath() (string, error) {
	kc := BuildKeychainPath(m.stateDir)
	if kc == "" {
		return "", errors.New("signing: stateDir is required")
	}
	return kc, nil
}

func (m *ExecManager) resolveKeychainPassword(createIfMissing bool) (string, error) {
	if envPass := os.Getenv(keychainPasswordEnvVar); envPass != "" {
		return envPass, nil
	}
	keyPath := SigningKeyPath(m.configDir)
	if keyPath == "" {
		return "", errors.New("signing: configDir is required")
	}

	raw, err := os.ReadFile(keyPath)
	if err == nil {
		pass := strings.TrimRight(string(raw), "\r\n")
		if pass != "" {
			if createIfMissing {
				if chmodErr := os.Chmod(keyPath, 0o600); chmodErr != nil {
					return "", fmt.Errorf("signing: chmod %q: %w", keyPath, chmodErr)
				}
			}
			return pass, nil
		}
		if !createIfMissing {
			return "", fmt.Errorf("signing: signing key file %q is empty", keyPath)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("signing: read signing key %q: %w", keyPath, err)
	} else if !createIfMissing {
		return "", fmt.Errorf("signing: build keychain passphrase not found at %q (create keychain first or set %s)", keyPath, keychainPasswordEnvVar)
	}

	generated, genErr := security.GenerateToken()
	if genErr != nil {
		return "", fmt.Errorf("signing: generate build keychain passphrase: %w", genErr)
	}
	if writeErr := security.WriteFile0600(keyPath, []byte(generated)); writeErr != nil {
		return "", fmt.Errorf("signing: persist signing key %q: %w", keyPath, writeErr)
	}
	return generated, nil
}

func normalizeTimeoutSec(timeoutSec int) (int, error) {
	if timeoutSec < 0 {
		return 0, errors.New("signing: timeout_sec must not be negative")
	}
	if timeoutSec == 0 {
		return defaultKeychainTimeoutSec, nil
	}
	return timeoutSec, nil
}

// Status reports available codesigning identities, isolated build keychain state, and installed provisioning profiles.
func (m *ExecManager) Status(ctx context.Context) (protocol.SigningStatusResponse, error) {
	kcPath, err := m.requireBuildKeychainPath()
	if err != nil {
		return protocol.SigningStatusResponse{}, err
	}

	identOut, identStderr, err := m.runner.Run(ctx, "security", "find-identity", "-v", "-p", "codesigning")
	if err != nil {
		return protocol.SigningStatusResponse{}, formatRedactedCmdError("security find-identity", err, identStderr)
	}
	identities := parseFindIdentityOutput(string(identOut), "")

	buildIdentities := []protocol.SigningIdentity{}
	buildExists := false
	buildUnlocked := false

	if info, statErr := os.Stat(kcPath); statErr == nil && !info.IsDir() {
		buildExists = true
		if _, _, infoErr := m.runner.Run(ctx, "security", "show-keychain-info", kcPath); infoErr == nil {
			buildUnlocked = true
		}

		bOut, bStderr, bErr := m.runner.Run(ctx, "security", "find-identity", "-v", "-p", "codesigning", kcPath)
		if bErr != nil {
			if buildUnlocked {
				return protocol.SigningStatusResponse{}, formatRedactedCmdError("security find-identity build keychain", bErr, bStderr)
			}
		} else {
			buildIdentities = parseFindIdentityOutput(string(bOut), kcPath)
		}
	} else if statErr != nil && !errors.Is(statErr, fs.ErrNotExist) {
		return protocol.SigningStatusResponse{}, fmt.Errorf("signing: stat build keychain %q: %w", kcPath, statErr)
	}

	profiles, err := m.scanProfiles()
	if err != nil {
		return protocol.SigningStatusResponse{}, err
	}

	resp := protocol.SigningStatusResponse{
		Identities:              identities,
		BuildKeychainIdentities: buildIdentities,
		Profiles:                profiles,
		BuildKeychainPath:       kcPath,
		BuildKeychainExists:     buildExists,
		BuildKeychainUnlocked:   buildUnlocked,
	}
	if !buildExists || (buildUnlocked && len(buildIdentities) == 0) {
		resp.ManualImportCommand = manualImportHint
	}
	return resp, nil
}

// CreateKeychain creates the isolated mac-agent build keychain, preserves existing user search-list keychains
// (such as login.keychain-db without ever modifying them), and applies the auto-lock timeout.
func (m *ExecManager) CreateKeychain(ctx context.Context, req protocol.SigningKeychainRequest) (protocol.SigningKeychainResult, error) {
	started := time.Now()
	kcPath, err := m.requireBuildKeychainPath()
	if err != nil {
		return protocol.SigningKeychainResult{}, err
	}
	timeoutSec, err := normalizeTimeoutSec(req.TimeoutSec)
	if err != nil {
		return protocol.SigningKeychainResult{}, err
	}

	kcPass, err := m.resolveKeychainPassword(true)
	if err != nil {
		m.logAudit("signing_create_keychain", kcPath, "security create-keychain", "failed", 1, started, err)
		return protocol.SigningKeychainResult{}, err
	}

	if err := os.MkdirAll(filepath.Dir(kcPath), 0o700); err != nil {
		retErr := fmt.Errorf("signing: create keychains dir: %w", err)
		m.logAudit("signing_create_keychain", kcPath, "mkdir keychains", "failed", 1, started, retErr, kcPass)
		return protocol.SigningKeychainResult{}, retErr
	}

	cmdAudit := fmt.Sprintf("security create-keychain -p [REDACTED] %s", kcPath)
	if _, stderr, runErr := m.runner.Run(ctx, "security", "create-keychain", "-p", kcPass, kcPath); runErr != nil {
		retErr := formatRedactedCmdError("create-keychain", runErr, stderr, kcPass)
		m.logAudit("signing_create_keychain", kcPath, cmdAudit, "failed", extractExitCode(runErr), started, retErr, kcPass)
		return protocol.SigningKeychainResult{}, retErr
	}

	listOut, listStderr, listErr := m.runner.Run(ctx, "security", "list-keychains", "-d", "user")
	if listErr != nil {
		retErr := formatRedactedCmdError("list-keychains", listErr, listStderr, kcPass)
		m.logAudit("signing_create_keychain", kcPath, "security list-keychains -d user", "failed", extractExitCode(listErr), started, retErr, kcPass)
		return protocol.SigningKeychainResult{}, retErr
	}

	searchList := appendKeychainToSearchList(parseKeychainSearchList(string(listOut)), kcPath)
	setArgs := make([]string, 0, 3+len(searchList))
	setArgs = append(setArgs, "list-keychains", "-d", "user", "-s")
	setArgs = append(setArgs, searchList...)
	if _, setStderr, setErr := m.runner.Run(ctx, "security", setArgs...); setErr != nil {
		retErr := formatRedactedCmdError("list-keychains -s", setErr, setStderr, kcPass)
		m.logAudit("signing_create_keychain", kcPath, "security "+strings.Join(setArgs, " "), "failed", extractExitCode(setErr), started, retErr, kcPass)
		return protocol.SigningKeychainResult{}, retErr
	}

	if err := m.setKeychainTimeout(ctx, kcPath, timeoutSec, kcPass); err != nil {
		m.logAudit("signing_create_keychain", kcPath, fmt.Sprintf("security set-keychain-settings -lut %d %s", timeoutSec, kcPath), "failed", 1, started, err, kcPass)
		return protocol.SigningKeychainResult{}, err
	}

	m.logAudit("signing_create_keychain", kcPath, cmdAudit, "succeeded", 0, started, nil, kcPass)
	return protocol.SigningKeychainResult{
		Action:       "create",
		KeychainPath: kcPath,
		Exists:       true,
		Unlocked:     true,
		TimeoutSec:   timeoutSec,
	}, nil
}

// UnlockKeychain unlocks the isolated build keychain and applies the idle lock timeout (default 1800s).
func (m *ExecManager) UnlockKeychain(ctx context.Context, req protocol.SigningKeychainRequest) (protocol.SigningKeychainResult, error) {
	started := time.Now()
	kcPath, err := m.requireBuildKeychainPath()
	if err != nil {
		return protocol.SigningKeychainResult{}, err
	}
	timeoutSec, err := normalizeTimeoutSec(req.TimeoutSec)
	if err != nil {
		return protocol.SigningKeychainResult{}, err
	}

	kcPass, err := m.resolveKeychainPassword(false)
	if err != nil {
		m.logAudit("signing_unlock_keychain", kcPath, "security unlock-keychain", "failed", 1, started, err)
		return protocol.SigningKeychainResult{}, err
	}

	cmdAudit := fmt.Sprintf("security unlock-keychain -p [REDACTED] %s", kcPath)
	if _, stderr, runErr := m.runner.Run(ctx, "security", "unlock-keychain", "-p", kcPass, kcPath); runErr != nil {
		retErr := formatRedactedCmdError("unlock-keychain", runErr, stderr, kcPass)
		m.logAudit("signing_unlock_keychain", kcPath, cmdAudit, "failed", extractExitCode(runErr), started, retErr, kcPass)
		return protocol.SigningKeychainResult{}, retErr
	}

	if err := m.setKeychainTimeout(ctx, kcPath, timeoutSec, kcPass); err != nil {
		m.logAudit("signing_unlock_keychain", kcPath, fmt.Sprintf("security set-keychain-settings -lut %d %s", timeoutSec, kcPath), "failed", 1, started, err, kcPass)
		return protocol.SigningKeychainResult{}, err
	}

	m.logAudit("signing_unlock_keychain", kcPath, cmdAudit, "succeeded", 0, started, nil, kcPass)
	return protocol.SigningKeychainResult{
		Action:       "unlock",
		KeychainPath: kcPath,
		Exists:       true,
		Unlocked:     true,
		TimeoutSec:   timeoutSec,
	}, nil
}

// LockKeychain locks strictly the isolated build keychain.
func (m *ExecManager) LockKeychain(ctx context.Context) (protocol.SigningKeychainResult, error) {
	started := time.Now()
	kcPath, err := m.requireBuildKeychainPath()
	if err != nil {
		return protocol.SigningKeychainResult{}, err
	}

	cmdAudit := fmt.Sprintf("security lock-keychain %s", kcPath)
	if _, stderr, runErr := m.runner.Run(ctx, "security", "lock-keychain", kcPath); runErr != nil {
		retErr := formatRedactedCmdError("lock-keychain", runErr, stderr)
		m.logAudit("signing_lock_keychain", kcPath, cmdAudit, "failed", extractExitCode(runErr), started, retErr)
		return protocol.SigningKeychainResult{}, retErr
	}

	m.logAudit("signing_lock_keychain", kcPath, cmdAudit, "succeeded", 0, started, nil)
	return protocol.SigningKeychainResult{
		Action:       "lock",
		KeychainPath: kcPath,
		Exists:       true,
		Unlocked:     false,
	}, nil
}

// ImportCert imports a Mac-local .p12 certificate and optional .mobileprovision profile into the isolated build keychain,
// configuring key partition ACLs for codesign and redacting both p12Password and the keychain passphrase from errors/audit logs.
func (m *ExecManager) ImportCert(ctx context.Context, p12Path, p12Password, profilePath string) error {
	started := time.Now()
	kcPath, err := m.requireBuildKeychainPath()
	if err != nil {
		return err
	}

	cleanP12 := strings.TrimSpace(p12Path)
	if cleanP12 == "" {
		return errors.New("signing: p12 path is required")
	}
	p12Info, err := os.Stat(cleanP12)
	if err != nil {
		return fmt.Errorf("signing: stat p12 %q: %w", cleanP12, err)
	}
	if p12Info.IsDir() {
		return fmt.Errorf("signing: p12 path %q is a directory", cleanP12)
	}

	cleanProfile := strings.TrimSpace(profilePath)
	var profileBytes []byte
	if cleanProfile != "" {
		profInfo, profErr := os.Stat(cleanProfile)
		if profErr != nil {
			return fmt.Errorf("signing: stat profile %q: %w", cleanProfile, profErr)
		}
		if profInfo.IsDir() {
			return fmt.Errorf("signing: profile path %q is a directory", cleanProfile)
		}
		profileBytes, profErr = os.ReadFile(cleanProfile)
		if profErr != nil {
			return fmt.Errorf("signing: read profile %q: %w", cleanProfile, profErr)
		}
	}

	if _, statErr := os.Stat(kcPath); errors.Is(statErr, fs.ErrNotExist) {
		if _, createErr := m.CreateKeychain(ctx, protocol.SigningKeychainRequest{}); createErr != nil {
			return errors.New(redactSecrets(createErr.Error(), p12Password))
		}
	} else if statErr != nil {
		return fmt.Errorf("signing: stat build keychain %q: %w", kcPath, statErr)
	}

	if _, unlockErr := m.UnlockKeychain(ctx, protocol.SigningKeychainRequest{}); unlockErr != nil {
		return errors.New(redactSecrets(unlockErr.Error(), p12Password))
	}

	kcPass, err := m.resolveKeychainPassword(false)
	if err != nil {
		retErr := errors.New(redactSecrets(err.Error(), p12Password))
		m.logAudit("signing_import_cert", kcPath, "security import", "failed", 1, started, retErr, p12Password)
		return retErr
	}

	importCmdAudit := fmt.Sprintf("security import %s -k %s -P [REDACTED] -T /usr/bin/codesign -T /usr/bin/security", cleanP12, kcPath)
	if _, stderr, runErr := m.runner.Run(
		ctx,
		"security", "import", cleanP12,
		"-k", kcPath,
		"-P", p12Password,
		"-T", "/usr/bin/codesign",
		"-T", "/usr/bin/security",
	); runErr != nil {
		retErr := formatRedactedCmdError("import", runErr, stderr, p12Password, kcPass)
		m.logAudit("signing_import_cert", kcPath, importCmdAudit, "failed", extractExitCode(runErr), started, retErr, p12Password, kcPass)
		return retErr
	}

	partCmdAudit := fmt.Sprintf("security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k [REDACTED] %s", kcPath)
	if _, stderr, runErr := m.runner.Run(
		ctx,
		"security", "set-key-partition-list",
		"-S", "apple-tool:,apple:,codesign:",
		"-s",
		"-k", kcPass,
		kcPath,
	); runErr != nil {
		retErr := formatRedactedCmdError("set-key-partition-list", runErr, stderr, p12Password, kcPass)
		m.logAudit("signing_import_cert", kcPath, partCmdAudit, "failed", extractExitCode(runErr), started, retErr, p12Password, kcPass)
		return retErr
	}

	if cleanProfile != "" {
		if err := m.installMobileProvision(cleanProfile, profileBytes); err != nil {
			retErr := errors.New(redactSecrets(err.Error(), p12Password, kcPass))
			m.logAudit("signing_import_cert", kcPath, importCmdAudit, "failed", 1, started, retErr, p12Password, kcPass)
			return retErr
		}
	}

	m.logAudit("signing_import_cert", kcPath, importCmdAudit, "succeeded", 0, started, nil, p12Password, kcPass)
	return nil
}

func (m *ExecManager) setKeychainTimeout(ctx context.Context, kcPath string, timeoutSec int, secrets ...string) error {
	_, stderr, err := m.runner.Run(ctx, "security", "set-keychain-settings", "-lut", strconv.Itoa(timeoutSec), kcPath)
	if err != nil {
		return formatRedactedCmdError("set-keychain-settings", err, stderr, secrets...)
	}
	return nil
}

func (m *ExecManager) installMobileProvision(srcPath string, data []byte) error {
	if len(m.profileDirs) == 0 {
		return errors.New("signing: no provisioning profile directory configured")
	}
	targetDir := m.profileDirs[0]
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return fmt.Errorf("signing: create provisioning profiles dir %q: %w", targetDir, err)
	}

	fileName := filepath.Base(srcPath)
	if prof, err := parseMobileProvisionBytes(data, srcPath); err == nil && isSafeProfileFilenameStem(prof.UUID) {
		fileName = prof.UUID + ".mobileprovision"
	}
	destPath := filepath.Join(targetDir, fileName)
	if err := os.WriteFile(destPath, data, 0o644); err != nil {
		return fmt.Errorf("signing: install provisioning profile %q: %w", destPath, err)
	}
	return nil
}

func isSafeProfileFilenameStem(s string) bool {
	if s == "" || len(s) > 128 || s == "." || s == ".." || strings.Contains(s, "..") {
		return false
	}
	return !strings.ContainsAny(s, "/\\\x00")
}

func (m *ExecManager) scanProfiles() ([]protocol.ProvisioningProfile, error) {
	profiles := make([]protocol.ProvisioningProfile, 0)
	seen := make(map[string]struct{})

	for _, dir := range m.profileDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("signing: read provisioning profiles dir %q: %w", dir, err)
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".mobileprovision") {
				continue
			}
			fullPath := filepath.Join(dir, entry.Name())
			raw, readErr := os.ReadFile(fullPath)
			if readErr != nil {
				continue
			}
			prof, parseErr := parseMobileProvisionBytes(raw, fullPath)
			if parseErr != nil {
				continue
			}
			dedupKey := prof.UUID
			if dedupKey == "" {
				dedupKey = fullPath
			}
			if _, ok := seen[dedupKey]; ok {
				continue
			}
			seen[dedupKey] = struct{}{}
			profiles = append(profiles, prof)
		}
	}

	sort.Slice(profiles, func(i, j int) bool {
		if profiles[i].Name != profiles[j].Name {
			return profiles[i].Name < profiles[j].Name
		}
		if profiles[i].UUID != profiles[j].UUID {
			return profiles[i].UUID < profiles[j].UUID
		}
		return profiles[i].Path < profiles[j].Path
	})
	return profiles, nil
}

var reIdentityLine = regexp.MustCompile(`^\s*\d+\)\s+([0-9A-Fa-f]{40})\s+"([^"]+)"(?:\s+\(([^)]+)\))?\s*$`)

func parseFindIdentityOutput(raw, keychainPath string) []protocol.SigningIdentity {
	identities := make([]protocol.SigningIdentity, 0)
	idxBySHA := make(map[string]int)
	inValidOnly := false

	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		switch trimmed {
		case "Matching identities":
			inValidOnly = false
			continue
		case "Valid identities only":
			inValidOnly = true
			continue
		}

		matches := reIdentityLine.FindStringSubmatch(line)
		if matches == nil {
			continue
		}
		sha1 := strings.ToUpper(matches[1])
		name := matches[2]
		errTag := strings.TrimSpace(matches[3])
		valid := errTag == "" || inValidOnly

		if idx, exists := idxBySHA[sha1]; exists {
			if valid {
				identities[idx].Valid = true
			}
			continue
		}
		idxBySHA[sha1] = len(identities)
		identities = append(identities, protocol.SigningIdentity{
			SHA1:     sha1,
			Name:     name,
			Valid:    valid,
			Keychain: keychainPath,
		})
	}
	return identities
}

func parseKeychainSearchList(raw string) []string {
	var out []string
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		unquoted := strings.Trim(trimmed, `"`)
		if unquoted != "" {
			out = append(out, unquoted)
		}
	}
	return out
}

func appendKeychainToSearchList(existing []string, target string) []string {
	out := make([]string, 0, len(existing)+1)
	cleanTarget := filepath.Clean(target)
	found := false
	for _, kc := range existing {
		out = append(out, kc)
		if filepath.Clean(kc) == cleanTarget {
			found = true
		}
	}
	if !found {
		out = append(out, target)
	}
	return out
}

func extractEmbeddedPlist(raw []byte) ([]byte, error) {
	start := bytes.Index(raw, []byte("<plist"))
	if start < 0 {
		return nil, errors.New("signing: mobileprovision missing <plist> payload")
	}
	endRel := bytes.Index(raw[start:], []byte("</plist>"))
	if endRel < 0 {
		return nil, errors.New("signing: mobileprovision missing </plist> terminator")
	}
	end := start + endRel + len("</plist>")
	return raw[start:end], nil
}

func parseMobileProvisionBytes(raw []byte, path string) (protocol.ProvisioningProfile, error) {
	plistBytes, err := extractEmbeddedPlist(raw)
	if err != nil {
		return protocol.ProvisioningProfile{}, err
	}

	dec := xml.NewDecoder(bytes.NewReader(plistBytes))
	prof := protocol.ProvisioningProfile{Path: path}

	// Locate top-level <dict> inside <plist>.
	for {
		tok, err := dec.Token()
		if err != nil {
			return protocol.ProvisioningProfile{}, fmt.Errorf("signing: parse plist %q: %w", path, err)
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "dict" {
			break
		}
	}

	var currentKey string
	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return protocol.ProvisioningProfile{}, fmt.Errorf("signing: decode plist dict %q: %w", path, err)
		}
		switch t := tok.(type) {
		case xml.EndElement:
			if t.Name.Local == "dict" {
				return prof, nil
			}
		case xml.StartElement:
			switch t.Name.Local {
			case "key":
				var keyVal string
				if err := dec.DecodeElement(&keyVal, &t); err != nil {
					return protocol.ProvisioningProfile{}, fmt.Errorf("signing: decode plist key: %w", err)
				}
				currentKey = keyVal
			case "string":
				var strVal string
				if err := dec.DecodeElement(&strVal, &t); err != nil {
					return protocol.ProvisioningProfile{}, fmt.Errorf("signing: decode plist string: %w", err)
				}
				switch currentKey {
				case "Name":
					prof.Name = strings.TrimSpace(strVal)
				case "UUID":
					prof.UUID = strings.TrimSpace(strVal)
				case "TeamName":
					prof.TeamName = strings.TrimSpace(strVal)
				case "AppIDName":
					prof.AppIDName = strings.TrimSpace(strVal)
				}
				currentKey = ""
			case "date":
				var dateVal string
				if err := dec.DecodeElement(&dateVal, &t); err != nil {
					return protocol.ProvisioningProfile{}, fmt.Errorf("signing: decode plist date: %w", err)
				}
				if currentKey == "ExpirationDate" {
					if parsed, parseErr := parsePlistTime(strings.TrimSpace(dateVal)); parseErr == nil {
						utc := parsed.UTC()
						prof.ExpiresAt = &utc
					}
				}
				currentKey = ""
			case "array":
				var arr struct {
					Strings []string `xml:"string"`
				}
				if err := dec.DecodeElement(&arr, &t); err != nil {
					return protocol.ProvisioningProfile{}, fmt.Errorf("signing: decode plist array: %w", err)
				}
				if currentKey == "TeamIdentifier" && len(arr.Strings) > 0 {
					prof.TeamID = strings.TrimSpace(arr.Strings[0])
				}
				currentKey = ""
			default:
				if err := dec.Skip(); err != nil {
					return protocol.ProvisioningProfile{}, fmt.Errorf("signing: skip plist element %q: %w", t.Name.Local, err)
				}
				currentKey = ""
			}
		}
	}
	return prof, nil
}

func parsePlistTime(s string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, nil
	}
	return time.Parse(time.RFC3339, s)
}
