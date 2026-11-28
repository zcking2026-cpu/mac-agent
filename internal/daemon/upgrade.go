package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/mac-agent/mac-agent/internal/config"
	"github.com/mac-agent/mac-agent/internal/protocol"
	"github.com/mac-agent/mac-agent/internal/security"
)

const (
	maxUpgradeBinaryBytes = 64 << 20
	codesignTimeout       = 15 * time.Second
	verifyTimeout         = 5 * time.Second
)

const (
	upgradeIdle int32 = iota
	upgradeStaging
	upgradeRestarting
)

// UpgradeRestartRequest signals cmdServe to drain active work and re-exec into TargetExe.
type UpgradeRestartRequest struct {
	TargetExe string
	Force     bool
}

// Upgrader validates, stages, codesigns, smoke-tests, and atomically swaps mac-agentd binaries.
type Upgrader struct {
	cfg       config.DaemonConfig
	restartCh chan<- UpgradeRestartRequest
	state     atomic.Int32

	ResolveExe     func() (string, error)
	CheckMachO     func(path string) error
	CodesignBinary func(ctx context.Context, identity, path string) error
	VerifyBinary   func(ctx context.Context, path string) (version, goos, goarch string, err error)
	TargetGOOS     string
	TargetGOARCH   string
}

// NewUpgrader constructs an Upgrader wired with daemon config and an optional restart signal channel.
func NewUpgrader(cfg config.DaemonConfig, restartCh chan<- UpgradeRestartRequest) *Upgrader {
	return &Upgrader{
		cfg:          cfg,
		restartCh:    restartCh,
		TargetGOOS:   runtime.GOOS,
		TargetGOARCH: runtime.GOARCH,
	}
}

// IsRestarting reports whether an upgrade swap has committed and the daemon is draining for restart.
func (u *Upgrader) IsRestarting() bool {
	if u == nil {
		return false
	}
	return u.state.Load() == upgradeRestarting
}

func (u *Upgrader) effectiveTargetGOOS() string {
	if v := strings.TrimSpace(u.TargetGOOS); v != "" {
		return v
	}
	return runtime.GOOS
}

func (u *Upgrader) effectiveTargetGOARCH() string {
	if v := strings.TrimSpace(u.TargetGOARCH); v != "" {
		return v
	}
	return runtime.GOARCH
}

func (u *Upgrader) resolveExePath() (string, error) {
	if u.ResolveExe != nil {
		return u.ResolveExe()
	}
	return defaultResolveExe()
}

func (u *Upgrader) checkMachOBinary(targetGOOS, path string) error {
	if u.CheckMachO != nil {
		return u.CheckMachO(path)
	}
	return defaultCheckMachO(targetGOOS, path)
}

func (u *Upgrader) codesignStagedBinary(ctx context.Context, targetGOOS, identity, path string) error {
	if u.CodesignBinary != nil {
		return u.CodesignBinary(ctx, identity, path)
	}
	return defaultCodesignBinary(ctx, targetGOOS, identity, path)
}

func (u *Upgrader) verifyStagedBinary(ctx context.Context, path string) (string, string, string, error) {
	if u.VerifyBinary != nil {
		return u.VerifyBinary(ctx, path)
	}
	return defaultVerifyBinary(ctx, path)
}

func (u *Upgrader) restartMode() string {
	if u.restartCh == nil {
		return "none"
	}
	if runtime.GOOS == "windows" {
		return "shutdown"
	}
	return "reexec"
}

func (s *server) handleDaemonUpgrade(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.IsSelfUpdateAllowed() {
		const msg = "self-update is disabled by daemon policy (allow_self_update=false)"
		s.logAudit(security.AuditEntry{
			Action:  "daemon_upgrade",
			Target:  "daemon",
			Outcome: "denied",
			Error:   msg,
		})
		writeAPIError(w, http.StatusForbidden, "forbidden", msg, nil)
		return
	}

	if s.upgrader == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "upgrade_unavailable", "daemon upgrader is not configured", nil)
		return
	}

	expectedSHA, force, signIdentity, errMsg := parseUpgradeQuery(r)
	if errMsg != "" {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", errMsg, nil)
		return
	}

	u := s.upgrader
	if !u.state.CompareAndSwap(upgradeIdle, upgradeStaging) {
		if u.state.Load() == upgradeRestarting {
			writeAPIError(w, http.StatusServiceUnavailable, "daemon_restarting", "daemon upgrade committed; restarting into new binary", nil)
			return
		}
		writeAPIError(w, http.StatusConflict, "upgrade_in_progress", "another daemon upgrade is currently staging", nil)
		return
	}

	committed := false
	defer func() {
		if !committed {
			u.state.Store(upgradeIdle)
		}
	}()

	if !force {
		busy := s.collectBusyDetails()
		if busy.ActiveJobs > 0 || busy.QueuedJobs > 0 || busy.ActiveRecordings > 0 || busy.ActiveLeases > 0 || busy.ActiveSyncs > 0 {
			writeAPIError(w, http.StatusConflict, "daemon_busy", "daemon has active workloads; retry with force=true to interrupt", map[string]any{
				"active_jobs":       busy.ActiveJobs,
				"queued_jobs":       busy.QueuedJobs,
				"active_recordings": busy.ActiveRecordings,
				"active_leases":     busy.ActiveLeases,
				"active_syncs":      busy.ActiveSyncs,
			})
			return
		}
	}

	targetExe, err := u.resolveExePath()
	if err != nil || strings.TrimSpace(targetExe) == "" {
		msg := "failed to resolve daemon executable path"
		if err != nil {
			msg = fmt.Sprintf("%s: %v", msg, err)
		}
		writeAPIError(w, http.StatusInternalServerError, "upgrade_failed", msg, nil)
		return
	}

	targetDir := filepath.Dir(targetExe)
	dirInfo, statErr := os.Stat(targetDir)
	if statErr != nil || !dirInfo.IsDir() {
		writeAPIError(w, http.StatusInternalServerError, "upgrade_failed", fmt.Sprintf("target executable directory %q is unavailable", targetDir), nil)
		return
	}

	tmpFile, err := os.CreateTemp(targetDir, ".mac-agentd-upgrade-*")
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "upgrade_failed", fmt.Sprintf("create staging file in %q: %v", targetDir, err), nil)
		return
	}
	stagedPath := tmpFile.Name()
	swapped := false
	defer func() {
		if !swapped {
			_ = tmpFile.Close()
			_ = os.Remove(stagedPath)
		}
	}()

	if r.Body == nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "binary request body is required", nil)
		return
	}

	hasher := sha256.New()
	limitedBody := http.MaxBytesReader(w, r.Body, maxUpgradeBinaryBytes)
	written, copyErr := io.Copy(io.MultiWriter(tmpFile, hasher), limitedBody)
	if copyErr != nil {
		var maxErr *http.MaxBytesError
		if errors.As(copyErr, &maxErr) {
			writeAPIError(w, http.StatusRequestEntityTooLarge, "payload_too_large", fmt.Sprintf("upgrade binary exceeds %d bytes limit", maxUpgradeBinaryBytes), nil)
			return
		}
		writeAPIError(w, http.StatusInternalServerError, "upgrade_failed", fmt.Sprintf("stage binary payload: %v", copyErr), nil)
		return
	}
	if written == 0 {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "upgrade binary payload must not be empty", nil)
		return
	}
	if closeErr := tmpFile.Close(); closeErr != nil {
		writeAPIError(w, http.StatusInternalServerError, "upgrade_failed", fmt.Sprintf("close staged binary: %v", closeErr), nil)
		return
	}

	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(actualSHA), []byte(expectedSHA)) != 1 {
		writeAPIError(w, http.StatusBadRequest, "checksum_mismatch", fmt.Sprintf("sha256 mismatch: expected %s, got %s", expectedSHA, actualSHA), nil)
		return
	}

	targetGOOS := u.effectiveTargetGOOS()
	targetGOARCH := u.effectiveTargetGOARCH()

	if err := u.checkMachOBinary(targetGOOS, stagedPath); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_binary", err.Error(), nil)
		return
	}

	if err := os.Chmod(stagedPath, 0o755); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "upgrade_failed", fmt.Sprintf("chmod staged binary: %v", err), nil)
		return
	}

	effectiveIdentity := signIdentity
	if effectiveIdentity == "" {
		effectiveIdentity = strings.TrimSpace(u.cfg.CodesignIdentity)
		if err := validateSignIdentityValue(effectiveIdentity); err != nil {
			writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
			return
		}
	}
	if effectiveIdentity != "" && (targetGOOS == "darwin" || u.CodesignBinary != nil) {
		csCtx, csCancel := context.WithTimeout(r.Context(), codesignTimeout)
		csErr := u.codesignStagedBinary(csCtx, targetGOOS, effectiveIdentity, stagedPath)
		csCancel()
		if csErr != nil {
			writeAPIError(w, http.StatusInternalServerError, "codesign_failed", csErr.Error(), nil)
			return
		}
	}

	verCtx, verCancel := context.WithTimeout(r.Context(), verifyTimeout)
	newVersion, parsedOS, parsedArch, verErr := u.verifyStagedBinary(verCtx, stagedPath)
	verCancel()
	if verErr != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_binary", verErr.Error(), nil)
		return
	}
	newVersion = strings.TrimSpace(newVersion)
	if newVersion == "" {
		writeAPIError(w, http.StatusBadRequest, "invalid_binary", "staged binary reported empty version", nil)
		return
	}
	if parsedOS != targetGOOS || parsedArch != targetGOARCH {
		writeAPIError(
			w,
			http.StatusBadRequest,
			"invalid_binary",
			fmt.Sprintf("binary platform mismatch: got %s/%s, want %s/%s", parsedOS, parsedArch, targetGOOS, targetGOARCH),
			nil,
		)
		return
	}

	_ = copyExecutableBackup(targetExe, targetExe+".prev")
	if err := os.Rename(stagedPath, targetExe); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "upgrade_failed", fmt.Sprintf("atomic binary swap failed: %v", err), nil)
		return
	}
	swapped = true
	u.state.Store(upgradeRestarting)
	committed = true

	s.logAudit(security.AuditEntry{
		Action:  "daemon_upgrade",
		Target:  targetExe,
		Command: fmt.Sprintf("old_version=%s new_version=%s sha256=%s force=%v", Version, newVersion, actualSHA, force),
		Outcome: "succeeded",
	})

	resp := protocol.DaemonUpgradeResponse{
		OK:            true,
		OldVersion:    Version,
		NewVersion:    newVersion,
		OldInstanceID: s.instanceID,
		SHA256:        actualSHA,
		BinaryPath:    targetExe,
		RestartMode:   u.restartMode(),
		Restarting:    true,
	}

	w.Header().Set("Connection", "close")
	writeJSON(w, http.StatusOK, resp)
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}

	if u.restartCh != nil {
		select {
		case u.restartCh <- UpgradeRestartRequest{TargetExe: targetExe, Force: force}:
		default:
		}
	}
}

func (s *server) collectBusyDetails() protocol.DaemonBusyDetails {
	var busy protocol.DaemonBusyDetails
	if s.jobMgr != nil {
		busy.ActiveJobs = len(s.jobMgr.ActiveJobs())
		busy.QueuedJobs = len(s.jobMgr.QueuedJobs())
	}
	if s.v2.Recordings != nil {
		busy.ActiveRecordings = s.v2.Recordings.ActiveCount()
	}
	if s.leases != nil {
		busy.ActiveLeases = s.leases.ActiveCount()
	}
	if s.locks != nil {
		busy.ActiveSyncs = s.locks.ActiveSyncCount()
	}
	return busy
}

func parseUpgradeQuery(r *http.Request) (shaHex string, force bool, signIdentity string, errMsg string) {
	q := r.URL.Query()
	shaHex = strings.ToLower(strings.TrimSpace(q.Get("sha256")))
	if !isValidSHA256Hex(shaHex) {
		return "", false, "", "sha256 query parameter must be a 64-character hex digest"
	}

	if rawForce := strings.TrimSpace(q.Get("force")); rawForce != "" {
		parsed, err := strconv.ParseBool(rawForce)
		if err != nil {
			return "", false, "", "force query parameter must be a boolean"
		}
		force = parsed
	}

	if q.Has("sign_identity") {
		rawSign := q.Get("sign_identity")
		if err := validateSignIdentityRaw(rawSign); err != nil {
			return "", false, "", err.Error()
		}
		signIdentity = strings.TrimSpace(rawSign)
		if signIdentity == "" {
			return "", false, "", "sign_identity must not be empty when provided"
		}
	}
	return shaHex, force, signIdentity, ""
}

func validateSignIdentityRaw(raw string) error {
	if strings.ContainsAny(raw, "\x00\r\n") {
		return errors.New("sign_identity contains disallowed control characters")
	}
	return validateSignIdentityValue(strings.TrimSpace(raw))
}

func validateSignIdentityValue(identity string) error {
	if identity == "" {
		return nil
	}
	if strings.ContainsAny(identity, "\x00\r\n") {
		return errors.New("sign_identity contains disallowed control characters")
	}
	if strings.HasPrefix(identity, "-") {
		return errors.New("sign_identity must not start with '-'")
	}
	return nil
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
		if !isHex {
			return false
		}
	}
	return true
}

func defaultResolveExe() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("resolve executable: %w", err)
	}
	if resolved, evalErr := filepath.EvalSymlinks(exe); evalErr == nil && strings.TrimSpace(resolved) != "" {
		return resolved, nil
	}
	return exe, nil
}

func defaultCheckMachO(targetGOOS, path string) error {
	if targetGOOS != "darwin" {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open staged binary: %w", err)
	}
	defer f.Close()

	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return fmt.Errorf("binary too small for Mach-O header: %w", err)
	}
	val := binary.BigEndian.Uint32(magic[:])
	switch val {
	case 0xfeedfacf, 0xcffaedfe, 0xfeedface, 0xcefaedfe, 0xcafebabe, 0xbebafeca:
		return nil
	default:
		return fmt.Errorf("invalid Mach-O magic 0x%08x", val)
	}
}

func defaultCodesignBinary(ctx context.Context, targetGOOS, identity, path string) error {
	if runtime.GOOS != "darwin" {
		return fmt.Errorf("codesign is unavailable on %s (target=%s)", runtime.GOOS, targetGOOS)
	}
	cmd := exec.CommandContext(ctx, "codesign", "--force", "--identifier", "com.macagent.daemon", "--sign", identity, path)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := truncateSnippet(string(out), 512)
		if msg != "" {
			return fmt.Errorf("codesign failed: %w: %s", err, msg)
		}
		return fmt.Errorf("codesign failed: %w", err)
	}
	return nil
}

func defaultVerifyBinary(ctx context.Context, path string) (string, string, string, error) {
	cmd := exec.CommandContext(ctx, path, "version")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := truncateSnippet(stderr.String(), 512)
		if msg != "" {
			return "", "", "", fmt.Errorf("version check failed: %w: %s", err, msg)
		}
		return "", "", "", fmt.Errorf("version check failed: %w", err)
	}
	return parseVersionBanner(stdout.String())
}

func parseVersionBanner(raw string) (version, goos, goarch string, err error) {
	line := firstNonEmptyLine(raw)
	if !strings.HasPrefix(line, "mac-agentd ") {
		return "", "", "", fmt.Errorf("unexpected version output %q", truncateSnippet(line, 128))
	}
	fields := strings.Fields(line)
	if len(fields) < 3 || fields[0] != "mac-agentd" {
		return "", "", "", fmt.Errorf("malformed version output %q", truncateSnippet(line, 128))
	}
	ver := strings.TrimSpace(fields[1])
	plat := strings.TrimSpace(fields[2])
	if ver == "" || !strings.HasPrefix(plat, "(") || !strings.HasSuffix(plat, ")") {
		return "", "", "", fmt.Errorf("malformed platform in version output %q", truncateSnippet(line, 128))
	}
	inner := strings.TrimSuffix(strings.TrimPrefix(plat, "("), ")")
	osName, archName, ok := strings.Cut(inner, "/")
	osName = strings.TrimSpace(osName)
	archName = strings.TrimSpace(archName)
	if !ok || osName == "" || archName == "" {
		return "", "", "", fmt.Errorf("malformed os/arch in version output %q", truncateSnippet(line, 128))
	}
	return ver, osName, archName, nil
}

func copyExecutableBackup(srcPath, dstPath string) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()

	dir := filepath.Dir(dstPath)
	tmp, err := os.CreateTemp(dir, ".mac-agentd-prev-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := io.Copy(tmp, src); err != nil {
		return err
	}
	if err := tmp.Chmod(0o755); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return err
	}
	cleanup = false
	return os.Chmod(dstPath, 0o755)
}

func execOrRollbackWith(
	targetExe string,
	args, env []string,
	execFn func(string, []string, []string) error,
	renameFn func(string, string) error,
) error {
	if len(args) == 0 {
		args = []string{targetExe}
	}
	err := execFn(targetExe, args, env)
	if err == nil {
		return nil
	}
	prevPath := targetExe + ".prev"
	renameErr := renameFn(prevPath, targetExe)
	if renameErr == nil {
		if retryErr := execFn(targetExe, args, env); retryErr != nil {
			return fmt.Errorf("exec upgraded binary failed (%w) and rollback exec failed (%v)", err, retryErr)
		}
		return nil
	}
	return fmt.Errorf("exec upgraded binary %q: %w (rollback rename %q -> %q failed: %v)", targetExe, err, prevPath, targetExe, renameErr)
}

func truncateSnippet(s string, maxLen int) string {
	trimmed := strings.TrimSpace(s)
	if maxLen <= 0 || len(trimmed) <= maxLen {
		return trimmed
	}
	return strings.TrimSpace(trimmed[:maxLen]) + "..."
}
