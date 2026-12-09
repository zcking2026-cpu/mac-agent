package desktop

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/mac-agent/mac-agent/internal/protocol"
	"github.com/mac-agent/mac-agent/internal/simulator"
)

const (
	defaultResponsibleBinary = "~/.local/bin/mac-agentd"
	helperBinaryName         = "mac-agent-gui-helper"

	defaultUITreeDepth = 6
	minUITreeDepth     = 1
	maxUITreeDepth     = 12

	defaultUITreeNodes = 200
	minUITreeNodes     = 1
	maxUITreeNodes     = 500

	maxDragDurationMs = 30_000
)

//go:embed helper/gui_helper.swift
var embeddedHelperSwift []byte

var embeddedHelperSHA256 = computeSHA256Hex(embeddedHelperSwift)

func computeSHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// EmbeddedHelperSource returns a copy of the embedded Swift desktop helper source.
func EmbeddedHelperSource() []byte {
	out := make([]byte, len(embeddedHelperSwift))
	copy(out, embeddedHelperSwift)
	return out
}

// EmbeddedHelperSHA256 returns the lowercase hex SHA-256 digest of the embedded Swift helper source.
func EmbeddedHelperSHA256() string {
	return embeddedHelperSHA256
}

var (
	// ErrScreenLocked indicates the macOS desktop session is locked and cannot be captured or driven.
	ErrScreenLocked = errors.New("desktop: screen is locked")
	// ErrTCCDenied indicates a required macOS TCC permission (Accessibility or Screen Recording) is missing.
	ErrTCCDenied = errors.New("desktop: macOS TCC permission denied")
	// ErrWindowNotFound indicates the target CGWindowID no longer exists or cannot be captured.
	ErrWindowNotFound = errors.New("desktop: window not found")
)

// TCCDeniedError describes a missing macOS TCC permission and identifies the responsible binary
// and exact System Settings path for remediation.
type TCCDeniedError struct {
	Permission        string
	ResponsibleBinary string
	Instructions      string
}

// Error implements the error interface.
func (e *TCCDeniedError) Error() string {
	if e == nil {
		return ErrTCCDenied.Error()
	}
	if e.Instructions != "" {
		return e.Instructions
	}
	return fmt.Sprintf("desktop: macOS %s permission denied for %s", e.Permission, e.ResponsibleBinary)
}

// Unwrap allows errors.Is(err, ErrTCCDenied) to match.
func (e *TCCDeniedError) Unwrap() error {
	return ErrTCCDenied
}

// Driver inspects and automates macOS desktop windows, screenshots, accessibility trees, and input events.
type Driver interface {
	Status(ctx context.Context) (protocol.DesktopStatus, error)
	Windows(ctx context.Context, appName, bundleID string) ([]protocol.DesktopWindow, error)
	Screenshot(ctx context.Context, windowID, display int) ([]byte, error)
	UITree(ctx context.Context, req protocol.DesktopUITreeRequest) (protocol.DesktopUITreeResponse, error)
	Control(ctx context.Context, req protocol.DesktopControlRequest) (protocol.DesktopControlResponse, error)
}

// ExecDriver implements Driver by compiling/caching the embedded Swift helper on demand and
// invoking it alongside macOS `screencapture`.
type ExecDriver struct {
	stateDir       string
	responsibleBin string
	runner         simulator.CommandRunner
	compileMu      sync.Mutex

	// Test seams for exercising compilation, guards, and action validation off-darwin.
	helperPath         string
	buildHelperOnAnyOS bool
}

var _ Driver = (*ExecDriver)(nil)

// NewExecDriver creates an ExecDriver storing compiled helper binaries under <stateDir>/bin,
// attributing TCC errors to responsibleBin (defaulting to ~/.local/bin/mac-agentd), and executing commands via runner.
func NewExecDriver(stateDir, responsibleBin string, runner simulator.CommandRunner) *ExecDriver {
	if runner == nil {
		runner = simulator.NewOSCommandRunner(nil)
	}
	responsibleBin = strings.TrimSpace(responsibleBin)
	if responsibleBin == "" {
		responsibleBin = defaultResponsibleBinary
	}
	return &ExecDriver{
		stateDir:       stateDir,
		responsibleBin: responsibleBin,
		runner:         runner,
	}
}

// Status probes macOS screen-lock state, Accessibility trust, and Screen Recording preflight status.
func (d *ExecDriver) Status(ctx context.Context) (protocol.DesktopStatus, error) {
	stdout, err := d.runHelper(ctx, "status", nil)
	if err != nil {
		return protocol.DesktopStatus{}, err
	}
	var st protocol.DesktopStatus
	if err := json.Unmarshal(stdout, &st); err != nil {
		return protocol.DesktopStatus{}, fmt.Errorf("desktop: parse helper status output: %w", err)
	}
	st.ResponsibleBinary = d.responsibleBin
	return st, nil
}

// Windows enumerates on-screen desktop windows, optionally filtered case-insensitively by appName and/or bundleID.
func (d *ExecDriver) Windows(ctx context.Context, appName, bundleID string) ([]protocol.DesktopWindow, error) {
	stdout, err := d.runHelper(ctx, "windows", nil)
	if err != nil {
		return nil, err
	}
	var windows []protocol.DesktopWindow
	if err := json.Unmarshal(stdout, &windows); err != nil {
		return nil, fmt.Errorf("desktop: parse helper windows output: %w", err)
	}

	appFilter := strings.TrimSpace(appName)
	bundleFilter := strings.TrimSpace(bundleID)
	if appFilter == "" && bundleFilter == "" {
		if windows == nil {
			return []protocol.DesktopWindow{}, nil
		}
		return windows, nil
	}

	filtered := make([]protocol.DesktopWindow, 0, len(windows))
	for _, w := range windows {
		if appFilter != "" && !strings.EqualFold(w.AppName, appFilter) {
			continue
		}
		if bundleFilter != "" && !strings.EqualFold(w.BundleID, bundleFilter) {
			continue
		}
		filtered = append(filtered, w)
	}
	return filtered, nil
}

// Screenshot verifies the desktop is unlocked and Screen Recording TCC is granted, then captures
// a full display, specific display (-D), or specific window (-l) PNG via `screencapture`.
func (d *ExecDriver) Screenshot(ctx context.Context, windowID, display int) ([]byte, error) {
	if windowID < 0 {
		return nil, errors.New("desktop: window_id must not be negative")
	}
	if display < 0 {
		return nil, errors.New("desktop: display must not be negative")
	}
	if windowID > 0 && display > 0 {
		return nil, errors.New("desktop: window_id and display cannot both be specified")
	}

	if err := d.requireUnlockedAndTCC(ctx, "screen_recording"); err != nil {
		return nil, err
	}

	tmpPath, err := createClosedTempFile("mac-agent-desktop-shot-*.png")
	if err != nil {
		return nil, fmt.Errorf("desktop: create screenshot temp file: %w", err)
	}
	defer func() { _ = os.Remove(tmpPath) }()

	args := []string{"-x", "-t", "png"}
	if windowID > 0 {
		args = append(args, "-l", strconv.Itoa(windowID))
	} else if display > 0 {
		args = append(args, "-D", strconv.Itoa(display))
	}
	args = append(args, tmpPath)

	_, stderr, err := d.runner.Run(ctx, "screencapture", args...)
	if err != nil {
		msg := strings.TrimSpace(string(stderr))
		if windowID > 0 && strings.Contains(strings.ToLower(msg), "could not create image from window") {
			return nil, fmt.Errorf("%w (window_id=%d): %s", ErrWindowNotFound, windowID, msg)
		}
		return nil, formatCmdError("screencapture", err, stderr)
	}

	data, err := os.ReadFile(tmpPath)
	if err != nil {
		return nil, fmt.Errorf("desktop: read screenshot file: %w", err)
	}
	if len(data) == 0 {
		return nil, errors.New("desktop: screenshot file is empty")
	}
	return data, nil
}

// UITree verifies the desktop is unlocked and Accessibility TCC is granted, resolves PID if omitted
// via Windows lookup, clamps depth/node limits, and returns the bounded Accessibility UI tree.
func (d *ExecDriver) UITree(ctx context.Context, req protocol.DesktopUITreeRequest) (protocol.DesktopUITreeResponse, error) {
	if err := validatePID(req.PID); err != nil {
		return protocol.DesktopUITreeResponse{}, err
	}
	if strings.ContainsRune(req.BundleID, 0) || strings.ContainsRune(req.AppName, 0) {
		return protocol.DesktopUITreeResponse{}, errors.New("desktop: target identifier contains NUL byte")
	}
	req.BundleID = strings.TrimSpace(req.BundleID)
	req.AppName = strings.TrimSpace(req.AppName)
	if req.PID == 0 && req.BundleID == "" && req.AppName == "" {
		return protocol.DesktopUITreeResponse{}, errors.New("desktop: ui_tree requires pid, bundle_id, or app_name")
	}

	req.MaxDepth = clampInt(req.MaxDepth, defaultUITreeDepth, minUITreeDepth, maxUITreeDepth)
	req.MaxNodes = clampInt(req.MaxNodes, defaultUITreeNodes, minUITreeNodes, maxUITreeNodes)

	if err := d.requireUnlockedAndTCC(ctx, "accessibility"); err != nil {
		return protocol.DesktopUITreeResponse{}, err
	}

	if req.PID == 0 {
		wins, err := d.Windows(ctx, req.AppName, req.BundleID)
		if err != nil {
			return protocol.DesktopUITreeResponse{}, err
		}
		resolvedPID := pickWindowPID(wins)
		if resolvedPID <= 0 {
			return protocol.DesktopUITreeResponse{}, fmt.Errorf("desktop: no matching window found for bundle_id=%q app_name=%q", req.BundleID, req.AppName)
		}
		req.PID = resolvedPID
	}

	stdout, err := d.runHelper(ctx, "ui-tree", req)
	if err != nil {
		return protocol.DesktopUITreeResponse{}, err
	}
	var resp protocol.DesktopUITreeResponse
	if err := json.Unmarshal(stdout, &resp); err != nil {
		return protocol.DesktopUITreeResponse{}, fmt.Errorf("desktop: parse helper ui-tree output: %w", err)
	}
	return resp, nil
}

// Control validates req, checks lock-screen (and Accessibility TCC for input actions),
// and executes the corresponding app lifecycle or CGEvent input action.
func (d *ExecDriver) Control(ctx context.Context, req protocol.DesktopControlRequest) (protocol.DesktopControlResponse, error) {
	subcommand, normalized, requiresAX, err := validateControlRequest(req)
	if err != nil {
		return protocol.DesktopControlResponse{}, err
	}

	requiredTCC := ""
	if requiresAX {
		requiredTCC = "accessibility"
	}
	if err := d.requireUnlockedAndTCC(ctx, requiredTCC); err != nil {
		return protocol.DesktopControlResponse{}, err
	}

	stdout, err := d.runHelper(ctx, subcommand, normalized)
	if err != nil {
		return protocol.DesktopControlResponse{}, err
	}
	var resp protocol.DesktopControlResponse
	if err := json.Unmarshal(stdout, &resp); err != nil {
		return protocol.DesktopControlResponse{}, fmt.Errorf("desktop: parse helper %s output: %w", subcommand, err)
	}
	return resp, nil
}

func (d *ExecDriver) requireUnlockedAndTCC(ctx context.Context, permission string) error {
	st, err := d.Status(ctx)
	if err != nil {
		return err
	}
	if st.ScreenLocked {
		return ErrScreenLocked
	}
	switch permission {
	case "screen_recording":
		if !st.ScreenRecordingGranted {
			return &TCCDeniedError{
				Permission:        "screen_recording",
				ResponsibleBinary: d.responsibleBin,
				Instructions: fmt.Sprintf(
					"macOS Screen Recording permission is not granted to %s; enable it in System Settings -> Privacy & Security -> Screen Recording (open 'x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture')",
					d.responsibleBin,
				),
			}
		}
	case "accessibility":
		if !st.AccessibilityGranted {
			return &TCCDeniedError{
				Permission:        "accessibility",
				ResponsibleBinary: d.responsibleBin,
				Instructions: fmt.Sprintf(
					"macOS Accessibility permission is not granted to %s; enable it in System Settings -> Privacy & Security -> Accessibility (open 'x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility')",
					d.responsibleBin,
				),
			}
		}
	}
	return nil
}

func (d *ExecDriver) runHelper(ctx context.Context, subcommand string, payload any) ([]byte, error) {
	helperBin, err := d.ensureHelperBinary(ctx)
	if err != nil {
		return nil, err
	}

	var payloadBytes []byte
	if payload != nil {
		payloadBytes, err = json.Marshal(payload)
		if err != nil {
			return nil, fmt.Errorf("desktop: marshal %s payload: %w", subcommand, err)
		}
	}

	var stdout, stderr []byte
	if len(payloadBytes) == 0 {
		stdout, stderr, err = d.runner.Run(ctx, helperBin, subcommand)
	} else if stdinRunner, ok := d.runner.(simulator.StdinCommandRunner); ok {
		stdout, stderr, err = stdinRunner.RunWithStdin(ctx, bytes.NewReader(payloadBytes), nil, helperBin, subcommand)
	} else {
		tmpJSON, tmpErr := createClosedTempFile("mac-agent-gui-req-*.json")
		if tmpErr != nil {
			return nil, fmt.Errorf("desktop: create request temp file: %w", tmpErr)
		}
		defer func() { _ = os.Remove(tmpJSON) }()
		if writeErr := os.WriteFile(tmpJSON, payloadBytes, 0o600); writeErr != nil {
			return nil, fmt.Errorf("desktop: write request temp file: %w", writeErr)
		}
		stdout, stderr, err = d.runner.Run(ctx, helperBin, subcommand, "--input", tmpJSON)
	}

	if err != nil {
		return nil, formatCmdError("gui-helper "+subcommand, err, stderr)
	}
	return stdout, nil
}

func (d *ExecDriver) ensureHelperBinary(ctx context.Context) (string, error) {
	if d.helperPath != "" {
		return d.helperPath, nil
	}
	if !d.buildHelperOnAnyOS && runtime.GOOS != "darwin" {
		return "", errors.New("desktop: macOS desktop GUI helper is only supported on darwin")
	}
	if strings.TrimSpace(d.stateDir) == "" {
		return "", errors.New("desktop: state_dir is required to compile GUI helper")
	}

	d.compileMu.Lock()
	defer d.compileMu.Unlock()

	binDir := filepath.Join(d.stateDir, "bin")
	helperPath := filepath.Join(binDir, helperBinaryName)
	shaPath := helperPath + ".sha256"
	wantHash := EmbeddedHelperSHA256()

	if info, err := os.Stat(helperPath); err == nil && !info.IsDir() {
		if rawHash, err := os.ReadFile(shaPath); err == nil {
			if strings.TrimSpace(string(rawHash)) == wantHash {
				return helperPath, nil
			}
		}
	}

	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return "", fmt.Errorf("desktop: create helper bin dir: %w", err)
	}

	tmpSwiftFile, err := os.CreateTemp(binDir, "gui_helper-*.swift")
	if err != nil {
		return "", fmt.Errorf("desktop: create temp swift source: %w", err)
	}
	tmpSwiftPath := tmpSwiftFile.Name()
	defer func() { _ = os.Remove(tmpSwiftPath) }()

	if _, err := tmpSwiftFile.Write(embeddedHelperSwift); err != nil {
		_ = tmpSwiftFile.Close()
		return "", fmt.Errorf("desktop: write temp swift source: %w", err)
	}
	if err := tmpSwiftFile.Close(); err != nil {
		return "", fmt.Errorf("desktop: close temp swift source: %w", err)
	}

	tmpBinFile, err := os.CreateTemp(binDir, "mac-agent-gui-helper-*.tmp")
	if err != nil {
		return "", fmt.Errorf("desktop: create temp helper binary: %w", err)
	}
	tmpBinPath := tmpBinFile.Name()
	if err := tmpBinFile.Close(); err != nil {
		_ = os.Remove(tmpBinPath)
		return "", fmt.Errorf("desktop: close temp helper binary: %w", err)
	}
	defer func() { _ = os.Remove(tmpBinPath) }()

	_, stderr, err := d.runner.Run(ctx, "swiftc", "-O", "-o", tmpBinPath, tmpSwiftPath)
	if err != nil {
		return "", formatCmdError("swiftc compile gui_helper.swift", err, stderr)
	}

	if err := os.Chmod(tmpBinPath, 0o755); err != nil {
		return "", fmt.Errorf("desktop: chmod helper binary: %w", err)
	}
	if err := os.Rename(tmpBinPath, helperPath); err != nil {
		return "", fmt.Errorf("desktop: install helper binary: %w", err)
	}
	if err := writeFileAtomically(shaPath, []byte(wantHash+"\n"), 0o644); err != nil {
		return "", fmt.Errorf("desktop: write helper sha256 sidecar: %w", err)
	}

	return helperPath, nil
}

func validateControlRequest(req protocol.DesktopControlRequest) (subcommand string, normalized protocol.DesktopControlRequest, requiresAX bool, err error) {
	normalized = req
	normalized.Action = strings.TrimSpace(req.Action)
	normalized.BundleID = strings.TrimSpace(req.BundleID)
	normalized.AppName = strings.TrimSpace(req.AppName)

	switch normalized.Action {
	case "activate", "quit":
		if err := validatePID(normalized.PID); err != nil {
			return "", protocol.DesktopControlRequest{}, false, err
		}
		if err := validateTargetText(normalized.BundleID, "bundle_id"); err != nil {
			return "", protocol.DesktopControlRequest{}, false, err
		}
		if err := validateTargetText(normalized.AppName, "app_name"); err != nil {
			return "", protocol.DesktopControlRequest{}, false, err
		}
		if normalized.PID == 0 && normalized.BundleID == "" && normalized.AppName == "" {
			return "", protocol.DesktopControlRequest{}, false, fmt.Errorf("desktop: %s requires pid, bundle_id, or app_name", normalized.Action)
		}
		return "app", normalized, false, nil

	case "launch":
		if err := validateTargetText(normalized.BundleID, "bundle_id"); err != nil {
			return "", protocol.DesktopControlRequest{}, false, err
		}
		if err := validateTargetText(normalized.AppName, "app_name"); err != nil {
			return "", protocol.DesktopControlRequest{}, false, err
		}
		if normalized.BundleID == "" && normalized.AppName == "" {
			return "", protocol.DesktopControlRequest{}, false, errors.New("desktop: launch requires bundle_id or app_name")
		}
		return "app", normalized, false, nil

	case "click", "double_click", "right_click", "move":
		if err := validateRequiredPoint(normalized.X, normalized.Y, normalized.Action); err != nil {
			return "", protocol.DesktopControlRequest{}, false, err
		}
		return "input", normalized, true, nil

	case "drag":
		if err := validateRequiredPoint(normalized.X, normalized.Y, "drag start"); err != nil {
			return "", protocol.DesktopControlRequest{}, false, err
		}
		if err := validateRequiredPoint(normalized.ToX, normalized.ToY, "drag destination"); err != nil {
			return "", protocol.DesktopControlRequest{}, false, err
		}
		if normalized.DurationMs < 0 || normalized.DurationMs > maxDragDurationMs {
			return "", protocol.DesktopControlRequest{}, false, fmt.Errorf("desktop: drag duration_ms must be between 0 and %d", maxDragDurationMs)
		}
		return "input", normalized, true, nil

	case "scroll":
		if err := validateFinite(normalized.DeltaX, "delta_x"); err != nil {
			return "", protocol.DesktopControlRequest{}, false, err
		}
		if err := validateFinite(normalized.DeltaY, "delta_y"); err != nil {
			return "", protocol.DesktopControlRequest{}, false, err
		}
		if normalized.DeltaX == 0 && normalized.DeltaY == 0 {
			return "", protocol.DesktopControlRequest{}, false, errors.New("desktop: scroll requires non-zero delta_x or delta_y")
		}
		if (normalized.X == nil) != (normalized.Y == nil) {
			return "", protocol.DesktopControlRequest{}, false, errors.New("desktop: scroll requires both x and y when specifying point")
		}
		if normalized.X != nil {
			if err := validateFinite(*normalized.X, "x"); err != nil {
				return "", protocol.DesktopControlRequest{}, false, err
			}
			if err := validateFinite(*normalized.Y, "y"); err != nil {
				return "", protocol.DesktopControlRequest{}, false, err
			}
		}
		return "input", normalized, true, nil

	case "type":
		if normalized.Text == "" {
			return "", protocol.DesktopControlRequest{}, false, errors.New("desktop: type text must not be empty")
		}
		if strings.ContainsRune(normalized.Text, 0) {
			return "", protocol.DesktopControlRequest{}, false, errors.New("desktop: type text contains NUL byte")
		}
		if !utf8.ValidString(normalized.Text) {
			return "", protocol.DesktopControlRequest{}, false, errors.New("desktop: type text must be valid UTF-8")
		}
		return "input", normalized, true, nil

	case "hotkey":
		keys, err := validateAndNormalizeHotkey(normalized.Keys)
		if err != nil {
			return "", protocol.DesktopControlRequest{}, false, err
		}
		normalized.Keys = keys
		return "input", normalized, true, nil

	default:
		return "", protocol.DesktopControlRequest{}, false, fmt.Errorf("desktop: unsupported control action %q", req.Action)
	}
}

var allowedHotkeyModifiers = map[string]struct{}{
	"cmd":   {},
	"ctrl":  {},
	"alt":   {},
	"opt":   {},
	"shift": {},
	"fn":    {},
}

var allowedHotkeyKeys = map[string]struct{}{
	"a": {}, "b": {}, "c": {}, "d": {}, "e": {}, "f": {}, "g": {}, "h": {}, "i": {},
	"j": {}, "k": {}, "l": {}, "m": {}, "n": {}, "o": {}, "p": {}, "q": {}, "r": {},
	"s": {}, "t": {}, "u": {}, "v": {}, "w": {}, "x": {}, "y": {}, "z": {},
	"0": {}, "1": {}, "2": {}, "3": {}, "4": {}, "5": {}, "6": {}, "7": {}, "8": {}, "9": {},
	"-": {}, "=": {}, "[": {}, "]": {}, `\`: {}, ";": {}, "'": {}, ",": {}, ".": {}, "/": {}, "`": {},
	"return": {}, "enter": {}, "tab": {}, "space": {}, "delete": {}, "backspace": {},
	"forwarddelete": {}, "escape": {}, "esc": {},
	"home": {}, "end": {}, "pageup": {}, "pagedown": {},
	"left": {}, "right": {}, "up": {}, "down": {},
	"f1": {}, "f2": {}, "f3": {}, "f4": {}, "f5": {}, "f6": {},
	"f7": {}, "f8": {}, "f9": {}, "f10": {}, "f11": {}, "f12": {},
}

func validateAndNormalizeHotkey(keys []string) ([]string, error) {
	if len(keys) == 0 {
		return nil, errors.New("desktop: hotkey requires at least one key")
	}
	out := make([]string, 0, len(keys))
	primaryCount := 0
	for _, raw := range keys {
		k := strings.ToLower(strings.TrimSpace(raw))
		if k == "" {
			return nil, errors.New("desktop: hotkey key must not be empty")
		}
		if _, isMod := allowedHotkeyModifiers[k]; isMod {
			out = append(out, k)
			continue
		}
		if _, isKey := allowedHotkeyKeys[k]; isKey {
			primaryCount++
			if primaryCount > 1 {
				return nil, errors.New("desktop: hotkey accepts at most one non-modifier key")
			}
			out = append(out, k)
			continue
		}
		return nil, fmt.Errorf("desktop: unsupported hotkey modifier or key %q", raw)
	}
	if primaryCount == 0 {
		return nil, errors.New("desktop: hotkey requires one non-modifier key")
	}
	return out, nil
}

func validatePID(pid int) error {
	if pid < 0 || pid > math.MaxInt32 {
		return fmt.Errorf("desktop: pid must be between 0 and %d", math.MaxInt32)
	}
	return nil
}

func validateTargetText(val, field string) error {
	if val == "" {
		return nil
	}
	if strings.ContainsRune(val, 0) {
		return fmt.Errorf("desktop: %s contains NUL byte", field)
	}
	if strings.HasPrefix(val, "-") {
		return fmt.Errorf("desktop: %s must not start with '-'", field)
	}
	return nil
}

func validateRequiredPoint(x, y *float64, label string) error {
	if x == nil || y == nil {
		return fmt.Errorf("desktop: %s requires both x and y", label)
	}
	if err := validateFinite(*x, "x"); err != nil {
		return err
	}
	return validateFinite(*y, "y")
}

func validateFinite(v float64, field string) error {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return fmt.Errorf("desktop: %s must be finite", field)
	}
	return nil
}

func clampInt(val, defVal, minVal, maxVal int) int {
	if val <= 0 {
		return defVal
	}
	if val < minVal {
		return minVal
	}
	if val > maxVal {
		return maxVal
	}
	return val
}

func pickWindowPID(windows []protocol.DesktopWindow) int {
	for _, w := range windows {
		if w.PID > 0 && w.Layer == 0 {
			return w.PID
		}
	}
	for _, w := range windows {
		if w.PID > 0 {
			return w.PID
		}
	}
	return 0
}

func createClosedTempFile(pattern string) (string, error) {
	f, err := os.CreateTemp("", pattern)
	if err != nil {
		return "", err
	}
	tmpPath := f.Name()
	if closeErr := f.Close(); closeErr != nil {
		_ = os.Remove(tmpPath)
		return "", closeErr
	}
	return tmpPath, nil
}

func writeFileAtomically(dest string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(dest)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, mode); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func formatCmdError(op string, err error, stderr []byte) error {
	msg := strings.TrimSpace(string(stderr))
	if msg == "" {
		return fmt.Errorf("desktop: %s: %w", op, err)
	}
	return fmt.Errorf("desktop: %s: %w: %s", op, err, msg)
}
