package simulator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mac-agent/mac-agent/internal/protocol"
)

const (
	defaultBootTimeout   = 120 * time.Second
	defaultLogsLast      = "5m"
	maxCrashReports      = 10
	maxCrashScanBytes    = 8192
	maxCrashExcerptBytes = 1024
	simRuntimePrefix     = "com.apple.CoreSimulator.SimRuntime."
	alreadyBootedMsg     = "Unable to boot device in current state: Booted"
	alreadyShutdownMsg   = "Unable to shutdown device in current state: Shutdown"
	simctlChildEnvPrefix = "SIMCTL_CHILD_"
)

// ExecSimulatorDriver implements SimulatorDriver by invoking `xcrun simctl`.
type ExecSimulatorDriver struct {
	runner          CommandRunner
	crashReportsDir string
}

var _ SimulatorDriver = (*ExecSimulatorDriver)(nil)

// NewExecSimulatorDriver creates an ExecSimulatorDriver backed by runner and scanning
// crashReportsDir for .ips/.crash reports. If runner is nil, OSCommandRunner is used.
// If crashReportsDir is empty, ~/Library/Logs/DiagnosticReports is used when available.
func NewExecSimulatorDriver(runner CommandRunner, crashReportsDir string) *ExecSimulatorDriver {
	if runner == nil {
		runner = NewOSCommandRunner(nil)
	}
	if strings.TrimSpace(crashReportsDir) == "" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			crashReportsDir = filepath.Join(home, "Library", "Logs", "DiagnosticReports")
		}
	}
	return &ExecSimulatorDriver{
		runner:          runner,
		crashReportsDir: crashReportsDir,
	}
}

// ValidateUDID validates a simulator target identifier (alphanumeric + '-', not starting with '-', or "booted").
func ValidateUDID(udid string) error {
	if udid == "" {
		return errors.New("simulator: udid must not be empty")
	}
	if udid == "booted" {
		return nil
	}
	if len(udid) > 128 || udid[0] == '-' {
		return fmt.Errorf("simulator: invalid udid %q", udid)
	}
	for i := 0; i < len(udid); i++ {
		c := udid[i]
		isAlphaNum := (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
		if !isAlphaNum && c != '-' {
			return fmt.Errorf("simulator: invalid udid %q", udid)
		}
	}
	return nil
}

func validateNoNUL(val, field string) error {
	if val == "" {
		return fmt.Errorf("simulator: %s must not be empty", field)
	}
	if strings.ContainsRune(val, 0) {
		return fmt.Errorf("simulator: %s contains NUL byte", field)
	}
	return nil
}

func validateBundleID(bundleID string) error {
	if err := validateNoNUL(bundleID, "bundle_id"); err != nil {
		return err
	}
	if bundleID[0] == '-' {
		return fmt.Errorf("simulator: invalid bundle_id %q", bundleID)
	}
	for i := 0; i < len(bundleID); i++ {
		c := bundleID[i]
		if c <= ' ' || c == '"' || c == '\'' || c == '\\' {
			return fmt.Errorf("simulator: invalid bundle_id %q", bundleID)
		}
	}
	return nil
}

func validateDurationArg(last string) error {
	if last == "" {
		return errors.New("simulator: last duration must not be empty")
	}
	if last[0] == '-' || len(last) > 32 {
		return fmt.Errorf("simulator: invalid duration %q", last)
	}
	for i := 0; i < len(last); i++ {
		c := last[i]
		isAlphaNum := (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
		if !isAlphaNum && c != '.' {
			return fmt.Errorf("simulator: invalid duration %q", last)
		}
	}
	return nil
}

func validatePredicateValue(val, field string) error {
	if strings.ContainsAny(val, "\"\\\x00\r\n") {
		return fmt.Errorf("simulator: %s contains disallowed characters", field)
	}
	return nil
}

type simctlDevicesOutput struct {
	Devices map[string][]simctlDeviceRecord `json:"devices"`
}

type simctlDeviceRecord struct {
	UDID        string `json:"udid"`
	Name        string `json:"name"`
	State       string `json:"state"`
	IsAvailable bool   `json:"isAvailable"`
}

type simctlRuntimesOutput struct {
	Runtimes []simctlRuntimeRecord `json:"runtimes"`
}

type simctlRuntimeRecord struct {
	Identifier  string `json:"identifier"`
	Name        string `json:"name"`
	IsAvailable bool   `json:"isAvailable"`
}

// List returns available iOS/Apple simulators with resolved runtime names.
func (d *ExecSimulatorDriver) List(ctx context.Context) ([]protocol.SimulatorDevice, error) {
	devOut, devErr, err := d.runner.Run(ctx, "xcrun", "simctl", "list", "devices", "available", "-j")
	if err != nil {
		return nil, formatCmdError("simctl list devices", err, devErr)
	}

	rtOut, rtErr, err := d.runner.Run(ctx, "xcrun", "simctl", "list", "runtimes", "-j")
	if err != nil {
		return nil, formatCmdError("simctl list runtimes", err, rtErr)
	}

	var parsedDevices simctlDevicesOutput
	if err := json.Unmarshal(devOut, &parsedDevices); err != nil {
		return nil, fmt.Errorf("simulator: parse devices json: %w", err)
	}

	var parsedRuntimes simctlRuntimesOutput
	if err := json.Unmarshal(rtOut, &parsedRuntimes); err != nil {
		return nil, fmt.Errorf("simulator: parse runtimes json: %w", err)
	}

	runtimeNames := make(map[string]string, len(parsedRuntimes.Runtimes))
	for _, rt := range parsedRuntimes.Runtimes {
		if rt.Identifier != "" && rt.Name != "" {
			runtimeNames[rt.Identifier] = rt.Name
		}
	}

	devices := make([]protocol.SimulatorDevice, 0)
	for runtimeKey, recs := range parsedDevices.Devices {
		runtimeName := resolveRuntimeName(runtimeKey, runtimeNames)
		for _, rec := range recs {
			devices = append(devices, protocol.SimulatorDevice{
				UDID:        rec.UDID,
				Name:        rec.Name,
				Runtime:     runtimeName,
				State:       rec.State,
				IsAvailable: rec.IsAvailable,
			})
		}
	}

	sort.Slice(devices, func(i, j int) bool {
		if devices[i].Runtime != devices[j].Runtime {
			return devices[i].Runtime < devices[j].Runtime
		}
		if devices[i].Name != devices[j].Name {
			return devices[i].Name < devices[j].Name
		}
		return devices[i].UDID < devices[j].UDID
	})

	return devices, nil
}

func resolveRuntimeName(key string, runtimeNames map[string]string) string {
	if name, ok := runtimeNames[key]; ok {
		return name
	}
	if strings.HasPrefix(key, simRuntimePrefix) {
		trimmed := strings.TrimPrefix(key, simRuntimePrefix)
		parts := strings.Split(trimmed, "-")
		if len(parts) >= 2 {
			return parts[0] + " " + strings.Join(parts[1:], ".")
		}
		return trimmed
	}
	return key
}

// Boot boots a simulator headlessly (without launching Simulator.app) and waits for bootstatus.
func (d *ExecSimulatorDriver) Boot(ctx context.Context, udid string) error {
	if err := ValidateUDID(udid); err != nil {
		return err
	}

	_, stderr, err := d.runner.Run(ctx, "xcrun", "simctl", "boot", udid)
	if err != nil && !strings.Contains(string(stderr), alreadyBootedMsg) {
		return formatCmdError("simctl boot", err, stderr)
	}

	statusCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		statusCtx, cancel = context.WithTimeout(ctx, defaultBootTimeout)
		defer cancel()
	}

	_, statusStderr, err := d.runner.Run(statusCtx, "xcrun", "simctl", "bootstatus", udid, "-b")
	if err != nil {
		return formatCmdError("simctl bootstatus", err, statusStderr)
	}
	return nil
}

// Shutdown stops a running simulator.
func (d *ExecSimulatorDriver) Shutdown(ctx context.Context, udid string) error {
	if err := ValidateUDID(udid); err != nil {
		return err
	}

	_, stderr, err := d.runner.Run(ctx, "xcrun", "simctl", "shutdown", udid)
	if err != nil && !strings.Contains(string(stderr), alreadyShutdownMsg) {
		return formatCmdError("simctl shutdown", err, stderr)
	}
	return nil
}

// Install installs an .app bundle onto the target simulator.
func (d *ExecSimulatorDriver) Install(ctx context.Context, udid, appPath string) error {
	if err := ValidateUDID(udid); err != nil {
		return err
	}
	if err := validateNoNUL(appPath, "app_path"); err != nil {
		return err
	}
	if strings.TrimSpace(appPath) == "" {
		return errors.New("simulator: app_path must not be empty")
	}

	_, stderr, err := d.runner.Run(ctx, "xcrun", "simctl", "install", udid, appPath)
	if err != nil {
		return formatCmdError("simctl install", err, stderr)
	}
	return nil
}

// Launch starts an installed app on the simulator, forwarding SIMCTL_CHILD_* env vars,
// and parses the launched process PID from stdout.
func (d *ExecSimulatorDriver) Launch(ctx context.Context, udid string, req protocol.SimLaunchRequest) (protocol.SimLaunchResponse, error) {
	if err := ValidateUDID(udid); err != nil {
		return protocol.SimLaunchResponse{}, err
	}
	if err := validateBundleID(req.BundleID); err != nil {
		return protocol.SimLaunchResponse{}, err
	}
	for _, arg := range req.Args {
		if strings.ContainsRune(arg, 0) {
			return protocol.SimLaunchResponse{}, errors.New("simulator: launch arg contains NUL byte")
		}
	}

	args := make([]string, 0, 4+len(req.Args))
	args = append(args, "simctl", "launch", udid, req.BundleID)
	args = append(args, req.Args...)

	var childEnv map[string]string
	if len(req.Env) > 0 {
		childEnv = make(map[string]string, len(req.Env))
		for k, v := range req.Env {
			if !isValidEnvKey(k) {
				return protocol.SimLaunchResponse{}, fmt.Errorf("simulator: invalid env key %q", k)
			}
			if strings.ContainsRune(v, 0) {
				return protocol.SimLaunchResponse{}, fmt.Errorf("simulator: env value for %q contains NUL byte", k)
			}
			envKey := k
			if !strings.HasPrefix(envKey, simctlChildEnvPrefix) {
				envKey = simctlChildEnvPrefix + k
			}
			childEnv[envKey] = v
		}
	}

	var stdout, stderr []byte
	var err error
	if len(childEnv) > 0 {
		envRunner, ok := d.runner.(EnvCommandRunner)
		if !ok {
			return protocol.SimLaunchResponse{}, errors.New("simulator: command runner does not support EnvCommandRunner for SIMCTL_CHILD_* variables")
		}
		stdout, stderr, err = envRunner.RunWithEnv(ctx, childEnv, "xcrun", args...)
	} else {
		stdout, stderr, err = d.runner.Run(ctx, "xcrun", args...)
	}
	if err != nil {
		return protocol.SimLaunchResponse{}, formatCmdError("simctl launch", err, stderr)
	}

	pid, err := parseLaunchPID(stdout, req.BundleID)
	if err != nil {
		return protocol.SimLaunchResponse{}, err
	}

	return protocol.SimLaunchResponse{
		UDID:     udid,
		BundleID: req.BundleID,
		PID:      pid,
	}, nil
}

func parseLaunchPID(stdout []byte, bundleID string) (int, error) {
	lines := strings.Split(strings.ReplaceAll(string(stdout), "\r\n", "\n"), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		prefix := bundleID + ":"
		if strings.HasPrefix(line, prefix) {
			pidStr := strings.TrimSpace(strings.TrimPrefix(line, prefix))
			if pid, err := strconv.Atoi(pidStr); err == nil && pid > 0 {
				return pid, nil
			}
		}
	}
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if _, after, ok := strings.Cut(line, ":"); ok {
			pidStr := strings.TrimSpace(after)
			if pid, err := strconv.Atoi(pidStr); err == nil && pid > 0 {
				return pid, nil
			}
		}
	}
	return 0, fmt.Errorf("simulator: could not parse launched PID from simctl output %q", strings.TrimSpace(string(stdout)))
}

// Terminate stops a running app process on the simulator.
func (d *ExecSimulatorDriver) Terminate(ctx context.Context, udid, bundleID string) error {
	if err := ValidateUDID(udid); err != nil {
		return err
	}
	if err := validateBundleID(bundleID); err != nil {
		return err
	}

	_, stderr, err := d.runner.Run(ctx, "xcrun", "simctl", "terminate", udid, bundleID)
	if err != nil {
		return formatCmdError("simctl terminate", err, stderr)
	}
	return nil
}

// Screenshot captures the simulator screen as PNG bytes and removes the temporary file afterward.
func (d *ExecSimulatorDriver) Screenshot(ctx context.Context, udid string) ([]byte, error) {
	if err := ValidateUDID(udid); err != nil {
		return nil, err
	}

	tmpFile, err := os.CreateTemp("", "mac-agent-sim-*.png")
	if err != nil {
		return nil, fmt.Errorf("simulator: create screenshot temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	if closeErr := tmpFile.Close(); closeErr != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("simulator: close screenshot temp file: %w", closeErr)
	}
	defer func() { _ = os.Remove(tmpPath) }()

	_, stderr, err := d.runner.Run(ctx, "xcrun", "simctl", "io", udid, "screenshot", "--type=png", tmpPath)
	if err != nil {
		return nil, formatCmdError("simctl io screenshot", err, stderr)
	}

	data, err := os.ReadFile(tmpPath)
	if err != nil {
		return nil, fmt.Errorf("simulator: read screenshot file: %w", err)
	}
	if len(data) == 0 {
		return nil, errors.New("simulator: screenshot file is empty")
	}
	return data, nil
}

// Logs fetches recent simulator unified logs and scans DiagnosticReports for matching crash files.
func (d *ExecSimulatorDriver) Logs(ctx context.Context, udid string, req SimLogsRequest) (protocol.SimLogsResponse, error) {
	if err := ValidateUDID(udid); err != nil {
		return protocol.SimLogsResponse{}, err
	}

	last := strings.TrimSpace(req.Last)
	if last == "" {
		last = defaultLogsLast
	}
	if err := validateDurationArg(last); err != nil {
		return protocol.SimLogsResponse{}, err
	}

	bundleID := strings.TrimSpace(req.BundleID)
	processName := strings.TrimSpace(req.ProcessName)
	if err := validatePredicateValue(bundleID, "bundle_id"); err != nil {
		return protocol.SimLogsResponse{}, err
	}
	if err := validatePredicateValue(processName, "process_name"); err != nil {
		return protocol.SimLogsResponse{}, err
	}

	args := []string{"simctl", "spawn", udid, "log", "show", "--last", last, "--style", "compact"}
	if pred := buildLogPredicate(bundleID, processName); pred != "" {
		args = append(args, "--predicate", pred)
	}

	stdout, stderr, err := d.runner.Run(ctx, "xcrun", args...)
	if err != nil {
		return protocol.SimLogsResponse{}, formatCmdError("simctl spawn log show", err, stderr)
	}

	crashes, err := d.scanCrashReports(bundleID, processName)
	if err != nil {
		return protocol.SimLogsResponse{}, err
	}

	return protocol.SimLogsResponse{
		UDID:         udid,
		Logs:         string(stdout),
		CrashReports: crashes,
	}, nil
}

func buildLogPredicate(bundleID, processName string) string {
	var clauses []string
	if processName != "" {
		clauses = append(clauses, fmt.Sprintf(`process == "%s"`, processName))
	}
	if bundleID != "" {
		clauses = append(clauses, fmt.Sprintf(`subsystem == "%s"`, bundleID))
		if processName == "" {
			if idx := strings.LastIndex(bundleID, "."); idx >= 0 && idx+1 < len(bundleID) {
				clauses = append(clauses, fmt.Sprintf(`process == "%s"`, bundleID[idx+1:]))
			}
		}
	}
	return strings.Join(clauses, " OR ")
}

func (d *ExecSimulatorDriver) scanCrashReports(bundleID, processName string) ([]protocol.CrashReportSummary, error) {
	if d.crashReportsDir == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(d.crashReportsDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("simulator: read crash reports dir: %w", err)
	}

	tokens := buildMatchTokens(bundleID, processName)

	type candidate struct {
		summary protocol.CrashReportSummary
		modTime time.Time
	}
	var matches []candidate

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		lowerName := strings.ToLower(name)
		if !strings.HasSuffix(lowerName, ".ips") && !strings.HasSuffix(lowerName, ".crash") {
			continue
		}

		fullPath := filepath.Join(d.crashReportsDir, name)
		info, err := entry.Info()
		if err != nil {
			continue
		}

		headBytes, err := readFilePrefix(fullPath, maxCrashScanBytes)
		if err != nil {
			continue
		}
		if !crashReportMatches(lowerName, string(headBytes), tokens) {
			continue
		}

		excerpt := truncateUTF8(string(headBytes), maxCrashExcerptBytes)
		excerpt = strings.TrimSpace(excerpt)

		modUTC := info.ModTime().UTC()
		matches = append(matches, candidate{
			summary: protocol.CrashReportSummary{
				FileName: name,
				Path:     fullPath,
				ModTime:  modUTC,
				Excerpt:  excerpt,
			},
			modTime: modUTC,
		})
	}

	sort.Slice(matches, func(i, j int) bool {
		if !matches[i].modTime.Equal(matches[j].modTime) {
			return matches[i].modTime.After(matches[j].modTime)
		}
		return matches[i].summary.FileName < matches[j].summary.FileName
	})

	if len(matches) > maxCrashReports {
		matches = matches[:maxCrashReports]
	}

	out := make([]protocol.CrashReportSummary, len(matches))
	for i, m := range matches {
		out[i] = m.summary
	}
	return out, nil
}

func buildMatchTokens(bundleID, processName string) []string {
	seen := make(map[string]struct{})
	var tokens []string
	add := func(tok string) {
		tok = strings.ToLower(strings.TrimSpace(tok))
		if tok == "" {
			return
		}
		if _, exists := seen[tok]; !exists {
			seen[tok] = struct{}{}
			tokens = append(tokens, tok)
		}
	}
	add(processName)
	add(bundleID)
	if bundleID != "" {
		if idx := strings.LastIndex(bundleID, "."); idx >= 0 && idx+1 < len(bundleID) {
			add(bundleID[idx+1:])
		}
	}
	return tokens
}

func crashReportMatches(lowerFileName, headContent string, tokens []string) bool {
	if len(tokens) == 0 {
		return true
	}
	lowerContent := strings.ToLower(headContent)
	for _, tok := range tokens {
		if strings.Contains(lowerFileName, tok) || strings.Contains(lowerContent, tok) {
			return true
		}
	}
	return false
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	s = s[:maxBytes]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

func readFilePrefix(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	return io.ReadAll(io.LimitReader(f, maxBytes))
}

func formatCmdError(op string, err error, stderr []byte) error {
	msg := strings.TrimSpace(string(stderr))
	if msg == "" {
		return fmt.Errorf("simulator: %s: %w", op, err)
	}
	return fmt.Errorf("simulator: %s: %w: %s", op, err, msg)
}
