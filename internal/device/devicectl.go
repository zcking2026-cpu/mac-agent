package device

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/mac-agent/mac-agent/internal/jobs"
	"github.com/mac-agent/mac-agent/internal/protocol"
	"github.com/mac-agent/mac-agent/internal/security"
	"github.com/mac-agent/mac-agent/internal/simulator"
)

const (
	maxDeviceIDLen = 128
	maxBundleIDLen = 256
)

// Driver controls physical iPhone/iPad devices on macOS via xcrun devicectl and pymobiledevice3.
type Driver interface {
	List(ctx context.Context) ([]protocol.PhysicalDeviceInfo, error)
	Install(ctx context.Context, deviceID string, req protocol.DeviceInstallRequest) error
	Launch(ctx context.Context, deviceID string, req protocol.DeviceLaunchRequest) (protocol.DeviceLaunchResponse, error)
	Terminate(ctx context.Context, deviceID string, req protocol.DeviceTerminateRequest) error
	CopyFrom(ctx context.Context, deviceID string, req protocol.DeviceCopyFromRequest) (protocol.DeviceCopyFromResponse, error)
	Screenshot(ctx context.Context, deviceID string) ([]byte, error)
}

// ExecDriver implements Driver by invoking `xcrun devicectl`, `jobs.Manager`, and `pymobiledevice3`.
type ExecDriver struct {
	workspaceRoot string
	runner        simulator.CommandRunner
	jobMgr        *jobs.Manager
	lookupBin     func(string) string
}

var _ Driver = (*ExecDriver)(nil)

// NewExecDriver creates an ExecDriver rooted at workspaceRoot using runner, jobMgr (for console streaming),
// and lookupBin (defaulting to exec.LookPath).
func NewExecDriver(
	workspaceRoot string,
	runner simulator.CommandRunner,
	jobMgr *jobs.Manager,
	lookupBin func(string) string,
) *ExecDriver {
	if runner == nil {
		runner = simulator.NewOSCommandRunner(nil)
	}
	if lookupBin == nil {
		lookupBin = defaultLookupBin
	}
	return &ExecDriver{
		workspaceRoot: workspaceRoot,
		runner:        runner,
		jobMgr:        jobMgr,
		lookupBin:     lookupBin,
	}
}

func defaultLookupBin(name string) string {
	p, err := exec.LookPath(name)
	if err != nil {
		return ""
	}
	return p
}

// ValidateDeviceID validates a physical device identifier or UDID:
// strictly ASCII alphanumeric plus '-', non-empty, not starting with '-', max 128 chars.
func ValidateDeviceID(id string) error {
	if id == "" {
		return errors.New("device: device id must not be empty")
	}
	if len(id) > maxDeviceIDLen || id[0] == '-' {
		return fmt.Errorf("device: invalid device id %q", id)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		isAlphaNum := (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
		if !isAlphaNum && c != '-' {
			return fmt.Errorf("device: invalid device id %q", id)
		}
	}
	return nil
}

func validateBundleID(bundleID string) error {
	if bundleID == "" || len(bundleID) > maxBundleIDLen {
		return errors.New("device: bundle_id must be 1..256 chars")
	}
	if bundleID[0] == '-' || strings.Contains(bundleID, "..") {
		return fmt.Errorf("device: invalid bundle_id %q", bundleID)
	}
	for i := 0; i < len(bundleID); i++ {
		c := bundleID[i]
		if c <= ' ' || c == '"' || c == '\'' || c == '\\' || c == '/' {
			return fmt.Errorf("device: invalid bundle_id %q", bundleID)
		}
	}
	return nil
}

func validateDeviceSourcePath(src string) error {
	if strings.TrimSpace(src) == "" {
		return errors.New("device: source_path must not be empty")
	}
	if strings.ContainsAny(src, "\x00\r\n\\") {
		return fmt.Errorf("device: invalid source_path %q", src)
	}
	if strings.HasPrefix(src, "/") || strings.HasPrefix(src, "-") {
		return fmt.Errorf("device: source_path %q must be a safe relative container path", src)
	}
	if len(src) >= 2 && ((src[0] >= 'a' && src[0] <= 'z') || (src[0] >= 'A' && src[0] <= 'Z')) && src[1] == ':' {
		return fmt.Errorf("device: source_path %q must not contain drive prefix", src)
	}
	for _, seg := range strings.Split(src, "/") {
		if seg == ".." {
			return fmt.Errorf("device: path traversal '..' not allowed in source_path %q", src)
		}
	}
	cleaned := path.Clean(src)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return fmt.Errorf("device: path traversal not allowed in source_path %q", src)
	}
	return nil
}

func isValidEnvKey(k string) bool {
	if k == "" {
		return false
	}
	for i := 0; i < len(k); i++ {
		switch k[i] {
		case '=', 0, '\n', '\r', ' ', '\t':
			return false
		}
	}
	return true
}

func (d *ExecDriver) resolveWorkspaceTarget(workspaceID, relPath, field string) (string, error) {
	if strings.TrimSpace(d.workspaceRoot) == "" {
		return "", errors.New("device: workspace_root is required")
	}
	if err := security.ValidateWorkspaceID(workspaceID); err != nil {
		return "", err
	}
	wsDir, err := security.ResolveContainedPath(d.workspaceRoot, workspaceID)
	if err != nil {
		return "", fmt.Errorf("device: invalid workspace %q: %w", workspaceID, err)
	}
	target, err := security.ResolveContainedPath(wsDir, relPath)
	if err != nil {
		return "", fmt.Errorf("device: invalid %s %q: %w", field, relPath, err)
	}
	if target == wsDir {
		return "", fmt.Errorf("device: %s must refer to a path inside the workspace", field)
	}
	return target, nil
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

func formatCmdError(op string, err error, stderr []byte) error {
	msg := strings.TrimSpace(string(stderr))
	if msg == "" {
		return fmt.Errorf("device: %s: %w", op, err)
	}
	return fmt.Errorf("device: %s: %w: %s", op, err, msg)
}

func missingPymobiledevice3Error() error {
	return &simulator.MissingDependencyError{
		Dependency: "pymobiledevice3",
		Message:    "pymobiledevice3 is not installed; physical iPhone/iPad screenshots require it",
		InstallHint: protocol.EnvInstallRequest{
			Manager:  "pipx",
			Packages: []string{"pymobiledevice3"},
		},
	}
}

type devicectlListOutput struct {
	Result struct {
		Devices []devicectlDeviceRecord `json:"devices"`
	} `json:"result"`
}

type devicectlDeviceRecord struct {
	Identifier         string `json:"identifier"`
	HardwareProperties struct {
		UDID          string `json:"udid"`
		MarketingName string `json:"marketingName"`
		ProductType   string `json:"productType"`
	} `json:"hardwareProperties"`
	DeviceProperties struct {
		Name                string `json:"name"`
		OSVersionNumber     string `json:"osVersionNumber"`
		DeveloperModeStatus string `json:"developerModeStatus"`
	} `json:"deviceProperties"`
	ConnectionProperties struct {
		TransportType string `json:"transportType"`
		PairingState  string `json:"pairingState"`
	} `json:"connectionProperties"`
}

// List discovers connected/paired physical iPhones and iPads via `xcrun devicectl list devices --json-output`.
func (d *ExecDriver) List(ctx context.Context) ([]protocol.PhysicalDeviceInfo, error) {
	tmpPath, err := createClosedTempFile("mac-agent-devicectl-*.json")
	if err != nil {
		return nil, fmt.Errorf("device: create devicectl temp file: %w", err)
	}
	defer func() { _ = os.Remove(tmpPath) }()

	_, stderr, err := d.runner.Run(ctx, "xcrun", "devicectl", "list", "devices", "--json-output", tmpPath)
	if err != nil {
		return nil, formatCmdError("devicectl list devices", err, stderr)
	}

	raw, err := os.ReadFile(tmpPath)
	if err != nil {
		return nil, fmt.Errorf("device: read devicectl list output: %w", err)
	}

	var parsed devicectlListOutput
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("device: parse devicectl list json: %w", err)
	}

	devices := make([]protocol.PhysicalDeviceInfo, 0, len(parsed.Result.Devices))
	for _, rec := range parsed.Result.Devices {
		model := strings.TrimSpace(rec.HardwareProperties.MarketingName)
		if model == "" {
			model = strings.TrimSpace(rec.HardwareProperties.ProductType)
		}
		devices = append(devices, protocol.PhysicalDeviceInfo{
			Identifier:     strings.TrimSpace(rec.Identifier),
			UDID:           strings.TrimSpace(rec.HardwareProperties.UDID),
			Name:           strings.TrimSpace(rec.DeviceProperties.Name),
			Model:          model,
			OSVersion:      strings.TrimSpace(rec.DeviceProperties.OSVersionNumber),
			ConnectionType: strings.TrimSpace(rec.ConnectionProperties.TransportType),
			PairingState:   strings.TrimSpace(rec.ConnectionProperties.PairingState),
			DeveloperMode:  strings.TrimSpace(rec.DeviceProperties.DeveloperModeStatus),
		})
	}
	return devices, nil
}

// Install resolves req.AppPath strictly inside workspace_root/<workspace_id> and installs it onto deviceID.
func (d *ExecDriver) Install(ctx context.Context, deviceID string, req protocol.DeviceInstallRequest) error {
	if err := ValidateDeviceID(deviceID); err != nil {
		return err
	}
	canonicalAppPath, err := d.resolveWorkspaceTarget(req.WorkspaceID, req.AppPath, "app_path")
	if err != nil {
		return err
	}

	_, stderr, err := d.runner.Run(ctx, "xcrun", "devicectl", "device", "install", "app", "--device", deviceID, canonicalAppPath)
	if err != nil {
		return formatCmdError("devicectl device install app", err, stderr)
	}
	return nil
}

type devicectlLaunchOutput struct {
	Result struct {
		Process struct {
			ProcessIdentifier int `json:"processIdentifier"`
		} `json:"process"`
	} `json:"result"`
}

// Launch starts an installed app on a physical device either as a streaming host job (Console=true)
// or returning the launched process PID via `--json-output` (Console=false).
func (d *ExecDriver) Launch(ctx context.Context, deviceID string, req protocol.DeviceLaunchRequest) (protocol.DeviceLaunchResponse, error) {
	if err := ValidateDeviceID(deviceID); err != nil {
		return protocol.DeviceLaunchResponse{}, err
	}
	if err := validateBundleID(req.BundleID); err != nil {
		return protocol.DeviceLaunchResponse{}, err
	}
	for _, arg := range req.Args {
		if strings.ContainsRune(arg, 0) {
			return protocol.DeviceLaunchResponse{}, errors.New("device: launch arg contains NUL byte")
		}
	}

	var envJSON string
	if len(req.Env) > 0 {
		for k, v := range req.Env {
			if !isValidEnvKey(k) {
				return protocol.DeviceLaunchResponse{}, fmt.Errorf("device: invalid env key %q", k)
			}
			if strings.ContainsRune(v, 0) {
				return protocol.DeviceLaunchResponse{}, fmt.Errorf("device: env value for %q contains NUL byte", k)
			}
		}
		encoded, err := json.Marshal(req.Env)
		if err != nil {
			return protocol.DeviceLaunchResponse{}, fmt.Errorf("device: marshal launch env: %w", err)
		}
		envJSON = string(encoded)
	}

	baseArgs := []string{"devicectl", "device", "process", "launch", "--device", deviceID}
	if req.TerminateExisting {
		baseArgs = append(baseArgs, "--terminate-existing")
	}

	if req.Console {
		if d.jobMgr == nil {
			return protocol.DeviceLaunchResponse{}, errors.New("device: job manager is required for console launch")
		}
		args := append(baseArgs, "--console")
		if envJSON != "" {
			args = append(args, "--environment-variables", envJSON)
		}
		args = append(args, req.BundleID)
		args = append(args, req.Args...)

		argv := make([]string, 0, 1+len(args))
		argv = append(argv, "xcrun")
		argv = append(argv, args...)

		jobInfo, err := d.jobMgr.StartHostJob(ctx, jobs.HostJobRequest{
			LockKey:        "__device_" + deviceID + "__",
			Exclusive:      false,
			Argv:           argv,
			WaitMs:         req.WaitMs,
			TimeoutSec:     req.TimeoutSec,
			NonInteractive: true,
		})
		if err != nil {
			return protocol.DeviceLaunchResponse{}, err
		}
		return protocol.DeviceLaunchResponse{
			DeviceID: deviceID,
			BundleID: req.BundleID,
			Job:      &jobInfo,
		}, nil
	}

	tmpPath, err := createClosedTempFile("mac-agent-devicectl-launch-*.json")
	if err != nil {
		return protocol.DeviceLaunchResponse{}, fmt.Errorf("device: create launch temp file: %w", err)
	}
	defer func() { _ = os.Remove(tmpPath) }()

	args := append(baseArgs, "--json-output", tmpPath)
	if envJSON != "" {
		args = append(args, "--environment-variables", envJSON)
	}
	args = append(args, req.BundleID)
	args = append(args, req.Args...)

	_, stderr, err := d.runner.Run(ctx, "xcrun", args...)
	if err != nil {
		return protocol.DeviceLaunchResponse{}, formatCmdError("devicectl device process launch", err, stderr)
	}

	raw, err := os.ReadFile(tmpPath)
	if err != nil {
		return protocol.DeviceLaunchResponse{}, fmt.Errorf("device: read launch output: %w", err)
	}
	var parsed devicectlLaunchOutput
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return protocol.DeviceLaunchResponse{}, fmt.Errorf("device: parse launch json: %w", err)
	}
	pid := parsed.Result.Process.ProcessIdentifier
	if pid <= 0 {
		return protocol.DeviceLaunchResponse{}, errors.New("device: launched process identifier missing or invalid in devicectl output")
	}

	return protocol.DeviceLaunchResponse{
		DeviceID: deviceID,
		BundleID: req.BundleID,
		PID:      pid,
	}, nil
}

// Terminate stops a running process PID on deviceID via `xcrun devicectl device process terminate`.
func (d *ExecDriver) Terminate(ctx context.Context, deviceID string, req protocol.DeviceTerminateRequest) error {
	if err := ValidateDeviceID(deviceID); err != nil {
		return err
	}
	if req.PID <= 0 {
		return errors.New("device: pid must be positive")
	}

	_, stderr, err := d.runner.Run(
		ctx,
		"xcrun", "devicectl", "device", "process", "terminate",
		"--device", deviceID,
		"--pid", strconv.Itoa(req.PID),
	)
	if err != nil {
		return formatCmdError("devicectl device process terminate", err, stderr)
	}
	return nil
}

// CopyFrom copies a file or directory from an app's data container on deviceID into a contained workspace path.
func (d *ExecDriver) CopyFrom(ctx context.Context, deviceID string, req protocol.DeviceCopyFromRequest) (protocol.DeviceCopyFromResponse, error) {
	if err := ValidateDeviceID(deviceID); err != nil {
		return protocol.DeviceCopyFromResponse{}, err
	}
	if err := validateBundleID(req.BundleID); err != nil {
		return protocol.DeviceCopyFromResponse{}, err
	}
	if err := validateDeviceSourcePath(req.SourcePath); err != nil {
		return protocol.DeviceCopyFromResponse{}, err
	}

	canonicalDest, err := d.resolveWorkspaceTarget(req.WorkspaceID, req.DestPath, "dest_path")
	if err != nil {
		return protocol.DeviceCopyFromResponse{}, err
	}
	if err := os.MkdirAll(filepath.Dir(canonicalDest), 0o755); err != nil {
		return protocol.DeviceCopyFromResponse{}, fmt.Errorf("device: create destination parent dir: %w", err)
	}

	_, stderr, err := d.runner.Run(
		ctx,
		"xcrun", "devicectl", "device", "copy", "from",
		"--device", deviceID,
		"--domain-type", "appDataContainer",
		"--domain-identifier", req.BundleID,
		"--source", req.SourcePath,
		"--destination", canonicalDest,
	)
	if err != nil {
		return protocol.DeviceCopyFromResponse{}, formatCmdError("devicectl device copy from", err, stderr)
	}

	return protocol.DeviceCopyFromResponse{
		DeviceID:    deviceID,
		WorkspaceID: req.WorkspaceID,
		BundleID:    req.BundleID,
		SourcePath:  req.SourcePath,
		DestPath:    req.DestPath,
	}, nil
}

// Screenshot captures a PNG screenshot from a physical device using `pymobiledevice3 developer dvt screenshot`.
func (d *ExecDriver) Screenshot(ctx context.Context, deviceID string) ([]byte, error) {
	if err := ValidateDeviceID(deviceID); err != nil {
		return nil, err
	}

	bin := d.lookupBin("pymobiledevice3")
	if bin == "" {
		return nil, missingPymobiledevice3Error()
	}

	tmpPath, err := createClosedTempFile("mac-agent-device-shot-*.png")
	if err != nil {
		return nil, fmt.Errorf("device: create screenshot temp file: %w", err)
	}
	defer func() { _ = os.Remove(tmpPath) }()

	_, stderr, err := d.runner.Run(ctx, bin, "developer", "dvt", "screenshot", "--udid", deviceID, tmpPath)
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil, missingPymobiledevice3Error()
		}
		return nil, formatCmdError("pymobiledevice3 developer dvt screenshot", err, stderr)
	}

	data, err := os.ReadFile(tmpPath)
	if err != nil {
		return nil, fmt.Errorf("device: read screenshot file: %w", err)
	}
	if len(data) == 0 {
		return nil, errors.New("device: screenshot file is empty")
	}
	return data, nil
}
