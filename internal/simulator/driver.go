package simulator

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/mac-agent/mac-agent/internal/protocol"
)

// CommandRunner executes external commands such as xcrun simctl.
type CommandRunner interface {
	Run(ctx context.Context, name string, args ...string) (stdout, stderr []byte, err error)
}

// EnvCommandRunner extends CommandRunner with per-invocation environment variable overrides
// (used to pass SIMCTL_CHILD_* variables to xcrun simctl launch).
type EnvCommandRunner interface {
	CommandRunner
	RunWithEnv(ctx context.Context, extraEnv map[string]string, name string, args ...string) (stdout, stderr []byte, err error)
}

// StdinCommandRunner extends CommandRunner with stdin input and per-invocation env overrides.
type StdinCommandRunner interface {
	CommandRunner
	RunWithStdin(ctx context.Context, stdin io.Reader, extraEnv map[string]string, name string, args ...string) (stdout, stderr []byte, err error)
}

// OSCommandRunner executes commands on the host OS via os/exec.CommandContext.
type OSCommandRunner struct {
	BaseEnv     []string
	EnvProvider func() []string
}

var (
	_ EnvCommandRunner   = (*OSCommandRunner)(nil)
	_ StdinCommandRunner = (*OSCommandRunner)(nil)
)

// ExecCommandRunner is an alias for OSCommandRunner.
type ExecCommandRunner = OSCommandRunner

// NewOSCommandRunner returns an OSCommandRunner configured with an optional base environment
// (for example, the hydrated slice returned by jobs.HydrateEnv).
func NewOSCommandRunner(baseEnv []string) *OSCommandRunner {
	var envCopy []string
	if len(baseEnv) > 0 {
		envCopy = make([]string, len(baseEnv))
		copy(envCopy, baseEnv)
	}
	return &OSCommandRunner{BaseEnv: envCopy}
}

// Run executes name with args using the runner's base environment.
func (r *OSCommandRunner) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	return r.RunWithEnv(ctx, nil, name, args...)
}

// RunWithEnv executes name with args, merging extraEnv on top of EnvProvider/BaseEnv (or os.Environ()).
func (r *OSCommandRunner) RunWithEnv(ctx context.Context, extraEnv map[string]string, name string, args ...string) ([]byte, []byte, error) {
	return r.RunWithStdin(ctx, nil, extraEnv, name, args...)
}

// RunWithStdin executes name with args, optionally piping stdin and merging extraEnv on top of
// EnvProvider (when set) or BaseEnv (or os.Environ() when both are empty).
func (r *OSCommandRunner) RunWithStdin(ctx context.Context, stdin io.Reader, extraEnv map[string]string, name string, args ...string) ([]byte, []byte, error) {
	base := r.BaseEnv
	if r.EnvProvider != nil {
		base = r.EnvProvider()
	}

	var mergedEnv []string
	if len(base) > 0 || len(extraEnv) > 0 {
		if len(base) == 0 {
			base = os.Environ()
		}
		var err error
		mergedEnv, err = mergeCommandEnv(base, extraEnv)
		if err != nil {
			return nil, nil, err
		}
	}

	resolvedName := resolveBinaryInEnv(name, mergedEnv)
	cmd := exec.CommandContext(ctx, resolvedName, args...)
	if len(mergedEnv) > 0 {
		cmd.Env = mergedEnv
	}
	if stdin != nil {
		cmd.Stdin = stdin
	}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

func resolveBinaryInEnv(name string, env []string) string {
	if name == "" || strings.ContainsAny(name, `/\`) || len(env) == 0 {
		return name
	}
	var pathVal, pathExtVal string
	for _, entry := range env {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if strings.EqualFold(k, "PATH") {
			pathVal = v
		} else if runtime.GOOS == "windows" && strings.EqualFold(k, "PATHEXT") {
			pathExtVal = v
		}
	}
	if pathVal == "" {
		return name
	}

	if runtime.GOOS == "windows" {
		exts := []string{""}
		if !strings.Contains(name, ".") {
			if pathExtVal == "" {
				pathExtVal = ".COM;.EXE;.BAT;.CMD"
			}
			for _, ext := range strings.Split(pathExtVal, ";") {
				ext = strings.TrimSpace(ext)
				if ext != "" {
					exts = append(exts, ext)
				}
			}
		}
		for _, dir := range filepath.SplitList(pathVal) {
			dir = strings.TrimSpace(dir)
			if dir == "" {
				continue
			}
			for _, ext := range exts {
				cand := filepath.Join(dir, name+ext)
				if info, err := os.Stat(cand); err == nil && !info.IsDir() {
					return cand
				}
			}
		}
		return name
	}

	for _, dir := range filepath.SplitList(pathVal) {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			continue
		}
		cand := filepath.Join(dir, name)
		if info, err := os.Stat(cand); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return cand
		}
	}
	return name
}

func mergeCommandEnv(base []string, extra map[string]string) ([]string, error) {
	caseInsensitive := runtime.GOOS == "windows"
	vars := make(map[string]string, len(base)+len(extra))
	upperToKey := make(map[string]string, len(base)+len(extra))

	setVar := func(k, v string) {
		if caseInsensitive {
			up := strings.ToUpper(k)
			if up == "PATH" {
				k = "PATH"
			}
			if prev, ok := upperToKey[up]; ok && prev != k {
				delete(vars, prev)
			}
			upperToKey[up] = k
		}
		vars[k] = v
	}

	for _, entry := range base {
		k, v, ok := strings.Cut(entry, "=")
		if !ok || !isValidEnvKey(k) || strings.ContainsRune(v, 0) {
			continue
		}
		setVar(k, v)
	}

	if len(extra) > 0 {
		keys := make([]string, 0, len(extra))
		for k := range extra {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := extra[k]
			if !isValidEnvKey(k) {
				return nil, fmt.Errorf("simulator: invalid environment variable name %q", k)
			}
			if strings.ContainsRune(v, 0) {
				return nil, fmt.Errorf("simulator: environment variable %q contains NUL byte", k)
			}
			setVar(k, v)
		}
	}

	keys := make([]string, 0, len(vars))
	for k := range vars {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+vars[k])
	}
	return out, nil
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

// SimLogsRequest specifies filters for fetching simulator logs and crash reports.
type SimLogsRequest struct {
	BundleID    string
	ProcessName string
	Last        string // Duration string passed to `log show --last` (defaults to "5m").
}

// SimulatorDriver controls iOS Simulators on macOS (V1 via xcrun simctl).
type SimulatorDriver interface {
	List(ctx context.Context) ([]protocol.SimulatorDevice, error)
	Boot(ctx context.Context, udid string) error
	Shutdown(ctx context.Context, udid string) error
	Install(ctx context.Context, udid, appPath string) error
	Launch(ctx context.Context, udid string, req protocol.SimLaunchRequest) (protocol.SimLaunchResponse, error)
	Terminate(ctx context.Context, udid, bundleID string) error
	Screenshot(ctx context.Context, udid string) ([]byte, error)
	Logs(ctx context.Context, udid string, req SimLogsRequest) (protocol.SimLogsResponse, error)
}

// ErrNotImplemented is returned by Phase 2 physical-device stubs in V1.
var ErrNotImplemented = errors.New("not implemented: physical device support is reserved for Phase 2")

// PhysicalDevice describes a connected physical iOS/iPadOS device (Phase 2).
type PhysicalDevice struct {
	UDID            string `json:"udid"`
	Name            string `json:"name"`
	Model           string `json:"model"`
	OSVersion       string `json:"os_version"`
	ConnectionState string `json:"connection_state"`
}

// DeviceDriver is the Phase 2 seam for physical iPhone/iPad debugging via xcrun devicectl.
type DeviceDriver interface {
	ListDevices(ctx context.Context) ([]PhysicalDevice, error)
	InstallApp(ctx context.Context, udid, appPath string) error
	LaunchConsole(ctx context.Context, udid string, req protocol.SimLaunchRequest) (io.ReadCloser, error)
	FetchCrashReports(ctx context.Context, udid, processName string) ([]protocol.CrashReportSummary, error)
}

// PlaceholderDeviceDriver implements DeviceDriver and returns ErrNotImplemented for all operations.
type PlaceholderDeviceDriver struct{}

var _ DeviceDriver = (*PlaceholderDeviceDriver)(nil)

func (d *PlaceholderDeviceDriver) ListDevices(context.Context) ([]PhysicalDevice, error) {
	return nil, ErrNotImplemented
}

func (d *PlaceholderDeviceDriver) InstallApp(context.Context, string, string) error {
	return ErrNotImplemented
}

func (d *PlaceholderDeviceDriver) LaunchConsole(context.Context, string, protocol.SimLaunchRequest) (io.ReadCloser, error) {
	return nil, ErrNotImplemented
}

func (d *PlaceholderDeviceDriver) FetchCrashReports(context.Context, string, string) ([]protocol.CrashReportSummary, error) {
	return nil, ErrNotImplemented
}
