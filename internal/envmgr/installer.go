package envmgr

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/mac-agent/mac-agent/internal/config"
	"github.com/mac-agent/mac-agent/internal/jobs"
	"github.com/mac-agent/mac-agent/internal/protocol"
	"github.com/mac-agent/mac-agent/internal/security"
	"github.com/mac-agent/mac-agent/internal/simulator"
)

const (
	hostInstallLockKey       = "__host_install__"
	defaultInstallTimeoutSec = 1800
	maxPackageNameLen        = 128
	maxSimDeviceNameLen      = 64
)

var (
	// ErrEnvInstallDisabled indicates that AllowEnvInstall is disabled in daemon config.
	ErrEnvInstallDisabled = errors.New("environment installation is disabled by daemon policy (allow_env_install=false)")

	// ErrInvalidInstallRequest indicates an unsupported manager/action or unsafe package/target identifier.
	ErrInvalidInstallRequest = errors.New("invalid environment install request")
)

var allowedXcodePlatforms = map[string]struct{}{
	"iOS":      {},
	"macOS":    {},
	"visionOS": {},
	"watchOS":  {},
}

// ValidatePackageName enforces ^[a-zA-Z0-9][a-zA-Z0-9._/@:+-]{0,127}$ and rejects "..",
// preventing flag injection, path traversal, whitespace, quotes, and shell metacharacters.
func ValidatePackageName(name string) error {
	if len(name) == 0 || len(name) > maxPackageNameLen {
		return fmt.Errorf("%w: package name length must be 1..%d", ErrInvalidInstallRequest, maxPackageNameLen)
	}
	if strings.Contains(name, "..") {
		return fmt.Errorf("%w: package name %q must not contain '..'", ErrInvalidInstallRequest, name)
	}
	if !isASCIIAlphaNum(name[0]) {
		return fmt.Errorf("%w: package name %q must start with an alphanumeric character", ErrInvalidInstallRequest, name)
	}
	for i := 1; i < len(name); i++ {
		c := name[i]
		if !isASCIIAlphaNum(c) && !strings.ContainsRune("._/@:+-", rune(c)) {
			return fmt.Errorf("%w: package name %q contains disallowed character %q", ErrInvalidInstallRequest, name, c)
		}
	}
	return nil
}

func validateSimDeviceName(name string) error {
	if len(name) == 0 || len(name) > maxSimDeviceNameLen || strings.TrimSpace(name) != name {
		return fmt.Errorf("%w: simulator device name must be 1..%d chars without leading/trailing whitespace", ErrInvalidInstallRequest, maxSimDeviceNameLen)
	}
	if strings.Contains(name, "..") {
		return fmt.Errorf("%w: simulator device name %q must not contain '..'", ErrInvalidInstallRequest, name)
	}
	if !isASCIIAlphaNum(name[0]) {
		return fmt.Errorf("%w: simulator device name %q must start with an alphanumeric character", ErrInvalidInstallRequest, name)
	}
	for i := 1; i < len(name); i++ {
		c := name[i]
		if !isASCIIAlphaNum(c) && c != ' ' && c != '-' && c != '.' {
			return fmt.Errorf("%w: simulator device name %q contains disallowed character %q", ErrInvalidInstallRequest, name, c)
		}
	}
	return nil
}

func isASCIIAlphaNum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// Installer validates allowlisted Mac dependency installation requests and executes them
// asynchronously via jobs.Manager using an exclusive host lock and non-interactive env.
type Installer struct {
	cfg       config.DaemonConfig
	envStore  *jobs.EnvStore
	jobMgr    *jobs.Manager
	audit     *security.AuditLogger
	lookupBin func(name string) string
}

// NewInstaller constructs an Installer using cfg policy, EnvStore for PATH resolution and
// post-install refresh, jobs.Manager for execution, and AuditLogger for redacted audit records.
func NewInstaller(
	cfg config.DaemonConfig,
	envStore *jobs.EnvStore,
	jobMgr *jobs.Manager,
	audit *security.AuditLogger,
	lookupBin func(name string) string,
) *Installer {
	if lookupBin == nil {
		lookupBin = func(name string) string {
			var env []string
			if envStore != nil {
				env = envStore.Snapshot()
			}
			if len(env) == 0 {
				env = os.Environ()
			}
			return lookupBinaryInEnv(name, env)
		}
	}
	return &Installer{
		cfg:       cfg,
		envStore:  envStore,
		jobMgr:    jobMgr,
		audit:     audit,
		lookupBin: lookupBin,
	}
}

// Install validates req, enforces AllowEnvInstall, constructs an explicit non-shell argv slice,
// launches an exclusive "__host_install__" host job, refreshes EnvStore on exit 0, and audits.
func (i *Installer) Install(ctx context.Context, req protocol.EnvInstallRequest) (protocol.JobInfo, error) {
	if err := ctx.Err(); err != nil {
		return protocol.JobInfo{}, err
	}

	targetSummary := formatAuditTarget(req)
	if !i.cfg.IsEnvInstallAllowed() {
		i.logAudit(security.AuditEntry{
			Action:  "env_install",
			Target:  targetSummary,
			Outcome: "denied",
			Error:   ErrEnvInstallDisabled.Error(),
		})
		return protocol.JobInfo{}, ErrEnvInstallDisabled
	}

	argv, err := i.buildInstallArgv(req)
	if err != nil {
		i.logAudit(security.AuditEntry{
			Action:  "env_install",
			Target:  targetSummary,
			Outcome: "rejected",
			Error:   err.Error(),
		})
		return protocol.JobInfo{}, err
	}

	if i.jobMgr == nil {
		return protocol.JobInfo{}, errors.New("installer job manager is not configured")
	}

	timeoutSec := req.TimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = defaultInstallTimeoutSec
	}

	cmdDisplay := strings.Join(argv, " ")
	info, startErr := i.jobMgr.StartHostJob(ctx, jobs.HostJobRequest{
		LockKey:        hostInstallLockKey,
		Exclusive:      true,
		UsesSlot:       true,
		QueuePolicy:    req.QueuePolicy,
		Argv:           argv,
		TimeoutSec:     timeoutSec,
		WaitMs:         req.WaitMs,
		NonInteractive: true,
		OnSuccess: func() {
			if i.envStore != nil {
				i.envStore.Refresh()
			}
		},
	})
	if startErr != nil {
		outcome := "failed"
		if errors.Is(startErr, jobs.ErrWorkspaceBusy) ||
			errors.Is(startErr, jobs.ErrConcurrencyBusy) ||
			errors.Is(startErr, jobs.ErrQueueFull) {
			outcome = "conflict"
		}
		i.logAudit(security.AuditEntry{
			Action:  "env_install",
			Target:  targetSummary,
			Command: cmdDisplay,
			Outcome: outcome,
			Error:   startErr.Error(),
		})
		return protocol.JobInfo{}, startErr
	}

	outcome := string(info.Status)
	if info.Status == protocol.JobRunning {
		outcome = "started"
	}
	i.logAudit(security.AuditEntry{
		Action:     "env_install",
		Target:     targetSummary,
		Command:    cmdDisplay,
		Outcome:    outcome,
		ExitCode:   info.ExitCode,
		DurationMs: info.DurationMs,
	})
	return info, nil
}

func (i *Installer) resolveTool(name string) string {
	if i.lookupBin != nil {
		if resolved := strings.TrimSpace(i.lookupBin(name)); resolved != "" {
			return resolved
		}
	}
	return name
}

func (i *Installer) buildInstallArgv(req protocol.EnvInstallRequest) ([]string, error) {
	manager := strings.TrimSpace(req.Manager)
	action := strings.TrimSpace(req.Action)

	switch manager {
	case "brew":
		if action == "" {
			action = "install"
		}
		if action != "install" && action != "upgrade" && action != "tap" {
			return nil, fmt.Errorf("%w: unsupported brew action %q", ErrInvalidInstallRequest, req.Action)
		}
		if err := validatePackagesList(req.Packages); err != nil {
			return nil, err
		}
		argv := make([]string, 0, 2+len(req.Packages))
		argv = append(argv, i.resolveTool("brew"), action)
		argv = append(argv, req.Packages...)
		return argv, nil

	case "rustup":
		if action == "" || action == "add" || action == "target_add" {
			action = "target_add"
		} else {
			return nil, fmt.Errorf("%w: unsupported rustup action %q", ErrInvalidInstallRequest, req.Action)
		}
		if err := validatePackagesList(req.Packages); err != nil {
			return nil, err
		}
		argv := make([]string, 0, 3+len(req.Packages))
		argv = append(argv, i.resolveTool("rustup"), "target", "add")
		argv = append(argv, req.Packages...)
		return argv, nil

	case "xcode":
		if action == "" {
			action = "download_platform"
		}
		if action != "download_platform" {
			return nil, fmt.Errorf("%w: unsupported xcode action %q", ErrInvalidInstallRequest, req.Action)
		}
		if len(req.Packages) != 1 {
			return nil, fmt.Errorf("%w: xcode download_platform requires exactly 1 platform", ErrInvalidInstallRequest)
		}
		platform := req.Packages[0]
		if err := ValidatePackageName(platform); err != nil {
			return nil, err
		}
		if _, ok := allowedXcodePlatforms[platform]; !ok {
			return nil, fmt.Errorf("%w: unsupported xcode platform %q (allowed: iOS, macOS, visionOS, watchOS)", ErrInvalidInstallRequest, platform)
		}
		return []string{i.resolveTool("xcodebuild"), "-downloadPlatform", platform}, nil

	case "pipx":
		if action == "" {
			action = "install"
		}
		if action != "install" {
			return nil, fmt.Errorf("%w: unsupported pipx action %q", ErrInvalidInstallRequest, req.Action)
		}
		if err := validatePackagesList(req.Packages); err != nil {
			return nil, err
		}
		if i.lookupBin != nil {
			pipxBin := strings.TrimSpace(i.lookupBin("pipx"))
			if pipxBin == "" {
				return nil, &simulator.MissingDependencyError{
					Dependency: "pipx",
					Message:    `pipx is not installed; install pipx first via mac_env_install(manager="brew", packages=["pipx"]) (brew install pipx)`,
					InstallHint: protocol.EnvInstallRequest{
						Manager:  "brew",
						Packages: []string{"pipx"},
					},
				}
			}
			argv := make([]string, 0, 2+len(req.Packages))
			argv = append(argv, pipxBin, "install")
			argv = append(argv, req.Packages...)
			return argv, nil
		}
		argv := make([]string, 0, 2+len(req.Packages))
		argv = append(argv, i.resolveTool("pipx"), "install")
		argv = append(argv, req.Packages...)
		return argv, nil

	case "simctl":
		switch action {
		case "create":
			if len(req.Packages) < 2 || len(req.Packages) > 3 {
				return nil, fmt.Errorf("%w: simctl create requires 2 or 3 arguments: <name> <device_type> [runtime]", ErrInvalidInstallRequest)
			}
			if err := validateSimDeviceName(req.Packages[0]); err != nil {
				return nil, err
			}
			if err := ValidatePackageName(req.Packages[1]); err != nil {
				return nil, err
			}
			argv := []string{i.resolveTool("xcrun"), "simctl", "create", req.Packages[0], req.Packages[1]}
			if len(req.Packages) == 3 {
				if err := ValidatePackageName(req.Packages[2]); err != nil {
					return nil, err
				}
				argv = append(argv, req.Packages[2])
			}
			return argv, nil

		case "runtime_list":
			if len(req.Packages) != 0 {
				return nil, fmt.Errorf("%w: simctl runtime_list accepts no packages", ErrInvalidInstallRequest)
			}
			return []string{i.resolveTool("xcrun"), "simctl", "runtime", "list"}, nil

		default:
			return nil, fmt.Errorf("%w: unsupported simctl action %q", ErrInvalidInstallRequest, req.Action)
		}

	default:
		return nil, fmt.Errorf("%w: unsupported package manager %q", ErrInvalidInstallRequest, req.Manager)
	}
}

func validatePackagesList(pkgs []string) error {
	if len(pkgs) == 0 {
		return fmt.Errorf("%w: packages must not be empty", ErrInvalidInstallRequest)
	}
	for _, pkg := range pkgs {
		if err := ValidatePackageName(pkg); err != nil {
			return err
		}
	}
	return nil
}

func (i *Installer) logAudit(entry security.AuditEntry) {
	if i.audit != nil {
		_ = i.audit.Log(entry)
	}
}

func formatAuditTarget(req protocol.EnvInstallRequest) string {
	parts := []string{strings.TrimSpace(req.Manager)}
	if act := strings.TrimSpace(req.Action); act != "" {
		parts = append(parts, act)
	}
	if len(req.Packages) > 0 {
		parts = append(parts, strings.Join(req.Packages, ","))
	}
	return strings.TrimSpace(strings.Join(parts, " "))
}

func lookupBinaryInEnv(name string, env []string) string {
	if name == "" || strings.ContainsAny(name, `/\`) {
		return ""
	}
	var pathVal, pathExtVal string
	for _, entry := range env {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if runtime.GOOS == "windows" {
			if strings.EqualFold(k, "PATH") {
				pathVal = v
			} else if strings.EqualFold(k, "PATHEXT") {
				pathExtVal = v
			}
		} else if k == "PATH" {
			pathVal = v
		}
	}
	if pathVal == "" {
		return ""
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
		return ""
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
	return ""
}
