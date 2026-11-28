package daemon

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/mac-agent/mac-agent/internal/jobs"
	"github.com/mac-agent/mac-agent/internal/protocol"
)

// Version identifies the mac-agentd build version reported by /v1/health and /v1/info.
const Version = "0.2.0"

const probeTimeout = 3 * time.Second

// SysInfoProvider collects host OS, disk, toolchain, and sleep metadata for GET /v1/info.
type SysInfoProvider interface {
	Collect(ctx context.Context) protocol.HostInfoResponse
}

type probeRunner func(ctx context.Context, env []string, name string, args ...string) (string, error)

// HostSysInfoProvider probes the live host system for OS/arch, disk space, dev toolchains, and pmset state.
type HostSysInfoProvider struct {
	version         string
	workspaceRoot   string
	keepAwakeActive bool
	env             []string
	EnvStore        *jobs.EnvStore
	probe           probeRunner
}

// NewHostSysInfoProvider constructs a SysInfoProvider probing the local host using env for PATH resolution.
func NewHostSysInfoProvider(version, workspaceRoot string, keepAwakeActive bool, env []string) *HostSysInfoProvider {
	if strings.TrimSpace(version) == "" {
		version = Version
	}
	var envCopy []string
	if len(env) > 0 {
		envCopy = make([]string, len(env))
		copy(envCopy, env)
	}
	return &HostSysInfoProvider{
		version:         version,
		workspaceRoot:   workspaceRoot,
		keepAwakeActive: keepAwakeActive,
		env:             envCopy,
		probe:           runProbeCommand,
	}
}

// NewHostSysInfoProviderWithEnvStore constructs a SysInfoProvider reading PATH dynamically from envStore.
func NewHostSysInfoProviderWithEnvStore(version, workspaceRoot string, keepAwakeActive bool, envStore *jobs.EnvStore) *HostSysInfoProvider {
	p := NewHostSysInfoProvider(version, workspaceRoot, keepAwakeActive, nil)
	p.EnvStore = envStore
	return p
}

func (p *HostSysInfoProvider) currentEnv() []string {
	if p.EnvStore != nil {
		if snap := p.EnvStore.Snapshot(); len(snap) > 0 {
			return snap
		}
	}
	return p.env
}

// Collect probes host metadata gracefully, reporting missing tools as empty strings.
func (p *HostSysInfoProvider) Collect(ctx context.Context) protocol.HostInfoResponse {
	probe := p.probe
	if probe == nil {
		probe = runProbeCommand
	}
	env := p.currentEnv()
	hostname, _ := os.Hostname()
	diskFree, _ := DiskFreeBytes(p.workspaceRoot)
	version := p.version
	if version == "" {
		version = Version
	}

	return protocol.HostInfoResponse{
		Version:       version,
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		Hostname:      hostname,
		WorkspaceRoot: p.workspaceRoot,
		DiskFreeBytes: diskFree,
		Toolchains:    probeToolchainsWithRunner(ctx, env, probe),
		Sleep:         probeSleepStatusWithRunner(ctx, p.keepAwakeActive, env, probe),
		ActiveJobs:    []protocol.JobInfo{},
	}
}

// ProbeToolchains probes installed developer tool versions using env's PATH.
func ProbeToolchains(ctx context.Context, env []string) protocol.ToolchainInfo {
	return probeToolchainsWithRunner(ctx, env, runProbeCommand)
}

// ProbeSleepStatus queries pmset sleep settings on macOS and combines with keepAwakeActive.
func ProbeSleepStatus(ctx context.Context, keepAwakeActive bool, env []string) protocol.SleepStatus {
	return probeSleepStatusWithRunner(ctx, keepAwakeActive, env, runProbeCommand)
}

// MacOSProductVersion returns `sw_vers -productVersion` on darwin, or "" elsewhere.
func MacOSProductVersion(ctx context.Context, env []string) string {
	if runtime.GOOS != "darwin" {
		return ""
	}
	out, err := runProbeCommand(ctx, env, "sw_vers", "-productVersion")
	if err != nil {
		return ""
	}
	return firstNonEmptyLine(out)
}

// LocalLANAddresses returns non-loopback IP addresses suitable for LAN client configuration.
func LocalLANAddresses() []string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var ipv4s, ipv6s []string
	seen := make(map[string]struct{})
	for _, addr := range addrs {
		ipNet, ok := addr.(*net.IPNet)
		if !ok || ipNet.IP == nil {
			continue
		}
		ip := ipNet.IP
		if ip.IsLoopback() || ip.IsMulticast() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			s := ip4.String()
			if _, ok := seen[s]; !ok {
				seen[s] = struct{}{}
				ipv4s = append(ipv4s, s)
			}
		} else {
			s := ip.String()
			if _, ok := seen[s]; !ok {
				seen[s] = struct{}{}
				ipv6s = append(ipv6s, s)
			}
		}
	}
	return append(ipv4s, ipv6s...)
}

func probeToolchainsWithRunner(ctx context.Context, env []string, probe probeRunner) protocol.ToolchainInfo {
	var info protocol.ToolchainInfo

	if out, err := probe(ctx, env, "xcodebuild", "-version"); err == nil {
		info.Xcode = joinNonEmptyLines(out, ", ")
	}
	if out, err := probe(ctx, env, "swift", "--version"); err == nil {
		info.Swift = firstNonEmptyLine(out)
	}
	if out, err := probe(ctx, env, "cargo", "--version"); err == nil {
		info.Cargo = firstNonEmptyLine(out)
	}
	if out, err := probe(ctx, env, "node", "--version"); err == nil {
		info.Node = firstNonEmptyLine(out)
	}
	if out, err := probe(ctx, env, "pnpm", "--version"); err == nil {
		info.Pnpm = firstNonEmptyLine(out)
	}
	if out, err := probe(ctx, env, "pod", "--version"); err == nil {
		info.Pod = firstNonEmptyLine(out)
	}
	if runtime.GOOS == "darwin" {
		if _, err := probe(ctx, env, "xcrun", "simctl", "help"); err == nil {
			info.Simctl = true
		}
	}
	return info
}

func probeSleepStatusWithRunner(ctx context.Context, keepAwakeActive bool, env []string, probe probeRunner) protocol.SleepStatus {
	status := protocol.SleepStatus{
		KeepAwakeActive: keepAwakeActive,
	}
	if runtime.GOOS != "darwin" {
		return status
	}
	out, err := probe(ctx, env, "pmset", "-g")
	if err != nil {
		return status
	}
	status.PmsetSummary = summarizePmset(out)
	return status
}

func summarizePmset(raw string) string {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	interesting := map[string]bool{
		"sleep":        true,
		"displaysleep": true,
		"disksleep":    true,
		"hibernatemode": true,
		"powernap":     true,
		"womp":         true,
	}
	var pairs []string
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) >= 2 && interesting[fields[0]] {
			pairs = append(pairs, fmt.Sprintf("%s=%s", fields[0], fields[1]))
		}
	}
	if len(pairs) > 0 {
		return strings.Join(pairs, ", ")
	}
	return joinNonEmptyLines(raw, "; ")
}

func runProbeCommand(ctx context.Context, env []string, name string, args ...string) (string, error) {
	binPath, err := resolveExecutableInEnv(name, env)
	if err != nil {
		return "", err
	}

	probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()

	cmd := exec.CommandContext(probeCtx, binPath, args...)
	if len(env) > 0 {
		cmd.Env = env
	}
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return "", err
	}
	return stdout.String(), nil
}

// resolveExecutableInEnv searches PATH from env (since exec.LookPath uses the process
// environment rather than cmd.Env), which is critical under launchd's stripped PATH.
func resolveExecutableInEnv(name string, env []string) (string, error) {
	if strings.ContainsAny(name, `/\`) {
		return name, nil
	}
	pathVal := envValue(env, "PATH")
	if pathVal == "" {
		return exec.LookPath(name)
	}
	if runtime.GOOS == "windows" {
		exts := []string{""}
		if !strings.Contains(name, ".") {
			pathExtVal := envValue(env, "PATHEXT")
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
					return cand, nil
				}
			}
		}
		return "", exec.ErrNotFound
	}
	for _, dir := range filepath.SplitList(pathVal) {
		if dir == "" {
			continue
		}
		cand := filepath.Join(dir, name)
		info, err := os.Stat(cand)
		if err != nil || info.IsDir() {
			continue
		}
		if info.Mode()&0o111 != 0 {
			return cand, nil
		}
	}
	return "", exec.ErrNotFound
}

func envValue(env []string, key string) string {
	caseInsensitive := runtime.GOOS == "windows"
	for _, entry := range env {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if k == key || (caseInsensitive && strings.EqualFold(k, key)) {
			return v
		}
	}
	return ""
}

func firstNonEmptyLine(s string) string {
	for _, line := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			return line
		}
	}
	return ""
}

func joinNonEmptyLines(s, sep string) string {
	var parts []string
	for _, line := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			parts = append(parts, line)
		}
	}
	return strings.Join(parts, sep)
}

func existingDirForStat(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "."
	}
	cur := filepath.Clean(p)
	for {
		info, err := os.Stat(cur)
		if err == nil {
			if info.IsDir() {
				return cur
			}
			return filepath.Dir(cur)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "."
		}
		cur = parent
	}
}
