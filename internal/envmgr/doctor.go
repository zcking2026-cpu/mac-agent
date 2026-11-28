package envmgr

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/mac-agent/mac-agent/internal/config"
	"github.com/mac-agent/mac-agent/internal/jobs"
	"github.com/mac-agent/mac-agent/internal/protocol"
	"github.com/mac-agent/mac-agent/internal/simulator"
)

const (
	probeTimeout            = 3 * time.Second
	minRecommendedDiskBytes = uint64(2) << 30 // 2 GiB
	launchAgentLabel        = "com.macagent.daemon"
	defaultResponsibleBin   = "~/.local/bin/mac-agentd"
)

var requiredAppleRustTargets = []string{
	"aarch64-apple-darwin",
	"aarch64-apple-ios",
	"aarch64-apple-ios-sim",
}

// DesktopStatusProbe queries current screen lock and TCC permissions on macOS.
type DesktopStatusProbe func(ctx context.Context) (protocol.DesktopStatus, bool)

// DeviceCountProbe returns connected and paired physical Apple device counts.
type DeviceCountProbe func(ctx context.Context) (connected, paired int)

// SigningSummaryProbe returns code signing identity and isolated build keychain status.
type SigningSummaryProbe func(ctx context.Context) protocol.EnvSigningSummary

// Doctor deeply inspects macOS host metadata, permissions, developer toolchains,
// simulator runtimes, physical devices, and signing setup, emitting structured remediation issues.
type Doctor struct {
	cfg          config.DaemonConfig
	envStore     *jobs.EnvStore
	runner       simulator.CommandRunner
	sim          simulator.SimulatorDriver
	desktopProbe DesktopStatusProbe
	deviceProbe  DeviceCountProbe
	signingProbe SigningSummaryProbe

	// Optional seams for tests and host platform customization.
	DiskFreeFn    func(string) uint64
	LaunchAgentFn func(ctx context.Context) string
}

// NewDoctor constructs a Doctor consuming daemon config, EnvStore, CommandRunner,
// SimulatorDriver, and optional desktop/device/signing probes.
func NewDoctor(
	cfg config.DaemonConfig,
	envStore *jobs.EnvStore,
	runner simulator.CommandRunner,
	sim simulator.SimulatorDriver,
	desktopProbe DesktopStatusProbe,
	deviceProbe DeviceCountProbe,
	signingProbe SigningSummaryProbe,
) *Doctor {
	if runner == nil {
		r := &simulator.OSCommandRunner{}
		if envStore != nil {
			r.EnvProvider = envStore.Snapshot
		}
		runner = r
	}
	return &Doctor{
		cfg:          cfg,
		envStore:     envStore,
		runner:       runner,
		sim:          sim,
		desktopProbe: desktopProbe,
		deviceProbe:  deviceProbe,
		signingProbe: signingProbe,
	}
}

// Inspect probes the Mac environment and returns a structured EnvDoctorResponse with remediation issues.
func (d *Doctor) Inspect(ctx context.Context) protocol.EnvDoctorResponse {
	resp := protocol.EnvDoctorResponse{
		Toolchains: protocol.EnvDoctorToolchains{
			RustupTargets: []string{},
		},
		Simulators: protocol.EnvSimSummary{
			Runtimes: []string{},
		},
		Issues: []protocol.EnvIssue{},
	}

	d.inspectHost(ctx, &resp)
	d.inspectDesktopAndPermissions(ctx, &resp)
	d.inspectToolchains(ctx, &resp)
	d.inspectSimulators(ctx, &resp)
	d.inspectDevicesAndSigning(ctx, &resp)

	return resp
}

func (d *Doctor) inspectHost(ctx context.Context, resp *protocol.EnvDoctorResponse) {
	hostname, _ := os.Hostname()
	diskTarget := strings.TrimSpace(d.cfg.WorkspaceRoot)
	if diskTarget == "" {
		diskTarget = strings.TrimSpace(d.cfg.StateDir)
	}
	if diskTarget == "" {
		diskTarget = "."
	}
	var diskFree uint64
	if d.DiskFreeFn != nil {
		diskFree = d.DiskFreeFn(diskTarget)
	} else {
		diskFree = diskFreeBytes(diskTarget)
	}

	resp.Host = protocol.EnvDoctorHost{
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		Hostname:      hostname,
		DiskFreeBytes: diskFree,
		Sleep: protocol.SleepStatus{
			KeepAwakeActive: d.cfg.KeepAwake,
		},
	}

	if diskFree > 0 && diskFree < minRecommendedDiskBytes {
		resp.Issues = append(resp.Issues, protocol.EnvIssue{
			Severity:        "warning",
			Component:       "disk",
			Message:         fmt.Sprintf("Low free disk space (%.2f GiB available); Xcode downloads and builds may fail", float64(diskFree)/(1<<30)),
			AutoInstallable: false,
		})
	}

	if out, _, err := d.runProbe(ctx, "sw_vers"); err == nil {
		parseSwVers(string(out), &resp.Host)
	}
	if out, _, err := d.runProbe(ctx, "pmset", "-g"); err == nil {
		resp.Host.Sleep.PmsetSummary = summarizePmset(string(out))
	}

	if d.LaunchAgentFn != nil {
		resp.Host.LaunchAgent = d.LaunchAgentFn(ctx)
	} else if runtime.GOOS == "darwin" {
		resp.Host.LaunchAgent = d.probeLaunchAgent(ctx)
	}
}

func (d *Doctor) probeLaunchAgent(ctx context.Context) string {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return ""
	}
	plistPath := filepath.Join(home, "Library", "LaunchAgents", launchAgentLabel+".plist")
	_, statErr := os.Stat(plistPath)
	installed := statErr == nil

	serviceTarget := fmt.Sprintf("gui/%d/%s", os.Getuid(), launchAgentLabel)
	if _, _, err := d.runProbe(ctx, "launchctl", "print", serviceTarget); err == nil {
		return "loaded"
	}
	if installed {
		return "installed_not_loaded"
	}
	return "not_installed"
}

func (d *Doctor) inspectDesktopAndPermissions(ctx context.Context, resp *protocol.EnvDoctorResponse) {
	if d.desktopProbe == nil {
		return
	}
	ds, ok := d.desktopProbe(ctx)
	if !ok {
		return
	}
	resp.Host.ScreenLocked = ds.ScreenLocked
	resp.Permissions = protocol.EnvPermissions{
		AccessibilityGranted:   ds.AccessibilityGranted,
		ScreenRecordingGranted: ds.ScreenRecordingGranted,
		Checked:                true,
		ResponsibleBinary:      ds.ResponsibleBinary,
	}

	responsible := strings.TrimSpace(ds.ResponsibleBinary)
	if responsible == "" {
		responsible = defaultResponsibleBin
	}

	if ds.ScreenLocked {
		resp.Issues = append(resp.Issues, protocol.EnvIssue{
			Severity:        "info",
			Component:       "screen_locked",
			Message:         "Mac screen is locked; headless builds, simulator automation, and devicectl still work, while mac_desktop_* requires unlocking the screen",
			AutoInstallable: false,
		})
	}
	if !ds.AccessibilityGranted {
		resp.Issues = append(resp.Issues, protocol.EnvIssue{
			Severity:        "warning",
			Component:       "accessibility",
			Message:         fmt.Sprintf("macOS Accessibility permission is not granted to %s (enable in System Settings -> Privacy & Security -> Accessibility for desktop UI control)", responsible),
			AutoInstallable: false,
			ManualCommand:   "open 'x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility'",
		})
	}
	if !ds.ScreenRecordingGranted {
		resp.Issues = append(resp.Issues, protocol.EnvIssue{
			Severity:        "warning",
			Component:       "screen_recording",
			Message:         fmt.Sprintf("macOS Screen Recording permission is not granted to %s (enable in System Settings -> Privacy & Security -> Screen Recording for desktop screenshots/recording)", responsible),
			AutoInstallable: false,
			ManualCommand:   "open 'x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture'",
		})
	}
}

type versionProbeSpec struct {
	bin      string
	args     []string
	assign   func(tc *protocol.EnvDoctorToolchains, val string)
	onAbsent *protocol.EnvIssue
}

func (d *Doctor) inspectToolchains(ctx context.Context, resp *protocol.EnvDoctorResponse) {
	tc := &resp.Toolchains

	simpleProbes := []versionProbeSpec{
		{
			bin:    "brew",
			args:   []string{"--version"},
			assign: func(t *protocol.EnvDoctorToolchains, v string) { t.Homebrew = v },
			onAbsent: &protocol.EnvIssue{
				Severity:        "warning",
				Component:       "homebrew",
				Message:         "Homebrew is not installed; autonomous brew package installation will be unavailable",
				AutoInstallable: false,
				ManualCommand:   `/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"`,
			},
		},
		{
			bin:    "swift",
			args:   []string{"--version"},
			assign: func(t *protocol.EnvDoctorToolchains, v string) { t.Swift = v },
		},
		{
			bin:    "axe",
			args:   []string{"--version"},
			assign: func(t *protocol.EnvDoctorToolchains, v string) { t.Axe = v },
			onAbsent: &protocol.EnvIssue{
				Severity:        "warning",
				Component:       "axe",
				Message:         "AXe CLI ('axe') is not installed; interactive iOS Simulator UI automation (mac_sim_ui) requires it",
				AutoInstallable: true,
				InstallSpec: &protocol.EnvInstallRequest{
					Manager:  "brew",
					Action:   "install",
					Packages: []string{"cameroncooke/axe/axe"},
				},
			},
		},
		{
			bin:    "pymobiledevice3",
			args:   []string{"version"},
			assign: func(t *protocol.EnvDoctorToolchains, v string) { t.Pymobiledevice3 = v },
			onAbsent: &protocol.EnvIssue{
				Severity:        "warning",
				Component:       "pymobiledevice3",
				Message:         "pymobiledevice3 is not installed; physical iPhone/iPad screenshots require it",
				AutoInstallable: true,
				InstallSpec: &protocol.EnvInstallRequest{
					Manager:  "pipx",
					Action:   "install",
					Packages: []string{"pymobiledevice3"},
				},
			},
		},
		{
			bin:    "ffmpeg",
			args:   []string{"-version"},
			assign: func(t *protocol.EnvDoctorToolchains, v string) { t.FFmpeg = v },
			onAbsent: &protocol.EnvIssue{
				Severity:        "warning",
				Component:       "ffmpeg",
				Message:         "ffmpeg is not installed; video keyframe extraction (frames / record_frames) requires it",
				AutoInstallable: true,
				InstallSpec: &protocol.EnvInstallRequest{
					Manager:  "brew",
					Action:   "install",
					Packages: []string{"ffmpeg"},
				},
			},
		},
		{
			bin:    "cliclick",
			args:   []string{"-V"},
			assign: func(t *protocol.EnvDoctorToolchains, v string) { t.Cliclick = v },
			onAbsent: &protocol.EnvIssue{
				Severity:        "info",
				Component:       "cliclick",
				Message:         "cliclick is not installed (optional fallback mouse CLI)",
				AutoInstallable: true,
				InstallSpec: &protocol.EnvInstallRequest{
					Manager:  "brew",
					Action:   "install",
					Packages: []string{"cliclick"},
				},
			},
		},
		{
			bin:    "cargo",
			args:   []string{"--version"},
			assign: func(t *protocol.EnvDoctorToolchains, v string) { t.Cargo = v },
		},
		{
			bin:    "rustup",
			args:   []string{"--version"},
			assign: func(t *protocol.EnvDoctorToolchains, v string) { t.Rustup = v },
		},
		{
			bin:    "node",
			args:   []string{"--version"},
			assign: func(t *protocol.EnvDoctorToolchains, v string) { t.Node = v },
		},
		{
			bin:    "pnpm",
			args:   []string{"--version"},
			assign: func(t *protocol.EnvDoctorToolchains, v string) { t.Pnpm = v },
		},
		{
			bin:    "pod",
			args:   []string{"--version"},
			assign: func(t *protocol.EnvDoctorToolchains, v string) { t.Pod = v },
		},
	}

	for _, sp := range simpleProbes {
		out, _, err := d.runProbe(ctx, sp.bin, sp.args...)
		if err == nil {
			ver := firstNonEmptyLine(string(out))
			if ver == "" {
				ver = "installed"
			}
			sp.assign(tc, ver)
			continue
		}
		if sp.onAbsent != nil {
			resp.Issues = append(resp.Issues, cloneEnvIssue(*sp.onAbsent))
		}
	}

	d.inspectXcodeAndCLT(ctx, resp)
	d.inspectRustupTargets(ctx, resp)
}

func (d *Doctor) inspectXcodeAndCLT(ctx context.Context, resp *protocol.EnvDoctorResponse) {
	tc := &resp.Toolchains

	xcodeOut, xcodeStderr, xcodeErr := d.runProbe(ctx, "xcodebuild", "-version")
	if xcodeErr == nil {
		tc.Xcode = joinNonEmptyLines(string(xcodeOut), ", ")
		licOut, licStderr, licErr := d.runProbe(ctx, "xcodebuild", "-checkFirstLaunchStatus")
		if licErr == nil {
			tc.XcodeLicenseAccepted = true
		} else if !isNotFoundError(licErr) || containsLicenseKeyword(string(licOut)+"\n"+string(licStderr)) {
			tc.XcodeLicenseAccepted = false
			resp.Issues = append(resp.Issues, protocol.EnvIssue{
				Severity:        "error",
				Component:       "xcode_license",
				Message:         "Xcode license agreement has not been accepted or first-launch setup is incomplete",
				AutoInstallable: false,
				ManualCommand:   "sudo xcodebuild -license accept",
			})
		}
	} else if containsLicenseKeyword(string(xcodeOut) + "\n" + string(xcodeStderr) + "\n" + xcodeErr.Error()) {
		tc.XcodeLicenseAccepted = false
		resp.Issues = append(resp.Issues, protocol.EnvIssue{
			Severity:        "error",
			Component:       "xcode_license",
			Message:         "Xcode license agreement has not been accepted",
			AutoInstallable: false,
			ManualCommand:   "sudo xcodebuild -license accept",
		})
	} else {
		resp.Issues = append(resp.Issues, protocol.EnvIssue{
			Severity:        "warning",
			Component:       "xcode",
			Message:         "Xcode is not installed or active developer directory is not configured",
			AutoInstallable: false,
			ManualCommand:   "xcode-select --install",
		})
	}

	if cltOut, _, err := d.runProbe(ctx, "xcode-select", "-p"); err == nil && strings.TrimSpace(string(cltOut)) != "" {
		tc.CLTInstalled = true
	} else {
		resp.Issues = append(resp.Issues, protocol.EnvIssue{
			Severity:        "warning",
			Component:       "clt",
			Message:         "Xcode Command Line Tools are not configured",
			AutoInstallable: false,
			ManualCommand:   "xcode-select --install",
		})
	}

	if _, _, err := d.runProbe(ctx, "xcrun", "simctl", "help"); err == nil {
		tc.Simctl = true
	} else if tc.Xcode != "" {
		resp.Issues = append(resp.Issues, protocol.EnvIssue{
			Severity:        "warning",
			Component:       "simctl",
			Message:         "xcrun simctl is unavailable; check active Xcode developer directory",
			AutoInstallable: false,
			ManualCommand:   "xcode-select --switch /Applications/Xcode.app/Contents/Developer",
		})
	}

	if _, _, err := d.runProbe(ctx, "xcrun", "devicectl", "--version"); err == nil {
		tc.Devicectl = true
	}
}

func (d *Doctor) inspectRustupTargets(ctx context.Context, resp *protocol.EnvDoctorResponse) {
	tc := &resp.Toolchains
	if tc.Rustup == "" {
		return
	}

	out, _, err := d.runProbe(ctx, "rustup", "target", "list", "--installed")
	if err == nil {
		installed := parseRustupInstalledTargets(string(out))
		if len(installed) > 0 {
			tc.RustupTargets = installed
		}
	}

	installedSet := make(map[string]struct{}, len(tc.RustupTargets))
	for _, target := range tc.RustupTargets {
		installedSet[target] = struct{}{}
	}

	var missing []string
	for _, reqTarget := range requiredAppleRustTargets {
		if _, ok := installedSet[reqTarget]; !ok {
			missing = append(missing, reqTarget)
		}
	}
	if len(missing) > 0 {
		resp.Issues = append(resp.Issues, protocol.EnvIssue{
			Severity:        "warning",
			Component:       "rustup",
			Message:         fmt.Sprintf("Missing Rust Apple target(s): %s", strings.Join(missing, ", ")),
			AutoInstallable: true,
			InstallSpec: &protocol.EnvInstallRequest{
				Manager:  "rustup",
				Action:   "target_add",
				Packages: missing,
			},
		})
	}
}

func (d *Doctor) inspectSimulators(ctx context.Context, resp *protocol.EnvDoctorResponse) {
	runtimeSet := make(map[string]struct{})

	if d.sim != nil {
		probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
		devs, err := d.sim.List(probeCtx)
		cancel()
		if err == nil {
			for _, dev := range devs {
				if dev.IsAvailable {
					resp.Simulators.AvailableCount++
				}
				if strings.EqualFold(dev.State, "Booted") {
					resp.Simulators.BootedCount++
				}
				if rt := strings.TrimSpace(dev.Runtime); rt != "" {
					runtimeSet[rt] = struct{}{}
				}
			}
		}
	} else {
		if out, _, err := d.runProbe(ctx, "xcrun", "simctl", "list", "devices", "available", "-j"); err == nil {
			avail, booted := parseSimctlDevicesCount(out)
			resp.Simulators.AvailableCount = avail
			resp.Simulators.BootedCount = booted
		}
	}

	if out, _, err := d.runProbe(ctx, "xcrun", "simctl", "list", "runtimes", "-j"); err == nil {
		for _, rt := range parseSimctlAvailableRuntimes(out) {
			runtimeSet[rt] = struct{}{}
		}
	}

	if len(runtimeSet) > 0 {
		runtimes := make([]string, 0, len(runtimeSet))
		for rt := range runtimeSet {
			runtimes = append(runtimes, rt)
		}
		sort.Strings(runtimes)
		resp.Simulators.Runtimes = runtimes
	}

	if len(resp.Simulators.Runtimes) == 0 && (resp.Toolchains.Xcode != "" || resp.Toolchains.Simctl) {
		resp.Issues = append(resp.Issues, protocol.EnvIssue{
			Severity:        "warning",
			Component:       "simulators",
			Message:         "No iOS Simulator runtimes found; download the iOS platform runtime",
			AutoInstallable: true,
			InstallSpec: &protocol.EnvInstallRequest{
				Manager:  "xcode",
				Action:   "download_platform",
				Packages: []string{"iOS"},
			},
		})
	} else if len(resp.Simulators.Runtimes) > 0 && resp.Simulators.AvailableCount == 0 && resp.Toolchains.Simctl {
		resp.Issues = append(resp.Issues, protocol.EnvIssue{
			Severity:        "info",
			Component:       "simulators",
			Message:         "Simulator runtimes are installed, but no available simulator device was found",
			AutoInstallable: true,
			InstallSpec: &protocol.EnvInstallRequest{
				Manager:  "simctl",
				Action:   "create",
				Packages: []string{"iPhone 16", "com.apple.CoreSimulator.SimDeviceType.iPhone-16"},
			},
		})
	}
}

func (d *Doctor) inspectDevicesAndSigning(ctx context.Context, resp *protocol.EnvDoctorResponse) {
	if d.deviceProbe != nil {
		connected, paired := d.deviceProbe(ctx)
		resp.Devices = protocol.EnvDeviceSummary{
			ConnectedCount: connected,
			PairedCount:    paired,
		}
	}
	if d.signingProbe != nil {
		summary := d.signingProbe(ctx)
		resp.Signing = summary
		switch {
		case !summary.BuildKeychainExists:
			resp.Issues = append(resp.Issues, protocol.EnvIssue{
				Severity:        "info",
				Component:       "signing",
				Message:         "Isolated build keychain does not exist yet; create it with mac_signing(action=\"create_keychain\") and import a certificate if building for physical iPhone/iPad devices",
				AutoInstallable: false,
				ManualCommand:   "mac-agentd signing import-cert --p12 <path.p12> --profile <path.mobileprovision>",
			})
		case !summary.BuildKeychainUnlocked:
			resp.Issues = append(resp.Issues, protocol.EnvIssue{
				Severity:        "warning",
				Component:       "signing",
				Message:         "Isolated build keychain is locked; call mac_signing(action=\"unlock_keychain\") before physical device signing",
				AutoInstallable: false,
			})
		case summary.BuildKeychainIdentitiesCount == 0:
			resp.Issues = append(resp.Issues, protocol.EnvIssue{
				Severity:        "warning",
				Component:       "signing",
				Message:         "Isolated build keychain has no code-signing identities yet (needed only for physical iPhone/iPad builds)",
				AutoInstallable: false,
				ManualCommand:   "mac-agentd signing import-cert --p12 <path.p12> --profile <path.mobileprovision>",
			})
		}
	}
}

func (d *Doctor) runProbe(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	if d.runner == nil {
		return nil, nil, exec.ErrNotFound
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	return d.runner.Run(probeCtx, name, args...)
}

func parseSwVers(raw string, host *protocol.EnvDoctorHost) {
	for _, line := range splitLines(raw) {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		switch key {
		case "ProductName":
			host.ProductName = val
		case "ProductVersion":
			host.ProductVersion = val
		case "BuildVersion":
			host.BuildVersion = val
		}
	}
}

func summarizePmset(raw string) string {
	interesting := map[string]bool{
		"sleep":         true,
		"displaysleep":  true,
		"disksleep":     true,
		"hibernatemode": true,
		"powernap":      true,
		"womp":          true,
	}
	var pairs []string
	for _, line := range splitLines(raw) {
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

func parseRustupInstalledTargets(raw string) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, line := range splitLines(raw) {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		target := fields[0]
		if _, ok := seen[target]; !ok {
			seen[target] = struct{}{}
			out = append(out, target)
		}
	}
	return out
}

func parseSimctlDevicesCount(raw []byte) (available, booted int) {
	var parsed struct {
		Devices map[string][]struct {
			State       string `json:"state"`
			IsAvailable bool   `json:"isAvailable"`
		} `json:"devices"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return 0, 0
	}
	for _, recs := range parsed.Devices {
		for _, rec := range recs {
			if rec.IsAvailable {
				available++
			}
			if strings.EqualFold(rec.State, "Booted") {
				booted++
			}
		}
	}
	return available, booted
}

func parseSimctlAvailableRuntimes(raw []byte) []string {
	var parsed struct {
		Runtimes []struct {
			Identifier  string `json:"identifier"`
			Name        string `json:"name"`
			IsAvailable bool   `json:"isAvailable"`
		} `json:"runtimes"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil
	}
	var runtimes []string
	for _, rt := range parsed.Runtimes {
		if !rt.IsAvailable {
			continue
		}
		name := strings.TrimSpace(rt.Name)
		if name == "" {
			name = strings.TrimSpace(rt.Identifier)
		}
		if name != "" {
			runtimes = append(runtimes, name)
		}
	}
	return runtimes
}

func cloneEnvIssue(iss protocol.EnvIssue) protocol.EnvIssue {
	if iss.InstallSpec != nil {
		specCopy := *iss.InstallSpec
		if len(iss.InstallSpec.Packages) > 0 {
			specCopy.Packages = append([]string(nil), iss.InstallSpec.Packages...)
		}
		iss.InstallSpec = &specCopy
	}
	return iss
}

func containsLicenseKeyword(s string) bool {
	return strings.Contains(strings.ToLower(s), "license")
}

func isNotFoundError(err error) bool {
	return errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist)
}

func splitLines(s string) []string {
	return strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
}

func firstNonEmptyLine(s string) string {
	for _, line := range splitLines(s) {
		line = strings.TrimSpace(line)
		if line != "" {
			return line
		}
	}
	return ""
}

func joinNonEmptyLines(s, sep string) string {
	var parts []string
	for _, line := range splitLines(s) {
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
