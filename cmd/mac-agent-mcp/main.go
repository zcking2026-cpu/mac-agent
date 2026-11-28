package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/mac-agent/mac-agent/internal/client"
	"github.com/mac-agent/mac-agent/internal/config"
	"github.com/mac-agent/mac-agent/internal/mcp"
)

// Version identifies the mac-agent-mcp build version.
const Version = "0.3.0"

var (
	newClientFn             = client.New
	upgradePollInitialDelay = 500 * time.Millisecond
	upgradePollInterval     = 400 * time.Millisecond
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		if err := cmdServe(nil, stdin, stdout, stderr); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return 0
	}

	sub := args[0]
	rest := args[1:]
	switch sub {
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	case "serve":
		if err := cmdServe(rest, stdin, stdout, stderr); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return 0
	case "check":
		if err := cmdCheck(rest, stdout, stderr); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return 0
	case "print-config":
		if err := cmdPrintConfig(rest, stdout, stderr); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return 0
	case "upgrade-mac":
		if err := cmdUpgradeMac(rest, stdout, stderr); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return 0
	default:
		if strings.HasPrefix(sub, "-") {
			if err := cmdServe(args, stdin, stdout, stderr); err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return 1
			}
			return 0
		}
		fmt.Fprintf(stderr, "unknown subcommand %q\n\n", sub)
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "mac-agent-mcp - Windows Stdio MCP bridge for mac-agentd")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  mac-agent-mcp [serve]        [--config path/to/client.json] [--no-auth]")
	fmt.Fprintln(w, "  mac-agent-mcp check          [--config path/to/client.json] [--no-auth]")
	fmt.Fprintln(w, "  mac-agent-mcp print-config   --client antigravity|claude|cursor|codex|generic [--bin path]")
	fmt.Fprintln(w, "  mac-agent-mcp upgrade-mac    [--config path/to/client.json] [--no-auth] [--bin path] [--force] [--sign-identity name] [--wait-sec 25]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Subcommands:")
	fmt.Fprintln(w, "  serve         Run the Stdio JSON-RPC 2.0 MCP server (default; logs to stderr)")
	fmt.Fprintln(w, "  check         Verify Mac connectivity, auth, TLS fingerprint pin, and toolchains")
	fmt.Fprintln(w, "  print-config  Print ready-to-paste MCP client configuration JSON or TOML")
	fmt.Fprintln(w, "  upgrade-mac   Upload and hot-restart a new mac-agentd binary on the remote Mac")
}

func loadAndValidateClientConfig(args []string, subcmd string, stderr io.Writer) (config.ClientConfig, error) {
	fs := flag.NewFlagSet(subcmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "path to client.json (defaults to MAC_AGENT_CONFIG or ~/.config/mac-agent/client.json)")
	noAuth := fs.Bool("no-auth", false, "connect without a Bearer token (requires daemon allow_no_auth=true)")
	if err := fs.Parse(args); err != nil {
		return config.ClientConfig{}, err
	}
	return validateClientConfig(*cfgPath, *noAuth)
}

func validateClientConfig(cfgPath string, noAuth bool) (config.ClientConfig, error) {
	cfg, err := config.LoadClientConfig(cfgPath)
	if err != nil {
		return config.ClientConfig{}, err
	}
	if noAuth {
		cfg.NoAuth = true
	}
	if strings.TrimSpace(cfg.URL) == "" {
		return config.ClientConfig{}, errors.New("client url is empty (set url in client.json or MAC_AGENT_URL)")
	}
	if !cfg.NoAuth && strings.TrimSpace(cfg.Token) == "" {
		return config.ClientConfig{}, errors.New("client token is empty (set token in client.json / MAC_AGENT_TOKEN, or set no_auth=true / MAC_AGENT_NO_AUTH=1 / --no-auth)")
	}
	return cfg, nil
}

func cmdServe(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	cfg, err := loadAndValidateClientConfig(args, "serve", stderr)
	if err != nil {
		return err
	}

	cli := newClientFn(cfg)
	defer func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if released := cli.ReleaseTrackedLeases(cleanCtx); released > 0 {
			fmt.Fprintf(stderr, "[mac-agent-mcp] released %d tracked hardware lease(s)\n", released)
		}
	}()

	srv := mcp.NewServer("mac-agent", Version, stderr)
	mcp.RegisterMacAgentTools(srv, cli)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if cfg.NoAuth {
		fmt.Fprintln(stderr, "[mac-agent-mcp] WARNING: authentication disabled (no_auth=true); only use on a trusted LAN or loopback tunnel")
	}
	fmt.Fprintf(stderr, "[mac-agent-mcp] serving Stdio MCP v%s targeting %s\n", Version, cfg.URL)
	err = srv.Serve(ctx, stdin, stdout)
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

func cmdCheck(args []string, stdout, stderr io.Writer) error {
	cfg, err := loadAndValidateClientConfig(args, "check", stderr)
	if err != nil {
		return err
	}

	cli := newClientFn(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	health, err := cli.Health(ctx)
	if err != nil {
		return fmt.Errorf("connect/auth check failed for %s: %w", cfg.URL, err)
	}
	if !health.OK {
		return fmt.Errorf("mac-agentd at %s reported ok=false", cfg.URL)
	}

	info, err := cli.Info(ctx)
	if err != nil {
		return fmt.Errorf("query /v1/info from %s: %w", cfg.URL, err)
	}

	tlsStatus := "disabled (HTTP)"
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(cfg.URL)), "https://") {
		if strings.TrimSpace(cfg.TLSFingerprint) != "" {
			tlsStatus = fmt.Sprintf("pinned (%s, verified)", cfg.TLSFingerprint)
		} else {
			tlsStatus = "HTTPS without tls_fingerprint pin (system CA)"
		}
	}

	fmt.Fprintf(stdout, "mac-agent-mcp check (v%s)\n", Version)
	fmt.Fprintf(stdout, "  URL:            %s\n", cfg.URL)
	fmt.Fprintf(stdout, "  TLS Pin:        %s\n", tlsStatus)
	if cfg.NoAuth {
		fmt.Fprintf(stdout, "  Auth & Health:  OK (auth disabled via no_auth=true; mac-agentd v%s)\n", valueOrNA(health.Version))
	} else {
		fmt.Fprintf(stdout, "  Auth & Health:  OK (mac-agentd v%s)\n", valueOrNA(health.Version))
	}
	fmt.Fprintf(stdout, "  Mac Host:       %s (%s/%s)\n", valueOrNA(info.Hostname), info.OS, info.Arch)
	fmt.Fprintf(stdout, "  Workspace Root: %s\n", valueOrNA(info.WorkspaceRoot))
	fmt.Fprintf(stdout, "  Disk Free:      %.2f GiB\n", float64(info.DiskFreeBytes)/(1024*1024*1024))
	fmt.Fprintf(stdout, "  Keep-Awake:     %v (pmset: %s)\n", info.Sleep.KeepAwakeActive, valueOrNA(info.Sleep.PmsetSummary))
	if info.Concurrency != nil {
		fmt.Fprintf(stdout, "  Concurrency:    %d/%d, queued=%d\n",
			info.Concurrency.RunningSlots, info.Concurrency.MaxConcurrentJobs, info.Concurrency.QueuedCount)
	}
	fmt.Fprintf(stdout, "  Active Jobs:    %d\n", len(info.ActiveJobs))
	if len(info.ActiveLeases) > 0 {
		fmt.Fprintf(stdout, "  Active Leases:  %d\n", len(info.ActiveLeases))
	}
	if len(cfg.AllowedOutputDirs) > 0 {
		fmt.Fprintf(stdout, "  Allowed Output: %s\n", strings.Join(cfg.AllowedOutputDirs, ", "))
	}
	fmt.Fprintln(stdout, "  Toolchains:")
	fmt.Fprintf(stdout, "    xcodebuild:   %s\n", valueOrMissing(info.Toolchains.Xcode))
	fmt.Fprintf(stdout, "    xcrun simctl: %v\n", info.Toolchains.Simctl)
	fmt.Fprintf(stdout, "    swift:        %s\n", valueOrMissing(info.Toolchains.Swift))
	fmt.Fprintf(stdout, "    cargo:        %s\n", valueOrMissing(info.Toolchains.Cargo))
	fmt.Fprintf(stdout, "    node:         %s\n", valueOrMissing(info.Toolchains.Node))
	fmt.Fprintf(stdout, "    pnpm:         %s\n", valueOrMissing(info.Toolchains.Pnpm))
	fmt.Fprintf(stdout, "    pod:          %s\n", valueOrMissing(info.Toolchains.Pod))
	return nil
}

func cmdUpgradeMac(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("upgrade-mac", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "path to client.json (defaults to MAC_AGENT_CONFIG or ~/.config/mac-agent/client.json)")
	noAuth := fs.Bool("no-auth", false, "connect without a Bearer token (requires daemon allow_no_auth=true)")
	binFlag := fs.String("bin", "", "path to mac-agentd-darwin-<arch> binary (auto-located in dist/ when omitted)")
	forceFlag := fs.Bool("force", false, "interrupt active jobs/recordings/leases on Mac if busy")
	signIdentityFlag := fs.String("sign-identity", "", "optional Apple codesign identity to apply on Mac")
	waitSecFlag := fs.Int("wait-sec", 25, "seconds to wait for post-restart health verification (1..60)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
	}

	waitSec := *waitSecFlag
	if waitSec < 1 {
		waitSec = 1
	} else if waitSec > 60 {
		waitSec = 60
	}

	cfg, err := validateClientConfig(*cfgPath, *noAuth)
	if err != nil {
		return err
	}
	cli := newClientFn(cfg)

	infoCtx, infoCancel := context.WithTimeout(context.Background(), 15*time.Second)
	info, err := cli.Info(infoCtx)
	infoCancel()
	if err != nil {
		return fmt.Errorf("query Mac info before upgrade: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(info.OS), "darwin") {
		return fmt.Errorf("remote daemon OS is %q (expected darwin)", info.OS)
	}
	arch := strings.ToLower(strings.TrimSpace(info.Arch))
	if arch != "arm64" && arch != "amd64" {
		return fmt.Errorf("unsupported remote Mac architecture %q (expected arm64 or amd64)", info.Arch)
	}

	binPath, err := resolveMacUpgradeBinary(*binFlag, arch)
	if err != nil {
		return err
	}

	f, err := os.Open(binPath)
	if err != nil {
		return fmt.Errorf("open upgrade binary %q: %w", binPath, err)
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat upgrade binary %q: %w", binPath, err)
	}
	if st.IsDir() {
		return fmt.Errorf("upgrade binary path %q is a directory", binPath)
	}

	hasher := sha256.New()
	if _, err := io.Copy(hasher, f); err != nil {
		return fmt.Errorf("hash upgrade binary %q: %w", binPath, err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("rewind upgrade binary %q: %w", binPath, err)
	}
	shaHex := hex.EncodeToString(hasher.Sum(nil))

	upCtx, upCancel := context.WithTimeout(context.Background(), 2*time.Minute)
	resp, err := cli.UpgradeDaemon(upCtx, f, shaHex, *forceFlag, *signIdentityFlag)
	upCancel()
	if err != nil {
		var httpErr *client.HTTPError
		if errors.As(err, &httpErr) && httpErr.APIError.Code == "daemon_busy" {
			return fmt.Errorf("upgrade blocked by active Mac workloads (%w); re-run with --force to interrupt", err)
		}
		return fmt.Errorf("upload daemon upgrade: %w", err)
	}

	fmt.Fprintf(stdout, "Upgrade committed on Mac (%s/%s):\n", info.OS, arch)
	fmt.Fprintf(stdout, "  Version:         %s -> %s\n", valueOrNA(resp.OldVersion), valueOrNA(resp.NewVersion))
	fmt.Fprintf(stdout, "  Old Instance ID: %s\n", valueOrNA(resp.OldInstanceID))
	fmt.Fprintf(stdout, "  SHA256:          %s\n", resp.SHA256)
	fmt.Fprintf(stdout, "  Binary Path:     %s\n", resp.BinaryPath)

	pollDeadline := time.Now().Add(time.Duration(waitSec) * time.Second)
	pollCtx, pollCancel := context.WithDeadline(context.Background(), pollDeadline)
	defer pollCancel()

	if upgradePollInitialDelay > 0 {
		timer := time.NewTimer(upgradePollInitialDelay)
		select {
		case <-timer.C:
		case <-pollCtx.Done():
			timer.Stop()
			return fmt.Errorf("timed out after %ds waiting for mac-agentd restart (old_instance_id=%q)", waitSec, resp.OldInstanceID)
		}
	}

	interval := upgradePollInterval
	if interval <= 0 {
		interval = 50 * time.Millisecond
	}

	var lastErr error
	var lastInstanceID string
	for {
		reqCtx, reqCancel := context.WithTimeout(pollCtx, 3*time.Second)
		health, hErr := cli.Health(reqCtx)
		reqCancel()
		if hErr == nil {
			lastErr = nil
			lastInstanceID = health.InstanceID
			if health.OK &&
				strings.TrimSpace(health.InstanceID) != "" &&
				health.InstanceID != resp.OldInstanceID &&
				(resp.NewVersion == "" || health.Version == resp.NewVersion) {
				fmt.Fprintf(stdout, "  New Instance ID: %s\n", health.InstanceID)
				fmt.Fprintf(stdout, "Upgrade verified: mac-agentd v%s is healthy (%s).\n", health.Version, health.InstanceID)
				return nil
			}
		} else {
			lastErr = hErr
		}

		timer := time.NewTimer(interval)
		select {
		case <-timer.C:
		case <-pollCtx.Done():
			timer.Stop()
			return fmt.Errorf(
				"timed out after %ds waiting for mac-agentd restart (last_err=%v, last_instance_id=%q, old_instance_id=%q)",
				waitSec, lastErr, lastInstanceID, resp.OldInstanceID,
			)
		}
	}
}

func resolveMacUpgradeBinary(explicit, arch string) (string, error) {
	trimmed := strings.TrimSpace(explicit)
	if trimmed != "" {
		info, err := os.Stat(trimmed)
		if err != nil {
			return "", fmt.Errorf("upgrade binary %q: %w", trimmed, err)
		}
		if info.IsDir() {
			return "", fmt.Errorf("upgrade binary %q is a directory", trimmed)
		}
		return trimmed, nil
	}

	targetName := "mac-agentd-darwin-" + arch
	candidates := []string{
		filepath.Join("dist", targetName),
	}

	if exe, err := osExecutableFn(); err == nil && strings.TrimSpace(exe) != "" {
		exeDir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(exeDir, "dist", targetName),
			filepath.Join(exeDir, targetName),
		)
		if resolved, rErr := filepath.EvalSymlinks(exe); rErr == nil && strings.TrimSpace(resolved) != "" {
			resDir := filepath.Dir(resolved)
			if resDir != exeDir {
				candidates = append(candidates,
					filepath.Join(resDir, "dist", targetName),
					filepath.Join(resDir, targetName),
				)
			}
		}
	}

	candidates = append(candidates, filepath.Join("..", "dist", targetName))

	seen := make(map[string]struct{}, len(candidates))
	searched := make([]string, 0, len(candidates))
	for _, cand := range candidates {
		clean := filepath.Clean(cand)
		if _, dup := seen[clean]; dup {
			continue
		}
		seen[clean] = struct{}{}
		searched = append(searched, clean)
		if info, err := os.Stat(clean); err == nil && !info.IsDir() {
			return clean, nil
		}
	}
	return "", fmt.Errorf("could not locate %s (searched: %s); pass --bin <path> or build it first", targetName, strings.Join(searched, ", "))
}

func valueOrNA(s string) string {
	if strings.TrimSpace(s) == "" {
		return "n/a"
	}
	return s
}

func valueOrMissing(s string) string {
	if strings.TrimSpace(s) == "" {
		return "(missing)"
	}
	return s
}
