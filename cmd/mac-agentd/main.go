package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mac-agent/mac-agent/internal/config"
	"github.com/mac-agent/mac-agent/internal/daemon"
	"github.com/mac-agent/mac-agent/internal/desktop"
	"github.com/mac-agent/mac-agent/internal/device"
	"github.com/mac-agent/mac-agent/internal/envmgr"
	"github.com/mac-agent/mac-agent/internal/jobs"
	"github.com/mac-agent/mac-agent/internal/lease"
	"github.com/mac-agent/mac-agent/internal/protocol"
	"github.com/mac-agent/mac-agent/internal/recording"
	"github.com/mac-agent/mac-agent/internal/security"
	"github.com/mac-agent/mac-agent/internal/signing"
	"github.com/mac-agent/mac-agent/internal/simulator"
	"github.com/mac-agent/mac-agent/internal/syncer"
)

var (
	installLaunchAgentFn = daemon.InstallLaunchAgent
	newSigningManagerFn  = func(configDir, stateDir string, runner simulator.CommandRunner, audit *security.AuditLogger) signing.Manager {
		return signing.NewExecManager(configDir, stateDir, runner, audit, nil)
	}
	execOrRollbackFn     = daemon.ExecOrRollback
	restartDrainDelay    = 300 * time.Millisecond
	buildDaemonRuntimeFn = buildDaemonRuntime
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	return runWithIO(args, os.Stdin, stdout, stderr)
}

func runWithIO(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stdout)
		return 0
	}

	sub := args[0]
	rest := args[1:]
	switch sub {
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	case "init":
		if err := cmdInit(rest, stdout, stderr); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return 0
	case "serve":
		if err := cmdServe(rest, stderr); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return 0
	case "install-service":
		if err := cmdInstallService(rest, stdout, stderr); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return 0
	case "uninstall-service":
		if err := cmdUninstallService(rest, stdout, stderr); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return 0
	case "doctor":
		if err := cmdDoctor(rest, stdout, stderr); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return 0
	case "status":
		if err := cmdStatus(rest, stdout, stderr); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return 0
	case "signing":
		if err := cmdSigning(rest, stdin, stdout, stderr); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return 0
	case "version":
		fmt.Fprintf(stdout, "mac-agentd %s (%s/%s)\n", daemon.Version, runtime.GOOS, runtime.GOARCH)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n\n", sub)
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "mac-agentd - Mac build, sync, and iOS Simulator daemon")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  mac-agentd <subcommand> [flags]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Subcommands:")
	fmt.Fprintln(w, "  init               Generate token, config, directories, and optional self-signed TLS cert")
	fmt.Fprintln(w, "  serve              Run the HTTP(S) daemon server")
	fmt.Fprintln(w, "  install-service    Install and load ~/Library/LaunchAgents/com.macagent.daemon.plist")
	fmt.Fprintln(w, "  uninstall-service  Unload and remove the LaunchAgent plist")
	fmt.Fprintln(w, "  doctor             Inspect Mac environment, toolchains, sleep settings, and LaunchAgent")
	fmt.Fprintln(w, "  status             Query local daemon health and active jobs")
	fmt.Fprintln(w, "  signing            Manage isolated build keychain certificates (e.g. signing import-cert)")
	fmt.Fprintln(w, "  version            Print daemon version and platform")
}

func cmdInit(args []string, stdout, stderr io.Writer) error {
	defaults := config.DefaultDaemonConfig()
	defaultCfgPath, err := config.DefaultDaemonConfigPath()
	if err != nil {
		return err
	}

	fsFlags := flag.NewFlagSet("init", flag.ContinueOnError)
	fsFlags.SetOutput(stderr)
	cfgPath := fsFlags.String("config", defaultCfgPath, "path to daemon.json")
	listenAddr := fsFlags.String("listen", defaults.ListenAddr, "listen address (host:port)")
	wsRoot := fsFlags.String("workspace-root", defaults.WorkspaceRoot, "workspace root directory")
	stateDir := fsFlags.String("state-dir", defaults.StateDir, "daemon state directory")
	enableTLS := fsFlags.Bool("tls", false, "generate self-signed TLS cert and enable HTTPS")
	extraHosts := fsFlags.String("extra-hosts", "", "comma-separated extra SAN hosts/IPs for TLS certificate")
	noAuth := fsFlags.Bool("no-auth", false, "disable Bearer token authentication (WARNING: trusted LAN or loopback only)")
	codesignIdentity := fsFlags.String("codesign-identity", "", "optional Apple codesign identity preserved across remote upgrades")
	force := fsFlags.Bool("force", false, "overwrite existing daemon.json")
	if err := fsFlags.Parse(args); err != nil {
		return err
	}

	resolvedCfgPath, err := resolveAbsCLIPath(*cfgPath)
	if err != nil {
		return err
	}
	if resolvedCfgPath == "" {
		return errors.New("config path (--config) must not be empty")
	}
	if !*force {
		if _, statErr := os.Stat(resolvedCfgPath); statErr == nil {
			return fmt.Errorf("config already exists at %q (pass --force to overwrite)", resolvedCfgPath)
		}
	}

	resolvedWSRoot, err := resolveAbsCLIPath(*wsRoot)
	if err != nil {
		return err
	}
	if resolvedWSRoot == "" {
		return errors.New("workspace root (--workspace-root) must not be empty")
	}
	resolvedStateDir, err := resolveAbsCLIPath(*stateDir)
	if err != nil {
		return err
	}
	if resolvedStateDir == "" {
		return errors.New("state dir (--state-dir) must not be empty")
	}

	cfg := defaults
	if *noAuth {
		cfg.AllowNoAuth = true
		cfg.Token = ""
	} else {
		token, err := security.GenerateToken()
		if err != nil {
			return err
		}
		cfg.Token = token
	}
	cfg.ListenAddr = strings.TrimSpace(*listenAddr)
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = defaults.ListenAddr
	}
	cfg.WorkspaceRoot = resolvedWSRoot
	cfg.StateDir = resolvedStateDir
	cfg.CodesignIdentity = strings.TrimSpace(*codesignIdentity)
	cfg.TLS.Enabled = *enableTLS
	cfgDir := filepath.Dir(resolvedCfgPath)
	cfg.TLS.CertPath = filepath.Join(cfgDir, "cert.pem")
	cfg.TLS.KeyPath = filepath.Join(cfgDir, "key.pem")
	if strings.TrimSpace(*extraHosts) != "" {
		for _, h := range strings.Split(*extraHosts, ",") {
			if h = strings.TrimSpace(h); h != "" {
				cfg.TLS.ExtraHosts = append(cfg.TLS.ExtraHosts, h)
			}
		}
	}

	for _, dir := range []string{
		cfg.WorkspaceRoot,
		cfg.StateDir,
		filepath.Join(cfg.StateDir, "jobs"),
		filepath.Join(cfg.StateDir, "workspaces"),
		filepath.Join(cfg.StateDir, "logs"),
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create directory %q: %w", dir, err)
		}
	}

	var tlsFingerprint string
	if cfg.TLS.Enabled {
		fp, err := security.EnsureSelfSignedCert(cfg.TLS.CertPath, cfg.TLS.KeyPath, cfg.TLS.ExtraHosts)
		if err != nil {
			return fmt.Errorf("generate TLS certificate: %w", err)
		}
		tlsFingerprint = fp
	}

	if err := config.SaveDaemonConfig(resolvedCfgPath, cfg); err != nil {
		return err
	}

	clientSnippet := config.ClientConfig{
		URL:            buildClientURLHint(cfg.ListenAddr, cfg.TLS.Enabled),
		Token:          cfg.Token,
		NoAuth:         cfg.AllowNoAuth,
		TLSFingerprint: tlsFingerprint,
	}
	snippetBytes, err := json.MarshalIndent(clientSnippet, "", "  ")
	if err != nil {
		return err
	}

	authSummary := "Bearer token (enabled)"
	if cfg.AllowNoAuth {
		authSummary = "DISABLED (--no-auth; trusted LAN/loopback only)"
	}

	fmt.Fprintf(stdout, "Initialized mac-agentd configuration: %s\n", resolvedCfgPath)
	fmt.Fprintf(stdout, "  Listen:         %s\n", cfg.ListenAddr)
	fmt.Fprintf(stdout, "  Workspace Root: %s\n", cfg.WorkspaceRoot)
	fmt.Fprintf(stdout, "  State Dir:      %s\n", cfg.StateDir)
	fmt.Fprintf(stdout, "  Auth:           %s\n", authSummary)
	fmt.Fprintf(stdout, "  TLS Enabled:    %v\n", cfg.TLS.Enabled)
	if cfg.CodesignIdentity != "" {
		fmt.Fprintf(stdout, "  Codesign ID:    %s\n", cfg.CodesignIdentity)
	}
	if tlsFingerprint != "" {
		fmt.Fprintf(stdout, "  TLS Fingerprint: %s\n", tlsFingerprint)
	}
	if addrs := daemon.LocalLANAddresses(); len(addrs) > 0 {
		fmt.Fprintf(stdout, "  Detected LAN IPs: %s\n", strings.Join(addrs, ", "))
	}
	if cfg.AllowNoAuth {
		fmt.Fprintln(stdout)
		fmt.Fprintln(stdout, "WARNING: authentication is disabled (allow_no_auth=true). Only expose mac-agentd on a trusted LAN or 127.0.0.1 SSH tunnel.")
	}
	fmt.Fprintln(stdout)
	fmt.Fprintf(stdout, "Windows client.json snippet (%s):\n", `%USERPROFILE%\.config\mac-agent\client.json`)
	fmt.Fprintln(stdout, string(snippetBytes))
	return nil
}

func cmdServe(args []string, stderr io.Writer) error {
	fsFlags := flag.NewFlagSet("serve", flag.ContinueOnError)
	fsFlags.SetOutput(stderr)
	cfgPath := fsFlags.String("config", "", "path to daemon.json")
	noAuth := fsFlags.Bool("no-auth", false, "disable Bearer token authentication (overrides daemon.json)")
	if err := fsFlags.Parse(args); err != nil {
		return err
	}

	cfg, err := config.LoadDaemonConfig(*cfgPath)
	if err != nil {
		return err
	}
	if *noAuth {
		cfg.AllowNoAuth = true
	}
	if !cfg.AllowNoAuth && strings.TrimSpace(cfg.Token) == "" {
		return errors.New("daemon token is empty; run `mac-agentd init` first (or pass --no-auth / set allow_no_auth=true)")
	}
	if cfg.AllowNoAuth {
		fmt.Fprintln(stderr, "WARNING: mac-agentd authentication is DISABLED (allow_no_auth=true); only use on a trusted LAN or loopback tunnel")
	}

	for _, dir := range []string{
		cfg.WorkspaceRoot,
		cfg.StateDir,
		filepath.Join(cfg.StateDir, "jobs"),
		filepath.Join(cfg.StateDir, "workspaces"),
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create directory %q: %w", dir, err)
		}
	}

	stopKeepAwake := func() {}
	keepAwakeActive := false
	if cfg.KeepAwake {
		stopKeepAwake, keepAwakeActive = daemon.StartKeepAwakeGuard()
	}
	defer stopKeepAwake()

	restartCh := make(chan daemon.UpgradeRestartRequest, 1)
	rt := buildDaemonRuntimeFn(cfg, *cfgPath, keepAwakeActive, restartCh)

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           rt.handler,
		ReadHeaderTimeout: 30 * time.Second,
	}

	if cfg.TLS.Enabled {
		fp, err := security.EnsureSelfSignedCert(cfg.TLS.CertPath, cfg.TLS.KeyPath, cfg.TLS.ExtraHosts)
		if err != nil {
			return fmt.Errorf("ensure TLS cert: %w", err)
		}
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		fmt.Fprintf(stderr, "mac-agentd %s listening on https://%s (TLS fingerprint=%s, auth_enabled=%v, keep_awake=%v)\n",
			daemon.Version, cfg.ListenAddr, fp, !cfg.AllowNoAuth, keepAwakeActive)
	} else {
		fmt.Fprintf(stderr, "mac-agentd %s listening on http://%s (auth_enabled=%v, keep_awake=%v)\n",
			daemon.Version, cfg.ListenAddr, !cfg.AllowNoAuth, keepAwakeActive)
	}

	ctx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	errCh := make(chan error, 1)
	go func() {
		var serveErr error
		if cfg.TLS.Enabled {
			serveErr = srv.ListenAndServeTLS(cfg.TLS.CertPath, cfg.TLS.KeyPath)
		} else {
			serveErr = srv.ListenAndServe()
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()

	select {
	case serveErr := <-errCh:
		return serveErr
	case <-ctx.Done():
		fmt.Fprintln(stderr, "mac-agentd shutting down...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("graceful shutdown: %w", err)
		}
		return <-errCh
	case req := <-restartCh:
		fmt.Fprintf(stderr, "mac-agentd upgrade committed; draining and restarting into %s...\n", req.TargetExe)
		if restartDrainDelay > 0 {
			time.Sleep(restartDrainDelay)
		}

		// Pre-shutdown pass unblocks long-polling HTTP handlers (e.g. ReadLogs wait_ms).
		teardownRuntime(rt, 8*time.Second)

		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := srv.Shutdown(shutdownCtx); err != nil {
			_ = srv.Close()
		}
		cancel()
		<-errCh

		// Post-shutdown pass after all HTTP handlers have exited closes any TOCTOU
		// window where an in-flight request started a job or recording before shutdown.
		teardownRuntime(rt, 3*time.Second)

		stopSignals()
		stopKeepAwake()

		if err := execOrRollbackFn(req.TargetExe, os.Args, os.Environ()); err != nil {
			return fmt.Errorf("restart into %q: %w", req.TargetExe, err)
		}
		return nil
	}
}

func teardownRuntime(rt daemonRuntime, timeout time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	var wg sync.WaitGroup
	if rt.jobMgr != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rt.jobMgr.CancelAllActiveAndQueued(ctx)
		}()
	}
	if rt.recordings != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rt.recordings.StopAllActive(ctx)
		}()
	}
	wg.Wait()
}

func cmdInstallService(args []string, stdout, stderr io.Writer) error {
	defaultCfgPath, err := config.DefaultDaemonConfigPath()
	if err != nil {
		return err
	}
	exePath, err := os.Executable()
	if err == nil {
		if resolved, evalErr := filepath.EvalSymlinks(exePath); evalErr == nil {
			exePath = resolved
		}
	}

	fsFlags := flag.NewFlagSet("install-service", flag.ContinueOnError)
	fsFlags.SetOutput(stderr)
	cfgPath := fsFlags.String("config", defaultCfgPath, "path to daemon.json")
	binPath := fsFlags.String("bin", exePath, "path to mac-agentd binary")
	logDir := fsFlags.String("log-dir", "", "directory for LaunchAgent stdout/stderr logs")
	if err := fsFlags.Parse(args); err != nil {
		return err
	}

	resolvedCfgPath, err := resolveAbsCLIPath(*cfgPath)
	if err != nil {
		return err
	}
	if resolvedCfgPath == "" {
		return errors.New("config path (--config) must not be empty")
	}
	resolvedBinPath, err := resolveAbsCLIPath(*binPath)
	if err != nil {
		return err
	}
	if resolvedBinPath == "" {
		return errors.New("binary path (--bin) must not be empty")
	}

	cfg, err := config.LoadDaemonConfig(resolvedCfgPath)
	if err != nil {
		return fmt.Errorf("load config %q (run `mac-agentd init` first): %w", resolvedCfgPath, err)
	}

	resolvedLogDir, err := resolveAbsCLIPath(*logDir)
	if err != nil {
		return err
	}
	if resolvedLogDir == "" {
		resolvedStateDir, err := resolveAbsCLIPath(cfg.StateDir)
		if err != nil {
			return err
		}
		if resolvedStateDir == "" {
			return errors.New("state dir in config must not be empty when --log-dir is omitted")
		}
		resolvedLogDir = filepath.Join(resolvedStateDir, "logs")
	}

	plistPath, err := installLaunchAgentFn(resolvedBinPath, resolvedCfgPath, resolvedLogDir)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Installed and loaded LaunchAgent %s at %s\n", daemon.LaunchAgentLabel, plistPath)
	return nil
}

func cmdUninstallService(args []string, stdout, stderr io.Writer) error {
	fsFlags := flag.NewFlagSet("uninstall-service", flag.ContinueOnError)
	fsFlags.SetOutput(stderr)
	if err := fsFlags.Parse(args); err != nil {
		return err
	}
	if err := daemon.UninstallLaunchAgent(); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Unloaded and removed LaunchAgent %s\n", daemon.LaunchAgentLabel)
	return nil
}

func cmdDoctor(args []string, stdout, stderr io.Writer) error {
	defaultCfgPath, err := config.DefaultDaemonConfigPath()
	if err != nil {
		return err
	}

	fsFlags := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fsFlags.SetOutput(stderr)
	cfgPath := fsFlags.String("config", defaultCfgPath, "path to daemon.json")
	if err := fsFlags.Parse(args); err != nil {
		return err
	}

	resolvedCfgPath := expandUserHome(*cfgPath)
	cfg := config.DefaultDaemonConfig()
	cfgStatus := "missing (using defaults)"
	var cfgFatalErr error
	if loaded, loadErr := config.LoadDaemonConfig(resolvedCfgPath); loadErr == nil {
		cfg = loaded
		cfgStatus = "ok"
		if cfg.AllowNoAuth {
			cfgStatus = "ok (WARNING: auth disabled via allow_no_auth=true)"
		} else if strings.TrimSpace(cfg.Token) == "" {
			cfgStatus = "present, but token is empty"
		}
	} else if !errors.Is(loadErr, fs.ErrNotExist) {
		cfgStatus = fmt.Sprintf("error: %v", loadErr)
		cfgFatalErr = loadErr
	}

	baseEnv := jobs.HydrateEnv(cfg.ExtraPath, cfg.ExtraEnv)
	ctx := context.Background()
	toolchains := daemon.ProbeToolchains(ctx, baseEnv)
	sleep := daemon.ProbeSleepStatus(ctx, cfg.KeepAwake, baseEnv)
	diskFree, diskErr := daemon.DiskFreeBytes(cfg.WorkspaceRoot)
	macOSVer := daemon.MacOSProductVersion(ctx, baseEnv)
	hostname, _ := os.Hostname()
	lanIPs := daemon.LocalLANAddresses()
	plistPath, plistInstalled, plistLoaded, plistDetail := daemon.LaunchAgentStatus()

	wsErr := checkDirWritable(cfg.WorkspaceRoot)

	fmt.Fprintf(stdout, "mac-agentd doctor (v%s)\n", daemon.Version)
	fmt.Fprintf(stdout, "  OS/Arch:        %s/%s", runtime.GOOS, runtime.GOARCH)
	if macOSVer != "" {
		fmt.Fprintf(stdout, " (macOS %s)", macOSVer)
	}
	fmt.Fprintln(stdout)
	fmt.Fprintf(stdout, "  Hostname:       %s\n", valueOrNA(hostname))
	fmt.Fprintf(stdout, "  LAN IPs:        %s\n", valueOrNA(strings.Join(lanIPs, ", ")))
	fmt.Fprintf(stdout, "  Config:         %s [%s]\n", resolvedCfgPath, cfgStatus)
	if wsErr == nil {
		fmt.Fprintf(stdout, "  Workspace Root: %s [writable]\n", cfg.WorkspaceRoot)
	} else {
		fmt.Fprintf(stdout, "  Workspace Root: %s [NOT writable: %v]\n", cfg.WorkspaceRoot, wsErr)
	}
	if diskErr == nil {
		fmt.Fprintf(stdout, "  Disk Free:      %.2f GiB\n", float64(diskFree)/(1024*1024*1024))
	} else {
		fmt.Fprintf(stdout, "  Disk Free:      unknown (%v)\n", diskErr)
	}
	fmt.Fprintf(stdout, "  LaunchAgent:    %s (installed=%v, loaded=%v; %s)\n",
		plistPath, plistInstalled, plistLoaded, plistDetail)
	fmt.Fprintf(stdout, "  Sleep/pmset:    keep_awake_cfg=%v; pmset=%s\n",
		cfg.KeepAwake, valueOrNA(sleep.PmsetSummary))
	fmt.Fprintln(stdout, "  Toolchains:")
	fmt.Fprintf(stdout, "    xcodebuild:   %s\n", valueOrMissing(toolchains.Xcode))
	fmt.Fprintf(stdout, "    xcrun simctl: %v\n", toolchains.Simctl)
	fmt.Fprintf(stdout, "    swift:        %s\n", valueOrMissing(toolchains.Swift))
	fmt.Fprintf(stdout, "    cargo:        %s\n", valueOrMissing(toolchains.Cargo))
	fmt.Fprintf(stdout, "    node:         %s\n", valueOrMissing(toolchains.Node))
	fmt.Fprintf(stdout, "    pnpm:         %s\n", valueOrMissing(toolchains.Pnpm))
	fmt.Fprintf(stdout, "    pod:          %s\n", valueOrMissing(toolchains.Pod))

	if cfgFatalErr != nil {
		return cfgFatalErr
	}
	if wsErr != nil {
		return wsErr
	}
	return nil
}

func cmdStatus(args []string, stdout, stderr io.Writer) error {
	fsFlags := flag.NewFlagSet("status", flag.ContinueOnError)
	fsFlags.SetOutput(stderr)
	cfgPath := fsFlags.String("config", "", "path to daemon.json")
	if err := fsFlags.Parse(args); err != nil {
		return err
	}

	cfg, err := config.LoadDaemonConfig(*cfgPath)
	if err != nil {
		return err
	}

	fp := ""
	if cfg.TLS.Enabled {
		fp, err = readCertFingerprint(cfg.TLS.CertPath)
		if err != nil {
			return fmt.Errorf("read TLS certificate %q: %w", cfg.TLS.CertPath, err)
		}
	}

	httpClient := security.NewPinnedHTTPClient(fp, 5*time.Second)
	baseURL := buildLocalStatusURL(cfg.ListenAddr, cfg.TLS.Enabled)
	statusToken := cfg.Token
	if cfg.AllowNoAuth {
		statusToken = ""
	}

	var health protocol.HealthResponse
	if err := getJSONWithBearer(httpClient, baseURL+"/v1/health", statusToken, &health); err != nil {
		return fmt.Errorf("daemon unreachable at %s: %w", baseURL, err)
	}

	var info protocol.HostInfoResponse
	if err := getJSONWithBearer(httpClient, baseURL+"/v1/info", statusToken, &info); err != nil {
		return fmt.Errorf("query /v1/info: %w", err)
	}

	fmt.Fprintf(stdout, "Daemon:         OK (v%s) at %s\n", health.Version, baseURL)
	if cfg.AllowNoAuth {
		fmt.Fprintln(stdout, "Auth:           disabled (allow_no_auth=true)")
	}
	fmt.Fprintf(stdout, "Host:           %s (%s/%s)\n", valueOrNA(info.Hostname), info.OS, info.Arch)
	fmt.Fprintf(stdout, "Workspace Root: %s\n", info.WorkspaceRoot)
	fmt.Fprintf(stdout, "Disk Free:      %.2f GiB\n", float64(info.DiskFreeBytes)/(1024*1024*1024))
	fmt.Fprintf(stdout, "Keep-Awake:     %v (pmset: %s)\n", info.Sleep.KeepAwakeActive, valueOrNA(info.Sleep.PmsetSummary))
	if info.Concurrency != nil {
		fmt.Fprintf(stdout, "Concurrency:    %d/%d running (queued=%d, max_queued=%d)\n",
			info.Concurrency.RunningSlots, info.Concurrency.MaxConcurrentJobs,
			info.Concurrency.QueuedCount, info.Concurrency.MaxQueuedJobs)
	}
	fmt.Fprintf(stdout, "Active Jobs:    %d\n", len(info.ActiveJobs))
	for _, j := range info.ActiveJobs {
		fmt.Fprintf(stdout, "  - %s [%s] %s (%s)\n", j.JobID, j.WorkspaceID, j.Command, j.Status)
	}
	if len(info.QueuedJobs) > 0 {
		fmt.Fprintf(stdout, "Queued Jobs:    %d\n", len(info.QueuedJobs))
		for _, j := range info.QueuedJobs {
			fmt.Fprintf(stdout, "  - #%d %s [%s] %s (%s)\n", j.QueuePosition, j.JobID, j.WorkspaceID, j.Command, j.Status)
		}
	}
	if len(info.ActiveLeases) > 0 {
		fmt.Fprintf(stdout, "Active Leases:  %d\n", len(info.ActiveLeases))
		for _, l := range info.ActiveLeases {
			target := l.Resource
			if l.Target != "" {
				target += ":" + l.Target
			}
			fmt.Fprintf(stdout, "  - %s owner=%s remaining=%ds\n", target, l.Owner, l.RemainingSec)
		}
	}
	return nil
}

type daemonRuntime struct {
	handler    http.Handler
	jobMgr     *jobs.Manager
	recordings *recording.Manager
	leases     *lease.Manager
	upgrader   *daemon.Upgrader
}

func buildDaemonHandler(cfg config.DaemonConfig, cfgPath string, keepAwakeActive bool) http.Handler {
	return buildDaemonRuntime(cfg, cfgPath, keepAwakeActive, nil).handler
}

func buildDaemonRuntime(
	cfg config.DaemonConfig,
	cfgPath string,
	keepAwakeActive bool,
	restartCh chan<- daemon.UpgradeRestartRequest,
) daemonRuntime {
	envStore := jobs.NewEnvStore(cfg.ExtraPath, cfg.ExtraEnv)
	audit := security.NewAuditLogger(cfg.StateDir)
	locks := jobs.NewLockManager()
	store := syncer.NewStore(cfg.WorkspaceRoot, cfg.StateDir)

	jobMgr := jobs.NewManager(
		cfg.WorkspaceRoot,
		cfg.StateDir,
		locks,
		envStore.Snapshot(),
		cfg.DefaultTimeoutSec,
		cfg.MaxTimeoutSec,
		cfg.JobRetentionCount,
		cfg.JobRetentionDays,
	)
	jobMgr.SetEnvStore(envStore)
	jobMgr.SetBlockSudo(cfg.IsSudoBlocked())

	runner := &simulator.OSCommandRunner{EnvProvider: envStore.Snapshot}
	lookupBin := lookupBinaryInEnvStore(envStore)

	sim := simulator.NewExecSimulatorDriver(runner, "")
	simUI := simulator.NewExecSimUIDriver(runner, lookupBin)
	simDebug := simulator.NewExecSimDebugDriver(runner)
	recordings := recording.NewManager(
		cfg.StateDir,
		envStore,
		runner,
		cfg.MaxRecordingSec,
		cfg.RecordingRetentionCount,
		cfg.RecordingRetentionDays,
	)
	devices := device.NewExecDriver(cfg.WorkspaceRoot, runner, jobMgr, lookupBin)
	signingMgr := newSigningManagerFn(resolveConfigDir(cfgPath), cfg.StateDir, runner, audit)
	desk := desktop.NewExecDriver(cfg.StateDir, resolveResponsibleBinary(), runner)

	desktopProbe := func(ctx context.Context) (protocol.DesktopStatus, bool) {
		st, err := desk.Status(ctx)
		if err != nil {
			return protocol.DesktopStatus{}, false
		}
		return st, true
	}
	deviceProbe := func(ctx context.Context) (int, int) {
		devs, err := devices.List(ctx)
		if err != nil {
			return 0, 0
		}
		var connected, paired int
		for _, d := range devs {
			if strings.EqualFold(d.PairingState, "paired") {
				paired++
			}
			if d.ConnectionType != "" && !strings.EqualFold(d.ConnectionType, "none") && !strings.EqualFold(d.ConnectionType, "unavailable") {
				connected++
			}
		}
		return connected, paired
	}
	signingProbe := func(ctx context.Context) protocol.EnvSigningSummary {
		st, err := signingMgr.Status(ctx)
		if err != nil {
			return protocol.EnvSigningSummary{}
		}
		return protocol.EnvSigningSummary{
			IdentitiesCount:              len(st.Identities),
			BuildKeychainExists:          st.BuildKeychainExists,
			BuildKeychainUnlocked:        st.BuildKeychainUnlocked,
			BuildKeychainIdentitiesCount: len(st.BuildKeychainIdentities),
		}
	}

	doctor := envmgr.NewDoctor(cfg, envStore, runner, sim, desktopProbe, deviceProbe, signingProbe)
	installer := envmgr.NewInstaller(cfg, envStore, jobMgr, audit, lookupBin)
	sys := daemon.NewHostSysInfoProviderWithEnvStore(daemon.Version, cfg.WorkspaceRoot, keepAwakeActive, envStore)
	leases := lease.NewManager(cfg.DefaultLeaseTTLSec, cfg.MaxLeaseTTLSec)
	upgrader := daemon.NewUpgrader(cfg, restartCh)

	handler := daemon.NewServerWithDeps(cfg, store, jobMgr, locks, sim, sys, daemon.V2Deps{
		EnvStore:   envStore,
		Audit:      audit,
		Doctor:     doctor,
		Installer:  installer,
		SimUI:      simUI,
		SimDebug:   simDebug,
		Recordings: recordings,
		Devices:    devices,
		Signing:    signingMgr,
		Desktop:    desk,
		Leases:     leases,
		Upgrader:   upgrader,
	})
	return daemonRuntime{
		handler:    handler,
		jobMgr:     jobMgr,
		recordings: recordings,
		leases:     leases,
		upgrader:   upgrader,
	}
}

func cmdSigning(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		printSigningUsage(stderr)
		return errors.New("signing subcommand is required (e.g. `signing import-cert`)")
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "-h", "--help", "help":
		printSigningUsage(stdout)
		return nil
	case "import-cert":
		return cmdSigningImportCert(rest, stdin, stdout, stderr)
	default:
		printSigningUsage(stderr)
		return fmt.Errorf("unknown signing subcommand %q", sub)
	}
}

func printSigningUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  mac-agentd signing import-cert --p12 <file> [--profile <file>] [--config <path>]")
}

func cmdSigningImportCert(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fsFlags := flag.NewFlagSet("signing import-cert", flag.ContinueOnError)
	fsFlags.SetOutput(stderr)
	p12Flag := fsFlags.String("p12", "", "path to .p12 certificate bundle")
	profileFlag := fsFlags.String("profile", "", "optional path to .mobileprovision file")
	cfgFlag := fsFlags.String("config", "", "path to daemon.json")
	if err := fsFlags.Parse(args); err != nil {
		return err
	}

	resolvedP12, err := resolveAbsCLIPath(*p12Flag)
	if err != nil {
		return err
	}
	if resolvedP12 == "" {
		return errors.New("--p12 path is required")
	}

	resolvedProfile, err := resolveAbsCLIPath(*profileFlag)
	if err != nil {
		return err
	}

	cfg, err := loadDaemonConfigForSigning(*cfgFlag)
	if err != nil {
		return err
	}
	configDir := resolveConfigDir(*cfgFlag)

	p12Password, hasEnv := os.LookupEnv("P12_PASSWORD")
	if !hasEnv {
		p12Password, err = readSecretLine(stdin, stderr)
		if err != nil {
			return err
		}
	}

	envStore := jobs.NewEnvStore(cfg.ExtraPath, cfg.ExtraEnv)
	runner := &simulator.OSCommandRunner{EnvProvider: envStore.Snapshot}
	audit := security.NewAuditLogger(cfg.StateDir)
	mgr := newSigningManagerFn(configDir, cfg.StateDir, runner, audit)

	if err := mgr.ImportCert(context.Background(), resolvedP12, p12Password, resolvedProfile); err != nil {
		return err
	}

	fmt.Fprintf(stdout, "Imported certificate %s into build keychain %s\n", resolvedP12, signing.BuildKeychainPath(cfg.StateDir))
	if resolvedProfile != "" {
		fmt.Fprintf(stdout, "Installed provisioning profile %s\n", resolvedProfile)
	}
	return nil
}

func loadDaemonConfigForSigning(cfgPath string) (config.DaemonConfig, error) {
	if strings.TrimSpace(cfgPath) != "" {
		return config.LoadDaemonConfig(cfgPath)
	}
	cfg, err := config.LoadDaemonConfig("")
	if err == nil {
		return cfg, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return config.DefaultDaemonConfig(), nil
	}
	return config.DaemonConfig{}, err
}

func resolveConfigDir(cfgPath string) string {
	trimmed := strings.TrimSpace(cfgPath)
	if trimmed == "" {
		if defPath, err := config.DefaultDaemonConfigPath(); err == nil && strings.TrimSpace(defPath) != "" {
			return filepath.Dir(defPath)
		}
		if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
			return filepath.Join(home, ".config", "mac-agent")
		}
		return "."
	}
	if abs, err := resolveAbsCLIPath(trimmed); err == nil && abs != "" {
		return filepath.Dir(abs)
	}
	return filepath.Dir(expandUserHome(trimmed))
}

func resolveResponsibleBinary() string {
	if exe, err := os.Executable(); err == nil && strings.TrimSpace(exe) != "" {
		if resolved, evalErr := filepath.EvalSymlinks(exe); evalErr == nil && strings.TrimSpace(resolved) != "" {
			return resolved
		}
		return exe
	}
	return "~/.local/bin/mac-agentd"
}

func readSecretLine(stdin io.Reader, stderr io.Writer) (string, error) {
	if stderr != nil {
		fmt.Fprint(stderr, "Enter .p12 password: ")
	}
	if f, ok := stdin.(*os.File); ok {
		if info, err := f.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 && runtime.GOOS != "windows" {
			sttyOff := exec.Command("stty", "-echo")
			sttyOff.Stdin = f
			_ = sttyOff.Run()
			defer func() {
				sttyOn := exec.Command("stty", "echo")
				sttyOn.Stdin = f
				_ = sttyOn.Run()
				if stderr != nil {
					fmt.Fprintln(stderr)
				}
			}()
		}
	}
	reader := bufio.NewReader(stdin)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read .p12 password: %w", err)
	}
	if errors.Is(err, io.EOF) && len(line) == 0 {
		return "", errors.New("p12 password is required (set P12_PASSWORD or provide via stdin)")
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func lookupBinaryInEnvStore(envStore *jobs.EnvStore) func(string) string {
	return func(name string) string {
		if name == "" || strings.ContainsAny(name, `/\`) {
			return ""
		}
		var env []string
		if envStore != nil {
			env = envStore.Snapshot()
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
			p, err := exec.LookPath(name)
			if err != nil {
				return ""
			}
			return p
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
}

func getJSONWithBearer(cli *http.Client, url, token string, dst any) error {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	if strings.TrimSpace(token) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
	}

	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return json.NewDecoder(resp.Body).Decode(dst)
}

func readCertFingerprint(certPath string) (string, error) {
	rawPEM, err := os.ReadFile(certPath)
	if err != nil {
		return "", err
	}
	for len(rawPEM) > 0 {
		var block *pem.Block
		block, rawPEM = pem.Decode(rawPEM)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			cert, parseErr := x509.ParseCertificate(block.Bytes)
			if parseErr != nil {
				return "", parseErr
			}
			return security.CertSHA256Fingerprint(cert), nil
		}
	}
	return "", errors.New("no CERTIFICATE PEM block found")
}

func buildClientURLHint(listenAddr string, tlsEnabled bool) string {
	scheme := "http"
	if tlsEnabled {
		scheme = "https"
	}
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return fmt.Sprintf("%s://%s", scheme, listenAddr)
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		if addrs := daemon.LocalLANAddresses(); len(addrs) > 0 {
			host = addrs[0]
		} else if hn, hErr := os.Hostname(); hErr == nil && hn != "" {
			if !strings.HasSuffix(strings.ToLower(hn), ".local") {
				host = hn + ".local"
			} else {
				host = hn
			}
		} else {
			host = "mac-host.local"
		}
	}
	return scheme + "://" + net.JoinHostPort(host, port)
}

func buildLocalStatusURL(listenAddr string, tlsEnabled bool) string {
	scheme := "http"
	if tlsEnabled {
		scheme = "https"
	}
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return fmt.Sprintf("%s://%s", scheme, listenAddr)
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return scheme + "://" + net.JoinHostPort(host, port)
}

func checkDirWritable(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".mac-agentd-doctor-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_ = tmp.Close()
	_ = os.Remove(name)
	return nil
}

func resolveAbsCLIPath(raw string) (string, error) {
	p := expandUserHome(raw)
	if p == "" {
		return "", nil
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", fmt.Errorf("resolve absolute path %q: %w", raw, err)
	}
	return abs, nil
}

func expandUserHome(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return p
	}
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return p
		}
		if p == "~" {
			return home
		}
		return filepath.Join(home, p[2:])
	}
	return p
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
