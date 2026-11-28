package main

import (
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
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/mac-agent/mac-agent/internal/config"
	"github.com/mac-agent/mac-agent/internal/daemon"
	"github.com/mac-agent/mac-agent/internal/jobs"
	"github.com/mac-agent/mac-agent/internal/protocol"
	"github.com/mac-agent/mac-agent/internal/security"
	"github.com/mac-agent/mac-agent/internal/simulator"
	"github.com/mac-agent/mac-agent/internal/syncer"
)

var installLaunchAgentFn = daemon.InstallLaunchAgent

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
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

	token, err := security.GenerateToken()
	if err != nil {
		return err
	}

	cfg := defaults
	cfg.Token = token
	cfg.ListenAddr = strings.TrimSpace(*listenAddr)
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = defaults.ListenAddr
	}
	cfg.WorkspaceRoot = resolvedWSRoot
	cfg.StateDir = resolvedStateDir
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
		TLSFingerprint: tlsFingerprint,
	}
	snippetBytes, err := json.MarshalIndent(clientSnippet, "", "  ")
	if err != nil {
		return err
	}

	fmt.Fprintf(stdout, "Initialized mac-agentd configuration: %s\n", resolvedCfgPath)
	fmt.Fprintf(stdout, "  Listen:         %s\n", cfg.ListenAddr)
	fmt.Fprintf(stdout, "  Workspace Root: %s\n", cfg.WorkspaceRoot)
	fmt.Fprintf(stdout, "  State Dir:      %s\n", cfg.StateDir)
	fmt.Fprintf(stdout, "  TLS Enabled:    %v\n", cfg.TLS.Enabled)
	if tlsFingerprint != "" {
		fmt.Fprintf(stdout, "  TLS Fingerprint: %s\n", tlsFingerprint)
	}
	if addrs := daemon.LocalLANAddresses(); len(addrs) > 0 {
		fmt.Fprintf(stdout, "  Detected LAN IPs: %s\n", strings.Join(addrs, ", "))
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
	if err := fsFlags.Parse(args); err != nil {
		return err
	}

	cfg, err := config.LoadDaemonConfig(*cfgPath)
	if err != nil {
		return err
	}
	if strings.TrimSpace(cfg.Token) == "" {
		return errors.New("daemon token is empty; run `mac-agentd init` first")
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

	baseEnv := jobs.HydrateEnv(cfg.ExtraPath, cfg.ExtraEnv)

	stopKeepAwake := func() {}
	keepAwakeActive := false
	if cfg.KeepAwake {
		stopKeepAwake, keepAwakeActive = daemon.StartKeepAwakeGuard()
	}
	defer stopKeepAwake()

	locks := jobs.NewLockManager()
	store := syncer.NewStore(cfg.WorkspaceRoot, cfg.StateDir)
	jobMgr := jobs.NewManager(
		cfg.WorkspaceRoot,
		cfg.StateDir,
		locks,
		baseEnv,
		cfg.DefaultTimeoutSec,
		cfg.MaxTimeoutSec,
		cfg.JobRetentionCount,
		cfg.JobRetentionDays,
	)
	runner := simulator.NewOSCommandRunner(baseEnv)
	sim := simulator.NewExecSimulatorDriver(runner, "")
	sys := daemon.NewHostSysInfoProvider(daemon.Version, cfg.WorkspaceRoot, keepAwakeActive, baseEnv)
	handler := daemon.NewServer(cfg, store, jobMgr, locks, sim, sys)

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 30 * time.Second,
	}

	if cfg.TLS.Enabled {
		fp, err := security.EnsureSelfSignedCert(cfg.TLS.CertPath, cfg.TLS.KeyPath, cfg.TLS.ExtraHosts)
		if err != nil {
			return fmt.Errorf("ensure TLS cert: %w", err)
		}
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		fmt.Fprintf(stderr, "mac-agentd %s listening on https://%s (TLS fingerprint=%s, keep_awake=%v)\n",
			daemon.Version, cfg.ListenAddr, fp, keepAwakeActive)
	} else {
		fmt.Fprintf(stderr, "mac-agentd %s listening on http://%s (keep_awake=%v)\n",
			daemon.Version, cfg.ListenAddr, keepAwakeActive)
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
	}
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
		if strings.TrimSpace(cfg.Token) == "" {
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

	var health protocol.HealthResponse
	if err := getJSONWithBearer(httpClient, baseURL+"/v1/health", cfg.Token, &health); err != nil {
		return fmt.Errorf("daemon unreachable at %s: %w", baseURL, err)
	}

	var info protocol.HostInfoResponse
	if err := getJSONWithBearer(httpClient, baseURL+"/v1/info", cfg.Token, &info); err != nil {
		return fmt.Errorf("query /v1/info: %w", err)
	}

	fmt.Fprintf(stdout, "Daemon:         OK (v%s) at %s\n", health.Version, baseURL)
	fmt.Fprintf(stdout, "Host:           %s (%s/%s)\n", valueOrNA(info.Hostname), info.OS, info.Arch)
	fmt.Fprintf(stdout, "Workspace Root: %s\n", info.WorkspaceRoot)
	fmt.Fprintf(stdout, "Disk Free:      %.2f GiB\n", float64(info.DiskFreeBytes)/(1024*1024*1024))
	fmt.Fprintf(stdout, "Keep-Awake:     %v (pmset: %s)\n", info.Sleep.KeepAwakeActive, valueOrNA(info.Sleep.PmsetSummary))
	fmt.Fprintf(stdout, "Active Jobs:    %d\n", len(info.ActiveJobs))
	for _, j := range info.ActiveJobs {
		fmt.Fprintf(stdout, "  - %s [%s] %s (%s)\n", j.JobID, j.WorkspaceID, j.Command, j.Status)
	}
	return nil
}

func getJSONWithBearer(cli *http.Client, url, token string, dst any) error {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)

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
