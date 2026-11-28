package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/mac-agent/mac-agent/internal/client"
	"github.com/mac-agent/mac-agent/internal/config"
	"github.com/mac-agent/mac-agent/internal/mcp"
)

// Version identifies the mac-agent-mcp build version.
const Version = "0.2.0"

var newClientFn = client.New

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
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Subcommands:")
	fmt.Fprintln(w, "  serve         Run the Stdio JSON-RPC 2.0 MCP server (default; logs to stderr)")
	fmt.Fprintln(w, "  check         Verify Mac connectivity, auth, TLS fingerprint pin, and toolchains")
	fmt.Fprintln(w, "  print-config  Print ready-to-paste MCP client configuration JSON or TOML")
}

func loadAndValidateClientConfig(args []string, subcmd string, stderr io.Writer) (config.ClientConfig, error) {
	fs := flag.NewFlagSet(subcmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "path to client.json (defaults to MAC_AGENT_CONFIG or ~/.config/mac-agent/client.json)")
	noAuth := fs.Bool("no-auth", false, "connect without a Bearer token (requires daemon allow_no_auth=true)")
	if err := fs.Parse(args); err != nil {
		return config.ClientConfig{}, err
	}

	cfg, err := config.LoadClientConfig(*cfgPath)
	if err != nil {
		return config.ClientConfig{}, err
	}
	if *noAuth {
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
	fmt.Fprintf(stdout, "  Active Jobs:    %d\n", len(info.ActiveJobs))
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
