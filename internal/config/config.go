package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/mac-agent/mac-agent/internal/security"
)

// TLSConfig configures optional self-signed TLS on mac-agentd.
type TLSConfig struct {
	Enabled    bool     `json:"enabled"`
	CertPath   string   `json:"cert_path,omitempty"`
	KeyPath    string   `json:"key_path,omitempty"`
	ExtraHosts []string `json:"extra_hosts,omitempty"`
}

// DaemonConfig holds configuration for mac-agentd on macOS.
type DaemonConfig struct {
	ListenAddr              string            `json:"listen_addr"`
	Token                   string            `json:"token,omitempty"`
	AllowNoAuth             bool              `json:"allow_no_auth,omitempty"`
	WorkspaceRoot           string            `json:"workspace_root"`
	StateDir                string            `json:"state_dir"`
	MaxArtifactBytes        int64             `json:"max_artifact_bytes"`
	DefaultTimeoutSec       int               `json:"default_timeout_sec"`
	MaxTimeoutSec           int               `json:"max_timeout_sec"`
	KeepAwake               bool              `json:"keep_awake"`
	ExtraPath               []string          `json:"extra_path,omitempty"`
	ExtraEnv                map[string]string `json:"extra_env,omitempty"`
	TLS                     TLSConfig         `json:"tls"`
	JobRetentionCount       int               `json:"job_retention_count"`
	JobRetentionDays        int               `json:"job_retention_days"`
	AllowHostExec           *bool             `json:"allow_host_exec,omitempty"`
	AllowEnvInstall         *bool             `json:"allow_env_install,omitempty"`
	BlockSudo               *bool             `json:"block_sudo,omitempty"`
	MaxRecordingSec         int               `json:"max_recording_sec"`
	RecordingRetentionCount int               `json:"recording_retention_count"`
	RecordingRetentionDays  int               `json:"recording_retention_days"`
	MaxConcurrentJobs       int               `json:"max_concurrent_jobs"`
	MaxQueuedJobs           int               `json:"max_queued_jobs"`
	MaxQueueWaitSec         int               `json:"max_queue_wait_sec"`
	DefaultLeaseTTLSec      int               `json:"default_lease_ttl_sec"`
	MaxLeaseTTLSec          int               `json:"max_lease_ttl_sec"`
	AllowSelfUpdate         *bool             `json:"allow_self_update,omitempty"`
	CodesignIdentity        string            `json:"codesign_identity,omitempty"`
}

// IsSelfUpdateAllowed returns whether POST /v1/daemon/upgrade is permitted (defaults to true when unset).
func (c DaemonConfig) IsSelfUpdateAllowed() bool {
	if c.AllowSelfUpdate == nil {
		return true
	}
	return *c.AllowSelfUpdate
}

// IsHostExecAllowed returns whether POST /v1/host/exec is permitted (defaults to true when unset).
func (c DaemonConfig) IsHostExecAllowed() bool {
	if c.AllowHostExec == nil {
		return true
	}
	return *c.AllowHostExec
}

// IsEnvInstallAllowed returns whether POST /v1/env/install is permitted (defaults to true when unset).
func (c DaemonConfig) IsEnvInstallAllowed() bool {
	if c.AllowEnvInstall == nil {
		return true
	}
	return *c.AllowEnvInstall
}

// IsSudoBlocked returns whether privileged escalation commands are blocked daemon-wide (defaults to true when unset).
func (c DaemonConfig) IsSudoBlocked() bool {
	if c.BlockSudo == nil {
		return true
	}
	return *c.BlockSudo
}

// ClientConfig holds configuration for mac-agent-mcp on Windows.
type ClientConfig struct {
	URL               string   `json:"url"`
	Token             string   `json:"token,omitempty"`
	NoAuth            bool     `json:"no_auth,omitempty"`
	TLSFingerprint    string   `json:"tls_fingerprint,omitempty"`
	AllowedOutputDirs []string `json:"allowed_output_dirs,omitempty"`
	ExecutableGlobs   []string `json:"executable_globs,omitempty"`
}

// DefaultDaemonConfig returns a DaemonConfig populated with recommended defaults.
func DefaultDaemonConfig() DaemonConfig {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = "."
	}
	cfgDir := filepath.Join(home, ".config", "mac-agent")
	return DaemonConfig{
		ListenAddr:        "0.0.0.0:7820",
		WorkspaceRoot:     filepath.Join(home, "mac-agent-workspaces"),
		StateDir:          filepath.Join(home, ".local", "state", "mac-agent"),
		MaxArtifactBytes:  2 << 30,
		DefaultTimeoutSec: 900,
		MaxTimeoutSec:     3600,
		KeepAwake:         true,
		TLS: TLSConfig{
			Enabled:  false,
			CertPath: filepath.Join(cfgDir, "cert.pem"),
			KeyPath:  filepath.Join(cfgDir, "key.pem"),
		},
		JobRetentionCount:       100,
		JobRetentionDays:        7,
		MaxRecordingSec:         120,
		RecordingRetentionCount: 20,
		RecordingRetentionDays:  7,
		MaxConcurrentJobs:       2,
		MaxQueuedJobs:           20,
		MaxQueueWaitSec:         1800,
		DefaultLeaseTTLSec:      180,
		MaxLeaseTTLSec:          1800,
	}
}

// DefaultDaemonConfigPath returns the default path for daemon.json.
func DefaultDaemonConfigPath() (string, error) {
	dir, err := defaultConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "daemon.json"), nil
}

// DefaultClientConfigPath returns the default path for client.json.
func DefaultClientConfigPath() (string, error) {
	dir, err := defaultConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "client.json"), nil
}

// LoadDaemonConfig reads daemon configuration from path (or default daemon.json when empty),
// layering values onto DefaultDaemonConfig.
func LoadDaemonConfig(path string) (DaemonConfig, error) {
	if path == "" {
		var err error
		path, err = DefaultDaemonConfigPath()
		if err != nil {
			return DaemonConfig{}, err
		}
	}
	path = expandHome(path)

	data, err := os.ReadFile(path)
	if err != nil {
		return DaemonConfig{}, fmt.Errorf("read daemon config %q: %w", path, err)
	}

	cfg := DefaultDaemonConfig()
	if err := json.Unmarshal(data, &cfg); err != nil {
		return DaemonConfig{}, fmt.Errorf("parse daemon config %q: %w", path, err)
	}

	cfg.WorkspaceRoot = expandHome(cfg.WorkspaceRoot)
	cfg.StateDir = expandHome(cfg.StateDir)
	cfg.TLS.CertPath = expandHome(cfg.TLS.CertPath)
	cfg.TLS.KeyPath = expandHome(cfg.TLS.KeyPath)
	cfg.MaxRecordingSec = clampDefault(cfg.MaxRecordingSec, 120, 1, 600)
	cfg.MaxConcurrentJobs = clampDefault(cfg.MaxConcurrentJobs, 2, 1, 32)
	cfg.MaxQueuedJobs = clampDefault(cfg.MaxQueuedJobs, 20, 1, 200)
	cfg.MaxQueueWaitSec = clampDefault(cfg.MaxQueueWaitSec, 1800, 30, 7200)
	cfg.DefaultLeaseTTLSec = clampDefault(cfg.DefaultLeaseTTLSec, 180, 15, 1800)
	cfg.MaxLeaseTTLSec = clampDefault(cfg.MaxLeaseTTLSec, 1800, max(cfg.DefaultLeaseTTLSec, 15), 7200)
	return cfg, nil
}

func clampDefault(val, defVal, minVal, maxVal int) int {
	if val <= 0 {
		val = defVal
	}
	if val < minVal {
		return minVal
	}
	if val > maxVal {
		return maxVal
	}
	return val
}

// SaveDaemonConfig writes daemon configuration as indented JSON with mode 0600.
func SaveDaemonConfig(path string, cfg DaemonConfig) error {
	if path == "" {
		var err error
		path, err = DefaultDaemonConfigPath()
		if err != nil {
			return err
		}
	}
	path = expandHome(path)
	return saveJSON0600(path, cfg)
}

// LoadClientConfig reads client configuration from path (or MAC_AGENT_CONFIG / default client.json)
// and applies MAC_AGENT_URL, MAC_AGENT_TOKEN, MAC_AGENT_NO_AUTH, and MAC_AGENT_TLS_FINGERPRINT env overrides.
func LoadClientConfig(path string) (ClientConfig, error) {
	explicitPath := path != ""
	if path == "" {
		if envPath := os.Getenv("MAC_AGENT_CONFIG"); envPath != "" {
			path = envPath
			explicitPath = true
		} else {
			var err error
			path, err = DefaultClientConfigPath()
			if err != nil {
				return ClientConfig{}, err
			}
		}
	}
	path = expandHome(path)

	var cfg ClientConfig
	data, err := os.ReadFile(path)
	if err != nil {
		hasEnvOverride := os.Getenv("MAC_AGENT_URL") != "" || os.Getenv("MAC_AGENT_TOKEN") != "" || os.Getenv("MAC_AGENT_NO_AUTH") != ""
		if !explicitPath && errors.Is(err, fs.ErrNotExist) && hasEnvOverride {
			// Allow environment-only configuration when default client.json does not exist.
		} else {
			return ClientConfig{}, fmt.Errorf("read client config %q: %w", path, err)
		}
	} else if err := json.Unmarshal(data, &cfg); err != nil {
		return ClientConfig{}, fmt.Errorf("parse client config %q: %w", path, err)
	}

	if v := os.Getenv("MAC_AGENT_URL"); v != "" {
		cfg.URL = v
	}
	if v := os.Getenv("MAC_AGENT_TOKEN"); v != "" {
		cfg.Token = v
	}
	if v := strings.TrimSpace(os.Getenv("MAC_AGENT_NO_AUTH")); v != "" {
		parsed, parseErr := parseBoolEnv(v)
		if parseErr != nil {
			return ClientConfig{}, fmt.Errorf("invalid MAC_AGENT_NO_AUTH %q: %w", v, parseErr)
		}
		cfg.NoAuth = parsed
	}
	if v := os.Getenv("MAC_AGENT_TLS_FINGERPRINT"); v != "" {
		cfg.TLSFingerprint = v
	}

	for i, dir := range cfg.AllowedOutputDirs {
		cfg.AllowedOutputDirs[i] = expandHome(dir)
	}
	return cfg, nil
}

func parseBoolEnv(raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	default:
		return false, errors.New("expected true/false or 1/0")
	}
}

// SaveClientConfig writes client configuration as indented JSON with mode 0600.
func SaveClientConfig(path string, cfg ClientConfig) error {
	if path == "" {
		var err error
		path, err = DefaultClientConfigPath()
		if err != nil {
			return err
		}
	}
	path = expandHome(path)
	return saveJSON0600(path, cfg)
}

func saveJSON0600(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	raw = append(raw, '\n')
	return security.WriteFile0600(path, raw)
}

func defaultConfigDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve user home dir: %w", err)
	}
	return filepath.Join(home, ".config", "mac-agent"), nil
}

func expandHome(p string) string {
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
