package daemon

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// LaunchAgentLabel is the launchd job label for mac-agentd.
const LaunchAgentLabel = "com.macagent.daemon"

// LaunchAgentPlistPath returns ~/Library/LaunchAgents/com.macagent.daemon.plist.
func LaunchAgentPlistPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return "", fmt.Errorf("resolve user home dir: %w", err)
	}
	return filepath.Join(home, "Library", "LaunchAgents", LaunchAgentLabel+".plist"), nil
}

// RenderLaunchAgentPlist builds a macOS LaunchAgent plist running mac-agentd under
// the logged-in user's Aqua GUI session so Xcode, CoreSimulator, and Keychain stay
// reachable while the screen is locked.
func RenderLaunchAgentPlist(binPath, configPath, logDir string) string {
	slashLogDir := strings.TrimRight(strings.ReplaceAll(logDir, "\\", "/"), "/")
	if slashLogDir == "" {
		slashLogDir = "."
	}
	stdoutPath := path.Join(slashLogDir, "mac-agentd.stdout.log")
	stderrPath := path.Join(slashLogDir, "mac-agentd.stderr.log")

	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
		<string>%s</string>
		<string>serve</string>
		<string>--config</string>
		<string>%s</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>LimitLoadToSessionType</key>
	<string>Aqua</string>
	<key>StandardOutPath</key>
	<string>%s</string>
	<key>StandardErrorPath</key>
	<string>%s</string>
</dict>
</plist>
`,
		xmlEscape(LaunchAgentLabel),
		xmlEscape(binPath),
		xmlEscape(configPath),
		xmlEscape(stdoutPath),
		xmlEscape(stderrPath),
	)
}

func xmlEscape(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return buf.String()
}

// InstallLaunchAgent writes ~/Library/LaunchAgents/com.macagent.daemon.plist and
// registers it with launchctl under the current user's GUI domain.
func InstallLaunchAgent(binPath, configPath, logDir string) (string, error) {
	if runtime.GOOS != "darwin" {
		return "", errors.New("LaunchAgent installation is only supported on macOS (darwin)")
	}
	plistPath, err := LaunchAgentPlistPath()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(plistPath), 0o755); err != nil {
		return "", fmt.Errorf("create LaunchAgents dir: %w", err)
	}
	if strings.TrimSpace(logDir) != "" {
		if err := os.MkdirAll(logDir, 0o755); err != nil {
			return "", fmt.Errorf("create log dir %q: %w", logDir, err)
		}
	}

	plistContent := RenderLaunchAgentPlist(binPath, configPath, logDir)
	if err := writeFileAtomic(plistPath, []byte(plistContent), 0o644); err != nil {
		return "", fmt.Errorf("write plist %q: %w", plistPath, err)
	}

	domain := fmt.Sprintf("gui/%d", os.Getuid())
	serviceTarget := domain + "/" + LaunchAgentLabel

	// Best-effort unload of any existing instance before bootstrapping the updated plist.
	_ = exec.Command("launchctl", "bootout", serviceTarget).Run()
	_ = exec.Command("launchctl", "unload", plistPath).Run()

	if out, err := exec.Command("launchctl", "bootstrap", domain, plistPath).CombinedOutput(); err != nil {
		if loadOut, loadErr := exec.Command("launchctl", "load", "-w", plistPath).CombinedOutput(); loadErr != nil {
			return "", fmt.Errorf("launchctl bootstrap failed (%v: %s); fallback load failed (%v: %s)",
				err, strings.TrimSpace(string(out)), loadErr, strings.TrimSpace(string(loadOut)))
		}
	}
	_ = exec.Command("launchctl", "kickstart", "-k", serviceTarget).Run()
	return plistPath, nil
}

// UninstallLaunchAgent unloads and deletes ~/Library/LaunchAgents/com.macagent.daemon.plist.
func UninstallLaunchAgent() error {
	if runtime.GOOS != "darwin" {
		return errors.New("LaunchAgent uninstallation is only supported on macOS (darwin)")
	}
	plistPath, err := LaunchAgentPlistPath()
	if err != nil {
		return err
	}

	serviceTarget := fmt.Sprintf("gui/%d/%s", os.Getuid(), LaunchAgentLabel)
	_ = exec.Command("launchctl", "bootout", serviceTarget).Run()
	_ = exec.Command("launchctl", "unload", plistPath).Run()

	if err := os.Remove(plistPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove plist %q: %w", plistPath, err)
	}
	return nil
}

// LaunchAgentStatus reports whether the LaunchAgent plist exists and is loaded in launchd.
func LaunchAgentStatus() (plistPath string, installed bool, loaded bool, details string) {
	p, err := LaunchAgentPlistPath()
	if err != nil {
		return "", false, false, err.Error()
	}
	plistPath = p
	if _, err := os.Stat(plistPath); err == nil {
		installed = true
	}
	if runtime.GOOS != "darwin" {
		return plistPath, installed, false, "not running on darwin"
	}
	serviceTarget := fmt.Sprintf("gui/%d/%s", os.Getuid(), LaunchAgentLabel)
	if err := exec.Command("launchctl", "print", serviceTarget).Run(); err == nil {
		loaded = true
		details = "loaded in " + serviceTarget
	} else if installed {
		details = "plist installed but not loaded"
	} else {
		details = "not installed"
	}
	return plistPath, installed, loaded, details
}

// StartKeepAwakeGuard launches `caffeinate -s -w <pid>` on macOS to prevent AC idle
// sleep while mac-agentd is running. On non-darwin platforms it is a safe no-op.
func StartKeepAwakeGuard() (stop func(), active bool) {
	if runtime.GOOS != "darwin" {
		return func() {}, false
	}
	caffeinatePath, err := exec.LookPath("caffeinate")
	if err != nil {
		return func() {}, false
	}

	cmd := exec.Command(caffeinatePath, "-s", "-w", strconv.Itoa(os.Getpid()))
	if err := cmd.Start(); err != nil {
		return func() {}, false
	}

	waitDone := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(waitDone)
	}()

	var once sync.Once
	stop = func() {
		once.Do(func() {
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			select {
			case <-waitDone:
			case <-time.After(2 * time.Second):
			}
		})
	}
	return stop, true
}

func writeFileAtomic(path string, data []byte, perm fs.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return os.Chmod(path, perm)
}
