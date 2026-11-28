package jobs

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// EnvStore manages a thread-safe, dynamically refreshable hydrated execution environment.
type EnvStore struct {
	refreshMu sync.Mutex
	mu        sync.RWMutex
	extraPath []string
	extraEnv  map[string]string
	env       []string
}

// NewEnvStore constructs an EnvStore initialized with HydrateEnv(extraPath, extraEnv).
func NewEnvStore(extraPath []string, extraEnv map[string]string) *EnvStore {
	var pathCopy []string
	if len(extraPath) > 0 {
		pathCopy = make([]string, len(extraPath))
		copy(pathCopy, extraPath)
	}
	var envCopy map[string]string
	if len(extraEnv) > 0 {
		envCopy = make(map[string]string, len(extraEnv))
		for k, v := range extraEnv {
			envCopy[k] = v
		}
	}
	return &EnvStore{
		extraPath: pathCopy,
		extraEnv:  envCopy,
		env:       HydrateEnv(pathCopy, envCopy),
	}
}

// Snapshot returns a defensive copy of the current hydrated environment slice.
func (s *EnvStore) Snapshot() []string {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.env) == 0 {
		return nil
	}
	out := make([]string, len(s.env))
	copy(out, s.env)
	return out
}

// Refresh re-hydrates the execution environment (including login-shell PATH on macOS),
// atomically updates the store, and returns a defensive copy of the refreshed slice.
func (s *EnvStore) Refresh() []string {
	if s == nil {
		return nil
	}
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()

	fresh := HydrateEnv(s.extraPath, s.extraEnv)

	s.mu.Lock()
	s.env = fresh
	s.mu.Unlock()

	out := make([]string, len(fresh))
	copy(out, fresh)
	return out
}

// SetForTest replaces the stored environment slice directly (intended for deterministic tests).
func (s *EnvStore) SetForTest(env []string) {
	if s == nil {
		return
	}
	var copied []string
	if len(env) > 0 {
		copied = make([]string, len(env))
		copy(copied, env)
	}
	s.mu.Lock()
	s.env = copied
	s.mu.Unlock()
}

var standardMacPriorityPaths = []string{
	"/opt/homebrew/bin",
	"/usr/local/bin",
}

var standardMacSystemPaths = []string{
	"/usr/bin",
	"/bin",
	"/usr/sbin",
	"/sbin",
}

// HydrateEnv builds a daemon execution environment by starting from the current process
// environment, probing the macOS login shell environment when running on darwin,
// enforcing UTF-8 locale (LANG and LC_ALL = en_US.UTF-8), ensuring standard macOS
// toolchain directories exist on PATH, and merging extraPath and extraEnv without
// clobbering existing entries.
func HydrateEnv(extraPath []string, extraEnv map[string]string) []string {
	var loginEnv []string
	if runtime.GOOS == "darwin" {
		loginEnv = probeLoginShellEnv()
	}
	home, _ := os.UserHomeDir()
	return hydrateEnv(os.Environ(), loginEnv, home, string(os.PathListSeparator), extraPath, extraEnv)
}

const loginShellEnvProbeCmd = `printf '\0'; env -0 2>/dev/null || /usr/bin/awk 'BEGIN{for(k in ENVIRON) printf "%s=%s%c",k,ENVIRON[k],0}'`

func probeLoginShellEnv() []string {
	shell := strings.TrimSpace(os.Getenv("SHELL"))
	if shell == "" {
		if _, err := os.Stat("/bin/zsh"); err == nil {
			shell = "/bin/zsh"
		} else {
			shell = "/bin/sh"
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// Print a leading NUL byte so any startup banner emitted by interactive rc scripts
	// is isolated before the sentinel and ignored during parsing.
	cmd := exec.CommandContext(ctx, shell, "-l", "-c", loginShellEnvProbeCmd)
	out, err := cmd.Output()
	if err != nil || len(out) == 0 {
		return nil
	}
	return parseProbeNullEnv(out)
}

func parseProbeNullEnv(raw []byte) []string {
	idx := bytes.IndexByte(raw, 0)
	if idx < 0 {
		return nil
	}
	return parseNullEnv(raw[idx+1:])
}

func parseNullEnv(raw []byte) []string {
	if len(raw) == 0 {
		return nil
	}
	parts := bytes.Split(raw, []byte{0})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if len(p) == 0 {
			continue
		}
		rec := string(p)
		k, v, ok := strings.Cut(rec, "=")
		if !ok || !isValidEnvKey(k) {
			continue
		}
		out = append(out, k+"="+v)
	}
	return out
}

func isValidEnvKey(k string) bool {
	if k == "" {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if c == '=' || c == '\x00' || c == '\n' || c == '\r' || c == ' ' || c == '\t' {
			return false
		}
	}
	return true
}

func hydrateEnv(
	baseEnv []string,
	loginShellEnv []string,
	homeDir string,
	pathSep string,
	extraPath []string,
	extraEnv map[string]string,
) []string {
	caseInsensitive := pathSep == ";"
	vars := make(map[string]string)
	upperToKey := make(map[string]string)

	setVar := func(k, v string) {
		if !isValidEnvKey(k) {
			return
		}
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

	getVar := func(k string) string {
		if caseInsensitive {
			if actual, ok := upperToKey[strings.ToUpper(k)]; ok {
				return vars[actual]
			}
			return ""
		}
		return vars[k]
	}

	var basePathRaw string
	for _, entry := range baseEnv {
		k, v, ok := strings.Cut(entry, "=")
		if !ok || !isValidEnvKey(k) {
			continue
		}
		if isPathKey(k, caseInsensitive) {
			if basePathRaw == "" {
				basePathRaw = v
			} else {
				basePathRaw += pathSep + v
			}
			continue
		}
		setVar(k, v)
	}

	var loginPathRaw string
	for _, entry := range loginShellEnv {
		k, v, ok := strings.Cut(entry, "=")
		if !ok || !isValidEnvKey(k) {
			continue
		}
		if isPathKey(k, caseInsensitive) {
			if loginPathRaw == "" {
				loginPathRaw = v
			} else {
				loginPathRaw += pathSep + v
			}
			continue
		}
		setVar(k, v)
	}

	// Enforce UTF-8 locale required by CocoaPods, Swift, and Xcode tooling under launchd.
	setVar("LANG", "en_US.UTF-8")
	setVar("LC_ALL", "en_US.UTF-8")

	var extraEnvPathRaw string
	if len(extraEnv) > 0 {
		keys := make([]string, 0, len(extraEnv))
		for k := range extraEnv {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := extraEnv[k]
			if !isValidEnvKey(k) {
				continue
			}
			if isPathKey(k, caseInsensitive) {
				if extraEnvPathRaw == "" {
					extraEnvPathRaw = v
				} else {
					extraEnvPathRaw += pathSep + v
				}
				continue
			}
			setVar(k, v)
		}
	}

	effectiveHome := strings.TrimSpace(getVar("HOME"))
	if effectiveHome == "" {
		effectiveHome = strings.TrimSpace(homeDir)
	}
	joinHomeBin := func(elems ...string) string {
		if effectiveHome == "" {
			return ""
		}
		if pathSep == ":" {
			parts := append([]string{strings.TrimRight(effectiveHome, "/")}, elems...)
			return path.Join(parts...)
		}
		parts := append([]string{effectiveHome}, elems...)
		return filepath.Join(parts...)
	}
	cargoBin := joinHomeBin(".cargo", "bin")
	localBin := joinHomeBin(".local", "bin")

	var mergedParts []string
	mergedParts = append(mergedParts, extraPath...)
	mergedParts = append(mergedParts, splitPathEnv(extraEnvPathRaw, pathSep)...)
	mergedParts = append(mergedParts, splitPathEnv(loginPathRaw, pathSep)...)
	mergedParts = append(mergedParts, standardMacPriorityPaths...)
	if cargoBin != "" {
		mergedParts = append(mergedParts, cargoBin)
	}
	if localBin != "" {
		mergedParts = append(mergedParts, localBin)
	}
	mergedParts = append(mergedParts, splitPathEnv(basePathRaw, pathSep)...)
	mergedParts = append(mergedParts, standardMacSystemPaths...)

	setVar("PATH", dedupAndJoinPaths(mergedParts, pathSep, caseInsensitive))

	return envMapToSortedSlice(vars)
}

func mergeJobEnv(baseEnv []string, overrides map[string]string) []string {
	if len(overrides) == 0 && len(baseEnv) > 0 {
		out := make([]string, len(baseEnv))
		copy(out, baseEnv)
		return out
	}

	caseInsensitive := runtime.GOOS == "windows"
	vars := make(map[string]string, len(baseEnv)+len(overrides))
	upperToKey := make(map[string]string, len(baseEnv)+len(overrides))

	setVar := func(k, v string) {
		if !isValidEnvKey(k) {
			return
		}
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

	for _, entry := range baseEnv {
		if k, v, ok := strings.Cut(entry, "="); ok {
			setVar(k, v)
		}
	}

	keys := make([]string, 0, len(overrides))
	for k := range overrides {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		setVar(k, overrides[k])
	}
	return envMapToSortedSlice(vars)
}

func isPathKey(k string, caseInsensitive bool) bool {
	if caseInsensitive {
		return strings.EqualFold(k, "PATH")
	}
	return k == "PATH"
}

func splitPathEnv(raw, pathSep string) []string {
	if raw == "" {
		return nil
	}
	if pathSep == string(os.PathListSeparator) {
		return filepath.SplitList(raw)
	}
	return strings.Split(raw, pathSep)
}

func dedupAndJoinPaths(parts []string, pathSep string, caseInsensitive bool) string {
	seen := make(map[string]struct{}, len(parts))
	dedup := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		key := p
		if caseInsensitive {
			key = strings.ToLower(p)
		}
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		dedup = append(dedup, p)
	}
	return strings.Join(dedup, pathSep)
}

func envMapToSortedSlice(vars map[string]string) []string {
	keys := make([]string, 0, len(vars))
	for k := range vars {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+vars[k])
	}
	return out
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
