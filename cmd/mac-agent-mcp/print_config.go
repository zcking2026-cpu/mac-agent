package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

var osExecutableFn = os.Executable

func cmdPrintConfig(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("print-config", flag.ContinueOnError)
	fs.SetOutput(stderr)
	clientFlag := fs.String("client", "", "target MCP client: antigravity, claude, cursor, codex, or generic")
	binFlag := fs.String("bin", "", "path to mac-agent-mcp executable (defaults to resolved current executable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
	}

	clientName := strings.ToLower(strings.TrimSpace(*clientFlag))
	switch clientName {
	case "antigravity", "claude", "cursor", "codex", "generic":
	default:
		return fmt.Errorf("unsupported or missing --client %q (expected one of: antigravity, claude, cursor, codex, generic)", *clientFlag)
	}

	binPath, err := resolvePrintConfigBin(*binFlag)
	if err != nil {
		return err
	}

	if clientName == "codex" {
		_, err = fmt.Fprintf(
			stdout,
			"[mcp_servers.mac-agent]\ncommand = %s\nargs = [\"serve\"]\n",
			tomlBasicString(binPath),
		)
		return err
	}

	payload := struct {
		MCPServers map[string]struct {
			Command string   `json:"command"`
			Args    []string `json:"args"`
		} `json:"mcpServers"`
	}{
		MCPServers: map[string]struct {
			Command string   `json:"command"`
			Args    []string `json:"args"`
		}{
			"mac-agent": {
				Command: binPath,
				Args:    []string{"serve"},
			},
		},
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(payload); err != nil {
		return fmt.Errorf("encode MCP JSON config: %w", err)
	}
	_, err = stdout.Write(buf.Bytes())
	return err
}

func resolvePrintConfigBin(explicit string) (string, error) {
	trimmed := strings.TrimSpace(explicit)
	if trimmed != "" {
		if isAbsOrWindowsPath(trimmed) {
			return trimmed, nil
		}
		abs, err := filepath.Abs(trimmed)
		if err != nil {
			return "", fmt.Errorf("resolve --bin %q: %w", trimmed, err)
		}
		return abs, nil
	}

	if exe, err := osExecutableFn(); err == nil && strings.TrimSpace(exe) != "" {
		if resolved, rErr := filepath.EvalSymlinks(exe); rErr == nil && strings.TrimSpace(resolved) != "" {
			return resolved, nil
		}
		return exe, nil
	}

	return defaultFallbackMCPBin(), nil
}

func defaultFallbackMCPBin() string {
	binName := "mac-agent-mcp"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	if home := strings.TrimSpace(os.Getenv("USERPROFILE")); home != "" {
		return filepath.Join(home, ".local", "bin", binName)
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		return filepath.Join(home, ".local", "bin", binName)
	}
	return filepath.Join(".local", "bin", binName)
}

func isAbsOrWindowsPath(p string) bool {
	if filepath.IsAbs(p) || strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\`) {
		return true
	}
	if len(p) >= 2 {
		c := p[0]
		if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) && p[1] == ':' {
			return true
		}
	}
	return false
}

func tomlBasicString(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 8)
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\b':
			b.WriteString(`\b`)
		case '\t':
			b.WriteString(`\t`)
		case '\n':
			b.WriteString(`\n`)
		case '\f':
			b.WriteString(`\f`)
		case '\r':
			b.WriteString(`\r`)
		default:
			if r < 0x20 || r == 0x7f {
				fmt.Fprintf(&b, `\u%04X`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}
