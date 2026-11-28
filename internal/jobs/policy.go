package jobs

import (
	"errors"
	"path"
	"strings"
)

// ErrSudoBlocked indicates that a command attempts privilege escalation while block_sudo is enabled.
var ErrSudoBlocked = errors.New("privileged command blocked by daemon policy (block_sudo=true): ask the user to run this step directly on the Mac")

var blockedEscalationBins = map[string]struct{}{
	"sudo": {},
	"su":   {},
	"doas": {},
}

var shellWrapperBins = map[string]struct{}{
	"env":     {},
	"command": {},
	"exec":    {},
	"nohup":   {},
	"nice":    {},
	"time":    {},
	"builtin": {},
}

var nestedShellBins = map[string]struct{}{
	"sh":   {},
	"bash": {},
	"zsh":  {},
	"dash": {},
	"ksh":  {},
}

var shellPrefixKeywords = map[string]struct{}{
	"!":     {},
	"if":    {},
	"then":  {},
	"elif":  {},
	"else":  {},
	"while": {},
	"until": {},
	"do":    {},
}

// CheckSudoBlocked inspects shell command strings and explicit argv slices for privilege
// escalation (sudo, su, doas, and AppleScript "with administrator privileges") without
// false-positiving on normal words such as "pseudo", "result", or "issue".
func CheckSudoBlocked(command string, argv []string) error {
	if len(argv) > 0 {
		if err := checkArgvTokens(argv, 0); err != nil {
			return err
		}
	}

	if strings.TrimSpace(command) != "" {
		if err := checkShellCommand(command, 0); err != nil {
			return err
		}
	}
	return nil
}

func containsAdminPrivileges(s string) bool {
	if s == "" {
		return false
	}
	norm := strings.ToLower(strings.Join(strings.Fields(s), " "))
	return strings.Contains(norm, "with administrator privileges")
}

func checkShellCommand(command string, depth int) error {
	if depth > 8 || strings.TrimSpace(command) == "" {
		return nil
	}
	if containsAdminPrivileges(command) {
		return ErrSudoBlocked
	}

	tokens, subShells := tokenizeShell(command)
	for _, sub := range subShells {
		if err := checkShellCommand(sub, depth+1); err != nil {
			return err
		}
	}

	var segment []shellToken
	flush := func() error {
		if len(segment) == 0 {
			return nil
		}
		cleaned := stripRedirections(segment)
		segment = segment[:0]
		for len(cleaned) > 0 {
			if _, isKW := shellPrefixKeywords[cleaned[0]]; isKW {
				cleaned = cleaned[1:]
				continue
			}
			break
		}
		return checkArgvTokens(cleaned, depth)
	}

	for _, tok := range tokens {
		if tok.isOp {
			if err := flush(); err != nil {
				return err
			}
			continue
		}
		segment = append(segment, tok)
	}
	return flush()
}

func stripRedirections(tokens []shellToken) []string {
	out := make([]string, 0, len(tokens))
	for i := 0; i < len(tokens); i++ {
		if tokens[i].isRedir {
			if i+1 < len(tokens) && !tokens[i+1].isRedir {
				i++
			}
			continue
		}
		out = append(out, tokens[i].val)
	}
	return out
}

func checkArgvTokens(tokens []string, depth int) error {
	if depth > 8 || len(tokens) == 0 {
		return nil
	}

	i := 0
	for i < len(tokens) {
		tok := tokens[i]
		if isEnvAssignmentToken(tok) {
			i++
			continue
		}

		base := commandBaseName(tok)
		if _, blocked := blockedEscalationBins[base]; blocked {
			return ErrSudoBlocked
		}

		if _, isWrapper := shellWrapperBins[base]; isWrapper {
			i = advancePastWrapper(base, tokens, i, depth)
			if i < 0 {
				return ErrSudoBlocked
			}
			continue
		}

		if base == "osascript" {
			if containsAdminPrivileges(strings.Join(tokens[i:], " ")) {
				return ErrSudoBlocked
			}
			for _, a := range tokens[i:] {
				if containsAdminPrivileges(a) {
					return ErrSudoBlocked
				}
			}
			return nil
		}

		if base == "eval" && i+1 < len(tokens) {
			if err := checkShellCommand(strings.Join(tokens[i+1:], " "), depth+1); err != nil {
				return err
			}
			return nil
		}

		if _, isShell := nestedShellBins[base]; isShell {
			if script, ok := extractNestedShellScript(tokens[i+1:]); ok {
				if err := checkShellCommand(script, depth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return nil
}

// advancePastWrapper consumes a wrapper command and its flags/arguments, returning -1 if a nested
// command string (e.g. env -S) contains a blocked escalation command.
func advancePastWrapper(base string, tokens []string, idx int, depth int) int {
	i := idx + 1
	switch base {
	case "env":
		for i < len(tokens) {
			t := tokens[i]
			if t == "--" {
				return i + 1
			}
			if t == "-S" || t == "--split-string" || strings.HasPrefix(t, "--split-string=") {
				var script string
				if t == "-S" || t == "--split-string" {
					if i+1 < len(tokens) {
						script = tokens[i+1]
						i += 2
					} else {
						i++
					}
				} else {
					script = strings.TrimPrefix(t, "--split-string=")
					i++
				}
				if checkShellCommand(script, depth+1) != nil {
					return -1
				}
				continue
			}
			if isEnvArgTakingFlag(t) {
				if i+1 < len(tokens) {
					i += 2
				} else {
					i++
				}
				continue
			}
			if strings.HasPrefix(t, "-") && len(t) > 1 {
				i++
				continue
			}
			if isEnvAssignmentToken(t) {
				i++
				continue
			}
			break
		}
	case "exec":
		for i < len(tokens) {
			t := tokens[i]
			if t == "--" {
				return i + 1
			}
			if t == "-a" || (strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "--") && len(t) > 1 && strings.HasSuffix(t, "a")) {
				if i+1 < len(tokens) {
					i += 2
				} else {
					i++
				}
				continue
			}
			if strings.HasPrefix(t, "-") && len(t) > 1 {
				i++
				continue
			}
			break
		}
	case "nice":
		for i < len(tokens) {
			t := tokens[i]
			if t == "--" {
				return i + 1
			}
			if t == "-n" || t == "--adjustment" {
				if i+1 < len(tokens) {
					i += 2
				} else {
					i++
				}
				continue
			}
			if strings.HasPrefix(t, "-") && len(t) > 1 {
				i++
				continue
			}
			break
		}
	default:
		for i < len(tokens) {
			t := tokens[i]
			if t == "--" {
				return i + 1
			}
			if strings.HasPrefix(t, "-") && len(t) > 1 {
				i++
				continue
			}
			break
		}
	}
	return i
}

func isEnvArgTakingFlag(t string) bool {
	if t == "-u" || t == "-P" || t == "-C" || t == "--unset" || t == "--chdir" {
		return true
	}
	if strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "--") && len(t) > 1 {
		last := t[len(t)-1]
		return last == 'u' || last == 'P' || last == 'C'
	}
	return false
}

func isArgTakingShellOption(a string) bool {
	if a == "-o" || a == "+o" || a == "-O" || a == "+O" || a == "--rcfile" || a == "--init-file" {
		return true
	}
	if (strings.HasPrefix(a, "-") || strings.HasPrefix(a, "+")) && !strings.HasPrefix(a, "--") && len(a) > 1 {
		if strings.ContainsRune(a[1:], 'c') {
			return false
		}
		last := a[len(a)-1]
		return last == 'o' || last == 'O'
	}
	return false
}

func extractNestedShellScript(args []string) (string, bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return "", false
		}
		if isArgTakingShellOption(a) {
			if i+1 < len(args) {
				i++
			}
			continue
		}
		if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], 'c') {
			if i+1 < len(args) {
				return args[i+1], true
			}
			return "", false
		}
		if a == "--command" && i+1 < len(args) {
			return args[i+1], true
		}
		if !strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "+") {
			return "", false
		}
	}
	return "", false
}

func commandBaseName(tok string) string {
	norm := strings.ReplaceAll(tok, `\`, "/")
	base := path.Base(norm)
	base = strings.ToLower(base)
	return strings.TrimSuffix(base, ".exe")
}

func isEnvAssignmentToken(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return false
	}
	name := tok[:eq]
	for i := 0; i < len(name); i++ {
		c := name[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isAlpha {
			return false
		}
		if !isAlpha && !isDigit {
			return false
		}
	}
	return true
}

type shellToken struct {
	val     string
	isOp    bool
	isRedir bool
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func tokenizeShell(cmd string) ([]shellToken, []string) {
	var tokens []shellToken
	var subShells []string
	var cur strings.Builder
	hasCur := false
	curHasQuotes := false

	flushWord := func() {
		if hasCur {
			tokens = append(tokens, shellToken{val: cur.String()})
			cur.Reset()
			hasCur = false
			curHasQuotes = false
		}
	}

	inSingle := false
	inDouble := false
	n := len(cmd)
	for i := 0; i < n; i++ {
		c := cmd[i]

		if inSingle {
			if c == '\'' {
				inSingle = false
				hasCur = true
			} else {
				cur.WriteByte(c)
				hasCur = true
			}
			continue
		}

		if c == '\\' && i+1 < n {
			cur.WriteByte(cmd[i+1])
			hasCur = true
			curHasQuotes = true
			i++
			continue
		}

		if c == '$' && i+1 < n && cmd[i+1] == '(' {
			inner, endIdx := extractParenSubshell(cmd, i+2)
			if inner != "" {
				subShells = append(subShells, inner)
			}
			hasCur = true
			curHasQuotes = true
			i = endIdx
			continue
		}

		if c == '`' {
			inner, endIdx := extractBacktickSubshell(cmd, i+1)
			if inner != "" {
				subShells = append(subShells, inner)
			}
			hasCur = true
			curHasQuotes = true
			i = endIdx
			continue
		}

		if inDouble {
			if c == '"' {
				inDouble = false
				hasCur = true
			} else {
				cur.WriteByte(c)
				hasCur = true
			}
			continue
		}

		switch c {
		case '\'':
			inSingle = true
			hasCur = true
			curHasQuotes = true
		case '"':
			inDouble = true
			hasCur = true
			curHasQuotes = true
		case ' ', '\t', '\r':
			flushWord()
		case '\n', ';', '(', ')', '{', '}':
			flushWord()
			tokens = append(tokens, shellToken{val: string(c), isOp: true})
		case '&':
			flushWord()
			if i+1 < n && cmd[i+1] == '&' {
				tokens = append(tokens, shellToken{val: "&&", isOp: true})
				i++
			} else if i+1 < n && cmd[i+1] == '>' {
				if i+2 < n && cmd[i+2] == '>' {
					tokens = append(tokens, shellToken{val: "&>>", isRedir: true})
					i += 2
				} else {
					tokens = append(tokens, shellToken{val: "&>", isRedir: true})
					i++
				}
			} else {
				tokens = append(tokens, shellToken{val: "&", isOp: true})
			}
		case '|':
			flushWord()
			if i+1 < n && cmd[i+1] == '|' {
				tokens = append(tokens, shellToken{val: "||", isOp: true})
				i++
			} else {
				tokens = append(tokens, shellToken{val: "|", isOp: true})
			}
		case '<', '>':
			fdPrefix := ""
			if hasCur && !curHasQuotes && isAllDigits(cur.String()) {
				fdPrefix = cur.String()
				cur.Reset()
				hasCur = false
				curHasQuotes = false
			} else {
				flushWord()
			}
			op := string(c)
			if c == '<' && i+1 < n {
				switch cmd[i+1] {
				case '>', '&':
					op = cmd[i : i+2]
					i++
				case '<':
					if i+2 < n && (cmd[i+2] == '<' || cmd[i+2] == '-') {
						op = cmd[i : i+3]
						i += 2
					} else {
						op = "<<"
						i++
					}
				}
			} else if c == '>' && i+1 < n {
				switch cmd[i+1] {
				case '>', '|', '&':
					op = cmd[i : i+2]
					i++
				}
			}
			tokens = append(tokens, shellToken{val: fdPrefix + op, isRedir: true})
		default:
			cur.WriteByte(c)
			hasCur = true
		}
	}
	flushWord()
	return tokens, subShells
}

func extractParenSubshell(cmd string, start int) (string, int) {
	depth := 1
	inSingle := false
	inDouble := false
	for i := start; i < len(cmd); i++ {
		c := cmd[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if c == '\\' && i+1 < len(cmd) {
			i++
			continue
		}
		if inDouble {
			if c == '"' {
				inDouble = false
			}
			continue
		}
		switch c {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return cmd[start:i], i
			}
		}
	}
	return cmd[start:], len(cmd) - 1
}

func extractBacktickSubshell(cmd string, start int) (string, int) {
	for i := start; i < len(cmd); i++ {
		if cmd[i] == '\\' && i+1 < len(cmd) {
			i++
			continue
		}
		if cmd[i] == '`' {
			return cmd[start:i], i
		}
	}
	return cmd[start:], len(cmd) - 1
}
