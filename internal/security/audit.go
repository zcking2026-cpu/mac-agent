package security

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	auditRedactedMarker = "[REDACTED]"
	maxAuditFieldBytes  = 4096
)

// AuditEntry describes a single security-relevant host, install, or signing action.
type AuditEntry struct {
	Timestamp  time.Time `json:"timestamp"`
	Action     string    `json:"action"`
	Target     string    `json:"target,omitempty"`
	Command    string    `json:"command,omitempty"`
	Argv       []string  `json:"-"`
	Outcome    string    `json:"outcome"`
	ExitCode   *int      `json:"exit_code,omitempty"`
	DurationMs int64     `json:"duration_ms,omitempty"`
	Error      string    `json:"error,omitempty"`
}

// AuditLogger appends concurrency-safe, secret-sanitized JSONL entries to <stateDir>/audit.jsonl with mode 0600.
type AuditLogger struct {
	mu   sync.Mutex
	path string
}

// NewAuditLogger constructs an AuditLogger writing to <stateDir>/audit.jsonl.
func NewAuditLogger(stateDir string) *AuditLogger {
	trimmed := strings.TrimSpace(stateDir)
	if trimmed == "" {
		return &AuditLogger{}
	}
	return &AuditLogger{
		path: filepath.Join(trimmed, "audit.jsonl"),
	}
}

// Path returns the target audit.jsonl file path.
func (a *AuditLogger) Path() string {
	if a == nil {
		return ""
	}
	return a.path
}

// Log sanitizes entry fields and atomically appends one JSON line to <stateDir>/audit.jsonl.
func (a *AuditLogger) Log(entry AuditEntry) error {
	if a == nil {
		return nil
	}
	if a.path == "" {
		return errors.New("audit logger stateDir is required")
	}

	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now().UTC()
	} else {
		entry.Timestamp = entry.Timestamp.UTC()
	}
	entry.Action = sanitizeAuditField(entry.Action)
	entry.Target = sanitizeAuditField(entry.Target)
	if len(entry.Argv) > 0 {
		entry.Command = SanitizeArgv(entry.Argv)
	} else {
		entry.Command = sanitizeAuditField(entry.Command)
	}
	entry.Outcome = sanitizeAuditField(entry.Outcome)
	entry.Error = sanitizeAuditField(entry.Error)

	line, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshal audit entry: %w", err)
	}
	line = append(line, '\n')

	a.mu.Lock()
	defer a.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(a.path), 0o700); err != nil {
		return fmt.Errorf("create audit dir: %w", err)
	}
	f, err := os.OpenFile(a.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open audit log %q: %w", a.path, err)
	}
	_, writeErr := f.Write(line)
	chmodErr := f.Chmod(0o600)
	closeErr := f.Close()

	if writeErr != nil {
		return fmt.Errorf("write audit log %q: %w", a.path, writeErr)
	}
	if chmodErr != nil {
		return fmt.Errorf("chmod audit log %q: %w", a.path, chmodErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close audit log %q: %w", a.path, closeErr)
	}
	return nil
}

var (
	reBearerToken           = regexp.MustCompile(`(?i)\bBearer\s+[^\s"';]+`)
	reSecretEnvAssign       = regexp.MustCompile(`(?i)\b([A-Z0-9_]*(?:PASSWORD|PASSPHRASE|TOKEN|SECRET|API_KEY|AUTH_KEY|SIGNING_KEY|KEYCHAIN_PASS)[A-Z0-9_]*)=("[^"]*"|'[^']*'|[^\s"';]+)`)
	reUnambiguousSecretFlag = regexp.MustCompile(`(^|[\s'"(\[{])((?i:--password|--passphrase|--token)|-P)(\s+|=)("[^"]*"|'[^']*'|[^\s"'` + "`" + `;|&)]+)`)
)

const maxShellSanitizeDepth = 4

type cmdParseState struct {
	stage              int // 0=seeking command, 1=seeking security subcmd, 2=args
	wrapper            string
	skipWrapperArg     bool
	skipRedirTarget    bool
	expectEnvSplit     bool
	isSecurity         bool
	securitySubcmd     string
	isShell            bool
	isEval             bool
	seenEvalDashDash   bool
	skipShellOptArg    bool
	expectShellScript  bool
	seenScriptDashDash bool
	expectSecret       bool
	redactRemaining    bool
}

func (st *cmdParseState) reset() {
	*st = cmdParseState{}
}

// advanceCommandContext updates command/wrapper/shell/security classification for a non-secret token.
// Returns true if the token was consumed by command-header parsing (wrapper/options/executable/subcmd)
// and should not be interpreted as a secret flag or nested shell script.
func (st *cmdParseState) advanceCommandContext(tok string) bool {
	if st.stage == 0 {
		if st.skipWrapperArg {
			st.skipWrapperArg = false
			return true
		}
		if st.wrapper != "" {
			if tok == "--" {
				st.wrapper = ""
				return true
			}
			if st.wrapper == "env" && isEnvSplitFlag(tok) {
				st.expectEnvSplit = true
				return true
			}
			if wrapperOptionTakesArg(st.wrapper, tok) {
				st.skipWrapperArg = true
				return true
			}
			if strings.HasPrefix(tok, "-") {
				return true
			}
			if st.wrapper == "env" && isPlainEnvAssignment(tok) {
				return true
			}
			st.wrapper = ""
		}
		if isShellCommandIntroducer(tok) {
			return true
		}
		if isPlainEnvAssignment(tok) {
			return true
		}
		base := commandBaseName(tok)
		if isWrapperCommand(base) {
			st.wrapper = strings.ToLower(base)
			return true
		}
		st.isSecurity = strings.EqualFold(base, "security")
		st.isShell = isShellCommand(base)
		st.isEval = strings.EqualFold(base, "eval")
		if st.isSecurity {
			st.stage = 1
		} else {
			st.stage = 2
		}
		return true
	}

	if st.stage == 1 && st.isSecurity && !strings.HasPrefix(tok, "-") {
		st.securitySubcmd = strings.ToLower(tok)
		st.stage = 2
		return true
	}
	return false
}

// SanitizeArgv redacts secret arguments using exact argv token boundaries before joining
// them into a single-line audit summary, preventing shell metacharacters inside argv
// values (such as '&' or '|') from splitting secret tokens.
func SanitizeArgv(argv []string) string {
	if len(argv) == 0 {
		return ""
	}
	out := make([]string, len(argv))
	var st cmdParseState

	for i, raw := range argv {
		tok := strings.NewReplacer("\r", " ", "\n", " ", "\x00", "").Replace(raw)
		if st.expectSecret {
			out[i] = auditRedactedMarker
			st.expectSecret = false
			continue
		}
		if st.redactRemaining {
			out[i] = auditRedactedMarker
			continue
		}
		if st.skipShellOptArg {
			st.skipShellOptArg = false
			out[i] = sanitizePlainArgToken(tok)
			continue
		}
		if st.expectEnvSplit {
			st.expectEnvSplit = false
			st.wrapper = ""
			sanitized, nextState := sanitizeEnvSplitString(raw, 1)
			sanitized = strings.NewReplacer("\r", " ", "\n", " ", "\x00", "").Replace(sanitized)
			out[i] = sanitizePlainArgToken(sanitized)
			st.applyTrailingState(nextState)
			continue
		}
		if st.expectShellScript {
			if !st.seenScriptDashDash {
				if tok == "--" || tok == "-" {
					st.seenScriptDashDash = true
					out[i] = tok
					continue
				}
				if st.isShell && isShellOptionToken(tok) {
					if shellOptionTakesArg(tok) {
						st.skipShellOptArg = true
					}
					out[i] = tok
					continue
				}
			}
			out[i] = sanitizeAuditFieldDepth(raw, 1)
			st.expectShellScript = false
			st.seenScriptDashDash = false
			st.isShell = false
			continue
		}

		if st.stage == 0 && st.wrapper == "env" && !st.skipWrapperArg {
			if prefix, operand, ok := splitInlineEnvSplitFlag(raw); ok {
				st.wrapper = ""
				sanitized, nextState := sanitizeEnvSplitString(operand, 1)
				sanitized = strings.NewReplacer("\r", " ", "\n", " ", "\x00", "").Replace(sanitized)
				out[i] = prefix + sanitizePlainArgToken(sanitized)
				st.applyTrailingState(nextState)
				continue
			}
		}
		if st.stage == 0 && !st.skipWrapperArg {
			if prefix, ok := splitSecretEnvAssignment(tok); ok {
				out[i] = prefix + auditRedactedMarker
				continue
			}
		}
		if st.advanceCommandContext(tok) {
			out[i] = tok
			continue
		}

		if st.isShell {
			takesArg := shellOptionTakesArg(tok)
			isCmdFlag := isShellCommandFlag(tok)
			if takesArg || isCmdFlag {
				if takesArg {
					st.skipShellOptArg = true
				}
				if isCmdFlag {
					st.expectShellScript = true
				}
				out[i] = tok
				continue
			}
			if !isShellOptionToken(tok) {
				st.isShell = false
			}
		}

		if st.isEval {
			if tok == "--" && !st.seenEvalDashDash {
				st.seenEvalDashDash = true
				out[i] = tok
				continue
			}
			joinedEval := strings.Join(argv[i:], " ")
			out[i] = sanitizeAuditFieldDepth(joinedEval, 1)
			out = out[:i+1]
			break
		}

		if strings.EqualFold(tok, "bearer") {
			out[i] = tok
			st.expectSecret = true
			continue
		}
		if isSecretFlagToken(tok, st.isSecurity, st.securitySubcmd) {
			out[i] = tok
			st.expectSecret = true
			continue
		}
		if prefix, ok := splitSecretFlagEquals(tok, st.isSecurity, st.securitySubcmd); ok {
			out[i] = prefix + auditRedactedMarker
			continue
		}
		if prefix, ok := splitSecretEnvAssignment(tok); ok {
			out[i] = prefix + auditRedactedMarker
			continue
		}
		// Ordinary argv arguments are NOT shell commands: scrub unambiguous inline credentials
		// without reparsing benign shell punctuation (such as ';' or '-p') inside literal strings.
		out[i] = sanitizePlainArgToken(tok)
	}

	joined := strings.TrimSpace(strings.Join(out, " "))
	if len(joined) > maxAuditFieldBytes {
		joined = joined[:maxAuditFieldBytes]
	}
	return joined
}

func sanitizePlainArgToken(tok string) string {
	cleaned := reBearerToken.ReplaceAllString(tok, "Bearer "+auditRedactedMarker)
	cleaned = reSecretEnvAssign.ReplaceAllString(cleaned, "$1="+auditRedactedMarker)
	cleaned = redactUnambiguousSecretFlags(cleaned)
	return cleaned
}

func sanitizeAuditField(s string) string {
	return sanitizeAuditFieldDepth(s, 0)
}

func sanitizeAuditFieldDepth(s string, depth int) string {
	if s == "" {
		return ""
	}
	cleaned := strings.ReplaceAll(s, "\x00", "")
	// Run shell-aware redaction BEFORE flattening newlines so newline-separated commands
	// keep distinct command boundaries for scoped macOS `security` subcommand rules.
	cleaned = sanitizeShellWordsDepth(cleaned, depth)
	cleaned = strings.NewReplacer("\r", " ", "\n", " ").Replace(cleaned)
	cleaned = reBearerToken.ReplaceAllString(cleaned, "Bearer "+auditRedactedMarker)
	cleaned = reSecretEnvAssign.ReplaceAllString(cleaned, "$1="+auditRedactedMarker)
	cleaned = redactUnambiguousSecretFlags(cleaned)
	if len(cleaned) > maxAuditFieldBytes {
		cleaned = cleaned[:maxAuditFieldBytes]
	}
	return strings.TrimSpace(cleaned)
}

func redactUnambiguousSecretFlags(s string) string {
	matches := reUnambiguousSecretFlag.FindAllStringSubmatchIndex(s, -1)
	if len(matches) == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	last := 0
	for _, m := range matches {
		// Groups: 1=lead, 2=flag, 3=sep, 4=val
		val := s[m[8]:m[9]]
		if val == auditRedactedMarker {
			continue
		}
		b.WriteString(s[last:m[0]])
		b.WriteString(s[m[2]:m[3]]) // lead
		b.WriteString(s[m[4]:m[5]]) // flag
		if s[m[6]:m[7]] == "=" {
			b.WriteByte('=')
		} else {
			b.WriteByte(' ')
		}
		b.WriteString(auditRedactedMarker)
		last = m[1]
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

type shellToken struct {
	start                 int
	end                   int
	isSep                 bool
	isRedirOp             bool
	isHeredocBody         bool
	heredocExpand         bool
	isEmptyUnquotedCmdSub bool
	unquoted              string
}

func sanitizeShellWordsDepth(s string, depth int) string {
	out, _ := sanitizeShellWordsWithState(s, depth)
	return out
}

func sanitizeShellWordsWithState(s string, depth int) (string, cmdParseState) {
	return sanitizeWordsWithState(s, depth, true)
}

func sanitizeWordsWithState(s string, depth int, splitOnShellOps bool) (string, cmdParseState) {
	if depth > maxShellSanitizeDepth {
		return auditRedactedMarker, cmdParseState{redactRemaining: true}
	}
	tokens := lexShellTokens(s, splitOnShellOps)
	if len(tokens) == 0 {
		return s, cmdParseState{}
	}

	var b strings.Builder
	b.Grow(len(s))
	last := 0

	var st cmdParseState

	for idx := 0; idx < len(tokens); idx++ {
		tok := tokens[idx]
		if tok.isSep {
			st.reset()
			continue
		}
		if splitOnShellOps {
			if tok.isHeredocBody {
				if tok.heredocExpand {
					rawBody := s[tok.start:tok.end]
					if mayContainSubstitution(rawBody) {
						if subSanitized := sanitizeHeredocBody(rawBody, depth+1); subSanitized != rawBody {
							b.WriteString(s[last:tok.start])
							b.WriteString(subSanitized)
							last = tok.end
						}
					}
				}
				continue
			}
			if tok.isRedirOp {
				st.skipRedirTarget = true
				continue
			}
			if st.skipRedirTarget {
				st.skipRedirTarget = false
				rawTok := s[tok.start:tok.end]
				preRaw, preUnq := sanitizeOuterSubstitutionsBeforeDecode(rawTok, tok.unquoted, depth+1, splitOnShellOps)
				if cleaned := sanitizePlainArgToken(preUnq); cleaned != preUnq {
					b.WriteString(s[last:tok.start])
					b.WriteString(rewrapSanitizedToken(preRaw, cleaned))
					last = tok.end
				} else if preRaw != rawTok {
					b.WriteString(s[last:tok.start])
					b.WriteString(preRaw)
					last = tok.end
				}
				continue
			}
			if tok.isEmptyUnquotedCmdSub {
				continue
			}
		}

		var replacement string
		replaced := false

		if st.expectSecret {
			replacement = auditRedactedMarker
			replaced = true
			st.expectSecret = false
		} else if st.redactRemaining {
			replacement = auditRedactedMarker
			replaced = true
		} else if st.skipShellOptArg {
			st.skipShellOptArg = false
		} else if st.expectEnvSplit {
			st.expectEnvSplit = false
			st.wrapper = ""
			rawTok := s[tok.start:tok.end]
			preRaw, preUnq := sanitizeOuterSubstitutionsBeforeDecode(rawTok, tok.unquoted, depth+1, splitOnShellOps)
			sanitizedInner, nextState := sanitizeEnvSplitString(preUnq, depth+1)
			st.applyTrailingState(nextState)
			if sanitizedInner != preUnq {
				replacement = rewrapSanitizedToken(preRaw, sanitizedInner)
				replaced = true
			} else if preRaw != rawTok {
				replacement = preRaw
				replaced = true
			}
		} else if st.expectShellScript {
			if !st.seenScriptDashDash {
				if tok.unquoted == "--" || tok.unquoted == "-" {
					st.seenScriptDashDash = true
					continue
				}
				if st.isShell && isShellOptionToken(tok.unquoted) {
					if shellOptionTakesArg(tok.unquoted) {
						st.skipShellOptArg = true
					}
					continue
				}
			}
			st.expectShellScript = false
			st.seenScriptDashDash = false
			st.isShell = false
			rawTok := s[tok.start:tok.end]
			preRaw, preUnq := sanitizeOuterSubstitutionsBeforeDecode(rawTok, tok.unquoted, depth+1, splitOnShellOps)
			sanitizedInner := sanitizeShellWordsDepth(preUnq, depth+1)
			if sanitizedInner != preUnq {
				replacement = rewrapSanitizedToken(preRaw, sanitizedInner)
				replaced = true
			} else if preRaw != rawTok {
				replacement = preRaw
				replaced = true
			}
		} else if st.isEval {
			if tok.unquoted == "--" && !st.seenEvalDashDash {
				st.seenEvalDashDash = true
				continue
			}
			var operandParts []string
			var redirParts []string
			firstStart := tok.start
			lastEnd := tok.end
			anyPreChanged := false
			singleOpRaw := ""
			skipNextRedir := false
			endIdx := idx
			for k := idx; k < len(tokens); k++ {
				t := tokens[k]
				if t.isSep {
					break
				}
				endIdx = k + 1
				lastEnd = t.end
				if splitOnShellOps {
					if t.isHeredocBody {
						rawBody := s[t.start:t.end]
						if t.heredocExpand && mayContainSubstitution(rawBody) {
							if sub := sanitizeHeredocBody(rawBody, depth+1); sub != rawBody {
								rawBody = sub
								anyPreChanged = true
							}
						}
						redirParts = append(redirParts, rawBody)
						continue
					}
					if t.isRedirOp {
						skipNextRedir = true
						redirParts = append(redirParts, s[t.start:t.end])
						continue
					}
					if skipNextRedir {
						skipNextRedir = false
						rawRedir := s[t.start:t.end]
						preR, preU := sanitizeOuterSubstitutionsBeforeDecode(rawRedir, t.unquoted, depth+1, splitOnShellOps)
						if cleaned := sanitizePlainArgToken(preU); cleaned != preU {
							preR = rewrapSanitizedToken(preR, cleaned)
							anyPreChanged = true
						} else if preR != rawRedir {
							anyPreChanged = true
						}
						redirParts = append(redirParts, preR)
						continue
					}
					if t.isEmptyUnquotedCmdSub {
						continue
					}
				}
				rawOp := s[t.start:t.end]
				preRaw, preUnq := sanitizeOuterSubstitutionsBeforeDecode(rawOp, t.unquoted, depth+1, splitOnShellOps)
				if preRaw != rawOp {
					anyPreChanged = true
				}
				if len(operandParts) == 0 {
					singleOpRaw = preRaw
				}
				operandParts = append(operandParts, preUnq)
			}
			joined := strings.Join(operandParts, " ")
			sanitizedInner := sanitizeShellWordsDepth(joined, depth+1)
			if sanitizedInner != joined || anyPreChanged {
				b.WriteString(s[last:firstStart])
				if len(redirParts) == 0 && len(operandParts) == 1 {
					b.WriteString(rewrapSanitizedToken(singleOpRaw, sanitizedInner))
				} else {
					b.WriteString(sanitizedInner)
					for _, rp := range redirParts {
						b.WriteByte(' ')
						b.WriteString(rp)
					}
				}
				last = lastEnd
			}
			st.isEval = false
			st.seenEvalDashDash = false
			idx = endIdx - 1
			continue
		} else if st.stage == 0 && st.wrapper == "env" && !st.skipWrapperArg {
			if prefix, operand, ok := splitInlineEnvSplitFlag(tok.unquoted); ok {
				st.wrapper = ""
				rawTok := s[tok.start:tok.end]
				preRaw, preUnq := sanitizeOuterSubstitutionsBeforeDecode(rawTok, tok.unquoted, depth+1, splitOnShellOps)
				if _, preOperand, ok2 := splitInlineEnvSplitFlag(preUnq); ok2 {
					operand = preOperand
				}
				sanitizedInner, nextState := sanitizeEnvSplitString(operand, depth+1)
				st.applyTrailingState(nextState)
				if sanitizedInner != operand {
					replacement = rewrapInlineFlagValue(preRaw, prefix, sanitizedInner)
					replaced = true
				} else if preRaw != rawTok {
					replacement = preRaw
					replaced = true
				}
			} else if prefix, ok := splitSecretEnvAssignment(tok.unquoted); ok {
				replacement = prefix + auditRedactedMarker
				replaced = true
			} else {
				_ = st.advanceCommandContext(tok.unquoted)
			}
		} else if st.stage == 0 && !st.skipWrapperArg {
			if prefix, ok := splitSecretEnvAssignment(tok.unquoted); ok {
				replacement = prefix + auditRedactedMarker
				replaced = true
			} else {
				_ = st.advanceCommandContext(tok.unquoted)
			}
		} else if !st.advanceCommandContext(tok.unquoted) {
			handledShellFlag := false
			if st.isShell {
				takesArg := shellOptionTakesArg(tok.unquoted)
				isCmdFlag := isShellCommandFlag(tok.unquoted)
				if takesArg || isCmdFlag {
					if takesArg {
						st.skipShellOptArg = true
					}
					if isCmdFlag {
						st.expectShellScript = true
					}
					handledShellFlag = true
				} else if !isShellOptionToken(tok.unquoted) {
					st.isShell = false
				}
			}

			if !handledShellFlag {
				if strings.EqualFold(tok.unquoted, "bearer") {
					st.expectSecret = true
				} else if isSecretFlagToken(tok.unquoted, st.isSecurity, st.securitySubcmd) {
					st.expectSecret = true
				} else if prefix, ok := splitSecretFlagEquals(tok.unquoted, st.isSecurity, st.securitySubcmd); ok {
					replacement = prefix + auditRedactedMarker
					replaced = true
				} else if prefix, ok := splitSecretEnvAssignment(tok.unquoted); ok {
					replacement = prefix + auditRedactedMarker
					replaced = true
				}
			}
		}

		if !replaced {
			rawTok := s[tok.start:tok.end]
			preRaw, preUnq := sanitizeOuterSubstitutionsBeforeDecode(rawTok, tok.unquoted, depth+1, splitOnShellOps)
			if cleaned := sanitizePlainArgToken(preUnq); cleaned != preUnq {
				replacement = rewrapSanitizedToken(preRaw, cleaned)
				replaced = true
			} else if preRaw != rawTok {
				replacement = preRaw
				replaced = true
			}
		}

		if replaced {
			b.WriteString(s[last:tok.start])
			b.WriteString(replacement)
			last = tok.end
		}
	}

	if last == 0 {
		return s, st
	}
	b.WriteString(s[last:])
	return b.String(), st
}

func (st *cmdParseState) applyTrailingState(next cmdParseState) {
	st.stage = next.stage
	st.wrapper = next.wrapper
	st.skipWrapperArg = next.skipWrapperArg
	st.skipRedirTarget = next.skipRedirTarget
	st.expectEnvSplit = next.expectEnvSplit
	st.isSecurity = next.isSecurity
	st.securitySubcmd = next.securitySubcmd
	st.isShell = next.isShell
	st.isEval = next.isEval
	st.seenEvalDashDash = next.seenEvalDashDash
	st.skipShellOptArg = next.skipShellOptArg
	st.expectShellScript = next.expectShellScript
	st.seenScriptDashDash = next.seenScriptDashDash
	st.expectSecret = next.expectSecret
	st.redactRemaining = next.redactRemaining
}

func sanitizeEnvSplitString(operand string, depth int) (string, cmdParseState) {
	const prefix = "env "
	// BSD/macOS `env -S` splits only on whitespace/quotes/escapes; shell operators
	// like '&', '|', and ';' are literal characters inside operands, not command separators.
	sanitized, st := sanitizeWordsWithState(prefix+operand, depth, false)
	if strings.HasPrefix(sanitized, prefix) {
		return sanitized[len(prefix):], st
	}
	return sanitized, st
}

func rewrapInlineFlagValue(rawTok, prefix, sanitizedInner string) string {
	if strings.HasPrefix(rawTok, prefix) {
		rest := rawTok[len(prefix):]
		return prefix + rewrapSanitizedToken(rest, sanitizedInner)
	}
	return prefix + sanitizedInner
}

func mayContainSubstitution(raw string) bool {
	return strings.Contains(raw, "$(") ||
		strings.ContainsRune(raw, '`') ||
		strings.Contains(raw, "<(") ||
		strings.Contains(raw, ">(") ||
		(strings.ContainsRune(raw, '\\') && strings.ContainsRune(raw, '('))
}

func sanitizeOuterSubstitutionsBeforeDecode(rawTok, decoded string, depth int, splitOnShellOps bool) (string, string) {
	if !mayContainSubstitution(rawTok) {
		return rawTok, decoded
	}
	preRaw := sanitizeEmbeddedSubstitutions(rawTok, depth)
	if preRaw == rawTok {
		return rawTok, decoded
	}
	toks := lexShellTokens(preRaw, splitOnShellOps)
	if len(toks) == 1 && !toks[0].isSep && !toks[0].isRedirOp {
		return preRaw, toks[0].unquoted
	}
	return preRaw, decoded
}

// sanitizeEmbeddedSubstitutions sanitizes $(...), `...`, <(...), and >(...) substitutions
// across unquoted and double-quoted segments of a shell word while leaving single-quoted segments literal.
func sanitizeEmbeddedSubstitutions(raw string, depth int) string {
	if depth > maxShellSanitizeDepth {
		return auditRedactedMarker
	}
	var b strings.Builder
	b.Grow(len(raw))
	var ps parenScanner
	n := len(raw)
	i := 0
	for i < n {
		switch raw[i] {
		case '\\':
			if i+1 < n {
				b.WriteString(raw[i : i+2])
				i += 2
			} else {
				b.WriteByte(raw[i])
				i++
			}
		case '\'':
			start := i
			i++
			for i < n && raw[i] != '\'' {
				i++
			}
			if i < n {
				i++
			}
			b.WriteString(raw[start:i])
		case '"':
			b.WriteByte('"')
			i++
			for i < n && raw[i] != '"' {
				if raw[i] == '\\' && i+1 < n {
					b.WriteString(raw[i : i+2])
					i += 2
					continue
				}
				if openLen, ok := matchOpSkippingContinuations(raw, i, "$("); ok && !(i+openLen < n && raw[i+openLen] == '(') {
					end := ps.findMatchingParen(raw, i+openLen)
					if end >= i+openLen {
						inner := raw[i+openLen : end]
						b.WriteString(raw[i : i+openLen])
						if inner != "" {
							b.WriteString(sanitizeShellWordsDepth(inner, depth))
						}
						b.WriteByte(')')
						i = end + 1
						continue
					}
				}
				if raw[i] == '`' {
					end := ps.findClosingBacktick(raw, i+1)
					if end >= i+1 {
						inner := raw[i+1 : end]
						b.WriteByte('`')
						if inner != "" {
							b.WriteString(sanitizeShellWordsDepth(inner, depth))
						}
						b.WriteByte('`')
						i = end + 1
						continue
					}
				}
				b.WriteByte(raw[i])
				i++
			}
			if i < n && raw[i] == '"' {
				b.WriteByte('"')
				i++
			}
		case '$':
			if openLen, ok := matchOpSkippingContinuations(raw, i, "$("); ok && !(i+openLen < n && raw[i+openLen] == '(') {
				if end := ps.findMatchingParen(raw, i+openLen); end >= i+openLen {
					inner := raw[i+openLen : end]
					b.WriteString(raw[i : i+openLen])
					if inner != "" {
						b.WriteString(sanitizeShellWordsDepth(inner, depth))
					}
					b.WriteByte(')')
					i = end + 1
					continue
				}
			}
			b.WriteByte(raw[i])
			i++
		case '`':
			if end := ps.findClosingBacktick(raw, i+1); end >= i+1 {
				inner := raw[i+1 : end]
				b.WriteByte('`')
				if inner != "" {
					b.WriteString(sanitizeShellWordsDepth(inner, depth))
				}
				b.WriteByte('`')
				i = end + 1
				continue
			}
			b.WriteByte(raw[i])
			i++
		case '<', '>':
			if openLen, ok := matchProcessSubOpen(raw, i); ok {
				if end := ps.findMatchingParen(raw, i+openLen); end >= i+openLen {
					inner := raw[i+openLen : end]
					b.WriteString(raw[i : i+openLen])
					if inner != "" {
						b.WriteString(sanitizeShellWordsDepth(inner, depth))
					}
					b.WriteByte(')')
					i = end + 1
					continue
				}
			}
			b.WriteByte(raw[i])
			i++
		default:
			b.WriteByte(raw[i])
			i++
		}
	}
	return b.String()
}

type heredocSpec struct {
	delim     string
	stripTabs bool
	quoted    bool
}

type heredocLineSpan struct {
	start int
	next  int
}

type heredocLineIndex struct {
	source       string
	byMode       [4]map[string][]heredocLineSpan
	logicalSpans []heredocLineSpan
}

func hasOddTrailingBackslashes(s string, end int) bool {
	count := 0
	for k := end - 1; k >= 0 && s[k] == '\\'; k-- {
		count++
	}
	return count%2 == 1
}

func readUnquotedHeredocLogicalLine(s string, start int, ps *parenScanner) (logical string, logicalStart, nextPos int) {
	n := len(s)
	logicalStart = start
	pos := start
	var buf strings.Builder
	usedBuf := false
	for pos < n {
		segStart := pos
		for pos < n && s[pos] != '\n' {
			ps.step()
			pos++
		}
		segEnd := pos
		hasLF := pos < n && s[pos] == '\n'
		if hasLF {
			ps.step()
			pos++
		}
		if hasLF && hasOddTrailingBackslashes(s, segEnd) {
			usedBuf = true
			buf.WriteString(s[segStart : segEnd-1])
			continue
		}
		if usedBuf {
			buf.WriteString(s[segStart:segEnd])
			return buf.String(), logicalStart, pos
		}
		return s[segStart:segEnd], logicalStart, pos
	}
	if usedBuf {
		return buf.String(), logicalStart, pos
	}
	return "", logicalStart, pos
}

func buildHeredocLineIndex(s string, ps *parenScanner) *heredocLineIndex {
	idx := &heredocLineIndex{source: s}
	for m := range idx.byMode {
		idx.byMode[m] = make(map[string][]heredocLineSpan)
	}
	n := len(s)
	// Mode 0/1: physical lines (quoted here-documents, raw and leading-tab-stripped).
	for pos := 0; pos < n; {
		lineStart := pos
		for pos < n && s[pos] != '\n' {
			ps.step()
			pos++
		}
		line := s[lineStart:pos]
		nextPos := pos
		if nextPos < n && s[nextPos] == '\n' {
			ps.step()
			nextPos++
		}
		span := heredocLineSpan{start: lineStart, next: nextPos}
		idx.byMode[0][line] = append(idx.byMode[0][line], span)
		trimmed := strings.TrimLeft(line, "\t")
		idx.byMode[1][trimmed] = append(idx.byMode[1][trimmed], span)
		pos = nextPos
	}
	// Mode 2/3: logical lines joining odd-trailing-backslash continuations (unquoted here-documents).
	for pos := 0; pos < n; {
		logical, logicalStart, nextPos := readUnquotedHeredocLogicalLine(s, pos, ps)
		span := heredocLineSpan{start: logicalStart, next: nextPos}
		idx.logicalSpans = append(idx.logicalSpans, span)
		idx.byMode[2][logical] = append(idx.byMode[2][logical], span)
		trimmed := strings.TrimLeft(logical, "\t")
		idx.byMode[3][trimmed] = append(idx.byMode[3][trimmed], span)
		pos = nextPos
	}
	return idx
}

// matchUnquotedLogicalLineBounded checks whether the unquoted logical line starting at start
// equals hd.delim (stripping leading tabs when hd.stripTabs) while bounding work to at most
// len(hd.delim)+1 non-tab bytes plus any leading tabs.
func matchUnquotedLogicalLineBounded(s string, start, limit int, hd heredocSpec, ps *parenScanner) bool {
	pos := start
	leadingTabs := hd.stripTabs
	matched := 0
	delimLen := len(hd.delim)
	for pos < limit {
		segStart := pos
		for pos < limit && s[pos] != '\n' {
			ps.step()
			pos++
			if !leadingTabs && (pos-segStart)+matched > delimLen+2 {
				return false
			}
		}
		segEnd := pos
		hasLF := pos < limit && s[pos] == '\n'
		if hasLF {
			ps.step()
			pos++
		}
		cont := hasLF && hasOddTrailingBackslashes(s, segEnd)
		pieceEnd := segEnd
		if cont {
			pieceEnd--
		}
		piece := s[segStart:pieceEnd]
		if leadingTabs {
			piece = strings.TrimLeft(piece, "\t")
			if len(piece) > 0 {
				leadingTabs = false
			}
		}
		if matched+len(piece) > delimLen || hd.delim[matched:matched+len(piece)] != piece {
			return false
		}
		matched += len(piece)
		if !cont {
			return matched == delimLen
		}
	}
	return matched == delimLen
}

func (idx *heredocLineIndex) findDelimiter(s string, bodyStart int, hd heredocSpec, ps *parenScanner) (bodyEnd, nextPos int) {
	n := len(s)
	searchFrom := bodyStart
	if !hd.quoted && searchFrom > 0 && s[searchFrom-1] == '\n' && hasOddTrailingBackslashes(s, searchFrom-1) {
		// Find the Pass-2 logical span covering searchFrom so we jump to its end in O(1)
		// without rescanning long backslash-continuation chains.
		lo, hi := 0, len(idx.logicalSpans)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			if idx.logicalSpans[mid].next <= searchFrom {
				lo = mid + 1
			} else {
				hi = mid
			}
		}
		enclosingEnd := n
		if lo < len(idx.logicalSpans) {
			enclosingEnd = idx.logicalSpans[lo].next
		}
		if matchUnquotedLogicalLineBounded(s, searchFrom, enclosingEnd, hd, ps) {
			return searchFrom, enclosingEnd
		}
		searchFrom = enclosingEnd
		if searchFrom >= n {
			return n, n
		}
	}
	mode := 0
	if !hd.quoted {
		mode += 2
	}
	if hd.stripTabs {
		mode++
	}
	spans := idx.byMode[mode][hd.delim]
	lo, hi := 0, len(spans)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if spans[mid].start < searchFrom {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	if lo < len(spans) {
		return spans[lo].start, spans[lo].next
	}
	return n, n
}

// consumeHeredocBody scans lines starting at bodyStart until a line matches hd.delim
// (joining unquoted backslash-LF continuations into logical lines when !hd.quoted, and
// stripping leading tabs when hd.stripTabs is true) or EOF, returning the body's raw
// end offset and the offset immediately after the delimiter line's LF (or len(s) on EOF).
// When called multiple times on the same parenScanner, a one-pass line index keeps
// cumulative delimiter lookups O(n) even across repeated unterminated here-documents.
func consumeHeredocBody(s string, bodyStart int, hd heredocSpec, ps *parenScanner) (bodyEnd, nextPos int) {
	n := len(s)
	if bodyStart >= n {
		return n, n
	}
	if ps != nil {
		ps.heredocCalls++
		if ps.heredocCalls >= 2 {
			if ps.heredocIndex == nil || ps.heredocIndex.source != s {
				ps.heredocIndex = buildHeredocLineIndex(s, ps)
			}
			return ps.heredocIndex.findDelimiter(s, bodyStart, hd, ps)
		}
	}
	pos := bodyStart
	for pos < n {
		var line string
		var lineStart int
		if hd.quoted {
			lineStart = pos
			for pos < n && s[pos] != '\n' {
				ps.step()
				pos++
			}
			line = s[lineStart:pos]
			if pos < n && s[pos] == '\n' {
				ps.step()
				pos++
			}
		} else {
			line, lineStart, pos = readUnquotedHeredocLogicalLine(s, pos, ps)
		}
		cmp := line
		if hd.stripTabs {
			cmp = strings.TrimLeft(cmp, "\t")
		}
		if cmp == hd.delim {
			return lineStart, pos
		}
	}
	return n, n
}

// sanitizeHeredocBody sanitizes active $(...) and `...` substitutions inside an unquoted
// here-document body, where single/double quotes are literal body bytes and \$, \`, \\,
// and \<LF> follow POSIX here-document escaping rules.
func sanitizeHeredocBody(raw string, depth int) string {
	if depth > maxShellSanitizeDepth {
		return auditRedactedMarker
	}
	var b strings.Builder
	b.Grow(len(raw))
	var ps parenScanner
	n := len(raw)
	i := 0
	for i < n {
		switch raw[i] {
		case '\\':
			if i+1 < n && (raw[i+1] == '$' || raw[i+1] == '`' || raw[i+1] == '\\' || raw[i+1] == '\n') {
				b.WriteString(raw[i : i+2])
				i += 2
				continue
			}
			b.WriteByte('\\')
			i++
		case '$':
			if openLen, ok := matchOpSkippingContinuations(raw, i, "$("); ok && !(i+openLen < n && raw[i+openLen] == '(') {
				if end := ps.findMatchingParen(raw, i+openLen); end >= i+openLen {
					inner := raw[i+openLen : end]
					b.WriteString(raw[i : i+openLen])
					if inner != "" {
						b.WriteString(sanitizeShellWordsDepth(inner, depth))
					}
					b.WriteByte(')')
					i = end + 1
					continue
				}
			}
			b.WriteByte('$')
			i++
		case '`':
			if end := ps.findClosingBacktick(raw, i+1); end >= i+1 {
				inner := raw[i+1 : end]
				b.WriteByte('`')
				if inner != "" {
					b.WriteString(sanitizeShellWordsDepth(inner, depth))
				}
				b.WriteByte('`')
				i = end + 1
				continue
			}
			b.WriteByte('`')
			i++
		default:
			b.WriteByte(raw[i])
			i++
		}
	}
	return b.String()
}

type caseParsePhase int

const (
	caseWaitWord caseParsePhase = iota
	caseWaitIn
	casePattern
	caseBody
)

type caseFrame struct {
	entryDepth      int
	phase           caseParsePhase
	sawPatternToken bool
	extglobDepth    int
}

type parenResumeMode uint8

const (
	resumeNormal parenResumeMode = iota
	resumeWord
	resumeDoubleQuote
)

type parenFrame struct {
	start      int
	resumeMode parenResumeMode
}

type parenScanner struct {
	cache           map[int]int
	noBacktickFrom  int
	noBacktickUntil int
	heredocCalls    int
	heredocIndex    *heredocLineIndex
	steps           int
}

func (ps *parenScanner) record(start, end int) {
	if ps == nil {
		return
	}
	if ps.cache == nil {
		ps.cache = make(map[int]int)
	}
	ps.cache[start] = end
}

func (ps *parenScanner) step() {
	if ps != nil {
		ps.steps++
	}
}

func (ps *parenScanner) findClosingBacktick(s string, start int) int {
	if ps != nil && ps.noBacktickUntil > 0 && start >= ps.noBacktickFrom && start < ps.noBacktickUntil {
		return -1
	}
	for i := start; i < len(s); i++ {
		ps.step()
		if s[i] == '\\' && i+1 < len(s) {
			i++
			continue
		}
		if s[i] == '`' {
			return i
		}
	}
	if ps != nil && len(s) > start {
		if ps.noBacktickUntil == 0 || start < ps.noBacktickFrom {
			ps.noBacktickFrom = start
		}
		if len(s) > ps.noBacktickUntil {
			ps.noBacktickUntil = len(s)
		}
	}
	return -1
}

func matchExtglobOpen(s string, i int) (int, bool) {
	switch s[i] {
	case '?', '*', '+', '@', '!':
		return matchOpSkippingContinuations(s, i, string([]byte{s[i], '('}))
	default:
		return 0, false
	}
}

// findMatchingParen locates the closing ')' for a substitution starting at s[start:]
// in a single iterative pass (no recursion), tracking POSIX `case ... in ... esac` frames
// (including Bash extended globs) and memoizing both matched and unmatched nested openers
// so repeated lookups stay O(n). In POSIX sh/bash/zsh, '[' is an ordinary word character
// (not a quoting construct), so ')' inside bracket globs must be quoted or escaped and is
// handled directly by the quote/escape branches without speculative forward scanning.
func (ps *parenScanner) findMatchingParen(s string, start int) int {
	if ps != nil && ps.cache != nil {
		if end, ok := ps.cache[start]; ok {
			return end
		}
	}
	n := len(s)
	parenStack := []parenFrame{{start: start, resumeMode: resumeNormal}}
	atCmdStart := true
	var caseStack []caseFrame
	resume := resumeNormal
	expectHeredocDelim := false
	expectHeredocStripTabs := false
	var pendingHeredocs []heredocSpec

	i := start
	for i < n {
		ps.step()
		if resume == resumeNormal {
			c := s[i]
			if c == ' ' || c == '\t' {
				i++
				continue
			}
			if contLen := lineContinuationLen(s, i); contLen > 0 {
				i += contLen
				continue
			}
			if c == '#' {
				for i < n && s[i] != '\n' {
					ps.step()
					i++
				}
				continue
			}
			if c == '\n' {
				i++
				expectHeredocDelim = false
				if len(pendingHeredocs) > 0 {
					for _, hd := range pendingHeredocs {
						_, i = consumeHeredocBody(s, i, hd, ps)
					}
					pendingHeredocs = pendingHeredocs[:0]
				}
				depth := len(parenStack)
				if len(caseStack) == 0 || caseStack[len(caseStack)-1].phase != casePattern || depth != caseStack[len(caseStack)-1].entryDepth {
					atCmdStart = true
				}
				continue
			}

			depth := len(parenStack)
			// Handle POSIX case pattern (with optional leading '(' and Bash extglobs) and arm delimiters.
			if len(caseStack) > 0 {
				top := &caseStack[len(caseStack)-1]
				if depth == top.entryDepth {
					if top.phase == casePattern {
						if c == '(' && !top.sawPatternToken && top.extglobDepth == 0 {
							top.sawPatternToken = true
							i++
							continue
						}
						if c == '|' {
							top.sawPatternToken = true
							i++
							continue
						}
						if c == ')' {
							if top.extglobDepth > 0 {
								top.extglobDepth--
								i++
								continue
							}
							top.phase = caseBody
							top.sawPatternToken = false
							atCmdStart = true
							i++
							continue
						}
					} else if top.phase == caseBody && c == ';' {
						if opLen, ok := matchOpSkippingContinuations(s, i, ";;&"); ok {
							top.phase = casePattern
							top.sawPatternToken = false
							top.extglobDepth = 0
							atCmdStart = true
							i += opLen
							continue
						}
						if opLen, ok := matchOpSkippingContinuations(s, i, ";;"); ok {
							top.phase = casePattern
							top.sawPatternToken = false
							top.extglobDepth = 0
							atCmdStart = true
							i += opLen
							continue
						}
						if opLen, ok := matchOpSkippingContinuations(s, i, ";&"); ok {
							top.phase = casePattern
							top.sawPatternToken = false
							top.extglobDepth = 0
							atCmdStart = true
							i += opLen
							continue
						}
					}
				}
			}

			if openLen, ok := matchOpSkippingContinuations(s, i, "$("); ok && !(i+openLen < n && s[i+openLen] == '(') {
				parenStack = append(parenStack, parenFrame{start: i + openLen, resumeMode: resumeWord})
				atCmdStart = true
				i += openLen
				continue
			}
			if openLen, ok := matchProcessSubOpen(s, i); ok {
				parenStack = append(parenStack, parenFrame{start: i + openLen, resumeMode: resumeWord})
				atCmdStart = true
				i += openLen
				continue
			}
			if redirLen, isHeredoc, stripTabs := matchUnquotedRedirOpKind(s, i); redirLen > 0 {
				if isHeredoc {
					expectHeredocDelim = true
					expectHeredocStripTabs = stripTabs
				}
				i += redirLen
				continue
			}
			if c == ';' || c == '|' || c == '&' {
				expectHeredocDelim = false
				if c == '&' {
					if opLen, ok := matchOpSkippingContinuations(s, i, "&&"); ok {
						i += opLen
						atCmdStart = true
						continue
					}
				} else if c == '|' {
					if opLen, ok := matchOpSkippingContinuations(s, i, "||"); ok {
						i += opLen
						atCmdStart = true
						continue
					}
					if opLen, ok := matchOpSkippingContinuations(s, i, "|&"); ok {
						i += opLen
						atCmdStart = true
						continue
					}
				}
				i++
				atCmdStart = true
				continue
			}
			if c == '(' {
				expectHeredocDelim = false
				parenStack = append(parenStack, parenFrame{start: i + 1, resumeMode: resumeNormal})
				atCmdStart = true
				i++
				continue
			}
			if c == ')' {
				expectHeredocDelim = false
				frame := parenStack[len(parenStack)-1]
				parenStack = parenStack[:len(parenStack)-1]
				ps.record(frame.start, i)
				newDepth := len(parenStack)
				for len(caseStack) > 0 && caseStack[len(caseStack)-1].entryDepth > newDepth {
					caseStack = caseStack[:len(caseStack)-1]
				}
				if newDepth == 0 {
					return i
				}
				i++
				if frame.resumeMode != resumeNormal {
					resume = frame.resumeMode
				} else {
					atCmdStart = false
				}
				continue
			}
		}

		depth := len(parenStack)
		var activeCase *caseFrame
		if len(caseStack) > 0 && depth == caseStack[len(caseStack)-1].entryDepth {
			activeCase = &caseStack[len(caseStack)-1]
		}
		inCasePat := activeCase != nil && activeCase.phase == casePattern
		wordStart := i
		resumed := resume != resumeNormal
		inDoubleQuote := resume == resumeDoubleQuote
		resume = resumeNormal
		wasQuoted := resumed
		pausedForSub := false
		var word strings.Builder

		for i < n {
			ps.step()
			if inDoubleQuote {
				if s[i] == '"' {
					i++
					inDoubleQuote = false
					continue
				}
				if s[i] == '\\' && i+1 < n {
					next := s[i+1]
					if expectHeredocDelim {
						if next == '$' || next == '`' || next == '"' || next == '\\' || next == '\n' {
							if next != '\n' {
								word.WriteByte(next)
							}
							i += 2
							continue
						}
						word.WriteByte('\\')
						i++
						continue
					}
					i += 2
					continue
				}
				if openLen, ok := matchOpSkippingContinuations(s, i, "$("); ok && !(i+openLen < n && s[i+openLen] == '(') {
					parenStack = append(parenStack, parenFrame{start: i + openLen, resumeMode: resumeDoubleQuote})
					atCmdStart = true
					i += openLen
					pausedForSub = true
					break
				}
				if s[i] == '`' {
					if end := ps.findClosingBacktick(s, i+1); end >= i+1 {
						if expectHeredocDelim {
							word.WriteString(s[i : end+1])
						}
						i = end + 1
						continue
					}
				}
				if expectHeredocDelim {
					word.WriteByte(s[i])
				}
				i++
				continue
			}

			ch := s[i]
			if inCasePat {
				if ch == ')' && activeCase.extglobDepth > 0 {
					activeCase.extglobDepth--
					wasQuoted = true
					i++
					continue
				}
				if ch == '|' && activeCase.extglobDepth > 0 {
					wasQuoted = true
					i++
					continue
				}
				if opLen, ok := matchExtglobOpen(s, i); ok {
					activeCase.extglobDepth++
					activeCase.sawPatternToken = true
					wasQuoted = true
					i += opLen
					continue
				}
			}
			if ch == ' ' || ch == '\t' || ch == '\n' || ch == ';' || ch == '|' || ch == '&' || ch == '(' || ch == ')' {
				break
			}
			if openLen, ok := matchOpSkippingContinuations(s, i, "$("); ok && !(i+openLen < n && s[i+openLen] == '(') {
				parenStack = append(parenStack, parenFrame{start: i + openLen, resumeMode: resumeWord})
				atCmdStart = true
				i += openLen
				pausedForSub = true
				break
			}
			if openLen, ok := matchProcessSubOpen(s, i); ok {
				parenStack = append(parenStack, parenFrame{start: i + openLen, resumeMode: resumeWord})
				atCmdStart = true
				i += openLen
				pausedForSub = true
				break
			}
			if ch == '`' {
				if end := ps.findClosingBacktick(s, i+1); end >= i+1 {
					if expectHeredocDelim {
						word.WriteString(s[i : end+1])
					}
					wasQuoted = true
					i = end + 1
					continue
				}
			}
			if ch == '<' || ch == '>' {
				break
			}
			switch ch {
			case '\\':
				if contLen := lineContinuationLen(s, i); contLen > 0 {
					i += contLen
					continue
				}
				wasQuoted = true
				if i+1 < n {
					if expectHeredocDelim {
						word.WriteByte(s[i+1])
					}
					i += 2
				} else {
					if expectHeredocDelim {
						word.WriteByte(ch)
					}
					i++
				}
			case '\'':
				wasQuoted = true
				i++
				for i < n && s[i] != '\'' {
					ps.step()
					if expectHeredocDelim {
						word.WriteByte(s[i])
					}
					i++
				}
				if i < n {
					ps.step()
					i++
				}
			case '"':
				wasQuoted = true
				i++
				inDoubleQuote = true
			default:
				word.WriteByte(ch)
				i++
			}
		}
		if pausedForSub {
			continue
		}
		if !resumed && i == wordStart && i < n {
			i++
			continue
		}

		w := word.String()
		if expectHeredocDelim {
			pendingHeredocs = append(pendingHeredocs, heredocSpec{
				delim:     w,
				stripTabs: expectHeredocStripTabs,
				quoted:    wasQuoted,
			})
			expectHeredocDelim = false
			expectHeredocStripTabs = false
			continue
		}
		if len(caseStack) > 0 && depth == caseStack[len(caseStack)-1].entryDepth {
			top := &caseStack[len(caseStack)-1]
			switch top.phase {
			case caseWaitWord:
				top.phase = caseWaitIn
				atCmdStart = false
				continue
			case caseWaitIn:
				if !wasQuoted && w == "in" {
					top.phase = casePattern
					top.sawPatternToken = false
					top.extglobDepth = 0
				} else {
					caseStack = caseStack[:len(caseStack)-1]
				}
				atCmdStart = false
				continue
			case casePattern:
				if !wasQuoted && !top.sawPatternToken && top.extglobDepth == 0 && w == "esac" {
					caseStack = caseStack[:len(caseStack)-1]
					atCmdStart = true
				} else {
					top.sawPatternToken = true
				}
				continue
			case caseBody:
				if atCmdStart && !wasQuoted && w == "esac" {
					caseStack = caseStack[:len(caseStack)-1]
					atCmdStart = true
					continue
				}
			}
		}

		if atCmdStart && !wasQuoted {
			if w == "case" {
				caseStack = append(caseStack, caseFrame{entryDepth: depth, phase: caseWaitWord})
				atCmdStart = false
				continue
			}
			if isShellCommandIntroducer(w) || isPlainEnvAssignment(w) {
				continue
			}
		}
		atCmdStart = false
	}

	for _, frame := range parenStack {
		ps.record(frame.start, -1)
	}
	return -1
}

func rewrapSanitizedToken(rawTok, sanitizedInner string) string {
	if len(rawTok) >= 2 && rawTok[0] == '\'' && rawTok[len(rawTok)-1] == '\'' && !strings.ContainsRune(sanitizedInner, '\'') {
		return "'" + sanitizedInner + "'"
	}
	if len(rawTok) >= 2 && rawTok[0] == '"' && rawTok[len(rawTok)-1] == '"' {
		escaped := strings.ReplaceAll(sanitizedInner, `\`, `\\`)
		escaped = strings.ReplaceAll(escaped, `"`, `\"`)
		return `"` + escaped + `"`
	}
	return sanitizedInner
}

func lexShellTokens(s string, splitOnShellOps bool) []shellToken {
	var tokens []shellToken
	var ps parenScanner
	expectHeredocDelim := false
	expectHeredocStripTabs := false
	var pendingHeredocs []heredocSpec
	n := len(s)
	i := 0
	for i < n {
		c := s[i]
		if c == ' ' || c == '\t' || (!splitOnShellOps && (c == '\n' || c == '\r')) {
			i++
			continue
		}
		if !splitOnShellOps {
			// FreeBSD/macOS `env -S` treats unquoted `\_` as an argument separator,
			// `\c` as stop-processing, and `#` at argument start as a comment to end of string.
			if c == '\\' && i+1 < n && s[i+1] == '_' {
				i += 2
				continue
			}
			if c == '\\' && i+1 < n && s[i+1] == 'c' {
				break
			}
			if c == '#' {
				break
			}
		}
		if splitOnShellOps {
			// POSIX shell comments begin at an unquoted token-start '#' and run until LF (not CR)
			// or EOF, leaving LF available as a command separator.
			if c == '#' {
				for i < n && s[i] != '\n' {
					i++
				}
				continue
			}
			if contLen := lineContinuationLen(s, i); contLen > 0 {
				i += contLen
				continue
			}
			if redirLen, isHeredoc, stripTabs := matchUnquotedRedirOpCachedKind(s, i, &ps); redirLen > 0 {
				if isHeredoc {
					expectHeredocDelim = true
					expectHeredocStripTabs = stripTabs
				}
				tokens = append(tokens, shellToken{start: i, end: i + redirLen, isRedirOp: true})
				i += redirLen
				continue
			}
			if c == '\n' || c == ';' || c == '|' || c == '&' || c == '(' || c == ')' {
				start := i
				expectHeredocDelim = false
				if c == '&' {
					if opLen, ok := matchOpSkippingContinuations(s, i, "&&"); ok {
						i += opLen
						tokens = append(tokens, shellToken{start: start, end: i, isSep: true})
						continue
					}
				} else if c == '|' {
					if opLen, ok := matchOpSkippingContinuations(s, i, "||"); ok {
						i += opLen
						tokens = append(tokens, shellToken{start: start, end: i, isSep: true})
						continue
					}
					if opLen, ok := matchOpSkippingContinuations(s, i, "|&"); ok {
						i += opLen
						tokens = append(tokens, shellToken{start: start, end: i, isSep: true})
						continue
					}
				}
				i++
				tokens = append(tokens, shellToken{start: start, end: i, isSep: true})
				if c == '\n' && len(pendingHeredocs) > 0 {
					for _, hd := range pendingHeredocs {
						bodyStart := i
						bodyEnd, nextPos := consumeHeredocBody(s, bodyStart, hd, &ps)
						if bodyEnd > bodyStart {
							tokens = append(tokens, shellToken{
								start:         bodyStart,
								end:           bodyEnd,
								isHeredocBody: true,
								heredocExpand: !hd.quoted,
							})
						}
						i = nextPos
					}
					pendingHeredocs = pendingHeredocs[:0]
				}
				continue
			}
		}

		start := i
		var unq strings.Builder
		wasQuoted := false
		sawEmptyUnquotedCmdSub := false
		sawNonEmptyOrOtherPart := false
		for i < n {
			ch := s[i]
			if ch == ' ' || ch == '\t' || ch == '\n' || (!splitOnShellOps && ch == '\r') {
				break
			}
			if !splitOnShellOps && ch == '\\' && i+1 < n && (s[i+1] == '_' || s[i+1] == 'c') {
				break
			}
			if splitOnShellOps {
				if openLen, ok := matchOpSkippingContinuations(s, i, "$("); ok {
					if end := ps.findMatchingParen(s, i+openLen); end >= i+openLen {
						if isLexicallyEmptyCmdSub(s[i+openLen : end]) {
							sawEmptyUnquotedCmdSub = true
						} else {
							sawNonEmptyOrOtherPart = true
						}
						unq.WriteString(s[i : end+1])
						i = end + 1
						continue
					}
				}
				if openLen, ok := matchProcessSubOpen(s, i); ok {
					if end := ps.findMatchingParen(s, i+openLen); end >= i+openLen {
						sawNonEmptyOrOtherPart = true
						unq.WriteString(s[i : end+1])
						i = end + 1
						continue
					}
				}
				if ch == '`' {
					if end := ps.findClosingBacktick(s, i+1); end >= i+1 {
						if isLexicallyEmptyCmdSub(s[i+1 : end]) {
							sawEmptyUnquotedCmdSub = true
						} else {
							sawNonEmptyOrOtherPart = true
						}
						unq.WriteString(s[i : end+1])
						i = end + 1
						continue
					}
				}
				if ch == ';' || ch == '|' || ch == '&' || ch == '(' || ch == ')' || ch == '<' || ch == '>' {
					break
				}
			}
			switch ch {
			case '\'':
				wasQuoted = true
				sawNonEmptyOrOtherPart = true
				i++
				for i < n && s[i] != '\'' {
					unq.WriteByte(s[i])
					i++
				}
				if i < n && s[i] == '\'' {
					i++
				}
			case '"':
				wasQuoted = true
				sawNonEmptyOrOtherPart = true
				i++
				for i < n && s[i] != '"' {
					if s[i] == '\\' && i+1 < n {
						next := s[i+1]
						// POSIX double-quote rules: backslash only escapes $, `, ", \, and newline;
						// preserve '\' before all other characters (e.g. \>, \<) for nested shell scripts.
						if next == '$' || next == '`' || next == '"' || next == '\\' || next == '\n' {
							if next != '\n' {
								unq.WriteByte(next)
							}
							i += 2
							continue
						}
						unq.WriteByte('\\')
						i++
						continue
					}
					if splitOnShellOps {
						if openLen, ok := matchOpSkippingContinuations(s, i, "$("); ok {
							if end := ps.findMatchingParen(s, i+openLen); end >= i+openLen {
								unq.WriteString(s[i : end+1])
								i = end + 1
								continue
							}
						}
					}
					if splitOnShellOps && s[i] == '`' {
						if end := ps.findClosingBacktick(s, i+1); end >= i+1 {
							unq.WriteString(s[i : end+1])
							i = end + 1
							continue
						}
					}
					unq.WriteByte(s[i])
					i++
				}
				if i < n && s[i] == '"' {
					i++
				}
			case '\\':
				if splitOnShellOps {
					if contLen := lineContinuationLen(s, i); contLen > 0 {
						i += contLen
						continue
					}
				}
				wasQuoted = true
				sawNonEmptyOrOtherPart = true
				if i+1 < n {
					i++
					unq.WriteByte(s[i])
					i++
				} else {
					unq.WriteByte(ch)
					i++
				}
			default:
				sawNonEmptyOrOtherPart = true
				unq.WriteByte(ch)
				i++
			}
		}
		if i == start && i < n {
			sawNonEmptyOrOtherPart = true
			unq.WriteByte(s[i])
			i++
		}
		decoded := unq.String()
		if splitOnShellOps && expectHeredocDelim {
			pendingHeredocs = append(pendingHeredocs, heredocSpec{
				delim:     decoded,
				stripTabs: expectHeredocStripTabs,
				quoted:    wasQuoted,
			})
			expectHeredocDelim = false
			expectHeredocStripTabs = false
		}
		tokens = append(tokens, shellToken{
			start:                 start,
			end:                   i,
			isEmptyUnquotedCmdSub: splitOnShellOps && sawEmptyUnquotedCmdSub && !sawNonEmptyOrOtherPart && !wasQuoted,
			unquoted:              decoded,
		})
	}
	return tokens
}

func isLexicallyEmptyCmdSub(inner string) bool {
	n := len(inner)
	for i := 0; i < n; {
		c := inner[i]
		if c == ' ' || c == '\t' || c == '\n' {
			i++
			continue
		}
		if cont := lineContinuationLen(inner, i); cont > 0 {
			i += cont
			continue
		}
		if c == '#' {
			for i < n && inner[i] != '\n' {
				i++
			}
			continue
		}
		return false
	}
	return true
}

func commandBaseName(word string) string {
	normalized := strings.ReplaceAll(word, `\`, "/")
	if idx := strings.LastIndexByte(normalized, '/'); idx >= 0 {
		return normalized[idx+1:]
	}
	return normalized
}

func isShellCommandIntroducer(tok string) bool {
	switch tok {
	case "if", "then", "elif", "else", "while", "until", "do", "!", "{", "time", "coproc":
		return true
	default:
		return false
	}
}

func isWrapperCommand(base string) bool {
	switch strings.ToLower(base) {
	case "env", "command", "exec", "nohup", "builtin":
		return true
	default:
		return false
	}
}

func matchEnvShortSplitFlag(tok string) (int, bool) {
	if len(tok) < 2 || tok[0] != '-' || tok[1] == '-' {
		return 0, false
	}
	for i := 1; i < len(tok); i++ {
		switch tok[i] {
		case 'i', 'v', '0':
			continue
		case 'S':
			return i, true
		default:
			return 0, false
		}
	}
	return 0, false
}

func isEnvSplitFlag(tok string) bool {
	if tok == "--split-string" {
		return true
	}
	idx, ok := matchEnvShortSplitFlag(tok)
	return ok && idx == len(tok)-1
}

func splitInlineEnvSplitFlag(tok string) (prefix, operand string, ok bool) {
	if strings.HasPrefix(tok, "--split-string=") {
		return "--split-string=", tok[len("--split-string="):], true
	}
	if idx, matched := matchEnvShortSplitFlag(tok); matched && idx < len(tok)-1 {
		return tok[:idx+1], tok[idx+1:], true
	}
	return "", "", false
}

func lineContinuationLen(s string, i int) int {
	if i+1 < len(s) && s[i] == '\\' && s[i+1] == '\n' {
		return 2
	}
	return 0
}

func matchOpSkippingContinuations(s string, i int, op string) (int, bool) {
	pos := i
	for k := 0; k < len(op); k++ {
		if k > 0 {
			for {
				cont := lineContinuationLen(s, pos)
				if cont == 0 {
					break
				}
				pos += cont
			}
		}
		if pos >= len(s) || s[pos] != op[k] {
			return 0, false
		}
		pos++
	}
	return pos - i, true
}

func matchProcessSubOpen(s string, i int) (int, bool) {
	if opLen, ok := matchOpSkippingContinuations(s, i, "<("); ok {
		return opLen, true
	}
	if opLen, ok := matchOpSkippingContinuations(s, i, ">("); ok {
		return opLen, true
	}
	return 0, false
}

// matchUnquotedRedirOpCached recognizes an unquoted shell redirection operator at s[i:]
// (optionally prefixed by an unquoted file-descriptor number, including across
// backslash-newline line continuations) and returns its source byte length.
func matchUnquotedRedirOpCached(s string, i int, ps *parenScanner) int {
	opLen, _, _ := matchUnquotedRedirOpCachedKind(s, i, ps)
	return opLen
}

func matchUnquotedRedirOpCachedKind(s string, i int, ps *parenScanner) (opLen int, isHeredoc bool, stripTabs bool) {
	if openLen, ok := matchProcessSubOpen(s, i); ok && ps.findMatchingParen(s, i+openLen) >= i+openLen {
		return 0, false, false
	}
	return matchUnquotedRedirOpKind(s, i)
}

func matchUnquotedRedirOpKind(s string, i int) (opLen int, isHeredoc bool, stripTabs bool) {
	if n, ok := matchOpSkippingContinuations(s, i, "&>>"); ok {
		return n, false, false
	}
	if n, ok := matchOpSkippingContinuations(s, i, "&>"); ok {
		return n, false, false
	}
	j := i
	hasDigits := false
	for j < len(s) {
		if s[j] >= '0' && s[j] <= '9' {
			hasDigits = true
			j++
			continue
		}
		if hasDigits {
			if cont := lineContinuationLen(s, j); cont > 0 {
				j += cont
				continue
			}
		}
		break
	}
	for _, op := range []string{"<<<", "<<-", "<<", ">>", ">|", ">&", "<&", "<>", ">", "<"} {
		if n, ok := matchOpSkippingContinuations(s, j, op); ok {
			return (j - i) + n, op == "<<" || op == "<<-", op == "<<-"
		}
	}
	return 0, false, false
}

func wrapperOptionTakesArg(wrapper, tok string) bool {
	switch wrapper {
	case "env":
		switch tok {
		case "-u", "-C", "-P", "--unset", "--chdir":
			return true
		}
	case "exec":
		return tok == "-a"
	}
	return false
}

func isShellCommand(base string) bool {
	switch strings.ToLower(base) {
	case "sh", "bash", "zsh", "dash", "ksh", "ash", "mksh":
		return true
	default:
		return false
	}
}

func shellOptionTakesArg(tok string) bool {
	switch tok {
	case "-o", "+o", "-O", "+O", "--rcfile", "--init-file":
		return true
	}
	if len(tok) < 2 || (tok[0] != '-' && tok[0] != '+') || tok[1] == '-' || tok[1] == '+' {
		return false
	}
	for i := 1; i < len(tok); i++ {
		c := tok[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
			return false
		}
	}
	for i := 1; i < len(tok); i++ {
		if tok[i] == 'o' || tok[i] == 'O' {
			return true
		}
	}
	return false
}

func isShellOptionToken(tok string) bool {
	if tok == "--" || tok == "-" || tok == "+" || len(tok) < 2 {
		return false
	}
	return tok[0] == '-' || tok[0] == '+'
}

func isShellCommandFlag(tok string) bool {
	if tok == "-c" || tok == "--command" {
		return true
	}
	if len(tok) < 2 || tok[0] != '-' || tok[1] == '-' {
		return false
	}
	hasC := false
	for i := 1; i < len(tok); i++ {
		c := tok[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		if !isLetter {
			return false
		}
		if c == 'c' {
			hasC = true
		}
	}
	return hasC
}

func isSecretFlagToken(tok string, isSecurity bool, securitySubcmd string) bool {
	switch strings.ToLower(tok) {
	case "--password", "--passphrase", "--token":
		return true
	}
	if tok == "-P" {
		return true
	}
	if isSecurity {
		switch securitySubcmd {
		case "create-keychain", "unlock-keychain":
			return tok == "-p"
		case "set-keychain-password":
			return tok == "-p" || tok == "-o"
		case "set-key-partition-list":
			return tok == "-k"
		}
	}
	return false
}

func splitSecretFlagEquals(tok string, isSecurity bool, securitySubcmd string) (string, bool) {
	eqIdx := strings.IndexByte(tok, '=')
	if eqIdx <= 0 {
		return "", false
	}
	flagPart := tok[:eqIdx]
	if isSecretFlagToken(flagPart, isSecurity, securitySubcmd) {
		return flagPart + "=", true
	}
	return "", false
}

func isPlainEnvAssignment(tok string) bool {
	eqIdx := strings.IndexByte(tok, '=')
	if eqIdx <= 0 {
		return false
	}
	name := tok[:eqIdx]
	for i := 0; i < len(name); i++ {
		c := name[i]
		isAlpha := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !(i > 0 && isDigit) {
			return false
		}
	}
	return true
}

func splitSecretEnvAssignment(tok string) (string, bool) {
	if !isPlainEnvAssignment(tok) {
		return "", false
	}
	eqIdx := strings.IndexByte(tok, '=')
	upper := strings.ToUpper(tok[:eqIdx])
	for _, kw := range []string{"PASSWORD", "PASSPHRASE", "TOKEN", "SECRET", "API_KEY", "AUTH_KEY", "SIGNING_KEY", "KEYCHAIN_PASS"} {
		if strings.Contains(upper, kw) {
			return tok[:eqIdx+1], true
		}
	}
	return "", false
}
