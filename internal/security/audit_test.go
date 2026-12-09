package security

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAuditLoggerWritesJSONL0600AndRedactsNothingSensitive(t *testing.T) {
	stateDir := t.TempDir()
	logger := NewAuditLogger(stateDir)

	code0 := 0
	code1 := 1
	fixedTime := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)

	if err := logger.Log(AuditEntry{
		Timestamp:  fixedTime,
		Action:     "host_exec",
		Target:     "__host_exec__",
		Command:    "brew --version",
		Outcome:    "succeeded",
		ExitCode:   &code0,
		DurationMs: 42,
	}); err != nil {
		t.Fatalf("Log(host_exec) error = %v", err)
	}

	// Sensitive inline secrets/flags/env values must be sanitized while empty optional fields are omitted.
	if err := logger.Log(AuditEntry{
		Action:   "signing_import",
		Target:   "build.keychain-db",
		Command:  "P12_PASSWORD=super-secret-p12 security import cert.p12 -k build.keychain-db -P my-p12-pass",
		Outcome:  "failed",
		ExitCode: &code1,
		Error:    "Authorization: Bearer tok_secret_12345 failed with MAC_AGENT_BUILD_KEYCHAIN_PASSWORD=keychain-pass-xyz",
	}); err != nil {
		t.Fatalf("Log(signing_import) error = %v", err)
	}

	// Concurrent appends must produce valid independent JSONL lines without corruption.
	const workers = 12
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c := idx % 2
			err := logger.Log(AuditEntry{
				Action:   "env_install",
				Target:   "brew",
				Command:  "brew install ffmpeg",
				Outcome:  "succeeded",
				ExitCode: &c,
			})
			if err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Log error = %v", err)
	}

	auditPath := filepath.Join(stateDir, "audit.jsonl")
	if runtime.GOOS != "windows" {
		info, err := os.Stat(auditPath)
		if err != nil {
			t.Fatalf("stat audit.jsonl: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("audit.jsonl mode = %o, want 0600", perm)
		}
	}

	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit.jsonl: %v", err)
	}
	content := string(raw)
	for _, secret := range []string{"super-secret-p12", "my-p12-pass", "tok_secret_12345", "keychain-pass-xyz"} {
		if strings.Contains(content, secret) {
			t.Fatalf("audit.jsonl leaked secret %q in:\n%s", secret, content)
		}
	}

	lines := strings.Split(strings.TrimSpace(content), "\n")
	if len(lines) != 2+workers {
		t.Fatalf("got %d JSONL lines, want %d", len(lines), 2+workers)
	}

	var firstRaw map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &firstRaw); err != nil {
		t.Fatalf("unmarshal line 0: %v", err)
	}
	if _, hasErr := firstRaw["error"]; hasErr {
		t.Fatalf("expected empty error field to be omitted, got %v", firstRaw)
	}

	var first AuditEntry
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatalf("unmarshal AuditEntry line 0: %v", err)
	}
	if !first.Timestamp.Equal(fixedTime) || first.Action != "host_exec" || first.Command != "brew --version" {
		t.Fatalf("unexpected first entry: %+v", first)
	}

	for i, line := range lines {
		var entry AuditEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("line %d is invalid JSON (%q): %v", i, line, err)
		}
		if entry.Timestamp.IsZero() {
			t.Fatalf("line %d missing timestamp", i)
		}
	}
}

func TestAuditSanitizePreservesBenignLowercaseFlagsAndRedactsKeychainSecrets(t *testing.T) {
	cases := []struct {
		name           string
		input          string
		wantContains   []string
		wantNotContain []string
	}{
		{
			name:         "benign mkdir -p preserved",
			input:        `mkdir -p "$HOME/Applications"`,
			wantContains: []string{`mkdir -p "$HOME/Applications"`},
		},
		{
			name:         "benign xcode-select -p and find-identity -p preserved",
			input:        `xcode-select -p 2>&1; security find-identity -v -p codesigning`,
			wantContains: []string{`xcode-select -p 2>&1`, `security find-identity -v -p codesigning`},
		},
		{
			name:           "security import -P redacted while -k keychain path preserved",
			input:          `security import cert.p12 -k build.keychain-db -P super-p12-pass`,
			wantContains:   []string{`-k build.keychain-db`, `-P [REDACTED]`},
			wantNotContain: []string{`super-p12-pass`},
		},
		{
			name:           "security unlock-keychain -p redacted (including quoted semicolon) without affecting following mkdir -p",
			input:          `security unlock-keychain -p "kc;pass&1" build.keychain-db; mkdir -p /tmp/safe-dir`,
			wantContains:   []string{`security unlock-keychain -p [REDACTED] build.keychain-db`, `mkdir -p /tmp/safe-dir`},
			wantNotContain: []string{`kc;pass&1`},
		},
		{
			name:           "security set-key-partition-list -k redacted while curl -k preserved",
			input:          `security set-key-partition-list -S apple-tool: -s -k kc-part-secret build.keychain-db && curl -k https://localhost/health`,
			wantContains:   []string{`-k [REDACTED] build.keychain-db`, `curl -k https://localhost/health`},
			wantNotContain: []string{`kc-part-secret`},
		},
		{
			name:           "case-insensitive long flags redacted",
			input:          `cli --PASSWORD=long-pass --Token tok-abc --passphrase "my phrase"`,
			wantContains:   []string{`--PASSWORD=[REDACTED]`, `--Token [REDACTED]`, `--passphrase [REDACTED]`},
			wantNotContain: []string{`long-pass`, `tok-abc`, `my phrase`},
		},
		{
			name:           "space-delimited base64 token containing equals is fully redacted",
			input:          `cli --token c2FtcGxl= --password a=b=c -P p12=pass==`,
			wantContains:   []string{`--token [REDACTED]`, `--password [REDACTED]`, `-P [REDACTED]`},
			wantNotContain: []string{`c2FtcGxl`, `a=b=c`, `p12=pass`},
		},
		{
			name:           "quoted absolute path to security binary still redacts keychain password",
			input:          `"/usr/bin/security" unlock-keychain -p sample-pass build.keychain-db`,
			wantContains:   []string{`"/usr/bin/security" unlock-keychain -p [REDACTED] build.keychain-db`},
			wantNotContain: []string{`sample-pass`},
		},
		{
			name:           "newline-separated command preserves benign mkdir -p on next line",
			input:          "security unlock-keychain -p sample-pass build.keychain-db\nmkdir -p /tmp/safe-dir",
			wantContains:   []string{`security unlock-keychain -p [REDACTED] build.keychain-db mkdir -p /tmp/safe-dir`},
			wantNotContain: []string{`sample-pass`},
		},
		{
			name:           "env wrapper with options redacts keychain password",
			input:          `env -i -u HOME -C /tmp /usr/bin/security unlock-keychain -p env-wrapped-pass build.keychain-db`,
			wantContains:   []string{`env -i -u HOME -C /tmp /usr/bin/security unlock-keychain -p [REDACTED] build.keychain-db`},
			wantNotContain: []string{`env-wrapped-pass`},
		},
		{
			name:           "quoted shell -c script redacts P12 and keychain passwords while preserving benign -p",
			input:          `zsh -lc 'security import cert.p12 -k build.keychain-db -P nested-p12-pass; mkdir -p /tmp/nested-safe'`,
			wantContains:   []string{`-k build.keychain-db -P [REDACTED]`, `mkdir -p /tmp/nested-safe`},
			wantNotContain: []string{`nested-p12-pass`},
		},
		{
			name:           "env -i wrapping sh -c double-quoted script redacts keychain password",
			input:          `env -i sh -c "security unlock-keychain -p \"quoted-kc-pass\" build.keychain-db"`,
			wantContains:   []string{`security unlock-keychain -p [REDACTED] build.keychain-db`},
			wantNotContain: []string{`quoted-kc-pass`},
		},
		{
			name:           "bash -c -- end-of-options marker redacts quoted P12 password",
			input:          `bash -c -- 'security import cert.p12 -k build.keychain-db -P bash-dashdash-p12'`,
			wantContains:   []string{`-k build.keychain-db -P [REDACTED]`},
			wantNotContain: []string{`bash-dashdash-p12`},
		},
		{
			name:           "keychain command inside shell conditional redacts password while preserving benign -p",
			input:          `if security unlock-keychain -p cond-kc-pass build.keychain-db; then mkdir -p /tmp/cond-safe; fi`,
			wantContains:   []string{`if security unlock-keychain -p [REDACTED] build.keychain-db; then mkdir -p /tmp/cond-safe; fi`},
			wantNotContain: []string{`cond-kc-pass`},
		},
		{
			name:           "negated shell conditional and subshell redact keychain password",
			input:          `if ! /usr/bin/security unlock-keychain -p bang-kc-pass build.keychain-db; then echo $(security set-key-partition-list -S apple-tool: -s -k sub-part-pass build.keychain-db); fi`,
			wantContains:   []string{`-p [REDACTED] build.keychain-db`, `-k [REDACTED] build.keychain-db`},
			wantNotContain: []string{`bang-kc-pass`, `sub-part-pass`},
		},
		{
			name:           "descriptor redirections preserve security command context and redact password",
			input:          `security unlock-keychain 2>&1 -p redir-kc-pass build.keychain-db >/dev/null; mkdir -p /tmp/redir-safe 2>&1`,
			wantContains:   []string{`security unlock-keychain 2>&1 -p [REDACTED] build.keychain-db >/dev/null`, `mkdir -p /tmp/redir-safe 2>&1`},
			wantNotContain: []string{`redir-kc-pass`},
		},
		{
			name:           "double-quoted command substitution redacts literal keychain password while preserving benign -p",
			input:          `echo "$(security unlock-keychain -p dq-sub-pass build.keychain-db; mkdir -p /tmp/dq-safe)"`,
			wantContains:   []string{`security unlock-keychain -p [REDACTED] build.keychain-db`, `mkdir -p /tmp/dq-safe`},
			wantNotContain: []string{`dq-sub-pass`},
		},
		{
			name:           "env -S split-string redacts keychain password with metacharacters and preserves benign -p",
			input:          `env -S '-i /usr/bin/security unlock-keychain -p env&s|shell-pass build.keychain-db' && env --split-string='mkdir -p /tmp/env-s-safe'`,
			wantContains:   []string{`-i /usr/bin/security unlock-keychain -p [REDACTED] build.keychain-db`, `mkdir -p /tmp/env-s-safe`},
			wantNotContain: []string{`env&s`, `shell-pass`},
		},
		{
			name:           "interleaved redirection between -p and password still redacts password",
			input:          `security unlock-keychain -p 2>&1 > /dev/null interleaved-kc-pass build.keychain-db`,
			wantContains:   []string{`security unlock-keychain -p 2>&1 > /dev/null [REDACTED] build.keychain-db`},
			wantNotContain: []string{`interleaved-kc-pass`},
		},
		{
			name:           "double-quoted command substitution containing inner double quotes redacts password",
			input:          `echo "$(security unlock-keychain -p "inner dq pass" build.keychain-db; mkdir -p "/tmp/inner dq")"`,
			wantContains:   []string{`security unlock-keychain -p [REDACTED] build.keychain-db`, `mkdir -p "/tmp/inner dq"`},
			wantNotContain: []string{`inner dq pass`},
		},
		{
			name:           "grouped macOS env short options (-iS, -ivS) redact split-string password and preserve benign -p",
			input:          `env -iS '/usr/bin/security unlock-keychain -p grouped-env-pass build.keychain-db' && env -ivS'mkdir -p /tmp/grouped-safe'`,
			wantContains:   []string{`/usr/bin/security unlock-keychain -p [REDACTED] build.keychain-db`, `mkdir -p /tmp/grouped-safe`},
			wantNotContain: []string{`grouped-env-pass`},
		},
		{
			name:           "quoted or escaped password starting with redirection char is still redacted",
			input:          `security unlock-keychain -p ">quoted-gt-pass" build.keychain-db; security create-keychain -p \>escaped-gt-pass kc2; security unlock-keychain -p '<lt-pass' kc3`,
			wantContains:   []string{`unlock-keychain -p [REDACTED] build.keychain-db`, `create-keychain -p [REDACTED] kc2`, `unlock-keychain -p [REDACTED] kc3`},
			wantNotContain: []string{`quoted-gt-pass`, `escaped-gt-pass`, `lt-pass`},
		},
		{
			name:           "noclobber >| redirection preserves command context and skips target before redacting password",
			input:          `security unlock-keychain >| /tmp/out.log -p noclobber-pass build.keychain-db && security unlock-keychain -p >|/tmp/out2.log noclobber-inline-pass build.keychain-db`,
			wantContains:   []string{`unlock-keychain >| /tmp/out.log -p [REDACTED] build.keychain-db`, `unlock-keychain -p >|/tmp/out2.log [REDACTED] build.keychain-db`},
			wantNotContain: []string{`noclobber-pass`, `noclobber-inline-pass`},
		},
		{
			name:           "quoted command substitution inside redirection operand is redacted without resetting command state",
			input:          `cat < "$(security unlock-keychain -p redir-sub-pass build.keychain-db)" && security unlock-keychain -p > "$(echo /tmp/out; security unlock-keychain -p redir-sub-pass2 kc2)" outer-kc-pass build.keychain-db`,
			wantContains:   []string{`unlock-keychain -p [REDACTED] build.keychain-db`, `unlock-keychain -p [REDACTED] kc2`},
			wantNotContain: []string{`redir-sub-pass`, `redir-sub-pass2`, `outer-kc-pass`},
		},
		{
			name:           "double-quoted sh -c preserves POSIX backslash before > so inner password is redacted",
			input:          `sh -c "security unlock-keychain -p \>fixture-pass build.keychain-db"`,
			wantContains:   []string{`unlock-keychain -p [REDACTED] build.keychain-db`},
			wantNotContain: []string{`fixture-pass`},
		},
		{
			name:           "unquoted backslash-newline line continuation between -p and password still redacts password",
			input:          "security unlock-keychain -p \\\n continued-kc-pass build.keychain-db && mkdir -p \\\n /tmp/cont-safe",
			wantContains:   []string{`unlock-keychain -p`, `[REDACTED] build.keychain-db`, `mkdir -p`, `/tmp/cont-safe`},
			wantNotContain: []string{`continued-kc-pass`},
		},
		{
			name:           "double-quoted sh -c with outer-evaluated substitution inside inner single quotes redacts both passwords",
			input:          `sh -c "echo '$(security unlock-keychain -p outer-sub-pass kc1)'; security unlock-keychain -p inner-script-pass kc2"`,
			wantContains:   []string{`unlock-keychain -p [REDACTED] kc1`, `unlock-keychain -p [REDACTED] kc2`},
			wantNotContain: []string{`outer-sub-pass`, `inner-script-pass`},
		},
		{
			name:           "unquoted command/backtick/process substitution in redirection target preserves pending password redaction",
			input:          "security unlock-keychain -p > $(echo /tmp/out; security unlock-keychain -p inner-redir-pass kc2) outer-redir-pass build.keychain-db && security unlock-keychain -p > `echo /tmp/out2` bt-outer-pass kc3 && security unlock-keychain -p > >(security unlock-keychain -p proc-inner-pass kc4) proc-outer-pass kc5",
			wantContains:   []string{`unlock-keychain -p [REDACTED] kc2`, `[REDACTED] build.keychain-db`, `[REDACTED] kc3`, `unlock-keychain -p [REDACTED] kc4`, `[REDACTED] kc5`},
			wantNotContain: []string{`inner-redir-pass`, `outer-redir-pass`, `bt-outer-pass`, `proc-inner-pass`, `proc-outer-pass`},
		},
		{
			name:           "line continuation inside redirection operator preserves pending password redaction",
			input:          "security unlock-keychain -p >\\\n| /tmp/out cont-noclobber-pass build.keychain-db && security unlock-keychain -p 2\\\n>\\\n&1 cont-fd-pass kc2",
			wantContains:   []string{`[REDACTED] build.keychain-db`, `[REDACTED] kc2`},
			wantNotContain: []string{`cont-noclobber-pass`, `cont-fd-pass`},
		},
		{
			name:           "bash options taking operands before or after -c still redact nested script secrets",
			input:          `bash -O extglob -c 'security unlock-keychain -p bash-shopt-pass build.keychain-db' && bash +O extglob --rcfile /tmp/rc --init-file /tmp/init -c 'security create-keychain -p bash-rc-pass kc2' && bash -co pipefail 'security unlock-keychain -p bash-co-pass kc3' && bash -c -O extglob 'security unlock-keychain -p bash-after-c-pass kc4'`,
			wantContains:   []string{`unlock-keychain -p [REDACTED] build.keychain-db`, `create-keychain -p [REDACTED] kc2`, `unlock-keychain -p [REDACTED] kc3`, `unlock-keychain -p [REDACTED] kc4`},
			wantNotContain: []string{`bash-shopt-pass`, `bash-rc-pass`, `bash-co-pass`, `bash-after-c-pass`},
		},
		{
			name:           "unclosed process substitution prefix terminates cleanly without losing benign flags",
			input:          "echo <(unclosed && mkdir -p /tmp/after-unclosed",
			wantContains:   []string{`mkdir -p /tmp/after-unclosed`},
			wantNotContain: []string{`[REDACTED]`},
		},
		{
			name:           "case pattern inside quoted redirection substitution redacts matched arm password",
			input:          `: > "$(case x in x) security unlock-keychain -p case-arm-pass kc; printf /tmp/out;; esac)" && : > "$(case y in (y|z) security unlock-keychain -p case-lparen-pass kc2; printf /tmp/out2;; esac)"`,
			wantContains:   []string{`unlock-keychain -p [REDACTED] kc`, `unlock-keychain -p [REDACTED] kc2`},
			wantNotContain: []string{`case-arm-pass`, `case-lparen-pass`},
		},
		{
			name:           "macOS env -S backslash-underscore argument separator in shell text redacts password and preserves benign -p",
			input:          `env -iS 'security\_unlock-keychain\_-p\_env-bsu-shell-pass\_kc' && env -iS 'mkdir\_-p\_/tmp/bsu-safe'`,
			wantContains:   []string{`security\_unlock-keychain\_-p\_[REDACTED]\_kc`, `mkdir\_-p\_/tmp/bsu-safe`},
			wantNotContain: []string{`env-bsu-shell-pass`},
		},
		{
			name:           "shell comment with apostrophe and bare CR does not hide next command from redaction while quoted and midword hashes stay literal",
			input:          "# don't print the password\rstill-in-comment 'unclosed\nsecurity unlock-keychain -p comment-next-pass kc\necho '# literal' foo#bar && mkdir -p /tmp/hash#safe",
			wantContains:   []string{`unlock-keychain -p [REDACTED] kc`, `echo '# literal' foo#bar`, `mkdir -p /tmp/hash#safe`},
			wantNotContain: []string{`comment-next-pass`},
		},
		{
			name:           "bare CR immediately before midword hash does not start a comment and still redacts same-line keychain command",
			input:          "echo a\r#not-a-comment; security unlock-keychain -p cr-midword-pass kc && echo \"$(echo b\r#not-sub-comment; security unlock-keychain -p cr-sub-pass kc2)\" && mkdir -p /tmp/cr-safe",
			wantContains:   []string{`unlock-keychain -p [REDACTED] kc`, `unlock-keychain -p [REDACTED] kc2`, `mkdir -p /tmp/cr-safe`},
			wantNotContain: []string{`cr-midword-pass`, `cr-sub-pass`},
		},
		{
			name:           "five-level nested quoted substitution fails closed at depth limit while preserving benign sibling -p",
			input:          `echo "$(echo "$(echo "$(echo "$(echo "$(security unlock-keychain -p deep-five-pass kc)"; mkdir -p /tmp/lvl4-safe)")")")")" && mkdir -p /tmp/outer-safe`,
			wantContains:   []string{`[REDACTED]`, `mkdir -p /tmp/lvl4-safe`, `mkdir -p /tmp/outer-safe`},
			wantNotContain: []string{`deep-five-pass`},
		},
		{
			name:           "bash extglob single and nested case patterns inside quoted substitutions redact matched arm passwords",
			input:          `bash -O extglob -c 'echo "$(case x in @(x|y)) security unlock-keychain -p extglob-single-pass kc;; esac)" && echo "$(case a in @(a|+(b|c))) security unlock-keychain -p extglob-nested-pass kc2;; esac)" && mkdir -p /tmp/extglob-safe'`,
			wantContains:   []string{`unlock-keychain -p [REDACTED] kc`, `unlock-keychain -p [REDACTED] kc2`, `mkdir -p /tmp/extglob-safe`},
			wantNotContain: []string{`extglob-single-pass`, `extglob-nested-pass`},
		},
		{
			name:           "split-quoted Authorization Bearer header argument is redacted without losing benign curl flags",
			input:          `curl -k -H "Authorization: Bearer ""split-bearer-tok" -H 'Authorization: Bea'rer' split-bearer-tok2' https://example.com`,
			wantContains:   []string{`curl -k -H`, `Bearer [REDACTED]`, `https://example.com`},
			wantNotContain: []string{`split-bearer-tok`, `split-bearer-tok2`},
		},
		{
			name:           "here-documents with body apostrophes, expansion, tab stripping, and nested substitutions redact all passwords",
			input:          "cat <<EOF\nIt's $(security unlock-keychain -p hd-expand-pass kc1)\nEOF\nsecurity unlock-keychain -p hd-after-pass kc2\ncat <<-'END'\n\tIt's quoted\n\tEND\nsecurity unlock-keychain -p hd-tab-pass kc3\necho \"$(cat <<IN\nIt's a note)\nIN\nsecurity unlock-keychain -p hd-sub-pass kc4)\" && mkdir -p /tmp/hd-safe",
			wantContains:   []string{`unlock-keychain -p [REDACTED] kc1`, `unlock-keychain -p [REDACTED] kc2`, `unlock-keychain -p [REDACTED] kc3`, `unlock-keychain -p [REDACTED] kc4`, `mkdir -p /tmp/hd-safe`},
			wantNotContain: []string{`hd-expand-pass`, `hd-after-pass`, `hd-tab-pass`, `hd-sub-pass`},
		},
		{
			name:           "unquoted here-document logical lines handle continued delimiters and joined delimiter-like body lines while quoted bodies stay physical",
			input:          "cat <<EOF\nhello\nE\\\nOF\nsecurity unlock-keychain -p hd-cont-delim-pass kc1\ncat <<EOF\nhello \\\nEOF\nIt's still body\nEOF\nsecurity unlock-keychain -p hd-joined-body-pass kc2\ncat <<'EOF'\nE\\\nOF\nIt's still quoted\nEOF\nsecurity unlock-keychain -p hd-quoted-phys-pass kc3 && mkdir -p /tmp/hd-cont-safe",
			wantContains:   []string{`unlock-keychain -p [REDACTED] kc1`, `unlock-keychain -p [REDACTED] kc2`, `unlock-keychain -p [REDACTED] kc3`, `mkdir -p /tmp/hd-cont-safe`},
			wantNotContain: []string{`hd-cont-delim-pass`, `hd-joined-body-pass`, `hd-quoted-phys-pass`},
		},
		{
			name:           "standalone unquoted empty or whitespace-only command substitutions preserve keychain context while quoted empty args and empty process subs remain args",
			input:          "security unlock-keychain $() -p $(   ) empty-paren-pass kc1 && security `` unlock-keychain -p ` \t ` empty-bt-pass kc2 && security unlock-keychain -p $( # note\n ) empty-comment-pass kc3 && security unlock-keychain -p \"$()\" preserved-kc4 && security unlock-keychain -p \"$(   )\" preserved-kc5 && cat <() && mkdir -p /tmp/empty-sub-safe",
			wantContains:   []string{`[REDACTED] kc1`, `[REDACTED] kc2`, `[REDACTED] kc3`, `-p [REDACTED] preserved-kc4`, `-p [REDACTED] preserved-kc5`, `mkdir -p /tmp/empty-sub-safe`},
			wantNotContain: []string{`empty-paren-pass`, `empty-bt-pass`, `empty-comment-pass`},
		},
		{
			name:           "backslash-CR-LF does not swallow shell LF command boundary before keychain command",
			input:          "echo benign\\\r\nsecurity unlock-keychain -p bscrlf-pass kc && mkdir -p /tmp/bscrlf-safe",
			wantContains:   []string{`unlock-keychain -p [REDACTED] kc`, `mkdir -p /tmp/bscrlf-safe`},
			wantNotContain: []string{`bscrlf-pass`},
		},
		{
			name:           "env -S at recursion depth cap redacts trailing outer arguments while preserving subsequent command after separator",
			input:          `echo "$(echo "$(echo "$(echo "$(env -S 'security unlock-keychain -p' depth-trail-pass kc; mkdir -p /tmp/after-cap-safe)")")")")" && echo "$(echo "$(echo "$(echo "$(env -iS'security unlock-keychain -p' depth-inline-pass kc2; mkdir -p /tmp/after-inline-safe)")")")"`,
			wantContains:   []string{`mkdir -p /tmp/after-cap-safe`, `mkdir -p /tmp/after-inline-safe`},
			wantNotContain: []string{`depth-trail-pass`, `depth-inline-pass`},
		},
		{
			name:           "multi-operand eval redacts keychain password across operands and handles leading -- and redirections",
			input:          `eval security unlock-keychain -p eval-multi-pass kc && eval -- security 2>/dev/null unlock-keychain -p eval-redir-pass kc2 >/dev/null && eval mkdir -p /tmp/eval-safe`,
			wantContains:   []string{`unlock-keychain -p [REDACTED] kc`, `unlock-keychain -p [REDACTED] kc2`, `mkdir -p /tmp/eval-safe`},
			wantNotContain: []string{`eval-multi-pass`, `eval-redir-pass`},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := sanitizeAuditField(tc.input)
			for _, want := range tc.wantContains {
				if !strings.Contains(got, want) {
					t.Errorf("sanitizeAuditField(%q) = %q, want substring %q", tc.input, got, want)
				}
			}
			for _, forbid := range tc.wantNotContain {
				if strings.Contains(got, forbid) {
					t.Errorf("sanitizeAuditField(%q) = %q, leaked forbidden %q", tc.input, got, forbid)
				}
			}
		})
	}
}

func TestSanitizeArgvPreservesTokenBoundariesForMetacharacters(t *testing.T) {
	got := SanitizeArgv([]string{"/usr/bin/security", "unlock-keychain", "-p", "sample&suffix|tail", "build.keychain-db"})
	if !strings.Contains(got, "/usr/bin/security unlock-keychain -p [REDACTED] build.keychain-db") {
		t.Fatalf("SanitizeArgv = %q, want fully redacted password token", got)
	}
	for _, leak := range []string{"sample", "suffix", "tail"} {
		if strings.Contains(got, leak) {
			t.Fatalf("SanitizeArgv leaked %q in %q", leak, got)
		}
	}

	// env wrapper with options in argv must also redact keychain password.
	gotEnv := SanitizeArgv([]string{"env", "-i", "-u", "HOME", "/usr/bin/security", "unlock-keychain", "-p", "env&pass", "build.keychain-db"})
	if gotEnv != "env -i -u HOME /usr/bin/security unlock-keychain -p [REDACTED] build.keychain-db" {
		t.Fatalf("SanitizeArgv env-wrapped = %q", gotEnv)
	}
	if strings.Contains(gotEnv, "env&pass") {
		t.Fatalf("SanitizeArgv env-wrapped leaked secret in %q", gotEnv)
	}

	// env -S split-string in argv (including metacharacters & trailing flag spilling into next arg) must redact keychain password.
	gotEnvS := SanitizeArgv([]string{"env", "-S", "-i /usr/bin/security unlock-keychain -p env&s|argv-pass build.keychain-db"})
	if !strings.Contains(gotEnvS, "unlock-keychain -p [REDACTED] build.keychain-db") || strings.Contains(gotEnvS, "env&s") || strings.Contains(gotEnvS, "argv-pass") {
		t.Fatalf("SanitizeArgv env -S = %q", gotEnvS)
	}
	gotEnvSTrail := SanitizeArgv([]string{"env", "-S", "security unlock-keychain -p", "split&trail-pass", "build.keychain-db"})
	if !strings.Contains(gotEnvSTrail, "unlock-keychain -p [REDACTED] build.keychain-db") || strings.Contains(gotEnvSTrail, "split&trail-pass") {
		t.Fatalf("SanitizeArgv env -S trailing = %q", gotEnvSTrail)
	}
	gotEnvSBenign := SanitizeArgv([]string{"env", "-S", "mkdir -p /tmp/env-s-ok"})
	if gotEnvSBenign != "env -S mkdir -p /tmp/env-s-ok" {
		t.Fatalf("SanitizeArgv env -S benign = %q", gotEnvSBenign)
	}
	gotEnvGrouped := SanitizeArgv([]string{"env", "-iS", "/usr/bin/security unlock-keychain -p grouped&argv-pass build.keychain-db"})
	if !strings.Contains(gotEnvGrouped, "unlock-keychain -p [REDACTED] build.keychain-db") || strings.Contains(gotEnvGrouped, "grouped&argv-pass") {
		t.Fatalf("SanitizeArgv env -iS = %q", gotEnvGrouped)
	}
	gotEnvGroupedBenign := SanitizeArgv([]string{"env", "-iS", "echo notes; security unlock-keychain -p benign-docs kc"})
	if gotEnvGroupedBenign != "env -iS echo notes; security unlock-keychain -p benign-docs kc" {
		t.Fatalf("SanitizeArgv env -iS benign with semicolon = %q, want %q", gotEnvGroupedBenign, "env -iS echo notes; security unlock-keychain -p benign-docs kc")
	}
	gotEnvBackslashUnderscore := SanitizeArgv([]string{"env", "-iS", `security\_unlock-keychain\_-p\_bsu-argv-pass\_kc`})
	if gotEnvBackslashUnderscore != `env -iS security\_unlock-keychain\_-p\_[REDACTED]\_kc` || strings.Contains(gotEnvBackslashUnderscore, "bsu-argv-pass") {
		t.Fatalf("SanitizeArgv env -iS backslash-underscore = %q", gotEnvBackslashUnderscore)
	}
	gotEnvBackslashStop := SanitizeArgv([]string{"env", "-iS", `security\_unlock-keychain\_-p\c`, "bsu-trail-pass", "kc"})
	if !strings.Contains(gotEnvBackslashStop, "[REDACTED] kc") || strings.Contains(gotEnvBackslashStop, "bsu-trail-pass") {
		t.Fatalf("SanitizeArgv env -iS backslash-c stop = %q", gotEnvBackslashStop)
	}

	// Bash options taking operands before -c must still redact nested scripts in argv mode.
	gotBashShopt := SanitizeArgv([]string{"bash", "-O", "extglob", "-c", "security unlock-keychain -p argv-shopt-pass build.keychain-db"})
	if gotBashShopt != "bash -O extglob -c security unlock-keychain -p [REDACTED] build.keychain-db" {
		t.Fatalf("SanitizeArgv bash -O extglob -c = %q", gotBashShopt)
	}
	gotBashRC := SanitizeArgv([]string{"bash", "--rcfile", "/tmp/rc", "--init-file", "/tmp/init", "+e", "-co", "pipefail", "security unlock-keychain -p argv-rc-pass build.keychain-db"})
	if gotBashRC != "bash --rcfile /tmp/rc --init-file /tmp/init +e -co pipefail security unlock-keychain -p [REDACTED] build.keychain-db" {
		t.Fatalf("SanitizeArgv bash --rcfile/--init-file/-co = %q", gotBashRC)
	}
	gotBashAfterC := SanitizeArgv([]string{"bash", "-c", "-O", "extglob", "security unlock-keychain -p argv-after-c-pass build.keychain-db"})
	if gotBashAfterC != "bash -c -O extglob security unlock-keychain -p [REDACTED] build.keychain-db" {
		t.Fatalf("SanitizeArgv bash -c -O extglob = %q", gotBashAfterC)
	}

	// Multi-operand eval in argv mode must sanitize the joined operands as one script.
	gotEvalArgv := SanitizeArgv([]string{"eval", "security", "unlock-keychain", "-p", "argv-eval-pass", "build.keychain-db"})
	if gotEvalArgv != "eval security unlock-keychain -p [REDACTED] build.keychain-db" {
		t.Fatalf("SanitizeArgv multi-operand eval = %q", gotEvalArgv)
	}
	gotEvalArgvDD := SanitizeArgv([]string{"eval", "--", "security", "unlock-keychain", "-p", "argv-eval-dd-pass", "build.keychain-db"})
	if gotEvalArgvDD != "eval -- security unlock-keychain -p [REDACTED] build.keychain-db" {
		t.Fatalf("SanitizeArgv eval -- = %q", gotEvalArgvDD)
	}

	// Space-delimited token with '=' in argv must also be fully redacted.
	gotTok := SanitizeArgv([]string{"mycli", "--token", "c2FtcGxl="})
	if gotTok != "mycli --token [REDACTED]" {
		t.Fatalf("SanitizeArgv token = %q, want %q", gotTok, "mycli --token [REDACTED]")
	}

	// Benign argv flags remain intact, including persisted AuditEntry.Argv containing shell punctuation.
	gotBenign := SanitizeArgv([]string{"mkdir", "-p", "/tmp/work dir"})
	if gotBenign != "mkdir -p /tmp/work dir" {
		t.Fatalf("SanitizeArgv benign = %q, want %q", gotBenign, "mkdir -p /tmp/work dir")
	}
	logger := NewAuditLogger(t.TempDir())
	if err := logger.Log(AuditEntry{
		Action:  "host_exec",
		Target:  "$HOME",
		Argv:    []string{"echo", "notes; security unlock-keychain", "-p", "docs"},
		Outcome: "succeeded",
	}); err != nil {
		t.Fatalf("Log(Argv benign) error = %v", err)
	}
	raw, err := os.ReadFile(logger.Path())
	if err != nil {
		t.Fatalf("read audit.jsonl: %v", err)
	}
	var entry AuditEntry
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(raw))), &entry); err != nil {
		t.Fatalf("unmarshal audit entry: %v", err)
	}
	if entry.Command != "echo notes; security unlock-keychain -p docs" {
		t.Fatalf("persisted argv Command = %q, want %q", entry.Command, "echo notes; security unlock-keychain -p docs")
	}
}

func TestNestedUnmatchedSubstitutionOpenersBoundedWork(t *testing.T) {
	openers := []struct {
		name  string
		input string
	}{
		{name: "process-sub-lt", input: strings.Repeat("<(", 200)},
		{name: "process-sub-gt", input: strings.Repeat(">(", 200)},
		{name: "cmd-sub", input: strings.Repeat("$(", 200)},
		{name: "double-quoted-cmd-sub", input: strings.Repeat(`"$(`, 200)},
		{name: "arith-open", input: strings.Repeat("$((", 200)},
		{name: "midword-process-sub", input: strings.Repeat("a<(", 200)},
	}

	for _, tc := range openers {
		t.Run(tc.name, func(t *testing.T) {
			var ps parenScanner
			lookups := 0
			for i := 0; i < len(tc.input); i++ {
				if openLen, ok := matchProcessSubOpen(tc.input, i); ok {
					lookups++
					_ = matchUnquotedRedirOpCached(tc.input, i, &ps)
					if got := ps.findMatchingParen(tc.input, i+openLen); got != -1 {
						t.Fatalf("findMatchingParen(%s, %d) = %d, want -1", tc.name, i+openLen, got)
					}
					continue
				}
				if openLen, ok := matchOpSkippingContinuations(tc.input, i, "$("); ok {
					lookups++
					if got := ps.findMatchingParen(tc.input, i+openLen); got != -1 {
						t.Fatalf("findMatchingParen(%s, %d) = %d, want -1", tc.name, i+openLen, got)
					}
				}
			}
			if lookups < 200 {
				t.Fatalf("%s performed only %d lookups, want >= 200", tc.name, lookups)
			}
			// Memoization must keep total scan iterations strictly linear in input length.
			maxAllowedSteps := 3 * len(tc.input)
			if ps.steps == 0 || ps.steps > maxAllowedSteps {
				t.Fatalf("%s performed %d paren scan steps for len=%d (want 1..%d)", tc.name, ps.steps, len(tc.input), maxAllowedSteps)
			}

			// End-to-end sanitizeAuditField must also stay fast and still redact/preserve trailing commands.
			full := tc.input + "; security unlock-keychain -p nested-unclosed-pass kc && mkdir -p /tmp/after-unmatched"
			got := sanitizeAuditField(full)
			if strings.Contains(got, "nested-unclosed-pass") {
				t.Fatalf("sanitizeAuditField(%s) leaked password in %q", tc.name, got)
			}
			if !strings.Contains(got, "mkdir -p /tmp/after-unmatched") {
				t.Fatalf("sanitizeAuditField(%s) failed to preserve benign -p in %q", tc.name, got)
			}
		})
	}

	// Unterminated bracket pattern inside a case command substitution must also perform linear work
	// (including all bytes examined during bracket lookahead).
	t.Run("unterminated-case-bracket-pattern", func(t *testing.T) {
		in200 := "$(case x in " + strings.Repeat("[", 200)
		in400 := "$(case x in " + strings.Repeat("[", 400)
		var ps200, ps400 parenScanner
		if got := ps200.findMatchingParen(in200, 2); got != -1 {
			t.Fatalf("findMatchingParen(in200) = %d, want -1", got)
		}
		if got := ps400.findMatchingParen(in400, 2); got != -1 {
			t.Fatalf("findMatchingParen(in400) = %d, want -1", got)
		}
		if ps200.steps == 0 || ps200.steps > 3*len(in200) {
			t.Fatalf("in200 steps = %d for len=%d, want 1..%d", ps200.steps, len(in200), 3*len(in200))
		}
		if ps400.steps == 0 || ps400.steps > 3*len(in400) {
			t.Fatalf("in400 steps = %d for len=%d, want 1..%d", ps400.steps, len(in400), 3*len(in400))
		}
		if ps400.steps > 3*ps200.steps {
			t.Fatalf("non-linear growth: steps(200)=%d, steps(400)=%d", ps200.steps, ps400.steps)
		}
	})

	// Repeated sibling substitutions containing '[' in case patterns (with or without a trailing ']'
	// outside the substitution) must scan strictly linearly and never let a trailing ']' capture the substitution.
	t.Run("sibling-case-bracket-substitutions", func(t *testing.T) {
		unit := `echo "$(case x in [) :;; esac)" `
		for _, suffix := range []string{"", "]"} {
			in100 := strings.Repeat(unit, 100) + suffix
			in200 := strings.Repeat(unit, 200) + suffix
			scanAll := func(s string) (int, int) {
				var ps parenScanner
				matched := 0
				for i := 0; i+1 < len(s); i++ {
					if s[i] == '$' && s[i+1] == '(' {
						end := ps.findMatchingParen(s, i+2)
						if end <= i+2 {
							t.Fatalf("sibling substitution (suffix=%q) at %d failed to close: %d", suffix, i, end)
						}
						matched++
						i = end
					}
				}
				return matched, ps.steps
			}
			m100, steps100 := scanAll(in100)
			m200, steps200 := scanAll(in200)
			if m100 != 100 || m200 != 200 {
				t.Fatalf("matched counts (suffix=%q) = (%d, %d), want (100, 200)", suffix, m100, m200)
			}
			if steps100 == 0 || steps100 > 4*len(in100) {
				t.Fatalf("steps100 (suffix=%q) = %d for len=%d, want 1..%d", suffix, steps100, len(in100), 4*len(in100))
			}
			if steps200 == 0 || steps200 > 4*len(in200) {
				t.Fatalf("steps200 (suffix=%q) = %d for len=%d, want 1..%d", suffix, steps200, len(in200), 4*len(in200))
			}
			if steps200 > 3*steps100 {
				t.Fatalf("non-linear sibling growth (suffix=%q): steps(100)=%d, steps(200)=%d", suffix, steps100, steps200)
			}
		}

		// Trailing ']' after the substitution inside the same double-quoted word must not defeat redaction,
		// and valid POSIX quoted/escaped ')' inside bracket patterns must still redact matched arm passwords.
		trailingCases := []struct {
			name   string
			input  string
			secret string
		}{
			{
				name:   "unclosed-bracket-pattern-with-trailing-bracket-in-same-quoted-word",
				input:  `echo "$(case [ in [) security unlock-keychain -p trailing-bracket-pass kc;; esac)]" && mkdir -p /tmp/tb-safe`,
				secret: "trailing-bracket-pass",
			},
			{
				name:   "quoted-rparen-bracket-pattern-with-trailing-bracket",
				input:  `echo "$(case ")" in [")"]) security unlock-keychain -p dq-bracket-pass kc;; esac)]" && mkdir -p /tmp/tb-safe`,
				secret: "dq-bracket-pass",
			},
			{
				name:   "escaped-rparen-bracket-pattern-with-trailing-bracket",
				input:  `echo "$(case ")" in [\)] ) security unlock-keychain -p esc-bracket-pass kc;; esac)]" && mkdir -p /tmp/tb-safe`,
				secret: "esc-bracket-pass",
			},
		}
		for _, tc := range trailingCases {
			got := sanitizeAuditField(tc.input)
			if !strings.Contains(got, "unlock-keychain -p [REDACTED] kc") || strings.Contains(got, tc.secret) {
				t.Fatalf("%s: sanitizeAuditField = %q", tc.name, got)
			}
			if !strings.Contains(got, "mkdir -p /tmp/tb-safe") {
				t.Fatalf("%s: benign -p altered in %q", tc.name, got)
			}
		}
	})

	// Repeated unmatched substitutions containing unterminated here-documents (both identical and
	// distinct delimiters) must stay strictly linear on a single scanner.
	t.Run("unterminated-heredoc-unmatched-openers", func(t *testing.T) {
		buildSame := func(count int) string {
			return `"` + strings.Repeat("$(cat <<EOF\n", count) + `"`
		}
		buildDistinct := func(count int) string {
			var b strings.Builder
			b.WriteByte('"')
			for i := 0; i < count; i++ {
				b.WriteString("$(cat <<E")
				b.WriteString(fmt.Sprintf("%d", i))
				b.WriteByte('\n')
			}
			b.WriteByte('"')
			return b.String()
		}
		buildCommentBackslash := func(count int) string {
			return `"` + strings.Repeat("$(cat <<EOF # \\\n", count) + `"`
		}
		for _, mode := range []struct {
			name  string
			build func(int) string
		}{
			{name: "same-delim", build: buildSame},
			{name: "distinct-delims", build: buildDistinct},
			{name: "comment-backslash-chain", build: buildCommentBackslash},
		} {
			in100 := mode.build(100)
			in200 := mode.build(200)
			scanUnmatched := func(s string) (int, int) {
				var ps parenScanner
				lookups := 0
				for i := 0; i+1 < len(s); i++ {
					if s[i] == '$' && s[i+1] == '(' {
						lookups++
						if end := ps.findMatchingParen(s, i+2); end != -1 {
							t.Fatalf("%s opener at %d = %d, want -1", mode.name, i, end)
						}
					}
				}
				return lookups, ps.steps
			}
			l100, steps100 := scanUnmatched(in100)
			l200, steps200 := scanUnmatched(in200)
			if l100 != 100 || l200 != 200 {
				t.Fatalf("%s lookups = (%d, %d), want (100, 200)", mode.name, l100, l200)
			}
			if steps100 == 0 || steps100 > 6*len(in100) {
				t.Fatalf("%s steps100 = %d for len=%d, want 1..%d", mode.name, steps100, len(in100), 6*len(in100))
			}
			if steps200 == 0 || steps200 > 6*len(in200) {
				t.Fatalf("%s steps200 = %d for len=%d, want 1..%d", mode.name, steps200, len(in200), 6*len(in200))
			}
			if steps200 > 3*steps100 {
				t.Fatalf("%s non-linear growth: steps(100)=%d, steps(200)=%d", mode.name, steps100, steps200)
			}
		}
	})

	// Verify iterative parenScanner handles nested substitutions inside case subject/arms.
	nestedCase := `: > "$(case "a$(echo x)b" in a*b) security unlock-keychain -p iter-case-pass kc; printf /tmp/out;; esac)"`
	gotCase := sanitizeAuditField(nestedCase)
	if !strings.Contains(gotCase, "unlock-keychain -p [REDACTED] kc") || strings.Contains(gotCase, "iter-case-pass") {
		t.Fatalf("sanitizeAuditField(nestedCase) = %q", gotCase)
	}
}
