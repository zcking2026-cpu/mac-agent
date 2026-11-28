package jobs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/mac-agent/mac-agent/internal/protocol"
)

func boolPtr(v bool) *bool {
	return &v
}

func helperJobRequest(wsID, mode string, extraArgs ...string) protocol.JobStartRequest {
	argv := append([]string{os.Args[0], "-test.run=^TestHelperProcess$", "--", mode}, extraArgs...)
	return protocol.JobStartRequest{
		WorkspaceID: wsID,
		Argv:        argv,
		Env: map[string]string{
			"GO_WANT_HELPER_PROCESS": "1",
		},
	}
}

// TestHelperProcess is invoked as a cross-platform subprocess by job engine tests.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	defer os.Exit(0)

	args := os.Args
	sepIdx := -1
	for i, a := range args {
		if a == "--" {
			sepIdx = i
			break
		}
	}
	if sepIdx < 0 || sepIdx+1 >= len(args) {
		os.Exit(2)
	}
	mode := args[sepIdx+1]
	rest := args[sepIdx+2:]

	switch mode {
	case "fast":
		msg := "fast-ok"
		if len(rest) > 0 {
			msg = rest[0]
		}
		fmt.Println(msg)
	case "slow":
		delayMs := 250
		if len(rest) > 0 {
			if v, err := strconv.Atoi(rest[0]); err == nil {
				delayMs = v
			}
		}
		time.Sleep(time.Duration(delayMs) * time.Millisecond)
		fmt.Println("slow-done")
	case "sleep":
		delayMs := 30000
		if len(rest) > 0 {
			if v, err := strconv.Atoi(rest[0]); err == nil {
				delayMs = v
			}
		}
		time.Sleep(time.Duration(delayMs) * time.Millisecond)
	case "spawn_grandchild_sleep":
		child := exec.Command(os.Args[0], "-test.run=^TestHelperProcess$", "--", "sleep", "30000")
		child.Env = os.Environ()
		child.Stdout = os.Stdout
		child.Stderr = os.Stderr
		if err := child.Start(); err != nil {
			fmt.Fprintf(os.Stderr, "spawn grandchild: %v\n", err)
			os.Exit(3)
		}
		time.Sleep(30 * time.Second)
	case "large_bytes":
		size := 40 * 1024
		if len(rest) > 0 {
			if v, err := strconv.Atoi(rest[0]); err == nil {
				size = v
			}
		}
		chunk := []byte("0123456789中文测试ABCDEFGHIJKLMNOPQRSTUVWXYZ\n")
		written := 0
		for written < size {
			n, _ := os.Stdout.Write(chunk)
			written += n
		}
	case "utf8_stream":
		lines := 1200
		if len(rest) > 0 {
			if v, err := strconv.Atoi(rest[0]); err == nil {
				lines = v
			}
		}
		for i := 1; i <= lines; i++ {
			fmt.Printf("line-%04d: 你好世界_并发多字节日志测试_🚀_alpha\n", i)
			if i%120 == 0 {
				time.Sleep(15 * time.Millisecond)
			}
		}
		fmt.Print("final-line-without-newline: 最后一行无换行符_END")
	default:
		fmt.Fprintf(os.Stderr, "unknown helper mode %q\n", mode)
		os.Exit(2)
	}
}

func newTestManager(t *testing.T, retentionCount, retentionDays int) (*Manager, *LockManager, string, string) {
	t.Helper()
	wsRoot := t.TempDir()
	stateDir := t.TempDir()
	locks := NewLockManager()
	mgr := NewManager(wsRoot, stateDir, locks, os.Environ(), 10, 60, retentionCount, retentionDays)
	return mgr, locks, wsRoot, stateDir
}

func envSliceToMap(env []string) map[string]string {
	out := make(map[string]string, len(env))
	for _, entry := range env {
		if k, v, ok := strings.Cut(entry, "="); ok {
			out[k] = v
		}
	}
	return out
}

func TestHydrateEnvSetsUTF8AndMergesExtraPath(t *testing.T) {
	t.Setenv("MAC_AGENT_EXISTING_VAR", "preserve-me")
	t.Setenv("LANG", "C")
	t.Setenv("LC_ALL", "C")
	existingPath := os.Getenv("PATH")

	hydrated := HydrateEnv([]string{"/custom/toolchain/bin"}, map[string]string{
		"CUSTOM_TOKEN": "xyz123",
	})
	m := envSliceToMap(hydrated)

	if m["LANG"] != "en_US.UTF-8" {
		t.Fatalf("LANG = %q, want en_US.UTF-8", m["LANG"])
	}
	if m["LC_ALL"] != "en_US.UTF-8" {
		t.Fatalf("LC_ALL = %q, want en_US.UTF-8", m["LC_ALL"])
	}
	if m["MAC_AGENT_EXISTING_VAR"] != "preserve-me" {
		t.Fatalf("existing env var clobbered: got %q", m["MAC_AGENT_EXISTING_VAR"])
	}
	if m["CUSTOM_TOKEN"] != "xyz123" {
		t.Fatalf("CUSTOM_TOKEN = %q, want xyz123", m["CUSTOM_TOKEN"])
	}

	gotPath := m["PATH"]
	for _, want := range []string{"/custom/toolchain/bin", "/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"} {
		if !strings.Contains(gotPath, want) {
			t.Fatalf("PATH %q missing %q", gotPath, want)
		}
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		wantLocalBin := filepath.Join(home, ".local", "bin")
		if !strings.Contains(gotPath, wantLocalBin) {
			t.Fatalf("PATH %q missing %q", gotPath, wantLocalBin)
		}
	}
	for _, part := range filepath.SplitList(existingPath) {
		if part == "" {
			continue
		}
		if !strings.Contains(gotPath, part) {
			t.Fatalf("PATH %q clobbered existing entry %q", gotPath, part)
		}
	}

	// Deterministic login-shell env probe & NUL-delimited awk-style output test
	// (including rc startup banner noise before the NUL sentinel, multi-line values, and macOS awk fallback command).
	wantCmd := `printf '\0'; env -0 2>/dev/null || /usr/bin/awk 'BEGIN{for(k in ENVIRON) printf "%s=%s%c",k,ENVIRON[k],0}'`
	if loginShellEnvProbeCmd != wantCmd {
		t.Fatalf("loginShellEnvProbeCmd = %q, want %q", loginShellEnvProbeCmd, wantCmd)
	}
	if strings.Contains(loginShellEnvProbeCmd, "env -0") && !strings.Contains(loginShellEnvProbeCmd, "awk") {
		t.Fatalf("probe command lacks BSD/macOS awk fallback: %q", loginShellEnvProbeCmd)
	}

	base := []string{"PATH=/usr/bin:/bin", "KEEP_BASE=1", "LANG=C"}
	shellBannerAndAwkOut := []byte(
		"Welcome banner\nBANNER_NOISE=ignore_me\n\x00" +
			"PATH=/Users/dev/.nvm/bin:/usr/local/bin\x00" +
			"CARGO_HOME=/Users/dev/.cargo\x00" +
			"MULTI=line1\nline2=still_val\x00" +
			"EMPTY=\x00" +
			"BAD KEY=nope\x00",
	)
	parsedProbe := parseProbeNullEnv(shellBannerAndAwkOut)
	merged := hydrateEnv(base, parsedProbe, "/Users/dev", ":", []string{"/extra/bin"}, map[string]string{"FOO": "bar"})
	mm := envSliceToMap(merged)
	if _, leaked := mm["BANNER_NOISE"]; leaked {
		t.Fatalf("startup banner variable before NUL sentinel leaked into env: %+v", mm)
	}
	if _, leaked := mm["BAD KEY"]; leaked {
		t.Fatalf("invalid env key leaked into env: %+v", mm)
	}
	if mm["KEEP_BASE"] != "1" || mm["CARGO_HOME"] != "/Users/dev/.cargo" || mm["FOO"] != "bar" {
		t.Fatalf("unexpected merged env: %+v", mm)
	}
	if val, ok := mm["EMPTY"]; !ok || val != "" {
		t.Fatalf("EMPTY env var = (%q, %v), want (\"\", true)", val, ok)
	}
	if mm["MULTI"] != "line1\nline2=still_val" {
		t.Fatalf("MULTI = %q, want multiline value", mm["MULTI"])
	}
	if mm["LANG"] != "en_US.UTF-8" || mm["LC_ALL"] != "en_US.UTF-8" {
		t.Fatalf("locale not enforced: LANG=%q LC_ALL=%q", mm["LANG"], mm["LC_ALL"])
	}
	for _, want := range []string{"/extra/bin", "/Users/dev/.nvm/bin", "/opt/homebrew/bin", "/usr/local/bin", "/Users/dev/.cargo/bin", "/Users/dev/.local/bin", "/usr/bin"} {
		if !strings.Contains(mm["PATH"], want) {
			t.Fatalf("merged PATH %q missing %q", mm["PATH"], want)
		}
	}
	if got := parseProbeNullEnv([]byte("no-nul-sentinel")); got != nil {
		t.Fatalf("parseProbeNullEnv without NUL sentinel = %v, want nil", got)
	}
}

func TestJobHybridWaitFastAndSlow(t *testing.T) {
	mgr, _, _, _ := newTestManager(t, 50, 7)

	// Fast command finishes within wait_ms.
	fastReq := helperJobRequest("ws1", "fast", "hello-hybrid")
	fastReq.WaitMs = 5000
	fastInfo, err := mgr.Start(context.Background(), fastReq)
	if err != nil {
		t.Fatalf("Start fast job: %v", err)
	}
	if fastInfo.Status != protocol.JobSucceeded {
		t.Fatalf("fast Status = %q, want %q (output=%q)", fastInfo.Status, protocol.JobSucceeded, fastInfo.Output)
	}
	if fastInfo.ExitCode == nil || *fastInfo.ExitCode != 0 {
		t.Fatalf("fast ExitCode = %v, want 0", fastInfo.ExitCode)
	}
	if !strings.Contains(fastInfo.Output, "hello-hybrid") {
		t.Fatalf("fast Output = %q, want hello-hybrid", fastInfo.Output)
	}
	if fastInfo.NextOffset != fastInfo.LogSize || fastInfo.Truncated {
		t.Fatalf("unexpected NextOffset=%d LogSize=%d Truncated=%v", fastInfo.NextOffset, fastInfo.LogSize, fastInfo.Truncated)
	}

	// Fast command exceeding 32 KB caps inline output at 32 KB tail on valid UTF-8 boundary.
	bigReq := helperJobRequest("ws1", "large_bytes", "49152")
	bigReq.WaitMs = 5000
	bigInfo, err := mgr.Start(context.Background(), bigReq)
	if err != nil {
		t.Fatalf("Start large fast job: %v", err)
	}
	if bigInfo.Status != protocol.JobSucceeded {
		t.Fatalf("big Status = %q, want succeeded", bigInfo.Status)
	}
	if !bigInfo.Truncated {
		t.Fatalf("expected Truncated=true for >32KB output (LogSize=%d)", bigInfo.LogSize)
	}
	if len(bigInfo.Output) > maxInlineOutputBytes || len(bigInfo.Output) == 0 {
		t.Fatalf("inline Output len = %d, want (0, %d]", len(bigInfo.Output), maxInlineOutputBytes)
	}
	if !utf8.ValidString(bigInfo.Output) {
		t.Fatalf("inline 32KB tail output is not valid UTF-8")
	}

	// Slow command exceeds wait_ms -> JobRunning, then ReadLogs(..., waitMs: 5000) wakes on output/completion.
	slowReq := helperJobRequest("ws1", "slow", "250")
	slowReq.WaitMs = 20
	slowInfo, err := mgr.Start(context.Background(), slowReq)
	if err != nil {
		t.Fatalf("Start slow job: %v", err)
	}
	if slowInfo.Status != protocol.JobRunning || slowInfo.JobID == "" {
		t.Fatalf("slow Start = %+v, want JobRunning with non-empty JobID", slowInfo)
	}

	var combined strings.Builder
	var off int64
	var finalResp protocol.JobLogsResponse
	for i := 0; i < 10; i++ {
		resp, rerr := mgr.ReadLogs(context.Background(), slowInfo.JobID, off, 0, 0, 5000)
		if rerr != nil {
			t.Fatalf("ReadLogs slow job: %v", rerr)
		}
		combined.WriteString(resp.Content)
		off = resp.NextOffset
		finalResp = resp
		if resp.EOF {
			break
		}
	}
	if finalResp.Status != protocol.JobSucceeded || !finalResp.EOF {
		t.Fatalf("ReadLogs final = %+v, want succeeded + EOF", finalResp)
	}
	if finalResp.ExitCode == nil || *finalResp.ExitCode != 0 {
		t.Fatalf("ReadLogs ExitCode = %v, want 0", finalResp.ExitCode)
	}
	if !strings.Contains(combined.String(), "slow-done") {
		t.Fatalf("ReadLogs Content = %q, want slow-done", combined.String())
	}

	// Quiet slow command exceeds wait_ms -> single ReadLogs(..., waitMs: 5000) blocks until completion.
	quietReq := helperJobRequest("ws1", "sleep", "200")
	quietReq.WaitMs = 20
	quietInfo, err := mgr.Start(context.Background(), quietReq)
	if err != nil {
		t.Fatalf("Start quiet slow job: %v", err)
	}
	if quietInfo.Status != protocol.JobRunning {
		t.Fatalf("quiet Start = %+v, want JobRunning", quietInfo)
	}
	quietLogs, err := mgr.ReadLogs(context.Background(), quietInfo.JobID, 0, 0, 0, 5000)
	if err != nil {
		t.Fatalf("ReadLogs quiet slow job: %v", err)
	}
	if quietLogs.Status != protocol.JobSucceeded || !quietLogs.EOF {
		t.Fatalf("quiet ReadLogs = %+v, want succeeded + EOF", quietLogs)
	}

	// Shell command string invocation works on both Windows and Unix.
	shellInfo, err := mgr.Start(context.Background(), protocol.JobStartRequest{
		WorkspaceID: "ws1",
		Command:     "echo shell_invocation_ok",
		WaitMs:      5000,
	})
	if err != nil {
		t.Fatalf("Start shell command: %v", err)
	}
	if shellInfo.Status != protocol.JobSucceeded || !strings.Contains(shellInfo.Output, "shell_invocation_ok") {
		t.Fatalf("shell job = %+v", shellInfo)
	}
}

func TestJobLogPaginationUTF8AndTailLines(t *testing.T) {
	mgr, _, _, _ := newTestManager(t, 50, 7)

	const totalLines = 1200
	var expectedBuf bytes.Buffer
	for i := 1; i <= totalLines; i++ {
		fmt.Fprintf(&expectedBuf, "line-%04d: 你好世界_并发多字节日志测试_🚀_alpha\n", i)
	}
	expectedBuf.WriteString("final-line-without-newline: 最后一行无换行符_END")
	expected := expectedBuf.String()
	if len(expected) <= 64*1024 {
		t.Fatalf("test fixture must exceed 64KB, got %d", len(expected))
	}

	req := helperJobRequest("ws-utf8", "utf8_stream", strconv.Itoa(totalLines))
	req.WaitMs = 10
	jobInfo, err := mgr.Start(context.Background(), req)
	if err != nil {
		t.Fatalf("Start utf8_stream: %v", err)
	}

	// Launch concurrent incremental readers using odd chunk sizes (101 and 1023 bytes)
	// that intentionally cut across 3-byte CJK and 4-byte emoji UTF-8 runes.
	const readers = 4
	limits := []int{101, 1023, 257, 4093}
	var wg sync.WaitGroup
	errs := make(chan error, readers+2)

	for r := 0; r < readers; r++ {
		limit := limits[r]
		wg.Add(1)
		go func(lim int) {
			defer wg.Done()
			var got strings.Builder
			var offset int64
			for {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				resp, rerr := mgr.ReadLogs(ctx, jobInfo.JobID, offset, lim, 0, 500)
				cancel()
				if rerr != nil {
					errs <- fmt.Errorf("ReadLogs(offset=%d, limit=%d): %w", offset, lim, rerr)
					return
				}
				if !utf8.ValidString(resp.Content) {
					errs <- fmt.Errorf("invalid UTF-8 in chunk at offset=%d limit=%d: %q", offset, lim, resp.Content)
					return
				}
				if len(resp.Content) > lim {
					errs <- fmt.Errorf("chunk len %d exceeded limit %d", len(resp.Content), lim)
					return
				}
				if resp.NextOffset != offset+int64(len(resp.Content)) {
					errs <- fmt.Errorf("NextOffset mismatch: got %d, want %d", resp.NextOffset, offset+int64(len(resp.Content)))
					return
				}
				got.WriteString(resp.Content)
				offset = resp.NextOffset
				if resp.EOF {
					break
				}
			}
			if got.String() != expected {
				errs <- fmt.Errorf("reconstructed log mismatch (limit=%d): got len %d, want len %d", lim, got.Len(), len(expected))
			}
		}(limit)
	}

	// Concurrent tailLines poller & metadata inspector while job streams.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 15; i++ {
			resp, rerr := mgr.ReadLogs(context.Background(), jobInfo.JobID, 0, 0, 10, 50)
			if rerr != nil {
				errs <- fmt.Errorf("concurrent tailLines: %w", rerr)
				return
			}
			if !utf8.ValidString(resp.Content) {
				errs <- fmt.Errorf("concurrent tailLines invalid UTF-8")
				return
			}
			_, _ = mgr.Get(jobInfo.JobID)
			_ = mgr.ActiveJobs()
			if resp.EOF {
				return
			}
		}
	}()

	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	// Verify final tailLines: 10 accurately returns last 9 newline-terminated lines + final line without '\n'.
	tailResp, err := mgr.ReadLogs(context.Background(), jobInfo.JobID, 0, 0, 10, 0)
	if err != nil {
		t.Fatalf("final tailLines ReadLogs: %v", err)
	}
	var wantTail strings.Builder
	for i := totalLines - 8; i <= totalLines; i++ {
		fmt.Fprintf(&wantTail, "line-%04d: 你好世界_并发多字节日志测试_🚀_alpha\n", i)
	}
	wantTail.WriteString("final-line-without-newline: 最后一行无换行符_END")

	if tailResp.Content != wantTail.String() {
		t.Fatalf("tailLines(10) mismatch:\ngot:  %q\nwant: %q", tailResp.Content, wantTail.String())
	}
	if !tailResp.EOF || tailResp.NextOffset != int64(len(expected)) {
		t.Fatalf("tailLines EOF=%v NextOffset=%d, want true / %d", tailResp.EOF, tailResp.NextOffset, len(expected))
	}

	// Verify tailLines: 1 on output with no trailing '\n'.
	tailOne, err := mgr.ReadLogs(context.Background(), jobInfo.JobID, 0, 0, 1, 0)
	if err != nil {
		t.Fatalf("tailLines(1): %v", err)
	}
	if tailOne.Content != "final-line-without-newline: 最后一行无换行符_END" {
		t.Fatalf("tailLines(1) = %q", tailOne.Content)
	}
}

func TestJobLogTailLinesWithLimitReturnsNewestBytes(t *testing.T) {
	mgr, _, _, _ := newTestManager(t, 50, 7)

	// 1. Finished job whose last 200 lines exceed limit: ReadLogs must return the newest
	// trailing <= limit bytes (containing the final error line), aligned to valid UTF-8.
	const totalLines = 250
	req := helperJobRequest("ws-tail-limit", "utf8_stream", strconv.Itoa(totalLines))
	req.WaitMs = 15000
	jobInfo, err := mgr.Start(context.Background(), req)
	if err != nil {
		t.Fatalf("Start utf8_stream: %v", err)
	}
	if jobInfo.Status != protocol.JobSucceeded {
		t.Fatalf("job Status = %q, want succeeded", jobInfo.Status)
	}

	const limit = 301 // Intentionally cuts across multi-byte CJK/emoji runes inside the 200-line tail window.
	resp, err := mgr.ReadLogs(context.Background(), jobInfo.JobID, 0, limit, 200, 0)
	if err != nil {
		t.Fatalf("ReadLogs tail_lines+limit: %v", err)
	}
	if len(resp.Content) == 0 || len(resp.Content) > limit {
		t.Fatalf("Content len = %d, want (0, %d]", len(resp.Content), limit)
	}
	if len(resp.Content) <= limit-utf8.UTFMax {
		t.Fatalf("Content len = %d unexpectedly small for limit=%d", len(resp.Content), limit)
	}
	if !utf8.ValidString(resp.Content) {
		t.Fatalf("Content is not valid UTF-8: %q", resp.Content)
	}
	wantSuffix := "line-0250: 你好世界_并发多字节日志测试_🚀_alpha\nfinal-line-without-newline: 最后一行无换行符_END"
	if !strings.HasSuffix(resp.Content, wantSuffix) {
		t.Fatalf("tail_lines+limit returned older bytes instead of newest tail:\ngot:  %q\nwant suffix: %q", resp.Content, wantSuffix)
	}
	if strings.Contains(resp.Content, "line-0051:") {
		t.Fatalf("tail_lines+limit unexpectedly included oldest line of tail window: %q", resp.Content)
	}
	if resp.Offset != resp.TotalBytes-int64(len(resp.Content)) {
		t.Fatalf("Offset = %d, want TotalBytes(%d)-len(%d)=%d", resp.Offset, resp.TotalBytes, len(resp.Content), resp.TotalBytes-int64(len(resp.Content)))
	}
	if resp.NextOffset != resp.TotalBytes || !resp.EOF {
		t.Fatalf("NextOffset=%d TotalBytes=%d EOF=%v, want NextOffset==TotalBytes and EOF=true", resp.NextOffset, resp.TotalBytes, resp.EOF)
	}

	// 2. Running job with tailLines + limit AND an incomplete trailing UTF-8 rune at EOF:
	// must trim both head and tail partial runes, preserve accurate Offset/NextOffset/EOF,
	// and allow incremental resumption from NextOffset to recover the complete rune.
	if err := os.MkdirAll(mgr.jobsDir, 0o755); err != nil {
		t.Fatalf("MkdirAll jobsDir: %v", err)
	}
	jobID := "job-running-tail-utf8-0001"
	logPath := filepath.Join(mgr.jobsDir, jobID+".log")
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		t.Fatalf("open log file: %v", err)
	}
	defer f.Close()

	rec := &jobRecord{
		info: protocol.JobInfo{
			JobID:       jobID,
			WorkspaceID: "ws-tail-utf8",
			Command:     "xcodebuild",
			Status:      protocol.JobRunning,
			StartedAt:   time.Now().UTC(),
		},
		logPath:  logPath,
		logFile:  f,
		cancelCh: make(chan struct{}),
		waitDone: make(chan struct{}),
		done:     make(chan struct{}),
		notifyCh: make(chan struct{}),
	}
	mgr.mu.Lock()
	mgr.jobs[jobID] = rec
	mgr.mu.Unlock()

	writer := &jobLogWriter{job: rec}
	var headLines strings.Builder
	for i := 1; i <= 8; i++ {
		fmt.Fprintf(&headLines, "older-line-%02d: 你好世界测试日志内容_padding\n", i)
	}
	headLines.WriteString("FINAL_XCODE_ERROR: 测试_")
	// Append first 2 bytes of 3-byte UTF-8 rune '中' (0xE4 0xB8 0xAD).
	partialPayload := append([]byte(headLines.String()), 0xE4, 0xB8)
	if _, err := writer.Write(partialPayload); err != nil {
		t.Fatalf("writer.Write partial: %v", err)
	}

	// Choose limit so slice start falls inside a multi-byte rune in older-line while tail ends mid-rune.
	const runLimit = 50
	runResp, err := mgr.ReadLogs(context.Background(), jobID, 0, runLimit, 10, 0)
	if err != nil {
		t.Fatalf("ReadLogs running tail_lines+limit: %v", err)
	}
	if runResp.EOF {
		t.Fatalf("running job returned EOF=true")
	}
	if !utf8.ValidString(runResp.Content) {
		t.Fatalf("running tail_lines+limit returned invalid UTF-8: %q", runResp.Content)
	}
	if !strings.HasSuffix(runResp.Content, "FINAL_XCODE_ERROR: 测试_") {
		t.Fatalf("running tail_lines+limit Content = %q, want suffix %q", runResp.Content, "FINAL_XCODE_ERROR: 测试_")
	}
	if strings.Contains(runResp.Content, "older-line-01") {
		t.Fatalf("running tail_lines+limit included older-line-01: %q", runResp.Content)
	}
	if runResp.NextOffset != runResp.Offset+int64(len(runResp.Content)) {
		t.Fatalf("NextOffset=%d != Offset(%d)+len(%d)", runResp.NextOffset, runResp.Offset, len(runResp.Content))
	}
	if runResp.NextOffset != runResp.TotalBytes-2 {
		t.Fatalf("NextOffset=%d, want TotalBytes(%d)-2=%d so incomplete rune bytes are retried", runResp.NextOffset, runResp.TotalBytes, runResp.TotalBytes-2)
	}

	// Finish the split UTF-8 rune and mark the job finished, then read incrementally from NextOffset.
	if _, err := writer.Write([]byte{0xAD, '\n'}); err != nil {
		t.Fatalf("writer.Write rest of rune: %v", err)
	}
	rec.mu.Lock()
	exitZero := 0
	finishedAt := time.Now().UTC()
	rec.info.Status = protocol.JobSucceeded
	rec.info.ExitCode = &exitZero
	rec.info.FinishedAt = &finishedAt
	_ = rec.logFile.Close()
	rec.logFile = nil
	rec.broadcastLocked()
	close(rec.done)
	rec.mu.Unlock()

	contResp, err := mgr.ReadLogs(context.Background(), jobID, runResp.NextOffset, 4096, 0, 0)
	if err != nil {
		t.Fatalf("ReadLogs continuation: %v", err)
	}
	if contResp.Content != "中\n" || !contResp.EOF || contResp.NextOffset != contResp.TotalBytes {
		t.Fatalf("continuation ReadLogs = %+v, want Content=%q EOF=true NextOffset==TotalBytes", contResp, "中\n")
	}
}

func TestJobCancelAndTimeoutKillsProcess(t *testing.T) {
	mgr, _, _, _ := newTestManager(t, 50, 7)

	// Start a sleeping process that also spawns a sleeping grandchild holding stdout open.
	cancelReq := helperJobRequest("ws-cancel", "spawn_grandchild_sleep")
	cancelReq.WaitMs = 50
	start := time.Now()
	job1, err := mgr.Start(context.Background(), cancelReq)
	if err != nil {
		t.Fatalf("Start cancel job: %v", err)
	}
	if job1.Status != protocol.JobRunning {
		t.Fatalf("expected JobRunning, got %q", job1.Status)
	}

	// Give helper a moment to spawn its grandchild before cancelling.
	time.Sleep(150 * time.Millisecond)

	cancelled, err := mgr.Cancel(job1.JobID)
	if err != nil {
		t.Fatalf("Cancel: %v", err)
	}
	if cancelled.Status != protocol.JobCancelled {
		t.Fatalf("Cancel Status = %q, want %q", cancelled.Status, protocol.JobCancelled)
	}
	if elapsed := time.Since(start); elapsed > 6*time.Second {
		t.Fatalf("Cancel took too long (%v); child/grandchild process may have leaked", elapsed)
	}

	// Workspace lock must already be released right after Cancel returns.
	followUp := helperJobRequest("ws-cancel", "fast", "after-cancel")
	followUp.WaitMs = 3000
	afterInfo, err := mgr.Start(context.Background(), followUp)
	if err != nil || afterInfo.Status != protocol.JobSucceeded {
		t.Fatalf("expected immediate follow-up job after Cancel to succeed, got info=%+v err=%v", afterInfo, err)
	}

	// Short timeout_sec transitions sleeping process tree to JobTimedOut promptly.
	timeoutReq := helperJobRequest("ws-timeout", "spawn_grandchild_sleep")
	timeoutReq.TimeoutSec = 1
	timeoutReq.WaitMs = 50
	t0 := time.Now()
	job2, err := mgr.Start(context.Background(), timeoutReq)
	if err != nil {
		t.Fatalf("Start timeout job: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	logs, err := mgr.ReadLogs(ctx, job2.JobID, 0, 0, 0, 8000)
	if err != nil {
		t.Fatalf("ReadLogs timed-out job: %v", err)
	}
	if logs.Status != protocol.JobTimedOut {
		t.Fatalf("timeout Status = %q, want %q", logs.Status, protocol.JobTimedOut)
	}
	if elapsed := time.Since(t0); elapsed > 7*time.Second {
		t.Fatalf("Timeout took too long (%v); grandchild process may have leaked", elapsed)
	}
}

func TestWorkspaceLockFailFastAndNonExclusive(t *testing.T) {
	mgr, locks, _, _ := newTestManager(t, 50, 7)

	exclReq := helperJobRequest("ws1", "sleep", "5000")
	exclReq.WaitMs = 20
	running, err := mgr.Start(context.Background(), exclReq)
	if err != nil {
		t.Fatalf("Start exclusive job: %v", err)
	}
	defer func() {
		_, _ = mgr.Cancel(running.JobID)
	}()

	// Second exclusive job on ws1 fails immediately with ErrWorkspaceBusy wrapping BlockingInfo.
	t0 := time.Now()
	_, err = mgr.Start(context.Background(), helperJobRequest("ws1", "fast"))
	if elapsed := time.Since(t0); elapsed > 200*time.Millisecond {
		t.Fatalf("exclusive lock conflict was not fail-fast: %v", elapsed)
	}
	if !errors.Is(err, ErrWorkspaceBusy) {
		t.Fatalf("expected ErrWorkspaceBusy, got %v", err)
	}
	var busyErr *WorkspaceBusyError
	if !errors.As(err, &busyErr) {
		t.Fatalf("expected *WorkspaceBusyError via errors.As, got %T", err)
	}
	if busyErr.Blocking.BlockingJobID != running.JobID {
		t.Fatalf("BlockingJobID = %q, want %q", busyErr.Blocking.BlockingJobID, running.JobID)
	}
	if busyErr.Blocking.BlockingKind != "job" {
		t.Fatalf("BlockingKind = %q, want job", busyErr.Blocking.BlockingKind)
	}

	// Direct LockManager.TryAcquire also fails fast with ErrWorkspaceBusy.
	_, err = locks.TryAcquire("ws1", protocol.BlockingInfo{BlockingKind: "sync", StartedAt: time.Now().UTC()})
	if !errors.Is(err, ErrWorkspaceBusy) {
		t.Fatalf("TryAcquire expected ErrWorkspaceBusy, got %v", err)
	}
	if !strings.Contains(err.Error(), running.JobID) {
		t.Fatalf("expected error %q to mention blocking job_id %q", err.Error(), running.JobID)
	}

	// Non-exclusive job on ws1 succeeds concurrently.
	nonExclReq := helperJobRequest("ws1", "fast", "non-excl-ok")
	nonExclReq.Exclusive = boolPtr(false)
	nonExclReq.WaitMs = 3000
	nonExclInfo, err := mgr.Start(context.Background(), nonExclReq)
	if err != nil {
		t.Fatalf("Start non-exclusive job: %v", err)
	}
	if nonExclInfo.Status != protocol.JobSucceeded || !strings.Contains(nonExclInfo.Output, "non-excl-ok") {
		t.Fatalf("non-exclusive job = %+v", nonExclInfo)
	}

	// Exclusive job on a different workspace ws2 succeeds concurrently.
	ws2Req := helperJobRequest("ws2", "fast", "ws2-ok")
	ws2Req.WaitMs = 3000
	ws2Info, err := mgr.Start(context.Background(), ws2Req)
	if err != nil {
		t.Fatalf("Start ws2 job: %v", err)
	}
	if ws2Info.Status != protocol.JobSucceeded {
		t.Fatalf("ws2 job = %+v", ws2Info)
	}

	// Traversal workspace_id / subdir rejected.
	if _, err := mgr.Start(context.Background(), helperJobRequest("../escape", "fast")); err == nil {
		t.Fatalf("expected traversal workspace_id to fail")
	}
	badSubdir := helperJobRequest("ws2", "fast")
	badSubdir.Subdir = "../../etc"
	if _, err := mgr.Start(context.Background(), badSubdir); err == nil {
		t.Fatalf("expected traversal subdir to fail")
	}
}

func TestJobRetentionPrunesOldLogs(t *testing.T) {
	const keepCount = 3
	mgr, _, _, stateDir := newTestManager(t, keepCount, 7)

	// Create an old orphan/expired log file older than 7 days to verify retentionDays pruning too.
	jobsDir := filepath.Join(stateDir, "jobs")
	if err := os.MkdirAll(jobsDir, 0o755); err != nil {
		t.Fatalf("mkdir jobsDir: %v", err)
	}
	agedLog := filepath.Join(jobsDir, "job-aged-old.log")
	if err := os.WriteFile(agedLog, []byte("aged"), 0o644); err != nil {
		t.Fatalf("write aged log: %v", err)
	}
	oldTime := time.Now().Add(-10 * 24 * time.Hour)
	if err := os.Chtimes(agedLog, oldTime, oldTime); err != nil {
		t.Fatalf("chtimes aged log: %v", err)
	}

	jobIDs := make([]string, 0, 6)
	for i := 0; i < 6; i++ {
		req := helperJobRequest("ws-ret", "fast", fmt.Sprintf("run-%d", i))
		req.WaitMs = 3000
		info, err := mgr.Start(context.Background(), req)
		if err != nil {
			t.Fatalf("Start job %d: %v", i, err)
		}
		if info.Status != protocol.JobSucceeded {
			t.Fatalf("job %d status = %q", i, info.Status)
		}
		jobIDs = append(jobIDs, info.JobID)
	}

	if _, err := os.Stat(agedLog); !os.IsNotExist(err) {
		t.Fatalf("expected aged log %s to be pruned, stat err=%v", agedLog, err)
	}

	entries, err := os.ReadDir(jobsDir)
	if err != nil {
		t.Fatalf("ReadDir %s: %v", jobsDir, err)
	}
	var logNames []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".log") {
			logNames = append(logNames, e.Name())
		}
	}
	if len(logNames) != keepCount {
		t.Fatalf("expected %d retained log files, got %d (%v)", keepCount, len(logNames), logNames)
	}

	for i, id := range jobIDs {
		p := filepath.Join(jobsDir, id+".log")
		_, statErr := os.Stat(p)
		if i < len(jobIDs)-keepCount {
			if !os.IsNotExist(statErr) {
				t.Fatalf("expected oldest log %s to be pruned, stat err=%v", id, statErr)
			}
		} else if statErr != nil {
			t.Fatalf("expected recent log %s to be retained: %v", id, statErr)
		}
	}
	_ = runtime.GOOS
}

func TestJobRetentionDoesNotPruneConcurrentlyStartingOrRunningJob(t *testing.T) {
	mgr, _, _, stateDir := newTestManager(t, 1, 7)
	jobsDir := filepath.Join(stateDir, "jobs")

	// Start a slow job whose log must survive while retentionCount=1 prunes completed jobs.
	slowReq := helperJobRequest("ws-slow-keep", "slow", "300")
	slowReq.WaitMs = 15
	slowInfo, err := mgr.Start(context.Background(), slowReq)
	if err != nil {
		t.Fatalf("Start slow job: %v", err)
	}
	if slowInfo.Status != protocol.JobRunning {
		t.Fatalf("slow Status = %q, want running", slowInfo.Status)
	}

	// Hammer pruneLogs concurrently while starting and completing jobs with retentionCount=1.
	stopPruner := make(chan struct{})
	var prunerWG sync.WaitGroup
	prunerWG.Add(1)
	go func() {
		defer prunerWG.Done()
		for {
			select {
			case <-stopPruner:
				return
			default:
				mgr.pruneLogs("")
			}
		}
	}()

	for i := 0; i < 8; i++ {
		req := helperJobRequest(fmt.Sprintf("ws-fast-%d", i), "fast", fmt.Sprintf("keep-ok-%d", i))
		req.WaitMs = 5000
		info, serr := mgr.Start(context.Background(), req)
		if serr != nil {
			close(stopPruner)
			prunerWG.Wait()
			t.Fatalf("Start fast job %d: %v", i, serr)
		}
		if info.Status != protocol.JobSucceeded {
			close(stopPruner)
			prunerWG.Wait()
			t.Fatalf("fast job %d status = %q", i, info.Status)
		}
		wantOut := fmt.Sprintf("keep-ok-%d", i)
		if !strings.Contains(info.Output, wantOut) {
			close(stopPruner)
			prunerWG.Wait()
			t.Fatalf("fast job %d output %q missing %q (log may have been pruned prematurely)", i, info.Output, wantOut)
		}
	}

	close(stopPruner)
	prunerWG.Wait()

	// Verify the concurrently running slow job kept its log intact and finishes cleanly.
	var combined strings.Builder
	var off int64
	var finalSlow protocol.JobLogsResponse
	for i := 0; i < 10; i++ {
		resp, rerr := mgr.ReadLogs(context.Background(), slowInfo.JobID, off, 0, 0, 5000)
		if rerr != nil {
			t.Fatalf("ReadLogs slow job: %v", rerr)
		}
		combined.WriteString(resp.Content)
		off = resp.NextOffset
		finalSlow = resp
		if resp.EOF {
			break
		}
	}
	if finalSlow.Status != protocol.JobSucceeded || !finalSlow.EOF {
		t.Fatalf("slow final = %+v, want succeeded + EOF", finalSlow)
	}
	if !strings.Contains(combined.String(), "slow-done") {
		t.Fatalf("slow log %q missing slow-done", combined.String())
	}

	// Only 1 completed job log should be retained after all jobs finish (retentionCount=1).
	entries, err := os.ReadDir(jobsDir)
	if err != nil {
		t.Fatalf("ReadDir %s: %v", jobsDir, err)
	}
	var logCount int
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".log") {
			logCount++
		}
	}
	if logCount != 1 {
		t.Fatalf("expected 1 retained log file with retentionCount=1, got %d", logCount)
	}

	// Verify failed cmd.Start cleans up registered job, log file, and workspace lock.
	badReq := protocol.JobStartRequest{
		WorkspaceID: "ws-bad-start",
		Argv:        []string{"nonexistent-mac-agent-binary-xyz-12345"},
		WaitMs:      1000,
	}
	if _, err := mgr.Start(context.Background(), badReq); err == nil {
		t.Fatalf("expected missing binary Start to fail")
	}
	if active := mgr.ActiveJobs(); len(active) != 0 {
		t.Fatalf("expected 0 active jobs after failed Start, got %+v", active)
	}
	entriesAfterBad, err := os.ReadDir(jobsDir)
	if err != nil {
		t.Fatalf("ReadDir after failed Start: %v", err)
	}
	var badCheckCount int
	for _, e := range entriesAfterBad {
		if strings.HasSuffix(e.Name(), ".log") {
			badCheckCount++
		}
	}
	if badCheckCount != 1 {
		t.Fatalf("expected no orphan log left by failed Start (want 1, got %d)", badCheckCount)
	}
	recoverReq := helperJobRequest("ws-bad-start", "fast", "recovered")
	recoverReq.WaitMs = 3000
	recoverInfo, err := mgr.Start(context.Background(), recoverReq)
	if err != nil || recoverInfo.Status != protocol.JobSucceeded {
		t.Fatalf("expected workspace lock released after failed Start, got info=%+v err=%v", recoverInfo, err)
	}
}
