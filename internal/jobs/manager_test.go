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

func readLogsUntilEOF(t *testing.T, mgr *Manager, jobID string) (protocol.JobLogsResponse, string) {
	t.Helper()
	var combined strings.Builder
	var off int64
	var last protocol.JobLogsResponse
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	for i := 0; i < 20; i++ {
		resp, err := mgr.ReadLogs(ctx, jobID, off, 0, 0, 5000)
		if err != nil {
			t.Fatalf("ReadLogs(%s, off=%d): %v", jobID, off, err)
		}
		combined.WriteString(resp.Content)
		off = resp.NextOffset
		last = resp
		if resp.EOF {
			return last, combined.String()
		}
	}
	t.Fatalf("ReadLogs(%s) did not reach EOF; last=%+v content=%q", jobID, last, combined.String())
	return last, combined.String()
}

func TestBuildQueueMultiProjectConcurrencyAndFIFO(t *testing.T) {
	mgr, locks, _, _ := newTestManager(t, 50, 7)
	mgr.SetQueueConfig(2, 5, 60)

	// Verify LockManager.SetOnRelease fires outside l.mu and ActiveSyncCount tracks "sync" locks.
	onReleaseCalled := make(chan string, 2)
	var syncCountInsideCB int
	locks.SetOnRelease(func(key string) {
		syncCountInsideCB = locks.ActiveSyncCount()
		onReleaseCalled <- key
	})
	relSync, err := locks.TryAcquire("ws-sync-probe", protocol.BlockingInfo{
		BlockingKind: "sync",
		StartedAt:    time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("TryAcquire sync probe: %v", err)
	}
	if got := locks.ActiveSyncCount(); got != 1 {
		t.Fatalf("ActiveSyncCount = %d, want 1", got)
	}
	relSync()
	select {
	case k := <-onReleaseCalled:
		if k != "ws-sync-probe" {
			t.Fatalf("onRelease key = %q, want ws-sync-probe", k)
		}
		if syncCountInsideCB != 0 {
			t.Fatalf("ActiveSyncCount inside onRelease = %d, want 0", syncCountInsideCB)
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for SetOnRelease callback")
	}
	// Restore SetQueueConfig's onRelease hook.
	mgr.SetQueueConfig(2, 5, 60)

	ws1Req := helperJobRequest("ws1", "slow", "350")
	ws1Req.WaitMs = 20
	ws1Job, err := mgr.Start(context.Background(), ws1Req)
	if err != nil || ws1Job.Status != protocol.JobRunning {
		t.Fatalf("Start ws1: info=%+v err=%v", ws1Job, err)
	}

	ws2Req := helperJobRequest("ws2", "sleep", "5000")
	ws2Req.WaitMs = 20
	ws2Job, err := mgr.Start(context.Background(), ws2Req)
	if err != nil || ws2Job.Status != protocol.JobRunning {
		t.Fatalf("Start ws2: info=%+v err=%v", ws2Job, err)
	}
	defer func() {
		_, _ = mgr.Cancel(ws2Job.JobID)
	}()

	cs := mgr.ConcurrencyStatus()
	if cs.MaxConcurrentJobs != 2 || cs.RunningSlots != 2 || cs.QueuedCount != 0 || cs.MaxQueuedJobs != 5 {
		t.Fatalf("ConcurrencyStatus before queue = %+v", cs)
	}

	// Third project queues automatically under default "auto" policy.
	ws3Req := helperJobRequest("ws3", "fast", "ws3-ran")
	ws3Req.WaitMs = 0
	ws3Job, err := mgr.Start(context.Background(), ws3Req)
	if err != nil {
		t.Fatalf("Start ws3 queued: %v", err)
	}
	if ws3Job.Status != protocol.JobQueued {
		t.Fatalf("ws3 Status = %q, want %q", ws3Job.Status, protocol.JobQueued)
	}
	if ws3Job.QueuePosition != 1 {
		t.Fatalf("ws3 QueuePosition = %d, want 1", ws3Job.QueuePosition)
	}
	if ws3Job.QueuedAt == nil || ws3Job.QueuedAt.IsZero() {
		t.Fatalf("ws3 QueuedAt = %v, want non-zero timestamp", ws3Job.QueuedAt)
	}

	if queued := mgr.QueuedJobs(); len(queued) != 1 || queued[0].JobID != ws3Job.JobID || queued[0].QueuePosition != 1 {
		t.Fatalf("QueuedJobs = %+v, want [ws3Job]", queued)
	}
	if active := mgr.ActiveJobs(); len(active) != 2 {
		t.Fatalf("ActiveJobs len = %d, want 2 (queued job must not appear in ActiveJobs)", len(active))
	}

	// ReadLogs on queued job returns Status=queued, QueuePosition=1, EOF=false.
	qLogs, err := mgr.ReadLogs(context.Background(), ws3Job.JobID, 0, 0, 0, 0)
	if err != nil {
		t.Fatalf("ReadLogs queued ws3: %v", err)
	}
	if qLogs.Status != protocol.JobQueued || qLogs.QueuePosition != 1 || qLogs.EOF || qLogs.Content != "" {
		t.Fatalf("ReadLogs queued ws3 = %+v, want queued pos=1 eof=false", qLogs)
	}

	// ws3 lock must already be held as "queued_job" to protect against concurrent sync.
	_, lockErr := locks.TryAcquire("ws3", protocol.BlockingInfo{BlockingKind: "sync", StartedAt: time.Now().UTC()})
	var busyErr *WorkspaceBusyError
	if !errors.As(lockErr, &busyErr) {
		t.Fatalf("expected WorkspaceBusyError on queued ws3, got %v", lockErr)
	}
	if busyErr.Blocking.BlockingKind != "queued_job" || busyErr.Blocking.BlockingJobID != ws3Job.JobID {
		t.Fatalf("ws3 Blocking = %+v, want queued_job %q", busyErr.Blocking, ws3Job.JobID)
	}

	// Wait for ws1 to finish -> ws3 auto-dispatches and completes.
	ws1Logs, _ := readLogsUntilEOF(t, mgr, ws1Job.JobID)
	if ws1Logs.Status != protocol.JobSucceeded {
		t.Fatalf("ws1 final logs = %+v", ws1Logs)
	}

	ws3Logs, ws3Content := readLogsUntilEOF(t, mgr, ws3Job.JobID)
	if ws3Logs.Status != protocol.JobSucceeded || !ws3Logs.EOF || !strings.Contains(ws3Content, "ws3-ran") {
		t.Fatalf("ws3 final logs = %+v content=%q, want succeeded with ws3-ran", ws3Logs, ws3Content)
	}

	ws3Final, err := mgr.Get(ws3Job.JobID)
	if err != nil {
		t.Fatalf("Get ws3 final: %v", err)
	}
	if ws3Final.QueuePosition != 0 || ws3Final.StartedAt.IsZero() || ws3Final.QueuedAt == nil {
		t.Fatalf("ws3 final metadata = %+v", ws3Final)
	}
	if queued := mgr.QueuedJobs(); len(queued) != 0 {
		t.Fatalf("expected empty QueuedJobs after dispatch, got %+v", queued)
	}
}

func TestBuildQueueNoHeadOfLineBlocking(t *testing.T) {
	mgr, locks, _, _ := newTestManager(t, 50, 7)
	mgr.SetQueueConfig(2, 5, 60)

	ws1Req := helperJobRequest("ws1", "sleep", "5000")
	ws1Req.WaitMs = 20
	ws1Job, err := mgr.Start(context.Background(), ws1Req)
	if err != nil || ws1Job.Status != protocol.JobRunning {
		t.Fatalf("Start ws1 = %+v err=%v", ws1Job, err)
	}
	defer func() {
		_ = mgr.CancelAllActiveAndQueued(context.Background())
	}()

	ws2Req := helperJobRequest("ws2", "sleep", "5000")
	ws2Req.WaitMs = 20
	ws2Job, err := mgr.Start(context.Background(), ws2Req)
	if err != nil {
		t.Fatalf("Start ws2: %v", err)
	}
	defer func() {
		_, _ = mgr.Cancel(ws2Job.JobID)
	}()

	// Position 1: ws1 follow-up with queue_policy="wait" (blocked by ws1 lock).
	ws1FollowReq := helperJobRequest("ws1", "fast", "ws1-followup")
	ws1FollowReq.QueuePolicy = "wait"
	ws1FollowReq.WaitMs = 0
	ws1Follow, err := mgr.Start(context.Background(), ws1FollowReq)
	if err != nil || ws1Follow.Status != protocol.JobQueued || ws1Follow.QueuePosition != 1 {
		t.Fatalf("Start ws1 followup = %+v err=%v", ws1Follow, err)
	}

	// Position 2: ws3 with queue_policy="auto" (ws3 lock acquired).
	ws3Req := helperJobRequest("ws3", "fast", "ws3-no-hol")
	ws3Req.QueuePolicy = "auto"
	ws3Req.WaitMs = 0
	ws3Job, err := mgr.Start(context.Background(), ws3Req)
	if err != nil || ws3Job.Status != protocol.JobQueued || ws3Job.QueuePosition != 2 {
		t.Fatalf("Start ws3 = %+v err=%v", ws3Job, err)
	}

	// Free slot 2 by cancelling ws2 while ws1 is STILL running -> ws3 must dispatch immediately!
	if _, err := mgr.Cancel(ws2Job.JobID); err != nil {
		t.Fatalf("Cancel ws2: %v", err)
	}

	ws3Logs, ws3Content := readLogsUntilEOF(t, mgr, ws3Job.JobID)
	if ws3Logs.Status != protocol.JobSucceeded || !strings.Contains(ws3Content, "ws3-no-hol") {
		t.Fatalf("ws3 logs = %+v content=%q, want succeeded ws3-no-hol without head-of-line blocking", ws3Logs, ws3Content)
	}

	// ws1 follow-up must still be queued at position 1 while ws1 is running.
	stillQueued, err := mgr.Get(ws1Follow.JobID)
	if err != nil {
		t.Fatalf("Get ws1Follow: %v", err)
	}
	if stillQueued.Status != protocol.JobQueued || stillQueued.QueuePosition != 1 {
		t.Fatalf("ws1Follow = %+v, want still queued at pos 1", stillQueued)
	}

	// Cancelling ws1 wakes ws1Follow immediately.
	if _, err := mgr.Cancel(ws1Job.JobID); err != nil {
		t.Fatalf("Cancel ws1: %v", err)
	}
	ws1FollowLogs, ws1FollowContent := readLogsUntilEOF(t, mgr, ws1Follow.JobID)
	if ws1FollowLogs.Status != protocol.JobSucceeded || !strings.Contains(ws1FollowContent, "ws1-followup") {
		t.Fatalf("ws1Follow logs = %+v content=%q, want succeeded ws1-followup", ws1FollowLogs, ws1FollowContent)
	}

	// Releasing a non-queued "sync" lock wakes a "wait"-queued job immediately via SetOnRelease.
	relSync, err := locks.TryAcquire("ws-sync-wake", protocol.BlockingInfo{
		BlockingKind: "sync",
		StartedAt:    time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("TryAcquire ws-sync-wake: %v", err)
	}
	syncWaitReq := helperJobRequest("ws-sync-wake", "fast", "woken-by-sync-release")
	syncWaitReq.QueuePolicy = "wait"
	syncWaitReq.WaitMs = 0
	syncWaitJob, err := mgr.Start(context.Background(), syncWaitReq)
	if err != nil || syncWaitJob.Status != protocol.JobQueued || syncWaitJob.QueuePosition != 1 {
		relSync()
		t.Fatalf("Start syncWaitJob = %+v err=%v", syncWaitJob, err)
	}
	relSync()
	syncLogs, syncContent := readLogsUntilEOF(t, mgr, syncWaitJob.JobID)
	if syncLogs.Status != protocol.JobSucceeded || !strings.Contains(syncContent, "woken-by-sync-release") {
		t.Fatalf("syncWaitJob = %+v content=%q, want succeeded woken-by-sync-release", syncLogs, syncContent)
	}
}

func TestBuildQueuePoliciesFailFastQueueFullAndCancel(t *testing.T) {
	mgr, locks, _, _ := newTestManager(t, 50, 7)
	mgr.SetQueueConfig(1, 2, 60)

	ws1Req := helperJobRequest("ws1", "sleep", "5000")
	ws1Req.WaitMs = 20
	ws1Job, err := mgr.Start(context.Background(), ws1Req)
	if err != nil || ws1Job.Status != protocol.JobRunning {
		t.Fatalf("Start ws1 = %+v err=%v", ws1Job, err)
	}
	defer func() {
		_ = mgr.CancelAllActiveAndQueued(context.Background())
	}()

	// Invalid queue_policy returns ErrInvalidQueuePolicy.
	badPolicyReq := helperJobRequest("ws2", "fast")
	badPolicyReq.QueuePolicy = "whenever"
	if _, err := mgr.Start(context.Background(), badPolicyReq); !errors.Is(err, ErrInvalidQueuePolicy) {
		t.Fatalf("invalid queue_policy err = %v, want ErrInvalidQueuePolicy", err)
	}

	// fail_fast on idle workspace when global slots are full returns ErrConcurrencyBusy without locking ws2.
	ffReq := helperJobRequest("ws2", "fast")
	ffReq.QueuePolicy = "fail_fast"
	if _, err := mgr.Start(context.Background(), ffReq); !errors.Is(err, ErrConcurrencyBusy) {
		t.Fatalf("fail_fast err = %v, want ErrConcurrencyBusy", err)
	}
	relCheck, err := locks.TryAcquire("ws2", protocol.BlockingInfo{BlockingKind: "sync", StartedAt: time.Now().UTC()})
	if err != nil {
		t.Fatalf("ws2 lock leaked after fail_fast rejection: %v", err)
	}
	relCheck()

	// Default "auto" on busy ws1 still returns ErrWorkspaceBusy.
	if _, err := mgr.Start(context.Background(), helperJobRequest("ws1", "fast")); !errors.Is(err, ErrWorkspaceBusy) {
		t.Fatalf("auto on busy ws1 err = %v, want ErrWorkspaceBusy", err)
	}

	// Fill queue to maxQueued=2.
	ws2Req := helperJobRequest("ws2", "fast", "ws2-ok")
	ws2Req.WaitMs = 0
	ws2Job, err := mgr.Start(context.Background(), ws2Req)
	if err != nil || ws2Job.QueuePosition != 1 {
		t.Fatalf("Start ws2 queued = %+v err=%v", ws2Job, err)
	}

	ws3Req := helperJobRequest("ws3", "fast", "ws3-ok")
	ws3Req.WaitMs = 0
	ws3Job, err := mgr.Start(context.Background(), ws3Req)
	if err != nil || ws3Job.QueuePosition != 2 {
		t.Fatalf("Start ws3 queued = %+v err=%v", ws3Job, err)
	}

	// Queue overflow returns ErrQueueFull and does not leak ws4 lock.
	if _, err := mgr.Start(context.Background(), helperJobRequest("ws4", "fast")); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("overflow auto err = %v, want ErrQueueFull", err)
	}
	relWS4, err := locks.TryAcquire("ws4", protocol.BlockingInfo{BlockingKind: "sync", StartedAt: time.Now().UTC()})
	if err != nil {
		t.Fatalf("ws4 lock leaked after ErrQueueFull: %v", err)
	}
	relWS4()

	// Queue overflow under "wait" policy also returns ErrQueueFull.
	ws1WaitOverflow := helperJobRequest("ws1", "fast")
	ws1WaitOverflow.QueuePolicy = "wait"
	if _, err := mgr.Start(context.Background(), ws1WaitOverflow); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("overflow wait err = %v, want ErrQueueFull", err)
	}

	// Cancel queued ws2 -> JobCancelled, ws2 lock released immediately, ws3 shifts to pos 1.
	cancelledWS2, err := mgr.Cancel(ws2Job.JobID)
	if err != nil {
		t.Fatalf("Cancel queued ws2: %v", err)
	}
	if cancelledWS2.Status != protocol.JobCancelled || cancelledWS2.QueuePosition != 0 || cancelledWS2.FinishedAt == nil {
		t.Fatalf("cancelled ws2 = %+v", cancelledWS2)
	}

	relWS2, err := locks.TryAcquire("ws2", protocol.BlockingInfo{BlockingKind: "sync", StartedAt: time.Now().UTC()})
	if err != nil {
		t.Fatalf("ws2 lock not released after Cancel(queued): %v", err)
	}
	relWS2()

	ws3After, err := mgr.Get(ws3Job.JobID)
	if err != nil {
		t.Fatalf("Get ws3 after ws2 cancel: %v", err)
	}
	if ws3After.Status != protocol.JobQueued || ws3After.QueuePosition != 1 {
		t.Fatalf("ws3 after ws2 cancel = %+v, want queued pos=1", ws3After)
	}

	if cancelled := mgr.CancelAllActiveAndQueued(context.Background()); cancelled != 2 {
		t.Fatalf("CancelAllActiveAndQueued = %d, want 2 (ws1 running + ws3 queued)", cancelled)
	}
}

func TestBuildQueueWaitTimeoutAndCallerDisconnectAutoCancel(t *testing.T) {
	mgr, locks, _, _ := newTestManager(t, 50, 7)
	mgr.SetQueueConfig(1, 5, 1)
	mgr.maxQueueWait = 80 * time.Millisecond

	ws1Req := helperJobRequest("ws1", "sleep", "5000")
	ws1Req.WaitMs = 20
	ws1Job, err := mgr.Start(context.Background(), ws1Req)
	if err != nil || ws1Job.Status != protocol.JobRunning {
		t.Fatalf("Start ws1 = %+v err=%v", ws1Job, err)
	}
	defer func() {
		_ = mgr.CancelAllActiveAndQueued(context.Background())
	}()

	// (a) Short queue wait expires into JobTimedOut and releases lock.
	ws2Req := helperJobRequest("ws2", "fast", "should-timeout")
	ws2Req.WaitMs = 0
	ws2Job, err := mgr.Start(context.Background(), ws2Req)
	if err != nil || ws2Job.Status != protocol.JobQueued {
		t.Fatalf("Start ws2 = %+v err=%v", ws2Job, err)
	}

	toLogs, err := mgr.ReadLogs(context.Background(), ws2Job.JobID, 0, 0, 0, 2000)
	if err != nil {
		t.Fatalf("ReadLogs timed-out queued ws2: %v", err)
	}
	if toLogs.Status != protocol.JobTimedOut || !toLogs.EOF || !strings.Contains(toLogs.Content, "job timed out waiting in build queue") {
		t.Fatalf("ws2 timeout logs = %+v, want JobTimedOut + queue timeout message", toLogs)
	}
	relWS2, err := locks.TryAcquire("ws2", protocol.BlockingInfo{BlockingKind: "sync", StartedAt: time.Now().UTC()})
	if err != nil {
		t.Fatalf("ws2 lock not released after queue timeout: %v", err)
	}
	relWS2()

	// (b) Cancelling ctx during wait_ms while STILL JobQueued auto-cancels/dequeues and releases lock.
	mgr.maxQueueWait = 60 * time.Second
	ctxQueued, cancelQueued := context.WithCancel(context.Background())
	go func() {
		time.Sleep(60 * time.Millisecond)
		cancelQueued()
	}()

	ws3Req := helperJobRequest("ws3", "fast", "never-dispatched")
	ws3Req.WaitMs = 5000
	ws3Info, err := mgr.Start(ctxQueued, ws3Req)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Start ws3 with cancelled ctx err = %v, want context.Canceled", err)
	}
	if ws3Info.JobID == "" || ws3Info.Status != protocol.JobCancelled {
		t.Fatalf("ws3Info = %+v, want non-empty JobID with Status=cancelled", ws3Info)
	}
	if queued := mgr.QueuedJobs(); len(queued) != 0 {
		t.Fatalf("expected QueuedJobs empty after disconnect auto-cancel, got %+v", queued)
	}
	relWS3, err := locks.TryAcquire("ws3", protocol.BlockingInfo{BlockingKind: "sync", StartedAt: time.Now().UTC()})
	if err != nil {
		t.Fatalf("ws3 lock not released after disconnect auto-cancel: %v", err)
	}
	relWS3()

	// (c) Cancelling ctx during wait_ms AFTER transitioning to JobRunning keeps job running.
	if _, err := mgr.Cancel(ws1Job.JobID); err != nil {
		t.Fatalf("Cancel ws1: %v", err)
	}
	blockerReq := helperJobRequest("ws-blocker", "slow", "120")
	blockerReq.WaitMs = 15
	blockerJob, err := mgr.Start(context.Background(), blockerReq)
	if err != nil || blockerJob.Status != protocol.JobRunning {
		t.Fatalf("Start blocker = %+v err=%v", blockerJob, err)
	}

	ctxRunning, cancelRunning := context.WithCancel(context.Background())
	ws4Req := helperJobRequest("ws4", "slow", "400")
	ws4Req.WaitMs = 5000
	type startRes struct {
		info protocol.JobInfo
		err  error
	}
	resCh := make(chan startRes, 1)
	go func() {
		info, serr := mgr.Start(ctxRunning, ws4Req)
		resCh <- startRes{info: info, err: serr}
	}()

	// Wait until ws4 transitions from queued to running, then cancel caller ctx.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		foundRunning := false
		for _, aj := range mgr.ActiveJobs() {
			if aj.WorkspaceID == "ws4" && aj.Status == protocol.JobRunning {
				foundRunning = true
				break
			}
		}
		if foundRunning {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancelRunning()

	res := <-resCh
	if !errors.Is(res.err, context.Canceled) {
		t.Fatalf("Start ws4 after running err = %v, want context.Canceled", res.err)
	}
	if res.info.Status != protocol.JobRunning || res.info.JobID == "" {
		t.Fatalf("ws4 info on disconnect while running = %+v, want JobRunning", res.info)
	}

	ws4Logs, ws4Content := readLogsUntilEOF(t, mgr, res.info.JobID)
	if ws4Logs.Status != protocol.JobSucceeded || !strings.Contains(ws4Content, "slow-done") {
		t.Fatalf("ws4 must finish running after caller disconnect, got %+v content=%q", ws4Logs, ws4Content)
	}
}

func TestNonSlotCountedJobsBypassBuildSlots(t *testing.T) {
	mgr, locks, _, _ := newTestManager(t, 50, 7)
	mgr.SetQueueConfig(1, 5, 60)

	// Saturate the single build slot with ws1.
	ws1Req := helperJobRequest("ws1", "sleep", "5000")
	ws1Req.WaitMs = 20
	ws1Job, err := mgr.Start(context.Background(), ws1Req)
	if err != nil || ws1Job.Status != protocol.JobRunning {
		t.Fatalf("Start ws1 = %+v err=%v", ws1Job, err)
	}

	// Non-exclusive workspace job bypasses build slots and finishes immediately.
	nonExclReq := helperJobRequest("ws2", "fast", "non-excl-bypass")
	nonExclReq.Exclusive = boolPtr(false)
	nonExclReq.WaitMs = 5000
	nonExclInfo, err := mgr.Start(context.Background(), nonExclReq)
	if err != nil {
		t.Fatalf("Start non-exclusive ws2: %v", err)
	}
	if nonExclInfo.Status != protocol.JobSucceeded || !strings.Contains(nonExclInfo.Output, "non-excl-bypass") || nonExclInfo.QueuedAt != nil {
		t.Fatalf("non-exclusive job = %+v, want immediate succeeded without queueing", nonExclInfo)
	}

	// StartHostJob with UsesSlot=false bypasses build slots and finishes immediately.
	hostBypassInfo, err := mgr.StartHostJob(context.Background(), HostJobRequest{
		LockKey:   "__host_exec__",
		Exclusive: false,
		UsesSlot:  false,
		Argv:      []string{os.Args[0], "-test.run=^TestHelperProcess$", "--", "fast", "host-bypass"},
		Env:       map[string]string{"GO_WANT_HELPER_PROCESS": "1"},
		WaitMs:    5000,
	})
	if err != nil {
		t.Fatalf("StartHostJob UsesSlot=false: %v", err)
	}
	if hostBypassInfo.Status != protocol.JobSucceeded || !strings.Contains(hostBypassInfo.Output, "host-bypass") || hostBypassInfo.QueuedAt != nil {
		t.Fatalf("host bypass job = %+v, want immediate succeeded without queueing", hostBypassInfo)
	}

	// Slot-counted host job and exclusive workspace job queue behind ws1.
	hostSlotInfo, err := mgr.StartHostJob(context.Background(), HostJobRequest{
		LockKey:   "__host_install__",
		Exclusive: true,
		UsesSlot:  true,
		Argv:      []string{os.Args[0], "-test.run=^TestHelperProcess$", "--", "fast", "host-queued"},
		Env:       map[string]string{"GO_WANT_HELPER_PROCESS": "1"},
		WaitMs:    0,
	})
	if err != nil || hostSlotInfo.Status != protocol.JobQueued || hostSlotInfo.QueuePosition != 1 {
		t.Fatalf("StartHostJob UsesSlot=true = %+v err=%v, want queued pos=1", hostSlotInfo, err)
	}

	ws3Req := helperJobRequest("ws3", "fast", "ws3-queued")
	ws3Req.WaitMs = 0
	ws3Queued, err := mgr.Start(context.Background(), ws3Req)
	if err != nil || ws3Queued.Status != protocol.JobQueued || ws3Queued.QueuePosition != 2 {
		t.Fatalf("Start ws3 queued = %+v err=%v, want queued pos=2", ws3Queued, err)
	}

	// CancelAllActiveAndQueued cancels all 3 (1 running + 2 queued) and frees all slots and locks.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	n := mgr.CancelAllActiveAndQueued(ctx)
	if n != 3 {
		t.Fatalf("CancelAllActiveAndQueued = %d, want 3", n)
	}
	if active := mgr.ActiveJobs(); len(active) != 0 {
		t.Fatalf("ActiveJobs after CancelAll = %+v, want empty", active)
	}
	if queued := mgr.QueuedJobs(); len(queued) != 0 {
		t.Fatalf("QueuedJobs after CancelAll = %+v, want empty", queued)
	}
	if cs := mgr.ConcurrencyStatus(); cs.RunningSlots != 0 || cs.QueuedCount != 0 {
		t.Fatalf("ConcurrencyStatus after CancelAll = %+v, want 0 running / 0 queued", cs)
	}
	for _, key := range []string{"ws1", "__host_install__", "ws3"} {
		rel, lerr := locks.TryAcquireLock(key, protocol.BlockingInfo{BlockingKind: "sync", StartedAt: time.Now().UTC()})
		if lerr != nil {
			t.Fatalf("lock %q still held after CancelAllActiveAndQueued: %v", key, lerr)
		}
		rel()
	}
}
