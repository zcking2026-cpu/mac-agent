package recording

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/mac-agent/mac-agent/internal/jobs"
	"github.com/mac-agent/mac-agent/internal/protocol"
)

const (
	helperEnvKey      = "GO_WANT_RECORDING_HELPER"
	helperHeaderBytes = "FTYPMP42-HEADER\n"
	helperFooterBytes = "MOOV-FINALIZED\n"
)

// TestRecordingHelperProcess simulates a cross-platform video recorder subprocess.
// On Unix it waits for SIGINT to write the finalizing MOOV footer and exit 0;
// on Windows it waits for stdin EOF (closed by proc_windows.go) to finalize and exit 0.
func TestRecordingHelperProcess(t *testing.T) {
	if os.Getenv(helperEnvKey) != "1" {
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
	case "record", "record_exit130":
		if len(rest) == 0 {
			fmt.Fprintln(os.Stderr, "missing output file path")
			os.Exit(2)
		}
		outPath := rest[len(rest)-1]

		var sigCh chan os.Signal
		if runtime.GOOS != "windows" {
			sigCh = make(chan os.Signal, 2)
			signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		}

		f, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			fmt.Fprintf(os.Stderr, "open output %q: %v\n", outPath, err)
			os.Exit(3)
		}
		if _, err := f.WriteString(helperHeaderBytes); err != nil {
			_ = f.Close()
			os.Exit(4)
		}
		_ = f.Sync()

		if runtime.GOOS == "windows" {
			_, _ = io.Copy(io.Discard, os.Stdin)
		} else {
			<-sigCh
		}

		if _, err := f.WriteString(helperFooterBytes); err != nil {
			_ = f.Close()
			os.Exit(5)
		}
		_ = f.Sync()
		_ = f.Close()
		if mode == "record_exit130" {
			os.Exit(130)
		}
	case "empty_exit0":
		os.Exit(0)
	case "empty_exit0_stderr":
		fmt.Fprintln(os.Stderr, "could not create video from window")
		os.Exit(0)
	case "exit130":
		os.Exit(130)
	case "fail":
		fmt.Fprintln(os.Stderr, "simulated recorder failure")
		os.Exit(7)
	default:
		fmt.Fprintf(os.Stderr, "unknown helper mode %q\n", mode)
		os.Exit(2)
	}
}

type mockFFmpegCall struct {
	name string
	args []string
}

type mockFFmpegRunner struct {
	mu      sync.Mutex
	calls   []mockFFmpegCall
	handler func(call mockFFmpegCall) ([]byte, []byte, error)
}

func (m *mockFFmpegRunner) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	argsCopy := make([]string, len(args))
	copy(argsCopy, args)
	call := mockFFmpegCall{name: name, args: argsCopy}

	m.mu.Lock()
	m.calls = append(m.calls, call)
	m.mu.Unlock()

	if m.handler != nil {
		return m.handler(call)
	}
	return nil, nil, nil
}

func newHelperEnvStore(t *testing.T) *jobs.EnvStore {
	t.Helper()
	store := jobs.NewEnvStore(nil, map[string]string{
		helperEnvKey: "1",
	})
	return store
}

func helperRecorderArgs(mode string) []string {
	return []string{"-test.run=^TestRecordingHelperProcess$", "--", mode}
}

func waitForFileNonEmpty(t *testing.T, mgr *Manager, recID string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		info, err := mgr.Get(recID)
		if err == nil && info.SizeBytes > 0 {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for active recording %s to write initial bytes", recID)
}

func waitForTerminalRecording(t *testing.T, mgr *Manager, recID string) protocol.RecordingInfo {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		info, err := mgr.Get(recID)
		if err == nil && info.Status != protocol.RecordingActive {
			return info
		}
		time.Sleep(15 * time.Millisecond)
	}
	info, err := mgr.Get(recID)
	t.Fatalf("timed out waiting for recording %s to auto-stop (last info=%+v, err=%v)", recID, info, err)
	return protocol.RecordingInfo{}
}

func TestRecordingStartStopConflictAndDownloadGuard(t *testing.T) {
	stateDir := t.TempDir()
	mgr := NewManager(stateDir, newHelperEnvStore(t), nil, 120, 20, 7)
	ctx := context.Background()

	info, err := mgr.StartCustom(ctx, "simulator", "sim-1", 30, os.Args[0], helperRecorderArgs("record"))
	if err != nil {
		t.Fatalf("StartCustom failed: %v", err)
	}
	if info.Status != protocol.RecordingActive {
		t.Fatalf("Status = %q, want %q", info.Status, protocol.RecordingActive)
	}
	if !strings.HasPrefix(info.RecordingID, "rec-") {
		t.Fatalf("RecordingID = %q, want rec-<hex>", info.RecordingID)
	}

	// Ensure subprocess has finished startup and created the output file before Stop/conflict checks.
	waitForFileNonEmpty(t, mgr, info.RecordingID)

	// Concurrent start on same (kind, target) must fail fast with RecordingTargetBusyError wrapping ErrRecordingBusy.
	_, err = mgr.StartCustom(ctx, "simulator", "sim-1", 30, os.Args[0], helperRecorderArgs("record"))
	if !errors.Is(err, ErrRecordingBusy) {
		t.Fatalf("duplicate start err = %v, want ErrRecordingBusy", err)
	}
	var busyErr *RecordingTargetBusyError
	if !errors.As(err, &busyErr) {
		t.Fatalf("duplicate start err type = %T, want *RecordingTargetBusyError", err)
	}
	if busyErr.Active.RecordingID != info.RecordingID {
		t.Fatalf("busyErr.Active.RecordingID = %q, want %q", busyErr.Active.RecordingID, info.RecordingID)
	}

	// FilePath must reject download while recording is active.
	if _, _, err := mgr.FilePath(info.RecordingID); !errors.Is(err, ErrRecordingActive) {
		t.Fatalf("FilePath while active err = %v, want ErrRecordingActive", err)
	}

	// Path-traversal and invalid recording IDs must be rejected safely.
	for _, badID := range []string{"", "../secret", "rec-../escape", "rec-xyz!", "job-1234"} {
		if _, _, err := mgr.FilePath(badID); !errors.Is(err, ErrRecordingNotFound) {
			t.Fatalf("FilePath(%q) err = %v, want ErrRecordingNotFound", badID, err)
		}
		if _, err := mgr.Get(badID); !errors.Is(err, ErrRecordingNotFound) {
			t.Fatalf("Get(%q) err = %v, want ErrRecordingNotFound", badID, err)
		}
	}

	stopped, err := mgr.Stop(ctx, info.RecordingID)
	if err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
	if stopped.Status != protocol.RecordingStopped {
		t.Fatalf("stopped.Status = %q, want %q (error=%q)", stopped.Status, protocol.RecordingStopped, stopped.Error)
	}
	if stopped.StoppedAt == nil {
		t.Fatalf("stopped.StoppedAt is nil")
	}
	if stopped.SizeBytes <= 0 {
		t.Fatalf("stopped.SizeBytes = %d, want > 0", stopped.SizeBytes)
	}

	// Second Stop is idempotent.
	stoppedAgain, err := mgr.Stop(ctx, info.RecordingID)
	if err != nil || stoppedAgain.Status != protocol.RecordingStopped {
		t.Fatalf("idempotent Stop = (%+v, %v), want RecordingStopped", stoppedAgain, err)
	}

	mp4Path, fpInfo, err := mgr.FilePath(info.RecordingID)
	if err != nil {
		t.Fatalf("FilePath after Stop failed: %v", err)
	}
	if fpInfo.RecordingID != info.RecordingID || fpInfo.Status != protocol.RecordingStopped {
		t.Fatalf("fpInfo = %+v", fpInfo)
	}
	recDir := filepath.Join(stateDir, "recordings")
	if filepath.Dir(mp4Path) != recDir || filepath.Ext(mp4Path) != ".mp4" {
		t.Fatalf("unexpected mp4Path %q (expected inside %q)", mp4Path, recDir)
	}
	raw, err := os.ReadFile(mp4Path)
	if err != nil {
		t.Fatalf("read mp4Path %q: %v", mp4Path, err)
	}
	if !bytes.Contains(raw, []byte(helperHeaderBytes)) || !bytes.Contains(raw, []byte(helperFooterBytes)) {
		t.Fatalf("mp4 %q missing clean header/moov footer bytes: %q", mp4Path, string(raw))
	}

	// Target slot is released after Stop so a new recording on "sim-1" succeeds.
	restarted, err := mgr.StartCustom(ctx, "simulator", "sim-1", 30, os.Args[0], helperRecorderArgs("record"))
	if err != nil {
		t.Fatalf("restart on sim-1 failed: %v", err)
	}
	waitForFileNonEmpty(t, mgr, restarted.RecordingID)
	if _, err := mgr.Stop(ctx, restarted.RecordingID); err != nil {
		t.Fatalf("Stop restarted failed: %v", err)
	}
}

func TestRecordingMaxDurationAutoStops(t *testing.T) {
	stateDir := t.TempDir()
	mgr := NewManager(stateDir, newHelperEnvStore(t), nil, 120, 20, 7)
	mgr.durationOverride = 180 * time.Millisecond

	ctx := context.Background()
	info, err := mgr.StartCustom(ctx, "desktop", "display", 999, os.Args[0], helperRecorderArgs("record"))
	if err != nil {
		t.Fatalf("StartCustom failed: %v", err)
	}

	final := waitForTerminalRecording(t, mgr, info.RecordingID)
	if final.Status != protocol.RecordingStopped {
		t.Fatalf("auto-stop status = %q, want %q (error=%q)", final.Status, protocol.RecordingStopped, final.Error)
	}
	if final.StoppedAt == nil {
		t.Fatalf("auto-stop StoppedAt is nil")
	}
	if final.SizeBytes <= 0 {
		t.Fatalf("auto-stop SizeBytes = %d, want > 0", final.SizeBytes)
	}

	mp4Path, _, err := mgr.FilePath(info.RecordingID)
	if err != nil {
		t.Fatalf("FilePath after auto-stop failed: %v", err)
	}
	raw, err := os.ReadFile(mp4Path)
	if err != nil {
		t.Fatalf("read auto-stopped mp4: %v", err)
	}
	if !bytes.Contains(raw, []byte(helperFooterBytes)) {
		t.Fatalf("auto-stopped mp4 missing finalized MOOV footer: %q", string(raw))
	}
}

func TestRecordingRetentionPreservesActiveRecording(t *testing.T) {
	stateDir := t.TempDir()
	mgr := NewManager(stateDir, newHelperEnvStore(t), nil, 120, 2, 7)
	ctx := context.Background()

	// Seed an aged .mp4 file outside retentionDays to verify age-based pruning as well.
	recDir := filepath.Join(stateDir, "recordings")
	if err := os.MkdirAll(recDir, 0o755); err != nil {
		t.Fatalf("mkdir recordings: %v", err)
	}
	agedPath := filepath.Join(recDir, "rec-0000000000000001.mp4")
	if err := os.WriteFile(agedPath, []byte("aged-mp4"), 0o644); err != nil {
		t.Fatalf("write aged mp4: %v", err)
	}
	oldTime := time.Now().Add(-10 * 24 * time.Hour)
	if err := os.Chtimes(agedPath, oldTime, oldTime); err != nil {
		t.Fatalf("chtimes aged mp4: %v", err)
	}

	// Start an active recording and keep it running across all subsequent completed recordings.
	activeInfo, err := mgr.StartCustom(ctx, "simulator", "sim-active", 60, os.Args[0], helperRecorderArgs("record"))
	if err != nil {
		t.Fatalf("StartCustom active failed: %v", err)
	}
	defer func() {
		_, _ = mgr.Stop(context.Background(), activeInfo.RecordingID)
	}()
	waitForFileNonEmpty(t, mgr, activeInfo.RecordingID)

	var completed []protocol.RecordingInfo
	for i := 0; i < 3; i++ {
		target := fmt.Sprintf("sim-done-%d", i)
		started, serr := mgr.StartCustom(ctx, "simulator", target, 60, os.Args[0], helperRecorderArgs("record"))
		if serr != nil {
			t.Fatalf("StartCustom completed %d failed: %v", i, serr)
		}
		waitForFileNonEmpty(t, mgr, started.RecordingID)
		stopped, serr := mgr.Stop(ctx, started.RecordingID)
		if serr != nil {
			t.Fatalf("Stop completed %d failed: %v", i, serr)
		}
		if stopped.Status != protocol.RecordingStopped {
			t.Fatalf("completed %d status = %q", i, stopped.Status)
		}
		completed = append(completed, stopped)
		// Ensure distinct mtime/timestamp progression across filesystems.
		time.Sleep(20 * time.Millisecond)
	}

	if _, err := os.Stat(agedPath); !os.IsNotExist(err) {
		t.Fatalf("expected aged mp4 %s to be pruned, stat err=%v", agedPath, err)
	}

	// Oldest completed recording (completed[0]) must be pruned.
	oldestPath := filepath.Join(recDir, completed[0].RecordingID+".mp4")
	if _, err := os.Stat(oldestPath); !os.IsNotExist(err) {
		t.Fatalf("expected oldest completed %s to be pruned, stat err=%v", oldestPath, err)
	}
	if _, err := mgr.Get(completed[0].RecordingID); !errors.Is(err, ErrRecordingNotFound) {
		t.Fatalf("Get pruned recording err = %v, want ErrRecordingNotFound", err)
	}

	// 2 newest completed recordings must survive.
	for _, kept := range completed[1:] {
		if _, _, err := mgr.FilePath(kept.RecordingID); err != nil {
			t.Fatalf("expected kept recording %s to survive: %v", kept.RecordingID, err)
		}
	}

	// Active recording must NEVER be deleted by retention pruning.
	activePath := filepath.Join(recDir, activeInfo.RecordingID+".mp4")
	if st, err := os.Stat(activePath); err != nil || st.Size() == 0 {
		t.Fatalf("expected active recording %s to survive pruning, err=%v", activePath, err)
	}
	gotActive, err := mgr.Get(activeInfo.RecordingID)
	if err != nil || gotActive.Status != protocol.RecordingActive {
		t.Fatalf("active recording Get = (%+v, %v), want active", gotActive, err)
	}
}

func TestRecordingExtractFramesAndMissingFFmpeg(t *testing.T) {
	ctx := context.Background()

	// Part 1: Missing ffmpeg with real OS runner + isolated empty PATH returns ErrMissingFFmpeg.
	emptyPathDir := t.TempDir()
	emptyEnv := jobs.NewEnvStore(nil, nil)
	emptyEnv.SetForTest([]string{
		"PATH=" + emptyPathDir,
		helperEnvKey + "=1",
	})
	realMissingMgr := NewManager(t.TempDir(), emptyEnv, nil, 120, 20, 7)
	recReal, err := realMissingMgr.StartCustom(ctx, "simulator", "sim-real-missing", 30, os.Args[0], helperRecorderArgs("record"))
	if err != nil {
		t.Fatalf("StartCustom realMissingMgr failed: %v", err)
	}
	waitForFileNonEmpty(t, realMissingMgr, recReal.RecordingID)
	if _, err := realMissingMgr.Stop(ctx, recReal.RecordingID); err != nil {
		t.Fatalf("Stop realMissingMgr failed: %v", err)
	}
	if _, err := realMissingMgr.ExtractFrames(ctx, recReal.RecordingID, 4); !errors.Is(err, ErrMissingFFmpeg) {
		t.Fatalf("ExtractFrames with empty PATH err = %v, want ErrMissingFFmpeg", err)
	}

	// Part 2: Mock CommandRunner tests missing ffmpeg error mapping, PNG extraction, count clamping, and temp dir cleanup.
	var capturedTmpDirs []string
	var modeMissing bool
	pngPayloads := [][]byte{
		[]byte("\x89PNG\r\n\x1a\n-frame-1"),
		[]byte("\x89PNG\r\n\x1a\n-frame-2"),
		[]byte("\x89PNG\r\n\x1a\n-frame-3"),
		[]byte("\x89PNG\r\n\x1a\n-frame-4"),
		[]byte("\x89PNG\r\n\x1a\n-frame-5"),
		[]byte("\x89PNG\r\n\x1a\n-frame-6"),
		[]byte("\x89PNG\r\n\x1a\n-frame-7"),
		[]byte("\x89PNG\r\n\x1a\n-frame-8"),
		[]byte("\x89PNG\r\n\x1a\n-frame-9"),
	}

	runner := &mockFFmpegRunner{
		handler: func(call mockFFmpegCall) ([]byte, []byte, error) {
			if len(call.args) == 0 {
				return nil, nil, fmt.Errorf("missing ffmpeg args")
			}
			tmpDir := filepath.Dir(call.args[len(call.args)-1])
			capturedTmpDirs = append(capturedTmpDirs, tmpDir)
			if modeMissing {
				return nil, nil, exec.ErrNotFound
			}
			for i, payload := range pngPayloads {
				p := filepath.Join(tmpDir, fmt.Sprintf("frame-%03d.png", i+1))
				if err := os.WriteFile(p, payload, 0o644); err != nil {
					return nil, nil, err
				}
			}
			return nil, nil, nil
		},
	}

	mgr := NewManager(t.TempDir(), newHelperEnvStore(t), runner, 120, 20, 7)
	rec, err := mgr.StartCustom(ctx, "simulator", "sim-frames", 30, os.Args[0], helperRecorderArgs("record"))
	if err != nil {
		t.Fatalf("StartCustom failed: %v", err)
	}
	waitForFileNonEmpty(t, mgr, rec.RecordingID)

	// ExtractFrames while recording is active must reject with ErrRecordingActive.
	if _, err := mgr.ExtractFrames(ctx, rec.RecordingID, 4); !errors.Is(err, ErrRecordingActive) {
		t.Fatalf("ExtractFrames while active err = %v, want ErrRecordingActive", err)
	}

	if _, err := mgr.Stop(ctx, rec.RecordingID); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}

	// Mock runner returning exec.ErrNotFound -> ErrMissingFFmpeg and temp dir cleaned up.
	modeMissing = true
	if _, err := mgr.ExtractFrames(ctx, rec.RecordingID, 4); !errors.Is(err, ErrMissingFFmpeg) {
		t.Fatalf("ExtractFrames mock missing err = %v, want ErrMissingFFmpeg", err)
	}

	// Default count (0 -> 4) returns 4 base64 PNG frames and cleans temp dir.
	modeMissing = false
	resp4, err := mgr.ExtractFrames(ctx, rec.RecordingID, 0)
	if err != nil {
		t.Fatalf("ExtractFrames default count failed: %v", err)
	}
	if resp4.RecordingID != rec.RecordingID || len(resp4.Frames) != 4 {
		t.Fatalf("resp4 = %+v, want 4 frames", resp4)
	}
	for i, f := range resp4.Frames {
		if f.MIMEType != "image/png" {
			t.Fatalf("frame[%d].MIMEType = %q, want image/png", i, f.MIMEType)
		}
		decoded, decErr := base64.StdEncoding.DecodeString(f.DataBase64)
		if decErr != nil || !bytes.Equal(decoded, pngPayloads[i]) {
			t.Fatalf("frame[%d] decoded = (%q, %v), want %q", i, string(decoded), decErr, string(pngPayloads[i]))
		}
	}

	// Clamping > 8 -> 8 frames.
	resp8, err := mgr.ExtractFrames(ctx, rec.RecordingID, 99)
	if err != nil {
		t.Fatalf("ExtractFrames clamped count failed: %v", err)
	}
	if len(resp8.Frames) != 8 {
		t.Fatalf("len(resp8.Frames) = %d, want 8", len(resp8.Frames))
	}

	// Verify -frames:v values passed to ffmpeg.
	runner.mu.Lock()
	calls := append([]mockFFmpegCall(nil), runner.calls...)
	runner.mu.Unlock()
	if len(calls) != 3 {
		t.Fatalf("expected 3 mock ffmpeg calls, got %d", len(calls))
	}
	assertFramesFlag(t, calls[1].args, 4)
	assertFramesFlag(t, calls[2].args, 8)

	// Every temp dir created during ExtractFrames must be cleaned up.
	if len(capturedTmpDirs) != 3 {
		t.Fatalf("expected 3 captured temp dirs, got %d", len(capturedTmpDirs))
	}
	for _, d := range capturedTmpDirs {
		if _, err := os.Stat(d); !os.IsNotExist(err) {
			t.Fatalf("expected temp dir %q to be deleted, stat err=%v", d, err)
		}
	}
}

func assertFramesFlag(t *testing.T, args []string, want int) {
	t.Helper()
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-frames:v" {
			if args[i+1] != strconv.Itoa(want) {
				t.Fatalf("ffmpeg -frames:v = %q, want %d (args=%v)", args[i+1], want, args)
			}
			return
		}
	}
	t.Fatalf("ffmpeg args missing -frames:v: %v", args)
}

func TestRecordingWrappersFailureCleanupAndClamping(t *testing.T) {
	stateDir := t.TempDir()
	mgr := NewManager(stateDir, newHelperEnvStore(t), nil, 900, 20, 7)
	ctx := context.Background()

	// Manager default maxDurationSec clamps 900 -> 600.
	if mgr.maxDurationSec != 600 {
		t.Fatalf("mgr.maxDurationSec = %d, want 600", mgr.maxDurationSec)
	}
	if got := clampDurationSec(0, 120); got != 120 {
		t.Fatalf("clampDurationSec(0, 120) = %d, want 120", got)
	}
	if got := clampDurationSec(750, 120); got != 600 {
		t.Fatalf("clampDurationSec(750, 120) = %d, want 600", got)
	}
	if got := clampDurationSec(45, 120); got != 45 {
		t.Fatalf("clampDurationSec(45, 120) = %d, want 45", got)
	}

	// Wrapper validation & exact CLI arg construction.
	if _, err := mgr.StartSimulatorRecording(ctx, "../bad-udid", 10); err == nil {
		t.Fatalf("expected invalid UDID to be rejected")
	}
	if _, err := mgr.StartDesktopRecording(ctx, -1, 10); err == nil {
		t.Fatalf("expected negative windowID to be rejected")
	}
	simArgs := buildOutputArgs(simulatorRecordingArgs("SIM-UDID-1"), "/tmp/rec-1.mp4")
	wantSimArgs := []string{"simctl", "io", "SIM-UDID-1", "recordVideo", "--codec=h264", "--force", "/tmp/rec-1.mp4"}
	if strings.Join(simArgs, "|") != strings.Join(wantSimArgs, "|") {
		t.Fatalf("simArgs = %v, want %v", simArgs, wantSimArgs)
	}
	dispTarget, dispBase := desktopRecordingArgs(0)
	if dispTarget != "display" {
		t.Fatalf("dispTarget = %q, want display", dispTarget)
	}
	dispArgs := buildOutputArgs(dispBase, "/tmp/rec-2.mp4")
	wantDispArgs := []string{"-v", "-x", "/tmp/rec-2.mp4"}
	if strings.Join(dispArgs, "|") != strings.Join(wantDispArgs, "|") {
		t.Fatalf("dispArgs = %v, want %v", dispArgs, wantDispArgs)
	}
	winTarget, winBase := desktopRecordingArgs(42)
	if winTarget != "window:42" {
		t.Fatalf("winTarget = %q, want window:42", winTarget)
	}
	winArgs := buildOutputArgs(winBase, "/tmp/rec-3.mp4")
	wantWinArgs := []string{"-v", "-x", "-l", "42", "/tmp/rec-3.mp4"}
	if strings.Join(winArgs, "|") != strings.Join(wantWinArgs, "|") {
		t.Fatalf("winArgs = %v, want %v", winArgs, wantWinArgs)
	}

	// Failed cmd.Start must clean up registration and release target slot.
	if _, err := mgr.StartCustom(ctx, "simulator", "sim-missing-bin", 10, "nonexistent-recorder-xyz-12345", nil); err == nil {
		t.Fatalf("expected nonexistent binary StartCustom to fail")
	}
	recovered, err := mgr.StartCustom(ctx, "simulator", "sim-missing-bin", 10, os.Args[0], helperRecorderArgs("record"))
	if err != nil {
		t.Fatalf("expected target slot released after failed start: %v", err)
	}
	waitForFileNonEmpty(t, mgr, recovered.RecordingID)
	if _, err := mgr.Stop(ctx, recovered.RecordingID); err != nil {
		t.Fatalf("Stop recovered failed: %v", err)
	}

	// Failing subprocess transitions to RecordingFailed, surfaces stderr, rejects FilePath, and releases target.
	failedInfo, err := mgr.StartCustom(ctx, "simulator", "sim-fail", 10, os.Args[0], helperRecorderArgs("fail"))
	if err != nil {
		t.Fatalf("StartCustom fail mode start err = %v", err)
	}
	termFail := waitForTerminalRecording(t, mgr, failedInfo.RecordingID)
	if termFail.Status != protocol.RecordingFailed || !strings.Contains(termFail.Error, "simulated recorder failure") {
		t.Fatalf("termFail = %+v, want RecordingFailed with stderr detail", termFail)
	}
	if _, _, err := mgr.FilePath(failedInfo.RecordingID); err == nil {
		t.Fatalf("expected FilePath on failed recording to return error")
	}

	// Different kinds ("simulator" vs "desktop") with the same target string must NOT conflict.
	simRec, err := mgr.StartCustom(ctx, "simulator", "shared-id", 10, os.Args[0], helperRecorderArgs("record"))
	if err != nil {
		t.Fatalf("StartCustom simulator shared-id failed: %v", err)
	}
	defer func() { _, _ = mgr.Stop(context.Background(), simRec.RecordingID) }()
	deskRec, err := mgr.StartCustom(ctx, "desktop", "shared-id", 10, os.Args[0], helperRecorderArgs("record"))
	if err != nil {
		t.Fatalf("StartCustom desktop shared-id failed: %v", err)
	}
	defer func() { _, _ = mgr.Stop(context.Background(), deskRec.RecordingID) }()
	waitForFileNonEmpty(t, mgr, simRec.RecordingID)
	waitForFileNonEmpty(t, mgr, deskRec.RecordingID)
}

func TestRecordingInterruptExitAndEmptyOutputRegression(t *testing.T) {
	stateDir := t.TempDir()
	mgr := NewManager(stateDir, newHelperEnvStore(t), nil, 120, 20, 7)
	ctx := context.Background()

	// 1. Helper exiting with code 130 after writing finalized bytes on Stop -> RecordingStopped and downloadable.
	rec130, err := mgr.StartCustom(ctx, "simulator", "sim-exit130", 30, os.Args[0], helperRecorderArgs("record_exit130"))
	if err != nil {
		t.Fatalf("StartCustom record_exit130 failed: %v", err)
	}
	waitForFileNonEmpty(t, mgr, rec130.RecordingID)

	stopped130, err := mgr.Stop(ctx, rec130.RecordingID)
	if err != nil {
		t.Fatalf("Stop record_exit130 failed: %v", err)
	}
	if stopped130.Status != protocol.RecordingStopped {
		t.Fatalf("stopped130.Status = %q, want %q (error=%q)", stopped130.Status, protocol.RecordingStopped, stopped130.Error)
	}
	if stopped130.SizeBytes <= 0 {
		t.Fatalf("stopped130.SizeBytes = %d, want > 0", stopped130.SizeBytes)
	}
	mp4Path, fpInfo, err := mgr.FilePath(rec130.RecordingID)
	if err != nil {
		t.Fatalf("FilePath after exit-130 Stop failed: %v", err)
	}
	if fpInfo.Status != protocol.RecordingStopped {
		t.Fatalf("fpInfo.Status = %q, want %q", fpInfo.Status, protocol.RecordingStopped)
	}
	raw, err := os.ReadFile(mp4Path)
	if err != nil {
		t.Fatalf("ReadFile(%q): %v", mp4Path, err)
	}
	if !bytes.Contains(raw, []byte(helperHeaderBytes)) || !bytes.Contains(raw, []byte(helperFooterBytes)) {
		t.Fatalf("mp4 %q missing header/footer bytes: %q", mp4Path, string(raw))
	}

	// 2. Helper exiting 0 with 0 bytes without Stop -> RecordingFailed and FilePath rejects download.
	emptyRec, err := mgr.StartCustom(ctx, "desktop", "display-empty0", 30, os.Args[0], helperRecorderArgs("empty_exit0"))
	if err != nil {
		t.Fatalf("StartCustom empty_exit0 failed: %v", err)
	}
	termEmpty := waitForTerminalRecording(t, mgr, emptyRec.RecordingID)
	if termEmpty.Status != protocol.RecordingFailed {
		t.Fatalf("termEmpty.Status = %q, want %q (info=%+v)", termEmpty.Status, protocol.RecordingFailed, termEmpty)
	}
	if termEmpty.SizeBytes != 0 || !strings.Contains(termEmpty.Error, "empty") {
		t.Fatalf("unexpected termEmpty metadata: %+v", termEmpty)
	}
	if _, _, err := mgr.FilePath(emptyRec.RecordingID); err == nil {
		t.Fatalf("expected FilePath on 0-byte exit-0 recording to fail")
	}

	// 2b. Helper exiting 0 with 0 bytes AND stderr diagnostic preserves stderr detail in Error.
	emptyStderrRec, err := mgr.StartCustom(ctx, "desktop", "display-empty0-stderr", 30, os.Args[0], helperRecorderArgs("empty_exit0_stderr"))
	if err != nil {
		t.Fatalf("StartCustom empty_exit0_stderr failed: %v", err)
	}
	termEmptyStderr := waitForTerminalRecording(t, mgr, emptyStderrRec.RecordingID)
	if termEmptyStderr.Status != protocol.RecordingFailed ||
		!strings.Contains(termEmptyStderr.Error, "recording output file is empty") ||
		!strings.Contains(termEmptyStderr.Error, "could not create video from window") {
		t.Fatalf("expected empty output error with stderr detail, got: %+v", termEmptyStderr)
	}

	// 3. Direct isExpectedInterruptExit checks (exit 130 -> true, exit 7 -> false, nil/non-ExitError -> false).
	if isExpectedInterruptExit(nil) {
		t.Fatal("isExpectedInterruptExit(nil) = true, want false")
	}
	if isExpectedInterruptExit(errors.New("generic error")) {
		t.Fatal("isExpectedInterruptExit(generic) = true, want false")
	}
	cmdFail := exec.Command(os.Args[0], helperRecorderArgs("fail")...)
	cmdFail.Env = append(os.Environ(), helperEnvKey+"=1")
	if err := cmdFail.Run(); err == nil || isExpectedInterruptExit(err) {
		t.Fatalf("isExpectedInterruptExit(exit 7) unexpectedly true or nil err (err=%v)", err)
	}
	cmd130 := exec.Command(os.Args[0], helperRecorderArgs("exit130")...)
	cmd130.Env = append(os.Environ(), helperEnvKey+"=1")
	if err := cmd130.Run(); !isExpectedInterruptExit(err) {
		t.Fatalf("isExpectedInterruptExit(exit 130) = false, want true (err=%v)", err)
	}
}

func TestRecordingLeaseKeyAndStopAllActive(t *testing.T) {
	stateDir := t.TempDir()
	mgr := NewManager(stateDir, newHelperEnvStore(t), nil, 120, 20, 7)
	ctx := context.Background()

	if mgr.ActiveCount() != 0 {
		t.Fatalf("initial ActiveCount = %d, want 0", mgr.ActiveCount())
	}
	if key, ok := mgr.LeaseKey("rec-missing"); ok || key != "" {
		t.Fatalf("LeaseKey missing = (%q, %v), want (\"\", false)", key, ok)
	}

	// Validate lease-aware wrapper input checks.
	if _, err := mgr.StartSimulatorRecordingWithLease(ctx, "../bad-udid", 10, "simulator:bad"); err == nil {
		t.Fatalf("expected invalid UDID to be rejected")
	}
	if _, err := mgr.StartDesktopRecordingWithLease(ctx, -1, 10, "desktop"); err == nil {
		t.Fatalf("expected negative windowID to be rejected")
	}

	simRec, err := mgr.startCustomWithLease(ctx, "simulator", "UDID-1", 30, "simulator:UDID-1", os.Args[0], helperRecorderArgs("record"))
	if err != nil {
		t.Fatalf("startCustomWithLease sim failed: %v", err)
	}
	deskRec, err := mgr.startCustomWithLease(ctx, "desktop", "display", 30, "desktop", os.Args[0], helperRecorderArgs("record"))
	if err != nil {
		t.Fatalf("startCustomWithLease desktop failed: %v", err)
	}
	unleasedRec, err := mgr.startCustomWithLease(ctx, "simulator", "UDID-2", 30, "", os.Args[0], helperRecorderArgs("record"))
	if err != nil {
		t.Fatalf("startCustomWithLease unleased failed: %v", err)
	}

	if mgr.ActiveCount() != 3 {
		t.Fatalf("ActiveCount = %d, want 3", mgr.ActiveCount())
	}
	if key, ok := mgr.LeaseKey(simRec.RecordingID); !ok || key != "simulator:UDID-1" {
		t.Fatalf("LeaseKey(simRec) = (%q, %v), want (\"simulator:UDID-1\", true)", key, ok)
	}
	if key, ok := mgr.LeaseKey(deskRec.RecordingID); !ok || key != "desktop" {
		t.Fatalf("LeaseKey(deskRec) = (%q, %v), want (\"desktop\", true)", key, ok)
	}
	if key, ok := mgr.LeaseKey(unleasedRec.RecordingID); ok || key != "" {
		t.Fatalf("LeaseKey(unleasedRec) = (%q, %v), want (\"\", false)", key, ok)
	}

	waitForFileNonEmpty(t, mgr, simRec.RecordingID)
	waitForFileNonEmpty(t, mgr, deskRec.RecordingID)
	waitForFileNonEmpty(t, mgr, unleasedRec.RecordingID)

	stoppedCount := mgr.StopAllActive(ctx)
	if stoppedCount != 3 {
		t.Fatalf("StopAllActive = %d, want 3", stoppedCount)
	}
	if mgr.ActiveCount() != 0 {
		t.Fatalf("ActiveCount after StopAllActive = %d, want 0", mgr.ActiveCount())
	}
	for _, id := range []string{simRec.RecordingID, deskRec.RecordingID, unleasedRec.RecordingID} {
		info, err := mgr.Get(id)
		if err != nil || info.Status != protocol.RecordingStopped {
			t.Fatalf("recording %s after StopAllActive = (%+v, %v), want RecordingStopped", id, info, err)
		}
		if _, _, err := mgr.FilePath(id); err != nil {
			t.Fatalf("FilePath(%s) after StopAllActive failed: %v", id, err)
		}
	}

	if again := mgr.StopAllActive(ctx); again != 0 {
		t.Fatalf("second StopAllActive = %d, want 0", again)
	}
}
