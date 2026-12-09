package recording

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mac-agent/mac-agent/internal/jobs"
	"github.com/mac-agent/mac-agent/internal/protocol"
	"github.com/mac-agent/mac-agent/internal/simulator"
)

const (
	defaultMaxDurationSec   = 120
	minMaxDurationSec       = 1
	maxMaxDurationSec       = 600
	defaultFrameCount       = 4
	minFrameCount           = 1
	maxFrameCount           = 8
	maxRecordingErrBytes    = 16 * 1024
	maxExtractedFramesBytes = 32 * 1024 * 1024
)

var (
	// ErrRecordingNotFound indicates that the recording ID is invalid, missing, or pruned.
	ErrRecordingNotFound = fmt.Errorf("recording %w", os.ErrNotExist)
	// ErrRecordingBusy indicates another recording is already active for the same (kind, target).
	ErrRecordingBusy = errors.New("recording target is already busy")
	// ErrRecordingActive indicates a recording cannot be downloaded or extracted while still active.
	ErrRecordingActive = errors.New("recording is still active")
	// ErrMissingFFmpeg indicates ffmpeg is not installed or unavailable on PATH.
	ErrMissingFFmpeg = errors.New("ffmpeg is not installed")
)

// RecordingTargetBusyError is returned when starting a recording on a (kind, target)
// that already has an active recording session.
type RecordingTargetBusyError struct {
	Active protocol.RecordingInfo
}

// Error formats the active-target conflict message.
func (e *RecordingTargetBusyError) Error() string {
	return fmt.Sprintf("recording target %s/%s is already active (%s)", e.Active.Kind, e.Active.Target, e.Active.RecordingID)
}

// Unwrap returns ErrRecordingBusy for errors.Is checks.
func (e *RecordingTargetBusyError) Unwrap() error {
	return ErrRecordingBusy
}

type targetKey struct {
	kind   string
	target string
}

type recordingRecord struct {
	mu       sync.Mutex
	info     protocol.RecordingInfo
	filePath string
	leaseKey string
	pruned   bool
	stopCh   chan struct{}
	stopOnce sync.Once
	done     chan struct{}
}

func (r *recordingRecord) requestStop() {
	r.stopOnce.Do(func() {
		close(r.stopCh)
	})
}

type cappedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func newCappedBuffer(maxBytes int) *cappedBuffer {
	return &cappedBuffer{max: maxBytes}
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	rem := b.max - b.buf.Len()
	if rem > 0 {
		chunk := p
		if len(chunk) > rem {
			chunk = chunk[:rem]
		}
		_, _ = b.buf.Write(chunk)
	}
	return len(p), nil
}

func (b *cappedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(b.buf.String())
}

// Manager orchestrates simulator and desktop MP4 video recordings, clean finalization,
// target conflict protection, max-duration auto-stop, retention pruning, and keyframe extraction.
type Manager struct {
	stateDir       string
	recordingsDir  string
	envStore       *jobs.EnvStore
	runner         simulator.CommandRunner
	isOSRunner     bool
	maxDurationSec int
	retentionCount int
	retentionDays  int

	durationOverride time.Duration
	stopGracePeriod  time.Duration

	seq atomic.Uint64

	pruneMu        sync.Mutex
	mu             sync.Mutex
	records        map[string]*recordingRecord
	activeByTarget map[targetKey]*recordingRecord
}

// NewManager creates a unified recording Manager storing MP4 artifacts under <stateDir>/recordings.
func NewManager(
	stateDir string,
	envStore *jobs.EnvStore,
	runner simulator.CommandRunner,
	maxDurationSec, retentionCount, retentionDays int,
) *Manager {
	isOSRunner := false
	if runner == nil {
		isOSRunner = true
		if envStore != nil {
			runner = &simulator.OSCommandRunner{
				EnvProvider: envStore.Snapshot,
			}
		} else {
			runner = simulator.NewOSCommandRunner(nil)
		}
	} else if _, ok := runner.(*simulator.OSCommandRunner); ok {
		isOSRunner = true
	}

	return &Manager{
		stateDir:       stateDir,
		recordingsDir:  filepath.Join(stateDir, "recordings"),
		envStore:       envStore,
		runner:         runner,
		isOSRunner:     isOSRunner,
		maxDurationSec: clampDurationSec(maxDurationSec, defaultMaxDurationSec),
		retentionCount: retentionCount,
		retentionDays:  retentionDays,
		records:        make(map[string]*recordingRecord),
		activeByTarget: make(map[targetKey]*recordingRecord),
	}
}

// StartSimulatorRecording starts an iOS Simulator MP4 recording via `xcrun simctl io <udid> recordVideo`.
func (m *Manager) StartSimulatorRecording(ctx context.Context, udid string, maxDurationSec int) (protocol.RecordingInfo, error) {
	return m.StartSimulatorRecordingWithLease(ctx, udid, maxDurationSec, "")
}

// StartSimulatorRecordingWithLease starts an iOS Simulator MP4 recording bound to leaseKey.
func (m *Manager) StartSimulatorRecordingWithLease(ctx context.Context, udid string, maxDurationSec int, leaseKey string) (protocol.RecordingInfo, error) {
	if err := ctx.Err(); err != nil {
		return protocol.RecordingInfo{}, err
	}
	if err := simulator.ValidateUDID(udid); err != nil {
		return protocol.RecordingInfo{}, err
	}
	return m.startCustomWithLease(ctx, "simulator", udid, maxDurationSec, strings.TrimSpace(leaseKey), "xcrun", simulatorRecordingArgs(udid))
}

// StartDesktopRecording starts a macOS desktop or window MP4 recording via `screencapture`.
func (m *Manager) StartDesktopRecording(ctx context.Context, windowID int, maxDurationSec int) (protocol.RecordingInfo, error) {
	return m.StartDesktopRecordingWithLease(ctx, windowID, maxDurationSec, "")
}

// StartDesktopRecordingWithLease starts a macOS desktop or window MP4 recording bound to leaseKey.
func (m *Manager) StartDesktopRecordingWithLease(ctx context.Context, windowID, maxDurationSec int, leaseKey string) (protocol.RecordingInfo, error) {
	if err := ctx.Err(); err != nil {
		return protocol.RecordingInfo{}, err
	}
	if windowID < 0 {
		return protocol.RecordingInfo{}, fmt.Errorf("recording: invalid window_id %d", windowID)
	}
	effectiveSec := clampDurationSec(maxDurationSec, m.maxDurationSec)
	target, args := desktopRecordingArgs(windowID)
	return m.startCustomWithLease(ctx, "desktop", target, effectiveSec, strings.TrimSpace(leaseKey), "screencapture", args)
}

func simulatorRecordingArgs(udid string) []string {
	return []string{"simctl", "io", udid, "recordVideo", "--codec=h264", "--force"}
}

// desktopRecordingArgs builds `screencapture` video flags WITHOUT `-V <sec>`:
// on macOS, `screencapture -v` only installs its graceful SIGINT MP4-finalization
// handler when `-V` is omitted (passing `-V` causes SIGINT from either Stop() or
// the auto-stop timer to abort and discard the MP4 with 0 bytes). Duration limits
// are enforced cleanly by superviseRecording's autoStopDur timer sending SIGINT.
func desktopRecordingArgs(windowID int) (string, []string) {
	target := "display"
	args := []string{"-v", "-x"}
	if windowID > 0 {
		target = fmt.Sprintf("window:%d", windowID)
		args = append(args, "-l", strconv.Itoa(windowID))
	}
	return target, args
}

// StartCustom starts a recording subprocess for (kind, target), registering the active session
// before spawning the process, enforcing single-active-per-target, and scheduling maxDurationSec auto-stop.
func (m *Manager) StartCustom(
	ctx context.Context,
	kind, target string,
	maxDurationSec int,
	name string,
	args []string,
) (protocol.RecordingInfo, error) {
	return m.startCustomWithLease(ctx, kind, target, maxDurationSec, "", name, args)
}

func (m *Manager) startCustomWithLease(
	ctx context.Context,
	kind, target string,
	maxDurationSec int,
	leaseKey string,
	name string,
	args []string,
) (protocol.RecordingInfo, error) {
	if err := ctx.Err(); err != nil {
		return protocol.RecordingInfo{}, err
	}
	if strings.TrimSpace(m.stateDir) == "" {
		return protocol.RecordingInfo{}, errors.New("recording manager stateDir is required")
	}
	kind = strings.TrimSpace(kind)
	target = strings.TrimSpace(target)
	name = strings.TrimSpace(name)
	if kind == "" || target == "" || name == "" {
		return protocol.RecordingInfo{}, errors.New("recording kind, target, and command name are required")
	}
	if strings.ContainsRune(name, 0) {
		return protocol.RecordingInfo{}, errors.New("recording command name contains NUL byte")
	}
	for _, a := range args {
		if strings.ContainsRune(a, 0) {
			return protocol.RecordingInfo{}, errors.New("recording command arg contains NUL byte")
		}
	}
	if err := os.MkdirAll(m.recordingsDir, 0o755); err != nil {
		return protocol.RecordingInfo{}, fmt.Errorf("recording: create dir %q: %w", m.recordingsDir, err)
	}

	effectiveSec := clampDurationSec(maxDurationSec, m.maxDurationSec)
	autoStopDur := time.Duration(effectiveSec) * time.Second
	if m.durationOverride > 0 {
		autoStopDur = m.durationOverride
	}

	key := targetKey{kind: kind, target: target}

	m.mu.Lock()
	if existing := m.activeByTarget[key]; existing != nil {
		existing.mu.Lock()
		activeSnap := copyRecordingInfoLocked(existing)
		existing.mu.Unlock()
		m.mu.Unlock()
		return protocol.RecordingInfo{}, &RecordingTargetBusyError{Active: activeSnap}
	}

	startedAt := time.Now().UTC()
	recID := m.nextRecordingID(startedAt)
	filePath := filepath.Join(m.recordingsDir, recID+".mp4")
	rec := &recordingRecord{
		info: protocol.RecordingInfo{
			RecordingID: recID,
			Kind:        kind,
			Target:      target,
			Status:      protocol.RecordingActive,
			StartedAt:   startedAt,
		},
		filePath: filePath,
		leaseKey: strings.TrimSpace(leaseKey),
		stopCh:   make(chan struct{}),
		done:     make(chan struct{}),
	}
	// Register before spawning so concurrent StartCustom sees busy and pruneRecordings protects rec.
	m.records[recID] = rec
	m.activeByTarget[key] = rec
	m.mu.Unlock()

	cleanupFailedStart := func(signalClose io.Closer) {
		if signalClose != nil {
			_ = signalClose.Close()
		}
		m.mu.Lock()
		if m.activeByTarget[key] == rec {
			delete(m.activeByTarget, key)
		}
		delete(m.records, recID)
		rec.mu.Lock()
		rec.pruned = true
		close(rec.done)
		rec.mu.Unlock()
		m.mu.Unlock()
		_ = os.Remove(filePath)
	}

	fullArgs := buildOutputArgs(args, filePath)
	cmdEnv := m.currentEnv()
	exe := name
	if resolved, ok := lookupBinaryInEnv(name, cmdEnv); ok {
		exe = resolved
	}

	cmd := exec.Command(exe, fullArgs...)
	if len(cmdEnv) > 0 {
		cmd.Env = cmdEnv
	}
	errBuf := newCappedBuffer(maxRecordingErrBytes)
	cmd.Stdout = errBuf
	cmd.Stderr = errBuf

	signalClose, err := configureRecordingCmd(cmd)
	if err != nil {
		cleanupFailedStart(nil)
		return protocol.RecordingInfo{}, fmt.Errorf("recording: configure process: %w", err)
	}

	if err := cmd.Start(); err != nil {
		cleanupFailedStart(signalClose)
		return protocol.RecordingInfo{}, fmt.Errorf("recording: start %s: %w", name, err)
	}

	go m.superviseRecording(rec, key, cmd, signalClose, errBuf, autoStopDur)

	return m.snapshotRecord(rec), nil
}

// Stop signals an active recording to finalize cleanly and waits until it reaches a terminal state.
func (m *Manager) Stop(ctx context.Context, recordingID string) (protocol.RecordingInfo, error) {
	if err := ctx.Err(); err != nil {
		return protocol.RecordingInfo{}, err
	}
	rec, err := m.lookupRecord(recordingID)
	if err != nil {
		return protocol.RecordingInfo{}, err
	}

	rec.mu.Lock()
	if rec.pruned {
		rec.mu.Unlock()
		return protocol.RecordingInfo{}, ErrRecordingNotFound
	}
	if rec.info.Status != protocol.RecordingActive {
		snap := copyRecordingInfoLocked(rec)
		rec.mu.Unlock()
		return snap, nil
	}
	rec.requestStop()
	done := rec.done
	rec.mu.Unlock()

	select {
	case <-done:
		return m.snapshotRecord(rec), nil
	case <-ctx.Done():
		return m.snapshotRecord(rec), ctx.Err()
	}
}

// LeaseKey returns the hardware lease key associated with recordingID, if one was bound.
func (m *Manager) LeaseKey(recordingID string) (string, bool) {
	rec, err := m.lookupRecord(recordingID)
	if err != nil {
		return "", false
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if rec.pruned {
		return "", false
	}
	return rec.leaseKey, rec.leaseKey != ""
}

// ActiveCount returns the number of currently active recordings.
func (m *Manager) ActiveCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.activeByTarget)
}

// StopAllActive stops all currently active recordings in parallel, waiting until
// each finishes or ctx is cancelled, and returns the number of recordings stopped.
func (m *Manager) StopAllActive(ctx context.Context) int {
	if ctx == nil {
		ctx = context.Background()
	}

	m.mu.Lock()
	active := make([]*recordingRecord, 0, len(m.activeByTarget))
	for _, rec := range m.activeByTarget {
		active = append(active, rec)
	}
	m.mu.Unlock()

	if len(active) == 0 {
		return 0
	}

	var wg sync.WaitGroup
	var stopped atomic.Int64
	for _, rec := range active {
		rec.mu.Lock()
		isActive := !rec.pruned && rec.info.Status == protocol.RecordingActive
		var done <-chan struct{}
		if isActive {
			rec.requestStop()
			done = rec.done
		}
		rec.mu.Unlock()
		if !isActive {
			continue
		}

		wg.Add(1)
		go func(doneCh <-chan struct{}) {
			defer wg.Done()
			select {
			case <-doneCh:
				stopped.Add(1)
			case <-ctx.Done():
				select {
				case <-doneCh:
					stopped.Add(1)
				default:
				}
			}
		}(done)
	}
	wg.Wait()
	return int(stopped.Load())
}

// Get returns the current metadata for recordingID.
func (m *Manager) Get(recordingID string) (protocol.RecordingInfo, error) {
	rec, err := m.lookupRecord(recordingID)
	if err != nil {
		return protocol.RecordingInfo{}, err
	}
	return m.snapshotWithLiveStats(rec)
}

// FilePath validates recordingID, rejects active or failed recordings, and returns the finalized MP4 path.
func (m *Manager) FilePath(recordingID string) (string, protocol.RecordingInfo, error) {
	rec, err := m.lookupRecord(recordingID)
	if err != nil {
		return "", protocol.RecordingInfo{}, err
	}

	rec.mu.Lock()
	if rec.pruned {
		rec.mu.Unlock()
		return "", protocol.RecordingInfo{}, ErrRecordingNotFound
	}
	info := copyRecordingInfoLocked(rec)
	path := rec.filePath
	rec.mu.Unlock()

	if info.Status == protocol.RecordingActive {
		if st, statErr := os.Stat(path); statErr == nil {
			info.SizeBytes = st.Size()
		}
		return "", info, ErrRecordingActive
	}
	if info.Status == protocol.RecordingFailed {
		if info.Error != "" {
			return "", info, fmt.Errorf("recording %s failed: %s", info.RecordingID, info.Error)
		}
		return "", info, fmt.Errorf("recording %s failed", info.RecordingID)
	}

	st, statErr := os.Stat(path)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return "", info, ErrRecordingNotFound
		}
		return "", info, fmt.Errorf("recording: stat %q: %w", path, statErr)
	}
	if info.SizeBytes == 0 {
		info.SizeBytes = st.Size()
	}
	return path, info, nil
}

// ExtractFrames runs ffmpeg to extract up to count (clamped 1..8, default 4) evenly spaced
// PNG keyframes into a temporary directory, returning base64 PNG frames and removing temp files.
func (m *Manager) ExtractFrames(ctx context.Context, recordingID string, count int) (protocol.RecordingFramesResponse, error) {
	if err := ctx.Err(); err != nil {
		return protocol.RecordingFramesResponse{}, err
	}
	filePath, info, err := m.FilePath(recordingID)
	if err != nil {
		return protocol.RecordingFramesResponse{}, err
	}

	frameCount := clampFrameCount(count)
	if m.isOSRunner {
		if _, found := lookupBinaryInEnv("ffmpeg", m.osRunnerEnv()); !found {
			return protocol.RecordingFramesResponse{}, ErrMissingFFmpeg
		}
	}

	tmpDir, err := os.MkdirTemp("", "mac-agent-frames-*")
	if err != nil {
		return protocol.RecordingFramesResponse{}, fmt.Errorf("recording: create frames temp dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	durSec := float64(info.DurationMs) / 1000.0
	if durSec <= 0 {
		durSec = float64(frameCount)
	}
	rate := float64(frameCount) / durSec
	if rate < 0.01 {
		rate = 0.01
	} else if rate > 60 {
		rate = 60
	}
	fpsFilter := fmt.Sprintf("fps=%.6f", rate)
	outPattern := filepath.Join(tmpDir, "frame-%03d.png")

	_, stderr, err := m.runner.Run(
		ctx,
		"ffmpeg",
		"-hide_banner",
		"-loglevel", "error",
		"-y",
		"-i", filePath,
		"-vf", fpsFilter,
		"-frames:v", strconv.Itoa(frameCount),
		outPattern,
	)
	if err != nil {
		if isMissingBinaryErr(err) {
			return protocol.RecordingFramesResponse{}, ErrMissingFFmpeg
		}
		msg := strings.TrimSpace(string(stderr))
		if msg != "" {
			return protocol.RecordingFramesResponse{}, fmt.Errorf("recording: ffmpeg extract frames: %w: %s", err, msg)
		}
		return protocol.RecordingFramesResponse{}, fmt.Errorf("recording: ffmpeg extract frames: %w", err)
	}

	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		return protocol.RecordingFramesResponse{}, fmt.Errorf("recording: read frames temp dir: %w", err)
	}
	var pngNames []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if strings.EqualFold(filepath.Ext(entry.Name()), ".png") {
			pngNames = append(pngNames, entry.Name())
		}
	}
	sort.Strings(pngNames)
	if len(pngNames) == 0 {
		return protocol.RecordingFramesResponse{}, errors.New("recording: ffmpeg produced no PNG keyframes")
	}
	if len(pngNames) > frameCount {
		pngNames = pngNames[:frameCount]
	}

	frames := make([]protocol.RecordingFrame, 0, len(pngNames))
	var totalBytes int64
	for i, name := range pngNames {
		data, rerr := os.ReadFile(filepath.Join(tmpDir, name))
		if rerr != nil {
			return protocol.RecordingFramesResponse{}, fmt.Errorf("recording: read frame %s: %w", name, rerr)
		}
		totalBytes += int64(len(data))
		if totalBytes > maxExtractedFramesBytes {
			return protocol.RecordingFramesResponse{}, fmt.Errorf("recording: extracted frames exceed %d bytes limit", maxExtractedFramesBytes)
		}
		var tsSec float64
		if info.DurationMs > 0 {
			tsSec = (float64(i) + 0.5) * (float64(info.DurationMs) / 1000.0) / float64(len(pngNames))
		}
		frames = append(frames, protocol.RecordingFrame{
			Index:        i,
			TimestampSec: tsSec,
			MIMEType:     "image/png",
			DataBase64:   base64.StdEncoding.EncodeToString(data),
		})
	}

	return protocol.RecordingFramesResponse{
		RecordingID: info.RecordingID,
		Frames:      frames,
	}, nil
}

func (m *Manager) superviseRecording(
	rec *recordingRecord,
	key targetKey,
	cmd *exec.Cmd,
	signalClose io.Closer,
	errBuf *cappedBuffer,
	autoStopDur time.Duration,
) {
	waitDone := make(chan struct{})
	waitErrCh := make(chan error, 1)
	go func() {
		err := cmd.Wait()
		close(waitDone)
		waitErrCh <- err
	}()

	timer := time.NewTimer(autoStopDur)
	defer timer.Stop()

	grace := m.stopGracePeriod
	if grace <= 0 {
		grace = defaultStopGracePeriod
	}

	var (
		waitErr    error
		forcedKill bool
		stopIssued bool
	)

	select {
	case waitErr = <-waitErrCh:
	case <-rec.stopCh:
		stopIssued = true
		forcedKill = stopRecordingProcess(cmd, signalClose, waitDone, grace)
		waitErr = <-waitErrCh
	case <-timer.C:
		stopIssued = true
		forcedKill = stopRecordingProcess(cmd, signalClose, waitDone, grace)
		waitErr = <-waitErrCh
	}

	if signalClose != nil {
		_ = signalClose.Close()
	}

	stoppedAt := time.Now().UTC()
	durationMs := stoppedAt.Sub(rec.info.StartedAt).Milliseconds()
	if durationMs < 0 {
		durationMs = 0
	}

	var sizeBytes int64
	if st, statErr := os.Stat(rec.filePath); statErr == nil {
		sizeBytes = st.Size()
	}

	var finalStatus protocol.RecordingStatus
	var errMsg string
	switch {
	case forcedKill:
		finalStatus = protocol.RecordingFailed
		errMsg = "recording process did not finalize cleanly and was killed"
		if detail := errBuf.String(); detail != "" {
			errMsg += ": " + detail
		}
	case waitErr != nil && !(stopIssued && isExpectedInterruptExit(waitErr)):
		finalStatus = protocol.RecordingFailed
		errMsg = waitErr.Error()
		if detail := errBuf.String(); detail != "" {
			errMsg += ": " + detail
		}
	case sizeBytes == 0:
		finalStatus = protocol.RecordingFailed
		errMsg = "recording output file is empty"
		if detail := errBuf.String(); detail != "" {
			errMsg += ": " + detail
		}
	default:
		finalStatus = protocol.RecordingStopped
	}

	// Prune older completed recordings BEFORE transitioning rec out of active state,
	// protecting rec as the newest entry while keeping every other active recording safe.
	m.pruneRecordings(rec.info.RecordingID)

	m.mu.Lock()
	if m.activeByTarget[key] == rec {
		delete(m.activeByTarget, key)
	}
	rec.mu.Lock()
	rec.info.Status = finalStatus
	rec.info.StoppedAt = &stoppedAt
	rec.info.DurationMs = durationMs
	rec.info.SizeBytes = sizeBytes
	rec.info.Error = errMsg
	close(rec.done)
	rec.mu.Unlock()
	m.mu.Unlock()
}

func (m *Manager) pruneRecordings(protectedID string) {
	if m.retentionCount <= 0 && m.retentionDays <= 0 {
		return
	}
	m.pruneMu.Lock()
	defer m.pruneMu.Unlock()

	entries, err := os.ReadDir(m.recordingsDir)
	if err != nil {
		return
	}

	m.mu.Lock()
	activeIDs := make(map[string]struct{})
	for id, rec := range m.records {
		if id == protectedID {
			continue
		}
		rec.mu.Lock()
		if rec.info.Status == protocol.RecordingActive {
			activeIDs[id] = struct{}{}
		}
		rec.mu.Unlock()
	}
	m.mu.Unlock()

	type recFile struct {
		id      string
		name    string
		modTime time.Time
	}

	now := time.Now()
	var cutoff time.Time
	if m.retentionDays > 0 {
		cutoff = now.Add(-time.Duration(m.retentionDays) * 24 * time.Hour)
	}

	candidates := make([]recFile, 0, len(entries))
	toDelete := make([]recFile, 0)

	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".mp4") {
			continue
		}
		id := strings.TrimSuffix(e.Name(), ".mp4")
		if _, active := activeIDs[id]; active {
			continue
		}
		info, ierr := e.Info()
		if ierr != nil {
			continue
		}
		item := recFile{
			id:      id,
			name:    e.Name(),
			modTime: info.ModTime(),
		}
		if m.retentionDays > 0 && id != protectedID && item.modTime.Before(cutoff) {
			toDelete = append(toDelete, item)
			continue
		}
		candidates = append(candidates, item)
	}

	if m.retentionCount > 0 && len(candidates) > m.retentionCount {
		sort.Slice(candidates, func(i, j int) bool {
			if candidates[i].id == protectedID && candidates[j].id != protectedID {
				return true
			}
			if candidates[j].id == protectedID && candidates[i].id != protectedID {
				return false
			}
			if !candidates[i].modTime.Equal(candidates[j].modTime) {
				return candidates[i].modTime.After(candidates[j].modTime)
			}
			return candidates[i].name > candidates[j].name
		})
		toDelete = append(toDelete, candidates[m.retentionCount:]...)
	}

	for _, del := range toDelete {
		m.mu.Lock()
		rec := m.records[del.id]
		if rec != nil {
			rec.mu.Lock()
			if rec.info.Status == protocol.RecordingActive {
				rec.mu.Unlock()
				m.mu.Unlock()
				continue
			}
			rec.pruned = true
			rec.mu.Unlock()
			delete(m.records, del.id)
		}
		m.mu.Unlock()

		_ = os.Remove(filepath.Join(m.recordingsDir, del.name))
	}
}

func (m *Manager) lookupRecord(recordingID string) (*recordingRecord, error) {
	if err := ValidateRecordingID(recordingID); err != nil {
		return nil, ErrRecordingNotFound
	}
	m.mu.Lock()
	rec := m.records[recordingID]
	m.mu.Unlock()
	if rec == nil {
		return nil, ErrRecordingNotFound
	}
	return rec, nil
}

func (m *Manager) snapshotRecord(rec *recordingRecord) protocol.RecordingInfo {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	return copyRecordingInfoLocked(rec)
}

func (m *Manager) snapshotWithLiveStats(rec *recordingRecord) (protocol.RecordingInfo, error) {
	rec.mu.Lock()
	if rec.pruned {
		rec.mu.Unlock()
		return protocol.RecordingInfo{}, ErrRecordingNotFound
	}
	snap := copyRecordingInfoLocked(rec)
	path := rec.filePath
	rec.mu.Unlock()

	if snap.Status == protocol.RecordingActive {
		if st, err := os.Stat(path); err == nil {
			snap.SizeBytes = st.Size()
		}
	}
	return snap, nil
}

func copyRecordingInfoLocked(rec *recordingRecord) protocol.RecordingInfo {
	snap := rec.info
	if rec.info.StoppedAt != nil {
		t := *rec.info.StoppedAt
		snap.StoppedAt = &t
	} else {
		d := time.Since(rec.info.StartedAt).Milliseconds()
		if d < 0 {
			d = 0
		}
		snap.DurationMs = d
	}
	return snap
}

func (m *Manager) nextRecordingID(startedAt time.Time) string {
	seq := m.seq.Add(1)
	var b [14]byte
	binary.BigEndian.PutUint64(b[0:8], uint64(startedAt.UnixNano()))
	binary.BigEndian.PutUint32(b[8:12], uint32(seq))
	_, _ = rand.Read(b[12:14])
	return fmt.Sprintf("rec-%x", b[:])
}

func (m *Manager) currentEnv() []string {
	if m.envStore != nil {
		return m.envStore.Snapshot()
	}
	return nil
}

func (m *Manager) osRunnerEnv() []string {
	if osRunner, ok := m.runner.(*simulator.OSCommandRunner); ok {
		if osRunner.EnvProvider != nil {
			if env := osRunner.EnvProvider(); len(env) > 0 {
				return env
			}
		}
		if len(osRunner.BaseEnv) > 0 {
			return osRunner.BaseEnv
		}
	}
	return m.currentEnv()
}

// ValidateRecordingID strictly validates rec-<hex> recording identifiers to prevent path traversal.
func ValidateRecordingID(id string) error {
	if !strings.HasPrefix(id, "rec-") {
		return fmt.Errorf("invalid recording id %q", id)
	}
	suffix := strings.TrimPrefix(id, "rec-")
	if len(suffix) == 0 || len(suffix) > 64 {
		return fmt.Errorf("invalid recording id %q", id)
	}
	for i := 0; i < len(suffix); i++ {
		c := suffix[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return fmt.Errorf("invalid recording id %q", id)
		}
	}
	return nil
}

func clampDurationSec(sec, fallback int) int {
	if sec <= 0 {
		sec = fallback
	}
	if sec <= 0 {
		sec = defaultMaxDurationSec
	}
	if sec < minMaxDurationSec {
		return minMaxDurationSec
	}
	if sec > maxMaxDurationSec {
		return maxMaxDurationSec
	}
	return sec
}

func clampFrameCount(count int) int {
	if count <= 0 {
		return defaultFrameCount
	}
	if count < minFrameCount {
		return minFrameCount
	}
	if count > maxFrameCount {
		return maxFrameCount
	}
	return count
}

func buildOutputArgs(args []string, filePath string) []string {
	out := make([]string, len(args))
	replaced := false
	for i, a := range args {
		if a == "{output}" {
			out[i] = filePath
			replaced = true
		} else {
			out[i] = a
		}
	}
	if !replaced {
		out = append(out, filePath)
	}
	return out
}

func lookupBinaryInEnv(name string, env []string) (string, bool) {
	if name == "" {
		return "", false
	}
	if strings.ContainsAny(name, `/\`) {
		info, err := os.Stat(name)
		if err != nil || info.IsDir() {
			return "", false
		}
		if runtime.GOOS != "windows" && info.Mode()&0o111 == 0 {
			return "", false
		}
		return name, true
	}

	var hasPath bool
	var pathVal, pathExtVal string
	for _, entry := range env {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if k == "PATH" || (runtime.GOOS == "windows" && strings.EqualFold(k, "PATH")) {
			hasPath = true
			pathVal = v
		} else if runtime.GOOS == "windows" && strings.EqualFold(k, "PATHEXT") {
			pathExtVal = v
		}
	}
	if !hasPath {
		p, err := exec.LookPath(name)
		if err != nil {
			return "", false
		}
		return p, true
	}
	if strings.TrimSpace(pathVal) == "" {
		return "", false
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
					return cand, true
				}
			}
		}
		return "", false
	}

	for _, dir := range filepath.SplitList(pathVal) {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			continue
		}
		cand := filepath.Join(dir, name)
		if info, err := os.Stat(cand); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return cand, true
		}
	}
	return "", false
}

func isMissingBinaryErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrMissingFFmpeg) || errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "executable file not found") || strings.Contains(lower, "file does not exist")
}
