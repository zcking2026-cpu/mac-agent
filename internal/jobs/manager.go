package jobs

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/mac-agent/mac-agent/internal/protocol"
	"github.com/mac-agent/mac-agent/internal/security"
)

const (
	maxInlineOutputBytes         = 32 * 1024
	maxWaitMs                    = 30000
	defaultFallbackTimeoutSec    = 900
	defaultFallbackMaxTimeoutSec = 3600
	tailScanChunkSize            = 64 * 1024
)

// ErrJobNotFound indicates that the requested job ID does not exist or was pruned.
var ErrJobNotFound = fmt.Errorf("job %w", os.ErrNotExist)

type jobRecord struct {
	mu         sync.Mutex
	info       protocol.JobInfo
	logPath    string
	logFile    *os.File
	pruned     bool
	cancelCh   chan struct{}
	cancelOnce sync.Once
	waitDone   chan struct{}
	done       chan struct{}
	notifyCh   chan struct{}
	cancelReq  bool
	timedOut   bool
}

func (j *jobRecord) broadcastLocked() {
	close(j.notifyCh)
	j.notifyCh = make(chan struct{})
}

func (j *jobRecord) requestCancel() {
	j.cancelOnce.Do(func() {
		close(j.cancelCh)
	})
}

type jobLogWriter struct {
	job *jobRecord
}

func (w *jobLogWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	w.job.mu.Lock()
	defer w.job.mu.Unlock()
	if w.job.logFile == nil {
		return 0, errors.New("job log file already closed")
	}
	n, err := w.job.logFile.Write(p)
	if n > 0 {
		w.job.info.LogSize += int64(n)
		w.job.broadcastLocked()
	}
	return n, err
}

// HostJobRequest configures a host-scoped (non-workspace) job such as environment
// dependency installation, host diagnostics, or streaming devicectl console logs.
type HostJobRequest struct {
	LockKey        string
	Exclusive      bool
	Cwd            string
	Command        string
	Argv           []string
	Env            map[string]string
	TimeoutSec     int
	WaitMs         int
	NonInteractive bool
	OnSuccess      func()
}

// Manager orchestrates remote Mac job execution, workspace locking, timeout/cancellation,
// persistent UTF-8 log streaming, and log retention pruning.
type Manager struct {
	workspaceRoot     string
	stateDir          string
	jobsDir           string
	locks             *LockManager
	baseEnv           []string
	envStore          *EnvStore
	allowSudo         atomic.Bool
	defaultTimeoutSec int
	maxTimeoutSec     int
	retentionCount    int
	retentionDays     int

	seq atomic.Uint64

	pruneMu sync.Mutex
	mu      sync.Mutex
	jobs    map[string]*jobRecord
}

// NewManager creates a job Manager configured for workspace containment, environment
// hydration, timeout bounds, and log retention.
func NewManager(
	workspaceRoot, stateDir string,
	locks *LockManager,
	baseEnv []string,
	defaultTimeoutSec, maxTimeoutSec, retentionCount, retentionDays int,
) *Manager {
	if locks == nil {
		locks = NewLockManager()
	}
	if maxTimeoutSec <= 0 {
		maxTimeoutSec = defaultFallbackMaxTimeoutSec
	}
	if defaultTimeoutSec <= 0 {
		defaultTimeoutSec = defaultFallbackTimeoutSec
	}
	if defaultTimeoutSec > maxTimeoutSec {
		defaultTimeoutSec = maxTimeoutSec
	}
	var envCopy []string
	if len(baseEnv) > 0 {
		envCopy = make([]string, len(baseEnv))
		copy(envCopy, baseEnv)
	} else {
		envCopy = HydrateEnv(nil, nil)
	}

	return &Manager{
		workspaceRoot:     workspaceRoot,
		stateDir:          stateDir,
		jobsDir:           filepath.Join(stateDir, "jobs"),
		locks:             locks,
		baseEnv:           envCopy,
		defaultTimeoutSec: defaultTimeoutSec,
		maxTimeoutSec:     maxTimeoutSec,
		retentionCount:    retentionCount,
		retentionDays:     retentionDays,
		jobs:              make(map[string]*jobRecord),
	}
}

// SetEnvStore configures a dynamic EnvStore read by subsequent workspace and host jobs.
func (m *Manager) SetEnvStore(store *EnvStore) {
	m.mu.Lock()
	m.envStore = store
	m.mu.Unlock()
}

// SetBlockSudo configures whether privilege escalation commands (sudo/su/doas/osascript
// with administrator privileges) are rejected across Start and StartHostJob.
func (m *Manager) SetBlockSudo(block bool) {
	m.allowSudo.Store(!block)
}

func (m *Manager) isSudoBlocked() bool {
	return !m.allowSudo.Load()
}

func (m *Manager) currentBaseEnv() []string {
	m.mu.Lock()
	store := m.envStore
	m.mu.Unlock()
	if store != nil {
		if snap := store.Snapshot(); len(snap) > 0 {
			return snap
		}
	}
	return m.baseEnv
}

type jobLaunchSpec struct {
	scopeID    string
	lockKey    string
	lockKind   string
	exclusive  bool
	cwd        string
	command    string
	argv       []string
	cmdDisplay string
	env        map[string]string
	timeoutSec int
	waitMs     int
	onSuccess  func()
}

func validateJobCommand(command string, argv []string) (string, error) {
	hasCmd := strings.TrimSpace(command) != ""
	hasArgv := len(argv) > 0
	if !hasCmd && !hasArgv {
		return "", errors.New("either command or argv is required")
	}
	if hasCmd && hasArgv {
		return "", errors.New("command and argv are mutually exclusive")
	}
	if hasArgv && strings.TrimSpace(argv[0]) == "" {
		return "", errors.New("argv[0] must not be empty")
	}
	if hasArgv {
		return strings.Join(argv, " "), nil
	}
	return command, nil
}

// Start validates workspace containment, enforces fail-fast exclusive workspace locking,
// launches the command, and performs hybrid waiting up to req.WaitMs (capped at 30000 ms).
func (m *Manager) Start(ctx context.Context, req protocol.JobStartRequest) (protocol.JobInfo, error) {
	if err := ctx.Err(); err != nil {
		return protocol.JobInfo{}, err
	}
	if strings.TrimSpace(m.workspaceRoot) == "" || strings.TrimSpace(m.stateDir) == "" {
		return protocol.JobInfo{}, errors.New("job manager workspaceRoot and stateDir are required")
	}
	if err := security.ValidateWorkspaceID(req.WorkspaceID); err != nil {
		return protocol.JobInfo{}, err
	}

	cmdDisplay, err := validateJobCommand(req.Command, req.Argv)
	if err != nil {
		return protocol.JobInfo{}, err
	}
	if m.isSudoBlocked() {
		if err := CheckSudoBlocked(req.Command, req.Argv); err != nil {
			return protocol.JobInfo{}, err
		}
	}

	wsDir, err := security.ResolveContainedPath(m.workspaceRoot, req.WorkspaceID)
	if err != nil {
		return protocol.JobInfo{}, fmt.Errorf("invalid workspace %q: %w", req.WorkspaceID, err)
	}

	cwd := wsDir
	if strings.TrimSpace(req.Subdir) != "" {
		cwd, err = security.ResolveContainedPath(wsDir, req.Subdir)
		if err != nil {
			return protocol.JobInfo{}, fmt.Errorf("invalid subdir %q: %w", req.Subdir, err)
		}
		dirInfo, statErr := os.Stat(cwd)
		if statErr != nil {
			return protocol.JobInfo{}, fmt.Errorf("subdir %q: %w", req.Subdir, statErr)
		}
		if !dirInfo.IsDir() {
			return protocol.JobInfo{}, fmt.Errorf("subdir %q is not a directory", req.Subdir)
		}
	} else {
		if err := os.MkdirAll(wsDir, 0o755); err != nil {
			return protocol.JobInfo{}, fmt.Errorf("create workspace dir %q: %w", wsDir, err)
		}
	}

	return m.startJobInternal(ctx, jobLaunchSpec{
		scopeID:    req.WorkspaceID,
		lockKey:    req.WorkspaceID,
		lockKind:   "job",
		exclusive:  req.IsExclusive(),
		cwd:        cwd,
		command:    req.Command,
		argv:       req.Argv,
		cmdDisplay: cmdDisplay,
		env:        req.Env,
		timeoutSec: req.TimeoutSec,
		waitMs:     req.WaitMs,
	})
}

// StartHostJob launches a host-scoped (non-workspace) job reusing the Manager's lock, log,
// timeout, cancellation, and retention engine, enforcing BlockSudo and optional NonInteractive env.
func (m *Manager) StartHostJob(ctx context.Context, req HostJobRequest) (protocol.JobInfo, error) {
	if err := ctx.Err(); err != nil {
		return protocol.JobInfo{}, err
	}
	if strings.TrimSpace(m.stateDir) == "" {
		return protocol.JobInfo{}, errors.New("job manager stateDir is required")
	}

	cmdDisplay, err := validateJobCommand(req.Command, req.Argv)
	if err != nil {
		return protocol.JobInfo{}, err
	}
	if m.isSudoBlocked() {
		if err := CheckSudoBlocked(req.Command, req.Argv); err != nil {
			return protocol.JobInfo{}, err
		}
	}

	lockKey := strings.TrimSpace(req.LockKey)
	if lockKey == "" {
		lockKey = "__host_exec__"
	}
	if err := validateLockKey(lockKey); err != nil {
		return protocol.JobInfo{}, err
	}

	cwd := strings.TrimSpace(req.Cwd)
	if cwd == "" {
		if home, herr := os.UserHomeDir(); herr == nil && strings.TrimSpace(home) != "" {
			cwd = home
		} else {
			cwd = "."
		}
	} else {
		dirInfo, statErr := os.Stat(cwd)
		if statErr != nil {
			return protocol.JobInfo{}, fmt.Errorf("cwd %q: %w", cwd, statErr)
		}
		if !dirInfo.IsDir() {
			return protocol.JobInfo{}, fmt.Errorf("cwd %q is not a directory", cwd)
		}
	}

	envOverrides := req.Env
	if req.NonInteractive {
		envOverrides = make(map[string]string, len(req.Env)+4)
		for k, v := range req.Env {
			envOverrides[k] = v
		}
		envOverrides["NONINTERACTIVE"] = "1"
		envOverrides["CI"] = "1"
		envOverrides["HOMEBREW_NO_AUTO_UPDATE"] = "1"
		envOverrides["GIT_TERMINAL_PROMPT"] = "0"
	}

	return m.startJobInternal(ctx, jobLaunchSpec{
		scopeID:    lockKey,
		lockKey:    lockKey,
		lockKind:   "host_job",
		exclusive:  req.Exclusive,
		cwd:        cwd,
		command:    req.Command,
		argv:       req.Argv,
		cmdDisplay: cmdDisplay,
		env:        envOverrides,
		timeoutSec: req.TimeoutSec,
		waitMs:     req.WaitMs,
		onSuccess:  req.OnSuccess,
	})
}

func (m *Manager) startJobInternal(ctx context.Context, spec jobLaunchSpec) (protocol.JobInfo, error) {
	if err := os.MkdirAll(m.jobsDir, 0o755); err != nil {
		return protocol.JobInfo{}, fmt.Errorf("create jobs dir %q: %w", m.jobsDir, err)
	}

	timeoutSec := spec.timeoutSec
	if timeoutSec <= 0 {
		timeoutSec = m.defaultTimeoutSec
	}
	if timeoutSec > m.maxTimeoutSec {
		timeoutSec = m.maxTimeoutSec
	}

	waitMs := spec.waitMs
	if waitMs < 0 {
		waitMs = 0
	}
	if waitMs > maxWaitMs {
		waitMs = maxWaitMs
	}

	startedAt := time.Now().UTC()
	jobID := m.nextJobID(startedAt)

	release := func() {}
	if spec.exclusive {
		var lockErr error
		release, lockErr = m.locks.TryAcquireLock(spec.lockKey, protocol.BlockingInfo{
			BlockingKind:  spec.lockKind,
			BlockingJobID: jobID,
			Command:       spec.cmdDisplay,
			StartedAt:     startedAt,
		})
		if lockErr != nil {
			return protocol.JobInfo{}, lockErr
		}
	}

	logPath := filepath.Join(m.jobsDir, jobID+".log")
	job := &jobRecord{
		info: protocol.JobInfo{
			JobID:       jobID,
			WorkspaceID: spec.scopeID,
			Command:     spec.cmdDisplay,
			Status:      protocol.JobRunning,
			StartedAt:   startedAt,
		},
		logPath:  logPath,
		cancelCh: make(chan struct{}),
		waitDone: make(chan struct{}),
		done:     make(chan struct{}),
		notifyCh: make(chan struct{}),
	}

	// Register jobID before creating the log file on disk so any concurrent pruneLogs
	// observing <jobID>.log via os.ReadDir is guaranteed to see it as running in m.jobs.
	m.mu.Lock()
	m.jobs[jobID] = job
	m.mu.Unlock()

	cleanupFailedStart := func() {
		m.mu.Lock()
		delete(m.jobs, jobID)
		m.mu.Unlock()

		job.mu.Lock()
		job.pruned = true
		if job.logFile != nil {
			_ = job.logFile.Close()
			job.logFile = nil
		}
		job.broadcastLocked()
		close(job.done)
		job.mu.Unlock()

		_ = os.Remove(logPath)
		release()
	}

	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		cleanupFailedStart()
		return protocol.JobInfo{}, fmt.Errorf("open job log %q: %w", logPath, err)
	}
	job.mu.Lock()
	job.logFile = logFile
	job.mu.Unlock()

	mergedEnv := mergeJobEnv(m.currentBaseEnv(), spec.env)
	cmd := buildCommandWithEnv(spec.command, spec.argv, mergedEnv)
	cmd.Dir = spec.cwd
	cmd.Env = mergedEnv
	cmd.Stdin = nil
	configureCmd(cmd)
	writer := &jobLogWriter{job: job}
	cmd.Stdout = writer
	cmd.Stderr = writer

	if err := cmd.Start(); err != nil {
		cleanupFailedStart()
		return protocol.JobInfo{}, fmt.Errorf("start command: %w", err)
	}

	go m.superviseJob(job, cmd, timeoutSec, release, spec.onSuccess)

	if waitMs > 0 {
		timer := time.NewTimer(time.Duration(waitMs) * time.Millisecond)
		select {
		case <-job.done:
			timer.Stop()
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return m.snapshotWithInlineOutput(job), ctx.Err()
		}
	}

	return m.snapshotWithInlineOutput(job), nil
}

// Get returns current metadata for jobID without inline log output.
func (m *Manager) Get(jobID string) (protocol.JobInfo, error) {
	job, err := m.lookupJob(jobID)
	if err != nil {
		return protocol.JobInfo{}, err
	}
	return m.snapshotMetadata(job), nil
}

// ActiveJobs returns metadata for all currently running jobs sorted by start time.
func (m *Manager) ActiveJobs() []protocol.JobInfo {
	m.mu.Lock()
	records := make([]*jobRecord, 0, len(m.jobs))
	for _, j := range m.jobs {
		records = append(records, j)
	}
	m.mu.Unlock()

	active := make([]protocol.JobInfo, 0)
	for _, j := range records {
		snap := m.snapshotMetadata(j)
		if snap.Status == protocol.JobRunning {
			active = append(active, snap)
		}
	}
	sort.Slice(active, func(i, j int) bool {
		if !active[i].StartedAt.Equal(active[j].StartedAt) {
			return active[i].StartedAt.Before(active[j].StartedAt)
		}
		return active[i].JobID < active[j].JobID
	})
	return active
}

// Cancel terminates a running job's process tree and waits for completion.
func (m *Manager) Cancel(jobID string) (protocol.JobInfo, error) {
	job, err := m.lookupJob(jobID)
	if err != nil {
		return protocol.JobInfo{}, err
	}

	job.mu.Lock()
	if job.info.Status != protocol.JobRunning {
		snap := copyJobMetadataLocked(job)
		job.mu.Unlock()
		return snap, nil
	}
	job.requestCancel()
	job.mu.Unlock()

	<-job.done
	return m.snapshotMetadata(job), nil
}

// ReadLogs reads job output either incrementally from byte offset (with optional limit)
// or by trailing line count (tailLines > 0). When waitMs > 0 and no new data is ready
// yet for a running job, it waits until new bytes arrive, the job completes, waitMs
// expires, or ctx is cancelled.
func (m *Manager) ReadLogs(
	ctx context.Context,
	jobID string,
	offset int64,
	limit int,
	tailLines int,
	waitMs int,
) (protocol.JobLogsResponse, error) {
	job, err := m.lookupJob(jobID)
	if err != nil {
		return protocol.JobLogsResponse{}, err
	}

	if offset < 0 {
		offset = 0
	}
	if limit < 0 {
		limit = 0
	}
	if tailLines < 0 {
		tailLines = 0
	}
	if waitMs < 0 {
		waitMs = 0
	}
	if waitMs > maxWaitMs {
		waitMs = maxWaitMs
	}

	var timer *time.Timer
	var timerCh <-chan time.Time
	if waitMs > 0 {
		timer = time.NewTimer(time.Duration(waitMs) * time.Millisecond)
		defer timer.Stop()
		timerCh = timer.C
	}

	job.mu.Lock()
	initialSize := job.info.LogSize
	job.mu.Unlock()

	for {
		resp, notifyCh, finished, pruned, grew, readErr := m.readLogsAttempt(job, offset, limit, tailLines, initialSize)
		if readErr != nil {
			return protocol.JobLogsResponse{}, readErr
		}
		if pruned {
			return protocol.JobLogsResponse{}, ErrJobNotFound
		}

		ready := finished || waitMs == 0
		if !ready {
			if tailLines > 0 {
				ready = grew
			} else {
				ready = len(resp.Content) > 0
			}
		}
		if ready {
			return resp, nil
		}

		select {
		case <-notifyCh:
		case <-timerCh:
			// Timeout reached: perform one final read so latest bytes/status are reflected.
			finalResp, _, _, finalPruned, _, finalErr := m.readLogsAttempt(job, offset, limit, tailLines, initialSize)
			if finalErr != nil {
				return protocol.JobLogsResponse{}, finalErr
			}
			if finalPruned {
				return protocol.JobLogsResponse{}, ErrJobNotFound
			}
			return finalResp, nil
		case <-ctx.Done():
			return protocol.JobLogsResponse{}, ctx.Err()
		}
	}
}

func (m *Manager) readLogsAttempt(
	job *jobRecord,
	offset int64,
	limit int,
	tailLines int,
	initialSize int64,
) (resp protocol.JobLogsResponse, notifyCh chan struct{}, finished bool, pruned bool, grew bool, err error) {
	job.mu.Lock()
	defer job.mu.Unlock()

	if job.pruned {
		return protocol.JobLogsResponse{}, nil, false, true, false, nil
	}

	total := job.info.LogSize
	status := job.info.Status
	finished = status != protocol.JobRunning
	notifyCh = job.notifyCh
	grew = total > initialSize

	var exitCode *int
	if job.info.ExitCode != nil {
		v := *job.info.ExitCode
		exitCode = &v
	}

	if tailLines > 0 {
		startOff, rawTail, readErr := readTailLinesFromFile(job.logPath, total, tailLines)
		if readErr != nil {
			return protocol.JobLogsResponse{}, nil, false, false, false, readErr
		}
		if limit > 0 && len(rawTail) > limit {
			excess := len(rawTail) - limit
			rawTail = trimIncompleteUTF8Head(rawTail[excess:])
			startOff = total - int64(len(rawTail))
		}
		if !finished {
			rawTail = trimIncompleteUTF8Tail(rawTail, true)
		}
		nextOff := startOff + int64(len(rawTail))
		return protocol.JobLogsResponse{
			JobID:      job.info.JobID,
			Status:     status,
			ExitCode:   exitCode,
			Offset:     startOff,
			NextOffset: nextOff,
			EOF:        finished && nextOff >= total,
			Content:    string(rawTail),
			TotalBytes: total,
		}, notifyCh, finished, false, grew, nil
	}

	effOffset := offset
	if effOffset > total {
		effOffset = total
	}
	readLen := total - effOffset
	if limit > 0 && readLen > int64(limit) {
		readLen = int64(limit)
	}

	var raw []byte
	if readLen > 0 {
		raw, err = readRangeFromFile(job.logPath, effOffset, readLen)
		if err != nil {
			return protocol.JobLogsResponse{}, nil, false, false, false, err
		}
	}

	atReadEnd := effOffset + int64(len(raw))
	if atReadEnd < total {
		raw = trimIncompleteUTF8Tail(raw, limit == 0 || limit >= utf8.UTFMax)
	} else if !finished {
		raw = trimIncompleteUTF8Tail(raw, true)
	}

	nextOff := effOffset + int64(len(raw))
	return protocol.JobLogsResponse{
		JobID:      job.info.JobID,
		Status:     status,
		ExitCode:   exitCode,
		Offset:     effOffset,
		NextOffset: nextOff,
		EOF:        finished && nextOff >= total,
		Content:    string(raw),
		TotalBytes: total,
	}, notifyCh, finished, false, grew, nil
}

func (m *Manager) superviseJob(job *jobRecord, cmd *exec.Cmd, timeoutSec int, release func(), onSuccess func()) {
	waitErrCh := make(chan error, 1)
	go func() {
		err := cmd.Wait()
		close(job.waitDone)
		waitErrCh <- err
	}()

	timer := time.NewTimer(time.Duration(timeoutSec) * time.Second)
	defer timer.Stop()

	var waitErr error
	select {
	case waitErr = <-waitErrCh:
	case <-job.cancelCh:
		job.mu.Lock()
		job.cancelReq = true
		job.mu.Unlock()
		killProcessTree(cmd, job.waitDone)
		waitErr = <-waitErrCh
	case <-timer.C:
		job.mu.Lock()
		job.timedOut = true
		job.mu.Unlock()
		killProcessTree(cmd, job.waitDone)
		waitErr = <-waitErrCh
	}

	finishedAt := time.Now().UTC()
	exitCode := extractExitCode(waitErr)

	job.mu.Lock()
	if job.logFile != nil {
		_ = job.logFile.Close()
		job.logFile = nil
	}
	var finalStatus protocol.JobStatus
	switch {
	case job.cancelReq:
		finalStatus = protocol.JobCancelled
	case job.timedOut:
		finalStatus = protocol.JobTimedOut
	case waitErr == nil:
		finalStatus = protocol.JobSucceeded
	default:
		finalStatus = protocol.JobFailed
	}
	durationMs := finishedAt.Sub(job.info.StartedAt).Milliseconds()
	if durationMs < 0 {
		durationMs = 0
	}
	job.mu.Unlock()

	if finalStatus == protocol.JobSucceeded && exitCode == 0 && onSuccess != nil {
		onSuccess()
	}

	// Release workspace lock and prune old logs before signalling job completion so callers
	// observing completion can immediately start a new exclusive job or inspect retained logs.
	release()
	m.pruneLogs(job.info.JobID)

	job.mu.Lock()
	job.info.Status = finalStatus
	job.info.ExitCode = &exitCode
	job.info.FinishedAt = &finishedAt
	job.info.DurationMs = durationMs
	job.broadcastLocked()
	close(job.done)
	job.mu.Unlock()
}

func (m *Manager) pruneLogs(protectedJobID string) {
	if m.retentionCount <= 0 && m.retentionDays <= 0 {
		return
	}
	m.pruneMu.Lock()
	defer m.pruneMu.Unlock()

	entries, err := os.ReadDir(m.jobsDir)
	if err != nil {
		return
	}

	m.mu.Lock()
	runningIDs := make(map[string]struct{}, len(m.jobs))
	jobMapCopy := make(map[string]*jobRecord, len(m.jobs))
	for id, j := range m.jobs {
		jobMapCopy[id] = j
	}
	m.mu.Unlock()

	for id, j := range jobMapCopy {
		if id == protectedJobID {
			continue
		}
		j.mu.Lock()
		if j.info.Status == protocol.JobRunning {
			runningIDs[id] = struct{}{}
		}
		j.mu.Unlock()
	}

	type logEntry struct {
		id      string
		name    string
		modTime time.Time
	}

	now := time.Now()
	var cutoff time.Time
	if m.retentionDays > 0 {
		cutoff = now.Add(-time.Duration(m.retentionDays) * 24 * time.Hour)
	}

	candidates := make([]logEntry, 0, len(entries))
	toDelete := make([]logEntry, 0)

	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".log") {
			continue
		}
		id := strings.TrimSuffix(e.Name(), ".log")
		if _, running := runningIDs[id]; running {
			continue
		}
		info, ierr := e.Info()
		if ierr != nil {
			continue
		}
		item := logEntry{
			id:      id,
			name:    e.Name(),
			modTime: info.ModTime(),
		}
		if m.retentionDays > 0 && id != protectedJobID && item.modTime.Before(cutoff) {
			toDelete = append(toDelete, item)
			continue
		}
		candidates = append(candidates, item)
	}

	if m.retentionCount > 0 && len(candidates) > m.retentionCount {
		sort.Slice(candidates, func(i, j int) bool {
			if candidates[i].id == protectedJobID && candidates[j].id != protectedJobID {
				return true
			}
			if candidates[j].id == protectedJobID && candidates[i].id != protectedJobID {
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
		j := m.jobs[del.id]
		if j != nil {
			delete(m.jobs, del.id)
		}
		m.mu.Unlock()

		if j != nil {
			j.mu.Lock()
			j.pruned = true
			j.mu.Unlock()
		}
		_ = os.Remove(filepath.Join(m.jobsDir, del.name))
	}
}

func (m *Manager) lookupJob(jobID string) (*jobRecord, error) {
	if err := security.ValidateWorkspaceID(jobID); err != nil {
		return nil, ErrJobNotFound
	}
	m.mu.Lock()
	job := m.jobs[jobID]
	m.mu.Unlock()
	if job == nil {
		return nil, ErrJobNotFound
	}
	return job, nil
}

func (m *Manager) snapshotMetadata(job *jobRecord) protocol.JobInfo {
	job.mu.Lock()
	defer job.mu.Unlock()
	return copyJobMetadataLocked(job)
}

func (m *Manager) snapshotWithInlineOutput(job *jobRecord) protocol.JobInfo {
	job.mu.Lock()
	defer job.mu.Unlock()

	snap := copyJobMetadataLocked(job)
	total := job.info.LogSize
	if total <= 0 || job.pruned {
		snap.NextOffset = 0
		return snap
	}

	startOff := int64(0)
	truncated := false
	if total > maxInlineOutputBytes {
		startOff = total - maxInlineOutputBytes
		truncated = true
	}

	raw, err := readRangeFromFile(job.logPath, startOff, total-startOff)
	if err != nil {
		return snap
	}

	if truncated {
		raw = trimIncompleteUTF8Head(raw)
	}
	finished := job.info.Status != protocol.JobRunning
	nextOffset := total
	if !finished {
		trimmed := trimIncompleteUTF8Tail(raw, true)
		if len(trimmed) < len(raw) {
			nextOffset -= int64(len(raw) - len(trimmed))
			raw = trimmed
		}
	}

	snap.Output = string(raw)
	snap.Truncated = truncated
	snap.NextOffset = nextOffset
	return snap
}

func copyJobMetadataLocked(job *jobRecord) protocol.JobInfo {
	snap := job.info
	if job.info.ExitCode != nil {
		v := *job.info.ExitCode
		snap.ExitCode = &v
	}
	if job.info.FinishedAt != nil {
		t := *job.info.FinishedAt
		snap.FinishedAt = &t
	} else {
		d := time.Since(job.info.StartedAt).Milliseconds()
		if d < 0 {
			d = 0
		}
		snap.DurationMs = d
	}
	return snap
}

func (m *Manager) nextJobID(startedAt time.Time) string {
	seq := m.seq.Add(1)
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("job-%020d-%06d-%s", startedAt.UnixNano(), seq, hex.EncodeToString(b[:]))
}

func buildCommandWithEnv(command string, argv []string, env []string) *exec.Cmd {
	if len(argv) > 0 {
		exe := resolveBinaryInEnv(argv[0], env)
		return exec.Command(exe, argv[1:]...)
	}
	if runtime.GOOS == "windows" {
		return exec.Command("cmd", "/C", command)
	}
	if _, err := os.Stat("/bin/zsh"); err == nil {
		return exec.Command("/bin/zsh", "-c", command)
	}
	return exec.Command("/bin/sh", "-c", command)
}

func extractExitCode(waitErr error) int {
	if waitErr == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if errors.As(waitErr, &exitErr) {
		return exitErr.ExitCode()
	}
	return -1
}

func readRangeFromFile(logPath string, offset, length int64) ([]byte, error) {
	if length <= 0 {
		return nil, nil
	}
	f, err := os.Open(logPath)
	if err != nil {
		return nil, fmt.Errorf("open log file %q: %w", logPath, err)
	}
	defer f.Close()

	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return nil, fmt.Errorf("seek log file %q: %w", logPath, err)
		}
	}

	buf := make([]byte, length)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, fmt.Errorf("read log file %q: %w", logPath, err)
	}
	return buf[:n], nil
}

func readTailLinesFromFile(logPath string, total int64, tailLines int) (int64, []byte, error) {
	if total <= 0 || tailLines <= 0 {
		return 0, nil, nil
	}
	f, err := os.Open(logPath)
	if err != nil {
		return 0, nil, fmt.Errorf("open log file %q: %w", logPath, err)
	}
	defer f.Close()

	// Check if the last byte is '\n'; a trailing newline terminates the final line
	// rather than beginning an extra empty line.
	var last [1]byte
	if _, err := f.ReadAt(last[:], total-1); err != nil {
		return 0, nil, fmt.Errorf("read tail marker %q: %w", logPath, err)
	}
	skipLastByte := last[0] == '\n'

	startOff := int64(0)
	found := 0
	chunkEnd := total

	for chunkEnd > 0 {
		chunkStart := chunkEnd - tailScanChunkSize
		if chunkStart < 0 {
			chunkStart = 0
		}
		chunkLen := int(chunkEnd - chunkStart)
		buf := make([]byte, chunkLen)
		if _, err := f.ReadAt(buf, chunkStart); err != nil {
			return 0, nil, fmt.Errorf("read tail chunk %q: %w", logPath, err)
		}

		scanIdx := chunkLen - 1
		if chunkEnd == total && skipLastByte {
			scanIdx--
		}
		for i := scanIdx; i >= 0; i-- {
			if buf[i] == '\n' {
				found++
				if found == tailLines {
					startOff = chunkStart + int64(i) + 1
					goto foundStart
				}
			}
		}
		chunkEnd = chunkStart
	}

foundStart:
	outLen := total - startOff
	if outLen <= 0 {
		return startOff, nil, nil
	}
	out := make([]byte, outLen)
	if _, err := f.ReadAt(out, startOff); err != nil && !errors.Is(err, io.EOF) {
		return 0, nil, fmt.Errorf("read tail lines %q: %w", logPath, err)
	}
	return startOff, out, nil
}

func trimIncompleteUTF8Head(b []byte) []byte {
	i := 0
	for i < len(b) && i < utf8.UTFMax-1 && (b[i]&0xC0) == 0x80 {
		i++
	}
	return b[i:]
}

func trimIncompleteUTF8Tail(b []byte, allowZeroResult bool) []byte {
	n := len(b)
	if n == 0 || b[n-1] < 0x80 {
		return b
	}

	i := n - 1
	for i >= 0 && n-i <= utf8.UTFMax && (b[i]&0xC0) == 0x80 {
		i--
	}
	if i < 0 || n-i > utf8.UTFMax {
		return b
	}

	expected := utf8LeadLen(b[i])
	if expected == 0 {
		return b
	}
	have := n - i
	if have >= expected {
		return b
	}

	var probe [utf8.UTFMax]byte
	copy(probe[:], b[i:])
	for j := have; j < expected; j++ {
		probe[j] = 0x80
	}
	if have == 1 {
		switch b[i] {
		case 0xE0:
			probe[1] = 0xA0
		case 0xF0:
			probe[1] = 0x90
		}
	}
	if !utf8.Valid(probe[:expected]) {
		return b
	}
	if i == 0 && !allowZeroResult {
		return b
	}
	return b[:i]
}

func utf8LeadLen(b byte) int {
	switch {
	case b >= 0xC2 && b <= 0xDF:
		return 2
	case b >= 0xE0 && b <= 0xEF:
		return 3
	case b >= 0xF0 && b <= 0xF4:
		return 4
	default:
		return 0
	}
}
