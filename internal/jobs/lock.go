package jobs

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/mac-agent/mac-agent/internal/protocol"
	"github.com/mac-agent/mac-agent/internal/security"
)

// ErrWorkspaceBusy indicates an exclusive workspace lock is already held by another job or sync.
var ErrWorkspaceBusy = errors.New("workspace busy")

// WorkspaceBusyError wraps ErrWorkspaceBusy with structured metadata about the active lock holder.
type WorkspaceBusyError struct {
	WorkspaceID string
	Blocking    protocol.BlockingInfo
}

func (e *WorkspaceBusyError) Error() string {
	if e.Blocking.BlockingJobID != "" {
		return fmt.Sprintf(
			"workspace %q busy: %s %s (%s)",
			e.WorkspaceID,
			e.Blocking.BlockingKind,
			e.Blocking.BlockingJobID,
			e.Blocking.Command,
		)
	}
	if e.Blocking.Command != "" {
		return fmt.Sprintf("workspace %q busy: %s (%s)", e.WorkspaceID, e.Blocking.BlockingKind, e.Blocking.Command)
	}
	return fmt.Sprintf("workspace %q busy: %s", e.WorkspaceID, e.Blocking.BlockingKind)
}

func (e *WorkspaceBusyError) Unwrap() error {
	return ErrWorkspaceBusy
}

type lockEntry struct {
	info protocol.BlockingInfo
}

// LockManager enforces non-blocking fail-fast exclusive locks per workspace ID.
type LockManager struct {
	mu        sync.Mutex
	locks     map[string]*lockEntry
	onRelease func(key string)
}

// NewLockManager constructs a LockManager for coordinating exclusive workspace access.
func NewLockManager() *LockManager {
	return &LockManager{
		locks: make(map[string]*lockEntry),
	}
}

// SetOnRelease registers a callback invoked after LockManager.mu is released whenever
// an active lock entry is deleted by its release closure.
func (l *LockManager) SetOnRelease(fn func(key string)) {
	l.mu.Lock()
	l.onRelease = fn
	l.mu.Unlock()
}

// ActiveSyncCount returns the count of active locks held by workspace sync operations.
func (l *LockManager) ActiveSyncCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	count := 0
	for _, entry := range l.locks {
		if entry.info.BlockingKind == "sync" {
			count++
		}
	}
	return count
}

func (l *LockManager) checkBusy(key string) error {
	if err := validateLockKey(key); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if existing, busy := l.locks[key]; busy {
		return &WorkspaceBusyError{
			WorkspaceID: key,
			Blocking:    existing.info,
		}
	}
	return nil
}

func (l *LockManager) updateBlockingInfo(key, jobID, blockingKind string, startedAt time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if entry, ok := l.locks[key]; ok && entry.info.BlockingJobID == jobID {
		entry.info.BlockingKind = blockingKind
		if !startedAt.IsZero() {
			entry.info.StartedAt = startedAt
		}
	}
}

// TryAcquire attempts to acquire an exclusive lock on workspaceID without blocking.
// If workspaceID is already locked, it returns a *WorkspaceBusyError wrapping ErrWorkspaceBusy.
func (l *LockManager) TryAcquire(workspaceID string, info protocol.BlockingInfo) (release func(), err error) {
	if err := security.ValidateWorkspaceID(workspaceID); err != nil {
		return nil, err
	}
	return l.tryAcquire(workspaceID, info)
}

// TryAcquireLock attempts to acquire an exclusive lock on an arbitrary safe lock key
// (such as synthetic host keys "__host_install__" or "__host_exec__") without blocking.
func (l *LockManager) TryAcquireLock(key string, info protocol.BlockingInfo) (release func(), err error) {
	if err := validateLockKey(key); err != nil {
		return nil, err
	}
	return l.tryAcquire(key, info)
}

func (l *LockManager) tryAcquire(key string, info protocol.BlockingInfo) (release func(), err error) {
	if info.StartedAt.IsZero() {
		info.StartedAt = time.Now().UTC()
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.locks == nil {
		l.locks = make(map[string]*lockEntry)
	}

	if existing, busy := l.locks[key]; busy {
		return nil, &WorkspaceBusyError{
			WorkspaceID: key,
			Blocking:    existing.info,
		}
	}

	entry := &lockEntry{info: info}
	l.locks[key] = entry

	var once sync.Once
	return func() {
		once.Do(func() {
			var cb func(string)
			released := false
			l.mu.Lock()
			if l.locks[key] == entry {
				delete(l.locks, key)
				released = true
				cb = l.onRelease
			}
			l.mu.Unlock()
			if released && cb != nil {
				cb(key)
			}
		})
	}, nil
}

func validateLockKey(key string) error {
	if strings.HasPrefix(key, "__") {
		if len(key) < 3 || len(key) > 128 || strings.Contains(key, "..") {
			return fmt.Errorf("invalid lock key %q", key)
		}
		for i := 0; i < len(key); i++ {
			c := key[i]
			isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
			if !isAlphaNum && c != '-' && c != '_' && c != '.' {
				return fmt.Errorf("invalid lock key %q", key)
			}
		}
		return nil
	}
	return security.ValidateWorkspaceID(key)
}
