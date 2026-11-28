package syncer

import (
	"archive/tar"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mac-agent/mac-agent/internal/ignore"
	"github.com/mac-agent/mac-agent/internal/protocol"
	"github.com/mac-agent/mac-agent/internal/security"
)

const defaultPlanTTL = 10 * time.Minute

// TrackedEntry records metadata for a file synced from Windows so origin-tracked
// deletion and fast incremental diffing preserve Mac-generated files and caches.
type TrackedEntry struct {
	Size       int64  `json:"size"`
	ModTimeNs  int64  `json:"mod_time_ns"`
	SHA256     string `json:"sha256"`
	Executable bool   `json:"executable"`
}

// WorkspaceState persists origin-tracked file metadata at <stateDir>/workspaces/<workspaceID>.json.
type WorkspaceState struct {
	WorkspaceID  string                  `json:"workspace_id"`
	UpdatedAt    time.Time               `json:"updated_at"`
	TrackedFiles map[string]TrackedEntry `json:"tracked_files"`
}

type syncPlan struct {
	id                 string
	workspaceID        string
	expiresAt          time.Time
	deleteStale        bool
	rules              []protocol.IgnoreRule
	uploadSet          map[string]struct{}
	deletePaths        []string
	incomingEntries    map[string]protocol.FileEntry
	confirmedUnchanged map[string]TrackedEntry
	unchangedCount     int
}

type stagedFile struct {
	relPath    string
	targetPath string
	stagePath  string
	size       int64
	sha256     string
	executable bool
}

// Store manages per-workspace incremental sync plans, atomic tar application,
// and persistent origin-tracked file indexes on the Mac daemon.
type Store struct {
	workspaceRoot string
	stateDir      string
	planTTL       time.Duration
	now           func() time.Time

	mu     sync.Mutex
	plans  map[string]*syncPlan
	wsLock map[string]*sync.Mutex
}

// NewStore creates a sync Store managing workspaces under workspaceRoot and state under stateDir.
func NewStore(workspaceRoot, stateDir string) *Store {
	return &Store{
		workspaceRoot: workspaceRoot,
		stateDir:      stateDir,
		planTTL:       defaultPlanTTL,
		now:           time.Now,
		plans:         make(map[string]*syncPlan),
		wsLock:        make(map[string]*sync.Mutex),
	}
}

// Plan diffs an incoming Windows manifest against the workspace's disk files and
// origin-tracked index, returning a single-use short-lived sync plan.
func (s *Store) Plan(workspaceID string, req protocol.SyncPlanRequest) (protocol.SyncPlanResponse, error) {
	if err := security.ValidateWorkspaceID(workspaceID); err != nil {
		return protocol.SyncPlanResponse{}, err
	}
	if strings.TrimSpace(s.workspaceRoot) == "" || strings.TrimSpace(s.stateDir) == "" {
		return protocol.SyncPlanResponse{}, fmt.Errorf("store workspaceRoot and stateDir are required")
	}

	wsMu := s.workspaceMutex(workspaceID)
	wsMu.Lock()
	defer wsMu.Unlock()

	wsDir, err := resolveWorkspaceRootDir(s.workspaceRoot, workspaceID)
	if err != nil {
		return protocol.SyncPlanResponse{}, fmt.Errorf("resolve workspace dir: %w", err)
	}

	matcher := ignore.NewMatcherFromRules(req.Rules)
	incomingEntries := make(map[string]protocol.FileEntry, len(req.Files))
	seenIncoming := make(map[string]struct{}, len(req.Files))

	for _, f := range req.Files {
		if err := validateCleanRelPOSIX(f.Path); err != nil {
			return protocol.SyncPlanResponse{}, fmt.Errorf("invalid manifest path %q: %w", f.Path, err)
		}
		if f.Size < 0 {
			return protocol.SyncPlanResponse{}, fmt.Errorf("invalid negative size for %q", f.Path)
		}
		if _, dup := seenIncoming[f.Path]; dup {
			return protocol.SyncPlanResponse{}, fmt.Errorf("duplicate manifest path %q", f.Path)
		}
		seenIncoming[f.Path] = struct{}{}

		if _, err := resolveWorkspaceTarget(wsDir, f.Path, false, nil); err != nil {
			return protocol.SyncPlanResponse{}, fmt.Errorf("manifest path %q escapes workspace: %w", f.Path, err)
		}
		if matcher.ShouldIgnore(f.Path, false) {
			continue
		}
		incomingEntries[f.Path] = f
	}

	state, err := s.loadState(workspaceID)
	if err != nil {
		return protocol.SyncPlanResponse{}, err
	}

	uploadList := make([]string, 0)
	uploadSet := make(map[string]struct{})
	confirmedUnchanged := make(map[string]TrackedEntry)
	confirmedInfos := make(map[string]fs.FileInfo)
	unchangedCount := 0

	for relPath, f := range incomingEntries {
		targetPath, err := resolveWorkspaceTarget(wsDir, relPath, false, nil)
		if err != nil {
			return protocol.SyncPlanResponse{}, err
		}
		unchanged, confirmed, diskInfo, err := s.compareWithDisk(targetPath, f, state.TrackedFiles[relPath])
		if err != nil {
			return protocol.SyncPlanResponse{}, err
		}
		if unchanged {
			unchangedCount++
			confirmedUnchanged[relPath] = confirmed
			confirmedInfos[relPath] = diskInfo
			continue
		}
		uploadList = append(uploadList, relPath)
		uploadSet[relPath] = struct{}{}
	}

	deleteSet := make(map[string]struct{})
	deleteInfos := make([]fs.FileInfo, 0)
	deleteStale := req.ShouldDeleteStale()
	if deleteStale {
		for relPath := range state.TrackedFiles {
			if _, keep := incomingEntries[relPath]; keep {
				continue
			}
			if matcher.ShouldIgnore(relPath, false) {
				continue
			}
			targetPath, err := resolveWorkspaceTarget(wsDir, relPath, false, nil)
			if err != nil {
				return protocol.SyncPlanResponse{}, err
			}
			info, err := os.Lstat(targetPath)
			if err == nil && !info.IsDir() && info.Mode()&fs.ModeSymlink == 0 {
				deleteSet[relPath] = struct{}{}
				deleteInfos = append(deleteInfos, info)
			}
		}
	}

	if req.DeleteUntracked {
		if err := collectUntrackedDeletes(wsDir, matcher, incomingEntries, deleteSet, &deleteInfos); err != nil {
			return protocol.SyncPlanResponse{}, err
		}
	}

	// Never treat an incoming path as unchanged if it case-collides with an entry in
	// deleteSet (e.g. Foo.swift -> foo.swift on Windows NTFS / macOS case-insensitive APFS);
	// otherwise Apply would delete the existing on-disk file and leave the new case missing.
	if len(deleteSet) > 0 && len(confirmedUnchanged) > 0 {
		lowerDeletes := make(map[string]struct{}, len(deleteSet))
		for delRel := range deleteSet {
			lowerDeletes[strings.ToLower(delRel)] = struct{}{}
		}
		for relPath, inInfo := range confirmedInfos {
			_, collides := lowerDeletes[strings.ToLower(relPath)]
			if !collides && inInfo != nil {
				for _, delInfo := range deleteInfos {
					if os.SameFile(inInfo, delInfo) {
						collides = true
						break
					}
				}
			}
			if collides {
				delete(confirmedUnchanged, relPath)
				unchangedCount--
				uploadList = append(uploadList, relPath)
				uploadSet[relPath] = struct{}{}
			}
		}
	}

	deleteList := make([]string, 0, len(deleteSet))
	for relPath := range deleteSet {
		deleteList = append(deleteList, relPath)
	}

	sort.Strings(uploadList)
	sort.Strings(deleteList)

	planID, err := generatePlanID()
	if err != nil {
		return protocol.SyncPlanResponse{}, err
	}

	now := s.now()
	plan := &syncPlan{
		id:                 planID,
		workspaceID:        workspaceID,
		expiresAt:          now.Add(s.planTTL),
		deleteStale:        deleteStale,
		rules:              matcher.ExportRules(),
		uploadSet:          uploadSet,
		deletePaths:        deleteList,
		incomingEntries:    incomingEntries,
		confirmedUnchanged: confirmedUnchanged,
		unchangedCount:     unchangedCount,
	}
	s.registerPlan(plan, now)

	return protocol.SyncPlanResponse{
		PlanID:         planID,
		Upload:         uploadList,
		Delete:         deleteList,
		UnchangedCount: unchangedCount,
	}, nil
}

// Apply consumes planID, validates the entire tar.gz stream in an isolated staging directory
// before touching workspace files, atomically installs approved uploads, removes approved
// deletes (plus empty non-ignored parent dirs), and persists the updated tracked_files index.
func (s *Store) Apply(workspaceID, planID string, tarGzReader io.Reader) (protocol.SyncApplyResult, error) {
	start := s.now()
	if err := security.ValidateWorkspaceID(workspaceID); err != nil {
		return protocol.SyncApplyResult{}, err
	}
	if strings.TrimSpace(planID) == "" {
		return protocol.SyncApplyResult{}, fmt.Errorf("plan_id is required")
	}
	if tarGzReader == nil {
		return protocol.SyncApplyResult{}, fmt.Errorf("tar.gz body is required")
	}

	wsMu := s.workspaceMutex(workspaceID)
	wsMu.Lock()
	defer wsMu.Unlock()

	plan, err := s.consumePlan(workspaceID, planID, start)
	if err != nil {
		return protocol.SyncApplyResult{}, err
	}

	wsDir, err := resolveWorkspaceRootDir(s.workspaceRoot, workspaceID)
	if err != nil {
		return protocol.SyncApplyResult{}, fmt.Errorf("resolve workspace dir: %w", err)
	}

	stageDir, err := os.MkdirTemp("", "mac-agent-sync-*")
	if err != nil {
		return protocol.SyncApplyResult{}, fmt.Errorf("create staging dir: %w", err)
	}
	defer os.RemoveAll(stageDir)

	staged, err := stageTarArchive(tarGzReader, stageDir, wsDir, plan)
	if err != nil {
		return protocol.SyncApplyResult{}, err
	}

	if err := os.MkdirAll(wsDir, 0o755); err != nil {
		return protocol.SyncApplyResult{}, fmt.Errorf("create workspace dir %q: %w", wsDir, err)
	}
	canonWsDir, err := filepath.EvalSymlinks(wsDir)
	if err != nil {
		return protocol.SyncApplyResult{}, fmt.Errorf("canonicalize workspace dir %q: %w", wsDir, err)
	}

	matcher := ignore.NewMatcherFromRules(plan.rules)
	deletedCount, remainingDeletes, err := deletePreCommitPaths(wsDir, canonWsDir, plan.deletePaths, staged, matcher)
	if err != nil {
		return protocol.SyncApplyResult{}, err
	}

	for _, sf := range staged {
		if err := commitStagedFile(wsDir, sf); err != nil {
			return protocol.SyncApplyResult{}, err
		}
	}

	for _, delRel := range remainingDeletes {
		removed, err := deleteApprovedFile(wsDir, canonWsDir, delRel, matcher)
		if err != nil {
			return protocol.SyncApplyResult{}, err
		}
		if removed {
			deletedCount++
		}
	}

	if err := s.updateStateAfterApply(workspaceID, wsDir, plan, staged); err != nil {
		return protocol.SyncApplyResult{}, err
	}

	return protocol.SyncApplyResult{
		WorkspaceID: workspaceID,
		Uploaded:    len(staged),
		Deleted:     deletedCount,
		Unchanged:   plan.unchangedCount,
		DurationMs:  s.now().Sub(start).Milliseconds(),
	}, nil
}

func (s *Store) compareWithDisk(targetPath string, incoming protocol.FileEntry, tracked TrackedEntry) (bool, TrackedEntry, fs.FileInfo, error) {
	info, err := os.Lstat(targetPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || isNotDirErr(err) {
			return false, TrackedEntry{}, nil, nil
		}
		return false, TrackedEntry{}, nil, fmt.Errorf("lstat %q: %w", targetPath, err)
	}
	if info.Mode()&fs.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false, TrackedEntry{}, nil, nil
	}
	if info.Size() != incoming.Size {
		return false, TrackedEntry{}, nil, nil
	}

	hasTracked := tracked.SHA256 != ""
	if hasTracked && tracked.Executable != incoming.Executable {
		return false, TrackedEntry{}, nil, nil
	}
	if runtime.GOOS != "windows" {
		diskExec := (info.Mode().Perm() & 0o111) != 0
		if diskExec != incoming.Executable {
			return false, TrackedEntry{}, nil, nil
		}
	}

	modNs := info.ModTime().UnixNano()
	diskSHA256 := ""
	if hasTracked && tracked.Size == info.Size() && tracked.ModTimeNs == modNs {
		diskSHA256 = tracked.SHA256
	} else {
		var err error
		diskSHA256, err = hashFileSHA256(targetPath)
		if err != nil {
			return false, TrackedEntry{}, nil, err
		}
	}

	if diskSHA256 != incoming.SHA256 {
		return false, TrackedEntry{}, nil, nil
	}

	return true, TrackedEntry{
		Size:       info.Size(),
		ModTimeNs:  modNs,
		SHA256:     diskSHA256,
		Executable: incoming.Executable,
	}, info, nil
}

func collectUntrackedDeletes(
	wsDir string,
	matcher *ignore.Matcher,
	incomingEntries map[string]protocol.FileEntry,
	deleteSet map[string]struct{},
	deleteInfos *[]fs.FileInfo,
) error {
	info, err := os.Stat(wsDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat workspace dir %q: %w", wsDir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("workspace path %q is not a directory", wsDir)
	}

	return filepath.WalkDir(wsDir, func(fullPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(wsDir, fullPath)
		if err != nil {
			return err
		}
		relPOSIX := filepath.ToSlash(rel)
		if relPOSIX == "." {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			if matcher.ShouldIgnore(relPOSIX, true) && !matcher.HasForceIncludeUnder(relPOSIX) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if matcher.ShouldIgnore(relPOSIX, false) {
			return nil
		}
		if _, keep := incomingEntries[relPOSIX]; !keep {
			deleteSet[relPOSIX] = struct{}{}
			if deleteInfos != nil {
				if fi, ierr := d.Info(); ierr == nil {
					*deleteInfos = append(*deleteInfos, fi)
				}
			}
		}
		return nil
	})
}

func stageTarArchive(tarGzReader io.Reader, stageDir, wsDir string, plan *syncPlan) ([]stagedFile, error) {
	gr, err := gzip.NewReader(tarGzReader)
	if err != nil {
		return nil, fmt.Errorf("open gzip reader: %w", err)
	}
	defer gr.Close()

	tr := tar.NewReader(gr)
	seen := make(map[string]struct{}, len(plan.uploadSet))
	staged := make([]stagedFile, 0, len(plan.uploadSet))

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read tar entry: %w", err)
		}

		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			return nil, fmt.Errorf("tar entry %q has forbidden non-regular type %d", hdr.Name, hdr.Typeflag)
		}
		if err := validateCleanRelPOSIX(hdr.Name); err != nil {
			return nil, fmt.Errorf("invalid tar entry path %q: %w", hdr.Name, err)
		}
		if _, approved := plan.uploadSet[hdr.Name]; !approved {
			return nil, fmt.Errorf("tar entry %q is not approved in sync plan", hdr.Name)
		}
		if _, dup := seen[hdr.Name]; dup {
			return nil, fmt.Errorf("duplicate tar entry %q", hdr.Name)
		}
		seen[hdr.Name] = struct{}{}

		if hdr.Size < 0 {
			return nil, fmt.Errorf("negative tar entry size for %q", hdr.Name)
		}

		targetPath, err := resolveWorkspaceTarget(wsDir, hdr.Name, true, plan.deletePaths)
		if err != nil {
			return nil, fmt.Errorf("tar entry %q failed containment check: %w", hdr.Name, err)
		}
		if linfo, lerr := os.Lstat(targetPath); lerr == nil {
			if linfo.Mode()&fs.ModeSymlink != 0 {
				return nil, fmt.Errorf("refusing to overwrite symlink at %q", hdr.Name)
			}
			if linfo.IsDir() {
				return nil, fmt.Errorf("refusing to overwrite directory at %q", hdr.Name)
			}
		} else if !errors.Is(lerr, fs.ErrNotExist) && !isNotDirErr(lerr) {
			return nil, fmt.Errorf("lstat target %q: %w", hdr.Name, lerr)
		}

		stagePath, shaSum, written, err := writeStagedEntry(stageDir, tr, hdr.Size, hdr.Name)
		if err != nil {
			return nil, err
		}

		exec := false
		if entry, ok := plan.incomingEntries[hdr.Name]; ok {
			exec = entry.Executable
		}
		staged = append(staged, stagedFile{
			relPath:    hdr.Name,
			targetPath: targetPath,
			stagePath:  stagePath,
			size:       written,
			sha256:     shaSum,
			executable: exec,
		})
	}

	if err := gr.Close(); err != nil {
		return nil, fmt.Errorf("verify gzip stream: %w", err)
	}
	if len(staged) != len(plan.uploadSet) {
		return nil, fmt.Errorf("incomplete tar archive: received %d of %d approved files", len(staged), len(plan.uploadSet))
	}
	return staged, nil
}

func writeStagedEntry(stageDir string, r io.Reader, expectedSize int64, relName string) (stagePath, shaSum string, written int64, err error) {
	tmp, err := os.CreateTemp(stageDir, "entry-*")
	if err != nil {
		return "", "", 0, fmt.Errorf("create staged file for %q: %w", relName, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	h := sha256.New()
	mw := io.MultiWriter(tmp, h)
	written, err = io.CopyN(mw, r, expectedSize)
	if err != nil {
		return "", "", 0, fmt.Errorf("stage tar entry %q: %w", relName, err)
	}
	if written != expectedSize {
		return "", "", 0, fmt.Errorf("short read for %q: got %d, want %d", relName, written, expectedSize)
	}
	if err := tmp.Close(); err != nil {
		return "", "", 0, fmt.Errorf("close staged file %q: %w", relName, err)
	}
	cleanup = false
	return tmpPath, hex.EncodeToString(h.Sum(nil)), written, nil
}

func commitStagedFile(wsDir string, sf stagedFile) error {
	targetPath, err := resolveWorkspaceTarget(wsDir, sf.relPath, false, nil)
	if err != nil {
		return fmt.Errorf("re-verify target %q: %w", sf.relPath, err)
	}
	parentDir := filepath.Dir(targetPath)
	if err := os.MkdirAll(parentDir, 0o755); err != nil {
		return fmt.Errorf("create parent dir %q: %w", parentDir, err)
	}

	src, err := os.Open(sf.stagePath)
	if err != nil {
		return fmt.Errorf("open staged %q: %w", sf.relPath, err)
	}
	defer src.Close()

	tmp, err := os.CreateTemp(parentDir, ".macagent-tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file in %q: %w", parentDir, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := io.Copy(tmp, src); err != nil {
		return fmt.Errorf("copy staged %q: %w", sf.relPath, err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync temp file for %q: %w", sf.relPath, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file for %q: %w", sf.relPath, err)
	}

	mode := fs.FileMode(0o644)
	if sf.executable {
		mode = 0o755
	}
	if err := os.Chmod(tmpPath, mode); err != nil {
		return fmt.Errorf("chmod temp file for %q: %w", sf.relPath, err)
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return fmt.Errorf("rename temp file to %q: %w", targetPath, err)
	}
	cleanup = false
	return nil
}

// deletePreCommitPaths removes approved delete targets prior to commitStagedFile when they
// either shadow an incoming path prefix (e.g. replacing a file "foo" with "foo/bar.txt") or
// case-collide with a staged upload (e.g. "Foo.swift" -> "foo.swift" on NTFS/APFS) so the
// old-cased directory entry is removed before the new file is created.
func deletePreCommitPaths(
	wsDir, canonWsDir string,
	deletePaths []string,
	staged []stagedFile,
	matcher *ignore.Matcher,
) (deleted int, remaining []string, err error) {
	stagedLower := make(map[string]struct{}, len(staged))
	stagedInfos := make([]fs.FileInfo, 0, len(staged))
	for _, sf := range staged {
		stagedLower[strings.ToLower(sf.relPath)] = struct{}{}
		if fi, lerr := os.Lstat(sf.targetPath); lerr == nil {
			stagedInfos = append(stagedInfos, fi)
		}
	}

	remaining = make([]string, 0, len(deletePaths))
	for _, delRel := range deletePaths {
		preCommit := false
		prefix := delRel + "/"
		lowerPrefix := strings.ToLower(delRel) + "/"
		for _, sf := range staged {
			if strings.HasPrefix(sf.relPath, prefix) || strings.HasPrefix(strings.ToLower(sf.relPath), lowerPrefix) {
				preCommit = true
				break
			}
		}
		if !preCommit {
			if _, matchLower := stagedLower[strings.ToLower(delRel)]; matchLower {
				preCommit = true
			} else if len(stagedInfos) > 0 {
				if delTarget, rerr := resolveWorkspaceTarget(wsDir, delRel, false, nil); rerr == nil {
					if delInfo, lerr := os.Lstat(delTarget); lerr == nil {
						for _, sfInfo := range stagedInfos {
							if os.SameFile(delInfo, sfInfo) {
								preCommit = true
								break
							}
						}
					}
				}
			}
		}
		if !preCommit {
			remaining = append(remaining, delRel)
			continue
		}
		removed, derr := deleteApprovedFile(wsDir, canonWsDir, delRel, matcher)
		if derr != nil {
			return deleted, nil, derr
		}
		if removed {
			deleted++
		}
	}
	return deleted, remaining, nil
}

func deleteApprovedFile(wsDir, canonWsDir, delRel string, matcher *ignore.Matcher) (bool, error) {
	if err := validateCleanRelPOSIX(delRel); err != nil {
		return false, fmt.Errorf("invalid delete path %q: %w", delRel, err)
	}
	if matcher.ShouldIgnore(delRel, false) {
		return false, nil
	}
	targetPath, err := resolveWorkspaceTarget(wsDir, delRel, false, nil)
	if err != nil {
		return false, fmt.Errorf("delete path %q failed containment: %w", delRel, err)
	}
	linfo, err := os.Lstat(targetPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("lstat delete target %q: %w", delRel, err)
	}
	if linfo.IsDir() || linfo.Mode()&fs.ModeSymlink != 0 {
		return false, nil
	}
	if err := os.Remove(targetPath); err != nil {
		return false, fmt.Errorf("remove %q: %w", delRel, err)
	}
	pruneEmptyParents(filepath.Dir(targetPath), canonWsDir, matcher)
	return true, nil
}

func pruneEmptyParents(dir, canonWsDir string, matcher *ignore.Matcher) {
	cur := filepath.Clean(dir)
	root := filepath.Clean(canonWsDir)

	for cur != root {
		rel, err := filepath.Rel(root, cur)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return
		}
		relPOSIX := filepath.ToSlash(rel)
		if matcher.ShouldIgnore(relPOSIX, true) {
			return
		}
		entries, err := os.ReadDir(cur)
		if err != nil || len(entries) != 0 {
			return
		}
		if err := os.Remove(cur); err != nil {
			return
		}
		cur = filepath.Dir(cur)
	}
}

func (s *Store) updateStateAfterApply(workspaceID, wsDir string, plan *syncPlan, staged []stagedFile) error {
	state, err := s.loadState(workspaceID)
	if err != nil {
		return err
	}
	if state.TrackedFiles == nil {
		state.TrackedFiles = make(map[string]TrackedEntry)
	}

	for _, delRel := range plan.deletePaths {
		delete(state.TrackedFiles, delRel)
	}
	if plan.deleteStale {
		for relPath := range state.TrackedFiles {
			if _, inManifest := plan.incomingEntries[relPath]; inManifest {
				continue
			}
			targetPath, err := resolveWorkspaceTarget(wsDir, relPath, false, nil)
			if err != nil {
				continue
			}
			if _, err := os.Lstat(targetPath); errors.Is(err, fs.ErrNotExist) {
				delete(state.TrackedFiles, relPath)
			}
		}
	}

	for relPath, entry := range plan.confirmedUnchanged {
		state.TrackedFiles[relPath] = entry
	}
	for _, sf := range staged {
		info, err := os.Lstat(sf.targetPath)
		if err != nil {
			return fmt.Errorf("stat committed file %q: %w", sf.relPath, err)
		}
		state.TrackedFiles[sf.relPath] = TrackedEntry{
			Size:       sf.size,
			ModTimeNs:  info.ModTime().UnixNano(),
			SHA256:     sf.sha256,
			Executable: sf.executable,
		}
	}

	state.WorkspaceID = workspaceID
	state.UpdatedAt = s.now().UTC()
	return s.saveState(workspaceID, state)
}

func (s *Store) statePath(workspaceID string) string {
	return filepath.Join(s.stateDir, "workspaces", workspaceID+".json")
}

func (s *Store) loadState(workspaceID string) (WorkspaceState, error) {
	p := s.statePath(workspaceID)
	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return WorkspaceState{
				WorkspaceID:  workspaceID,
				TrackedFiles: make(map[string]TrackedEntry),
			}, nil
		}
		return WorkspaceState{}, fmt.Errorf("read workspace state %q: %w", p, err)
	}

	var state WorkspaceState
	if err := json.Unmarshal(raw, &state); err != nil {
		return WorkspaceState{}, fmt.Errorf("parse workspace state %q: %w", p, err)
	}
	if state.TrackedFiles == nil {
		state.TrackedFiles = make(map[string]TrackedEntry)
	}
	return state, nil
}

func (s *Store) saveState(workspaceID string, state WorkspaceState) error {
	raw, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal workspace state: %w", err)
	}
	raw = append(raw, '\n')
	return security.WriteFile0600(s.statePath(workspaceID), raw)
}

func (s *Store) workspaceMutex(workspaceID string) *sync.Mutex {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.wsLock[workspaceID]
	if !ok {
		m = &sync.Mutex{}
		s.wsLock[workspaceID] = m
	}
	return m
}

func (s *Store) registerPlan(plan *syncPlan, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, existing := range s.plans {
		if now.After(existing.expiresAt) {
			delete(s.plans, id)
		}
	}
	s.plans[plan.id] = plan
}

func (s *Store) consumePlan(workspaceID, planID string, now time.Time) (*syncPlan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	plan, ok := s.plans[planID]
	if !ok {
		return nil, fmt.Errorf("unknown or already used plan_id %q", planID)
	}
	if plan.workspaceID != workspaceID {
		return nil, fmt.Errorf("plan_id %q does not belong to workspace %q", planID, workspaceID)
	}
	delete(s.plans, planID)
	if now.After(plan.expiresAt) {
		return nil, fmt.Errorf("plan_id %q expired", planID)
	}
	return plan, nil
}

func generatePlanID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate plan_id: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

func hashFileSHA256(filePath string) (string, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return "", fmt.Errorf("open %q for hashing: %w", filePath, err)
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("hash %q: %w", filePath, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func isNotDirErr(err error) bool {
	return errors.Is(err, syscall.ENOTDIR)
}

func resolveWorkspaceRootDir(workspaceRoot, workspaceID string) (string, error) {
	canonRoot, err := security.ResolveContainedPath(workspaceRoot, ".")
	if err != nil {
		return "", err
	}
	lexicalWS := filepath.Join(canonRoot, workspaceID)
	if linfo, lerr := os.Lstat(lexicalWS); lerr == nil && linfo.Mode()&fs.ModeSymlink != 0 {
		return "", fmt.Errorf("workspace dir %q cannot be a symlink", workspaceID)
	} else if lerr != nil && !errors.Is(lerr, fs.ErrNotExist) {
		return "", lerr
	}
	return security.ResolveContainedPath(workspaceRoot, workspaceID)
}

// resolveWorkspaceTarget delegates to security.ResolveContainedPath (to reject any
// root-escaping symlinks) and additionally inspects every un-dereferenced path component
// from wsDir down to the leaf so internal workspace symlinks cannot be read, written,
// or deleted through. On POSIX where lstat returns ENOTDIR for an existing regular-file
// ancestor, it also enforces file->dir replacement rules atomically.
func resolveWorkspaceTarget(wsDir, relPOSIX string, requireDeleteForFileAncestor bool, deletePaths []string) (string, error) {
	if linfo, lerr := os.Lstat(wsDir); lerr == nil && linfo.Mode()&fs.ModeSymlink != 0 {
		return "", fmt.Errorf("workspace dir cannot be a symlink")
	} else if lerr != nil && !errors.Is(lerr, fs.ErrNotExist) {
		return "", lerr
	}

	resolved, resolvedErr := security.ResolveContainedPath(wsDir, relPOSIX)
	if resolvedErr != nil && !isNotDirErr(resolvedErr) {
		return "", resolvedErr
	}

	segs := strings.Split(relPOSIX, "/")
	for i := 1; i <= len(segs); i++ {
		prefix := strings.Join(segs[:i], "/")
		lexicalPrefix := filepath.Join(wsDir, filepath.FromSlash(prefix))
		info, lerr := os.Lstat(lexicalPrefix)
		if lerr != nil {
			if errors.Is(lerr, fs.ErrNotExist) || isNotDirErr(lerr) {
				break
			}
			return "", lerr
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			if i < len(segs) {
				return "", fmt.Errorf("symlink ancestor %q not allowed", prefix)
			}
			return "", fmt.Errorf("symlink target %q not allowed", prefix)
		}
		if i < len(segs) {
			if info.IsDir() {
				continue
			}
			if !info.Mode().IsRegular() {
				return "", fmt.Errorf("non-regular ancestor %q blocks %q", prefix, relPOSIX)
			}
			if requireDeleteForFileAncestor && !isDeletePathMatch(wsDir, deletePaths, prefix, info) {
				return "", fmt.Errorf("existing file %q blocks directory path %q", prefix, relPOSIX)
			}
			prefixTarget, perr := security.ResolveContainedPath(wsDir, prefix)
			if perr != nil {
				return "", perr
			}
			rest := filepath.FromSlash(strings.Join(segs[i:], "/"))
			return filepath.Join(prefixTarget, rest), nil
		}
	}

	if resolvedErr != nil {
		return "", resolvedErr
	}
	return resolved, nil
}

func isDeletePathMatch(wsDir string, deletePaths []string, prefix string, prefixInfo fs.FileInfo) bool {
	for _, it := range deletePaths {
		if it == prefix {
			return true
		}
	}
	if prefixInfo == nil {
		return false
	}
	for _, it := range deletePaths {
		if strings.EqualFold(it, prefix) {
			if itInfo, err := os.Lstat(filepath.Join(wsDir, filepath.FromSlash(it))); err == nil && os.SameFile(prefixInfo, itInfo) {
				return true
			}
		}
	}
	return false
}
