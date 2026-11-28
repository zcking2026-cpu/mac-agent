package syncer

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mac-agent/mac-agent/internal/ignore"
	"github.com/mac-agent/mac-agent/internal/protocol"
)

func writeWorkspaceFile(t *testing.T, root, relSlash string, content []byte) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(relSlash))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", full, err)
	}
	if err := os.WriteFile(full, content, 0o644); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
}

func readWorkspaceFile(t *testing.T, root, relSlash string) string {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(relSlash))
	data, err := os.ReadFile(full)
	if err != nil {
		t.Fatalf("read %s: %v", full, err)
	}
	return string(data)
}

func assertNotExists(t *testing.T, p string) {
	t.Helper()
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Fatalf("expected %s to not exist, got err=%v", p, err)
	}
}

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type rawTarItem struct {
	name     string
	typeflag byte
	mode     int64
	body     []byte
	linkname string
}

func buildRawTarGzip(t *testing.T, items []rawTarItem) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, it := range items {
		hdr := &tar.Header{
			Name:     it.name,
			Typeflag: it.typeflag,
			Mode:     it.mode,
			Size:     int64(len(it.body)),
			Linkname: it.linkname,
			ModTime:  time.Unix(1700000000, 0).UTC(),
		}
		if it.typeflag == tar.TypeSymlink || it.typeflag == tar.TypeLink || it.typeflag == tar.TypeDir {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("WriteHeader(%q): %v", it.name, err)
		}
		if len(it.body) > 0 && (it.typeflag == tar.TypeReg || it.typeflag == tar.TypeRegA) {
			if _, err := tw.Write(it.body); err != nil {
				t.Fatalf("Write(%q): %v", it.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar Close: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip Close: %v", err)
	}
	return &buf
}

func readTrackedFileKeys(t *testing.T, stateDir, wsID string) map[string]TrackedEntry {
	t.Helper()
	p := filepath.Join(stateDir, "workspaces", wsID+".json")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read state %s: %v", p, err)
	}
	var doc struct {
		TrackedFiles map[string]TrackedEntry `json:"tracked_files"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal state %s: %v", p, err)
	}
	return doc.TrackedFiles
}

func TestScanWorkspaceNormalizesPathsAndDetectsExecutablesCRLF(t *testing.T) {
	ws := t.TempDir()

	runSH := []byte("#!/bin/bash\r\necho hello\r\n")
	tool := []byte("#!/usr/bin/env python3\nprint('ok')\n")
	helperSH := []byte("echo helper\n")
	customBin := []byte("exec me\n")
	pyCLI := []byte("print(1)\n")
	mainSwift := []byte("print(\"hello\")\n")
	keepTxt := []byte("force kept\n")

	writeWorkspaceFile(t, ws, ".macagentignore", []byte("!build/keep.txt\n"))
	writeWorkspaceFile(t, ws, "scripts/run.sh", runSH)
	writeWorkspaceFile(t, ws, "tool", tool)
	writeWorkspaceFile(t, ws, "scripts/helper.sh", helperSH)
	writeWorkspaceFile(t, ws, "bin/custom.tool", customBin)
	writeWorkspaceFile(t, ws, "cli/app.py", pyCLI)
	writeWorkspaceFile(t, ws, "src/main.swift", mainSwift)
	writeWorkspaceFile(t, ws, "DerivedData/Build/cache.bin", []byte("ignored"))
	writeWorkspaceFile(t, ws, "build/ignored.txt", []byte("ignored build output"))
	writeWorkspaceFile(t, ws, "build/keep.txt", keepTxt)

	matcher, err := ignore.LoadMatcher(ws, ignore.Options{})
	if err != nil {
		t.Fatalf("LoadMatcher: %v", err)
	}

	entries, err := ScanWorkspace(ws, matcher, []string{"bin/*", "*.py"})
	if err != nil {
		t.Fatalf("ScanWorkspace: %v", err)
	}

	got := make(map[string]protocol.FileEntry, len(entries))
	for _, e := range entries {
		got[e.Path] = e
	}

	want := map[string]protocol.FileEntry{
		".macagentignore": {
			Path:       ".macagentignore",
			Size:       int64(len("!build/keep.txt\n")),
			SHA256:     sha256HexBytes([]byte("!build/keep.txt\n")),
			Executable: false,
		},
		"bin/custom.tool": {
			Path:       "bin/custom.tool",
			Size:       int64(len(customBin)),
			SHA256:     sha256HexBytes(customBin),
			Executable: true,
		},
		"build/keep.txt": {
			Path:       "build/keep.txt",
			Size:       int64(len(keepTxt)),
			SHA256:     sha256HexBytes(keepTxt),
			Executable: false,
		},
		"cli/app.py": {
			Path:       "cli/app.py",
			Size:       int64(len(pyCLI)),
			SHA256:     sha256HexBytes(pyCLI),
			Executable: true,
		},
		"scripts/helper.sh": {
			Path:       "scripts/helper.sh",
			Size:       int64(len(helperSH)),
			SHA256:     sha256HexBytes(helperSH),
			Executable: true,
		},
		"scripts/run.sh": {
			Path:       "scripts/run.sh",
			Size:       int64(len(runSH)),
			SHA256:     sha256HexBytes(runSH),
			Executable: true,
		},
		"src/main.swift": {
			Path:       "src/main.swift",
			Size:       int64(len(mainSwift)),
			SHA256:     sha256HexBytes(mainSwift),
			Executable: false,
		},
		"tool": {
			Path:       "tool",
			Size:       int64(len(tool)),
			SHA256:     sha256HexBytes(tool),
			Executable: true,
		},
	}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ScanWorkspace entries mismatch:\ngot:  %+v\nwant: %+v", got, want)
	}
}

func TestTwoPhaseSyncIncrementalAndOriginTrackedDeletion(t *testing.T) {
	winRoot := t.TempDir()
	macWorkspaceRoot := t.TempDir()
	stateDir := t.TempDir()
	wsID := "my-app-1234abcd"
	macWS := filepath.Join(macWorkspaceRoot, wsID)

	writeWorkspaceFile(t, winRoot, "a.txt", []byte("alpha"))
	writeWorkspaceFile(t, winRoot, "b.txt", []byte("beta-v1"))
	writeWorkspaceFile(t, winRoot, "scripts/build.sh", []byte("#!/bin/bash\r\necho build\r\n"))

	matcher, err := ignore.LoadMatcher(winRoot, ignore.Options{})
	if err != nil {
		t.Fatalf("LoadMatcher: %v", err)
	}
	rules := matcher.ExportRules()

	store := NewStore(macWorkspaceRoot, stateDir)

	runSync := func(deleteStale *bool, deleteUntracked bool) (protocol.SyncPlanResponse, protocol.SyncApplyResult) {
		t.Helper()
		entries, err := ScanWorkspace(winRoot, matcher, nil)
		if err != nil {
			t.Fatalf("ScanWorkspace: %v", err)
		}
		entryMap := make(map[string]protocol.FileEntry, len(entries))
		for _, e := range entries {
			entryMap[e.Path] = e
		}
		plan, err := store.Plan(wsID, protocol.SyncPlanRequest{
			Files:           entries,
			Rules:           rules,
			DeleteStale:     deleteStale,
			DeleteUntracked: deleteUntracked,
		})
		if err != nil {
			t.Fatalf("Plan: %v", err)
		}
		var tarBuf bytes.Buffer
		if err := BuildTarGzip(winRoot, plan.Upload, entryMap, &tarBuf); err != nil {
			t.Fatalf("BuildTarGzip: %v", err)
		}
		res, err := store.Apply(wsID, plan.PlanID, &tarBuf)
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		return plan, res
	}

	// 1. Initial sync uploads a.txt, b.txt, scripts/build.sh.
	plan1, res1 := runSync(nil, false)
	if len(plan1.Upload) != 3 || len(plan1.Delete) != 0 || plan1.UnchangedCount != 0 {
		t.Fatalf("unexpected plan1: %+v", plan1)
	}
	if res1.Uploaded != 3 || res1.Deleted != 0 || res1.Unchanged != 0 {
		t.Fatalf("unexpected res1: %+v", res1)
	}
	if got := readWorkspaceFile(t, macWS, "a.txt"); got != "alpha" {
		t.Fatalf("mac a.txt = %q, want %q", got, "alpha")
	}
	if got := readWorkspaceFile(t, macWS, "b.txt"); got != "beta-v1" {
		t.Fatalf("mac b.txt = %q, want %q", got, "beta-v1")
	}
	if got := readWorkspaceFile(t, macWS, "scripts/build.sh"); got != "#!/bin/bash\r\necho build\r\n" {
		t.Fatalf("mac scripts/build.sh = %q", got)
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(filepath.Join(macWS, "scripts", "build.sh"))
		if err != nil {
			t.Fatalf("stat build.sh: %v", err)
		}
		if st.Mode().Perm()&0o111 == 0 {
			t.Fatalf("expected build.sh executable on POSIX, got mode %v", st.Mode().Perm())
		}
	}
	tracked1 := readTrackedFileKeys(t, stateDir, wsID)
	if len(tracked1) != 3 || !tracked1["scripts/build.sh"].Executable {
		t.Fatalf("unexpected tracked1: %+v", tracked1)
	}

	// 2. Simulate Mac generating Podfile.lock, App.xcworkspace, DerivedData, and target.
	writeWorkspaceFile(t, macWS, "Podfile.lock", []byte("PODS:\n"))
	writeWorkspaceFile(t, macWS, "App.xcworkspace/contents.xcworkspacedata", []byte("<Workspace/>"))
	writeWorkspaceFile(t, macWS, "DerivedData/Build/app", []byte("derived"))
	writeWorkspaceFile(t, macWS, "target/debug/bin", []byte("rustbin"))

	// 3. On Windows: keep a.txt unchanged, edit b.txt, delete scripts/build.sh.
	writeWorkspaceFile(t, winRoot, "b.txt", []byte("beta-v2"))
	if err := os.Remove(filepath.Join(winRoot, "scripts", "build.sh")); err != nil {
		t.Fatalf("remove build.sh: %v", err)
	}

	// 4. Second sync (delete_stale: true, delete_untracked: false).
	trueVal := true
	plan2, res2 := runSync(&trueVal, false)
	if plan2.UnchangedCount != 1 {
		t.Fatalf("plan2 UnchangedCount = %d, want 1", plan2.UnchangedCount)
	}
	if !reflect.DeepEqual(plan2.Upload, []string{"b.txt"}) {
		t.Fatalf("plan2 Upload = %v, want [b.txt]", plan2.Upload)
	}
	if !reflect.DeepEqual(plan2.Delete, []string{"scripts/build.sh"}) {
		t.Fatalf("plan2 Delete = %v, want [scripts/build.sh]", plan2.Delete)
	}
	if res2.Uploaded != 1 || res2.Deleted != 1 || res2.Unchanged != 1 {
		t.Fatalf("unexpected res2: %+v", res2)
	}
	if got := readWorkspaceFile(t, macWS, "b.txt"); got != "beta-v2" {
		t.Fatalf("mac b.txt after sync 2 = %q, want beta-v2", got)
	}
	assertNotExists(t, filepath.Join(macWS, "scripts", "build.sh"))
	assertNotExists(t, filepath.Join(macWS, "scripts"))
	// Mac-generated and cache files must be preserved!
	if got := readWorkspaceFile(t, macWS, "Podfile.lock"); got != "PODS:\n" {
		t.Fatalf("Podfile.lock was not preserved: %q", got)
	}
	if got := readWorkspaceFile(t, macWS, "App.xcworkspace/contents.xcworkspacedata"); got != "<Workspace/>" {
		t.Fatalf("App.xcworkspace was not preserved: %q", got)
	}
	if got := readWorkspaceFile(t, macWS, "DerivedData/Build/app"); got != "derived" {
		t.Fatalf("DerivedData was not preserved: %q", got)
	}
	if got := readWorkspaceFile(t, macWS, "target/debug/bin"); got != "rustbin" {
		t.Fatalf("target was not preserved: %q", got)
	}
	tracked2 := readTrackedFileKeys(t, stateDir, wsID)
	if len(tracked2) != 2 {
		t.Fatalf("tracked2 len = %d, want 2 (%+v)", len(tracked2), tracked2)
	}

	// 5. Third sync with delete_untracked: true.
	plan3, res3 := runSync(&trueVal, true)
	if plan3.UnchangedCount != 2 || len(plan3.Upload) != 0 {
		t.Fatalf("unexpected plan3: %+v", plan3)
	}
	wantDel3 := []string{"App.xcworkspace/contents.xcworkspacedata", "Podfile.lock"}
	if !reflect.DeepEqual(plan3.Delete, wantDel3) {
		t.Fatalf("plan3 Delete = %v, want %v", plan3.Delete, wantDel3)
	}
	if res3.Uploaded != 0 || res3.Deleted != 2 || res3.Unchanged != 2 {
		t.Fatalf("unexpected res3: %+v", res3)
	}
	assertNotExists(t, filepath.Join(macWS, "Podfile.lock"))
	assertNotExists(t, filepath.Join(macWS, "App.xcworkspace"))
	// Excluded caches must STILL survive delete_untracked: true!
	if got := readWorkspaceFile(t, macWS, "DerivedData/Build/app"); got != "derived" {
		t.Fatalf("DerivedData was deleted during delete_untracked: %q", got)
	}
	if got := readWorkspaceFile(t, macWS, "target/debug/bin"); got != "rustbin" {
		t.Fatalf("target was deleted during delete_untracked: %q", got)
	}
}

func TestPlanRehashesWhenDiskContentOrExecDiffersFromIndex(t *testing.T) {
	winRoot := t.TempDir()
	macWorkspaceRoot := t.TempDir()
	stateDir := t.TempDir()
	wsID := "rehash-ws-11223344"
	macWS := filepath.Join(macWorkspaceRoot, wsID)

	writeWorkspaceFile(t, winRoot, "same_len.txt", []byte("aaaaa"))
	writeWorkspaceFile(t, winRoot, "run.dat", []byte("payload"))

	store := NewStore(macWorkspaceRoot, stateDir)
	entries, err := ScanWorkspace(winRoot, nil, nil)
	if err != nil {
		t.Fatalf("ScanWorkspace: %v", err)
	}
	entryMap := map[string]protocol.FileEntry{}
	for _, e := range entries {
		entryMap[e.Path] = e
	}

	plan1, err := store.Plan(wsID, protocol.SyncPlanRequest{Files: entries})
	if err != nil {
		t.Fatalf("Plan1: %v", err)
	}
	var tarBuf bytes.Buffer
	if err := BuildTarGzip(winRoot, plan1.Upload, entryMap, &tarBuf); err != nil {
		t.Fatalf("BuildTarGzip: %v", err)
	}
	if _, err := store.Apply(wsID, plan1.PlanID, &tarBuf); err != nil {
		t.Fatalf("Apply1: %v", err)
	}

	// Mutate Mac file with exact same length ("bbbbb") and shifted modtime.
	macFile := filepath.Join(macWS, "same_len.txt")
	if err := os.WriteFile(macFile, []byte("bbbbb"), 0o644); err != nil {
		t.Fatalf("write macFile: %v", err)
	}
	newTime := time.Now().Add(5 * time.Second)
	if err := os.Chtimes(macFile, newTime, newTime); err != nil {
		t.Fatalf("chtimes macFile: %v", err)
	}

	// Also mark run.dat as executable via execGlobs on Windows.
	entries2, err := ScanWorkspace(winRoot, nil, []string{"*.dat"})
	if err != nil {
		t.Fatalf("ScanWorkspace2: %v", err)
	}
	plan2, err := store.Plan(wsID, protocol.SyncPlanRequest{Files: entries2})
	if err != nil {
		t.Fatalf("Plan2: %v", err)
	}
	wantUpload := []string{"run.dat", "same_len.txt"}
	if !reflect.DeepEqual(plan2.Upload, wantUpload) {
		t.Fatalf("plan2.Upload = %v, want %v", plan2.Upload, wantUpload)
	}
}

func TestApplyRejectsInvalidPlanIDAndTarTraversal(t *testing.T) {
	winRoot := t.TempDir()
	macWorkspaceRoot := t.TempDir()
	stateDir := t.TempDir()
	wsID := "sec-ws-deadbeef"
	macWS := filepath.Join(macWorkspaceRoot, wsID)

	writeWorkspaceFile(t, winRoot, "keep.txt", []byte("original"))

	store := NewStore(macWorkspaceRoot, stateDir)
	entries, err := ScanWorkspace(winRoot, nil, nil)
	if err != nil {
		t.Fatalf("ScanWorkspace: %v", err)
	}
	entryMap := map[string]protocol.FileEntry{entries[0].Path: entries[0]}
	planInit, err := store.Plan(wsID, protocol.SyncPlanRequest{Files: entries})
	if err != nil {
		t.Fatalf("PlanInit: %v", err)
	}
	var initTar bytes.Buffer
	if err := BuildTarGzip(winRoot, planInit.Upload, entryMap, &initTar); err != nil {
		t.Fatalf("BuildTarGzip: %v", err)
	}
	if _, err := store.Apply(wsID, planInit.PlanID, &initTar); err != nil {
		t.Fatalf("ApplyInit: %v", err)
	}

	// 1. Reject reused plan_id.
	emptyTar := buildRawTarGzip(t, nil)
	if _, err := store.Apply(wsID, planInit.PlanID, emptyTar); err == nil {
		t.Fatalf("expected error for reused plan_id")
	}

	// 2. Reject unknown plan_id.
	if _, err := store.Apply(wsID, "nonexistent-plan-id", buildRawTarGzip(t, nil)); err == nil {
		t.Fatalf("expected error for unknown plan_id")
	}

	// 3. Reject expired plan_id.
	now := time.Unix(1700000000, 0).UTC()
	store.now = func() time.Time { return now }
	writeWorkspaceFile(t, winRoot, "keep.txt", []byte("v2"))
	entriesExp, err := ScanWorkspace(winRoot, nil, nil)
	if err != nil {
		t.Fatalf("ScanWorkspace exp: %v", err)
	}
	planExp, err := store.Plan(wsID, protocol.SyncPlanRequest{Files: entriesExp})
	if err != nil {
		t.Fatalf("PlanExp: %v", err)
	}
	now = now.Add(11 * time.Minute)
	if _, err := store.Apply(wsID, planExp.PlanID, buildRawTarGzip(t, []rawTarItem{
		{name: "keep.txt", typeflag: tar.TypeReg, mode: 0o644, body: []byte("v2")},
	})); err == nil {
		t.Fatalf("expected error for expired plan_id")
	}
	store.now = time.Now

	// 4. Reject mismatched workspaceID.
	planMismatch, err := store.Plan(wsID, protocol.SyncPlanRequest{Files: entriesExp})
	if err != nil {
		t.Fatalf("PlanMismatch: %v", err)
	}
	if _, err := store.Apply("other-ws-00001111", planMismatch.PlanID, buildRawTarGzip(t, []rawTarItem{
		{name: "keep.txt", typeflag: tar.TypeReg, mode: 0o644, body: []byte("v2")},
	})); err == nil {
		t.Fatalf("expected error for mismatched workspaceID")
	}

	// 5. Reject tar containing valid approved keep.txt followed by ../escape.txt AND sneaky.txt atomically.
	writeWorkspaceFile(t, winRoot, "approved.txt", []byte("new-approved"))
	entriesBad, err := ScanWorkspace(winRoot, nil, nil)
	if err != nil {
		t.Fatalf("ScanWorkspace bad: %v", err)
	}
	planBad, err := store.Plan(wsID, protocol.SyncPlanRequest{Files: entriesBad})
	if err != nil {
		t.Fatalf("PlanBad: %v", err)
	}

	badTraversalTar := buildRawTarGzip(t, []rawTarItem{
		{name: "keep.txt", typeflag: tar.TypeReg, mode: 0o644, body: []byte("mutated-before-traversal")},
		{name: "approved.txt", typeflag: tar.TypeReg, mode: 0o644, body: []byte("new-approved")},
		{name: "../escape.txt", typeflag: tar.TypeReg, mode: 0o644, body: []byte("pwned")},
		{name: "sneaky.txt", typeflag: tar.TypeReg, mode: 0o644, body: []byte("unapproved")},
	})
	if _, err := store.Apply(wsID, planBad.PlanID, badTraversalTar); err == nil {
		t.Fatalf("expected error for tar traversal and unapproved path")
	}
	assertNotExists(t, filepath.Join(macWorkspaceRoot, "escape.txt"))
	assertNotExists(t, filepath.Join(macWS, "sneaky.txt"))
	assertNotExists(t, filepath.Join(macWS, "approved.txt"))
	if got := readWorkspaceFile(t, macWS, "keep.txt"); got != "original" {
		t.Fatalf("keep.txt was mutated despite failed Apply: got %q, want %q", got, "original")
	}
	trackedAfterTraversal := readTrackedFileKeys(t, stateDir, wsID)
	if len(trackedAfterTraversal) != 1 || trackedAfterTraversal["keep.txt"].SHA256 != sha256HexBytes([]byte("original")) {
		t.Fatalf("tracked_files mutated after failed Apply: %+v", trackedAfterTraversal)
	}

	// 6. Reject unapproved path sneaky.txt without traversal, also atomically.
	planUnapproved, err := store.Plan(wsID, protocol.SyncPlanRequest{Files: entriesBad})
	if err != nil {
		t.Fatalf("PlanUnapproved: %v", err)
	}
	unapprovedTar := buildRawTarGzip(t, []rawTarItem{
		{name: "approved.txt", typeflag: tar.TypeReg, mode: 0o644, body: []byte("new-approved")},
		{name: "sneaky.txt", typeflag: tar.TypeReg, mode: 0o644, body: []byte("unapproved")},
	})
	if _, err := store.Apply(wsID, planUnapproved.PlanID, unapprovedTar); err == nil {
		t.Fatalf("expected error for unapproved path sneaky.txt")
	}
	assertNotExists(t, filepath.Join(macWS, "sneaky.txt"))
	assertNotExists(t, filepath.Join(macWS, "approved.txt"))
	trackedAfterUnapproved := readTrackedFileKeys(t, stateDir, wsID)
	if len(trackedAfterUnapproved) != 1 {
		t.Fatalf("tracked_files mutated after unapproved path: %+v", trackedAfterUnapproved)
	}

	// 7. Reject non-regular tar entry (symlink) atomically.
	planSymlink, err := store.Plan(wsID, protocol.SyncPlanRequest{Files: entriesBad})
	if err != nil {
		t.Fatalf("PlanSymlink: %v", err)
	}
	symlinkTar := buildRawTarGzip(t, []rawTarItem{
		{name: "approved.txt", typeflag: tar.TypeSymlink, mode: 0o777, linkname: "/etc/passwd"},
	})
	if _, err := store.Apply(wsID, planSymlink.PlanID, symlinkTar); err == nil {
		t.Fatalf("expected error for non-regular symlink tar entry")
	}
	assertNotExists(t, filepath.Join(macWS, "approved.txt"))
	trackedAfterSymlink := readTrackedFileKeys(t, stateDir, wsID)
	if len(trackedAfterSymlink) != 1 {
		t.Fatalf("tracked_files mutated after symlink entry: %+v", trackedAfterSymlink)
	}

	// 8. Reject hardlink, directory entry, backslash path, duplicate entry, and incomplete archive.
	extraCases := []struct {
		name  string
		items []rawTarItem
	}{
		{
			name: "hardlink",
			items: []rawTarItem{
				{name: "approved.txt", typeflag: tar.TypeLink, mode: 0o644, linkname: "keep.txt"},
			},
		},
		{
			name: "directory",
			items: []rawTarItem{
				{name: "approved.txt", typeflag: tar.TypeDir, mode: 0o755},
			},
		},
		{
			name: "backslash_path",
			items: []rawTarItem{
				{name: `sub\approved.txt`, typeflag: tar.TypeReg, mode: 0o644, body: []byte("bad")},
			},
		},
		{
			name: "duplicate_entry",
			items: []rawTarItem{
				{name: "approved.txt", typeflag: tar.TypeReg, mode: 0o644, body: []byte("one")},
				{name: "approved.txt", typeflag: tar.TypeReg, mode: 0o644, body: []byte("two")},
			},
		},
		{
			name:  "incomplete_archive",
			items: nil,
		},
	}
	for _, tc := range extraCases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := store.Plan(wsID, protocol.SyncPlanRequest{Files: entriesBad})
			if err != nil {
				t.Fatalf("Plan(%s): %v", tc.name, err)
			}
			if _, err := store.Apply(wsID, p.PlanID, buildRawTarGzip(t, tc.items)); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			assertNotExists(t, filepath.Join(macWS, "approved.txt"))
			if got := readWorkspaceFile(t, macWS, "keep.txt"); got != "original" {
				t.Fatalf("keep.txt mutated on %s: %q", tc.name, got)
			}
			if tr := readTrackedFileKeys(t, stateDir, wsID); len(tr) != 1 {
				t.Fatalf("tracked_files mutated on %s: %+v", tc.name, tr)
			}
		})
	}
}

func TestDeleteStaleFalsePreservesRemovedOriginFileAndFileToDirTransition(t *testing.T) {
	winRoot := t.TempDir()
	macWorkspaceRoot := t.TempDir()
	stateDir := t.TempDir()
	wsID := "stale-false-aabbccdd"
	macWS := filepath.Join(macWorkspaceRoot, wsID)

	writeWorkspaceFile(t, winRoot, "stay.txt", []byte("stay"))
	writeWorkspaceFile(t, winRoot, "foo", []byte("file-before-dir"))

	store := NewStore(macWorkspaceRoot, stateDir)

	syncOnce := func(deleteStale *bool) protocol.SyncPlanResponse {
		t.Helper()
		entries, err := ScanWorkspace(winRoot, nil, nil)
		if err != nil {
			t.Fatalf("ScanWorkspace: %v", err)
		}
		entryMap := make(map[string]protocol.FileEntry, len(entries))
		for _, e := range entries {
			entryMap[e.Path] = e
		}
		plan, err := store.Plan(wsID, protocol.SyncPlanRequest{
			Files:       entries,
			DeleteStale: deleteStale,
		})
		if err != nil {
			t.Fatalf("Plan: %v", err)
		}
		var buf bytes.Buffer
		if err := BuildTarGzip(winRoot, plan.Upload, entryMap, &buf); err != nil {
			t.Fatalf("BuildTarGzip: %v", err)
		}
		if _, err := store.Apply(wsID, plan.PlanID, &buf); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		return plan
	}

	// Initial sync.
	syncOnce(nil)

	// Remove "stay.txt" on Windows and sync with delete_stale=false: must stay on Mac.
	if err := os.Remove(filepath.Join(winRoot, "stay.txt")); err != nil {
		t.Fatalf("remove stay.txt: %v", err)
	}
	falseVal := false
	planKeep := syncOnce(&falseVal)
	if len(planKeep.Delete) != 0 {
		t.Fatalf("expected no deletes when delete_stale=false, got %v", planKeep.Delete)
	}
	if got := readWorkspaceFile(t, macWS, "stay.txt"); got != "stay" {
		t.Fatalf("stay.txt = %q, want stay", got)
	}

	// Replace file "foo" with directory "foo/bar.txt" and sync with delete_stale=true.
	if err := os.Remove(filepath.Join(winRoot, "foo")); err != nil {
		t.Fatalf("remove foo: %v", err)
	}
	writeWorkspaceFile(t, winRoot, "foo/bar.txt", []byte("nested"))
	trueVal := true
	planReplace := syncOnce(&trueVal)
	wantDel := []string{"foo", "stay.txt"}
	if !reflect.DeepEqual(planReplace.Delete, wantDel) {
		t.Fatalf("planReplace.Delete = %v, want %v", planReplace.Delete, wantDel)
	}
	if got := readWorkspaceFile(t, macWS, "foo/bar.txt"); got != "nested" {
		t.Fatalf("foo/bar.txt = %q, want nested", got)
	}
	assertNotExists(t, filepath.Join(macWS, "stay.txt"))
}

func TestPlanRejectsInvalidWorkspaceIDAndManifestTraversal(t *testing.T) {
	store := NewStore(t.TempDir(), t.TempDir())
	if _, err := store.Plan("../bad", protocol.SyncPlanRequest{}); err == nil {
		t.Fatalf("expected error for invalid workspaceID")
	}
	if _, err := store.Plan("valid-ws-1234", protocol.SyncPlanRequest{
		Files: []protocol.FileEntry{{Path: "../escape.txt", Size: 1, SHA256: "00"}},
	}); err == nil {
		t.Fatalf("expected error for traversal path in manifest")
	}
}

func createSymlinkOrSkip(t *testing.T, target, linkPath string) {
	t.Helper()
	if err := os.Symlink(target, linkPath); err != nil {
		if runtime.GOOS == "windows" && (errors.Is(err, os.ErrPermission) || strings.Contains(strings.ToLower(err.Error()), "privilege")) {
			t.Skipf("skipping internal symlink subtest on Windows without symlink privilege: %v", err)
		}
		t.Fatalf("os.Symlink(%q, %q): %v", target, linkPath, err)
	}
}

func TestRejectsWriteAndDeleteThroughInternalSymlink(t *testing.T) {
	t.Run("write_through_internal_dir_symlink", func(t *testing.T) {
		winRoot := t.TempDir()
		macWorkspaceRoot := t.TempDir()
		stateDir := t.TempDir()
		wsID := "int-sym-write-1111"
		macWS := filepath.Join(macWorkspaceRoot, wsID)

		writeWorkspaceFile(t, macWS, "other_dir/keep.txt", []byte("safe"))
		createSymlinkOrSkip(t, filepath.Join(macWS, "other_dir"), filepath.Join(macWS, "sub"))

		store := NewStore(macWorkspaceRoot, stateDir)
		writeWorkspaceFile(t, winRoot, "sub/injected.txt", []byte("pwned"))
		entries, err := ScanWorkspace(winRoot, nil, nil)
		if err != nil {
			t.Fatalf("ScanWorkspace: %v", err)
		}

		if _, err := store.Plan(wsID, protocol.SyncPlanRequest{Files: entries}); err == nil {
			t.Fatalf("expected Plan to reject write through internal directory symlink")
		}

		// Also verify TOCTOU: symlink appears after Plan but before Apply.
		wsID2 := "int-sym-write-toctou-2222"
		macWS2 := filepath.Join(macWorkspaceRoot, wsID2)
		plan2, err := store.Plan(wsID2, protocol.SyncPlanRequest{Files: entries})
		if err != nil {
			t.Fatalf("Plan2: %v", err)
		}
		entryMap := map[string]protocol.FileEntry{}
		for _, e := range entries {
			entryMap[e.Path] = e
		}
		var tarBuf bytes.Buffer
		if err := BuildTarGzip(winRoot, plan2.Upload, entryMap, &tarBuf); err != nil {
			t.Fatalf("BuildTarGzip: %v", err)
		}

		writeWorkspaceFile(t, macWS2, "other_dir/keep.txt", []byte("safe"))
		createSymlinkOrSkip(t, filepath.Join(macWS2, "other_dir"), filepath.Join(macWS2, "sub"))

		if _, err := store.Apply(wsID2, plan2.PlanID, &tarBuf); err == nil {
			t.Fatalf("expected Apply to reject write through internal directory symlink")
		}
		assertNotExists(t, filepath.Join(macWS2, "other_dir", "injected.txt"))
		assertNotExists(t, filepath.Join(stateDir, "workspaces", wsID2+".json"))
	})

	t.Run("write_through_internal_leaf_symlink", func(t *testing.T) {
		winRoot := t.TempDir()
		macWorkspaceRoot := t.TempDir()
		stateDir := t.TempDir()
		wsID := "int-sym-leaf-3333"
		macWS := filepath.Join(macWorkspaceRoot, wsID)

		writeWorkspaceFile(t, macWS, "other_dir/target.txt", []byte("original"))
		createSymlinkOrSkip(t, filepath.Join(macWS, "other_dir", "target.txt"), filepath.Join(macWS, "link.txt"))

		store := NewStore(macWorkspaceRoot, stateDir)
		writeWorkspaceFile(t, winRoot, "link.txt", []byte("overwritten"))
		entries, err := ScanWorkspace(winRoot, nil, nil)
		if err != nil {
			t.Fatalf("ScanWorkspace: %v", err)
		}

		if _, err := store.Plan(wsID, protocol.SyncPlanRequest{Files: entries}); err == nil {
			t.Fatalf("expected Plan to reject write through internal leaf symlink")
		}

		// Also verify TOCTOU: leaf symlink created between Plan and Apply.
		wsID2 := "int-sym-leaf-toctou-4444"
		macWS2 := filepath.Join(macWorkspaceRoot, wsID2)
		plan2, err := store.Plan(wsID2, protocol.SyncPlanRequest{Files: entries})
		if err != nil {
			t.Fatalf("Plan2: %v", err)
		}
		entryMap := map[string]protocol.FileEntry{}
		for _, e := range entries {
			entryMap[e.Path] = e
		}
		var tarBuf bytes.Buffer
		if err := BuildTarGzip(winRoot, plan2.Upload, entryMap, &tarBuf); err != nil {
			t.Fatalf("BuildTarGzip: %v", err)
		}

		writeWorkspaceFile(t, macWS2, "other_dir/target.txt", []byte("original"))
		createSymlinkOrSkip(t, filepath.Join(macWS2, "other_dir", "target.txt"), filepath.Join(macWS2, "link.txt"))

		if _, err := store.Apply(wsID2, plan2.PlanID, &tarBuf); err == nil {
			t.Fatalf("expected Apply to reject write through internal leaf symlink")
		}
		if got := readWorkspaceFile(t, macWS2, "other_dir/target.txt"); got != "original" {
			t.Fatalf("target.txt mutated through internal symlink: got %q, want %q", got, "original")
		}
		assertNotExists(t, filepath.Join(stateDir, "workspaces", wsID2+".json"))
	})

	t.Run("delete_through_internal_dir_and_leaf_symlink", func(t *testing.T) {
		winRoot := t.TempDir()
		macWorkspaceRoot := t.TempDir()
		stateDir := t.TempDir()
		wsID := "int-sym-del-5555"
		macWS := filepath.Join(macWorkspaceRoot, wsID)

		writeWorkspaceFile(t, winRoot, "keep.txt", []byte("keep"))
		writeWorkspaceFile(t, winRoot, "sub/victim.txt", []byte("v1"))
		writeWorkspaceFile(t, winRoot, "leaf.txt", []byte("v2"))

		store := NewStore(macWorkspaceRoot, stateDir)
		syncFromWin := func() protocol.SyncPlanResponse {
			t.Helper()
			entries, err := ScanWorkspace(winRoot, nil, nil)
			if err != nil {
				t.Fatalf("ScanWorkspace: %v", err)
			}
			entryMap := map[string]protocol.FileEntry{}
			for _, e := range entries {
				entryMap[e.Path] = e
			}
			plan, err := store.Plan(wsID, protocol.SyncPlanRequest{Files: entries})
			if err != nil {
				t.Fatalf("Plan: %v", err)
			}
			var buf bytes.Buffer
			if err := BuildTarGzip(winRoot, plan.Upload, entryMap, &buf); err != nil {
				t.Fatalf("BuildTarGzip: %v", err)
			}
			if _, err := store.Apply(wsID, plan.PlanID, &buf); err != nil {
				t.Fatalf("Apply: %v", err)
			}
			return plan
		}

		// Initial sync tracks keep.txt, sub/victim.txt, and leaf.txt.
		syncFromWin()

		// Simulate Windows deleting sub/victim.txt and leaf.txt, then running Plan BEFORE symlink swap (TOCTOU).
		if err := os.Remove(filepath.Join(winRoot, "sub", "victim.txt")); err != nil {
			t.Fatalf("remove win victim.txt: %v", err)
		}
		if err := os.Remove(filepath.Join(winRoot, "leaf.txt")); err != nil {
			t.Fatalf("remove win leaf.txt: %v", err)
		}

		entries2, err := ScanWorkspace(winRoot, nil, nil)
		if err != nil {
			t.Fatalf("ScanWorkspace2: %v", err)
		}
		planDel, err := store.Plan(wsID, protocol.SyncPlanRequest{Files: entries2})
		if err != nil {
			t.Fatalf("Plan2: %v", err)
		}

		// Replace sub with internal symlink -> other_dir and leaf.txt with internal symlink -> other_dir/leaf_target.txt.
		if err := os.RemoveAll(filepath.Join(macWS, "sub")); err != nil {
			t.Fatalf("remove mac sub: %v", err)
		}
		if err := os.Remove(filepath.Join(macWS, "leaf.txt")); err != nil {
			t.Fatalf("remove mac leaf.txt: %v", err)
		}
		writeWorkspaceFile(t, macWS, "other_dir/victim.txt", []byte("do-not-delete"))
		writeWorkspaceFile(t, macWS, "other_dir/leaf_target.txt", []byte("do-not-delete-leaf"))
		createSymlinkOrSkip(t, filepath.Join(macWS, "other_dir"), filepath.Join(macWS, "sub"))
		createSymlinkOrSkip(t, filepath.Join(macWS, "other_dir", "leaf_target.txt"), filepath.Join(macWS, "leaf.txt"))

		if _, err := store.Apply(wsID, planDel.PlanID, buildRawTarGzip(t, nil)); err == nil {
			t.Fatalf("expected Apply to reject deletion through internal symlinks")
		}
		if got := readWorkspaceFile(t, macWS, "other_dir/victim.txt"); got != "do-not-delete" {
			t.Fatalf("other_dir/victim.txt modified/deleted: %q", got)
		}
		if got := readWorkspaceFile(t, macWS, "other_dir/leaf_target.txt"); got != "do-not-delete-leaf" {
			t.Fatalf("other_dir/leaf_target.txt modified/deleted: %q", got)
		}
		if tr := readTrackedFileKeys(t, stateDir, wsID); len(tr) != 3 {
			t.Fatalf("tracked_files mutated on failed delete Apply: %+v", tr)
		}

		// Also verify Plan itself rejects stale deletion when internal symlink already exists.
		if _, err := store.Plan(wsID, protocol.SyncPlanRequest{Files: entries2}); err == nil {
			t.Fatalf("expected Plan to reject stale deletion through existing internal symlink")
		}
		if got := readWorkspaceFile(t, macWS, "other_dir/victim.txt"); got != "do-not-delete" {
			t.Fatalf("other_dir/victim.txt deleted during Plan: %q", got)
		}
	})
}

func TestCaseOnlyRenamePreservesFileAndUpdatesCasing(t *testing.T) {
	winRoot := t.TempDir()
	macWorkspaceRoot := t.TempDir()
	stateDir := t.TempDir()
	wsID := "case-rename-11223344"
	macWS := filepath.Join(macWorkspaceRoot, wsID)

	store := NewStore(macWorkspaceRoot, stateDir)
	runSync := func() (protocol.SyncPlanResponse, protocol.SyncApplyResult) {
		t.Helper()
		entries, err := ScanWorkspace(winRoot, nil, nil)
		if err != nil {
			t.Fatalf("ScanWorkspace: %v", err)
		}
		entryMap := make(map[string]protocol.FileEntry, len(entries))
		for _, e := range entries {
			entryMap[e.Path] = e
		}
		plan, err := store.Plan(wsID, protocol.SyncPlanRequest{Files: entries})
		if err != nil {
			t.Fatalf("Plan: %v", err)
		}
		var buf bytes.Buffer
		if err := BuildTarGzip(winRoot, plan.Upload, entryMap, &buf); err != nil {
			t.Fatalf("BuildTarGzip: %v", err)
		}
		res, err := store.Apply(wsID, plan.PlanID, &buf)
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		return plan, res
	}

	assertDirContainsExact := func(dir string, wantName string) {
		t.Helper()
		dirEntries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("ReadDir(%q): %v", dir, err)
		}
		names := make([]string, 0, len(dirEntries))
		for _, de := range dirEntries {
			names = append(names, de.Name())
			if de.Name() == wantName {
				return
			}
		}
		t.Fatalf("directory %q missing exact-cased entry %q (entries=%v)", dir, wantName, names)
	}

	// 1. Initial sync of Foo.swift and Views/Cell.swift.
	identicalBody := []byte("struct Foo { func run() {} }\n")
	cellBody := []byte("struct Cell {}\n")
	writeWorkspaceFile(t, winRoot, "Foo.swift", identicalBody)
	writeWorkspaceFile(t, winRoot, "Views/Cell.swift", cellBody)

	plan1, res1 := runSync()
	if res1.Uploaded != 2 || len(plan1.Upload) != 2 {
		t.Fatalf("unexpected initial sync: plan=%+v res=%+v", plan1, res1)
	}
	assertDirContainsExact(macWS, "Foo.swift")
	assertDirContainsExact(macWS, "Views")

	// 2. Case-only rename on Windows with IDENTICAL content: Foo.swift -> foo.swift.
	if err := os.Rename(filepath.Join(winRoot, "Foo.swift"), filepath.Join(winRoot, "foo.swift")); err != nil {
		t.Fatalf("rename Foo.swift -> foo.swift: %v", err)
	}
	plan2, res2 := runSync()
	if !reflect.DeepEqual(plan2.Upload, []string{"foo.swift"}) {
		t.Fatalf("plan2.Upload = %v, want [foo.swift]", plan2.Upload)
	}
	if !reflect.DeepEqual(plan2.Delete, []string{"Foo.swift"}) {
		t.Fatalf("plan2.Delete = %v, want [Foo.swift]", plan2.Delete)
	}
	if plan2.UnchangedCount != 1 || res2.Uploaded != 1 || res2.Deleted != 1 || res2.Unchanged != 1 {
		t.Fatalf("unexpected sync2 counts: plan=%+v res=%+v", plan2, res2)
	}
	if got := readWorkspaceFile(t, macWS, "foo.swift"); got != string(identicalBody) {
		t.Fatalf("foo.swift content = %q, want %q", got, string(identicalBody))
	}
	assertDirContainsExact(macWS, "foo.swift")
	tracked2 := readTrackedFileKeys(t, stateDir, wsID)
	if _, ok := tracked2["foo.swift"]; !ok {
		t.Fatalf("tracked_files missing foo.swift: %+v", tracked2)
	}
	if _, stale := tracked2["Foo.swift"]; stale {
		t.Fatalf("tracked_files still contains stale Foo.swift: %+v", tracked2)
	}

	// 3. Case-only rename WITH modified content: foo.swift -> FOO.swift.
	modifiedBody := []byte("struct FOO { func runV2() {} }\n")
	if err := os.Rename(filepath.Join(winRoot, "foo.swift"), filepath.Join(winRoot, "FOO.swift")); err != nil {
		t.Fatalf("rename foo.swift -> FOO.swift: %v", err)
	}
	writeWorkspaceFile(t, winRoot, "FOO.swift", modifiedBody)
	plan3, res3 := runSync()
	if !reflect.DeepEqual(plan3.Upload, []string{"FOO.swift"}) || !reflect.DeepEqual(plan3.Delete, []string{"foo.swift"}) {
		t.Fatalf("unexpected plan3: %+v", plan3)
	}
	if res3.Uploaded != 1 || res3.Deleted != 1 {
		t.Fatalf("unexpected res3: %+v", res3)
	}
	if got := readWorkspaceFile(t, macWS, "FOO.swift"); got != string(modifiedBody) {
		t.Fatalf("FOO.swift content = %q, want %q", got, string(modifiedBody))
	}
	assertDirContainsExact(macWS, "FOO.swift")
	tracked3 := readTrackedFileKeys(t, stateDir, wsID)
	if _, ok := tracked3["FOO.swift"]; !ok {
		t.Fatalf("tracked_files missing FOO.swift: %+v", tracked3)
	}
	if _, stale := tracked3["foo.swift"]; stale {
		t.Fatalf("tracked_files still contains stale foo.swift: %+v", tracked3)
	}

	// 4. Directory case-only rename with IDENTICAL content: Views/Cell.swift -> views/Cell.swift.
	if err := os.Rename(filepath.Join(winRoot, "Views"), filepath.Join(winRoot, "views")); err != nil {
		t.Fatalf("rename Views -> views: %v", err)
	}
	plan4, res4 := runSync()
	if !reflect.DeepEqual(plan4.Upload, []string{"views/Cell.swift"}) || !reflect.DeepEqual(plan4.Delete, []string{"Views/Cell.swift"}) {
		t.Fatalf("unexpected plan4: %+v", plan4)
	}
	if res4.Uploaded != 1 || res4.Deleted != 1 {
		t.Fatalf("unexpected res4: %+v", res4)
	}
	if got := readWorkspaceFile(t, macWS, "views/Cell.swift"); got != string(cellBody) {
		t.Fatalf("views/Cell.swift content = %q, want %q", got, string(cellBody))
	}
	assertDirContainsExact(macWS, "views")
	assertDirContainsExact(filepath.Join(macWS, "views"), "Cell.swift")
	tracked4 := readTrackedFileKeys(t, stateDir, wsID)
	if _, ok := tracked4["views/Cell.swift"]; !ok {
		t.Fatalf("tracked_files missing views/Cell.swift: %+v", tracked4)
	}
	if _, stale := tracked4["Views/Cell.swift"]; stale {
		t.Fatalf("tracked_files still contains stale Views/Cell.swift: %+v", tracked4)
	}
}
