package security

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func TestDeriveWorkspaceIDDeterministic(t *testing.T) {
	id1 := DeriveWorkspaceID(`D:\Project\My App\`)
	id2 := DeriveWorkspaceID(`d:/Project/My App`)

	if id1 != id2 {
		t.Fatalf("DeriveWorkspaceID mismatch: %q != %q", id1, id2)
	}
	if err := ValidateWorkspaceID(id1); err != nil {
		t.Fatalf("ValidateWorkspaceID(%q) failed: %v", id1, err)
	}
	matched, err := regexp.MatchString(`^my-app-[0-9a-f]{8}$`, id1)
	if err != nil || !matched {
		t.Fatalf("WorkspaceID %q does not match expected <sanitized>-<8hex> format", id1)
	}

	idOther := DeriveWorkspaceID(`D:\Project\Other App`)
	if idOther == id1 {
		t.Fatalf("different paths produced identical ID %q", id1)
	}

	invalidIDs := []string{
		"",
		"../bad",
		"..",
		".",
		".hidden",
		"-leading-dash",
		"a/b",
		`a\b`,
		"foo..bar",
		"has space",
	}
	for _, bad := range invalidIDs {
		if err := ValidateWorkspaceID(bad); err == nil {
			t.Errorf("ValidateWorkspaceID(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestResolveContainedPathRejectsTraversalAndSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	nestedDir := filepath.Join(root, "src", "ios")
	if err := os.MkdirAll(nestedDir, 0o755); err != nil {
		t.Fatalf("MkdirAll error = %v", err)
	}

	// Valid existing and non-existent nested relative paths resolve inside root.
	resolved, err := ResolveContainedPath(root, "src/ios/App.swift")
	if err != nil {
		t.Fatalf("ResolveContainedPath valid nested path error = %v", err)
	}
	canonRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatalf("EvalSymlinks(root) error = %v", err)
	}
	if !strings.HasPrefix(strings.ToLower(resolved), strings.ToLower(canonRoot)) {
		t.Fatalf("resolved %q not under canonical root %q", resolved, canonRoot)
	}

	resolvedNew, err := ResolveContainedPath(root, "DerivedData/Build/Products/MyApp.app")
	if err != nil {
		t.Fatalf("ResolveContainedPath non-existent nested path error = %v", err)
	}
	if !strings.HasPrefix(strings.ToLower(resolvedNew), strings.ToLower(canonRoot)) {
		t.Fatalf("resolvedNew %q not under canonical root %q", resolvedNew, canonRoot)
	}

	// Invalid / traversal / absolute inputs.
	badPaths := []string{
		"",
		"/etc/passwd",
		`\Windows\System32`,
		`C:\outside\file.txt`,
		`C:relative.txt`,
		"../outside",
		"src/../../outside",
		"src/../ios/App.swift",
	}
	for _, bad := range badPaths {
		if got, err := ResolveContainedPath(root, bad); err == nil {
			t.Errorf("ResolveContainedPath(%q) unexpectedly succeeded with %q", bad, got)
		}
	}

	// Symlink escape through non-existent descendant beneath symlinked directory.
	t.Run("SymlinkEscape", func(t *testing.T) {
		outside := t.TempDir()
		escapeLink := filepath.Join(root, "escape-link")
		if err := os.Symlink(outside, escapeLink); err != nil {
			if runtime.GOOS == "windows" && (errors.Is(err, os.ErrPermission) || strings.Contains(strings.ToLower(err.Error()), "privilege")) {
				t.Skipf("skipping symlink escape subtest on Windows without symlink privilege: %v", err)
			}
			t.Fatalf("os.Symlink error = %v", err)
		}

		if got, err := ResolveContainedPath(root, "escape-link"); err == nil {
			t.Errorf("ResolveContainedPath(escape-link) unexpectedly succeeded with %q", got)
		}
		if got, err := ResolveContainedPath(root, "escape-link/newsub/file.txt"); err == nil {
			t.Errorf("ResolveContainedPath(escape-link/newsub/file.txt) unexpectedly succeeded with %q", got)
		}

		// Dangling symlink pointing outside root must also be rejected.
		danglingLink := filepath.Join(root, "dangling-link")
		if err := os.Symlink(filepath.Join(outside, "missing-dir"), danglingLink); err == nil {
			if got, err := ResolveContainedPath(root, "dangling-link/file.txt"); err == nil {
				t.Errorf("ResolveContainedPath(dangling-link/file.txt) unexpectedly succeeded with %q", got)
			}
		}
	})
}

func TestValidateWindowsWritePathContainmentAndOverwrite(t *testing.T) {
	ws := t.TempDir()
	allowed := t.TempDir()
	outside := t.TempDir()

	// Non-existent relative path inside workspace passes.
	got, err := ValidateWindowsWritePath("out/app.dmg", ws, []string{allowed}, false)
	if err != nil {
		t.Fatalf("ValidateWindowsWritePath inside workspace failed: %v", err)
	}
	if !strings.HasSuffix(strings.ToLower(got), strings.ToLower(filepath.Join("out", "app.dmg"))) {
		t.Fatalf("unexpected resolved path %q", got)
	}

	// Non-existent path inside allowedDirs passes.
	allowedTarget := filepath.Join(allowed, "installer.dmg")
	if _, err := ValidateWindowsWritePath(allowedTarget, ws, []string{allowed}, false); err != nil {
		t.Fatalf("ValidateWindowsWritePath inside allowedDirs failed: %v", err)
	}

	// Outside both roots rejected.
	if _, err := ValidateWindowsWritePath(`C:\Windows\Temp\x`, ws, []string{allowed}, false); err == nil {
		t.Errorf("expected error for C:\\Windows\\Temp\\x outside roots")
	}
	if _, err := ValidateWindowsWritePath(filepath.Join(outside, "evil.txt"), ws, []string{allowed}, false); err == nil {
		t.Errorf("expected error for outside path")
	}
	if _, err := ValidateWindowsWritePath("../escape.txt", ws, []string{allowed}, false); err == nil {
		t.Errorf("expected error for traversal path")
	}

	// Overwrite guard on existing file.
	existing := filepath.Join(ws, "Cargo.lock")
	if err := os.WriteFile(existing, []byte("old"), 0o644); err != nil {
		t.Fatalf("WriteFile error = %v", err)
	}
	if _, err := ValidateWindowsWritePath("Cargo.lock", ws, nil, false); err == nil {
		t.Errorf("expected error when overwrite == false on existing file")
	}
	if _, err := ValidateWindowsWritePath("Cargo.lock", ws, nil, true); err != nil {
		t.Errorf("expected success when overwrite == true on existing file: %v", err)
	}

	// Symlink escape on Windows write guard if OS allows symlinks.
	t.Run("SymlinkEscape", func(t *testing.T) {
		escapeLink := filepath.Join(ws, "out-link")
		if err := os.Symlink(outside, escapeLink); err != nil {
			if runtime.GOOS == "windows" && (errors.Is(err, os.ErrPermission) || strings.Contains(strings.ToLower(err.Error()), "privilege")) {
				t.Skipf("skipping symlink escape subtest on Windows without symlink privilege: %v", err)
			}
			t.Fatalf("os.Symlink error = %v", err)
		}
		if _, err := ValidateWindowsWritePath("out-link/newdir/escaped.dmg", ws, []string{allowed}, true); err == nil {
			t.Errorf("expected error for symlink escape in ValidateWindowsWritePath")
		}
	})
}
