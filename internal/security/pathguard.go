package security

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
)

// DeriveWorkspaceID deterministically maps a Windows (or POSIX) project path to
// a safe workspace identifier in the form <sanitized-base>-<8-char-sha256>.
func DeriveWorkspaceID(windowsPath string) string {
	norm := strings.ReplaceAll(strings.TrimSpace(windowsPath), "\\", "/")
	cleaned := path.Clean(norm)
	if cleaned == "." && norm == "" {
		cleaned = ""
	}

	hashInput := cleaned
	if hasWindowsDrivePrefix(cleaned) || strings.HasPrefix(cleaned, "//") {
		hashInput = strings.ToLower(cleaned)
	}

	baseSource := strings.TrimRight(cleaned, "/")
	base := path.Base(baseSource)
	if base == "" || base == "." || base == "/" || strings.HasSuffix(base, ":") {
		base = "workspace"
	}
	sanitized := sanitizeSegment(base)

	sum := sha256.Sum256([]byte(hashInput))
	return fmt.Sprintf("%s-%s", sanitized, hex.EncodeToString(sum[:4]))
}

// ValidateWorkspaceID verifies that id is a safe single path component with no traversal.
func ValidateWorkspaceID(id string) error {
	if id == "" || len(id) > 128 {
		return fmt.Errorf("invalid workspace id length")
	}
	if id == "." || id == ".." || strings.Contains(id, "..") {
		return fmt.Errorf("invalid workspace id %q: contains traversal", id)
	}
	if strings.ContainsAny(id, "/\\\x00") {
		return fmt.Errorf("invalid workspace id %q: contains path separator", id)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 && !isAlphaNum {
			return fmt.Errorf("invalid workspace id %q: must start with alphanumeric character", id)
		}
		if !isAlphaNum && c != '-' && c != '_' && c != '.' {
			return fmt.Errorf("invalid workspace id %q: illegal character %q", id, c)
		}
	}
	return nil
}

// ResolveContainedPath validates that relPath is strictly relative with no ".." segments,
// joins it under canonicalized root, and resolves the deepest existing ancestor's symlinks
// to confirm the resulting target stays inside canonicalized root.
func ResolveContainedPath(root, relPath string) (string, error) {
	if strings.TrimSpace(root) == "" {
		return "", fmt.Errorf("root path is required")
	}
	if relPath == "" {
		return "", fmt.Errorf("relative path is required")
	}
	if strings.ContainsRune(root, 0) || strings.ContainsRune(relPath, 0) {
		return "", fmt.Errorf("path contains NUL byte")
	}
	if strings.HasPrefix(relPath, "/") || strings.HasPrefix(relPath, `\`) ||
		filepath.IsAbs(relPath) || filepath.VolumeName(relPath) != "" || hasWindowsDrivePrefix(relPath) {
		return "", fmt.Errorf("path %q must be relative", relPath)
	}

	normRel := strings.ReplaceAll(relPath, "\\", "/")
	for _, seg := range strings.Split(normRel, "/") {
		if seg == ".." {
			return "", fmt.Errorf("path traversal segment '..' not allowed in %q", relPath)
		}
	}

	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("resolve root %q: %w", root, err)
	}
	canonRoot, err := canonicalizeWithAncestor(absRoot)
	if err != nil {
		return "", fmt.Errorf("canonicalize root %q: %w", root, err)
	}

	cleanedRel := path.Clean(normRel)
	if cleanedRel == ".." || strings.HasPrefix(cleanedRel, "../") {
		return "", fmt.Errorf("path traversal not allowed in %q", relPath)
	}

	target := canonRoot
	if cleanedRel != "." {
		target = filepath.Join(canonRoot, filepath.FromSlash(cleanedRel))
	}

	resolvedTarget, err := canonicalizeWithAncestor(target)
	if err != nil {
		return "", fmt.Errorf("resolve target %q: %w", relPath, err)
	}

	if !isWithinRoot(canonRoot, resolvedTarget, true) {
		return "", fmt.Errorf("path %q escapes workspace root", relPath)
	}
	return resolvedTarget, nil
}

// ValidateWindowsWritePath verifies that destPath resolves strictly inside workspacePath
// or one of allowedDirs (resolving the deepest existing ancestor for symlink safety),
// and enforces the overwrite guard against existing files.
func ValidateWindowsWritePath(destPath, workspacePath string, allowedDirs []string, overwrite bool) (string, error) {
	if strings.TrimSpace(destPath) == "" {
		return "", fmt.Errorf("destination path is required")
	}
	if strings.ContainsRune(destPath, 0) {
		return "", fmt.Errorf("destination path contains NUL byte")
	}

	var roots []string
	if strings.TrimSpace(workspacePath) != "" {
		roots = append(roots, workspacePath)
	}
	for _, d := range allowedDirs {
		if strings.TrimSpace(d) != "" {
			roots = append(roots, d)
		}
	}
	if len(roots) == 0 {
		return "", fmt.Errorf("no allowed output root configured")
	}

	// Reject ambiguous Windows drive-relative paths like "C:foo" or leading "/" / "\" on Windows.
	if filepath.VolumeName(destPath) != "" && !filepath.IsAbs(destPath) {
		return "", fmt.Errorf("ambiguous drive-relative destination path %q", destPath)
	}
	if !filepath.IsAbs(destPath) && (strings.HasPrefix(destPath, "/") || strings.HasPrefix(destPath, `\`)) {
		return "", fmt.Errorf("ambiguous root-relative destination path %q", destPath)
	}

	var candidate string
	if filepath.IsAbs(destPath) {
		candidate = filepath.Clean(destPath)
	} else {
		if strings.TrimSpace(workspacePath) == "" {
			return "", fmt.Errorf("relative destination path %q requires workspace_path", destPath)
		}
		normRel := strings.ReplaceAll(destPath, "\\", "/")
		for _, seg := range strings.Split(normRel, "/") {
			if seg == ".." {
				return "", fmt.Errorf("path traversal segment '..' not allowed in %q", destPath)
			}
		}
		absWS, err := filepath.Abs(workspacePath)
		if err != nil {
			return "", fmt.Errorf("resolve workspace path %q: %w", workspacePath, err)
		}
		candidate = filepath.Join(absWS, filepath.FromSlash(path.Clean(normRel)))
	}

	resolvedDest, err := canonicalizeWithAncestor(candidate)
	if err != nil {
		return "", fmt.Errorf("canonicalize destination %q: %w", destPath, err)
	}

	contained := false
	for _, r := range roots {
		absRoot, err := filepath.Abs(r)
		if err != nil {
			continue
		}
		canonRoot, err := canonicalizeWithAncestor(absRoot)
		if err != nil {
			continue
		}
		if isWithinRoot(canonRoot, resolvedDest, false) {
			contained = true
			break
		}
	}
	if !contained {
		return "", fmt.Errorf("destination path %q is outside workspace and allowed output directories", destPath)
	}

	info, err := os.Lstat(resolvedDest)
	if err == nil {
		if info.IsDir() {
			return "", fmt.Errorf("destination path %q is a directory", resolvedDest)
		}
		if !overwrite {
			return "", fmt.Errorf("destination file %q already exists and overwrite is false", resolvedDest)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("stat destination %q: %w", resolvedDest, err)
	}

	return resolvedDest, nil
}

// canonicalizeWithAncestor walks upward until finding the deepest existing path entry,
// resolves symlinks on that entry, and re-attaches non-existent descendant segments.
// Dangling symlinks fail immediately because Lstat succeeds while EvalSymlinks fails.
func canonicalizeWithAncestor(p string) (string, error) {
	cur := filepath.Clean(p)
	var missing []string

	for {
		_, lerr := os.Lstat(cur)
		if lerr == nil {
			resolved, err := filepath.EvalSymlinks(cur)
			if err != nil {
				return "", err
			}
			for i := len(missing) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, missing[i])
			}
			return resolved, nil
		}
		if !errors.Is(lerr, fs.ErrNotExist) {
			return "", lerr
		}

		parent := filepath.Dir(cur)
		if parent == cur {
			return "", fmt.Errorf("no existing ancestor found for %q: %w", p, lerr)
		}
		missing = append(missing, filepath.Base(cur))
		cur = parent
	}
}

func isWithinRoot(canonRoot, candidate string, allowEqual bool) bool {
	if runtime.GOOS == "windows" {
		if !strings.EqualFold(filepath.VolumeName(canonRoot), filepath.VolumeName(candidate)) {
			return false
		}
	}
	rel, err := filepath.Rel(canonRoot, candidate)
	if err != nil {
		return false
	}
	if rel == "." {
		return allowEqual
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func hasWindowsDrivePrefix(p string) bool {
	if len(p) < 2 {
		return false
	}
	c := p[0]
	return ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) && p[1] == ':'
}

func sanitizeSegment(s string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash {
			b.WriteByte('-')
			prevDash = true
		}
		if b.Len() >= 48 {
			break
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "workspace"
	}
	return out
}
