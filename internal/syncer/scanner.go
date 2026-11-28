package syncer

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mac-agent/mac-agent/internal/ignore"
	"github.com/mac-agent/mac-agent/internal/protocol"
	"github.com/mac-agent/mac-agent/internal/security"
)

// ScanWorkspace walks root, filters ignored paths via matcher, computes SHA-256 and
// file size for regular files, and detects Unix executability via #! shebangs
// (CRLF/LF-safe), *.sh, and execGlobs.
func ScanWorkspace(root string, matcher *ignore.Matcher, execGlobs []string) ([]protocol.FileEntry, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, fmt.Errorf("stat workspace root %q: %w", root, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("workspace root %q is not a directory", root)
	}

	evalRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, fmt.Errorf("resolve workspace root %q: %w", root, err)
	}

	compiledGlobs := compileExecGlobs(execGlobs)
	entries := make([]protocol.FileEntry, 0)

	err = filepath.WalkDir(evalRoot, func(fullPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}

		rel, err := filepath.Rel(evalRoot, fullPath)
		if err != nil {
			return fmt.Errorf("relative path for %q: %w", fullPath, err)
		}
		relPOSIX := filepath.ToSlash(rel)
		if relPOSIX == "." {
			return nil
		}

		// Skip symlinks cleanly so external link targets are never scanned or escaped.
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}

		if d.IsDir() {
			if matcher != nil && matcher.ShouldIgnore(relPOSIX, true) && !matcher.HasForceIncludeUnder(relPOSIX) {
				return filepath.SkipDir
			}
			return nil
		}

		if !d.Type().IsRegular() {
			return nil
		}
		if matcher != nil && matcher.ShouldIgnore(relPOSIX, false) {
			return nil
		}

		size, sum, hasShebang, err := inspectRegularFile(fullPath)
		if err != nil {
			return err
		}

		entries = append(entries, protocol.FileEntry{
			Path:       relPOSIX,
			Size:       size,
			SHA256:     sum,
			Executable: hasShebang || isExecutablePath(relPOSIX, compiledGlobs),
		})
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Path < entries[j].Path
	})
	return entries, nil
}

// BuildTarGzip streams the specified workspace-relative files as a gzipped tar archive to dst.
func BuildTarGzip(root string, relPaths []string, entries map[string]protocol.FileEntry, dst io.Writer) error {
	if dst == nil {
		return fmt.Errorf("destination writer is required")
	}
	info, err := os.Stat(root)
	if err != nil {
		return fmt.Errorf("stat workspace root %q: %w", root, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("workspace root %q is not a directory", root)
	}

	gw := gzip.NewWriter(dst)
	tw := tar.NewWriter(gw)

	seen := make(map[string]struct{}, len(relPaths))
	for _, rawRel := range relPaths {
		relPOSIX := strings.ReplaceAll(rawRel, "\\", "/")
		if err := validateCleanRelPOSIX(relPOSIX); err != nil {
			return fmt.Errorf("invalid archive path %q: %w", rawRel, err)
		}
		if _, dup := seen[relPOSIX]; dup {
			continue
		}
		seen[relPOSIX] = struct{}{}

		targetPath, err := security.ResolveContainedPath(root, relPOSIX)
		if err != nil {
			return fmt.Errorf("resolve archive path %q: %w", relPOSIX, err)
		}

		if err := writeTarFileEntry(tw, relPOSIX, targetPath, entries); err != nil {
			return err
		}
	}

	if err := tw.Close(); err != nil {
		return fmt.Errorf("close tar writer: %w", err)
	}
	if err := gw.Close(); err != nil {
		return fmt.Errorf("close gzip writer: %w", err)
	}
	return nil
}

func writeTarFileEntry(tw *tar.Writer, relPOSIX, targetPath string, entries map[string]protocol.FileEntry) error {
	linfo, err := os.Lstat(targetPath)
	if err != nil {
		return fmt.Errorf("stat file %q: %w", relPOSIX, err)
	}
	if linfo.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("refusing to archive symlink %q", relPOSIX)
	}
	if !linfo.Mode().IsRegular() {
		return fmt.Errorf("refusing to archive non-regular file %q", relPOSIX)
	}

	f, err := os.Open(targetPath)
	if err != nil {
		return fmt.Errorf("open file %q: %w", relPOSIX, err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat open file %q: %w", relPOSIX, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("file %q is not a regular file", relPOSIX)
	}

	mode := int64(0o644)
	if entry, ok := entries[relPOSIX]; ok && entry.Executable {
		mode = 0o755
	}

	hdr := &tar.Header{
		Name:     relPOSIX,
		Mode:     mode,
		Size:     info.Size(),
		ModTime:  info.ModTime().UTC(),
		Typeflag: tar.TypeReg,
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return fmt.Errorf("write tar header %q: %w", relPOSIX, err)
	}
	written, err := io.CopyN(tw, f, info.Size())
	if err != nil {
		return fmt.Errorf("write tar body %q: %w", relPOSIX, err)
	}
	if written != info.Size() {
		return fmt.Errorf("short tar write for %q: wrote %d of %d bytes", relPOSIX, written, info.Size())
	}
	return nil
}

func inspectRegularFile(filePath string) (size int64, sha256Hex string, hasShebang bool, err error) {
	f, err := os.Open(filePath)
	if err != nil {
		return 0, "", false, fmt.Errorf("open %q: %w", filePath, err)
	}
	defer f.Close()

	h := sha256.New()
	buf := make([]byte, 32*1024)
	var head [2]byte
	headLen := 0

	for {
		n, readErr := f.Read(buf)
		if n > 0 {
			size += int64(n)
			if _, werr := h.Write(buf[:n]); werr != nil {
				return 0, "", false, fmt.Errorf("hash %q: %w", filePath, werr)
			}
			for i := 0; i < n && headLen < 2; i++ {
				head[headLen] = buf[i]
				headLen++
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return 0, "", false, fmt.Errorf("read %q: %w", filePath, readErr)
		}
	}

	hasShebang = headLen == 2 && head[0] == '#' && head[1] == '!'
	return size, hex.EncodeToString(h.Sum(nil)), hasShebang, nil
}

type compiledExecGlob struct {
	pattern  string
	anchored bool
	segs     []string
}

func compileExecGlobs(globs []string) []compiledExecGlob {
	out := make([]compiledExecGlob, 0, len(globs))
	for _, g := range globs {
		pat := strings.ReplaceAll(strings.TrimSpace(g), "\\", "/")
		for strings.HasPrefix(pat, "./") {
			pat = pat[2:]
		}
		for strings.Contains(pat, "//") {
			pat = strings.ReplaceAll(pat, "//", "/")
		}
		pat = strings.Trim(pat, "/")
		if pat == "" {
			continue
		}
		anchored := strings.Contains(pat, "/")
		var segs []string
		if anchored {
			segs = strings.Split(pat, "/")
		}
		out = append(out, compiledExecGlob{
			pattern:  pat,
			anchored: anchored,
			segs:     segs,
		})
	}
	return out
}

func isExecutablePath(relPOSIX string, globs []compiledExecGlob) bool {
	base := path.Base(relPOSIX)
	if ok, err := path.Match("*.sh", base); err == nil && ok {
		return true
	}
	if len(globs) == 0 {
		return false
	}

	var pathSegs []string
	for _, g := range globs {
		if !g.anchored {
			if ok, err := path.Match(g.pattern, base); err == nil && ok {
				return true
			}
			continue
		}
		if pathSegs == nil {
			pathSegs = strings.Split(relPOSIX, "/")
		}
		if matchGlobSegments(g.segs, pathSegs) {
			return true
		}
	}
	return false
}

func matchGlobSegments(patSegs, pathSegs []string) bool {
	pLen := len(patSegs)
	sLen := len(pathSegs)
	dp := make([][]bool, pLen+1)
	for i := range dp {
		dp[i] = make([]bool, sLen+1)
	}
	dp[pLen][sLen] = true

	for i := pLen - 1; i >= 0; i-- {
		if patSegs[i] == "**" {
			for j := sLen; j >= 0; j-- {
				dp[i][j] = dp[i+1][j] || (j < sLen && dp[i][j+1])
			}
			continue
		}
		for j := 0; j < sLen; j++ {
			if dp[i+1][j+1] {
				if ok, err := path.Match(patSegs[i], pathSegs[j]); err == nil && ok {
					dp[i][j] = true
				}
			}
		}
	}
	return dp[0][0]
}

func validateCleanRelPOSIX(p string) error {
	if p == "" {
		return fmt.Errorf("path is empty")
	}
	if strings.ContainsRune(p, 0) {
		return fmt.Errorf("path contains NUL byte")
	}
	if strings.ContainsRune(p, '\\') {
		return fmt.Errorf("path contains backslash")
	}
	if strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") {
		return fmt.Errorf("path %q must not start or end with '/'", p)
	}
	if len(p) >= 2 && ((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z')) && p[1] == ':' {
		return fmt.Errorf("path %q must not contain drive prefix", p)
	}
	if p == "." || p == ".." {
		return fmt.Errorf("invalid relative path %q", p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("invalid path segment in %q", p)
		}
	}
	if path.Clean(p) != p {
		return fmt.Errorf("path %q is not normalized", p)
	}
	return nil
}
