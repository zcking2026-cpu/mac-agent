package daemon

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/mac-agent/mac-agent/internal/protocol"
	"github.com/mac-agent/mac-agent/internal/security"
)

const (
	defaultMaxArtifactBytes = int64(2 << 30)
	maxBufferedZipBytes     = int64(32 << 20)
)

var errArtifactTooLarge = errors.New("artifact exceeds max_artifact_bytes")

type httpError struct {
	status  int
	code    string
	message string
}

func (e *httpError) Error() string {
	return e.message
}

// resolveWorkspaceDir validates workspaceID, refuses symlinked workspace directories,
// and resolves the workspace path inside workspaceRoot.
func resolveWorkspaceDir(workspaceRoot, workspaceID string) (string, error) {
	if err := security.ValidateWorkspaceID(workspaceID); err != nil {
		return "", err
	}
	canonRoot, err := security.ResolveContainedPath(workspaceRoot, ".")
	if err != nil {
		return "", err
	}
	lexicalWS := filepath.Join(canonRoot, workspaceID)
	if linfo, lerr := os.Lstat(lexicalWS); lerr == nil && linfo.Mode()&fs.ModeSymlink != 0 {
		return "", fmt.Errorf("workspace directory %q cannot be a symlink", workspaceID)
	} else if lerr != nil && !errors.Is(lerr, fs.ErrNotExist) {
		return "", lerr
	}
	return security.ResolveContainedPath(workspaceRoot, workspaceID)
}

// ListWorkspaceFiles discovers files and directories inside workspaceID matching globPattern
// (supporting '**' segments), enforcing single-root containment and skipping escaping symlinks.
func ListWorkspaceFiles(workspaceRoot, workspaceID, globPattern string) ([]protocol.WorkspaceFileInfo, error) {
	patSegs, err := compileWorkspaceGlob(globPattern)
	if err != nil {
		return nil, &httpError{status: http.StatusBadRequest, code: "invalid_glob", message: err.Error()}
	}

	wsDir, err := resolveWorkspaceDir(workspaceRoot, workspaceID)
	if err != nil {
		return nil, &httpError{status: http.StatusBadRequest, code: "invalid_workspace_id", message: err.Error()}
	}

	wsInfo, err := os.Stat(wsDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return []protocol.WorkspaceFileInfo{}, nil
		}
		return nil, &httpError{status: http.StatusInternalServerError, code: "workspace_stat_failed", message: err.Error()}
	}
	if !wsInfo.IsDir() {
		return nil, &httpError{status: http.StatusBadRequest, code: "invalid_workspace", message: "workspace path is not a directory"}
	}

	canonWsDir, err := filepath.EvalSymlinks(wsDir)
	if err != nil {
		return nil, &httpError{status: http.StatusInternalServerError, code: "workspace_resolve_failed", message: err.Error()}
	}

	results := make([]protocol.WorkspaceFileInfo, 0)
	dirSizes := make(map[string]int64)

	walkErr := filepath.WalkDir(canonWsDir, func(fullPath string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		rel, err := filepath.Rel(canonWsDir, fullPath)
		if err != nil {
			return err
		}
		relPOSIX := filepath.ToSlash(rel)
		if relPOSIX == "." {
			return nil
		}

		var size int64
		var isDir bool

		info, err := d.Info()
		if err != nil {
			return nil
		}

		if d.Type()&fs.ModeSymlink != 0 {
			resolved, symErr := filepath.EvalSymlinks(fullPath)
			if symErr != nil || !isSubpathOrEqual(canonWsDir, resolved) {
				return nil
			}
			targetInfo, statErr := os.Stat(resolved)
			if statErr != nil {
				return nil
			}
			isDir = targetInfo.IsDir()
			if !isDir {
				size = targetInfo.Size()
			}
			info = targetInfo
		} else {
			isDir = d.IsDir()
			if !isDir && d.Type().IsRegular() {
				size = info.Size()
				addAncestorSizes(dirSizes, relPOSIX, size)
			}
		}

		pathSegs := strings.Split(relPOSIX, "/")
		if matchGlobSegments(patSegs, pathSegs) {
			results = append(results, protocol.WorkspaceFileInfo{
				Path:    relPOSIX,
				Size:    size,
				IsDir:   isDir,
				ModTime: info.ModTime().UTC(),
			})
		}
		return nil
	})
	if walkErr != nil {
		return nil, &httpError{status: http.StatusInternalServerError, code: "workspace_walk_failed", message: walkErr.Error()}
	}

	for i := range results {
		if results[i].IsDir {
			if sz, ok := dirSizes[results[i].Path]; ok {
				results[i].Size = sz
			}
		}
	}

	sort.Slice(results, func(i, j int) bool {
		return results[i].Path < results[j].Path
	})
	return results, nil
}

// ServeArtifact validates containment and size limits for relPath inside workspaceID,
// streaming either raw file bytes or a zip archive with X-Mac-Agent-Archived set.
func ServeArtifact(
	w http.ResponseWriter,
	r *http.Request,
	workspaceRoot, workspaceID, relPath, archiveMode string,
	maxArtifactBytes int64,
) *httpError {
	mode := strings.ToLower(strings.TrimSpace(archiveMode))
	if mode == "" {
		mode = "auto"
	}
	if mode != "auto" && mode != "zip" && mode != "none" {
		return &httpError{
			status:  http.StatusBadRequest,
			code:    "invalid_request",
			message: "archive query parameter must be one of: auto, zip, none",
		}
	}
	if strings.TrimSpace(relPath) == "" {
		return &httpError{
			status:  http.StatusBadRequest,
			code:    "invalid_request",
			message: "path query parameter is required",
		}
	}

	wsDir, err := resolveWorkspaceDir(workspaceRoot, workspaceID)
	if err != nil {
		return &httpError{status: http.StatusBadRequest, code: "invalid_workspace_id", message: err.Error()}
	}

	targetPath, err := security.ResolveContainedPath(wsDir, relPath)
	if err != nil {
		return &httpError{status: http.StatusBadRequest, code: "invalid_path", message: err.Error()}
	}
	if targetPath == wsDir {
		return &httpError{
			status:  http.StatusBadRequest,
			code:    "invalid_path",
			message: "path must refer to a file or directory inside the workspace",
		}
	}

	info, err := os.Stat(targetPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return &httpError{status: http.StatusNotFound, code: "not_found", message: fmt.Sprintf("artifact %q not found", relPath)}
		}
		return &httpError{status: http.StatusInternalServerError, code: "artifact_stat_failed", message: err.Error()}
	}

	maxBytes := maxArtifactBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxArtifactBytes
	}

	if !info.IsDir() {
		if info.Size() > maxBytes {
			return &httpError{
				status:  http.StatusRequestEntityTooLarge,
				code:    "artifact_too_large",
				message: fmt.Sprintf("artifact size %d exceeds max_artifact_bytes (%d)", info.Size(), maxBytes),
			}
		}
		if mode == "zip" {
			return serveSingleFileZip(w, r, targetPath, maxBytes)
		}
		return serveRawFile(w, r, targetPath, maxBytes)
	}

	if mode == "none" {
		return &httpError{
			status:  http.StatusBadRequest,
			code:    "archive_required",
			message: "cannot download a directory with archive=none",
		}
	}
	return serveDirectoryZip(w, r, wsDir, targetPath, maxBytes)
}

func serveRawFile(w http.ResponseWriter, r *http.Request, targetPath string, maxBytes int64) *httpError {
	f, err := os.Open(targetPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return &httpError{status: http.StatusNotFound, code: "not_found", message: "artifact not found"}
		}
		return &httpError{status: http.StatusInternalServerError, code: "artifact_open_failed", message: err.Error()}
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return &httpError{status: http.StatusInternalServerError, code: "artifact_stat_failed", message: err.Error()}
	}
	if !info.Mode().IsRegular() {
		return &httpError{status: http.StatusBadRequest, code: "invalid_artifact", message: "artifact is not a regular file"}
	}
	if info.Size() > maxBytes {
		return &httpError{
			status:  http.StatusRequestEntityTooLarge,
			code:    "artifact_too_large",
			message: fmt.Sprintf("artifact size %d exceeds max_artifact_bytes (%d)", info.Size(), maxBytes),
		}
	}

	baseName := sanitizeDispositionFilename(filepath.Base(targetPath), "artifact.bin")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Mac-Agent-Archived", "false")
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, baseName))
	w.WriteHeader(http.StatusOK)

	if r.Method != http.MethodHead {
		_, _ = io.CopyN(w, f, info.Size())
	}
	return nil
}

type zipEntrySpec struct {
	fullPath   string
	zipName    string
	info       fs.FileInfo
	isDir      bool
	isSymlink  bool
	linkTarget string
}

func serveSingleFileZip(w http.ResponseWriter, r *http.Request, targetPath string, maxBytes int64) *httpError {
	info, err := os.Stat(targetPath)
	if err != nil {
		return &httpError{status: http.StatusInternalServerError, code: "artifact_stat_failed", message: err.Error()}
	}
	if !info.Mode().IsRegular() {
		return &httpError{status: http.StatusBadRequest, code: "invalid_artifact", message: "artifact is not a regular file"}
	}
	if info.Size() > maxBytes {
		return &httpError{
			status:  http.StatusRequestEntityTooLarge,
			code:    "artifact_too_large",
			message: fmt.Sprintf("artifact size %d exceeds max_artifact_bytes (%d)", info.Size(), maxBytes),
		}
	}

	baseName := sanitizeDispositionFilename(filepath.Base(targetPath), "artifact")
	entries := []zipEntrySpec{{
		fullPath: targetPath,
		zipName:  filepath.Base(targetPath),
		info:     info,
	}}
	return writeZipEntriesResponse(w, r, baseName+".zip", entries, maxBytes)
}

func serveDirectoryZip(w http.ResponseWriter, r *http.Request, wsDir, targetDir string, maxBytes int64) *httpError {
	canonWsDir, err := filepath.EvalSymlinks(wsDir)
	if err != nil {
		return &httpError{status: http.StatusInternalServerError, code: "workspace_resolve_failed", message: err.Error()}
	}
	canonTarget, err := filepath.EvalSymlinks(targetDir)
	if err != nil {
		return &httpError{status: http.StatusInternalServerError, code: "artifact_resolve_failed", message: err.Error()}
	}

	rootBase := filepath.Base(canonTarget)
	if rootBase == "" || rootBase == "." || rootBase == string(filepath.Separator) {
		rootBase = "artifact"
	}

	var entries []zipEntrySpec
	var totalUncompressed int64

	walkErr := filepath.WalkDir(canonTarget, func(fullPath string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		rel, err := filepath.Rel(canonTarget, fullPath)
		if err != nil {
			return err
		}
		relPOSIX := filepath.ToSlash(rel)
		zipName := rootBase
		if relPOSIX != "." {
			zipName = path.Join(rootBase, relPOSIX)
		}

		info, err := d.Info()
		if err != nil {
			return err
		}

		if d.Type()&fs.ModeSymlink != 0 {
			resolved, symErr := filepath.EvalSymlinks(fullPath)
			if symErr != nil || !isSubpathOrEqual(canonTarget, resolved) || !isSubpathOrEqual(canonWsDir, resolved) {
				// Skip broken or escaping symlinks rather than leaking outside data.
				return nil
			}
			linkTarget, readErr := os.Readlink(fullPath)
			if readErr != nil || filepath.IsAbs(linkTarget) {
				return nil
			}
			entries = append(entries, zipEntrySpec{
				fullPath:   fullPath,
				zipName:    zipName,
				info:       info,
				isSymlink:  true,
				linkTarget: filepath.ToSlash(linkTarget),
			})
			return nil
		}

		if d.IsDir() {
			entries = append(entries, zipEntrySpec{
				fullPath: fullPath,
				zipName:  strings.TrimSuffix(zipName, "/") + "/",
				info:     info,
				isDir:    true,
			})
			return nil
		}

		if !d.Type().IsRegular() {
			return nil
		}
		totalUncompressed += info.Size()
		if totalUncompressed > maxBytes {
			return errArtifactTooLarge
		}
		entries = append(entries, zipEntrySpec{
			fullPath: fullPath,
			zipName:  zipName,
			info:     info,
		})
		return nil
	})
	if walkErr != nil {
		if errors.Is(walkErr, errArtifactTooLarge) {
			return &httpError{
				status:  http.StatusRequestEntityTooLarge,
				code:    "artifact_too_large",
				message: fmt.Sprintf("directory contents exceed max_artifact_bytes (%d)", maxBytes),
			}
		}
		return &httpError{status: http.StatusInternalServerError, code: "artifact_walk_failed", message: walkErr.Error()}
	}

	dlName := sanitizeDispositionFilename(rootBase, "artifact") + ".zip"
	return writeZipEntriesResponse(w, r, dlName, entries, maxBytes)
}

func writeZipEntriesResponse(w http.ResponseWriter, r *http.Request, filename string, entries []zipEntrySpec, maxBytes int64) *httpError {
	if maxBytes <= maxBufferedZipBytes {
		var buf bytes.Buffer
		lw := &limitedWriter{w: &buf, limit: maxBytes}
		if err := writeZipArchive(lw, entries); err != nil {
			if errors.Is(err, errArtifactTooLarge) {
				return &httpError{
					status:  http.StatusRequestEntityTooLarge,
					code:    "artifact_too_large",
					message: fmt.Sprintf("zipped artifact exceeds max_artifact_bytes (%d)", maxBytes),
				}
			}
			return &httpError{status: http.StatusInternalServerError, code: "artifact_zip_failed", message: err.Error()}
		}

		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("X-Mac-Agent-Archived", "true")
		w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(buf.Bytes())
		}
		return nil
	}

	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("X-Mac-Agent-Archived", "true")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		lw := &limitedWriter{w: w, limit: maxBytes}
		_ = writeZipArchive(lw, entries)
	}
	return nil
}

func writeZipArchive(dst io.Writer, entries []zipEntrySpec) error {
	zw := zip.NewWriter(dst)
	for _, entry := range entries {
		hdr, err := zip.FileInfoHeader(entry.info)
		if err != nil {
			_ = zw.Close()
			return err
		}
		hdr.Name = entry.zipName
		hdr.Modified = entry.info.ModTime().UTC()

		if entry.isDir {
			hdr.Method = zip.Store
			if _, err := zw.CreateHeader(hdr); err != nil {
				_ = zw.Close()
				return err
			}
			continue
		}

		if entry.isSymlink {
			hdr.Method = zip.Store
			hdr.SetMode(fs.ModeSymlink | 0o777)
			fw, err := zw.CreateHeader(hdr)
			if err != nil {
				_ = zw.Close()
				return err
			}
			if _, err := io.WriteString(fw, entry.linkTarget); err != nil {
				_ = zw.Close()
				return err
			}
			continue
		}

		hdr.Method = zip.Deflate
		fw, err := zw.CreateHeader(hdr)
		if err != nil {
			_ = zw.Close()
			return err
		}
		f, err := os.Open(entry.fullPath)
		if err != nil {
			_ = zw.Close()
			return err
		}
		_, copyErr := io.Copy(fw, f)
		_ = f.Close()
		if copyErr != nil {
			_ = zw.Close()
			return copyErr
		}
	}
	return zw.Close()
}

type limitedWriter struct {
	w       io.Writer
	limit   int64
	written int64
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.written+int64(len(p)) > l.limit {
		return 0, errArtifactTooLarge
	}
	n, err := l.w.Write(p)
	l.written += int64(n)
	return n, err
}

func compileWorkspaceGlob(pattern string) ([]string, error) {
	if strings.ContainsRune(pattern, 0) {
		return nil, errors.New("glob contains NUL byte")
	}
	pat := strings.ReplaceAll(strings.TrimSpace(pattern), "\\", "/")
	for strings.HasPrefix(pat, "./") {
		pat = pat[2:]
	}
	for strings.Contains(pat, "//") {
		pat = strings.ReplaceAll(pat, "//", "/")
	}
	if pat == "" {
		pat = "**/*"
	}
	if strings.HasPrefix(pat, "/") || hasDrivePrefix(pat) {
		return nil, fmt.Errorf("glob %q must be workspace-relative", pattern)
	}
	pat = strings.TrimSuffix(pat, "/")
	segs := strings.Split(pat, "/")
	for _, seg := range segs {
		if seg == "" || seg == "." || seg == ".." {
			return nil, fmt.Errorf("invalid segment %q in glob %q", seg, pattern)
		}
		if seg != "**" {
			if _, err := path.Match(seg, ""); err != nil {
				return nil, fmt.Errorf("malformed glob pattern %q: %w", pattern, err)
			}
		}
	}
	return segs, nil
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

func addAncestorSizes(dirSizes map[string]int64, relPOSIX string, size int64) {
	dir := path.Dir(relPOSIX)
	for dir != "." && dir != "" && dir != "/" {
		dirSizes[dir] += size
		dir = path.Dir(dir)
	}
}

func isSubpathOrEqual(canonRoot, candidate string) bool {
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
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func hasDrivePrefix(p string) bool {
	if len(p) < 2 {
		return false
	}
	c := p[0]
	return ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) && p[1] == ':'
}

func sanitizeDispositionFilename(name, fallback string) string {
	var b strings.Builder
	for _, r := range name {
		if r == '"' || r == '\\' || r == '/' || r == '\r' || r == '\n' || r < 0x20 {
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if out == "" {
		return fallback
	}
	return out
}
