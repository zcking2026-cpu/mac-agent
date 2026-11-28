package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/mac-agent/mac-agent/internal/config"
	"github.com/mac-agent/mac-agent/internal/ignore"
	"github.com/mac-agent/mac-agent/internal/lease"
	"github.com/mac-agent/mac-agent/internal/protocol"
	"github.com/mac-agent/mac-agent/internal/security"
	"github.com/mac-agent/mac-agent/internal/syncer"
)

// HTTPError represents a non-2xx HTTP response returned by mac-agentd.
type HTTPError struct {
	StatusCode int
	APIError   protocol.APIError
	RawBody    string
}

func (e *HTTPError) Error() string {
	if e.APIError.Code != "" || e.APIError.Message != "" {
		return fmt.Sprintf("http %d: %s", e.StatusCode, e.APIError.Error())
	}
	if raw := strings.TrimSpace(e.RawBody); raw != "" {
		return fmt.Sprintf("http %d: %s", e.StatusCode, raw)
	}
	return fmt.Sprintf("http %d", e.StatusCode)
}

func (e *HTTPError) Unwrap() error {
	if e.APIError.Code != "" || e.APIError.Message != "" {
		return e.APIError
	}
	return nil
}

// BlockingInfo extracts structured lock-holder metadata from a 409 workspace_busy response.
func (e *HTTPError) BlockingInfo() (protocol.BlockingInfo, bool) {
	var info protocol.BlockingInfo
	if !e.decodeDetail("blocking", &info) {
		return protocol.BlockingInfo{}, false
	}
	return info, true
}

func (e *HTTPError) decodeDetail(key string, dst any) bool {
	if e == nil || e.APIError.Details == nil {
		return false
	}
	raw, ok := e.APIError.Details[key]
	if !ok || raw == nil {
		return false
	}
	encoded, err := json.Marshal(raw)
	if err != nil {
		return false
	}
	return json.Unmarshal(encoded, dst) == nil
}

// SyncOptions configures an incremental Windows-to-Mac workspace sync.
type SyncOptions struct {
	WorkspaceID     string
	IncludeGit      bool
	DeleteStale     *bool
	DeleteUntracked bool
	ExtraExcludes   []string
	ExtraIncludes   []string
	ExecutableGlobs []string
}

// Client is a typed HTTP(S) client for communicating with mac-agentd.
type Client struct {
	cfg           config.ClientConfig
	baseURL       string
	httpClient    *http.Client
	leaseMu       sync.Mutex
	trackedLeases map[string]struct{}
}

// New constructs a Client configured with TLS certificate fingerprint pinning when set.
func New(cfg config.ClientConfig) *Client {
	hc := security.NewPinnedHTTPClient(cfg.TLSFingerprint, 0)
	return NewWithHTTPClient(cfg, hc)
}

// NewWithHTTPClient constructs a Client using a caller-supplied http.Client (useful for tests).
func NewWithHTTPClient(cfg config.ClientConfig, hc *http.Client) *Client {
	if hc == nil {
		hc = security.NewPinnedHTTPClient(cfg.TLSFingerprint, 0)
	}
	return &Client{
		cfg:           cfg,
		baseURL:       strings.TrimRight(strings.TrimSpace(cfg.URL), "/"),
		httpClient:    hc,
		trackedLeases: make(map[string]struct{}),
	}
}

// Config returns a copy of the client's configuration.
func (c *Client) Config() config.ClientConfig {
	return c.cfg
}

// Health calls GET /v1/health to verify connectivity and authentication.
func (c *Client) Health(ctx context.Context) (protocol.HealthResponse, error) {
	var resp protocol.HealthResponse
	if err := c.doJSON(ctx, http.MethodGet, "/v1/health", nil, &resp); err != nil {
		return protocol.HealthResponse{}, err
	}
	return resp, nil
}

// Info calls GET /v1/info to retrieve Mac host OS, disk space, toolchains, sleep status, and active jobs.
func (c *Client) Info(ctx context.Context) (protocol.HostInfoResponse, error) {
	var resp protocol.HostInfoResponse
	if err := c.doJSON(ctx, http.MethodGet, "/v1/info", nil, &resp); err != nil {
		return protocol.HostInfoResponse{}, err
	}
	return resp, nil
}

// SyncWorkspace scans workspacePath on Windows, diffs against the Mac workspace via sync/plan,
// and streams only changed/new files as a gzipped tar archive to sync/apply.
func (c *Client) SyncWorkspace(ctx context.Context, workspacePath string, opts SyncOptions) (protocol.SyncApplyResult, error) {
	wsPath, err := validateAbsWorkspacePath(workspacePath, true)
	if err != nil {
		return protocol.SyncApplyResult{}, err
	}

	wsID, err := resolveWorkspaceID(opts.WorkspaceID, wsPath)
	if err != nil {
		return protocol.SyncApplyResult{}, err
	}

	matcher, err := ignore.LoadMatcher(wsPath, ignore.Options{
		IncludeGit:    opts.IncludeGit,
		ExtraExcludes: opts.ExtraExcludes,
		ExtraIncludes: opts.ExtraIncludes,
	})
	if err != nil {
		return protocol.SyncApplyResult{}, fmt.Errorf("load ignore rules: %w", err)
	}

	execGlobs := mergeGlobs(c.cfg.ExecutableGlobs, opts.ExecutableGlobs)
	entries, err := syncer.ScanWorkspace(wsPath, matcher, execGlobs)
	if err != nil {
		return protocol.SyncApplyResult{}, fmt.Errorf("scan workspace: %w", err)
	}

	planReq := protocol.SyncPlanRequest{
		Files:           entries,
		Rules:           matcher.ExportRules(),
		DeleteStale:     opts.DeleteStale,
		DeleteUntracked: opts.DeleteUntracked,
	}
	var plan protocol.SyncPlanResponse
	planPath := fmt.Sprintf("/v1/workspaces/%s/sync/plan", url.PathEscape(wsID))
	if err := c.doJSON(ctx, http.MethodPost, planPath, planReq, &plan); err != nil {
		return protocol.SyncApplyResult{}, err
	}

	entryMap := make(map[string]protocol.FileEntry, len(entries))
	for _, entry := range entries {
		entryMap[entry.Path] = entry
	}

	pr, pw := io.Pipe()
	buildErrCh := make(chan error, 1)
	go func() {
		buildErr := syncer.BuildTarGzip(wsPath, plan.Upload, entryMap, pw)
		_ = pw.CloseWithError(buildErr)
		buildErrCh <- buildErr
	}()

	applyPath := fmt.Sprintf("/v1/workspaces/%s/sync/apply?plan_id=%s", url.PathEscape(wsID), url.QueryEscape(plan.PlanID))
	resp, reqErr := c.doRequest(ctx, http.MethodPost, applyPath, pr, "application/gzip")
	_ = pr.Close()
	buildErr := <-buildErrCh
	if reqErr != nil {
		return protocol.SyncApplyResult{}, reqErr
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return protocol.SyncApplyResult{}, decodeHTTPError(resp)
	}
	if buildErr != nil {
		return protocol.SyncApplyResult{}, fmt.Errorf("build sync tar archive: %w", buildErr)
	}

	var result protocol.SyncApplyResult
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return protocol.SyncApplyResult{}, fmt.Errorf("decode sync apply response: %w", err)
	}
	return result, nil
}

// StartJob calls POST /v1/jobs to start a remote command inside workspace_id.
func (c *Client) StartJob(ctx context.Context, req protocol.JobStartRequest) (protocol.JobInfo, error) {
	var resp protocol.JobInfo
	if err := c.doJSON(ctx, http.MethodPost, "/v1/jobs", req, &resp); err != nil {
		return protocol.JobInfo{}, err
	}
	return resp, nil
}

// GetJob calls GET /v1/jobs/{id} to query job status and metadata.
func (c *Client) GetJob(ctx context.Context, jobID string) (protocol.JobInfo, error) {
	if strings.TrimSpace(jobID) == "" {
		return protocol.JobInfo{}, errors.New("job_id is required")
	}
	var resp protocol.JobInfo
	if err := c.doJSON(ctx, http.MethodGet, "/v1/jobs/"+url.PathEscape(jobID), nil, &resp); err != nil {
		return protocol.JobInfo{}, err
	}
	return resp, nil
}

// GetJobLogs calls GET /v1/jobs/{id}/logs with offset/limit/tail_lines/wait_ms pagination.
func (c *Client) GetJobLogs(ctx context.Context, jobID string, offset int64, limit, tailLines, waitMs int) (protocol.JobLogsResponse, error) {
	if strings.TrimSpace(jobID) == "" {
		return protocol.JobLogsResponse{}, errors.New("job_id is required")
	}
	q := url.Values{}
	if offset > 0 {
		q.Set("offset", strconv.FormatInt(offset, 10))
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	if tailLines > 0 {
		q.Set("tail_lines", strconv.Itoa(tailLines))
	}
	if waitMs > 0 {
		q.Set("wait_ms", strconv.Itoa(waitMs))
	}
	endpoint := "/v1/jobs/" + url.PathEscape(jobID) + "/logs"
	if encoded := q.Encode(); encoded != "" {
		endpoint += "?" + encoded
	}
	var resp protocol.JobLogsResponse
	if err := c.doJSON(ctx, http.MethodGet, endpoint, nil, &resp); err != nil {
		return protocol.JobLogsResponse{}, err
	}
	return resp, nil
}

// CancelJob calls POST /v1/jobs/{id}/cancel to terminate a running job.
func (c *Client) CancelJob(ctx context.Context, jobID string) (protocol.JobInfo, error) {
	if strings.TrimSpace(jobID) == "" {
		return protocol.JobInfo{}, errors.New("job_id is required")
	}
	var resp protocol.JobInfo
	if err := c.doJSON(ctx, http.MethodPost, "/v1/jobs/"+url.PathEscape(jobID)+"/cancel", nil, &resp); err != nil {
		return protocol.JobInfo{}, err
	}
	return resp, nil
}

// ListFiles calls GET /v1/workspaces/{id}/files to discover remote files/bundles matching glob.
func (c *Client) ListFiles(ctx context.Context, workspaceID, glob string) ([]protocol.WorkspaceFileInfo, error) {
	if err := security.ValidateWorkspaceID(workspaceID); err != nil {
		return nil, err
	}
	endpoint := fmt.Sprintf("/v1/workspaces/%s/files", url.PathEscape(workspaceID))
	if strings.TrimSpace(glob) != "" {
		endpoint += "?glob=" + url.QueryEscape(glob)
	}
	var resp []protocol.WorkspaceFileInfo
	if err := c.doJSON(ctx, http.MethodGet, endpoint, nil, &resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// PullArtifact downloads remotePath from workspaceID to destPath on Windows after enforcing
// ValidateWindowsWritePath containment and overwrite protection, writing atomically and computing SHA-256.
func (c *Client) PullArtifact(
	ctx context.Context,
	workspaceID, remotePath, archiveMode, destPath, workspacePath string,
	overwrite bool,
) (protocol.ArtifactMeta, error) {
	if err := security.ValidateWorkspaceID(workspaceID); err != nil {
		return protocol.ArtifactMeta{}, err
	}
	if strings.TrimSpace(remotePath) == "" {
		return protocol.ArtifactMeta{}, errors.New("remote_path is required")
	}

	q := url.Values{}
	q.Set("path", remotePath)
	if strings.TrimSpace(archiveMode) != "" {
		q.Set("archive", archiveMode)
	}
	endpoint := fmt.Sprintf("/v1/workspaces/%s/artifacts?%s", url.PathEscape(workspaceID), q.Encode())

	resolvedDest, written, shaHex, hdr, err := c.downloadGuardedFile(
		ctx,
		endpoint,
		destPath,
		workspacePath,
		overwrite,
		fmt.Sprintf("download artifact %q", remotePath),
	)
	if err != nil {
		return protocol.ArtifactMeta{}, err
	}

	archived := strings.EqualFold(strings.TrimSpace(hdr.Get("X-Mac-Agent-Archived")), "true")
	return protocol.ArtifactMeta{
		Path:      remotePath,
		LocalPath: resolvedDest,
		Size:      written,
		SHA256:    shaHex,
		Archived:  archived,
	}, nil
}

func (c *Client) downloadGuardedFile(
	ctx context.Context,
	endpoint, destPath, workspacePath string,
	overwrite bool,
	opLabel string,
) (resolvedDest string, written int64, shaHex string, hdr http.Header, err error) {
	wsPath, err := validateAbsWorkspacePath(workspacePath, false)
	if err != nil {
		return "", 0, "", nil, err
	}

	resolvedDest, err = security.ValidateWindowsWritePath(destPath, wsPath, c.cfg.AllowedOutputDirs, overwrite)
	if err != nil {
		return "", 0, "", nil, err
	}

	resp, err := c.doRequest(ctx, http.MethodGet, endpoint, nil, "")
	if err != nil {
		return "", 0, "", nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", 0, "", nil, decodeHTTPError(resp)
	}

	written, shaHex, err = writeReaderAtomically(resolvedDest, overwrite, resp.Body, opLabel)
	if err != nil {
		return "", 0, "", nil, err
	}
	return resolvedDest, written, shaHex, resp.Header, nil
}

// SimList calls GET /v1/simulators to list available Apple simulators.
func (c *Client) SimList(ctx context.Context) ([]protocol.SimulatorDevice, error) {
	var resp []protocol.SimulatorDevice
	if err := c.doJSON(ctx, http.MethodGet, "/v1/simulators", nil, &resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// SimBoot calls POST /v1/simulators/{udid}/boot to boot a simulator headlessly.
func (c *Client) SimBoot(ctx context.Context, udid string) error {
	if strings.TrimSpace(udid) == "" {
		return errors.New("simulator udid is required")
	}
	return c.doJSON(ctx, http.MethodPost, "/v1/simulators/"+url.PathEscape(udid)+"/boot", nil, nil)
}

// SimShutdown calls POST /v1/simulators/{udid}/shutdown to shut down a simulator.
func (c *Client) SimShutdown(ctx context.Context, udid string) error {
	if strings.TrimSpace(udid) == "" {
		return errors.New("simulator udid is required")
	}
	return c.doJSON(ctx, http.MethodPost, "/v1/simulators/"+url.PathEscape(udid)+"/shutdown", nil, nil)
}

// SimInstall calls POST /v1/simulators/{udid}/install to install a workspace-contained .app bundle.
func (c *Client) SimInstall(ctx context.Context, udid, workspaceID, appPath string) error {
	if strings.TrimSpace(udid) == "" {
		return errors.New("simulator udid is required")
	}
	if err := security.ValidateWorkspaceID(workspaceID); err != nil {
		return err
	}
	if strings.TrimSpace(appPath) == "" {
		return errors.New("app_path is required")
	}
	req := protocol.SimInstallRequest{
		WorkspaceID: workspaceID,
		AppPath:     appPath,
	}
	return c.doJSON(ctx, http.MethodPost, "/v1/simulators/"+url.PathEscape(udid)+"/install", req, nil)
}

// SimLaunch calls POST /v1/simulators/{udid}/launch to launch an installed app on the simulator.
func (c *Client) SimLaunch(ctx context.Context, udid string, req protocol.SimLaunchRequest) (protocol.SimLaunchResponse, error) {
	if strings.TrimSpace(udid) == "" {
		return protocol.SimLaunchResponse{}, errors.New("simulator udid is required")
	}
	if strings.TrimSpace(req.BundleID) == "" {
		return protocol.SimLaunchResponse{}, errors.New("bundle_id is required")
	}
	var resp protocol.SimLaunchResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v1/simulators/"+url.PathEscape(udid)+"/launch", req, &resp); err != nil {
		return protocol.SimLaunchResponse{}, err
	}
	return resp, nil
}

// SimTerminate calls POST /v1/simulators/{udid}/terminate to terminate a running app on the simulator.
func (c *Client) SimTerminate(ctx context.Context, udid, bundleID string) error {
	if strings.TrimSpace(udid) == "" {
		return errors.New("simulator udid is required")
	}
	if strings.TrimSpace(bundleID) == "" {
		return errors.New("bundle_id is required")
	}
	body := struct {
		BundleID string `json:"bundle_id"`
	}{BundleID: bundleID}
	return c.doJSON(ctx, http.MethodPost, "/v1/simulators/"+url.PathEscape(udid)+"/terminate", body, nil)
}

// SimScreenshot calls GET /v1/simulators/{udid}/screenshot and returns raw PNG bytes.
// When saveTo is non-empty, it enforces ValidateWindowsWritePath and writes atomically.
func (c *Client) SimScreenshot(ctx context.Context, udid, saveTo, workspacePath string, overwrite bool) ([]byte, string, error) {
	if strings.TrimSpace(udid) == "" {
		return nil, "", errors.New("simulator udid is required")
	}
	return c.fetchGuardedPNG(
		ctx,
		"/v1/simulators/"+url.PathEscape(udid)+"/screenshot",
		saveTo,
		workspacePath,
		overwrite,
		"simulator returned empty screenshot",
	)
}

func (c *Client) fetchGuardedPNG(ctx context.Context, endpoint, saveTo, workspacePath string, overwrite bool, emptyMsg string) ([]byte, string, error) {
	wsPath, err := validateAbsWorkspacePath(workspacePath, false)
	if err != nil {
		return nil, "", err
	}

	var resolvedSaveTo string
	if strings.TrimSpace(saveTo) != "" {
		resolvedSaveTo, err = security.ValidateWindowsWritePath(saveTo, wsPath, c.cfg.AllowedOutputDirs, overwrite)
		if err != nil {
			return nil, "", err
		}
	}

	resp, err := c.doRequest(ctx, http.MethodGet, endpoint, nil, "")
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, "", decodeHTTPError(resp)
	}

	pngBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, "", fmt.Errorf("read screenshot body: %w", err)
	}
	if len(pngBytes) == 0 {
		return nil, "", errors.New(emptyMsg)
	}

	if resolvedSaveTo != "" {
		if err := writeBytesAtomically(resolvedSaveTo, overwrite, pngBytes); err != nil {
			return nil, "", err
		}
	}

	return pngBytes, resolvedSaveTo, nil
}

// SimLogs calls GET /v1/simulators/{udid}/logs to retrieve simulator console logs and crash reports.
func (c *Client) SimLogs(ctx context.Context, udid, last, bundleID, processName string) (protocol.SimLogsResponse, error) {
	if strings.TrimSpace(udid) == "" {
		return protocol.SimLogsResponse{}, errors.New("simulator udid is required")
	}
	q := url.Values{}
	if strings.TrimSpace(last) != "" {
		q.Set("last", strings.TrimSpace(last))
	}
	if strings.TrimSpace(bundleID) != "" {
		q.Set("bundle_id", strings.TrimSpace(bundleID))
	}
	if strings.TrimSpace(processName) != "" {
		q.Set("process_name", strings.TrimSpace(processName))
	}
	endpoint := "/v1/simulators/" + url.PathEscape(udid) + "/logs"
	if encoded := q.Encode(); encoded != "" {
		endpoint += "?" + encoded
	}
	var resp protocol.SimLogsResponse
	if err := c.doJSON(ctx, http.MethodGet, endpoint, nil, &resp); err != nil {
		return protocol.SimLogsResponse{}, err
	}
	return resp, nil
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody, dst any) error {
	var bodyReader io.Reader
	var contentType string
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("marshal request body: %w", err)
		}
		bodyReader = bytes.NewReader(raw)
		contentType = "application/json"
	}

	resp, err := c.doRequest(ctx, method, path, bodyReader, contentType)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return decodeHTTPError(resp)
	}
	if dst != nil {
		if err := json.NewDecoder(resp.Body).Decode(dst); err != nil {
			return fmt.Errorf("decode response from %s %s: %w", method, path, err)
		}
	}
	return nil
}

func (c *Client) doRequest(ctx context.Context, method, path string, body io.Reader, contentType string) (*http.Response, error) {
	if c.baseURL == "" {
		return nil, errors.New("mac-agent client URL is not configured")
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return nil, fmt.Errorf("create request %s %s: %w", method, path, err)
	}
	if !c.cfg.NoAuth && strings.TrimSpace(c.cfg.Token) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(c.cfg.Token))
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if lid := leaseIDFromContext(ctx); lid != "" {
		req.Header.Set(lease.HeaderName, lid)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, path, err)
	}
	return resp, nil
}

func decodeHTTPError(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	httpErr := &HTTPError{
		StatusCode: resp.StatusCode,
		RawBody:    string(body),
	}
	var apiErr protocol.APIError
	if len(body) > 0 && json.Unmarshal(body, &apiErr) == nil && (apiErr.Code != "" || apiErr.Message != "") {
		httpErr.APIError = apiErr
	}
	return httpErr
}

func writeBytesAtomically(resolvedDest string, overwrite bool, data []byte) error {
	_, _, err := writeFileAtomically(resolvedDest, overwrite, func(w io.Writer) (int64, string, error) {
		n, writeErr := w.Write(data)
		if writeErr != nil {
			return int64(n), "", fmt.Errorf("write file %q: %w", resolvedDest, writeErr)
		}
		return int64(n), "", nil
	})
	return err
}

func writeReaderAtomically(resolvedDest string, overwrite bool, r io.Reader, opLabel string) (int64, string, error) {
	return writeFileAtomically(resolvedDest, overwrite, func(w io.Writer) (int64, string, error) {
		h := sha256.New()
		mw := io.MultiWriter(w, h)
		n, copyErr := io.Copy(mw, r)
		if copyErr != nil {
			return n, "", fmt.Errorf("%s: %w", opLabel, copyErr)
		}
		return n, hex.EncodeToString(h.Sum(nil)), nil
	})
}

func writeFileAtomically(resolvedDest string, overwrite bool, writeFn func(io.Writer) (int64, string, error)) (int64, string, error) {
	parentDir := filepath.Dir(resolvedDest)
	if err := os.MkdirAll(parentDir, 0o755); err != nil {
		return 0, "", fmt.Errorf("create destination directory %q: %w", parentDir, err)
	}

	tmp, err := os.CreateTemp(parentDir, ".macagent-tmp-*")
	if err != nil {
		return 0, "", fmt.Errorf("create temp file in %q: %w", parentDir, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	n, meta, err := writeFn(tmp)
	if err != nil {
		return 0, "", err
	}
	if err := tmp.Sync(); err != nil {
		return 0, "", fmt.Errorf("sync temp file %q: %w", tmpPath, err)
	}
	if err := tmp.Close(); err != nil {
		return 0, "", fmt.Errorf("close temp file %q: %w", tmpPath, err)
	}

	if !overwrite {
		if _, statErr := os.Lstat(resolvedDest); statErr == nil {
			return 0, "", fmt.Errorf("destination file %q already exists and overwrite is false", resolvedDest)
		}
	}

	if err := os.Rename(tmpPath, resolvedDest); err != nil {
		return 0, "", fmt.Errorf("rename temp file to %q: %w", resolvedDest, err)
	}
	cleanup = false
	return n, meta, nil
}

func validateAbsWorkspacePath(workspacePath string, required bool) (string, error) {
	trimmed := strings.TrimSpace(workspacePath)
	if trimmed == "" {
		if required {
			return "", errors.New("workspace_path is required")
		}
		return "", nil
	}
	if !filepath.IsAbs(trimmed) {
		return "", fmt.Errorf("workspace_path %q must be an absolute path", workspacePath)
	}
	return trimmed, nil
}

func resolveWorkspaceID(workspaceID, workspacePath string) (string, error) {
	wsID := strings.TrimSpace(workspaceID)
	if wsID != "" {
		if err := security.ValidateWorkspaceID(wsID); err != nil {
			return "", err
		}
		return wsID, nil
	}
	if strings.TrimSpace(workspacePath) == "" {
		return "", errors.New("workspace_id or workspace_path is required")
	}
	return security.DeriveWorkspaceID(workspacePath), nil
}

func mergeGlobs(base, extra []string) []string {
	if len(base) == 0 && len(extra) == 0 {
		return nil
	}
	out := make([]string, 0, len(base)+len(extra))
	out = append(out, base...)
	out = append(out, extra...)
	return out
}
