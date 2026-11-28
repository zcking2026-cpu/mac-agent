package daemon

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/mac-agent/mac-agent/internal/config"
	"github.com/mac-agent/mac-agent/internal/jobs"
	"github.com/mac-agent/mac-agent/internal/lease"
	"github.com/mac-agent/mac-agent/internal/protocol"
	"github.com/mac-agent/mac-agent/internal/security"
	"github.com/mac-agent/mac-agent/internal/simulator"
	"github.com/mac-agent/mac-agent/internal/syncer"
)

const maxJSONRequestBytes = 32 << 20

type server struct {
	cfg        config.DaemonConfig
	store      *syncer.Store
	jobMgr     *jobs.Manager
	locks      *jobs.LockManager
	sim        simulator.SimulatorDriver
	sys        SysInfoProvider
	v2         V2Deps
	leases     *lease.Manager
	upgrader   *Upgrader
	instanceID string
}

// NewServer constructs the V1-compatible authenticated HTTP API handler for mac-agentd.
func NewServer(
	cfg config.DaemonConfig,
	store *syncer.Store,
	jobMgr *jobs.Manager,
	locks *jobs.LockManager,
	sim simulator.SimulatorDriver,
	sys SysInfoProvider,
) http.Handler {
	return NewServerWithDeps(cfg, store, jobMgr, locks, sim, sys, V2Deps{})
}

// NewServerWithDeps constructs the authenticated HTTP API handler with optional V2/V3 subsystems.
func NewServerWithDeps(
	cfg config.DaemonConfig,
	store *syncer.Store,
	jobMgr *jobs.Manager,
	locks *jobs.LockManager,
	sim simulator.SimulatorDriver,
	sys SysInfoProvider,
	v2 V2Deps,
) http.Handler {
	if sys == nil {
		if v2.EnvStore != nil {
			sys = NewHostSysInfoProviderWithEnvStore(Version, cfg.WorkspaceRoot, false, v2.EnvStore)
		} else {
			sys = NewHostSysInfoProvider(Version, cfg.WorkspaceRoot, false, nil)
		}
	}
	if jobMgr != nil {
		jobMgr.SetBlockSudo(cfg.IsSudoBlocked())
		if cfg.MaxConcurrentJobs > 0 {
			jobMgr.SetQueueConfig(cfg.MaxConcurrentJobs, cfg.MaxQueuedJobs, cfg.MaxQueueWaitSec)
		}
	}
	if v2.Leases == nil {
		v2.Leases = lease.NewManager(cfg.DefaultLeaseTTLSec, cfg.MaxLeaseTTLSec)
	}
	if v2.Upgrader == nil {
		v2.Upgrader = NewUpgrader(cfg, nil)
	}
	instanceID := strings.TrimSpace(v2.InstanceID)
	if instanceID == "" {
		instanceID = generateInstanceID()
	}

	s := &server{
		cfg:        cfg,
		store:      store,
		jobMgr:     jobMgr,
		locks:      locks,
		sim:        sim,
		sys:        sys,
		v2:         v2,
		leases:     v2.Leases,
		upgrader:   v2.Upgrader,
		instanceID: instanceID,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", s.handleHealth)
	mux.HandleFunc("GET /v1/info", s.handleInfo)

	mux.HandleFunc("POST /v1/workspaces/{id}/sync/plan", s.handleSyncPlan)
	mux.HandleFunc("POST /v1/workspaces/{id}/sync/apply", s.handleSyncApply)
	mux.HandleFunc("GET /v1/workspaces/{id}/files", s.handleListFiles)
	mux.HandleFunc("GET /v1/workspaces/{id}/artifacts", s.handlePullArtifact)

	mux.HandleFunc("POST /v1/jobs", s.handleStartJob)
	mux.HandleFunc("GET /v1/jobs/{id}", s.handleGetJob)
	mux.HandleFunc("GET /v1/jobs/{id}/logs", s.handleGetJobLogs)
	mux.HandleFunc("POST /v1/jobs/{id}/cancel", s.handleCancelJob)

	mux.HandleFunc("GET /v1/simulators", s.handleSimList)
	mux.HandleFunc("POST /v1/simulators/{udid}/boot", s.handleSimBoot)
	mux.HandleFunc("POST /v1/simulators/{udid}/shutdown", s.handleSimShutdown)
	mux.HandleFunc("POST /v1/simulators/{udid}/install", s.handleSimInstall)
	mux.HandleFunc("POST /v1/simulators/{udid}/launch", s.handleSimLaunch)
	mux.HandleFunc("POST /v1/simulators/{udid}/terminate", s.handleSimTerminate)
	mux.HandleFunc("GET /v1/simulators/{udid}/screenshot", s.handleSimScreenshot)
	mux.HandleFunc("GET /v1/simulators/{udid}/logs", s.handleSimLogs)

	s.registerV2Routes(mux)
	s.registerV3Routes(mux)

	handler := s.restartGuardMiddleware(mux)
	if cfg.AllowNoAuth {
		return handler
	}
	return security.BearerAuthMiddleware(cfg.Token, handler)
}

func generateInstanceID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("inst_%016x", time.Now().UTC().UnixNano())
	}
	return "inst_" + hex.EncodeToString(b[:])
}

func (s *server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, protocol.HealthResponse{
		OK:         true,
		Version:    Version,
		InstanceID: s.instanceID,
	})
}

func (s *server) handleInfo(w http.ResponseWriter, r *http.Request) {
	info := s.sys.Collect(r.Context())
	if info.Version == "" {
		info.Version = Version
	}
	if info.WorkspaceRoot == "" {
		info.WorkspaceRoot = s.cfg.WorkspaceRoot
	}
	if s.jobMgr != nil {
		info.ActiveJobs = s.jobMgr.ActiveJobs()
		info.QueuedJobs = s.jobMgr.QueuedJobs()
		cs := s.jobMgr.ConcurrencyStatus()
		info.Concurrency = &cs
	} else if info.ActiveJobs == nil {
		info.ActiveJobs = []protocol.JobInfo{}
	}
	if s.leases != nil {
		info.ActiveLeases = s.leases.List()
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *server) handleSyncPlan(w http.ResponseWriter, r *http.Request) {
	wsID := r.PathValue("id")
	if err := security.ValidateWorkspaceID(wsID); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_workspace_id", err.Error(), nil)
		return
	}

	var req protocol.SyncPlanRequest
	if err := decodeJSONBody(w, r, maxJSONRequestBytes, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}

	release, ok := s.tryAcquireSyncLock(w, wsID)
	if !ok {
		return
	}
	defer release()

	if s.store == nil {
		writeAPIError(w, http.StatusInternalServerError, "sync_unavailable", "sync store is not configured", nil)
		return
	}
	resp, err := s.store.Plan(wsID, req)
	if err != nil {
		status := classifySyncPlanError(err)
		writeAPIError(w, status, "sync_plan_failed", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handleSyncApply(w http.ResponseWriter, r *http.Request) {
	wsID := r.PathValue("id")
	if err := security.ValidateWorkspaceID(wsID); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_workspace_id", err.Error(), nil)
		return
	}

	planID := strings.TrimSpace(r.URL.Query().Get("plan_id"))
	if planID == "" {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "plan_id query parameter is required", nil)
		return
	}
	if r.Body == nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "gzipped tar body is required", nil)
		return
	}

	release, ok := s.tryAcquireSyncLock(w, wsID)
	if !ok {
		return
	}
	defer release()

	if s.store == nil {
		writeAPIError(w, http.StatusInternalServerError, "sync_unavailable", "sync store is not configured", nil)
		return
	}
	res, err := s.store.Apply(wsID, planID, r.Body)
	if err != nil {
		status := classifySyncApplyError(err)
		writeAPIError(w, status, "sync_apply_failed", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *server) handleListFiles(w http.ResponseWriter, r *http.Request) {
	wsID := r.PathValue("id")
	globPattern := r.URL.Query().Get("glob")
	files, err := ListWorkspaceFiles(s.cfg.WorkspaceRoot, wsID, globPattern)
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, files)
}

func (s *server) handlePullArtifact(w http.ResponseWriter, r *http.Request) {
	wsID := r.PathValue("id")
	relPath := r.URL.Query().Get("path")
	archiveMode := r.URL.Query().Get("archive")
	if herr := ServeArtifact(w, r, s.cfg.WorkspaceRoot, wsID, relPath, archiveMode, s.cfg.MaxArtifactBytes); herr != nil {
		writeAPIError(w, herr.status, herr.code, herr.message, nil)
	}
}

func (s *server) handleStartJob(w http.ResponseWriter, r *http.Request) {
	var req protocol.JobStartRequest
	if err := decodeJSONBody(w, r, maxJSONRequestBytes, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}
	if err := security.ValidateWorkspaceID(req.WorkspaceID); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_workspace_id", err.Error(), nil)
		return
	}
	if s.jobMgr == nil {
		writeAPIError(w, http.StatusInternalServerError, "jobs_unavailable", "job manager is not configured", nil)
		return
	}

	info, err := s.jobMgr.Start(r.Context(), req)
	if err != nil {
		if errors.Is(err, jobs.ErrSudoBlocked) {
			writeAPIError(w, http.StatusForbidden, "sudo_blocked", err.Error(), nil)
			return
		}
		if writeQueueErrorIfAny(w, err) {
			return
		}
		if writeWorkspaceBusyIfLocked(w, err) {
			return
		}
		status := classifyJobStartError(err)
		writeAPIError(w, status, "job_start_failed", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *server) handleGetJob(w http.ResponseWriter, r *http.Request) {
	if s.jobMgr == nil {
		writeAPIError(w, http.StatusInternalServerError, "jobs_unavailable", "job manager is not configured", nil)
		return
	}
	jobID := r.PathValue("id")
	info, err := s.jobMgr.Get(jobID)
	if err != nil {
		if errors.Is(err, jobs.ErrJobNotFound) {
			writeAPIError(w, http.StatusNotFound, "not_found", err.Error(), nil)
			return
		}
		writeAPIError(w, http.StatusInternalServerError, "job_lookup_failed", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *server) handleGetJobLogs(w http.ResponseWriter, r *http.Request) {
	if s.jobMgr == nil {
		writeAPIError(w, http.StatusInternalServerError, "jobs_unavailable", "job manager is not configured", nil)
		return
	}
	jobID := r.PathValue("id")
	q := r.URL.Query()

	offset, err := parseNonNegInt64(q.Get("offset"), "offset")
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}
	limit, err := parseNonNegInt(q.Get("limit"), "limit")
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}
	tailLines, err := parseNonNegInt(q.Get("tail_lines"), "tail_lines")
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}
	waitMs, err := parseNonNegInt(q.Get("wait_ms"), "wait_ms")
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}

	resp, err := s.jobMgr.ReadLogs(r.Context(), jobID, offset, limit, tailLines, waitMs)
	if err != nil {
		if errors.Is(err, jobs.ErrJobNotFound) {
			writeAPIError(w, http.StatusNotFound, "not_found", err.Error(), nil)
			return
		}
		writeAPIError(w, http.StatusInternalServerError, "job_logs_failed", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handleCancelJob(w http.ResponseWriter, r *http.Request) {
	if s.jobMgr == nil {
		writeAPIError(w, http.StatusInternalServerError, "jobs_unavailable", "job manager is not configured", nil)
		return
	}
	jobID := r.PathValue("id")
	info, err := s.jobMgr.Cancel(jobID)
	if err != nil {
		if errors.Is(err, jobs.ErrJobNotFound) {
			writeAPIError(w, http.StatusNotFound, "not_found", err.Error(), nil)
			return
		}
		writeAPIError(w, http.StatusInternalServerError, "job_cancel_failed", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *server) handleSimList(w http.ResponseWriter, r *http.Request) {
	if s.sim == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "simulator_unavailable", "simulator driver is not configured", nil)
		return
	}
	devices, err := s.sim.List(r.Context())
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "simulator_error", err.Error(), nil)
		return
	}
	if devices == nil {
		devices = []protocol.SimulatorDevice{}
	}
	writeJSON(w, http.StatusOK, devices)
}

func (s *server) handleSimBoot(w http.ResponseWriter, r *http.Request) {
	udid, ok := s.requireSimAndUDID(w, r)
	if !ok {
		return
	}
	udid, ok = s.resolveAndCheckSimLease(w, r, udid, true)
	if !ok {
		return
	}
	if err := s.sim.Boot(r.Context(), udid); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "simulator_error", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "udid": udid})
}

func (s *server) handleSimShutdown(w http.ResponseWriter, r *http.Request) {
	udid, ok := s.requireSimAndUDID(w, r)
	if !ok {
		return
	}
	udid, ok = s.resolveAndCheckSimLease(w, r, udid, true)
	if !ok {
		return
	}
	if err := s.sim.Shutdown(r.Context(), udid); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "simulator_error", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "udid": udid})
}

func (s *server) handleSimInstall(w http.ResponseWriter, r *http.Request) {
	udid, ok := s.requireSimAndUDID(w, r)
	if !ok {
		return
	}
	var req protocol.SimInstallRequest
	if err := decodeJSONBody(w, r, maxJSONRequestBytes, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}
	udid, ok = s.resolveAndCheckSimLease(w, r, udid, true)
	if !ok {
		return
	}
	resolvedAppPath, herr := resolveContainedWorkspacePath(s.cfg.WorkspaceRoot, req.WorkspaceID, req.AppPath, "invalid_app_path", "app_path")
	if herr != nil {
		writeAPIError(w, herr.status, herr.code, herr.message, nil)
		return
	}

	if err := s.sim.Install(r.Context(), udid, resolvedAppPath); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "simulator_error", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"udid":     udid,
		"app_path": resolvedAppPath,
	})
}

func (s *server) handleSimLaunch(w http.ResponseWriter, r *http.Request) {
	udid, ok := s.requireSimAndUDID(w, r)
	if !ok {
		return
	}
	var req protocol.SimLaunchRequest
	if err := decodeJSONBody(w, r, maxJSONRequestBytes, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}
	if strings.TrimSpace(req.BundleID) == "" {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "bundle_id is required", nil)
		return
	}
	udid, ok = s.resolveAndCheckSimLease(w, r, udid, true)
	if !ok {
		return
	}
	resp, err := s.sim.Launch(r.Context(), udid, req)
	if err != nil {
		writeAPIError(w, classifySimulatorError(err), "simulator_error", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

type simTerminateRequest struct {
	BundleID string `json:"bundle_id"`
}

func (s *server) handleSimTerminate(w http.ResponseWriter, r *http.Request) {
	udid, ok := s.requireSimAndUDID(w, r)
	if !ok {
		return
	}
	var req simTerminateRequest
	if err := decodeJSONBody(w, r, maxJSONRequestBytes, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}
	if strings.TrimSpace(req.BundleID) == "" {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "bundle_id is required", nil)
		return
	}
	udid, ok = s.resolveAndCheckSimLease(w, r, udid, true)
	if !ok {
		return
	}
	if err := s.sim.Terminate(r.Context(), udid, req.BundleID); err != nil {
		writeAPIError(w, classifySimulatorError(err), "simulator_error", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"udid":      udid,
		"bundle_id": req.BundleID,
	})
}

func (s *server) handleSimScreenshot(w http.ResponseWriter, r *http.Request) {
	udid, ok := s.requireSimAndUDID(w, r)
	if !ok {
		return
	}
	udid, ok = s.resolveAndCheckSimLease(w, r, udid, false)
	if !ok {
		return
	}
	pngData, err := s.sim.Screenshot(r.Context(), udid)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "simulator_error", err.Error(), nil)
		return
	}
	writePNGResponse(w, r, pngData)
}

func (s *server) handleSimLogs(w http.ResponseWriter, r *http.Request) {
	udid, ok := s.requireSimAndUDID(w, r)
	if !ok {
		return
	}
	udid, ok = s.resolveAndCheckSimLease(w, r, udid, false)
	if !ok {
		return
	}
	q := r.URL.Query()
	resp, err := s.sim.Logs(r.Context(), udid, simulator.SimLogsRequest{
		Last:        q.Get("last"),
		BundleID:    q.Get("bundle_id"),
		ProcessName: q.Get("process_name"),
	})
	if err != nil {
		writeAPIError(w, classifySimulatorError(err), "simulator_error", err.Error(), nil)
		return
	}
	if resp.CrashReports == nil {
		resp.CrashReports = []protocol.CrashReportSummary{}
	}
	writeJSON(w, http.StatusOK, resp)
}

func handlePhase2NotImplemented(w http.ResponseWriter, _ *http.Request) {
	writeAPIError(
		w,
		http.StatusNotImplemented,
		"not_implemented",
		"Phase 2 physical device/signing support is not implemented yet",
		nil,
	)
}

func (s *server) tryAcquireSyncLock(w http.ResponseWriter, wsID string) (func(), bool) {
	if s.locks == nil {
		return func() {}, true
	}
	release, err := s.locks.TryAcquire(wsID, protocol.BlockingInfo{
		BlockingKind: "sync",
		Command:      "sync",
		StartedAt:    time.Now().UTC(),
	})
	if err != nil {
		if writeWorkspaceBusyIfLocked(w, err) {
			return nil, false
		}
		writeAPIError(w, http.StatusBadRequest, "invalid_workspace_id", err.Error(), nil)
		return nil, false
	}
	return release, true
}

func (s *server) requireSimAndUDID(w http.ResponseWriter, r *http.Request) (string, bool) {
	if s.sim == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "simulator_unavailable", "simulator driver is not configured", nil)
		return "", false
	}
	udid := r.PathValue("udid")
	if err := simulator.ValidateUDID(udid); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_udid", err.Error(), nil)
		return "", false
	}
	return udid, true
}

func writeWorkspaceBusyIfLocked(w http.ResponseWriter, err error) bool {
	var busyErr *jobs.WorkspaceBusyError
	if !errors.As(err, &busyErr) {
		return false
	}
	writeAPIError(w, http.StatusConflict, "workspace_busy", busyErr.Error(), map[string]any{
		"blocking": busyErr.Blocking,
	})
	return true
}

func writeHTTPError(w http.ResponseWriter, err error) {
	var herr *httpError
	if errors.As(err, &herr) {
		writeAPIError(w, herr.status, herr.code, herr.message, nil)
		return
	}
	writeAPIError(w, http.StatusInternalServerError, "internal_error", err.Error(), nil)
}

func writeAPIError(w http.ResponseWriter, status int, code, message string, details map[string]any) {
	writeJSON(w, status, protocol.APIError{
		Code:    code,
		Message: message,
		Details: details,
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) error {
	if r.Body == nil {
		return errors.New("request body is required")
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBytes))
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("request body must contain a single JSON object")
	}
	return nil
}

func parseNonNegInt(raw, name string) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < 0 {
		return 0, errors.New(name + " must be a non-negative integer")
	}
	return v, nil
}

func parseNonNegInt64(raw, name string) (int64, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v < 0 {
		return 0, errors.New(name + " must be a non-negative integer")
	}
	return v, nil
}

func classifySyncPlanError(err error) int {
	msg := err.Error()
	if strings.Contains(msg, "invalid ") ||
		strings.Contains(msg, "duplicate ") ||
		strings.Contains(msg, "escapes workspace") {
		return http.StatusBadRequest
	}
	return http.StatusInternalServerError
}

func classifySyncApplyError(err error) int {
	msg := err.Error()
	badTokens := []string{
		"plan_id",
		"tar ",
		"gzip",
		"invalid ",
		"duplicate ",
		"containment",
		"refusing to overwrite",
		"incomplete tar",
		"negative tar",
		"required",
	}
	for _, tok := range badTokens {
		if strings.Contains(msg, tok) {
			return http.StatusBadRequest
		}
	}
	return http.StatusInternalServerError
}

func classifyJobStartError(err error) int {
	if errors.Is(err, os.ErrNotExist) {
		return http.StatusBadRequest
	}
	msg := err.Error()
	badTokens := []string{
		"either command or argv",
		"mutually exclusive",
		"argv[0]",
		"invalid workspace",
		"invalid subdir",
		"is not a directory",
		"subdir ",
		"cwd ",
	}
	for _, tok := range badTokens {
		if strings.Contains(msg, tok) {
			return http.StatusBadRequest
		}
	}
	return http.StatusInternalServerError
}

func classifySimulatorError(err error) int {
	msg := err.Error()
	if strings.Contains(msg, "invalid ") ||
		strings.Contains(msg, "must not be empty") ||
		strings.Contains(msg, "contains NUL") ||
		strings.Contains(msg, "disallowed characters") {
		return http.StatusBadRequest
	}
	return http.StatusInternalServerError
}
