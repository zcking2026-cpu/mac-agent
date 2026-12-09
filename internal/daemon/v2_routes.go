package daemon

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/mac-agent/mac-agent/internal/desktop"
	"github.com/mac-agent/mac-agent/internal/device"
	"github.com/mac-agent/mac-agent/internal/envmgr"
	"github.com/mac-agent/mac-agent/internal/jobs"
	"github.com/mac-agent/mac-agent/internal/lease"
	"github.com/mac-agent/mac-agent/internal/protocol"
	"github.com/mac-agent/mac-agent/internal/recording"
	"github.com/mac-agent/mac-agent/internal/security"
	"github.com/mac-agent/mac-agent/internal/signing"
	"github.com/mac-agent/mac-agent/internal/simulator"
)

const (
	hostExecLockKey                 = "__host_exec__"
	defaultDesktopResponsibleBinary = "~/.local/bin/mac-agentd"
)

// V2Deps holds optional V2 and V3 subsystem drivers wired into NewServerWithDeps.
type V2Deps struct {
	EnvStore   *jobs.EnvStore
	Audit      *security.AuditLogger
	Doctor     *envmgr.Doctor
	Installer  *envmgr.Installer
	SimUI      simulator.SimUIDriver
	SimDebug   simulator.SimDebugDriver
	Recordings *recording.Manager
	Devices    device.Driver
	Signing    signing.Manager
	Desktop    desktop.Driver
	Leases     *lease.Manager
	Upgrader   *Upgrader
	InstanceID string
}

func (s *server) registerV2Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/env/doctor", s.handleEnvDoctor)
	mux.HandleFunc("POST /v1/env/install", s.handleEnvInstall)
	mux.HandleFunc("POST /v1/env/refresh", s.handleEnvRefresh)
	mux.HandleFunc("POST /v1/host/exec", s.handleHostExec)

	mux.HandleFunc("POST /v1/simulators/{udid}/ui", s.handleSimUI)
	mux.HandleFunc("POST /v1/simulators/{udid}/debug", s.handleSimDebug)
	mux.HandleFunc("POST /v1/simulators/{udid}/record/start", s.handleSimRecordStart)

	mux.HandleFunc("GET /v1/recordings/{id}", s.handleRecordingGet)
	mux.HandleFunc("POST /v1/recordings/{id}/stop", s.handleRecordingStop)
	mux.HandleFunc("GET /v1/recordings/{id}/download", s.handleRecordingDownload)
	mux.HandleFunc("GET /v1/recordings/{id}/frames", s.handleRecordingFrames)

	if s.v2.Devices != nil {
		mux.HandleFunc("GET /v1/devices", s.handleDeviceList)
		mux.HandleFunc("POST /v1/devices/{id}/install", s.handleDeviceInstall)
		mux.HandleFunc("POST /v1/devices/{id}/launch", s.handleDeviceLaunch)
		mux.HandleFunc("POST /v1/devices/{id}/terminate", s.handleDeviceTerminate)
		mux.HandleFunc("POST /v1/devices/{id}/copy-from", s.handleDeviceCopyFrom)
		mux.HandleFunc("GET /v1/devices/{id}/screenshot", s.handleDeviceScreenshot)
	} else {
		mux.HandleFunc("/v1/devices", handlePhase2NotImplemented)
		mux.HandleFunc("/v1/devices/", handlePhase2NotImplemented)
	}

	if s.v2.Signing != nil {
		mux.HandleFunc("GET /v1/signing/status", s.handleSigningStatus)
		mux.HandleFunc("POST /v1/signing/keychain/create", s.handleSigningCreateKeychain)
		mux.HandleFunc("POST /v1/signing/keychain/unlock", s.handleSigningUnlockKeychain)
		mux.HandleFunc("POST /v1/signing/keychain/lock", s.handleSigningLockKeychain)
	} else {
		mux.HandleFunc("/v1/signing", handlePhase2NotImplemented)
		mux.HandleFunc("/v1/signing/", handlePhase2NotImplemented)
	}

	mux.HandleFunc("GET /v1/desktop/windows", s.handleDesktopWindows)
	mux.HandleFunc("GET /v1/desktop/screenshot", s.handleDesktopScreenshot)
	mux.HandleFunc("POST /v1/desktop/record/start", s.handleDesktopRecordStart)
	mux.HandleFunc("POST /v1/desktop/ui-tree", s.handleDesktopUITree)
	mux.HandleFunc("POST /v1/desktop/control", s.handleDesktopControl)
}

func (s *server) handleEnvDoctor(w http.ResponseWriter, r *http.Request) {
	if s.v2.Doctor == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "env_doctor_unavailable", "environment doctor is not configured", nil)
		return
	}
	resp := s.v2.Doctor.Inspect(r.Context())
	if resp.Toolchains.RustupTargets == nil {
		resp.Toolchains.RustupTargets = []string{}
	}
	if resp.Simulators.Runtimes == nil {
		resp.Simulators.Runtimes = []string{}
	}
	if resp.Issues == nil {
		resp.Issues = []protocol.EnvIssue{}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handleEnvInstall(w http.ResponseWriter, r *http.Request) {
	if s.v2.Installer == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "env_installer_unavailable", "environment installer is not configured", nil)
		return
	}
	var req protocol.EnvInstallRequest
	if err := decodeJSONBody(w, r, maxJSONRequestBytes, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}

	info, err := s.v2.Installer.Install(r.Context(), req)
	if err != nil {
		var missing *simulator.MissingDependencyError
		switch {
		case errors.As(err, &missing):
			writeMissingDependencyError(w, missing.Dependency, missing.Error(), missing.InstallHint)
		case errors.Is(err, envmgr.ErrEnvInstallDisabled):
			writeAPIError(w, http.StatusForbidden, "forbidden", err.Error(), nil)
		case errors.Is(err, jobs.ErrSudoBlocked):
			writeAPIError(w, http.StatusForbidden, "sudo_blocked", err.Error(), nil)
		case errors.Is(err, envmgr.ErrInvalidInstallRequest):
			writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		case writeQueueErrorIfAny(w, err):
		case writeWorkspaceBusyIfLocked(w, err):
		default:
			writeAPIError(w, http.StatusInternalServerError, "env_install_failed", err.Error(), nil)
		}
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *server) handleEnvRefresh(w http.ResponseWriter, _ *http.Request) {
	if s.v2.EnvStore == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "env_unavailable", "environment store is not configured", nil)
		return
	}
	refreshed := s.v2.EnvStore.Refresh()
	s.logAudit(security.AuditEntry{
		Action:  "env_refresh",
		Target:  "env_store",
		Outcome: "succeeded",
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"env_count": len(refreshed),
	})
}

func (s *server) handleHostExec(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	if !s.cfg.IsHostExecAllowed() {
		const msg = "host execution is disabled by daemon policy (allow_host_exec=false)"
		s.logAudit(security.AuditEntry{
			Action:  "host_exec",
			Target:  hostExecLockKey,
			Outcome: "denied",
			Error:   msg,
		})
		writeAPIError(w, http.StatusForbidden, "forbidden", msg, nil)
		return
	}

	var req protocol.HostExecRequest
	if err := decodeJSONBody(w, r, maxJSONRequestBytes, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}
	if s.jobMgr == nil {
		writeAPIError(w, http.StatusInternalServerError, "jobs_unavailable", "job manager is not configured", nil)
		return
	}

	target := strings.TrimSpace(req.Cwd)
	if target == "" {
		target = "$HOME"
	}

	info, err := s.jobMgr.StartHostJob(r.Context(), jobs.HostJobRequest{
		LockKey:        hostExecLockKey,
		Exclusive:      false,
		Cwd:            req.Cwd,
		Command:        req.Command,
		Argv:           req.Argv,
		Env:            req.Env,
		TimeoutSec:     req.TimeoutSec,
		WaitMs:         req.WaitMs,
		NonInteractive: true,
	})
	if err != nil {
		durationMs := time.Since(started).Milliseconds()
		switch {
		case errors.Is(err, jobs.ErrSudoBlocked):
			s.logAudit(security.AuditEntry{
				Action:     "host_exec",
				Target:     target,
				Command:    req.Command,
				Argv:       req.Argv,
				Outcome:    "denied",
				DurationMs: durationMs,
				Error:      err.Error(),
			})
			writeAPIError(w, http.StatusForbidden, "sudo_blocked", err.Error(), nil)
		case writeWorkspaceBusyIfLocked(w, err):
			s.logAudit(security.AuditEntry{
				Action:     "host_exec",
				Target:     target,
				Command:    req.Command,
				Argv:       req.Argv,
				Outcome:    "conflict",
				DurationMs: durationMs,
				Error:      err.Error(),
			})
		default:
			s.logAudit(security.AuditEntry{
				Action:     "host_exec",
				Target:     target,
				Command:    req.Command,
				Argv:       req.Argv,
				Outcome:    "failed",
				DurationMs: durationMs,
				Error:      err.Error(),
			})
			writeAPIError(w, classifyJobStartError(err), "host_exec_failed", err.Error(), nil)
		}
		return
	}

	outcome := string(info.Status)
	if info.Status == protocol.JobRunning {
		outcome = "started"
	}
	auditCmd := req.Command
	if len(req.Argv) == 0 && auditCmd == "" {
		auditCmd = info.Command
	}
	s.logAudit(security.AuditEntry{
		Action:     "host_exec",
		Target:     target,
		Command:    auditCmd,
		Argv:       req.Argv,
		Outcome:    outcome,
		ExitCode:   info.ExitCode,
		DurationMs: info.DurationMs,
	})
	writeJSON(w, http.StatusOK, info)
}

func (s *server) handleSimUI(w http.ResponseWriter, r *http.Request) {
	if s.v2.SimUI == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "sim_ui_unavailable", "simulator UI driver is not configured", nil)
		return
	}
	udid, ok := requireSimUDID(w, r)
	if !ok {
		return
	}
	var req protocol.SimUIRequest
	if err := decodeJSONBody(w, r, maxJSONRequestBytes, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}
	udid, ok = s.resolveAndCheckSimLease(w, r, udid, true)
	if !ok {
		return
	}

	resp, err := s.v2.SimUI.Execute(r.Context(), udid, req)
	if err != nil {
		writeSimulatorV2Error(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handleSimDebug(w http.ResponseWriter, r *http.Request) {
	if s.v2.SimDebug == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "sim_debug_unavailable", "simulator debug driver is not configured", nil)
		return
	}
	udid, ok := requireSimUDID(w, r)
	if !ok {
		return
	}
	var req protocol.SimDebugRequest
	if err := decodeJSONBody(w, r, maxJSONRequestBytes, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}
	udid, ok = s.resolveAndCheckSimLease(w, r, udid, true)
	if !ok {
		return
	}

	resp, err := s.v2.SimDebug.Execute(r.Context(), udid, req)
	if err != nil {
		writeSimulatorV2Error(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handleSimRecordStart(w http.ResponseWriter, r *http.Request) {
	if s.v2.Recordings == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "recordings_unavailable", "recording manager is not configured", nil)
		return
	}
	udid, ok := requireSimUDID(w, r)
	if !ok {
		return
	}
	var req protocol.RecordingStartRequest
	if err := decodeOptionalJSONBody(w, r, maxJSONRequestBytes, &req, false); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}
	udid, ok = s.resolveAndCheckSimLease(w, r, udid, true)
	if !ok {
		return
	}

	leaseKey := ""
	if !strings.EqualFold(udid, "booted") {
		leaseKey = "simulator:" + udid
	}
	info, err := s.v2.Recordings.StartSimulatorRecordingWithLease(r.Context(), udid, req.MaxDurationSec, leaseKey)
	if err != nil {
		writeRecordingStartError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *server) handleRecordingGet(w http.ResponseWriter, r *http.Request) {
	if s.v2.Recordings == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "recordings_unavailable", "recording manager is not configured", nil)
		return
	}
	recID := r.PathValue("id")
	info, err := s.v2.Recordings.Get(recID)
	if err != nil {
		if errors.Is(err, recording.ErrRecordingNotFound) {
			writeAPIError(w, http.StatusNotFound, "not_found", err.Error(), nil)
			return
		}
		writeAPIError(w, http.StatusInternalServerError, "recording_lookup_failed", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *server) handleRecordingStop(w http.ResponseWriter, r *http.Request) {
	if s.v2.Recordings == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "recordings_unavailable", "recording manager is not configured", nil)
		return
	}
	recID := r.PathValue("id")
	if s.leases != nil {
		if leaseKey, hasKey := s.v2.Recordings.LeaseKey(recID); hasKey {
			providedLease := strings.TrimSpace(r.Header.Get(lease.HeaderName))
			if err := s.leases.CheckAndTouchKey(leaseKey, providedLease); err != nil {
				writeLeaseError(w, err)
				return
			}
		}
	}
	info, err := s.v2.Recordings.Stop(r.Context(), recID)
	if err != nil {
		if errors.Is(err, recording.ErrRecordingNotFound) {
			writeAPIError(w, http.StatusNotFound, "not_found", err.Error(), nil)
			return
		}
		writeAPIError(w, http.StatusInternalServerError, "recording_stop_failed", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *server) handleRecordingDownload(w http.ResponseWriter, r *http.Request) {
	if s.v2.Recordings == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "recordings_unavailable", "recording manager is not configured", nil)
		return
	}
	recID := r.PathValue("id")
	filePath, _, err := s.v2.Recordings.FilePath(recID)
	if err != nil {
		switch {
		case errors.Is(err, recording.ErrRecordingNotFound):
			writeAPIError(w, http.StatusNotFound, "not_found", err.Error(), nil)
		case errors.Is(err, recording.ErrRecordingActive):
			writeAPIError(w, http.StatusConflict, "recording_active", err.Error(), nil)
		default:
			writeAPIError(w, http.StatusInternalServerError, "recording_failed", err.Error(), nil)
		}
		return
	}

	f, err := os.Open(filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeAPIError(w, http.StatusNotFound, "not_found", "recording file not found", nil)
			return
		}
		writeAPIError(w, http.StatusInternalServerError, "recording_open_failed", err.Error(), nil)
		return
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "recording_stat_failed", err.Error(), nil)
		return
	}
	if !st.Mode().IsRegular() {
		writeAPIError(w, http.StatusBadRequest, "invalid_recording", "recording artifact is not a regular file", nil)
		return
	}

	maxBytes := s.cfg.MaxArtifactBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxArtifactBytes
	}
	if st.Size() > maxBytes {
		writeAPIError(
			w,
			http.StatusRequestEntityTooLarge,
			"artifact_too_large",
			fmt.Sprintf("recording size %d exceeds max_artifact_bytes (%d)", st.Size(), maxBytes),
			nil,
		)
		return
	}

	baseName := sanitizeDispositionFilename(filepath.Base(filePath), recID+".mp4")
	w.Header().Set("Content-Type", "video/mp4")
	w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, baseName))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.CopyN(w, f, st.Size())
	}
}

func (s *server) handleRecordingFrames(w http.ResponseWriter, r *http.Request) {
	if s.v2.Recordings == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "recordings_unavailable", "recording manager is not configured", nil)
		return
	}
	recID := r.PathValue("id")
	count, err := parseNonNegInt(r.URL.Query().Get("count"), "count")
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}

	resp, err := s.v2.Recordings.ExtractFrames(r.Context(), recID, count)
	if err != nil {
		switch {
		case errors.Is(err, recording.ErrRecordingNotFound):
			writeAPIError(w, http.StatusNotFound, "not_found", err.Error(), nil)
		case errors.Is(err, recording.ErrRecordingActive):
			writeAPIError(w, http.StatusConflict, "recording_active", err.Error(), nil)
		case errors.Is(err, recording.ErrMissingFFmpeg):
			writeMissingDependencyError(w, "ffmpeg", err.Error(), protocol.EnvInstallRequest{
				Manager:  "brew",
				Packages: []string{"ffmpeg"},
			})
		default:
			writeAPIError(w, http.StatusInternalServerError, "recording_frames_failed", err.Error(), nil)
		}
		return
	}
	if resp.Frames == nil {
		resp.Frames = []protocol.RecordingFrame{}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handleDeviceList(w http.ResponseWriter, r *http.Request) {
	devs, err := s.v2.Devices.List(r.Context())
	if err != nil {
		writeDeviceError(w, err)
		return
	}
	if devs == nil {
		devs = []protocol.PhysicalDeviceInfo{}
	}
	writeJSON(w, http.StatusOK, devs)
}

func (s *server) handleDeviceInstall(w http.ResponseWriter, r *http.Request) {
	deviceID, ok := requireDeviceID(w, r)
	if !ok {
		return
	}
	var req protocol.DeviceInstallRequest
	if err := decodeJSONBody(w, r, maxJSONRequestBytes, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}
	if !s.checkResourceLease(w, r, "device", deviceID, true) {
		return
	}
	if _, herr := resolveContainedWorkspacePath(s.cfg.WorkspaceRoot, req.WorkspaceID, req.AppPath, "invalid_app_path", "app_path"); herr != nil {
		writeAPIError(w, herr.status, herr.code, herr.message, nil)
		return
	}

	if err := s.v2.Devices.Install(r.Context(), deviceID, req); err != nil {
		writeDeviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"device_id":    deviceID,
		"workspace_id": req.WorkspaceID,
		"app_path":     req.AppPath,
	})
}

func (s *server) handleDeviceLaunch(w http.ResponseWriter, r *http.Request) {
	deviceID, ok := requireDeviceID(w, r)
	if !ok {
		return
	}
	var req protocol.DeviceLaunchRequest
	if err := decodeJSONBody(w, r, maxJSONRequestBytes, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}
	if strings.TrimSpace(req.BundleID) == "" {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "bundle_id is required", nil)
		return
	}
	if !s.checkResourceLease(w, r, "device", deviceID, true) {
		return
	}

	resp, err := s.v2.Devices.Launch(r.Context(), deviceID, req)
	if err != nil {
		writeDeviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handleDeviceTerminate(w http.ResponseWriter, r *http.Request) {
	deviceID, ok := requireDeviceID(w, r)
	if !ok {
		return
	}
	var req protocol.DeviceTerminateRequest
	if err := decodeJSONBody(w, r, maxJSONRequestBytes, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}
	if req.PID <= 0 {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "pid must be positive", nil)
		return
	}
	if !s.checkResourceLease(w, r, "device", deviceID, true) {
		return
	}

	if err := s.v2.Devices.Terminate(r.Context(), deviceID, req); err != nil {
		writeDeviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"device_id": deviceID,
		"pid":       req.PID,
	})
}

func (s *server) handleDeviceCopyFrom(w http.ResponseWriter, r *http.Request) {
	deviceID, ok := requireDeviceID(w, r)
	if !ok {
		return
	}
	var req protocol.DeviceCopyFromRequest
	if err := decodeJSONBody(w, r, maxJSONRequestBytes, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}
	if strings.TrimSpace(req.BundleID) == "" {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "bundle_id is required", nil)
		return
	}
	if strings.TrimSpace(req.SourcePath) == "" {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "source_path is required", nil)
		return
	}
	if !s.checkResourceLease(w, r, "device", deviceID, true) {
		return
	}
	if _, herr := resolveContainedWorkspacePath(s.cfg.WorkspaceRoot, req.WorkspaceID, req.DestPath, "invalid_dest_path", "dest_path"); herr != nil {
		writeAPIError(w, herr.status, herr.code, herr.message, nil)
		return
	}

	resp, err := s.v2.Devices.CopyFrom(r.Context(), deviceID, req)
	if err != nil {
		writeDeviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handleDeviceScreenshot(w http.ResponseWriter, r *http.Request) {
	deviceID, ok := requireDeviceID(w, r)
	if !ok {
		return
	}
	if !s.checkResourceLease(w, r, "device", deviceID, false) {
		return
	}
	pngData, err := s.v2.Devices.Screenshot(r.Context(), deviceID)
	if err != nil {
		writeDeviceError(w, err)
		return
	}
	writePNGResponse(w, r, pngData)
}

func (s *server) handleSigningStatus(w http.ResponseWriter, r *http.Request) {
	resp, err := s.v2.Signing.Status(r.Context())
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "signing_error", err.Error(), nil)
		return
	}
	if resp.Identities == nil {
		resp.Identities = []protocol.SigningIdentity{}
	}
	if resp.BuildKeychainIdentities == nil {
		resp.BuildKeychainIdentities = []protocol.SigningIdentity{}
	}
	if resp.Profiles == nil {
		resp.Profiles = []protocol.ProvisioningProfile{}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handleSigningCreateKeychain(w http.ResponseWriter, r *http.Request) {
	var req protocol.SigningKeychainRequest
	if err := decodeOptionalJSONBody(w, r, maxJSONRequestBytes, &req, true); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}
	if req.TimeoutSec < 0 {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "timeout_sec must not be negative", nil)
		return
	}
	res, err := s.v2.Signing.CreateKeychain(r.Context(), req)
	if err != nil {
		writeSigningError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *server) handleSigningUnlockKeychain(w http.ResponseWriter, r *http.Request) {
	var req protocol.SigningKeychainRequest
	if err := decodeOptionalJSONBody(w, r, maxJSONRequestBytes, &req, true); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}
	if req.TimeoutSec < 0 {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "timeout_sec must not be negative", nil)
		return
	}
	res, err := s.v2.Signing.UnlockKeychain(r.Context(), req)
	if err != nil {
		writeSigningError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *server) handleSigningLockKeychain(w http.ResponseWriter, r *http.Request) {
	var req struct{}
	if err := decodeOptionalJSONBody(w, r, maxJSONRequestBytes, &req, true); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}
	res, err := s.v2.Signing.LockKeychain(r.Context())
	if err != nil {
		writeSigningError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *server) handleDesktopWindows(w http.ResponseWriter, r *http.Request) {
	if s.v2.Desktop == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "desktop_unavailable", "desktop driver is not configured", nil)
		return
	}
	if !s.checkResourceLease(w, r, "desktop", "", false) {
		return
	}
	q := r.URL.Query()
	wins, err := s.v2.Desktop.Windows(r.Context(), q.Get("app_name"), q.Get("bundle_id"))
	if err != nil {
		writeDesktopError(w, err)
		return
	}
	if wins == nil {
		wins = []protocol.DesktopWindow{}
	}
	writeJSON(w, http.StatusOK, wins)
}

func (s *server) handleDesktopScreenshot(w http.ResponseWriter, r *http.Request) {
	if s.v2.Desktop == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "desktop_unavailable", "desktop driver is not configured", nil)
		return
	}
	q := r.URL.Query()
	windowID, err := parseNonNegInt(q.Get("window_id"), "window_id")
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}
	display, err := parseNonNegInt(q.Get("display"), "display")
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}
	if windowID > 0 && display > 0 {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "window_id and display cannot both be specified", nil)
		return
	}
	if !s.checkResourceLease(w, r, "desktop", "", false) {
		return
	}

	pngData, err := s.v2.Desktop.Screenshot(r.Context(), windowID, display)
	if err != nil {
		writeDesktopError(w, err)
		return
	}
	writePNGResponse(w, r, pngData)
}

func (s *server) handleDesktopRecordStart(w http.ResponseWriter, r *http.Request) {
	if s.v2.Desktop == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "desktop_unavailable", "desktop driver is not configured", nil)
		return
	}
	if s.v2.Recordings == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "recordings_unavailable", "recording manager is not configured", nil)
		return
	}

	var req protocol.DesktopRecordStartRequest
	if err := decodeOptionalJSONBody(w, r, maxJSONRequestBytes, &req, false); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}
	if req.WindowID < 0 {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "window_id must not be negative", nil)
		return
	}
	if !s.checkResourceLease(w, r, "desktop", "", true) {
		return
	}

	st, err := s.v2.Desktop.Status(r.Context())
	if err != nil {
		writeDesktopError(w, err)
		return
	}
	if st.ScreenLocked {
		writeAPIError(w, http.StatusConflict, "screen_locked", desktop.ErrScreenLocked.Error(), nil)
		return
	}
	if !st.ScreenRecordingGranted {
		responsible := strings.TrimSpace(st.ResponsibleBinary)
		if responsible == "" {
			responsible = defaultDesktopResponsibleBinary
		}
		instructions := fmt.Sprintf(
			"macOS Screen Recording permission is not granted to %s; enable it in System Settings -> Privacy & Security -> Screen Recording (open 'x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture')",
			responsible,
		)
		writeAPIError(w, http.StatusForbidden, "tcc_permission_denied", instructions, map[string]any{
			"permission":         "screen_recording",
			"responsible_binary": responsible,
			"instructions":       instructions,
		})
		return
	}

	info, err := s.v2.Recordings.StartDesktopRecordingWithLease(r.Context(), req.WindowID, req.MaxDurationSec, "desktop")
	if err != nil {
		writeRecordingStartError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *server) handleDesktopUITree(w http.ResponseWriter, r *http.Request) {
	if s.v2.Desktop == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "desktop_unavailable", "desktop driver is not configured", nil)
		return
	}
	var req protocol.DesktopUITreeRequest
	if err := decodeJSONBody(w, r, maxJSONRequestBytes, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}
	if !s.checkResourceLease(w, r, "desktop", "", false) {
		return
	}

	resp, err := s.v2.Desktop.UITree(r.Context(), req)
	if err != nil {
		writeDesktopError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handleDesktopControl(w http.ResponseWriter, r *http.Request) {
	if s.v2.Desktop == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "desktop_unavailable", "desktop driver is not configured", nil)
		return
	}
	var req protocol.DesktopControlRequest
	if err := decodeJSONBody(w, r, maxJSONRequestBytes, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}
	if !s.checkResourceLease(w, r, "desktop", "", true) {
		return
	}

	resp, err := s.v2.Desktop.Control(r.Context(), req)
	if err != nil {
		writeDesktopError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) logAudit(entry security.AuditEntry) {
	if s.v2.Audit != nil {
		_ = s.v2.Audit.Log(entry)
	}
}

func requireSimUDID(w http.ResponseWriter, r *http.Request) (string, bool) {
	udid := r.PathValue("udid")
	if err := simulator.ValidateUDID(udid); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_udid", err.Error(), nil)
		return "", false
	}
	return udid, true
}

func requireDeviceID(w http.ResponseWriter, r *http.Request) (string, bool) {
	deviceID := r.PathValue("id")
	if err := device.ValidateDeviceID(deviceID); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_device_id", err.Error(), nil)
		return "", false
	}
	return deviceID, true
}

func resolveContainedWorkspacePath(workspaceRoot, workspaceID, relPath, pathCode, pathLabel string) (string, *httpError) {
	wsDir, err := resolveWorkspaceDir(workspaceRoot, workspaceID)
	if err != nil {
		return "", &httpError{status: http.StatusBadRequest, code: "invalid_workspace_id", message: err.Error()}
	}
	resolved, err := security.ResolveContainedPath(wsDir, relPath)
	if err != nil {
		return "", &httpError{status: http.StatusBadRequest, code: pathCode, message: err.Error()}
	}
	if resolved == wsDir {
		return "", &httpError{
			status:  http.StatusBadRequest,
			code:    pathCode,
			message: fmt.Sprintf("%s must refer to a path inside the workspace", pathLabel),
		}
	}
	return resolved, nil
}

func decodeOptionalJSONBody(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any, disallowUnknown bool) error {
	if r.Body == nil {
		return nil
	}
	limited := http.MaxBytesReader(w, r.Body, maxBytes)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if disallowUnknown {
		dec.DisallowUnknownFields()
	}
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("request body must contain a single JSON object")
	}
	return nil
}

func writePNGResponse(w http.ResponseWriter, r *http.Request, pngData []byte) {
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Content-Length", strconv.Itoa(len(pngData)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(pngData)
	}
}

func writeMissingDependencyError(w http.ResponseWriter, dep, message string, hint protocol.EnvInstallRequest) {
	writeAPIError(w, http.StatusFailedDependency, "missing_dependency", message, map[string]any{
		"dependency":   dep,
		"install_hint": hint,
	})
}

func writeSimulatorV2Error(w http.ResponseWriter, err error) {
	var missing *simulator.MissingDependencyError
	if errors.As(err, &missing) {
		writeMissingDependencyError(w, missing.Dependency, missing.Error(), missing.InstallHint)
		return
	}
	if isSimV2ValidationError(err) {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}
	writeAPIError(w, http.StatusInternalServerError, "simulator_error", err.Error(), nil)
}

func isSimV2ValidationError(err error) bool {
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return false
	}
	msg := err.Error()
	if strings.HasPrefix(msg, "simulator: axe ") || strings.HasPrefix(msg, "simulator: simctl ") {
		return false
	}
	return hasValidationToken(msg)
}

func writeRecordingStartError(w http.ResponseWriter, err error) {
	var busy *recording.RecordingTargetBusyError
	if errors.As(err, &busy) {
		writeAPIError(w, http.StatusConflict, "recording_busy", busy.Error(), map[string]any{
			"active": busy.Active,
		})
		return
	}
	if errors.Is(err, recording.ErrRecordingBusy) {
		writeAPIError(w, http.StatusConflict, "recording_busy", err.Error(), nil)
		return
	}
	if hasValidationToken(err.Error()) {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}
	writeAPIError(w, http.StatusInternalServerError, "recording_start_failed", err.Error(), nil)
}

func writeDeviceError(w http.ResponseWriter, err error) {
	var missing *simulator.MissingDependencyError
	if errors.As(err, &missing) {
		writeMissingDependencyError(w, missing.Dependency, missing.Error(), missing.InstallHint)
		return
	}
	if errors.Is(err, jobs.ErrSudoBlocked) {
		writeAPIError(w, http.StatusForbidden, "sudo_blocked", err.Error(), nil)
		return
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) && hasValidationToken(err.Error()) &&
		!strings.HasPrefix(err.Error(), "device: devicectl ") &&
		!strings.HasPrefix(err.Error(), "device: pymobiledevice3 ") {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}
	writeAPIError(w, http.StatusInternalServerError, "device_error", err.Error(), nil)
}

func writeSigningError(w http.ResponseWriter, err error) {
	if strings.Contains(err.Error(), "must not be negative") {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}
	writeAPIError(w, http.StatusInternalServerError, "signing_error", err.Error(), nil)
}

func writeDesktopError(w http.ResponseWriter, err error) {
	if errors.Is(err, desktop.ErrScreenLocked) {
		writeAPIError(w, http.StatusConflict, "screen_locked", err.Error(), nil)
		return
	}
	if errors.Is(err, desktop.ErrWindowNotFound) {
		writeAPIError(w, http.StatusNotFound, "window_not_found", err.Error(), nil)
		return
	}
	var tccErr *desktop.TCCDeniedError
	if errors.As(err, &tccErr) {
		writeAPIError(w, http.StatusForbidden, "tcc_permission_denied", tccErr.Error(), map[string]any{
			"permission":         tccErr.Permission,
			"responsible_binary": tccErr.ResponsibleBinary,
			"instructions":       tccErr.Instructions,
		})
		return
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) && hasValidationToken(err.Error()) &&
		!strings.HasPrefix(err.Error(), "desktop: gui-helper ") &&
		!strings.HasPrefix(err.Error(), "desktop: screencapture:") &&
		!strings.HasPrefix(err.Error(), "desktop: swiftc ") {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}
	writeAPIError(w, http.StatusInternalServerError, "desktop_error", err.Error(), nil)
}

func hasValidationToken(msg string) bool {
	tokens := []string{
		"invalid ",
		"must not ",
		"must be ",
		"requires ",
		"unsupported ",
		"contains NUL",
		"disallowed characters",
		"out of range",
		"path traversal",
		"escapes workspace",
		"is required",
	}
	for _, tok := range tokens {
		if strings.Contains(msg, tok) {
			return true
		}
	}
	return false
}


