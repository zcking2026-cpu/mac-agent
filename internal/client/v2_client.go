package client

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/mac-agent/mac-agent/internal/protocol"
	"github.com/mac-agent/mac-agent/internal/security"
)

// EnvRefreshResponse is returned by POST /v1/env/refresh.
type EnvRefreshResponse struct {
	OK       bool `json:"ok"`
	EnvCount int  `json:"env_count"`
}

// RecordingDownloadResult describes a recording MP4 downloaded to Windows.
type RecordingDownloadResult struct {
	RecordingID string `json:"recording_id"`
	LocalPath   string `json:"local_path"`
	Size        int64  `json:"size"`
	SHA256      string `json:"sha256"`
}

// DeviceInstallResponse is returned by POST /v1/devices/{id}/install.
type DeviceInstallResponse struct {
	OK          bool   `json:"ok"`
	DeviceID    string `json:"device_id"`
	WorkspaceID string `json:"workspace_id"`
	AppPath     string `json:"app_path"`
}

// DeviceTerminateResponse is returned by POST /v1/devices/{id}/terminate.
type DeviceTerminateResponse struct {
	OK       bool   `json:"ok"`
	DeviceID string `json:"device_id"`
	PID      int    `json:"pid"`
}

// MissingDependencyInfo extracts dependency name and install hint from a 424 missing_dependency error.
func (e *HTTPError) MissingDependencyInfo() (string, protocol.EnvInstallRequest, bool) {
	if e == nil || e.APIError.Code != "missing_dependency" || e.APIError.Details == nil {
		return "", protocol.EnvInstallRequest{}, false
	}
	dep, _ := e.APIError.Details["dependency"].(string)
	var hint protocol.EnvInstallRequest
	hasHint := e.decodeDetail("install_hint", &hint)
	if dep == "" && !hasHint {
		return "", protocol.EnvInstallRequest{}, false
	}
	return dep, hint, true
}

// ActiveRecordingInfo extracts active recording metadata from a 409 recording_busy error.
func (e *HTTPError) ActiveRecordingInfo() (protocol.RecordingInfo, bool) {
	var info protocol.RecordingInfo
	if !e.decodeDetail("active", &info) {
		return protocol.RecordingInfo{}, false
	}
	return info, true
}

// TCCDeniedInfo extracts permission type, responsible binary, and guidance from a 403 tcc_permission_denied error.
func (e *HTTPError) TCCDeniedInfo() (permission, responsibleBinary, instructions string, ok bool) {
	if e == nil || e.APIError.Code != "tcc_permission_denied" || e.APIError.Details == nil {
		return "", "", "", false
	}
	permission, _ = e.APIError.Details["permission"].(string)
	responsibleBinary, _ = e.APIError.Details["responsible_binary"].(string)
	instructions, _ = e.APIError.Details["instructions"].(string)
	if permission == "" && responsibleBinary == "" && instructions == "" {
		return "", "", "", false
	}
	return permission, responsibleBinary, instructions, true
}

// EnvDoctor calls GET /v1/env/doctor to perform a deep audit of the Mac host environment.
func (c *Client) EnvDoctor(ctx context.Context) (protocol.EnvDoctorResponse, error) {
	var resp protocol.EnvDoctorResponse
	if err := c.doJSON(ctx, http.MethodGet, "/v1/env/doctor", nil, &resp); err != nil {
		return protocol.EnvDoctorResponse{}, err
	}
	return resp, nil
}

// EnvInstall calls POST /v1/env/install to start an async allowlisted dependency installation job.
func (c *Client) EnvInstall(ctx context.Context, req protocol.EnvInstallRequest) (protocol.JobInfo, error) {
	if strings.TrimSpace(req.Manager) == "" {
		return protocol.JobInfo{}, errors.New("manager is required")
	}
	var resp protocol.JobInfo
	if err := c.doJSON(ctx, http.MethodPost, "/v1/env/install", req, &resp); err != nil {
		return protocol.JobInfo{}, err
	}
	return resp, nil
}

// EnvRefresh calls POST /v1/env/refresh to re-hydrate mac-agentd's PATH and login environment.
func (c *Client) EnvRefresh(ctx context.Context) (EnvRefreshResponse, error) {
	var resp EnvRefreshResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v1/env/refresh", struct{}{}, &resp); err != nil {
		return EnvRefreshResponse{}, err
	}
	return resp, nil
}

// HostExec calls POST /v1/host/exec to run a policy-controlled non-sudo command on the Mac host.
func (c *Client) HostExec(ctx context.Context, req protocol.HostExecRequest) (protocol.JobInfo, error) {
	hasCmd := strings.TrimSpace(req.Command) != ""
	hasArgv := len(req.Argv) > 0
	if !hasCmd && !hasArgv {
		return protocol.JobInfo{}, errors.New("either command or argv is required")
	}
	if hasCmd && hasArgv {
		return protocol.JobInfo{}, errors.New("command and argv are mutually exclusive")
	}
	var resp protocol.JobInfo
	if err := c.doJSON(ctx, http.MethodPost, "/v1/host/exec", req, &resp); err != nil {
		return protocol.JobInfo{}, err
	}
	return resp, nil
}

// SimUI calls POST /v1/simulators/{udid}/ui to drive interactive iOS Simulator UI via AXe.
func (c *Client) SimUI(ctx context.Context, udid string, req protocol.SimUIRequest) (protocol.SimUIResponse, error) {
	if strings.TrimSpace(udid) == "" {
		return protocol.SimUIResponse{}, errors.New("simulator udid is required")
	}
	if strings.TrimSpace(req.Action) == "" {
		return protocol.SimUIResponse{}, errors.New("sim ui action is required")
	}
	var resp protocol.SimUIResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v1/simulators/"+url.PathEscape(udid)+"/ui", req, &resp); err != nil {
		return protocol.SimUIResponse{}, err
	}
	return resp, nil
}

// SimDebug calls POST /v1/simulators/{udid}/debug to invoke native simctl debugging actions.
func (c *Client) SimDebug(ctx context.Context, udid string, req protocol.SimDebugRequest) (protocol.SimDebugResponse, error) {
	if strings.TrimSpace(udid) == "" {
		return protocol.SimDebugResponse{}, errors.New("simulator udid is required")
	}
	if strings.TrimSpace(req.Action) == "" {
		return protocol.SimDebugResponse{}, errors.New("sim debug action is required")
	}
	var resp protocol.SimDebugResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v1/simulators/"+url.PathEscape(udid)+"/debug", req, &resp); err != nil {
		return protocol.SimDebugResponse{}, err
	}
	return resp, nil
}

// SimRecordStart calls POST /v1/simulators/{udid}/record/start to begin a headless simulator MP4 recording.
func (c *Client) SimRecordStart(ctx context.Context, udid string, maxDurationSec int) (protocol.RecordingInfo, error) {
	if strings.TrimSpace(udid) == "" {
		return protocol.RecordingInfo{}, errors.New("simulator udid is required")
	}
	var resp protocol.RecordingInfo
	req := protocol.RecordingStartRequest{MaxDurationSec: maxDurationSec}
	if err := c.doJSON(ctx, http.MethodPost, "/v1/simulators/"+url.PathEscape(udid)+"/record/start", req, &resp); err != nil {
		return protocol.RecordingInfo{}, err
	}
	return resp, nil
}

// RecordingGet calls GET /v1/recordings/{id} to inspect a recording session's current status.
func (c *Client) RecordingGet(ctx context.Context, recordingID string) (protocol.RecordingInfo, error) {
	if strings.TrimSpace(recordingID) == "" {
		return protocol.RecordingInfo{}, errors.New("recording_id is required")
	}
	var resp protocol.RecordingInfo
	if err := c.doJSON(ctx, http.MethodGet, "/v1/recordings/"+url.PathEscape(recordingID), nil, &resp); err != nil {
		return protocol.RecordingInfo{}, err
	}
	return resp, nil
}

// RecordingStop calls POST /v1/recordings/{id}/stop to cleanly finalize an active recording.
func (c *Client) RecordingStop(ctx context.Context, recordingID string) (protocol.RecordingInfo, error) {
	if strings.TrimSpace(recordingID) == "" {
		return protocol.RecordingInfo{}, errors.New("recording_id is required")
	}
	var resp protocol.RecordingInfo
	if err := c.doJSON(ctx, http.MethodPost, "/v1/recordings/"+url.PathEscape(recordingID)+"/stop", nil, &resp); err != nil {
		return protocol.RecordingInfo{}, err
	}
	return resp, nil
}

// RecordingDownload calls GET /v1/recordings/{id}/download and writes the finalized MP4 atomically
// to destPath after enforcing validateAbsWorkspacePath, ValidateWindowsWritePath, and overwrite guards.
func (c *Client) RecordingDownload(
	ctx context.Context,
	recordingID, destPath, workspacePath string,
	overwrite bool,
) (RecordingDownloadResult, error) {
	if strings.TrimSpace(recordingID) == "" {
		return RecordingDownloadResult{}, errors.New("recording_id is required")
	}
	endpoint := "/v1/recordings/" + url.PathEscape(recordingID) + "/download"
	resolvedDest, written, shaHex, _, err := c.downloadGuardedFile(
		ctx,
		endpoint,
		destPath,
		workspacePath,
		overwrite,
		fmt.Sprintf("download recording %q", recordingID),
	)
	if err != nil {
		return RecordingDownloadResult{}, err
	}
	return RecordingDownloadResult{
		RecordingID: recordingID,
		LocalPath:   resolvedDest,
		Size:        written,
		SHA256:      shaHex,
	}, nil
}

// RecordingFrames calls GET /v1/recordings/{id}/frames to extract PNG keyframes from a finalized recording.
func (c *Client) RecordingFrames(ctx context.Context, recordingID string, count int) (protocol.RecordingFramesResponse, error) {
	if strings.TrimSpace(recordingID) == "" {
		return protocol.RecordingFramesResponse{}, errors.New("recording_id is required")
	}
	if count < 0 {
		return protocol.RecordingFramesResponse{}, errors.New("count must not be negative")
	}
	endpoint := "/v1/recordings/" + url.PathEscape(recordingID) + "/frames"
	if count > 0 {
		endpoint += "?count=" + strconv.Itoa(count)
	}
	var resp protocol.RecordingFramesResponse
	if err := c.doJSON(ctx, http.MethodGet, endpoint, nil, &resp); err != nil {
		return protocol.RecordingFramesResponse{}, err
	}
	return resp, nil
}

// DeviceList calls GET /v1/devices to list paired/connected physical Apple devices.
func (c *Client) DeviceList(ctx context.Context) ([]protocol.PhysicalDeviceInfo, error) {
	var resp []protocol.PhysicalDeviceInfo
	if err := c.doJSON(ctx, http.MethodGet, "/v1/devices", nil, &resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// DeviceInstall calls POST /v1/devices/{id}/install to install a workspace-contained app bundle onto a device.
func (c *Client) DeviceInstall(ctx context.Context, deviceID, workspaceID, appPath string) (DeviceInstallResponse, error) {
	if strings.TrimSpace(deviceID) == "" {
		return DeviceInstallResponse{}, errors.New("device_id is required")
	}
	if err := security.ValidateWorkspaceID(workspaceID); err != nil {
		return DeviceInstallResponse{}, err
	}
	if strings.TrimSpace(appPath) == "" {
		return DeviceInstallResponse{}, errors.New("app_path is required")
	}
	req := protocol.DeviceInstallRequest{
		WorkspaceID: workspaceID,
		AppPath:     appPath,
	}
	var resp DeviceInstallResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v1/devices/"+url.PathEscape(deviceID)+"/install", req, &resp); err != nil {
		return DeviceInstallResponse{}, err
	}
	return resp, nil
}

// DeviceLaunch calls POST /v1/devices/{id}/launch to launch an installed app on a physical device.
func (c *Client) DeviceLaunch(ctx context.Context, deviceID string, req protocol.DeviceLaunchRequest) (protocol.DeviceLaunchResponse, error) {
	if strings.TrimSpace(deviceID) == "" {
		return protocol.DeviceLaunchResponse{}, errors.New("device_id is required")
	}
	if strings.TrimSpace(req.BundleID) == "" {
		return protocol.DeviceLaunchResponse{}, errors.New("bundle_id is required")
	}
	var resp protocol.DeviceLaunchResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v1/devices/"+url.PathEscape(deviceID)+"/launch", req, &resp); err != nil {
		return protocol.DeviceLaunchResponse{}, err
	}
	return resp, nil
}

// DeviceTerminate calls POST /v1/devices/{id}/terminate to terminate a running process on a physical device.
func (c *Client) DeviceTerminate(ctx context.Context, deviceID string, pid int) (DeviceTerminateResponse, error) {
	if strings.TrimSpace(deviceID) == "" {
		return DeviceTerminateResponse{}, errors.New("device_id is required")
	}
	if pid <= 0 {
		return DeviceTerminateResponse{}, errors.New("pid must be positive")
	}
	var resp DeviceTerminateResponse
	req := protocol.DeviceTerminateRequest{PID: pid}
	if err := c.doJSON(ctx, http.MethodPost, "/v1/devices/"+url.PathEscape(deviceID)+"/terminate", req, &resp); err != nil {
		return DeviceTerminateResponse{}, err
	}
	return resp, nil
}

// DeviceCopyFrom calls POST /v1/devices/{id}/copy-from to copy files from an app's data container into a Mac workspace.
func (c *Client) DeviceCopyFrom(ctx context.Context, deviceID string, req protocol.DeviceCopyFromRequest) (protocol.DeviceCopyFromResponse, error) {
	if strings.TrimSpace(deviceID) == "" {
		return protocol.DeviceCopyFromResponse{}, errors.New("device_id is required")
	}
	if err := security.ValidateWorkspaceID(req.WorkspaceID); err != nil {
		return protocol.DeviceCopyFromResponse{}, err
	}
	if strings.TrimSpace(req.BundleID) == "" {
		return protocol.DeviceCopyFromResponse{}, errors.New("bundle_id is required")
	}
	if strings.TrimSpace(req.SourcePath) == "" {
		return protocol.DeviceCopyFromResponse{}, errors.New("source_path is required")
	}
	if strings.TrimSpace(req.DestPath) == "" {
		return protocol.DeviceCopyFromResponse{}, errors.New("dest_path is required")
	}
	var resp protocol.DeviceCopyFromResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v1/devices/"+url.PathEscape(deviceID)+"/copy-from", req, &resp); err != nil {
		return protocol.DeviceCopyFromResponse{}, err
	}
	return resp, nil
}

// DeviceScreenshot calls GET /v1/devices/{id}/screenshot and returns raw PNG bytes.
// When saveTo is non-empty, it enforces ValidateWindowsWritePath and writes atomically.
func (c *Client) DeviceScreenshot(ctx context.Context, deviceID, saveTo, workspacePath string, overwrite bool) ([]byte, string, error) {
	if strings.TrimSpace(deviceID) == "" {
		return nil, "", errors.New("device_id is required")
	}
	return c.fetchGuardedPNG(
		ctx,
		"/v1/devices/"+url.PathEscape(deviceID)+"/screenshot",
		saveTo,
		workspacePath,
		overwrite,
		"device returned empty screenshot",
	)
}

// SigningStatus calls GET /v1/signing/status to inspect signing identities, profiles, and build keychain state.
func (c *Client) SigningStatus(ctx context.Context) (protocol.SigningStatusResponse, error) {
	var resp protocol.SigningStatusResponse
	if err := c.doJSON(ctx, http.MethodGet, "/v1/signing/status", nil, &resp); err != nil {
		return protocol.SigningStatusResponse{}, err
	}
	return resp, nil
}

// SigningCreateKeychain calls POST /v1/signing/keychain/create without transmitting any secret/password over the network.
func (c *Client) SigningCreateKeychain(ctx context.Context, timeoutSec int) (protocol.SigningKeychainResult, error) {
	if timeoutSec < 0 {
		return protocol.SigningKeychainResult{}, errors.New("timeout_sec must not be negative")
	}
	var resp protocol.SigningKeychainResult
	req := protocol.SigningKeychainRequest{TimeoutSec: timeoutSec}
	if err := c.doJSON(ctx, http.MethodPost, "/v1/signing/keychain/create", req, &resp); err != nil {
		return protocol.SigningKeychainResult{}, err
	}
	return resp, nil
}

// SigningUnlockKeychain calls POST /v1/signing/keychain/unlock using the Mac-local passphrase source.
func (c *Client) SigningUnlockKeychain(ctx context.Context, timeoutSec int) (protocol.SigningKeychainResult, error) {
	if timeoutSec < 0 {
		return protocol.SigningKeychainResult{}, errors.New("timeout_sec must not be negative")
	}
	var resp protocol.SigningKeychainResult
	req := protocol.SigningKeychainRequest{TimeoutSec: timeoutSec}
	if err := c.doJSON(ctx, http.MethodPost, "/v1/signing/keychain/unlock", req, &resp); err != nil {
		return protocol.SigningKeychainResult{}, err
	}
	return resp, nil
}

// SigningLockKeychain calls POST /v1/signing/keychain/lock to lock the isolated build keychain.
func (c *Client) SigningLockKeychain(ctx context.Context) (protocol.SigningKeychainResult, error) {
	var resp protocol.SigningKeychainResult
	if err := c.doJSON(ctx, http.MethodPost, "/v1/signing/keychain/lock", struct{}{}, &resp); err != nil {
		return protocol.SigningKeychainResult{}, err
	}
	return resp, nil
}

// DesktopWindows calls GET /v1/desktop/windows to list on-screen macOS application windows.
func (c *Client) DesktopWindows(ctx context.Context, appName, bundleID string) ([]protocol.DesktopWindow, error) {
	q := url.Values{}
	if strings.TrimSpace(appName) != "" {
		q.Set("app_name", strings.TrimSpace(appName))
	}
	if strings.TrimSpace(bundleID) != "" {
		q.Set("bundle_id", strings.TrimSpace(bundleID))
	}
	endpoint := "/v1/desktop/windows"
	if encoded := q.Encode(); encoded != "" {
		endpoint += "?" + encoded
	}
	var resp []protocol.DesktopWindow
	if err := c.doJSON(ctx, http.MethodGet, endpoint, nil, &resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// DesktopScreenshot calls GET /v1/desktop/screenshot and returns raw PNG bytes.
// When saveTo is non-empty, it enforces ValidateWindowsWritePath and writes atomically.
func (c *Client) DesktopScreenshot(ctx context.Context, windowID, display int, saveTo, workspacePath string, overwrite bool) ([]byte, string, error) {
	if windowID < 0 {
		return nil, "", errors.New("window_id must not be negative")
	}
	if display < 0 {
		return nil, "", errors.New("display must not be negative")
	}
	if windowID > 0 && display > 0 {
		return nil, "", errors.New("window_id and display cannot both be specified")
	}
	q := url.Values{}
	if windowID > 0 {
		q.Set("window_id", strconv.Itoa(windowID))
	}
	if display > 0 {
		q.Set("display", strconv.Itoa(display))
	}
	endpoint := "/v1/desktop/screenshot"
	if encoded := q.Encode(); encoded != "" {
		endpoint += "?" + encoded
	}
	return c.fetchGuardedPNG(
		ctx,
		endpoint,
		saveTo,
		workspacePath,
		overwrite,
		"desktop returned empty screenshot",
	)
}

// DesktopRecordStart calls POST /v1/desktop/record/start to start a macOS display/window MP4 recording.
func (c *Client) DesktopRecordStart(ctx context.Context, req protocol.DesktopRecordStartRequest) (protocol.RecordingInfo, error) {
	if req.WindowID < 0 {
		return protocol.RecordingInfo{}, errors.New("window_id must not be negative")
	}
	var resp protocol.RecordingInfo
	if err := c.doJSON(ctx, http.MethodPost, "/v1/desktop/record/start", req, &resp); err != nil {
		return protocol.RecordingInfo{}, err
	}
	return resp, nil
}

// DesktopUITree calls POST /v1/desktop/ui-tree to inspect a macOS app's bounded Accessibility hierarchy.
func (c *Client) DesktopUITree(ctx context.Context, req protocol.DesktopUITreeRequest) (protocol.DesktopUITreeResponse, error) {
	var resp protocol.DesktopUITreeResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v1/desktop/ui-tree", req, &resp); err != nil {
		return protocol.DesktopUITreeResponse{}, err
	}
	return resp, nil
}

// DesktopControl calls POST /v1/desktop/control to drive macOS app lifecycle and mouse/keyboard events.
func (c *Client) DesktopControl(ctx context.Context, req protocol.DesktopControlRequest) (protocol.DesktopControlResponse, error) {
	if strings.TrimSpace(req.Action) == "" {
		return protocol.DesktopControlResponse{}, errors.New("desktop control action is required")
	}
	var resp protocol.DesktopControlResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v1/desktop/control", req, &resp); err != nil {
		return protocol.DesktopControlResponse{}, err
	}
	return resp, nil
}
