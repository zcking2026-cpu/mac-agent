package protocol

import "time"

// EnvDoctorResponse is returned by GET /v1/env/doctor.
type EnvDoctorResponse struct {
	Host        EnvDoctorHost       `json:"host"`
	Permissions EnvPermissions      `json:"permissions"`
	Toolchains  EnvDoctorToolchains `json:"toolchains"`
	Simulators  EnvSimSummary       `json:"simulators"`
	Devices     EnvDeviceSummary    `json:"devices"`
	Signing     EnvSigningSummary   `json:"signing"`
	Issues      []EnvIssue          `json:"issues"`
}

// EnvDoctorHost summarizes Mac OS, hardware, lock-screen, disk, LaunchAgent, and sleep status.
type EnvDoctorHost struct {
	OS             string      `json:"os"`
	ProductName    string      `json:"product_name,omitempty"`
	ProductVersion string      `json:"product_version,omitempty"`
	BuildVersion   string      `json:"build_version,omitempty"`
	Arch           string      `json:"arch"`
	Hostname       string      `json:"hostname"`
	ScreenLocked   bool        `json:"screen_locked"`
	DiskFreeBytes  uint64      `json:"disk_free_bytes"`
	LaunchAgent    string      `json:"launch_agent,omitempty"`
	Sleep          SleepStatus `json:"sleep"`
}

// EnvPermissions reports macOS TCC Accessibility and Screen Recording permissions.
type EnvPermissions struct {
	AccessibilityGranted   bool   `json:"accessibility_granted"`
	ScreenRecordingGranted bool   `json:"screen_recording_granted"`
	Checked                bool   `json:"checked"`
	ResponsibleBinary      string `json:"responsible_binary,omitempty"`
}

// EnvDoctorToolchains reports installed developer tools, license state, and Rust targets.
type EnvDoctorToolchains struct {
	Homebrew             string   `json:"homebrew,omitempty"`
	Xcode                string   `json:"xcode,omitempty"`
	XcodeLicenseAccepted bool     `json:"xcode_license_accepted"`
	CLTInstalled         bool     `json:"clt_installed"`
	Swift                string   `json:"swift,omitempty"`
	Simctl               bool     `json:"simctl"`
	Devicectl            bool     `json:"devicectl"`
	Axe                  string   `json:"axe,omitempty"`
	Pymobiledevice3      string   `json:"pymobiledevice3,omitempty"`
	FFmpeg               string   `json:"ffmpeg,omitempty"`
	Cliclick             string   `json:"cliclick,omitempty"`
	Cargo                string   `json:"cargo,omitempty"`
	Rustup               string   `json:"rustup,omitempty"`
	RustupTargets        []string `json:"rustup_targets"`
	Node                 string   `json:"node,omitempty"`
	Pnpm                 string   `json:"pnpm,omitempty"`
	Pod                  string   `json:"pod,omitempty"`
}

// EnvSimSummary summarizes available and booted iOS simulators and runtimes.
type EnvSimSummary struct {
	AvailableCount int      `json:"available_count"`
	BootedCount    int      `json:"booted_count"`
	Runtimes       []string `json:"runtimes"`
}

// EnvDeviceSummary summarizes connected and paired physical Apple devices.
type EnvDeviceSummary struct {
	ConnectedCount int `json:"connected_count"`
	PairedCount    int `json:"paired_count"`
}

// EnvSigningSummary summarizes codesigning identities and the isolated build keychain.
type EnvSigningSummary struct {
	IdentitiesCount              int  `json:"identities_count"`
	BuildKeychainExists          bool `json:"build_keychain_exists"`
	BuildKeychainUnlocked        bool `json:"build_keychain_unlocked"`
	BuildKeychainIdentitiesCount int  `json:"build_keychain_identities_count"`
}

// EnvIssue describes a detected Mac environment problem and how to remediate it.
type EnvIssue struct {
	Severity        string             `json:"severity"`
	Component       string             `json:"component"`
	Message         string             `json:"message"`
	AutoInstallable bool               `json:"auto_installable"`
	InstallSpec     *EnvInstallRequest `json:"install_spec,omitempty"`
	ManualCommand   string             `json:"manual_command,omitempty"`
}

// EnvInstallRequest is sent to POST /v1/env/install.
type EnvInstallRequest struct {
	Manager     string   `json:"manager"`
	Action      string   `json:"action,omitempty"`
	Packages    []string `json:"packages,omitempty"`
	WaitMs      int      `json:"wait_ms,omitempty"`
	TimeoutSec  int      `json:"timeout_sec,omitempty"`
	QueuePolicy string   `json:"queue_policy,omitempty"`
}

// HostExecRequest is sent to POST /v1/host/exec.
type HostExecRequest struct {
	Command    string            `json:"command,omitempty"`
	Argv       []string          `json:"argv,omitempty"`
	Cwd        string            `json:"cwd,omitempty"`
	Env        map[string]string `json:"env,omitempty"`
	TimeoutSec int               `json:"timeout_sec,omitempty"`
	WaitMs     int               `json:"wait_ms,omitempty"`
}

// SimUIRequest is sent to POST /v1/simulators/{udid}/ui.
type SimUIRequest struct {
	Action      string   `json:"action"`
	ID          string   `json:"id,omitempty"`
	Label       string   `json:"label,omitempty"`
	Value       string   `json:"value,omitempty"`
	X           *float64 `json:"x,omitempty"`
	Y           *float64 `json:"y,omitempty"`
	Count       int      `json:"count,omitempty"`
	Hold        float64  `json:"hold,omitempty"`
	Direction   string   `json:"direction,omitempty"`
	InsideID    string   `json:"inside_id,omitempty"`
	InsideLabel string   `json:"inside_label,omitempty"`
	Text        string   `json:"text,omitempty"`
	Button      string   `json:"button,omitempty"`
	Duration    float64  `json:"duration,omitempty"`
	MaxBytes    int      `json:"max_bytes,omitempty"`
}

// SimUIResponse is returned by POST /v1/simulators/{udid}/ui.
type SimUIResponse struct {
	UDID      string `json:"udid"`
	Action    string `json:"action"`
	Output    string `json:"output,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

// SimDebugRequest is sent to POST /v1/simulators/{udid}/debug.
type SimDebugRequest struct {
	Action         string         `json:"action"`
	URL            string         `json:"url,omitempty"`
	BundleID       string         `json:"bundle_id,omitempty"`
	Payload        map[string]any `json:"payload,omitempty"`
	PrivacyAction  string         `json:"privacy_action,omitempty"`
	Service        string         `json:"service,omitempty"`
	Appearance     string         `json:"appearance,omitempty"`
	Text           string         `json:"text,omitempty"`
	LocationAction string         `json:"location_action,omitempty"`
	Latitude       *float64       `json:"latitude,omitempty"`
	Longitude      *float64       `json:"longitude,omitempty"`
}

// SimDebugResponse is returned by POST /v1/simulators/{udid}/debug.
type SimDebugResponse struct {
	UDID   string `json:"udid"`
	Action string `json:"action"`
	Output string `json:"output,omitempty"`
}

// RecordingStatus represents the lifecycle state of a video recording session.
type RecordingStatus string

const (
	RecordingActive  RecordingStatus = "active"
	RecordingStopped RecordingStatus = "stopped"
	RecordingFailed  RecordingStatus = "failed"
)

// RecordingStartRequest is sent to POST /v1/simulators/{udid}/record/start.
type RecordingStartRequest struct {
	MaxDurationSec int `json:"max_duration_sec,omitempty"`
}

// RecordingInfo describes a video recording session and its finalized MP4 artifact.
type RecordingInfo struct {
	RecordingID string          `json:"recording_id"`
	Kind        string          `json:"kind"`
	Target      string          `json:"target"`
	Status      RecordingStatus `json:"status"`
	StartedAt   time.Time       `json:"started_at"`
	StoppedAt   *time.Time      `json:"stopped_at,omitempty"`
	DurationMs  int64           `json:"duration_ms"`
	SizeBytes   int64           `json:"size_bytes"`
	Error       string          `json:"error,omitempty"`
}

// RecordingFrame contains an extracted PNG keyframe encoded as base64.
type RecordingFrame struct {
	Index        int     `json:"index"`
	TimestampSec float64 `json:"timestamp_sec,omitempty"`
	MIMEType     string  `json:"mime_type"`
	DataBase64   string  `json:"data_base64"`
}

// RecordingFramesResponse is returned by GET /v1/recordings/{id}/frames.
type RecordingFramesResponse struct {
	RecordingID string           `json:"recording_id"`
	Frames      []RecordingFrame `json:"frames"`
}

// PhysicalDeviceInfo describes a physical iPhone/iPad discovered via xcrun devicectl.
type PhysicalDeviceInfo struct {
	Identifier     string `json:"identifier"`
	UDID           string `json:"udid"`
	Name           string `json:"name"`
	Model          string `json:"model"`
	OSVersion      string `json:"os_version"`
	ConnectionType string `json:"connection_type"`
	PairingState   string `json:"pairing_state"`
	DeveloperMode  string `json:"developer_mode"`
}

// DeviceInstallRequest is sent to POST /v1/devices/{id}/install.
type DeviceInstallRequest struct {
	WorkspaceID string `json:"workspace_id"`
	AppPath     string `json:"app_path"`
}

// DeviceLaunchRequest is sent to POST /v1/devices/{id}/launch.
type DeviceLaunchRequest struct {
	BundleID          string            `json:"bundle_id"`
	Args              []string          `json:"args,omitempty"`
	Env               map[string]string `json:"env,omitempty"`
	Console           bool              `json:"console,omitempty"`
	TerminateExisting bool              `json:"terminate_existing,omitempty"`
	WaitMs            int               `json:"wait_ms,omitempty"`
	TimeoutSec        int               `json:"timeout_sec,omitempty"`
}

// DeviceLaunchResponse is returned by POST /v1/devices/{id}/launch.
type DeviceLaunchResponse struct {
	DeviceID string   `json:"device_id"`
	BundleID string   `json:"bundle_id"`
	PID      int      `json:"pid,omitempty"`
	Job      *JobInfo `json:"job,omitempty"`
}

// DeviceTerminateRequest is sent to POST /v1/devices/{id}/terminate.
type DeviceTerminateRequest struct {
	PID int `json:"pid"`
}

// DeviceCopyFromRequest is sent to POST /v1/devices/{id}/copy-from.
type DeviceCopyFromRequest struct {
	WorkspaceID string `json:"workspace_id"`
	BundleID    string `json:"bundle_id"`
	SourcePath  string `json:"source_path"`
	DestPath    string `json:"dest_path"`
}

// DeviceCopyFromResponse is returned by POST /v1/devices/{id}/copy-from.
type DeviceCopyFromResponse struct {
	DeviceID    string `json:"device_id"`
	WorkspaceID string `json:"workspace_id"`
	BundleID    string `json:"bundle_id"`
	SourcePath  string `json:"source_path"`
	DestPath    string `json:"dest_path"`
}

// SigningIdentity represents a macOS code signing identity reported by security find-identity.
type SigningIdentity struct {
	SHA1     string `json:"sha1"`
	Name     string `json:"name"`
	Valid    bool   `json:"valid"`
	Keychain string `json:"keychain,omitempty"`
}

// ProvisioningProfile describes metadata parsed from a .mobileprovision file.
type ProvisioningProfile struct {
	Name      string     `json:"name"`
	UUID      string     `json:"uuid"`
	TeamID    string     `json:"team_id,omitempty"`
	TeamName  string     `json:"team_name,omitempty"`
	AppIDName string     `json:"app_id_name,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Path      string     `json:"path,omitempty"`
}

// SigningStatusResponse is returned by GET /v1/signing/status.
type SigningStatusResponse struct {
	Identities              []SigningIdentity     `json:"identities"`
	BuildKeychainIdentities []SigningIdentity     `json:"build_keychain_identities"`
	Profiles                []ProvisioningProfile `json:"profiles"`
	BuildKeychainPath       string                `json:"build_keychain_path"`
	BuildKeychainExists     bool                  `json:"build_keychain_exists"`
	BuildKeychainUnlocked   bool                  `json:"build_keychain_unlocked"`
	ManualImportCommand     string                `json:"manual_import_command,omitempty"`
}

// SigningKeychainRequest is sent to POST /v1/signing/keychain/create|unlock.
// Passphrases never cross the network or MCP boundary and remain strictly Mac-local.
type SigningKeychainRequest struct {
	TimeoutSec int `json:"timeout_sec,omitempty"`
}

// SigningKeychainResult is returned by POST /v1/signing/keychain/create|unlock|lock.
type SigningKeychainResult struct {
	Action       string `json:"action"`
	KeychainPath string `json:"keychain_path"`
	Exists       bool   `json:"exists"`
	Unlocked     bool   `json:"unlocked"`
	TimeoutSec   int    `json:"timeout_sec,omitempty"`
}

// DesktopStatus reports screen-lock and TCC permissions for macOS desktop GUI automation.
type DesktopStatus struct {
	ScreenLocked           bool   `json:"screen_locked"`
	AccessibilityGranted   bool   `json:"accessibility_granted"`
	ScreenRecordingGranted bool   `json:"screen_recording_granted"`
	ResponsibleBinary      string `json:"responsible_binary,omitempty"`
}

// DesktopBounds represents a screen-space rectangle in macOS logical points.
type DesktopBounds struct {
	X      float64 `json:"x"`
	Y      float64 `json:"y"`
	Width  float64 `json:"width"`
	Height float64 `json:"height"`
}

// DesktopWindow describes an on-screen macOS application window.
type DesktopWindow struct {
	WindowID   int           `json:"window_id"`
	PID        int           `json:"pid"`
	AppName    string        `json:"app_name"`
	BundleID   string        `json:"bundle_id,omitempty"`
	Title      string        `json:"title"`
	Bounds     DesktopBounds `json:"bounds"`
	Layer      int           `json:"layer"`
	IsOnScreen bool          `json:"is_on_screen"`
}

// DesktopUITreeRequest is sent to POST /v1/desktop/ui-tree.
type DesktopUITreeRequest struct {
	PID      int    `json:"pid,omitempty"`
	BundleID string `json:"bundle_id,omitempty"`
	AppName  string `json:"app_name,omitempty"`
	MaxDepth int    `json:"max_depth,omitempty"`
	MaxNodes int    `json:"max_nodes,omitempty"`
}

// DesktopUINode represents a single node in a macOS Accessibility UI tree.
type DesktopUINode struct {
	Role       string          `json:"role"`
	Title      string          `json:"title,omitempty"`
	Label      string          `json:"label,omitempty"`
	Value      string          `json:"value,omitempty"`
	Identifier string          `json:"identifier,omitempty"`
	Enabled    bool            `json:"enabled"`
	Bounds     *DesktopBounds  `json:"bounds,omitempty"`
	Children   []DesktopUINode `json:"children,omitempty"`
}

// DesktopUITreeResponse is returned by POST /v1/desktop/ui-tree.
type DesktopUITreeResponse struct {
	PID       int            `json:"pid"`
	AppName   string         `json:"app_name,omitempty"`
	BundleID  string         `json:"bundle_id,omitempty"`
	NodeCount int            `json:"node_count"`
	Truncated bool           `json:"truncated,omitempty"`
	Root      *DesktopUINode `json:"root,omitempty"`
}

// DesktopControlRequest is sent to POST /v1/desktop/control.
type DesktopControlRequest struct {
	Action     string   `json:"action"`
	PID        int      `json:"pid,omitempty"`
	BundleID   string   `json:"bundle_id,omitempty"`
	AppName    string   `json:"app_name,omitempty"`
	X          *float64 `json:"x,omitempty"`
	Y          *float64 `json:"y,omitempty"`
	ToX        *float64 `json:"to_x,omitempty"`
	ToY        *float64 `json:"to_y,omitempty"`
	DeltaX     float64  `json:"delta_x,omitempty"`
	DeltaY     float64  `json:"delta_y,omitempty"`
	Text       string   `json:"text,omitempty"`
	Keys       []string `json:"keys,omitempty"`
	DurationMs int      `json:"duration_ms,omitempty"`
}

// DesktopControlResponse is returned by POST /v1/desktop/control.
type DesktopControlResponse struct {
	Action  string `json:"action"`
	OK      bool   `json:"ok"`
	Message string `json:"message,omitempty"`
}

// DesktopRecordStartRequest is sent to POST /v1/desktop/record/start.
type DesktopRecordStartRequest struct {
	WindowID       int `json:"window_id,omitempty"`
	MaxDurationSec int `json:"max_duration_sec,omitempty"`
}
