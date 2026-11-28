package protocol

import (
	"fmt"
	"time"
)

// APIError is the standard JSON error envelope returned by mac-agentd.
type APIError struct {
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Details map[string]any `json:"details,omitempty"`
}

func (e APIError) Error() string {
	if e.Code == "" {
		return e.Message
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// HealthResponse is returned by GET /v1/health.
type HealthResponse struct {
	OK         bool   `json:"ok"`
	Version    string `json:"version"`
	InstanceID string `json:"instance_id,omitempty"`
}

// HostInfoResponse is returned by GET /v1/info.
type HostInfoResponse struct {
	Version       string           `json:"version"`
	OS            string           `json:"os"`
	Arch          string           `json:"arch"`
	Hostname      string           `json:"hostname"`
	WorkspaceRoot string           `json:"workspace_root"`
	DiskFreeBytes uint64           `json:"disk_free_bytes"`
	Toolchains    ToolchainInfo    `json:"toolchains"`
	Sleep         SleepStatus      `json:"sleep"`
	ActiveJobs    []JobInfo        `json:"active_jobs"`
	QueuedJobs    []JobInfo        `json:"queued_jobs,omitempty"`
	Concurrency   *ConcurrencyInfo `json:"concurrency,omitempty"`
	ActiveLeases  []LeaseInfo      `json:"active_leases,omitempty"`
}

// ToolchainInfo reports detected macOS developer tools on the Mac host.
type ToolchainInfo struct {
	Xcode  string `json:"xcode"`
	Swift  string `json:"swift"`
	Cargo  string `json:"cargo"`
	Node   string `json:"node"`
	Pnpm   string `json:"pnpm"`
	Pod    string `json:"pod"`
	Simctl bool   `json:"simctl"`
}

// SleepStatus reports whether anti-sleep guard is active and pmset summary.
type SleepStatus struct {
	KeepAwakeActive bool   `json:"keep_awake_active"`
	PmsetSummary    string `json:"pmset_summary"`
}

// FileEntry describes a workspace file in sync manifests.
type FileEntry struct {
	Path       string `json:"path"`
	Size       int64  `json:"size"`
	SHA256     string `json:"sha256"`
	Executable bool   `json:"executable"`
}

// IgnoreRule is a serializable layered ignore/include rule evaluated on both client and daemon.
type IgnoreRule struct {
	Pattern  string `json:"pattern"`
	BaseDir  string `json:"base_dir"`
	Negated  bool   `json:"negated"`
	DirOnly  bool   `json:"dir_only"`
	Anchored bool   `json:"anchored"`
}

// SyncPlanRequest is sent to POST /v1/workspaces/{id}/sync/plan.
type SyncPlanRequest struct {
	Files           []FileEntry  `json:"files"`
	Rules           []IgnoreRule `json:"rules"`
	DeleteStale     *bool        `json:"delete_stale,omitempty"`
	DeleteUntracked bool         `json:"delete_untracked"`
}

// ShouldDeleteStale returns the effective DeleteStale setting (defaults to true when nil).
func (r SyncPlanRequest) ShouldDeleteStale() bool {
	if r.DeleteStale == nil {
		return true
	}
	return *r.DeleteStale
}

// SyncPlanResponse is returned by POST /v1/workspaces/{id}/sync/plan.
type SyncPlanResponse struct {
	PlanID         string   `json:"plan_id"`
	Upload         []string `json:"upload"`
	Delete         []string `json:"delete"`
	UnchangedCount int      `json:"unchanged_count"`
}

// SyncApplyResult is returned by POST /v1/workspaces/{id}/sync/apply.
type SyncApplyResult struct {
	WorkspaceID string `json:"workspace_id"`
	Uploaded    int    `json:"uploaded"`
	Deleted     int    `json:"deleted"`
	Unchanged   int    `json:"unchanged"`
	DurationMs  int64  `json:"duration_ms"`
}

// JobStatus represents the lifecycle state of a remote execution job.
type JobStatus string

const (
	JobQueued    JobStatus = "queued"
	JobRunning   JobStatus = "running"
	JobSucceeded JobStatus = "succeeded"
	JobFailed    JobStatus = "failed"
	JobCancelled JobStatus = "cancelled"
	JobTimedOut  JobStatus = "timed_out"
)

// BlockingInfo describes the active lock holder returned on 409 Conflict.
type BlockingInfo struct {
	BlockingKind  string    `json:"blocking_kind"`
	BlockingJobID string    `json:"blocking_job_id,omitempty"`
	Command       string    `json:"command,omitempty"`
	StartedAt     time.Time `json:"started_at"`
}

// JobStartRequest is sent to POST /v1/jobs.
type JobStartRequest struct {
	WorkspaceID string            `json:"workspace_id"`
	Command     string            `json:"command,omitempty"`
	Argv        []string          `json:"argv,omitempty"`
	Subdir      string            `json:"subdir,omitempty"`
	Env         map[string]string `json:"env,omitempty"`
	TimeoutSec  int               `json:"timeout_sec,omitempty"`
	Exclusive   *bool             `json:"exclusive,omitempty"`
	WaitMs      int               `json:"wait_ms,omitempty"`
	QueuePolicy string            `json:"queue_policy,omitempty"`
}

// IsExclusive returns the effective Exclusive setting (defaults to true when nil).
func (r JobStartRequest) IsExclusive() bool {
	if r.Exclusive == nil {
		return true
	}
	return *r.Exclusive
}

// JobInfo describes a job's state, timing, and optional inline output.
type JobInfo struct {
	JobID         string     `json:"job_id"`
	WorkspaceID   string     `json:"workspace_id"`
	Command       string     `json:"command"`
	Status        JobStatus  `json:"status"`
	ExitCode      *int       `json:"exit_code,omitempty"`
	QueuedAt      *time.Time `json:"queued_at,omitempty"`
	QueuePosition int        `json:"queue_position,omitempty"`
	StartedAt     time.Time  `json:"started_at"`
	FinishedAt    *time.Time `json:"finished_at,omitempty"`
	DurationMs    int64      `json:"duration_ms"`
	LogSize       int64      `json:"log_size"`
	Output        string     `json:"output,omitempty"`
	NextOffset    int64      `json:"next_offset"`
	Truncated     bool       `json:"truncated,omitempty"`
}

// JobLogsResponse is returned by GET /v1/jobs/{id}/logs.
type JobLogsResponse struct {
	JobID         string    `json:"job_id"`
	Status        JobStatus `json:"status"`
	QueuePosition int       `json:"queue_position,omitempty"`
	ExitCode      *int      `json:"exit_code,omitempty"`
	Offset        int64     `json:"offset"`
	NextOffset    int64     `json:"next_offset"`
	EOF           bool      `json:"eof"`
	Content       string    `json:"content"`
	TotalBytes    int64     `json:"total_bytes"`
}

// WorkspaceFileInfo describes a remote file or bundle discovered inside a workspace.
type WorkspaceFileInfo struct {
	Path    string    `json:"path"`
	Size    int64     `json:"size"`
	IsDir   bool      `json:"is_dir"`
	ModTime time.Time `json:"mod_time"`
}

// ArtifactMeta describes a downloaded artifact on Windows.
type ArtifactMeta struct {
	Path      string `json:"path"`
	LocalPath string `json:"local_path,omitempty"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256"`
	Archived  bool   `json:"archived"`
}

// SimulatorDevice represents an available iOS Simulator from xcrun simctl.
type SimulatorDevice struct {
	UDID        string `json:"udid"`
	Name        string `json:"name"`
	Runtime     string `json:"runtime"`
	State       string `json:"state"`
	IsAvailable bool   `json:"is_available"`
}

// SimInstallRequest is sent to POST /v1/simulators/{udid}/install.
type SimInstallRequest struct {
	WorkspaceID string `json:"workspace_id"`
	AppPath     string `json:"app_path"`
}

// SimLaunchRequest is sent to POST /v1/simulators/{udid}/launch.
type SimLaunchRequest struct {
	BundleID string            `json:"bundle_id"`
	Args     []string          `json:"args,omitempty"`
	Env      map[string]string `json:"env,omitempty"`
}

// SimLaunchResponse is returned by POST /v1/simulators/{udid}/launch.
type SimLaunchResponse struct {
	UDID     string `json:"udid"`
	BundleID string `json:"bundle_id"`
	PID      int    `json:"pid"`
}

// SimLogsResponse is returned by GET /v1/simulators/{udid}/logs.
type SimLogsResponse struct {
	UDID         string               `json:"udid"`
	Logs         string               `json:"logs"`
	CrashReports []CrashReportSummary `json:"crash_reports"`
}

// CrashReportSummary describes a matching crash report in DiagnosticReports.
type CrashReportSummary struct {
	FileName string    `json:"file_name"`
	Path     string    `json:"path"`
	ModTime  time.Time `json:"mod_time"`
	Excerpt  string    `json:"excerpt"`
}
