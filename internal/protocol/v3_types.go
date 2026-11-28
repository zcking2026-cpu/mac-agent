package protocol

import "time"

// ConcurrencyInfo reports current job scheduling slots and queue depth.
type ConcurrencyInfo struct {
	MaxConcurrentJobs int `json:"max_concurrent_jobs"`
	RunningSlots      int `json:"running_slots"`
	QueuedCount       int `json:"queued_count"`
	MaxQueuedJobs     int `json:"max_queued_jobs"`
}

// LeaseAcquireRequest is sent to POST /v1/leases/acquire.
type LeaseAcquireRequest struct {
	Resource   string `json:"resource"`
	Target     string `json:"target,omitempty"`
	Owner      string `json:"owner,omitempty"`
	TTLSec     int    `json:"ttl_sec,omitempty"`
	Boot       *bool  `json:"boot,omitempty"`
	DeviceName string `json:"device_name,omitempty"`
	Force      bool   `json:"force,omitempty"`
}

// LeaseRenewRequest is sent to POST /v1/leases/{id}/renew.
type LeaseRenewRequest struct {
	TTLSec int `json:"ttl_sec,omitempty"`
}

// LeaseInfo describes an active resource lease held on the Mac host.
type LeaseInfo struct {
	LeaseID      string           `json:"lease_id,omitempty"`
	Resource     string           `json:"resource"`
	Target       string           `json:"target,omitempty"`
	Owner        string           `json:"owner"`
	AcquiredAt   time.Time        `json:"acquired_at"`
	ExpiresAt    time.Time        `json:"expires_at"`
	TTLSec       int              `json:"ttl_sec"`
	RemainingSec int              `json:"remaining_sec"`
	Simulator    *SimulatorDevice `json:"simulator,omitempty"`
}

// DaemonUpgradeResponse is returned by POST /v1/daemon/upgrade.
type DaemonUpgradeResponse struct {
	OK            bool   `json:"ok"`
	OldVersion    string `json:"old_version"`
	NewVersion    string `json:"new_version"`
	OldInstanceID string `json:"old_instance_id"`
	SHA256        string `json:"sha256"`
	BinaryPath    string `json:"binary_path"`
	RestartMode   string `json:"restart_mode"`
	Restarting    bool   `json:"restarting"`
}

// DaemonBusyDetails provides active workload counts when a daemon upgrade is blocked by busy state.
type DaemonBusyDetails struct {
	ActiveJobs       int `json:"active_jobs"`
	QueuedJobs       int `json:"queued_jobs"`
	ActiveRecordings int `json:"active_recordings"`
	ActiveLeases     int `json:"active_leases"`
	ActiveSyncs      int `json:"active_syncs"`
}
