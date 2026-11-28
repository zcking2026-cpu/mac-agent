# Mac Agent V3 — Multi-Agent Build Queueing, Hardware Leases, Simulator Allocation & Remote Self-Update Design

**Date:** 2026-11-28  
**Version Target:** `0.3.0`  
**Status:** Draft (pending Builder Check & User Approval)  
**Repository:** `d:\Project\mac-agent`

---

## 1. Intent & Why

Multiple AI agents and local processes on Windows (Antigravity tabs/subagents, Claude Code, Cursor, Codex) share a single LAN Mac (`mac-agentd`) for two simultaneous workloads, plus ongoing iteration on `mac-agent` itself:
1. **Multi-project concurrent compilation** (`xcodebuild`, `cargo build`, `pnpm tauri build`, `pod install`) where unbounded parallelism exhausts Mac CPU/RAM, while rejecting unrelated projects with `409` forces clumsy agent retry loops.
2. **Concurrent GUI, iOS Simulator, and physical device debugging** where multiple agents either share one macOS desktop (single mouse/keyboard focus) or collide on the same `"booted"` iOS Simulator / physical iPhone — including multiple subagents inside the **same IDE** sharing a single `mac-agent-mcp.exe` process.
3. **One-command remote daemon self-update**: After rebuilding `mac-agentd` on Windows, developers shouldn't have to manually copy binaries to the Mac and restart the daemon every release — Windows should push the matching-arch binary directly to the running Mac daemon for verified, atomic in-place hot-upgrade.

At the same time, unexpected disconnects (network drop, IDE crash, Windows sleep/BSOD, aborted subagent) must **never** leave any lock or build slot permanently deadlocked, and a bad/corrupted/wrong-arch upgrade upload must **never** brick the running Mac daemon.

---

## 2. Goals, Non-Goals & Anti-Goals

### Goals
- **Bounded, work-conserving build queue**: Limit concurrent heavy Mac builds (`max_concurrent_jobs`, default `2`) and automatically queue overflow jobs in FIFO order (`status: "queued"`), compatible with existing `mac_job_logs` and `mac_job_cancel` without triggering MCP tool timeouts.
- **Zero-starvation job classification**: Lightweight diagnostics (`mac_host_exec`), read-only workspace commands (`exclusive: false`), and device console log streams (`mac_device(launch, console=true)`) must NOT consume build slots or get stuck behind builds.
- **Exclusive hardware leases with simulator auto-allocation**: Protect `desktop`, `simulator:<udid>`, and `device:<id>` with explicit, TTL-bounded exclusive leases (`mac_lease` MCP tool), including automatic allocation of unleased iOS Simulators so multiple agents can debug separate simulators in parallel.
- **Zero-friction single-agent backward compatibility**: Unleased resources remain directly usable when idle (hybrid enforcement); once leased, conflicting callers without the matching `lease_id` receive structured `409 resource_leased`.
- **Multi-layer deadlock immunity**: Guarantee every lease, workspace lock, queue entry, sync lock, and recording lock auto-releases on normal exit, crash, network loss, or timeout.
- **Live scheduling visibility**: Expose `queued_jobs`, `concurrency`, and `active_leases` in `GET /v1/info` (`mac_status`) and `mac-agentd status`.
- **Verified remote daemon self-update**: Push a freshly built `mac-agentd-darwin-<arch>` binary from Windows via `mac-agent-mcp upgrade-mac` (or one-command `scripts/upgrade-mac.ps1`), verify SHA-256 + smoke-test `<staged> version` on the Mac, optionally codesign, atomically swap the binary, gracefully drain HTTP + stop `caffeinate`, and hot-reexec (`syscall.Exec`) in place with zero `launchd` throttle delay and automatic post-upgrade health verification.

### Non-Goals
- Persisting queued jobs or leases across `mac-agentd` restarts (child build processes terminate on daemon restart anyway).
- Exposing arbitrary binary upload as an MCP tool callable by unrelated project agents (self-update is intentionally a CLI/HTTP admin operation via `mac-agent-mcp upgrade-mac` / `scripts/upgrade-mac.ps1`, controlled by `allow_self_update`).
- Adding third-party Go dependencies (must remain Go stdlib-only).
- Changing default fail-closed Bearer auth (`--no-auth` remains opt-in only) or weakening Mac/Windows path containment and `BlockSudo`.
- Auto-queuing `mac_desktop_control` mouse/keyboard events across different agents (interleaving two agents' multi-step GUI sequences corrupts window state).

### Anti-Goals (Failure Modes to Prevent)
- **Deadlock on disconnect**: Any lock remaining held forever after a client crashes, disconnects, or an IDE subagent is aborted.
- **Shared-process heartbeat leak**: A background heartbeat in `mac-agent-mcp.exe` keeping an aborted subagent's lease alive because another subagent in the same IDE keeps the MCP process open.
- **Build file corruption**: Allowing `mac_sync` to overwrite files inside a workspace that is currently running or queued for an exclusive build.
- **`"booted"` bypass**: An unleased caller passing `udid="booted"` and accidentally driving a simulator currently leased by another agent.
- **Secret lease leakage**: Returning an active holder's raw `lease_id` inside a `409 resource_leased` error to another agent.

---

## 3. Constraints

- **Go stdlib only**: Zero external modules in `go.mod`.
- **Cross-platform builds**: `windows/amd64` (`mac-agent-mcp`), `darwin/arm64` & `darwin/amd64` (`mac-agentd`); all unit tests must pass on Windows without macOS binaries or `gcc`.
- **Antigravity plugin rule budget**: `plugin/mac-agent/rules/AGENTS.md` must remain `< 1536` bytes with no YAML frontmatter.
- **Existing V1/V2 compatibility**: All existing V1/V2 HTTP routes, MCP tool names, and unit tests (including fail-fast `409 workspace_busy` on same-workspace conflict by default) must continue passing without breaking existing callers.

---

## 4. Approaches Considered

1. **Approach 1 — In-Memory Build Queue + Hybrid TTL Leases + Simulator Auto-Allocation (Selected)**
   - Extends `internal/jobs.Manager` with a work-conserving FIFO queue (`max_concurrent_jobs` default `2`, `max_queued_jobs` default `20`, `max_queue_wait_sec` default `1800`), adds `internal/lease.Manager` + `mac_lease` MCP tool + `X-Mac-Agent-Lease-ID` header, keeps unleased resources usable when idle, and enforces strict exclusivity whenever a lease is active.
   - *Why selected*: Best ergonomics for both single-agent and multi-agent workflows; fits existing async `job_id` + `mac_job_logs` loop; zero external dependencies.
2. **Approach 2 — Strict Mandatory Leases on Every GUI/Simulator Call**
   - Rejects every `mac_desktop_*` / `mac_sim_*` / `mac_device` call unless a lease was explicitly acquired first, even when idle.
   - *Trade-off*: Eliminates the unleased-vs-unleased race completely, at the cost of an extra mandatory round-trip for every casual single-agent screenshot/command. Rejected in favor of Approach 1 + `SKILL.md` / `AGENTS.md` guidance + unleased simulator preference in `mac_sim_run`.
3. **Approach 3 — Persistent SQLite Queue / Separate Coordinator Process**
   - Persists queue/lease state on disk across daemon restarts.
   - *Trade-off*: Adds dependencies or heavy persistence logic for ephemeral child processes. Rejected as over-engineered for a single-Mac LAN daemon.

---

## 5. Detailed Design

### 5.1 Configuration (`internal/config/config.go`)

Add fields to `DaemonConfig` (with `DefaultDaemonConfig()` defaults and load-time clamping in `LoadDaemonConfig`):

| Field | JSON Key | Default | Clamped Range | Notes |
| :--- | :--- | :---: | :---: | :--- |
| `MaxConcurrentJobs` | `max_concurrent_jobs` | `2` | `1..32` (`<=0` → `2`) | Global concurrent slot-counted build/install jobs. |
| `MaxQueuedJobs` | `max_queued_jobs` | `20` | `1..200` (`<=0` → `20`) | Max jobs waiting in FIFO queue; overflow returns HTTP `429 queue_full`. |
| `MaxQueueWaitSec` | `max_queue_wait_sec` | `1800` | `30..7200` (`<=0` → `1800`) | Hard deadline for a job sitting in `queued` state before timing out. |
| `DefaultLeaseTTLSec` | `default_lease_ttl_sec` | `180` | `15..1800` (`<=0` → `180`) | Default sliding idle TTL for hardware leases. |
| `MaxLeaseTTLSec` | `max_lease_ttl_sec` | `1800` | `max(DefaultLeaseTTLSec, 15)..7200` (`<=0` → `1800`) | Upper bound for requested `ttl_sec`. |
| `AllowSelfUpdate` | `allow_self_update` | `true` (`*bool`) | `true`/`false` | Toggle `POST /v1/daemon/upgrade` (defaults to `true` when unset, matching `allow_host_exec` / `allow_env_install`). |
| `CodesignIdentity` | `codesign_identity` | `""` | optional string | Optional macOS codesign identity applied automatically to staged upgrades before atomic swap to preserve TCC grants. |

Helper method: `func (c DaemonConfig) IsSelfUpdateAllowed() bool` (returns `true` when `AllowSelfUpdate == nil`).

No changes required to `ClientConfig`.

### 5.2 Build Concurrency & FIFO Queueing (`internal/jobs`)

#### Protocol Additions (`internal/protocol/types.go`)
- Add `JobQueued JobStatus = "queued"`.
- Add `QueuePolicy` string field (`json:"queue_policy,omitempty"`) to `JobStartRequest` and `EnvInstallRequest`:
  - `""` or `"auto"` (default): queue when global build slots are full; fail fast (`409 workspace_busy`) when the same `workspace_id` or `__host_install__` lock is already held.
  - `"wait"`: queue on BOTH global build slots full AND same `workspace_id`/`__host_install__` lock busy.
  - `"fail_fast"`: never queue; return `409 workspace_busy` (if lock held) or `429 concurrency_busy` (if global build slots full).
  - Any other value returns `400 invalid_request`.
- Extend `JobInfo` with:
  - `QueuedAt *time.Time` (`json:"queued_at,omitempty"`)
  - `QueuePosition int` (`json:"queue_position,omitempty"`) — 1-based position while `status == "queued"`, `0` once running/finished.
- Extend `JobLogsResponse` with:
  - `QueuePosition int` (`json:"queue_position,omitempty"`)
- Add `ConcurrencyInfo` to `HostInfoResponse`:
  - `MaxConcurrentJobs int` (`json:"max_concurrent_jobs"`)
  - `RunningSlots int` (`json:"running_slots"`)
  - `QueuedCount int` (`json:"queued_count"`)
  - `MaxQueuedJobs int` (`json:"max_queued_jobs"`)
- Add `QueuedJobs []JobInfo` (`json:"queued_jobs,omitempty"`) and `ActiveLeases []LeaseInfo` (`json:"active_leases,omitempty"`) to `HostInfoResponse`.

#### Job Slot Classification
- **Slot-counted (`usesSlot = true`)**:
  - Workspace `mac_exec` with `exclusive == true` (default).
  - `mac_env_install` (`__host_install__`).
- **Non-slot-counted (`usesSlot = false`)**:
  - Workspace `mac_exec` with `exclusive == false`.
  - `mac_host_exec`.
  - `mac_device(launch, console=true)` streaming console jobs.

#### Queue Mechanics & Acyclic Lock Ordering (Deadlock-Free Proof)
Configure via `jobMgr.SetQueueConfig(maxConcurrent, maxQueued, maxQueueWaitSec int)` (wired in `NewServerWithDeps` and `buildDaemonHandler`; if unset / `maxConcurrent <= 0`, legacy direct `NewManager` callers behave with unlimited slots for backward test compatibility).

When `startJobInternal` handles a slot-counted job:
1. Validate command, `BlockSudo`, `queue_policy`, workspace containment, and `cwd` BEFORE touching locks or queue.
2. Under `m.schedMu`:
   - Determine whether `spec.lockKey` can be acquired right now (`TryAcquireLock`).
   - **Case 1 (Lock acquired AND `runningSlots < maxConcurrent`)**:
     - Increment `runningSlots`, start child process immediately (existing fast path).
   - **Case 2 (Lock acquired, `runningSlots >= maxConcurrent`)**:
     - If `queue_policy == "fail_fast"`: release lock immediately and return `ErrConcurrencyBusy` (`429 concurrency_busy`).
     - If `len(m.queue) >= maxQueued`: release lock immediately and return `ErrQueueFull` (`429 queue_full`).
     - Keep `spec.lockKey` held (`BlockingKind: "queued_job"`, `BlockingJobID: jobID`) so `mac_sync` cannot mutate this workspace while queued, create `jobRecord` with `Status: JobQueued`, append to `m.queue` with `lockAcquired: true`, start queue-wait timeout timer (`maxQueueWaitSec`), and unlock `m.schedMu`.
   - **Case 3 (Lock busy — `WorkspaceBusyError`)**:
     - If `queue_policy != "wait"`: return `WorkspaceBusyError` immediately (`409 workspace_busy`).
     - If `queue_policy == "wait"`:
       - If `len(m.queue) >= maxQueued`: return `ErrQueueFull` (`429 queue_full`).
       - Create `jobRecord` with `Status: JobQueued`, append to `m.queue` with `lockAcquired: false`, start queue-wait timeout timer (`maxQueueWaitSec`), and unlock `m.schedMu`.
3. **Hybrid `wait_ms` wait & disconnect cleanup (Builder-check call)**:
   - After enqueueing, `startJobInternal` waits up to `wait_ms` (default `15000`, max `30000`) on `job.done` (if dispatched and finished within `wait_ms`, returns final status directly; otherwise returns current snapshot — `queued` or `running` — with `queue_position`).
   - **Auto-cancel orphaned queued jobs on caller disconnect**: If `ctx.Done()` fires during `wait_ms` while the job is **still in `JobQueued`** (meaning the HTTP caller disconnected or the IDE aborted the subagent before ever receiving `job_id`), `startJobInternal` immediately cancels and dequeues the job, releases any held `lockAcquired` workspace lock, calls `dispatchLocked()`, and returns `ctx.Err()`. Once a job has transitioned to `JobRunning` (or after the HTTP response returns `job_id`), it continues running independently on the Mac even if the client disconnects.
4. **Work-conserving dispatch (`dispatchLocked`)**:
   - Invoked whenever (a) a running slot-counted job finishes and releases its slot + lock, (b) a queued job is cancelled or times out, or (c) a non-queued exclusive workspace lock is released (via an optional lock-release callback on `LockManager` so even `sync/apply` completion immediately wakes a `"wait"`-queued job!).
   - Scans `m.queue` in FIFO order while `runningSlots < maxConcurrent`:
     - If entry already has `lockAcquired == true`: pop it, increment `runningSlots`, stop queue timer, transition `JobQueued -> JobRunning`, set `StartedAt = now`, launch process goroutine!
     - If entry has `lockAcquired == false`: attempt `TryAcquireLock(entry.lockKey, ...)`. If it succeeds, pop it, increment `runningSlots`, stop queue timer, transition `JobQueued -> JobRunning`, launch process! If busy, **skip it and continue scanning** (zero head-of-line blocking for other workspaces!).
5. **Cancellation & Queue Timeout**:
   - `Cancel(jobID)` on a `JobQueued` job removes it from `m.queue`, stops its queue timer, releases its lock (if `lockAcquired`), sets `Status: JobCancelled`, `FinishedAt: &now`, closes `job.done`, broadcasts `notifyCh`, and calls `dispatchLocked()`.
   - Queue timeout timer firing while still `JobQueued` does the same with `Status: JobTimedOut` and log note `"job timed out waiting in build queue"`.
6. **`ReadLogs` on `JobQueued`**:
   - Waits up to `wait_ms` on `job.notifyCh` (broadcast on state transition `queued -> running`, log write, cancel, or timeout). If still queued when `wait_ms` expires, returns `JobLogsResponse{JobID, Status: "queued", QueuePosition: pos, EOF: false}`.
7. **`mac_exec` with `auto_sync=true` and `queue_policy="wait"`**:
   - When `auto_sync: true`, `mac_sync` runs before `POST /v1/jobs`. If the same workspace is currently busy with an active or queued exclusive job, `mac_sync` returns `409 workspace_busy` so an in-flight build's files are never overwritten mid-compile. Callers wanting to queue a follow-up build on the same workspace without re-syncing pass `auto_sync: false, queue_policy: "wait"`.
8. **Deadlock-Free Invariant**:
   - `waiting-for-lock` (`lockAcquired=false`) → `holding-ws-lock-waiting-for-slot` (`lockAcquired=true`) → `running` (holds ≤1 lock + 1 slot, bounded by `timeout_sec`) → terminal. Strictly acyclic; every waiting edge also has a hard wall-clock timeout (`max_queue_wait_sec` / `timeout_sec`).

---

### 5.3 Hardware Resource Leases & Simulator Auto-Allocation (`internal/lease`)

#### Resource Keys & Physical Device Aliasing (Builder-check call)
Canonical key helper `lease.ResourceKey(resource, target string) (string, error)`:
- `resource == "desktop"`: `target` must be empty → key `"desktop"`.
- `resource == "simulator"`: `target` validated with `simulator.ValidateUDID(target)` (and must NOT be literal `"booted"`) → key `"simulator:" + target`.
- `resource == "device"`: `target` validated with `device.ValidateDeviceID(target)` → key `"device:" + target`.
  - **Canonicalization & Alias Matching**: Physical devices in `xcrun devicectl` expose two valid IDs (`identifier` CoreDevice UUID and `udid` hardware UDID), and `pymobiledevice3` screenshots require `udid`. On `POST /v1/leases` for `resource == "device"`, if `s.v2.Devices != nil`, the daemon performs one `Devices.List(ctx)` lookup to find a device matching `d.Identifier == target || d.UDID == target`: when matched and `d.UDID != ""`, the lease stores canonical `target = d.UDID` and records all non-empty IDs (`d.UDID`, `d.Identifier`) as `Aliases` on the lease (falling back gracefully to raw `target` if `Devices == nil` or the device is temporarily unlisted). Subsequent `CheckAndTouch` / `TouchIfPresent` calls match against both the canonical `device:<target>` key and any active device lease's `Aliases` strictly in memory — zero subprocess latency on device operations, no cross-ID lease bypass, and no mismatch when switching between `identifier` and `udid` for `screenshot`.

#### Data Model (`internal/protocol/v3_types.go`)
```go
type LeaseAcquireRequest struct {
    Resource   string `json:"resource"`              // "desktop" | "simulator" | "device"
    Target     string `json:"target,omitempty"`      // required for device; optional for simulator (auto-allocate when empty); empty for desktop
    Owner      string `json:"owner,omitempty"`       // human/agent label (default "anonymous")
    TTLSec     int    `json:"ttl_sec,omitempty"`     // default 180, clamped 15..MaxLeaseTTLSec
    Boot       *bool  `json:"boot,omitempty"`        // simulator auto-allocate/acquire: boot if shutdown (default true)
    DeviceName string `json:"device_name,omitempty"` // simulator auto-allocate preference substring (e.g. "iPhone 16")
    Force      bool   `json:"force,omitempty"`       // explicitly revoke existing lease and take over
}

type LeaseRenewRequest struct {
    TTLSec int `json:"ttl_sec,omitempty"`
}

type LeaseInfo struct {
    LeaseID      string           `json:"lease_id,omitempty"` // returned to holder on acquire/renew; redacted in list/409/status!
    Resource     string           `json:"resource"`
    Target       string           `json:"target,omitempty"`
    Owner        string           `json:"owner"`
    AcquiredAt   time.Time        `json:"acquired_at"`
    ExpiresAt    time.Time        `json:"expires_at"`
    TTLSec       int              `json:"ttl_sec"`
    RemainingSec int              `json:"remaining_sec"`
    Simulator    *SimulatorDevice `json:"simulator,omitempty"`
}
```
> **Security Note on `LeaseID` redaction**: `LeaseID` (random 128-bit hex token `ls_<32hex>`) is returned ONLY to the caller of `POST /v1/leases` (acquire) and `POST /v1/leases/{id}/renew`. `GET /v1/leases`, `GET /v1/info`, and `409 resource_leased` error details **omit `lease_id`** (exposing only `resource`, `target`, `owner`, `acquired_at`, `expires_at`, `remaining_sec`) so another agent cannot read and spoof another agent's lease token.

#### Hybrid Enforcement & Sliding Renewal (`X-Mac-Agent-Lease-ID`)
- Transport: `internal/client` sends optional HTTP header `X-Mac-Agent-Lease-ID: <lease_id>` whenever an MCP tool call includes `lease_id` (cleanly works on both `GET` and `POST` without mutating existing JSON schemas).
- Enforcement rules in `internal/lease.Manager`:
  - `CheckAndTouch(key, providedLeaseID string) error`:
    1. Purge expired leases (`now >= expiresAt`).
    2. Look up active lease for `key`.
    3. If **no active lease exists**:
       - If `providedLeaseID != ""`: return `ErrLeaseInvalid` (`409 lease_expired` — fail closed so an agent whose lease expired or was force-taken never silently proceeds assuming it still owns the device!).
       - If `providedLeaseID == ""`: allow (hybrid single-agent backward compatibility).
    4. If **active lease exists**:
       - Compare `providedLeaseID` in constant time (`subtle.ConstantTimeCompare`).
       - If match: slide `lease.ExpiresAt = now + lease.TTL` and return `nil`.
       - If mismatch or empty: return `*LeaseConflictError` (`409 resource_leased`, redacted holder metadata).
  - `TouchIfPresent(key, providedLeaseID string) error` (for read-only observation routes like `desktop/screenshot`, `desktop/windows`, `desktop/ui-tree`, `simulators/{udid}/screenshot`, `simulators/{udid}/logs`, `devices/{id}/screenshot`):
    - If `providedLeaseID != ""`: validate it matches the active lease (sliding `ExpiresAt`; returning `409 lease_expired` if expired/invalid).
    - If `providedLeaseID == ""`: allow read-only observation even while leased.
- **Handling `udid == "booted"` on Simulator Routes**:
  1. If `X-Mac-Agent-Lease-ID` is provided and resolves to an active `simulator:<targetUDID>` lease:
     - Rewrite `udid = targetUDID` automatically! (If `udid` was explicitly specified as a *different* UDID, `CheckAndTouch("simulator:"+udid, leaseID)` rejects it cleanly.)
  2. If `udid == "booted"` and NO `X-Mac-Agent-Lease-ID` is provided:
     - On mutating simulator routes (`boot`, `shutdown`, `install`, `launch`, `terminate`, `ui`, `debug`, `record/start`): list booted simulators via `s.sim.List(ctx)`. If any booted simulator currently holds an active `simulator:<udid>` lease (and specifically if the booted simulator targeted by `"booted"` is leased), reject with `409 resource_leased`!
     - On `mac_sim_run` when `udid` is omitted on the client side: fetch active leases (or inspect `GET /v1/leases`) and skip leased simulators when auto-selecting an available iPhone!
- **Recording Lease Binding**:
  - When `StartSimulatorRecording` or `StartDesktopRecording` starts while a `lease_id` is active on that target, `recording.Manager` records the owning `leaseKey` (`simulator:<udid>` or `desktop`) on the `recordingRecord`.
  - `POST /v1/recordings/{id}/stop` checks `CheckAndTouch(rec.leaseKey, headerLeaseID)` — preventing Agent B from stopping Agent A's active recording while Agent A's lease is active (once expired/released, anyone can stop/clean up).

#### Simulator Auto-Allocation (`POST /v1/leases` with `resource: "simulator"`, `target: ""`)
- **`force: true` validation (Builder-check call)**: `force: true` is rejected with `400 invalid_request` when `resource == "simulator"` and `target == ""` ("force=true requires an explicit simulator target UDID; inspect active leases with action=list first"). Auto-allocation never evicts an unnamed sibling agent's simulator; explicit `force: true` is allowed only on `desktop` (singleton) or an explicitly named `simulator:<udid>` / `device:<id>`.
1. Call `s.sim.List(ctx)` to enumerate `IsAvailable == true` simulators.
2. Under `leaseMgr` lock, purge expired leases and select the best unleased candidate:
   - Tier 1: `Booted` + matches `device_name` (or `"iPhone"` if `device_name` omitted)
   - Tier 2: `Shutdown` + matches `device_name` (or `"iPhone"`), newest runtime first
   - Tier 3: Any other unleased `IsAvailable` simulator (booted before shutdown)
   - Atomically reserve `simulator:<chosen.UDID>` before releasing the lock (guarantees two simultaneous `acquire` requests never receive the same UDID!).
3. If no unleased available simulator exists: return `409 resource_leased` listing currently active simulator leases and a hint to create another simulator via `mac_env_install(manager="simctl", action="create", ...)`.
4. If `boot` is true (default `true`) and `chosen.State != "Booted"`:
   - Call `s.sim.Boot(ctx, chosen.UDID)` outside the lease lock; if `Boot` fails, immediately release the reserved lease and return the boot error.
5. Audit log the acquire event (`action: "lease_acquire"`, `target: key`, `owner`, `force`).

#### 4-Layer Anti-Deadlock Guarantee
1. **Sliding Idle TTL** (`default_lease_ttl_sec = 180`, clamped `15..1800`): Automatically expires if the holder stops sending tool calls with `lease_id` — even if an IDE subagent is aborted while the shared `mac-agent-mcp.exe` process stays alive.
2. **NO Blind Process-Level Heartbeat**: Deliberately omitted so a shared IDE `mac-agent-mcp.exe` process never keeps a dead subagent's lease alive indefinitely.
3. **Graceful Process-Exit Cleanup**: `internal/client.Client` tracks `lease_id`s acquired via `AcquireLease` (and removes them on `ReleaseLease`). When `cmd/mac-agent-mcp` exits (`cmdServe` `defer`), it calls `cli.ReleaseTrackedLeases(ctx)` with a `2s` timeout to immediately `DELETE /v1/leases/{id}` for every tracked lease.
4. **Explicit Force Takeover**: `mac_lease(action="acquire", ..., force=true)` atomically revokes a stuck lease (audit-logged) and issues a fresh lease without waiting for TTL.

---

### 5.4 Daemon Routes & MCP Surface

#### New HTTP Routes (`internal/daemon`)
- `GET /v1/leases` — List active leases (redacted `lease_id`).
- `POST /v1/leases` — Acquire (or auto-allocate simulator / force takeover) lease.
- `POST /v1/leases/{id}/renew` — Extend lease TTL.
- `DELETE /v1/leases/{id}` — Release lease.

#### New MCP Tool (`internal/mcp`)
- **`mac_lease`** (22nd tool):
  - `action`: `"acquire" | "renew" | "release" | "list"` (required)
  - `resource`: `"desktop" | "simulator" | "device"` (required for `acquire`)
  - `target`: optional simulator UDID or physical device ID
  - `owner`: optional agent/task label (defaults to `"mcp-client-<pid>"`)
  - `ttl_sec`: optional idle TTL in seconds
  - `boot`: optional bool (default `true` for simulator `acquire`)
  - `device_name`: optional preferred simulator name substring for auto-allocation
  - `force`: optional bool (default `false`)
  - `lease_id`: required for `renew` / `release`

#### Updated Existing MCP Tools
- Add optional `lease_id` string parameter to: `mac_desktop_control`, `mac_desktop_capture`, `mac_sim_run`, `mac_sim_control`, `mac_sim_ui`, `mac_sim_debug`, `mac_sim_screenshot`, `mac_sim_logs`, `mac_sim_record`, `mac_device`.
- Add optional `queue_policy` enum (`"auto" | "wait" | "fail_fast"`) to `mac_exec` and `mac_env_install`.
- Update `mac_status` output to include `queued_jobs`, `concurrency`, and `active_leases`.
- Update `mac_job_logs` description and response to surface `status: "queued"` and `queue_position`.

---

### 5.5 Remote Daemon Self-Update (`internal/daemon/upgrade.go` + `mac-agent-mcp upgrade-mac`)

#### New `mac-agentd version` Subcommand & `HealthResponse.InstanceID`
- `mac-agentd version` prints `mac-agentd <Version> (<GOOS>/<GOARCH>)` (e.g., `mac-agentd 0.3.0 (darwin/arm64)`) to stdout and exits `0`.
- `mac-agentd` generates an ephemeral random `instance_id` (`inst_<16hex>`) once per process startup and exposes it on `protocol.HealthResponse.InstanceID` (`json:"instance_id,omitempty"`). This lets `upgrade-mac` prove the daemon actually restarted into the new process image even on same-version iterative rebuilds (`0.3.0 → 0.3.0`).
- `mac-agentd init` accepts optional `--codesign-identity <name>` (persisted into `daemon.json` as `codesign_identity`), and `scripts/install-mac.sh --sign-identity <name>` forwards it so subsequent remote upgrades automatically preserve TCC code signing.

#### HTTP Endpoint: `POST /v1/daemon/upgrade`
- **Request**:
  - Body: raw binary stream (`application/octet-stream`), capped by `http.MaxBytesReader` at `64 MiB` (`maxUpgradeBinaryBytes = 64 << 20`). Reject empty bodies (`400 invalid_request`).
  - Query parameters:
    - `sha256` (required): expected 64-hex SHA-256 digest of the uploaded binary.
    - `force` (optional bool, default `false`): if `false` and any job is `running`/`queued`, any recording is `active`, any hardware lease is active, or any workspace `sync` lock is held, reject with `409 daemon_busy` (returning structured counts `active_jobs`, `queued_jobs`, `active_recordings`, `active_leases`, `active_syncs`). If `force=true`, proceed and tear down active work cleanly during restart.
    - `sign_identity` (optional string): overrides `cfg.CodesignIdentity` for this upgrade (validated non-empty/no NUL/no leading `-`).
- **Policy & Restart Latch**:
  - If `!cfg.IsSelfUpdateAllowed()`: return `403 forbidden` (`self-update is disabled by daemon policy (allow_self_update=false)`), audit-logged.
  - Guarded by an atomic/mutex `upgradeState` (`idle` → `staging` → `restarting`): concurrent uploads during `staging` return `409 upgrade_in_progress`; once swap commits (`restarting`), `upgradeState` stays permanently latched for this process and all new mutating HTTP routes immediately return `503 daemon_restarting` (eliminating TOCTOU orphan jobs/recordings during teardown).
- **8-Step Safe Swap Pipeline (Zero-Brick & Apple Silicon AMFI Safe)**:
  1. Resolve target binary path via injectable `resolveExePath` (`os.Executable()` + `filepath.EvalSymlinks`). Refuse if path is empty or parent directory is not writable.
  2. Stream request body into a fresh temp file in `filepath.Dir(targetExe)` (same filesystem → guaranteed atomic `os.Rename`), computing SHA-256 while streaming. Delete temp file via `defer` on any failure.
  3. Constant-time compare computed SHA-256 against `sha256` param; mismatch → `400 checksum_mismatch`.
  4. On `darwin`, check Mach-O / Fat Mach-O 4-byte magic (`0xfeedfacf`, `0xcffaedfe`, `0xfeedface`, `0xcefaedfe`, `0xcafebabe`, `0xbebafeca`) BEFORE invoking `codesign` so corrupt/non-Mach-O uploads return `400 invalid_binary`.
  5. `chmod 0755 <stagedPath>`.
  6. **Optional codesign BEFORE execution (Apple Silicon vnode CS-cache safe)**: determine effective identity (`query.sign_identity` if non-empty, else `cfg.CodesignIdentity`). On `darwin` when effective identity is non-empty, run `codesign --force --identifier "com.macagent.daemon" --sign <identity> <stagedPath>` with a **`15s` timeout** (using the default keychain search list) BEFORE executing the binary, avoiding Apple Silicon `ubc_cs_blob` in-place re-sign `SIGKILL` hazards. Failure/timeout → `500 codesign_failed`; live binary untouched!
  7. **Dry-run smoke verification on the exact final inode** (injectable verifier in tests): execute `<stagedPath> version` with a `5s` timeout. Verify exit code `0`, stdout starts with `"mac-agentd "`, parse `new_version` and `(<os>/<arch>)`, and **strictly enforce `parsedOS == runtime.GOOS && parsedArch == runtime.GOARCH`** (preventing Rosetta 2 silent `amd64`-on-`arm64` downgrades!). Failure → `400 invalid_binary` with stderr snippet; live binary untouched!
  8. **Backup + Atomic Swap**: copy current `targetExe` to `targetExe + ".prev"` (best-effort rollback backup, `0755`), then `os.Rename(stagedPath, targetExe)` atomically and latch `restarting`.
- **Response & Synchronous `cmdServe` Hot-Reexec Restart**:
  - Audit log `action: "daemon_upgrade"` with `old_version`, `new_version`, `sha256`, `binary_path`, `forced`.
  - Set `Connection: close`, write `200 OK` JSON `protocol.DaemonUpgradeResponse`:
    ```go
    type DaemonUpgradeResponse struct {
        OK            bool   `json:"ok"`
        OldVersion    string `json:"old_version"`
        NewVersion    string `json:"new_version"`
        OldInstanceID string `json:"old_instance_id"`
        SHA256        string `json:"sha256"`
        BinaryPath    string `json:"binary_path"`
        RestartMode   string `json:"restart_mode"` // "reexec" | "shutdown" | "none" (in tests)
        Restarting    bool   `json:"restarting"`
    }
    ```
    and flush via `http.Flusher` if supported.
  - Signal `cmdServe`'s `select` loop via a buffered `restartCh` (eliminating any `os.Exit(0)` race with `ListenAndServe` returning `http.ErrServerClosed`!):
    1. Wait `300ms` so the `200 OK` TCP response drains cleanly.
    2. In parallel, cancel all active/queued jobs and stop all active recordings (bounded `8s` wait; this also unblocks any long-polling `ReadLogs` handlers immediately and prevents orphaned `Setpgid` child processes).
    3. Call `srv.Shutdown(5s)` and fall back to `srv.Close()` on timeout so `:7820` is guaranteed closed before exec.
    4. Call `stopKeepAwake()` so no orphan `caffeinate` leaks.
    5. On Unix/macOS (`upgrade_unix.go`): invoke `syscall.Exec(targetExe, os.Args, os.Environ())` — replaces the process image in-place at the exact same PID (zero `launchd` 10s throttle delay, works identically for both `LaunchAgent` and foreground `./mac-agentd serve`!). If `syscall.Exec` fails, attempt best-effort rollback (`os.Rename(targetExe+".prev", targetExe)`) and retry `syscall.Exec` once before exiting `1`.
    6. On Windows (`upgrade_windows.go`, cross-compile stub): exits cleanly after shutdown without `syscall.Exec`.

#### Windows Client CLI: `mac-agent-mcp upgrade-mac` & `scripts/upgrade-mac.ps1`
- **`mac-agent-mcp upgrade-mac` subcommand** (`cmd/mac-agent-mcp`):
  - Flags: `--config <client.json>`, `--no-auth`, `--bin <path>` (optional), `--force` (default `false`), `--sign-identity <name>` (optional), `--wait-sec <int>` (default `25`, max `60` — post-restart health poll timeout).
  - Flow:
    1. Query `cli.Info(ctx)` to detect Mac `OS` (`darwin`), `Arch` (`arm64` or `amd64`), and `OldVersion`.
    2. If `--bin` is omitted, auto-locate `mac-agentd-darwin-<arch>` in `./dist/`, `<exeDir>/dist/`, `<exeDir>/`, or `../dist/`.
    3. Compute SHA-256 of the binary file locally.
    4. Stream upload to `POST /v1/daemon/upgrade` via `cli.UpgradeDaemon(...)`, print `OldVersion -> NewVersion`, `SHA256`, `BinaryPath`.
    5. Poll `cli.Health(ctx)` every `400ms` (up to `--wait-sec`, starting after `500ms`) until `health.OK && health.InstanceID != resp.OldInstanceID && health.Version == resp.NewVersion`!
- **`scripts/upgrade-mac.ps1`** (one-command Windows + Mac upgrade script, and NTFS rename-aside in `scripts/install-windows.ps1`):
  - Runs `scripts/build.ps1` (unless `-SkipBuild`), updates `%USERPROFILE%\.local\bin\mac-agent-mcp.exe` using **NTFS rename-aside** (renames a running locked `mac-agent-mcp.exe` → `mac-agent-mcp.exe.old`, copies the new binary in place, best-effort deletes stale `.old`), refreshes `%USERPROFILE%\.gemini\config\plugins\mac-agent\`, and invokes `dist\mac-agent-mcp-windows-amd64.exe upgrade-mac` directly so active Antigravity/Cursor/Claude MCP sessions never block upgrading Windows or Mac!
- **Note on One-Time Bootstrap from `v0.2.0` → `v0.3.0`**:
  - A Mac currently running `v0.2.0` does not yet expose `POST /v1/daemon/upgrade`. Upgrading `v0.2.0 → v0.3.0` requires replacing the Mac binary once (either via `install-mac.sh` or via `mac_sync` + `mac_host_exec`); from `v0.3.0` onward, every future update is one command (`.\scripts\upgrade-mac.ps1` or `mac-agent-mcp upgrade-mac`).

---

### 5.6 What Is Left to the Builder
- Exact internal mutex/struct layout inside `internal/lease` and `internal/jobs` (provided all invariants above hold and `go test -count=1 ./...` passes cleanly on Windows).
- Exact wording of `SKILL.md`, `AGENTS.md` (must stay `< 1536` bytes, no frontmatter), `plugin/mac-agent/README.md`, and root `README.md`.
- Exact version bump mechanics (`0.2.0` → `0.3.0`) across `daemon.Version`, `cmd/mac-agent-mcp.Version`, `plugin.json`, and tests.
- Exact `cmd/mac-agentd status` and `cmd/mac-agent-mcp check` formatting for `Queued Jobs`, `Concurrency`, and `Active Leases`.

---

## 6. Verification Plan
- Unit tests in `internal/config`, `internal/jobs`, `internal/lease`, `internal/recording`, `internal/daemon`, `internal/client`, `internal/mcp`, `cmd/mac-agentd`, and `cmd/mac-agent-mcp` covering:
  - Multi-project build queueing (`max_concurrent_jobs = 2`, 3rd project queues & runs FIFO when slot frees), non-head-of-line-blocking dispatch, `Cancel` on queued job, `max_queue_wait_sec` timeout, `queue_policy` (`auto` / `wait` / `fail_fast`), `429 queue_full`, non-slot-counted `mac_host_exec` / `exclusive=false` / `console=true`.
  - Lease lifecycle (`acquire`, sliding renewal on `X-Mac-Agent-Lease-ID`, explicit `renew`, `release`, TTL auto-expiry, `force` takeover, `409 resource_leased` redacting `lease_id`, `409 lease_expired` when passing an expired `lease_id`).
  - Simulator auto-allocation under concurrent `acquire` calls (two agents receive distinct UDIDs; exhausted pool returns `409`; failed boot rolls back lease; `"booted"` enforcement & auto-targeting via `lease_id`).
  - Graceful `mac-agent-mcp` shutdown releasing tracked leases automatically.
  - Remote daemon self-update: `mac-agentd version` output, `HealthResponse.InstanceID` uniqueness, `POST /v1/daemon/upgrade` SHA-256 verification, Mach-O magic check, codesign-before-exec ordering, strict `os/arch` match rejecting wrong arch, dry-run verifier rejection on bad binary (leaving original binary intact), `409 daemon_busy` (jobs/recordings/leases/syncs) vs `force=true`, `403 forbidden` when `allow_self_update=false`, `409 upgrade_in_progress`, `503 daemon_restarting` latch after swap, atomic swap + `.prev` backup & rollback on exec failure, `mac-agent-mcp upgrade-mac` auto-arch detection + post-restart `instance_id` change & version health poll verification, and Windows NTFS rename-aside in `scripts/upgrade-mac.ps1` / `scripts/install-windows.ps1`.
- Cross-platform `go vet ./...` (`windows/amd64`, `darwin/arm64`, `darwin/amd64`), `scripts/build.ps1`, PowerShell AST check on `scripts/upgrade-mac.ps1`, and re-install verification on Windows.
