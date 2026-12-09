package lease

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mac-agent/mac-agent/internal/device"
	"github.com/mac-agent/mac-agent/internal/protocol"
	"github.com/mac-agent/mac-agent/internal/simulator"
)

const (
	// HeaderName is the HTTP header carrying a caller's active hardware lease token.
	HeaderName = "X-Mac-Agent-Lease-ID"

	defaultLeaseTTLSec = 180
	defaultMaxTTLSec   = 1800
	minLeaseTTLSec     = 15
	simCreateHint      = `wait for a lease to expire/release or create another simulator via mac_env_install(manager="simctl", action="create", ...)`
)

var (
	// ErrLeaseConflict indicates the requested hardware resource is leased by another caller.
	ErrLeaseConflict = errors.New("resource is currently leased")
	// ErrLeaseExpired indicates the provided lease ID is expired, released, or otherwise invalid.
	ErrLeaseExpired = errors.New("lease is expired or invalid")
	// ErrLeaseNotFound indicates no active lease matches the specified lease ID.
	ErrLeaseNotFound = fmt.Errorf("lease %w", os.ErrNotExist)
	// ErrInvalidLeaseRequest indicates malformed lease resource, target, or request parameters.
	ErrInvalidLeaseRequest = errors.New("invalid lease request")
)

// LeaseConflictError is returned when an operation or acquisition conflicts with one or more active leases.
// Holder and Active entries always redact LeaseID to "".
type LeaseConflictError struct {
	Holder protocol.LeaseInfo
	Active []protocol.LeaseInfo
	Hint   string
}

// Error describes the lease conflict without exposing any secret LeaseID.
func (e *LeaseConflictError) Error() string {
	if e.Holder.Resource != "" {
		target := e.Holder.Resource
		if e.Holder.Target != "" {
			target += ":" + e.Holder.Target
		}
		return fmt.Sprintf("resource %s is currently leased by %s (expires in %ds)", target, e.Holder.Owner, e.Holder.RemainingSec)
	}
	if e.Hint != "" {
		return fmt.Sprintf("resource is currently leased (%d active leases); %s", len(e.Active), e.Hint)
	}
	return fmt.Sprintf("resource is currently leased (%d active leases)", len(e.Active))
}

// Unwrap returns ErrLeaseConflict for errors.Is matching.
func (e *LeaseConflictError) Unwrap() error {
	return ErrLeaseConflict
}

type leaseRecord struct {
	id         string
	resource   string
	target     string
	key        string
	aliases    []string
	owner      string
	acquiredAt time.Time
	expiresAt  time.Time
	ttl        time.Duration
	simulator  *protocol.SimulatorDevice
}

// Manager tracks exclusive, sliding-TTL hardware leases for desktop, simulators, and physical devices.
type Manager struct {
	mu            sync.Mutex
	defaultTTL    time.Duration
	maxTTL        time.Duration
	now           func() time.Time
	byKey         map[string]*leaseRecord
	deviceAliases map[string]*leaseRecord
}

// NewManager creates a Manager with default and maximum lease TTL bounds clamped safely.
func NewManager(defaultTTLSec, maxTTLSec int) *Manager {
	if defaultTTLSec <= 0 {
		defaultTTLSec = defaultLeaseTTLSec
	} else if defaultTTLSec < minLeaseTTLSec {
		defaultTTLSec = minLeaseTTLSec
	}
	if maxTTLSec <= 0 {
		maxTTLSec = defaultMaxTTLSec
	}
	if maxTTLSec < defaultTTLSec {
		maxTTLSec = defaultTTLSec
	}
	return &Manager{
		defaultTTL:    time.Duration(defaultTTLSec) * time.Second,
		maxTTL:        time.Duration(maxTTLSec) * time.Second,
		now:           func() time.Time { return time.Now().UTC() },
		byKey:         make(map[string]*leaseRecord),
		deviceAliases: make(map[string]*leaseRecord),
	}
}

// ResourceKey normalizes and validates (resource, target) into a canonical resource key.
func ResourceKey(resource, target string) (string, error) {
	res := strings.ToLower(strings.TrimSpace(resource))
	tgt := strings.TrimSpace(target)

	switch res {
	case "desktop":
		if tgt != "" {
			return "", fmt.Errorf("%w: desktop lease target must be empty", ErrInvalidLeaseRequest)
		}
		return "desktop", nil
	case "simulator":
		if tgt == "" {
			return "", fmt.Errorf("%w: simulator target UDID is required", ErrInvalidLeaseRequest)
		}
		if strings.EqualFold(tgt, "booted") {
			return "", fmt.Errorf(`%w: literal "booted" cannot be leased directly; specify an explicit simulator UDID`, ErrInvalidLeaseRequest)
		}
		if err := simulator.ValidateUDID(tgt); err != nil {
			return "", fmt.Errorf("%w: %v", ErrInvalidLeaseRequest, err)
		}
		return "simulator:" + tgt, nil
	case "device":
		if tgt == "" {
			return "", fmt.Errorf("%w: device target ID is required", ErrInvalidLeaseRequest)
		}
		if err := device.ValidateDeviceID(tgt); err != nil {
			return "", fmt.Errorf("%w: %v", ErrInvalidLeaseRequest, err)
		}
		return "device:" + tgt, nil
	default:
		return "", fmt.Errorf("%w: unsupported resource %q (expected desktop, simulator, or device)", ErrInvalidLeaseRequest, res)
	}
}

func parseResourceKey(key string) (string, string, error) {
	trimmed := strings.TrimSpace(key)
	switch {
	case trimmed == "desktop":
		return "desktop", "", nil
	case strings.HasPrefix(trimmed, "simulator:"):
		target := strings.TrimPrefix(trimmed, "simulator:")
		if _, err := ResourceKey("simulator", target); err != nil {
			return "", "", err
		}
		return "simulator", target, nil
	case strings.HasPrefix(trimmed, "device:"):
		target := strings.TrimPrefix(trimmed, "device:")
		if _, err := ResourceKey("device", target); err != nil {
			return "", "", err
		}
		return "device", target, nil
	default:
		return "", "", fmt.Errorf("%w: invalid resource key %q", ErrInvalidLeaseRequest, key)
	}
}

// Acquire acquires an exclusive lease on the normalized resource/target, optionally revoking
// any conflicting active lease when req.Force is true.
func (m *Manager) Acquire(req protocol.LeaseAcquireRequest, aliases []string) (protocol.LeaseInfo, error) {
	res := strings.ToLower(strings.TrimSpace(req.Resource))
	tgt := strings.TrimSpace(req.Target)

	if res == "simulator" && tgt == "" {
		if req.Force {
			return protocol.LeaseInfo{}, fmt.Errorf("%w: force=true requires an explicit simulator target UDID; inspect active leases with action=list first", ErrInvalidLeaseRequest)
		}
		return protocol.LeaseInfo{}, fmt.Errorf("%w: simulator target UDID is required (use AllocateSimulator for auto-allocation)", ErrInvalidLeaseRequest)
	}

	key, err := ResourceKey(res, tgt)
	if err != nil {
		return protocol.LeaseInfo{}, err
	}

	ttl := m.resolveTTL(req.TTLSec)
	owner := strings.TrimSpace(req.Owner)
	if owner == "" {
		owner = "anonymous"
	}

	var normAliases []string
	if res == "device" {
		normAliases = normalizeDeviceAliases(tgt, aliases)
	}

	leaseID, err := generateLeaseID()
	if err != nil {
		return protocol.LeaseInfo{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.currentTime()
	m.purgeExpiredLocked(now)

	conflicts := m.findAcquireConflictsLocked(res, tgt, key, normAliases)
	if len(conflicts) > 0 {
		if !req.Force {
			return protocol.LeaseInfo{}, &LeaseConflictError{
				Holder: m.toLeaseInfoLocked(conflicts[0], now, false),
			}
		}
		for _, c := range conflicts {
			m.removeLeaseLocked(c)
		}
	}

	rec := &leaseRecord{
		id:         leaseID,
		resource:   res,
		target:     tgt,
		key:        key,
		aliases:    normAliases,
		owner:      owner,
		acquiredAt: now,
		expiresAt:  now.Add(ttl),
		ttl:        ttl,
	}
	m.storeLeaseLocked(rec)

	return m.toLeaseInfoLocked(rec, now, true), nil
}

// AllocateSimulator atomically selects and leases the best available unleased simulator
// according to tiered preference (Booted+name, non-Booted+name newest runtime, fallback).
func (m *Manager) AllocateSimulator(devices []protocol.SimulatorDevice, req protocol.LeaseAcquireRequest) (protocol.LeaseInfo, protocol.SimulatorDevice, error) {
	if req.Force {
		return protocol.LeaseInfo{}, protocol.SimulatorDevice{}, fmt.Errorf(
			"%w: force=true requires an explicit simulator target UDID; inspect active leases with action=list first",
			ErrInvalidLeaseRequest,
		)
	}

	ttl := m.resolveTTL(req.TTLSec)
	owner := strings.TrimSpace(req.Owner)
	if owner == "" {
		owner = "anonymous"
	}
	pref := strings.ToLower(strings.TrimSpace(req.DeviceName))
	if pref == "" {
		pref = "iphone"
	}

	leaseID, err := generateLeaseID()
	if err != nil {
		return protocol.LeaseInfo{}, protocol.SimulatorDevice{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.currentTime()
	m.purgeExpiredLocked(now)

	candidates := make([]protocol.SimulatorDevice, 0, len(devices))
	seen := make(map[string]struct{}, len(devices))
	for _, d := range devices {
		if !d.IsAvailable {
			continue
		}
		udid := strings.TrimSpace(d.UDID)
		key, keyErr := ResourceKey("simulator", udid)
		if keyErr != nil {
			continue
		}
		if _, dup := seen[udid]; dup {
			continue
		}
		seen[udid] = struct{}{}
		if _, leased := m.byKey[key]; leased {
			continue
		}
		d.UDID = udid
		candidates = append(candidates, d)
	}

	if len(candidates) == 0 {
		activeSims := m.collectRedactedByResourceLocked("simulator", now)
		return protocol.LeaseInfo{}, protocol.SimulatorDevice{}, &LeaseConflictError{
			Active: activeSims,
			Hint:   simCreateHint,
		}
	}

	sort.SliceStable(candidates, func(i, j int) bool {
		return simulatorCandidateBetter(candidates[i], candidates[j], pref)
	})
	chosen := candidates[0]
	chosenCopy := chosen

	rec := &leaseRecord{
		id:         leaseID,
		resource:   "simulator",
		target:     chosen.UDID,
		key:        "simulator:" + chosen.UDID,
		owner:      owner,
		acquiredAt: now,
		expiresAt:  now.Add(ttl),
		ttl:        ttl,
		simulator:  &chosenCopy,
	}
	m.storeLeaseLocked(rec)

	return m.toLeaseInfoLocked(rec, now, true), chosen, nil
}

// Renew extends an active lease matching leaseID (in constant time) and returns full LeaseInfo.
func (m *Manager) Renew(leaseID string, ttlSec int) (protocol.LeaseInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.currentTime()
	m.purgeExpiredLocked(now)

	rec := m.findLeaseByIDLocked(leaseID)
	if rec == nil {
		return protocol.LeaseInfo{}, ErrLeaseNotFound
	}
	if ttlSec > 0 {
		rec.ttl = m.resolveTTL(ttlSec)
	}
	rec.expiresAt = now.Add(rec.ttl)
	return m.toLeaseInfoLocked(rec, now, true), nil
}

// Release immediately revokes the active lease matching leaseID (in constant time).
func (m *Manager) Release(leaseID string) error {
	_, err := m.ReleaseInfo(leaseID)
	return err
}

// ReleaseInfo immediately revokes the active lease matching leaseID (in constant time)
// and returns its redacted metadata (LeaseID="") for audit logging.
func (m *Manager) ReleaseInfo(leaseID string) (protocol.LeaseInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.currentTime()
	m.purgeExpiredLocked(now)

	rec := m.findLeaseByIDLocked(leaseID)
	if rec == nil {
		return protocol.LeaseInfo{}, ErrLeaseNotFound
	}
	info := m.toLeaseInfoLocked(rec, now, false)
	m.removeLeaseLocked(rec)
	return info, nil
}

// List returns all active leases sorted by (Resource, Target) with LeaseID redacted to "".
func (m *Manager) List() []protocol.LeaseInfo {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.currentTime()
	m.purgeExpiredLocked(now)

	out := make([]protocol.LeaseInfo, 0, len(m.byKey))
	for _, rec := range m.byKey {
		out = append(out, m.toLeaseInfoLocked(rec, now, false))
	}
	sortLeaseInfos(out)
	return out
}

// ActiveCount returns the count of non-expired leases currently held.
func (m *Manager) ActiveCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.currentTime()
	m.purgeExpiredLocked(now)
	return len(m.byKey)
}

// ResolveSimulatorTarget resolves providedLeaseID in constant time to its leased simulator UDID.
func (m *Manager) ResolveSimulatorTarget(providedLeaseID string) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.currentTime()
	m.purgeExpiredLocked(now)

	rec := m.findLeaseByIDLocked(providedLeaseID)
	if rec == nil || rec.resource != "simulator" {
		return "", false
	}
	return rec.target, true
}

// CheckBootedUnleased rejects an unleased "booted" simulator call when any booted UDID is actively leased.
func (m *Manager) CheckBootedUnleased(bootedUDIDs []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.currentTime()
	m.purgeExpiredLocked(now)

	for _, rawUDID := range bootedUDIDs {
		udid := strings.TrimSpace(rawUDID)
		if udid == "" {
			continue
		}
		if rec := m.byKey["simulator:"+udid]; rec != nil {
			return &LeaseConflictError{
				Holder: m.toLeaseInfoLocked(rec, now, false),
			}
		}
	}
	return nil
}

// CheckAndTouch enforces lease exclusivity on mutating routes while preserving unleased idle access
// and failing closed with ErrLeaseExpired when a stale lease ID is presented against an unleased target.
func (m *Manager) CheckAndTouch(resource, target, providedLeaseID string) error {
	key, err := ResourceKey(resource, target)
	if err != nil {
		return err
	}
	res := strings.ToLower(strings.TrimSpace(resource))
	tgt := strings.TrimSpace(target)
	provided := strings.TrimSpace(providedLeaseID)

	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.currentTime()
	m.purgeExpiredLocked(now)

	rec := m.findActiveByKeyLocked(res, tgt, key)
	if rec == nil {
		if provided != "" {
			return ErrLeaseExpired
		}
		return nil
	}
	if constantTimeEqual(rec.id, provided) {
		rec.expiresAt = now.Add(rec.ttl)
		return nil
	}
	return &LeaseConflictError{
		Holder: m.toLeaseInfoLocked(rec, now, false),
	}
}

// TouchIfPresent allows read-only operations with an empty providedLeaseID even while leased,
// and validates + slides TTL (or returns ErrLeaseExpired) when providedLeaseID is non-empty.
func (m *Manager) TouchIfPresent(resource, target, providedLeaseID string) error {
	provided := strings.TrimSpace(providedLeaseID)
	if provided == "" {
		return nil
	}
	key, err := ResourceKey(resource, target)
	if err != nil {
		return err
	}
	res := strings.ToLower(strings.TrimSpace(resource))
	tgt := strings.TrimSpace(target)

	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.currentTime()
	m.purgeExpiredLocked(now)

	rec := m.findActiveByKeyLocked(res, tgt, key)
	if rec == nil || !constantTimeEqual(rec.id, provided) {
		return ErrLeaseExpired
	}
	rec.expiresAt = now.Add(rec.ttl)
	return nil
}

// CheckAndTouchKey validates and enforces CheckAndTouch semantics for a canonical resource key.
func (m *Manager) CheckAndTouchKey(key, providedLeaseID string) error {
	res, tgt, err := parseResourceKey(key)
	if err != nil {
		return err
	}
	return m.CheckAndTouch(res, tgt, providedLeaseID)
}

func (m *Manager) currentTime() time.Time {
	if m.now != nil {
		return m.now().UTC()
	}
	return time.Now().UTC()
}

func (m *Manager) resolveTTL(ttlSec int) time.Duration {
	if ttlSec <= 0 {
		return m.defaultTTL
	}
	d := time.Duration(ttlSec) * time.Second
	if d < minLeaseTTLSec*time.Second {
		return minLeaseTTLSec * time.Second
	}
	if d > m.maxTTL {
		return m.maxTTL
	}
	return d
}

func (m *Manager) purgeExpiredLocked(now time.Time) {
	for _, rec := range m.byKey {
		if !now.Before(rec.expiresAt) {
			m.removeLeaseLocked(rec)
		}
	}
}

func (m *Manager) storeLeaseLocked(rec *leaseRecord) {
	m.byKey[rec.key] = rec
	if rec.resource == "device" {
		for _, alias := range rec.aliases {
			m.deviceAliases[alias] = rec
		}
	}
}

func (m *Manager) removeLeaseLocked(rec *leaseRecord) {
	if rec == nil {
		return
	}
	if cur := m.byKey[rec.key]; cur == rec {
		delete(m.byKey, rec.key)
	}
	if rec.resource == "device" {
		for _, alias := range rec.aliases {
			if cur := m.deviceAliases[alias]; cur == rec {
				delete(m.deviceAliases, alias)
			}
		}
	}
}

func (m *Manager) findActiveByKeyLocked(res, tgt, key string) *leaseRecord {
	if rec := m.byKey[key]; rec != nil {
		return rec
	}
	if res == "device" {
		return m.deviceAliases[tgt]
	}
	return nil
}

func (m *Manager) findAcquireConflictsLocked(res, tgt, key string, aliases []string) []*leaseRecord {
	seen := make(map[*leaseRecord]struct{})
	var out []*leaseRecord
	add := func(rec *leaseRecord) {
		if rec == nil {
			return
		}
		if _, ok := seen[rec]; ok {
			return
		}
		seen[rec] = struct{}{}
		out = append(out, rec)
	}

	add(m.byKey[key])
	if res == "device" {
		add(m.deviceAliases[tgt])
		for _, alias := range aliases {
			add(m.byKey["device:"+alias])
			add(m.deviceAliases[alias])
		}
	}
	return out
}

func (m *Manager) findLeaseByIDLocked(providedLeaseID string) *leaseRecord {
	id := strings.TrimSpace(providedLeaseID)
	if id == "" {
		return nil
	}
	// Compare every active lease without early exit so matching position does not leak timing.
	var matched *leaseRecord
	for _, rec := range m.byKey {
		if constantTimeEqual(rec.id, id) {
			matched = rec
		}
	}
	return matched
}

func (m *Manager) collectRedactedByResourceLocked(res string, now time.Time) []protocol.LeaseInfo {
	out := make([]protocol.LeaseInfo, 0)
	for _, rec := range m.byKey {
		if rec.resource == res {
			out = append(out, m.toLeaseInfoLocked(rec, now, false))
		}
	}
	sortLeaseInfos(out)
	return out
}

func (m *Manager) toLeaseInfoLocked(rec *leaseRecord, now time.Time, includeID bool) protocol.LeaseInfo {
	info := protocol.LeaseInfo{
		Resource:     rec.resource,
		Target:       rec.target,
		Owner:        rec.owner,
		AcquiredAt:   rec.acquiredAt,
		ExpiresAt:    rec.expiresAt,
		TTLSec:       int(rec.ttl / time.Second),
		RemainingSec: remainingSec(rec.expiresAt, now),
	}
	if includeID {
		info.LeaseID = rec.id
	}
	if rec.simulator != nil {
		simCopy := *rec.simulator
		info.Simulator = &simCopy
	}
	return info
}

func sortLeaseInfos(items []protocol.LeaseInfo) {
	sort.Slice(items, func(i, j int) bool {
		if items[i].Resource != items[j].Resource {
			return items[i].Resource < items[j].Resource
		}
		if items[i].Target != items[j].Target {
			return items[i].Target < items[j].Target
		}
		return items[i].AcquiredAt.Before(items[j].AcquiredAt)
	})
}

func normalizeDeviceAliases(target string, aliases []string) []string {
	seen := make(map[string]struct{}, len(aliases)+1)
	out := make([]string, 0, len(aliases)+1)
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	add(target)
	for _, a := range aliases {
		add(a)
	}
	return out
}

func simulatorCandidateBetter(a, b protocol.SimulatorDevice, pref string) bool {
	tierA := simulatorCandidateTier(a, pref)
	tierB := simulatorCandidateTier(b, pref)
	if tierA != tierB {
		return tierA < tierB
	}
	if tierA == 3 {
		bootedA := strings.EqualFold(a.State, "Booted")
		bootedB := strings.EqualFold(b.State, "Booted")
		if bootedA != bootedB {
			return bootedA
		}
	}
	if cmp := compareRuntimeVersionDesc(a.Runtime, b.Runtime); cmp != 0 {
		return cmp < 0
	}
	if a.Name != b.Name {
		return a.Name < b.Name
	}
	return a.UDID < b.UDID
}

func simulatorCandidateTier(d protocol.SimulatorDevice, pref string) int {
	booted := strings.EqualFold(d.State, "Booted")
	matches := pref == "" || strings.Contains(strings.ToLower(d.Name), pref)
	switch {
	case booted && matches:
		return 1
	case !booted && matches:
		return 2
	default:
		return 3
	}
}

func compareRuntimeVersionDesc(a, b string) int {
	va := parseRuntimeVersion(a)
	vb := parseRuntimeVersion(b)
	maxLen := len(va)
	if len(vb) > maxLen {
		maxLen = len(vb)
	}
	for i := 0; i < maxLen; i++ {
		var na, nb int
		if i < len(va) {
			na = va[i]
		}
		if i < len(vb) {
			nb = vb[i]
		}
		if na != nb {
			if na > nb {
				return -1
			}
			return 1
		}
	}
	la := strings.ToLower(strings.TrimSpace(a))
	lb := strings.ToLower(strings.TrimSpace(b))
	if la != lb {
		if la > lb {
			return -1
		}
		return 1
	}
	return 0
}

func parseRuntimeVersion(rt string) []int {
	var nums []int
	i := 0
	for i < len(rt) {
		if rt[i] < '0' || rt[i] > '9' {
			i++
			continue
		}
		j := i
		for j < len(rt) && rt[j] >= '0' && rt[j] <= '9' {
			j++
		}
		if n, err := strconv.Atoi(rt[i:j]); err == nil {
			nums = append(nums, n)
		}
		i = j
	}
	return nums
}

func remainingSec(expiresAt, now time.Time) int {
	rem := expiresAt.Sub(now)
	if rem <= 0 {
		return 0
	}
	secs := int(rem / time.Second)
	if rem%time.Second != 0 {
		secs++
	}
	return secs
}

func constantTimeEqual(a, b string) bool {
	return len(a) > 0 && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func generateLeaseID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate lease id: %w", err)
	}
	return "ls_" + hex.EncodeToString(b[:]), nil
}
