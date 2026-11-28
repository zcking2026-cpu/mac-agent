package lease

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mac-agent/mac-agent/internal/protocol"
)

func testClock(start time.Time) (*time.Time, func() time.Time) {
	cur := start.UTC()
	return &cur, func() time.Time {
		return cur
	}
}

func assertValidLeaseID(t *testing.T, id string) {
	t.Helper()
	if !strings.HasPrefix(id, "ls_") || len(id) != 35 {
		t.Fatalf("LeaseID = %q, want ls_<32hex>", id)
	}
	for _, c := range id[3:] {
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
		if !isHex {
			t.Fatalf("LeaseID = %q contains non-hex char %q", id, c)
		}
	}
}

func TestLeaseAcquireRenewReleaseAndSlidingExpiry(t *testing.T) {
	defaultMgr := NewManager(0, 0)
	if defaultMgr.defaultTTL != 180*time.Second || defaultMgr.maxTTL != 1800*time.Second {
		t.Fatalf("default TTLs = (%v, %v), want (180s, 1800s)", defaultMgr.defaultTTL, defaultMgr.maxTTL)
	}
	clampedMgr := NewManager(300, 100)
	if clampedMgr.maxTTL < clampedMgr.defaultTTL {
		t.Fatalf("expected maxTTL (%v) >= defaultTTL (%v)", clampedMgr.maxTTL, clampedMgr.defaultTTL)
	}

	nowPtr, nowFn := testClock(time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC))
	mgr := NewManager(30, 120)
	mgr.now = nowFn

	// Acquire desktop lease with empty owner (defaults to "anonymous") and default TTL (30s).
	info, err := mgr.Acquire(protocol.LeaseAcquireRequest{
		Resource: "desktop",
	}, nil)
	if err != nil {
		t.Fatalf("Acquire desktop failed: %v", err)
	}
	assertValidLeaseID(t, info.LeaseID)
	if info.Resource != "desktop" || info.Target != "" {
		t.Fatalf("unexpected resource/target: %+v", info)
	}
	if info.Owner != "anonymous" {
		t.Fatalf("Owner = %q, want anonymous", info.Owner)
	}
	if info.TTLSec != 30 || info.RemainingSec != 30 {
		t.Fatalf("TTLSec/RemainingSec = (%d, %d), want (30, 30)", info.TTLSec, info.RemainingSec)
	}
	if mgr.ActiveCount() != 1 {
		t.Fatalf("ActiveCount = %d, want 1", mgr.ActiveCount())
	}

	// List() must redact LeaseID to "".
	listed := mgr.List()
	if len(listed) != 1 {
		t.Fatalf("len(List()) = %d, want 1", len(listed))
	}
	if listed[0].LeaseID != "" {
		t.Fatalf("List()[0].LeaseID = %q, want redacted empty string", listed[0].LeaseID)
	}
	if listed[0].Owner != "anonymous" || listed[0].RemainingSec != 30 {
		t.Fatalf("List()[0] = %+v", listed[0])
	}

	// Unleased or mismatched CheckAndTouch returns *LeaseConflictError with redacted Holder.
	for _, badID := range []string{"", "ls_00000000000000000000000000000000"} {
		err := mgr.CheckAndTouch("desktop", "", badID)
		if !errors.Is(err, ErrLeaseConflict) {
			t.Fatalf("CheckAndTouch(%q) err = %v, want ErrLeaseConflict", badID, err)
		}
		var conflict *LeaseConflictError
		if !errors.As(err, &conflict) {
			t.Fatalf("CheckAndTouch(%q) err type = %T, want *LeaseConflictError", badID, err)
		}
		if conflict.Holder.LeaseID != "" {
			t.Fatalf("LeaseConflictError.Holder.LeaseID leaked: %q", conflict.Holder.LeaseID)
		}
		if conflict.Holder.Resource != "desktop" || conflict.Holder.Owner != "anonymous" {
			t.Fatalf("unexpected Holder metadata: %+v", conflict.Holder)
		}
	}

	// Read-only TouchIfPresent allows empty lease ID while leased, but rejects wrong lease ID with ErrLeaseExpired.
	if err := mgr.TouchIfPresent("desktop", "", ""); err != nil {
		t.Fatalf("TouchIfPresent empty failed: %v", err)
	}
	if err := mgr.TouchIfPresent("desktop", "", "ls_00000000000000000000000000000000"); !errors.Is(err, ErrLeaseExpired) {
		t.Fatalf("TouchIfPresent wrong ID err = %v, want ErrLeaseExpired", err)
	}

	// Advance clock by 20s and verify sliding renewal on CheckAndTouch.
	*nowPtr = nowPtr.Add(20 * time.Second)
	if listed = mgr.List(); len(listed) != 1 || listed[0].RemainingSec != 10 {
		t.Fatalf("after 20s List = %+v, want RemainingSec=10", listed)
	}
	if err := mgr.CheckAndTouch("desktop", "", info.LeaseID); err != nil {
		t.Fatalf("CheckAndTouch with valid ID failed: %v", err)
	}
	if listed = mgr.List(); len(listed) != 1 || listed[0].RemainingSec != 30 {
		t.Fatalf("after CheckAndTouch slide List = %+v, want RemainingSec=30", listed)
	}

	// Advance 10s, test TouchIfPresent sliding renewal.
	*nowPtr = nowPtr.Add(10 * time.Second)
	if err := mgr.TouchIfPresent("desktop", "", info.LeaseID); err != nil {
		t.Fatalf("TouchIfPresent valid ID failed: %v", err)
	}
	if listed = mgr.List(); len(listed) != 1 || listed[0].RemainingSec != 30 {
		t.Fatalf("after TouchIfPresent slide List = %+v, want RemainingSec=30", listed)
	}

	// Renew with custom TTL (clamped to 15..120) returns LeaseID.
	renewed, err := mgr.Renew(info.LeaseID, 5)
	if err != nil {
		t.Fatalf("Renew(5s) failed: %v", err)
	}
	if renewed.LeaseID != info.LeaseID || renewed.TTLSec != 15 || renewed.RemainingSec != 15 {
		t.Fatalf("Renew(5s) = %+v, want clamped 15s with LeaseID", renewed)
	}
	renewedMax, err := mgr.Renew(info.LeaseID, 999)
	if err != nil {
		t.Fatalf("Renew(999s) failed: %v", err)
	}
	if renewedMax.TTLSec != 120 || renewedMax.RemainingSec != 120 {
		t.Fatalf("Renew(999s) = %+v, want clamped 120s", renewedMax)
	}
	*nowPtr = nowPtr.Add(50 * time.Second)
	renewedKeep, err := mgr.Renew(info.LeaseID, 0)
	if err != nil {
		t.Fatalf("Renew(0) failed: %v", err)
	}
	if renewedKeep.TTLSec != 120 || renewedKeep.RemainingSec != 120 {
		t.Fatalf("Renew(0) = %+v, want preserved 120s TTL", renewedKeep)
	}
	if _, err := mgr.Renew("ls_nonexistent", 60); !errors.Is(err, ErrLeaseNotFound) {
		t.Fatalf("Renew unknown err = %v, want ErrLeaseNotFound", err)
	}

	// Advance clock past TTL (exact boundary == expiresAt) -> auto-expired!
	*nowPtr = nowPtr.Add(120 * time.Second)
	if mgr.ActiveCount() != 0 {
		t.Fatalf("ActiveCount after expiry = %d, want 0", mgr.ActiveCount())
	}
	if listed = mgr.List(); len(listed) != 0 {
		t.Fatalf("List after expiry = %+v, want empty", listed)
	}
	// Stale lease_id MUST fail closed with ErrLeaseExpired even after resource is idle.
	if err := mgr.CheckAndTouch("desktop", "", info.LeaseID); !errors.Is(err, ErrLeaseExpired) {
		t.Fatalf("stale CheckAndTouch err = %v, want ErrLeaseExpired", err)
	}
	if err := mgr.TouchIfPresent("desktop", "", info.LeaseID); !errors.Is(err, ErrLeaseExpired) {
		t.Fatalf("stale TouchIfPresent err = %v, want ErrLeaseExpired", err)
	}
	// Unleased caller is allowed again once expired.
	if err := mgr.CheckAndTouch("desktop", "", ""); err != nil {
		t.Fatalf("unleased CheckAndTouch after expiry failed: %v", err)
	}
	if err := mgr.Release(info.LeaseID); !errors.Is(err, ErrLeaseNotFound) {
		t.Fatalf("Release expired err = %v, want ErrLeaseNotFound", err)
	}

	// Explicit Acquire -> Release lifecycle.
	info2, err := mgr.Acquire(protocol.LeaseAcquireRequest{
		Resource: "desktop",
		Owner:    "agent-2",
		TTLSec:   45,
	}, nil)
	if err != nil {
		t.Fatalf("second Acquire failed: %v", err)
	}
	if err := mgr.Release(info2.LeaseID); err != nil {
		t.Fatalf("Release failed: %v", err)
	}
	if mgr.ActiveCount() != 0 {
		t.Fatalf("ActiveCount after Release = %d, want 0", mgr.ActiveCount())
	}
	if err := mgr.CheckAndTouch("desktop", "", info2.LeaseID); !errors.Is(err, ErrLeaseExpired) {
		t.Fatalf("released CheckAndTouch err = %v, want ErrLeaseExpired", err)
	}
}

func TestLeaseForceTakeoverAndValidation(t *testing.T) {
	mgr := NewManager(180, 1800)

	// 1. Force takeover on desktop.
	first, err := mgr.Acquire(protocol.LeaseAcquireRequest{
		Resource: "desktop",
		Owner:    "agent-a",
	}, nil)
	if err != nil {
		t.Fatalf("Acquire first desktop failed: %v", err)
	}
	second, err := mgr.Acquire(protocol.LeaseAcquireRequest{
		Resource: "desktop",
		Owner:    "agent-b",
		Force:    true,
	}, nil)
	if err != nil {
		t.Fatalf("Force acquire desktop failed: %v", err)
	}
	if second.LeaseID == first.LeaseID || second.Owner != "agent-b" {
		t.Fatalf("unexpected takeover lease: %+v (first=%+v)", second, first)
	}
	// Old holder receives ErrLeaseConflict with redacted Holder showing agent-b.
	err = mgr.CheckAndTouch("desktop", "", first.LeaseID)
	var conflict *LeaseConflictError
	if !errors.As(err, &conflict) {
		t.Fatalf("old holder CheckAndTouch err = %v, want *LeaseConflictError", err)
	}
	if conflict.Holder.LeaseID != "" || conflict.Holder.Owner != "agent-b" {
		t.Fatalf("unexpected conflict holder: %+v", conflict.Holder)
	}
	if err := mgr.CheckAndTouch("desktop", "", second.LeaseID); err != nil {
		t.Fatalf("new holder CheckAndTouch failed: %v", err)
	}

	// 2. Force takeover on explicit simulator UDID.
	simUDID := "11111111-2222-3333-4444-555555555555"
	simA, err := mgr.Acquire(protocol.LeaseAcquireRequest{
		Resource: "simulator",
		Target:   simUDID,
		Owner:    "sim-agent-a",
	}, nil)
	if err != nil {
		t.Fatalf("Acquire explicit simulator failed: %v", err)
	}
	simB, err := mgr.Acquire(protocol.LeaseAcquireRequest{
		Resource: "simulator",
		Target:   simUDID,
		Owner:    "sim-agent-b",
		Force:    true,
	}, nil)
	if err != nil {
		t.Fatalf("Force acquire explicit simulator failed: %v", err)
	}
	if err := mgr.CheckAndTouch("simulator", simUDID, simA.LeaseID); !errors.Is(err, ErrLeaseConflict) {
		t.Fatalf("old sim holder CheckAndTouch err = %v, want ErrLeaseConflict", err)
	}
	if err := mgr.CheckAndTouch("simulator", simUDID, simB.LeaseID); err != nil {
		t.Fatalf("new sim holder CheckAndTouch failed: %v", err)
	}

	// 3. Reject force=true on empty simulator target in both Acquire and AllocateSimulator.
	if _, err := mgr.Acquire(protocol.LeaseAcquireRequest{
		Resource: "simulator",
		Target:   "",
		Force:    true,
	}, nil); !errors.Is(err, ErrInvalidLeaseRequest) || !strings.Contains(err.Error(), "force=true requires an explicit simulator target UDID") {
		t.Fatalf("Acquire simulator empty+force err = %v, want ErrInvalidLeaseRequest with explicit UDID message", err)
	}
	if _, _, err := mgr.AllocateSimulator([]protocol.SimulatorDevice{
		{UDID: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE", Name: "iPhone 16", Runtime: "iOS 18.2", State: "Booted", IsAvailable: true},
	}, protocol.LeaseAcquireRequest{
		Resource: "simulator",
		Force:    true,
	}); !errors.Is(err, ErrInvalidLeaseRequest) {
		t.Fatalf("AllocateSimulator force=true err = %v, want ErrInvalidLeaseRequest", err)
	}
	if _, err := mgr.Acquire(protocol.LeaseAcquireRequest{
		Resource: "simulator",
		Target:   "",
	}, nil); !errors.Is(err, ErrInvalidLeaseRequest) {
		t.Fatalf("Acquire simulator empty target err = %v, want ErrInvalidLeaseRequest", err)
	}

	// 4. Reject "booted" (case-insensitive) and invalid ResourceKey inputs.
	badKeys := []struct {
		resource string
		target   string
	}{
		{"simulator", "booted"},
		{"simulator", "BOOTED"},
		{"simulator", "../bad"},
		{"desktop", "extra"},
		{"device", ""},
		{"device", "../bad"},
		{"unknown", "foo"},
	}
	for _, tc := range badKeys {
		if _, err := ResourceKey(tc.resource, tc.target); !errors.Is(err, ErrInvalidLeaseRequest) {
			t.Fatalf("ResourceKey(%q, %q) err = %v, want ErrInvalidLeaseRequest", tc.resource, tc.target, err)
		}
		if _, err := mgr.Acquire(protocol.LeaseAcquireRequest{Resource: tc.resource, Target: tc.target}, nil); !errors.Is(err, ErrInvalidLeaseRequest) {
			t.Fatalf("Acquire(%q, %q) err = %v, want ErrInvalidLeaseRequest", tc.resource, tc.target, err)
		}
	}

	// CheckAndTouchKey delegates cleanly on canonical keys.
	if err := mgr.CheckAndTouchKey("simulator:"+simUDID, simB.LeaseID); err != nil {
		t.Fatalf("CheckAndTouchKey valid sim failed: %v", err)
	}
	if err := mgr.CheckAndTouchKey("simulator:"+simUDID, ""); !errors.Is(err, ErrLeaseConflict) {
		t.Fatalf("CheckAndTouchKey unleased err = %v, want ErrLeaseConflict", err)
	}
	if err := mgr.CheckAndTouchKey("badkey", ""); !errors.Is(err, ErrInvalidLeaseRequest) {
		t.Fatalf("CheckAndTouchKey invalid err = %v, want ErrInvalidLeaseRequest", err)
	}
}

func TestLeasePhysicalDeviceAliasMatching(t *testing.T) {
	nowPtr, nowFn := testClock(time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC))
	mgr := NewManager(60, 300)
	mgr.now = nowFn

	hwUDID := "00008130-0011223344556677"
	coreDevID := "AAAAAAAA-1111-2222-3333-444444444444"

	info, err := mgr.Acquire(protocol.LeaseAcquireRequest{
		Resource: "device",
		Target:   hwUDID,
		Owner:    "device-holder",
	}, []string{hwUDID, coreDevID})
	if err != nil {
		t.Fatalf("Acquire device with aliases failed: %v", err)
	}
	assertValidLeaseID(t, info.LeaseID)
	if mgr.ActiveCount() != 1 || len(mgr.List()) != 1 {
		t.Fatalf("expected 1 active lease, count=%d list=%d", mgr.ActiveCount(), len(mgr.List()))
	}

	// Cross-ID unleased and wrong-ID access via CoreDevice identifier must fail with LeaseConflictError (redacted).
	for _, id := range []string{"", "ls_wrong"} {
		err := mgr.CheckAndTouch("device", coreDevID, id)
		var conflict *LeaseConflictError
		if !errors.As(err, &conflict) {
			t.Fatalf("CheckAndTouch(coreDevID, %q) err = %v, want *LeaseConflictError", id, err)
		}
		if conflict.Holder.LeaseID != "" || conflict.Holder.Target != hwUDID {
			t.Fatalf("unexpected holder in cross-ID conflict: %+v", conflict.Holder)
		}
	}

	// Holder's lease ID works on BOTH hardware UDID and CoreDevice identifier, sliding TTL.
	*nowPtr = nowPtr.Add(30 * time.Second)
	if err := mgr.CheckAndTouch("device", coreDevID, info.LeaseID); err != nil {
		t.Fatalf("CheckAndTouch(coreDevID, valid) failed: %v", err)
	}
	if listed := mgr.List(); len(listed) != 1 || listed[0].RemainingSec != 60 {
		t.Fatalf("expected TTL slid to 60s after cross-ID CheckAndTouch, got %+v", listed)
	}

	*nowPtr = nowPtr.Add(15 * time.Second)
	if err := mgr.TouchIfPresent("device", hwUDID, info.LeaseID); err != nil {
		t.Fatalf("TouchIfPresent(hwUDID, valid) failed: %v", err)
	}
	if listed := mgr.List(); len(listed) != 1 || listed[0].RemainingSec != 60 {
		t.Fatalf("expected TTL slid to 60s after TouchIfPresent, got %+v", listed)
	}
	if err := mgr.TouchIfPresent("device", coreDevID, ""); err != nil {
		t.Fatalf("TouchIfPresent(coreDevID, empty) failed: %v", err)
	}
	if err := mgr.TouchIfPresent("device", coreDevID, "ls_wrong"); !errors.Is(err, ErrLeaseExpired) {
		t.Fatalf("TouchIfPresent(coreDevID, wrong) err = %v, want ErrLeaseExpired", err)
	}

	// CheckAndTouchKey via alias key also enforces and accepts holder.
	if err := mgr.CheckAndTouchKey("device:"+coreDevID, info.LeaseID); err != nil {
		t.Fatalf("CheckAndTouchKey alias failed: %v", err)
	}
	if err := mgr.CheckAndTouchKey("device:"+coreDevID, ""); !errors.Is(err, ErrLeaseConflict) {
		t.Fatalf("CheckAndTouchKey alias unleased err = %v, want ErrLeaseConflict", err)
	}

	// Unleased Acquire targeting the CoreDevice identifier detects the alias conflict.
	if _, err := mgr.Acquire(protocol.LeaseAcquireRequest{
		Resource: "device",
		Target:   coreDevID,
		Owner:    "other",
	}, nil); !errors.Is(err, ErrLeaseConflict) {
		t.Fatalf("Acquire on alias without force err = %v, want ErrLeaseConflict", err)
	}

	// Force takeover targeting CoreDevice identifier cleanly revokes old mappings.
	takeover, err := mgr.Acquire(protocol.LeaseAcquireRequest{
		Resource: "device",
		Target:   coreDevID,
		Owner:    "device-takeover",
		Force:    true,
	}, []string{coreDevID, hwUDID})
	if err != nil {
		t.Fatalf("Force takeover via alias failed: %v", err)
	}
	if mgr.ActiveCount() != 1 {
		t.Fatalf("ActiveCount after force takeover = %d, want 1", mgr.ActiveCount())
	}
	if err := mgr.CheckAndTouch("device", hwUDID, info.LeaseID); !errors.Is(err, ErrLeaseConflict) {
		t.Fatalf("revoked holder CheckAndTouch err = %v, want ErrLeaseConflict", err)
	}
	if err := mgr.CheckAndTouch("device", hwUDID, takeover.LeaseID); err != nil {
		t.Fatalf("new holder CheckAndTouch via hwUDID failed: %v", err)
	}

	// Release clears both canonical key and aliases.
	if err := mgr.Release(takeover.LeaseID); err != nil {
		t.Fatalf("Release takeover failed: %v", err)
	}
	if err := mgr.CheckAndTouch("device", hwUDID, ""); err != nil {
		t.Fatalf("unleased CheckAndTouch after release failed: %v", err)
	}
	if err := mgr.CheckAndTouch("device", coreDevID, ""); err != nil {
		t.Fatalf("unleased CheckAndTouch alias after release failed: %v", err)
	}
}

func TestLeaseSimulatorAutoAllocationAndConcurrency(t *testing.T) {
	devices := []protocol.SimulatorDevice{
		{UDID: "SIM-IPHONE-BOOTED", Name: "iPhone 16 Pro", Runtime: "iOS 18.2", State: "Booted", IsAvailable: true},
		{UDID: "SIM-IPHONE-SHUTDOWN", Name: "iPhone 15", Runtime: "iOS 17.5", State: "Shutdown", IsAvailable: true},
		{UDID: "SIM-UNAVAILABLE", Name: "iPhone 14", Runtime: "iOS 16.0", State: "Shutdown", IsAvailable: false},
	}

	// 1. Concurrent auto-allocation on 2-simulator pool: exactly 2 distinct UDIDs, 3rd+ get LeaseConflictError with hint.
	concMgr := NewManager(180, 1800)
	const workers = 8
	var wg sync.WaitGroup
	type allocRes struct {
		info protocol.LeaseInfo
		dev  protocol.SimulatorDevice
		err  error
	}
	results := make(chan allocRes, workers)
	startGate := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startGate
			info, dev, err := concMgr.AllocateSimulator(devices, protocol.LeaseAcquireRequest{
				Resource: "simulator",
				Owner:    "worker",
			})
			results <- allocRes{info: info, dev: dev, err: err}
		}(i)
	}
	close(startGate)
	wg.Wait()
	close(results)

	allocatedUDIDs := make(map[string]bool)
	var conflictErrs []*LeaseConflictError
	for res := range results {
		if res.err == nil {
			assertValidLeaseID(t, res.info.LeaseID)
			if res.info.Simulator == nil || res.info.Simulator.UDID != res.dev.UDID {
				t.Fatalf("returned Simulator mismatch: info=%+v dev=%+v", res.info.Simulator, res.dev)
			}
			if allocatedUDIDs[res.dev.UDID] {
				t.Fatalf("duplicate simulator UDID allocated concurrently: %s", res.dev.UDID)
			}
			if res.dev.UDID == "SIM-UNAVAILABLE" {
				t.Fatalf("unavailable simulator was allocated")
			}
			allocatedUDIDs[res.dev.UDID] = true
		} else {
			var conflict *LeaseConflictError
			if !errors.As(res.err, &conflict) {
				t.Fatalf("pool exhaustion err = %v, want *LeaseConflictError", res.err)
			}
			conflictErrs = append(conflictErrs, conflict)
		}
	}
	if len(allocatedUDIDs) != 2 {
		t.Fatalf("allocated distinct UDIDs = %d, want 2 (%v)", len(allocatedUDIDs), allocatedUDIDs)
	}
	if len(conflictErrs) != workers-2 {
		t.Fatalf("conflict count = %d, want %d", len(conflictErrs), workers-2)
	}
	for _, ce := range conflictErrs {
		if len(ce.Active) != 2 {
			t.Fatalf("conflict Active count = %d, want 2", len(ce.Active))
		}
		for _, act := range ce.Active {
			if act.LeaseID != "" {
				t.Fatalf("conflict Active leaked LeaseID: %q", act.LeaseID)
			}
		}
		if !strings.Contains(ce.Hint, "simctl") || !strings.Contains(ce.Hint, "create") {
			t.Fatalf("conflict Hint = %q, want simctl create hint", ce.Hint)
		}
	}

	// 2. CheckBootedUnleased & ResolveSimulatorTarget.
	if err := concMgr.CheckBootedUnleased([]string{"SIM-IPHONE-BOOTED"}); !errors.Is(err, ErrLeaseConflict) {
		t.Fatalf("CheckBootedUnleased when booted sim leased err = %v, want ErrLeaseConflict", err)
	}
	var bootConflict *LeaseConflictError
	if err := concMgr.CheckBootedUnleased([]string{"SIM-IPHONE-BOOTED"}); errors.As(err, &bootConflict) {
		if bootConflict.Holder.LeaseID != "" {
			t.Fatalf("CheckBootedUnleased leaked LeaseID: %q", bootConflict.Holder.LeaseID)
		}
	}

	listed := concMgr.List()
	if len(listed) != 2 {
		t.Fatalf("List length = %d, want 2", len(listed))
	}
	// Acquire a desktop lease to verify ResolveSimulatorTarget rejects non-simulator lease IDs.
	deskInfo, err := concMgr.Acquire(protocol.LeaseAcquireRequest{Resource: "desktop"}, nil)
	if err != nil {
		t.Fatalf("Acquire desktop failed: %v", err)
	}
	if target, ok := concMgr.ResolveSimulatorTarget(deskInfo.LeaseID); ok || target != "" {
		t.Fatalf("ResolveSimulatorTarget(desktop) = (%q, %v), want (\"\", false)", target, ok)
	}

	// 3. Tier selection, device_name preference, and version-aware runtime ordering.
	tierMgr := NewManager(180, 1800)
	tierDevices := []protocol.SimulatorDevice{
		{UDID: "SIM-IPAD-BOOTED", Name: "iPad Pro 13-inch", Runtime: "iOS 18.2", State: "Booted", IsAvailable: true},
		{UDID: "SIM-IPHONE-OLD", Name: "iPhone SE", Runtime: "iOS 9.3", State: "Shutdown", IsAvailable: true},
		{UDID: "SIM-IPHONE-MID", Name: "iPhone 16", Runtime: "iOS 18.2", State: "Shutdown", IsAvailable: true},
		{UDID: "SIM-IPHONE-NEW", Name: "iPhone 16 Plus", Runtime: "iOS 18.10", State: "Shutdown", IsAvailable: true},
		{UDID: "SIM-IPHONE-BOOTED", Name: "iPhone 15", Runtime: "iOS 17.5", State: "Booted", IsAvailable: true},
	}

	// Tier 1: Booted + default "iphone" beats Shutdown newer runtime.
	t1Info, t1Dev, err := tierMgr.AllocateSimulator(tierDevices, protocol.LeaseAcquireRequest{Resource: "simulator"})
	if err != nil {
		t.Fatalf("Tier 1 AllocateSimulator failed: %v", err)
	}
	if t1Dev.UDID != "SIM-IPHONE-BOOTED" {
		t.Fatalf("Tier 1 selected %s, want SIM-IPHONE-BOOTED", t1Dev.UDID)
	}
	if resolved, ok := tierMgr.ResolveSimulatorTarget(t1Info.LeaseID); !ok || resolved != "SIM-IPHONE-BOOTED" {
		t.Fatalf("ResolveSimulatorTarget = (%q, %v), want (SIM-IPHONE-BOOTED, true)", resolved, ok)
	}

	// Explicit device_name="iPad" prefers iPad Pro over remaining shutdown iPhones.
	_, ipadDev, err := tierMgr.AllocateSimulator(tierDevices, protocol.LeaseAcquireRequest{
		Resource:   "simulator",
		DeviceName: "iPad",
	})
	if err != nil {
		t.Fatalf("iPad AllocateSimulator failed: %v", err)
	}
	if ipadDev.UDID != "SIM-IPAD-BOOTED" {
		t.Fatalf("iPad preference selected %s, want SIM-IPAD-BOOTED", ipadDev.UDID)
	}

	// Tier 2: Shutdown iPhones prefer newest version-aware runtime (iOS 18.10 > iOS 18.2 > iOS 9.3).
	_, t2aDev, err := tierMgr.AllocateSimulator(tierDevices, protocol.LeaseAcquireRequest{Resource: "simulator"})
	if err != nil {
		t.Fatalf("Tier 2a AllocateSimulator failed: %v", err)
	}
	if t2aDev.UDID != "SIM-IPHONE-NEW" {
		t.Fatalf("Tier 2a selected %s (%s), want SIM-IPHONE-NEW (iOS 18.10)", t2aDev.UDID, t2aDev.Runtime)
	}
	_, t2bDev, err := tierMgr.AllocateSimulator(tierDevices, protocol.LeaseAcquireRequest{Resource: "simulator"})
	if err != nil {
		t.Fatalf("Tier 2b AllocateSimulator failed: %v", err)
	}
	if t2bDev.UDID != "SIM-IPHONE-MID" {
		t.Fatalf("Tier 2b selected %s (%s), want SIM-IPHONE-MID (iOS 18.2)", t2bDev.UDID, t2bDev.Runtime)
	}

	// Tier 3 fallback: request "NonExistentModel", still allocates remaining unleased simulator (SIM-IPHONE-OLD).
	_, t3Dev, err := tierMgr.AllocateSimulator(tierDevices, protocol.LeaseAcquireRequest{
		Resource:   "simulator",
		DeviceName: "AppleTV",
	})
	if err != nil {
		t.Fatalf("Tier 3 AllocateSimulator failed: %v", err)
	}
	if t3Dev.UDID != "SIM-IPHONE-OLD" {
		t.Fatalf("Tier 3 selected %s, want SIM-IPHONE-OLD", t3Dev.UDID)
	}

	// Unleased booted check passes once booted simulator lease is released.
	if err := tierMgr.Release(t1Info.LeaseID); err != nil {
		t.Fatalf("Release t1 failed: %v", err)
	}
	if err := tierMgr.CheckBootedUnleased([]string{"SIM-IPHONE-BOOTED"}); err != nil {
		t.Fatalf("CheckBootedUnleased after release err = %v, want nil", err)
	}
	if resolved, ok := tierMgr.ResolveSimulatorTarget(t1Info.LeaseID); ok || resolved != "" {
		t.Fatalf("ResolveSimulatorTarget after release = (%q, %v), want (\"\", false)", resolved, ok)
	}
}
