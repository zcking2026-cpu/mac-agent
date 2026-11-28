package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mac-agent/mac-agent/internal/config"
	"github.com/mac-agent/mac-agent/internal/lease"
	"github.com/mac-agent/mac-agent/internal/protocol"
)

type headerRecordingRoundTripper struct {
	base    http.RoundTripper
	mu      sync.Mutex
	headers []http.Header
}

func (rt *headerRecordingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.mu.Lock()
	rt.headers = append(rt.headers, req.Header.Clone())
	rt.mu.Unlock()
	return rt.base.RoundTrip(req)
}

func (rt *headerRecordingRoundTripper) lastHeader() http.Header {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if len(rt.headers) == 0 {
		return nil
	}
	return rt.headers[len(rt.headers)-1]
}

func float64Ptr(v float64) *float64 {
	return &v
}

func TestClientLeaseLifecycleTrackingAndGracefulCleanup(t *testing.T) {
	h := newV2ClientHarness(t)
	recorder := &headerRecordingRoundTripper{base: h.client.httpClient.Transport}
	h.client.httpClient.Transport = recorder
	ctx := context.Background()

	initial, err := h.client.ListLeases(ctx)
	if err != nil {
		t.Fatalf("ListLeases initial: %v", err)
	}
	if len(initial) != 0 {
		t.Fatalf("expected 0 initial leases, got %d", len(initial))
	}

	deskLease, err := h.client.AcquireLease(ctx, protocol.LeaseAcquireRequest{
		Resource: "desktop",
		Owner:    "agent-v3-test",
		TTLSec:   120,
	})
	if err != nil {
		t.Fatalf("AcquireLease desktop: %v", err)
	}
	if deskLease.LeaseID == "" || deskLease.Resource != "desktop" || deskLease.Owner != "agent-v3-test" {
		t.Fatalf("unexpected desktop lease info: %+v", deskLease)
	}

	// Control without lease header must fail with 409 resource_leased and structured conflict info.
	_, err = h.client.DesktopControl(ctx, protocol.DesktopControlRequest{Action: "click", X: float64Ptr(10), Y: float64Ptr(20)})
	var httpErr *HTTPError
	if !errors.As(err, &httpErr) {
		t.Fatalf("expected *HTTPError for unleased DesktopControl, got %v", err)
	}
	if httpErr.StatusCode != http.StatusConflict || httpErr.APIError.Code != "resource_leased" {
		t.Fatalf("expected 409 resource_leased, got %d %s", httpErr.StatusCode, httpErr.APIError.Code)
	}
	conflictInfo, ok := httpErr.LeaseConflictInfo()
	if !ok {
		t.Fatalf("expected LeaseConflictInfo() == true, details=%+v", httpErr.APIError.Details)
	}
	if conflictInfo.Resource != "desktop" || conflictInfo.Owner != "agent-v3-test" || conflictInfo.RemainingSec <= 0 {
		t.Fatalf("unexpected LeaseConflictInfo: %+v", conflictInfo)
	}
	if conflictInfo.AcquiredAt.IsZero() || conflictInfo.ExpiresAt.IsZero() {
		t.Fatalf("expected non-zero AcquiredAt/ExpiresAt in LeaseConflictInfo: %+v", conflictInfo)
	}

	// Whitespace-only lease ID should not set the lease header.
	_, err = h.client.DesktopControl(WithLeaseID(ctx, "   "), protocol.DesktopControlRequest{Action: "click", X: float64Ptr(10), Y: float64Ptr(20)})
	if !errors.As(err, &httpErr) || httpErr.APIError.Code != "resource_leased" {
		t.Fatalf("expected 409 resource_leased when WithLeaseID is blank, got %v", err)
	}
	if got := recorder.lastHeader().Get(lease.HeaderName); got != "" {
		t.Fatalf("expected empty %s header for blank WithLeaseID, got %q", lease.HeaderName, got)
	}

	// Control with valid lease ID propagates X-Mac-Agent-Lease-ID and succeeds.
	leasedCtx := WithLeaseID(ctx, "  "+deskLease.LeaseID+"  ")
	ctrlResp, err := h.client.DesktopControl(leasedCtx, protocol.DesktopControlRequest{Action: "click", X: float64Ptr(10), Y: float64Ptr(20)})
	if err != nil {
		t.Fatalf("DesktopControl with WithLeaseID: %v", err)
	}
	if !ctrlResp.OK {
		t.Fatalf("expected DesktopControl OK=true, got %+v", ctrlResp)
	}
	if got := recorder.lastHeader().Get(lease.HeaderName); got != deskLease.LeaseID {
		t.Fatalf("expected %s=%q, got %q", lease.HeaderName, deskLease.LeaseID, got)
	}

	// RenewLease extends TTL.
	renewed, err := h.client.RenewLease(ctx, deskLease.LeaseID, 240)
	if err != nil {
		t.Fatalf("RenewLease: %v", err)
	}
	if renewed.TTLSec != 240 || renewed.RemainingSec <= 0 {
		t.Fatalf("unexpected renewed lease info: %+v", renewed)
	}

	// Acquire a second lease on the simulator.
	simBoot := false
	simLease, err := h.client.AcquireLease(ctx, protocol.LeaseAcquireRequest{
		Resource: "simulator",
		Target:   "11111111-2222-3333-4444-555555555555",
		Owner:    "agent-v3-test",
		TTLSec:   120,
		Boot:     &simBoot,
	})
	if err != nil {
		t.Fatalf("AcquireLease simulator: %v", err)
	}
	if simLease.LeaseID == "" {
		t.Fatalf("expected non-empty simulator lease ID")
	}

	listed, err := h.client.ListLeases(ctx)
	if err != nil {
		t.Fatalf("ListLeases active: %v", err)
	}
	if len(listed) != 2 {
		t.Fatalf("expected 2 active leases, got %d (%+v)", len(listed), listed)
	}

	// Manually release the desktop lease, then let ReleaseTrackedLeases clean up the simulator lease.
	if err := h.client.ReleaseLease(ctx, deskLease.LeaseID); err != nil {
		t.Fatalf("ReleaseLease desktop: %v", err)
	}

	// Releasing an already-released lease returns 404 and clears any tracked entry.
	h.client.leaseMu.Lock()
	h.client.trackedLeases["ls_already_gone"] = struct{}{}
	h.client.leaseMu.Unlock()
	err = h.client.ReleaseLease(ctx, "ls_already_gone")
	if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for already-released lease, got %v", err)
	}
	h.client.leaseMu.Lock()
	_, stillTracked := h.client.trackedLeases["ls_already_gone"]
	h.client.leaseMu.Unlock()
	if stillTracked {
		t.Fatalf("expected 404 ReleaseLease to remove lease ID from trackedLeases")
	}

	releasedCount := h.client.ReleaseTrackedLeases(ctx)
	if releasedCount != 1 {
		t.Fatalf("ReleaseTrackedLeases = %d, want 1", releasedCount)
	}

	afterCleanup, err := h.client.ListLeases(ctx)
	if err != nil {
		t.Fatalf("ListLeases after cleanup: %v", err)
	}
	if len(afterCleanup) != 0 {
		t.Fatalf("expected empty lease list after ReleaseTrackedLeases, got %+v", afterCleanup)
	}

	// Input validation checks.
	if _, err := h.client.RenewLease(ctx, "   ", 60); err == nil {
		t.Fatalf("expected error for blank leaseID in RenewLease")
	}
	if err := h.client.ReleaseLease(ctx, ""); err == nil {
		t.Fatalf("expected error for empty leaseID in ReleaseLease")
	}
}

func TestClientUpgradeDaemonStreamsBinaryAndParams(t *testing.T) {
	payload := []byte("\xfe\xed\xfa\xcfmock-macho-binary-stream")
	sum := sha256.Sum256(payload)
	sumHex := hex.EncodeToString(sum[:])

	t.Run("success streams binary and query params", func(t *testing.T) {
		var gotMethod, gotPath, gotContentType, gotAuth string
		var gotQuerySHA, gotQueryForce, gotQuerySign string
		var gotBody []byte

		mux := http.NewServeMux()
		mux.HandleFunc("POST /v1/daemon/upgrade", func(w http.ResponseWriter, r *http.Request) {
			gotMethod = r.Method
			gotPath = r.URL.Path
			gotContentType = r.Header.Get("Content-Type")
			gotAuth = r.Header.Get("Authorization")
			gotQuerySHA = r.URL.Query().Get("sha256")
			gotQueryForce = r.URL.Query().Get("force")
			gotQuerySign = r.URL.Query().Get("sign_identity")
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatalf("read body: %v", err)
			}
			gotBody = body

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(protocol.DaemonUpgradeResponse{
				OK:            true,
				OldVersion:    "v2.0.0",
				NewVersion:    "v3.0.0",
				OldInstanceID: "inst-old",
				SHA256:        sumHex,
				BinaryPath:    "/Users/test/.local/bin/mac-agentd",
				RestartMode:   "reexec",
				Restarting:    true,
			})
		})

		hc := &http.Client{Transport: &handlerRoundTripper{handler: mux}}
		cli := NewWithHTTPClient(config.ClientConfig{
			URL:   "http://mac-host.local:7820",
			Token: testToken,
		}, hc)

		resp, err := cli.UpgradeDaemon(context.Background(), bytes.NewReader(payload), sumHex, true, "Apple Development: Test")
		if err != nil {
			t.Fatalf("UpgradeDaemon: %v", err)
		}
		if gotMethod != http.MethodPost || gotPath != "/v1/daemon/upgrade" {
			t.Fatalf("unexpected request %s %s", gotMethod, gotPath)
		}
		if gotContentType != "application/octet-stream" {
			t.Fatalf("Content-Type = %q, want application/octet-stream", gotContentType)
		}
		if gotAuth != "Bearer "+testToken {
			t.Fatalf("Authorization = %q, want Bearer token", gotAuth)
		}
		if gotQuerySHA != sumHex || gotQueryForce != "true" || gotQuerySign != "Apple Development: Test" {
			t.Fatalf("unexpected query params: sha256=%q force=%q sign_identity=%q", gotQuerySHA, gotQueryForce, gotQuerySign)
		}
		if !bytes.Equal(gotBody, payload) {
			t.Fatalf("streamed binary mismatch: got %q, want %q", gotBody, payload)
		}
		if !resp.OK || resp.NewVersion != "v3.0.0" || resp.SHA256 != sumHex || !resp.Restarting {
			t.Fatalf("unexpected DaemonUpgradeResponse: %+v", resp)
		}
	})

	t.Run("daemon_busy 409 decodes DaemonBusyInfo", func(t *testing.T) {
		var hasForce, hasSign bool
		mux := http.NewServeMux()
		mux.HandleFunc("POST /v1/daemon/upgrade", func(w http.ResponseWriter, r *http.Request) {
			hasForce = r.URL.Query().Has("force")
			hasSign = r.URL.Query().Has("sign_identity")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(protocol.APIError{
				Code:    "daemon_busy",
				Message: "daemon has active workloads",
				Details: map[string]any{
					"active_jobs":       2,
					"queued_jobs":       1,
					"active_recordings": 1,
					"active_leases":     3,
					"active_syncs":      1,
				},
			})
		})

		hc := &http.Client{Transport: &handlerRoundTripper{handler: mux}}
		cli := NewWithHTTPClient(config.ClientConfig{
			URL:   "http://mac-host.local:7820",
			Token: testToken,
		}, hc)

		_, err := cli.UpgradeDaemon(context.Background(), bytes.NewReader(payload), sumHex, false, "")
		var httpErr *HTTPError
		if !errors.As(err, &httpErr) {
			t.Fatalf("expected *HTTPError, got %v", err)
		}
		if hasForce || hasSign {
			t.Fatalf("expected force and sign_identity omitted when false/empty, got hasForce=%v hasSign=%v", hasForce, hasSign)
		}
		busy, ok := httpErr.DaemonBusyInfo()
		if !ok {
			t.Fatalf("expected DaemonBusyInfo() == true, details=%+v", httpErr.APIError.Details)
		}
		if busy.ActiveJobs != 2 || busy.QueuedJobs != 1 || busy.ActiveRecordings != 1 || busy.ActiveLeases != 3 || busy.ActiveSyncs != 1 {
			t.Fatalf("unexpected DaemonBusyDetails: %+v", busy)
		}
	})

	t.Run("validation and error helper negative cases", func(t *testing.T) {
		cli := NewWithHTTPClient(config.ClientConfig{URL: "http://mac-host.local:7820"}, &http.Client{
			Transport: &handlerRoundTripper{handler: http.NotFoundHandler()},
		})
		if _, err := cli.UpgradeDaemon(context.Background(), nil, sumHex, false, ""); err == nil {
			t.Fatalf("expected error when bin is nil")
		}
		if _, err := cli.UpgradeDaemon(context.Background(), bytes.NewReader(payload), "   ", false, ""); err == nil {
			t.Fatalf("expected error when sha256Hex is blank")
		}

		var nilErr *HTTPError
		if _, ok := nilErr.LeaseConflictInfo(); ok {
			t.Fatalf("expected nil HTTPError LeaseConflictInfo to return false")
		}
		if _, ok := nilErr.DaemonBusyInfo(); ok {
			t.Fatalf("expected nil HTTPError DaemonBusyInfo to return false")
		}

		wrongCode := &HTTPError{
			StatusCode: http.StatusConflict,
			APIError: protocol.APIError{
				Code:    "other_error",
				Details: map[string]any{"resource": "desktop", "acquired_at": time.Now()},
			},
		}
		if _, ok := wrongCode.LeaseConflictInfo(); ok || strings.Contains(wrongCode.APIError.Code, "resource_leased") {
			t.Fatalf("expected wrong error code LeaseConflictInfo to return false")
		}
		if _, ok := wrongCode.DaemonBusyInfo(); ok {
			t.Fatalf("expected wrong error code DaemonBusyInfo to return false")
		}
	})
}
