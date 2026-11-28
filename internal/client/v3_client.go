package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/mac-agent/mac-agent/internal/protocol"
)

type leaseIDContextKey struct{}

// WithLeaseID attaches a hardware lease token to ctx so Client.doRequest propagates X-Mac-Agent-Lease-ID.
// If leaseID is empty after trimming whitespace, ctx is returned unchanged.
func WithLeaseID(ctx context.Context, leaseID string) context.Context {
	trimmed := strings.TrimSpace(leaseID)
	if trimmed == "" {
		return ctx
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, leaseIDContextKey{}, trimmed)
}

func leaseIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	lid, _ := ctx.Value(leaseIDContextKey{}).(string)
	return strings.TrimSpace(lid)
}

// LeaseConflictInfo extracts structured lease-holder metadata from a 409 resource_leased response.
func (e *HTTPError) LeaseConflictInfo() (protocol.LeaseInfo, bool) {
	if e == nil || e.APIError.Code != "resource_leased" || len(e.APIError.Details) == 0 {
		return protocol.LeaseInfo{}, false
	}
	var info protocol.LeaseInfo
	if !decodeDetailsObject(e.APIError.Details, &info) {
		return protocol.LeaseInfo{}, false
	}
	if info.Resource == "" && info.Owner == "" {
		return protocol.LeaseInfo{}, false
	}
	info.LeaseID = ""
	return info, true
}

// DaemonBusyInfo extracts active workload counts from a 409 daemon_busy response.
func (e *HTTPError) DaemonBusyInfo() (protocol.DaemonBusyDetails, bool) {
	if e == nil || e.APIError.Code != "daemon_busy" || len(e.APIError.Details) == 0 {
		return protocol.DaemonBusyDetails{}, false
	}
	var details protocol.DaemonBusyDetails
	if !decodeDetailsObject(e.APIError.Details, &details) {
		return protocol.DaemonBusyDetails{}, false
	}
	return details, true
}

func decodeDetailsObject(details map[string]any, dst any) bool {
	encoded, err := json.Marshal(details)
	if err != nil {
		return false
	}
	return json.Unmarshal(encoded, dst) == nil
}

func (c *Client) trackLease(leaseID string) {
	lid := strings.TrimSpace(leaseID)
	if lid == "" {
		return
	}
	c.leaseMu.Lock()
	if c.trackedLeases == nil {
		c.trackedLeases = make(map[string]struct{})
	}
	c.trackedLeases[lid] = struct{}{}
	c.leaseMu.Unlock()
}

func (c *Client) untrackLease(leaseID string) {
	lid := strings.TrimSpace(leaseID)
	if lid == "" {
		return
	}
	c.leaseMu.Lock()
	delete(c.trackedLeases, lid)
	c.leaseMu.Unlock()
}

// ListLeases calls GET /v1/leases to inspect active hardware leases (with lease_id redacted).
func (c *Client) ListLeases(ctx context.Context) ([]protocol.LeaseInfo, error) {
	var resp []protocol.LeaseInfo
	if err := c.doJSON(ctx, http.MethodGet, "/v1/leases", nil, &resp); err != nil {
		return nil, err
	}
	if resp == nil {
		return []protocol.LeaseInfo{}, nil
	}
	return resp, nil
}

// AcquireLease calls POST /v1/leases and tracks the acquired lease_id for graceful cleanup.
func (c *Client) AcquireLease(ctx context.Context, req protocol.LeaseAcquireRequest) (protocol.LeaseInfo, error) {
	var resp protocol.LeaseInfo
	if err := c.doJSON(ctx, http.MethodPost, "/v1/leases", req, &resp); err != nil {
		return protocol.LeaseInfo{}, err
	}
	if strings.TrimSpace(resp.LeaseID) != "" {
		c.trackLease(resp.LeaseID)
	}
	return resp, nil
}

// RenewLease calls POST /v1/leases/{id}/renew to extend a held lease's TTL.
func (c *Client) RenewLease(ctx context.Context, leaseID string, ttlSec int) (protocol.LeaseInfo, error) {
	lid := strings.TrimSpace(leaseID)
	if lid == "" {
		return protocol.LeaseInfo{}, errors.New("lease_id is required")
	}
	endpoint := "/v1/leases/" + url.PathEscape(lid) + "/renew"
	var resp protocol.LeaseInfo
	if err := c.doJSON(ctx, http.MethodPost, endpoint, protocol.LeaseRenewRequest{TTLSec: ttlSec}, &resp); err != nil {
		return protocol.LeaseInfo{}, err
	}
	return resp, nil
}

// ReleaseLease calls DELETE /v1/leases/{id} and untracks the lease on success or HTTP 404.
func (c *Client) ReleaseLease(ctx context.Context, leaseID string) error {
	lid := strings.TrimSpace(leaseID)
	if lid == "" {
		return errors.New("lease_id is required")
	}
	endpoint := "/v1/leases/" + url.PathEscape(lid)
	err := c.doJSON(ctx, http.MethodDelete, endpoint, nil, nil)
	if err == nil {
		c.untrackLease(lid)
		return nil
	}
	var httpErr *HTTPError
	if errors.As(err, &httpErr) && httpErr.StatusCode == http.StatusNotFound {
		c.untrackLease(lid)
	}
	return err
}

// ReleaseTrackedLeases releases all currently tracked leases in parallel and returns the count released.
func (c *Client) ReleaseTrackedLeases(ctx context.Context) int {
	if ctx == nil {
		ctx = context.Background()
	}
	c.leaseMu.Lock()
	ids := make([]string, 0, len(c.trackedLeases))
	for id := range c.trackedLeases {
		ids = append(ids, id)
	}
	c.leaseMu.Unlock()

	if len(ids) == 0 {
		return 0
	}

	var released atomic.Int64
	var wg sync.WaitGroup
	wg.Add(len(ids))
	for _, id := range ids {
		go func(leaseID string) {
			defer wg.Done()
			if err := c.ReleaseLease(ctx, leaseID); err == nil {
				released.Add(1)
			}
		}(id)
	}
	wg.Wait()
	return int(released.Load())
}

// UpgradeDaemon streams a replacement mac-agentd binary to POST /v1/daemon/upgrade.
func (c *Client) UpgradeDaemon(ctx context.Context, bin io.Reader, sha256Hex string, force bool, signIdentity string) (protocol.DaemonUpgradeResponse, error) {
	if bin == nil {
		return protocol.DaemonUpgradeResponse{}, errors.New("binary reader is required")
	}
	trimmedSHA := strings.TrimSpace(sha256Hex)
	if trimmedSHA == "" {
		return protocol.DaemonUpgradeResponse{}, errors.New("sha256 is required")
	}

	q := url.Values{}
	q.Set("sha256", trimmedSHA)
	if force {
		q.Set("force", "true")
	}
	if trimmedSign := strings.TrimSpace(signIdentity); trimmedSign != "" {
		q.Set("sign_identity", trimmedSign)
	}
	endpoint := "/v1/daemon/upgrade?" + q.Encode()

	resp, err := c.doRequest(ctx, http.MethodPost, endpoint, bin, "application/octet-stream")
	if err != nil {
		return protocol.DaemonUpgradeResponse{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return protocol.DaemonUpgradeResponse{}, decodeHTTPError(resp)
	}

	var out protocol.DaemonUpgradeResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return protocol.DaemonUpgradeResponse{}, fmt.Errorf("decode response from %s %s: %w", http.MethodPost, endpoint, err)
	}
	return out, nil
}
