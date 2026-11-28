package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/mac-agent/mac-agent/internal/client"
	"github.com/mac-agent/mac-agent/internal/protocol"
)

func registerV3Tools(srv *Server, cli *client.Client) {
	registerLeaseTool(srv, cli)
}

func registerLeaseTool(srv *Server, cli *client.Client) {
	srv.RegisterTool(ToolDef{
		Name:        "mac_lease",
		Description: "Acquire, renew, release, or list exclusive hardware resource leases (desktop, simulator, or physical device) for multi-agent coordination.",
		InputSchema: objectSchema(map[string]any{
			"action":      enumProp("Lease operation to perform: 'acquire', 'renew', 'release', or 'list'.", []string{"acquire", "renew", "release", "list"}),
			"resource":    enumProp("Resource type to lease (required for action='acquire').", []string{"desktop", "simulator", "device"}),
			"target":      stringProp("Optional simulator UDID or physical device ID (omit for 'desktop', or omit for 'simulator' to auto-allocate an unleased simulator)."),
			"owner":       stringProp("Optional agent or task label (defaults to mcp-client-<pid>)."),
			"ttl_sec":     intProp("Optional idle TTL in seconds (default 180; auto-renewed on every tool call passing lease_id)."),
			"boot":        boolProp("For simulator acquire, boot the simulator if shutdown (default true)."),
			"device_name": stringProp("Optional preferred simulator name substring for auto-allocation (e.g. 'iPhone 16')."),
			"force":       boolProp("Explicitly revoke and take over an existing lease on 'desktop' or explicit 'target' (default false)."),
			"lease_id":    stringProp("Lease token returned by action='acquire' (required for 'renew' and 'release')."),
		}, []string{"action"}),
	}, func(ctx context.Context, raw json.RawMessage) (CallToolResult, error) {
		var args struct {
			Action     string `json:"action"`
			Resource   string `json:"resource"`
			Target     string `json:"target"`
			Owner      string `json:"owner"`
			TTLSec     int    `json:"ttl_sec"`
			Boot       *bool  `json:"boot"`
			DeviceName string `json:"device_name"`
			Force      bool   `json:"force"`
			LeaseID    string `json:"lease_id"`
		}
		if err := json.Unmarshal(raw, &args); err != nil {
			return toolErrorResult("invalid arguments: " + err.Error()), nil
		}

		action := strings.ToLower(strings.TrimSpace(args.Action))
		switch action {
		case "list":
			leases, err := cli.ListLeases(ctx)
			if err != nil {
				return CallToolResult{}, err
			}
			if leases == nil {
				leases = []protocol.LeaseInfo{}
			}
			return jsonResult(struct {
				Leases []protocol.LeaseInfo `json:"leases"`
			}{
				Leases: leases,
			})

		case "acquire":
			resource := strings.ToLower(strings.TrimSpace(args.Resource))
			if resource == "" {
				return toolErrorResult("resource is required for action='acquire'"), nil
			}
			owner := strings.TrimSpace(args.Owner)
			if owner == "" {
				owner = fmt.Sprintf("mcp-client-%d", os.Getpid())
			}
			bootPtr := args.Boot
			if resource == "simulator" && bootPtr == nil {
				defaultBoot := true
				bootPtr = &defaultBoot
			}
			info, err := cli.AcquireLease(ctx, protocol.LeaseAcquireRequest{
				Resource:   resource,
				Target:     strings.TrimSpace(args.Target),
				Owner:      owner,
				TTLSec:     args.TTLSec,
				Boot:       bootPtr,
				DeviceName: strings.TrimSpace(args.DeviceName),
				Force:      args.Force,
			})
			if err != nil {
				return CallToolResult{}, err
			}
			return jsonResult(info)

		case "renew":
			leaseID := strings.TrimSpace(args.LeaseID)
			if leaseID == "" {
				return toolErrorResult("lease_id is required for action='renew'"), nil
			}
			info, err := cli.RenewLease(ctx, leaseID, args.TTLSec)
			if err != nil {
				return CallToolResult{}, err
			}
			return jsonResult(info)

		case "release":
			leaseID := strings.TrimSpace(args.LeaseID)
			if leaseID == "" {
				return toolErrorResult("lease_id is required for action='release'"), nil
			}
			if err := cli.ReleaseLease(ctx, leaseID); err != nil {
				return CallToolResult{}, err
			}
			return jsonResult(struct {
				OK      bool   `json:"ok"`
				LeaseID string `json:"lease_id"`
			}{
				OK:      true,
				LeaseID: leaseID,
			})

		default:
			return toolErrorResult("action must be 'acquire', 'renew', 'release', or 'list'"), nil
		}
	})
}

func selectUnleasedSimulator(ctx context.Context, cli *client.Client, devices []protocol.SimulatorDevice) (protocol.SimulatorDevice, error) {
	leases, err := cli.ListLeases(ctx)
	if err == nil && len(leases) > 0 {
		leasedUDIDs := make(map[string]bool, len(leases))
		for _, l := range leases {
			if strings.EqualFold(l.Resource, "simulator") && strings.TrimSpace(l.Target) != "" {
				leasedUDIDs[strings.TrimSpace(l.Target)] = true
			}
		}
		if len(leasedUDIDs) > 0 {
			unleased := make([]protocol.SimulatorDevice, 0, len(devices))
			for _, d := range devices {
				if !leasedUDIDs[strings.TrimSpace(d.UDID)] {
					unleased = append(unleased, d)
				}
			}
			if chosen, selErr := selectDefaultSimulator(unleased); selErr == nil {
				return chosen, nil
			}
		}
	}
	return selectDefaultSimulator(devices)
}

func formatV3HTTPError(httpErr *client.HTTPError) (string, bool) {
	if httpErr == nil {
		return "", false
	}

	type v3ErrorEnvelope struct {
		Error   string         `json:"error"`
		Code    string         `json:"code"`
		Message string         `json:"message,omitempty"`
		Details map[string]any `json:"details,omitempty"`
		Hint    string         `json:"hint,omitempty"`
	}

	env := v3ErrorEnvelope{
		Error:   httpErr.Error(),
		Code:    httpErr.APIError.Code,
		Message: httpErr.APIError.Message,
		Details: httpErr.APIError.Details,
	}

	switch {
	case httpErr.StatusCode == http.StatusConflict && httpErr.APIError.Code == "resource_leased":
		if detailHint, ok := httpErr.APIError.Details["hint"].(string); ok && strings.TrimSpace(detailHint) != "" {
			env.Hint = fmt.Sprintf("All matching hardware resources are currently leased. %s; or inspect active leases via mac_lease(action='list').", strings.TrimSpace(detailHint))
		} else {
			env.Hint = "Target hardware resource is leased by another caller. Inspect active leases via mac_lease(action='list'), wait for release/expiry, target an unleased resource, or call mac_lease(action='acquire', force=true) to take over."
		}

	case httpErr.StatusCode == http.StatusConflict && httpErr.APIError.Code == "lease_expired":
		env.Hint = "The provided lease_id is expired, released, or invalid. Call mac_lease(action='acquire') to obtain a fresh lease_id, or omit lease_id if the resource is idle."

	case httpErr.StatusCode == http.StatusTooManyRequests && httpErr.APIError.Code == "queue_full":
		env.Hint = "The build queue is full. Wait for active/queued jobs to finish (inspect via mac_status or mac_job_logs) or cancel an unneeded job with mac_job_cancel, then retry."

	case httpErr.StatusCode == http.StatusTooManyRequests && httpErr.APIError.Code == "concurrency_busy":
		env.Hint = "All concurrent build slots are busy and queue_policy='fail_fast' was specified. Retry with queue_policy='wait' or 'auto' to queue behind active builds, or inspect mac_status."

	case httpErr.StatusCode == http.StatusServiceUnavailable && httpErr.APIError.Code == "daemon_restarting":
		env.Hint = "mac-agentd committed a binary upgrade and is restarting. Wait briefly for health recovery and retry."

	case httpErr.StatusCode == http.StatusConflict && httpErr.APIError.Code == "daemon_busy":
		env.Hint = "mac-agentd has active workloads (jobs, recordings, leases, or syncs) blocking an unforced upgrade. Wait for active work to finish or retry with force=true."

	default:
		return "", false
	}

	raw, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return "", false
	}
	return string(raw), true
}
