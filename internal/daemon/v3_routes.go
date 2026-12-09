package daemon

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/mac-agent/mac-agent/internal/device"
	"github.com/mac-agent/mac-agent/internal/jobs"
	"github.com/mac-agent/mac-agent/internal/lease"
	"github.com/mac-agent/mac-agent/internal/protocol"
	"github.com/mac-agent/mac-agent/internal/security"
)

func (s *server) registerV3Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/leases", s.handleLeaseList)
	mux.HandleFunc("POST /v1/leases", s.handleLeaseAcquire)
	mux.HandleFunc("POST /v1/leases/{id}/renew", s.handleLeaseRenew)
	mux.HandleFunc("DELETE /v1/leases/{id}", s.handleLeaseRelease)
	mux.HandleFunc("POST /v1/daemon/upgrade", s.handleDaemonUpgrade)
}

func (s *server) restartGuardMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.upgrader != nil && s.upgrader.IsRestarting() {
			if (r.Method == http.MethodPost || r.Method == http.MethodDelete) && r.URL.Path != "/v1/health" {
				writeAPIError(w, http.StatusServiceUnavailable, "daemon_restarting", "daemon upgrade committed; restarting into new binary", nil)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *server) handleLeaseList(w http.ResponseWriter, _ *http.Request) {
	if s.leases == nil {
		writeJSON(w, http.StatusOK, []protocol.LeaseInfo{})
		return
	}
	leases := s.leases.List()
	if leases == nil {
		leases = []protocol.LeaseInfo{}
	}
	writeJSON(w, http.StatusOK, leases)
}

func (s *server) handleLeaseAcquire(w http.ResponseWriter, r *http.Request) {
	if s.leases == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "leases_unavailable", "lease manager is not configured", nil)
		return
	}

	var req protocol.LeaseAcquireRequest
	if err := decodeJSONBody(w, r, maxJSONRequestBytes, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}

	res := strings.ToLower(strings.TrimSpace(req.Resource))
	tgt := strings.TrimSpace(req.Target)

	switch {
	case res == "simulator" && tgt == "":
		if req.Force {
			writeAPIError(
				w,
				http.StatusBadRequest,
				"invalid_request",
				"force=true requires an explicit simulator target UDID; inspect active leases with action=list first",
				nil,
			)
			return
		}
		if s.sim == nil {
			writeAPIError(w, http.StatusServiceUnavailable, "simulator_unavailable", "simulator driver is not configured", nil)
			return
		}
		devs, err := s.sim.List(r.Context())
		if err != nil {
			writeAPIError(w, http.StatusInternalServerError, "simulator_error", err.Error(), nil)
			return
		}
		info, chosen, err := s.leases.AllocateSimulator(devs, req)
		if err != nil {
			writeLeaseError(w, err)
			return
		}
		if (req.Boot == nil || *req.Boot) && !strings.EqualFold(chosen.State, "Booted") {
			if bootErr := s.sim.Boot(r.Context(), chosen.UDID); bootErr != nil {
				_ = s.leases.Release(info.LeaseID)
				writeAPIError(w, http.StatusInternalServerError, "simulator_error", bootErr.Error(), nil)
				return
			}
			if info.Simulator != nil {
				info.Simulator.State = "Booted"
			}
		}
		s.auditLeaseAcquire(info, req.Force)
		writeJSON(w, http.StatusOK, info)

	case res == "device":
		var aliases []string
		if s.v2.Devices != nil && tgt != "" && device.ValidateDeviceID(tgt) == nil {
			if devs, err := s.v2.Devices.List(r.Context()); err == nil {
				for _, d := range devs {
					if d.Identifier == tgt || d.UDID == tgt {
						if d.UDID != "" {
							req.Target = d.UDID
							aliases = append(aliases, d.UDID)
						}
						if d.Identifier != "" {
							aliases = append(aliases, d.Identifier)
						}
						break
					}
				}
			}
		}
		info, err := s.leases.Acquire(req, aliases)
		if err != nil {
			writeLeaseError(w, err)
			return
		}
		s.auditLeaseAcquire(info, req.Force)
		writeJSON(w, http.StatusOK, info)

	default:
		info, err := s.leases.Acquire(req, nil)
		if err != nil {
			writeLeaseError(w, err)
			return
		}
		if res == "simulator" && req.Boot != nil && *req.Boot {
			if s.sim == nil {
				_ = s.leases.Release(info.LeaseID)
				writeAPIError(w, http.StatusServiceUnavailable, "simulator_unavailable", "simulator driver is not configured", nil)
				return
			}
			if bootErr := s.sim.Boot(r.Context(), info.Target); bootErr != nil {
				_ = s.leases.Release(info.LeaseID)
				writeAPIError(w, http.StatusInternalServerError, "simulator_error", bootErr.Error(), nil)
				return
			}
		}
		s.auditLeaseAcquire(info, req.Force)
		writeJSON(w, http.StatusOK, info)
	}
}

func (s *server) handleLeaseRenew(w http.ResponseWriter, r *http.Request) {
	if s.leases == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "leases_unavailable", "lease manager is not configured", nil)
		return
	}
	id := r.PathValue("id")
	var req protocol.LeaseRenewRequest
	if err := decodeOptionalJSONBody(w, r, maxJSONRequestBytes, &req, false); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}
	info, err := s.leases.Renew(id, req.TTLSec)
	if err != nil {
		writeLeaseError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *server) handleLeaseRelease(w http.ResponseWriter, r *http.Request) {
	if s.leases == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "leases_unavailable", "lease manager is not configured", nil)
		return
	}
	id := r.PathValue("id")
	info, err := s.leases.ReleaseInfo(id)
	if err != nil {
		writeLeaseError(w, err)
		return
	}
	s.logAudit(security.AuditEntry{
		Action:  "lease_release",
		Target:  formatLeaseAuditTarget(info),
		Command: fmt.Sprintf("owner=%s", info.Owner),
		Outcome: "succeeded",
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"lease_id": id,
	})
}

func formatLeaseAuditTarget(info protocol.LeaseInfo) string {
	target := info.Resource
	if info.Target != "" {
		target += ":" + info.Target
	}
	return target
}

func (s *server) auditLeaseAcquire(info protocol.LeaseInfo, force bool) {
	s.logAudit(security.AuditEntry{
		Action:  "lease_acquire",
		Target:  formatLeaseAuditTarget(info),
		Command: fmt.Sprintf("owner=%s force=%v ttl_sec=%d", info.Owner, force, info.TTLSec),
		Outcome: "succeeded",
	})
}

func (s *server) checkResourceLease(w http.ResponseWriter, r *http.Request, resource, target string, mutating bool) bool {
	if s.leases == nil {
		return true
	}
	providedLease := strings.TrimSpace(r.Header.Get(lease.HeaderName))
	var err error
	if mutating {
		err = s.leases.CheckAndTouch(resource, target, providedLease)
	} else {
		err = s.leases.TouchIfPresent(resource, target, providedLease)
	}
	if err != nil {
		writeLeaseError(w, err)
		return false
	}
	return true
}

func (s *server) resolveAndCheckSimLease(w http.ResponseWriter, r *http.Request, udid string, mutating bool) (string, bool) {
	if s.leases == nil {
		return udid, true
	}
	providedLease := strings.TrimSpace(r.Header.Get(lease.HeaderName))

	if strings.EqualFold(udid, "booted") {
		if providedLease != "" {
			targetUDID, matched := s.leases.ResolveSimulatorTarget(providedLease)
			if !matched {
				writeLeaseError(w, lease.ErrLeaseExpired)
				return "", false
			}
			udid = targetUDID
			var err error
			if mutating {
				err = s.leases.CheckAndTouch("simulator", udid, providedLease)
			} else {
				err = s.leases.TouchIfPresent("simulator", udid, providedLease)
			}
			if err != nil {
				writeLeaseError(w, err)
				return "", false
			}
			return udid, true
		}
		if mutating && s.sim != nil && s.leases.ActiveCount() > 0 {
			devs, err := s.sim.List(r.Context())
			if err != nil {
				writeAPIError(w, http.StatusInternalServerError, "simulator_error", err.Error(), nil)
				return "", false
			}
			var bootedUDIDs []string
			for _, d := range devs {
				if strings.EqualFold(d.State, "Booted") && strings.TrimSpace(d.UDID) != "" {
					bootedUDIDs = append(bootedUDIDs, d.UDID)
				}
			}
			if err := s.leases.CheckBootedUnleased(bootedUDIDs); err != nil {
				writeLeaseError(w, err)
				return "", false
			}
		}
		return udid, true
	}

	var err error
	if mutating {
		err = s.leases.CheckAndTouch("simulator", udid, providedLease)
	} else {
		err = s.leases.TouchIfPresent("simulator", udid, providedLease)
	}
	if err != nil {
		writeLeaseError(w, err)
		return "", false
	}
	return udid, true
}

func writeLeaseError(w http.ResponseWriter, err error) {
	var conflict *lease.LeaseConflictError
	if errors.As(err, &conflict) {
		details := map[string]any{}
		if conflict.Holder.Resource != "" {
			details["resource"] = conflict.Holder.Resource
			if conflict.Holder.Target != "" {
				details["target"] = conflict.Holder.Target
			}
			details["owner"] = conflict.Holder.Owner
			details["acquired_at"] = conflict.Holder.AcquiredAt
			details["expires_at"] = conflict.Holder.ExpiresAt
			details["remaining_sec"] = conflict.Holder.RemainingSec
		}
		if len(conflict.Active) > 0 {
			active := make([]protocol.LeaseInfo, len(conflict.Active))
			for i, item := range conflict.Active {
				item.LeaseID = ""
				active[i] = item
			}
			details["active"] = active
		}
		if strings.TrimSpace(conflict.Hint) != "" {
			details["hint"] = conflict.Hint
		}
		if len(details) == 0 {
			details = nil
		}
		writeAPIError(w, http.StatusConflict, "resource_leased", conflict.Error(), details)
		return
	}
	if errors.Is(err, lease.ErrLeaseExpired) {
		writeAPIError(w, http.StatusConflict, "lease_expired", err.Error(), nil)
		return
	}
	if errors.Is(err, lease.ErrInvalidLeaseRequest) {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return
	}
	if errors.Is(err, lease.ErrLeaseNotFound) {
		writeAPIError(w, http.StatusNotFound, "not_found", err.Error(), nil)
		return
	}
	writeAPIError(w, http.StatusInternalServerError, "lease_error", err.Error(), nil)
}

func writeQueueErrorIfAny(w http.ResponseWriter, err error) bool {
	switch {
	case errors.Is(err, jobs.ErrQueueFull):
		writeAPIError(w, http.StatusTooManyRequests, "queue_full", err.Error(), nil)
		return true
	case errors.Is(err, jobs.ErrConcurrencyBusy):
		writeAPIError(w, http.StatusTooManyRequests, "concurrency_busy", err.Error(), nil)
		return true
	case errors.Is(err, jobs.ErrInvalidQueuePolicy):
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		return true
	default:
		return false
	}
}
