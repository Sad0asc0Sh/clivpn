package remediate

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"clivpn/internal/storage"
)

// ServiceHealthCheckResult records the outcome of an independent post-change
// runtime/transport health check. A configuration write or HTTP 200 MCP response
// is never equivalent to healthy user traffic.
type ServiceHealthCheckResult struct {
	Healthy    bool      `json:"healthy"`
	ProbeKind  string    `json:"probe_kind"`
	Target     string    `json:"target,omitempty"`
	LatencyMs  int64     `json:"latency_ms,omitempty"`
	ReasonCode string    `json:"reason_code,omitempty"`
	Detail     string    `json:"detail,omitempty"`
	CheckedAt  time.Time `json:"checked_at"`
}

// ServiceHealthVerifier performs independent post-change service verification
// (for example, TCP listener reachability, TLS/SNI handshake, or protocol probe)
// after configuration read-back succeeds.
type ServiceHealthVerifier interface {
	VerifyServiceHealth(ctx context.Context, op storage.Operation, before, observed *Snapshot) (ServiceHealthCheckResult, error)
}

// NetServiceHealthVerifier checks real TCP connectivity (and optional TLS SNI
// handshake) against the mutated inbound listener without relying on panel HTTP responses.
type NetServiceHealthVerifier struct {
	Store     *storage.Store
	DialHost  string
	Timeout   time.Duration
	VerifyTLS bool
}

// VerifyServiceHealth verifies live TCP/TLS service reachability for the updated inbound.
func (v *NetServiceHealthVerifier) VerifyServiceHealth(ctx context.Context, op storage.Operation, before, observed *Snapshot) (ServiceHealthCheckResult, error) {
	checkedAt := time.Now().UTC()
	if observed == nil {
		return ServiceHealthCheckResult{
			Healthy:    false,
			ProbeKind:  "tcp_dial",
			ReasonCode: "missing_observed_snapshot",
			Detail:     "observed post-change snapshot is required before health verification",
			CheckedAt:  checkedAt,
		}, nil
	}
	if !observed.Enable {
		if op.Action == ActionDisableInbound {
			return ServiceHealthCheckResult{
				Healthy:   true,
				ProbeKind: "state_check",
				Detail:    "inbound intentionally disabled",
				CheckedAt: checkedAt,
			}, nil
		}
		return ServiceHealthCheckResult{
			Healthy:    false,
			ProbeKind:  "state_check",
			ReasonCode: "inbound_disabled",
			Detail:     "inbound is disabled after change",
			CheckedAt:  checkedAt,
		}, nil
	}

	host := strings.TrimSpace(v.DialHost)
	if host == "" {
		if listen, _ := observed.Raw["listen"].(string); listen != "" {
			clean := strings.TrimSpace(listen)
			if clean != "0.0.0.0" && clean != "::" && clean != "" {
				host = clean
			}
		}
	}
	if host == "" && v.Store != nil {
		if n, err := v.Store.GetNode(op.NodeID); err == nil && strings.TrimSpace(n.Addr) != "" {
			host = strings.TrimSpace(n.Addr)
		}
	}
	if host == "" {
		host = "127.0.0.1"
	}

	target := net.JoinHostPort(host, strconv.Itoa(observed.Port))
	timeout := v.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(dialCtx, "tcp", target)
	if err != nil {
		return ServiceHealthCheckResult{
			Healthy:    false,
			ProbeKind:  "tcp_dial",
			Target:     target,
			LatencyMs:  time.Since(start).Milliseconds(),
			ReasonCode: "tcp_connect_failed",
			Detail:     fmt.Sprintf("listener %s unreachable: %v", target, err),
			CheckedAt:  checkedAt,
		}, err
	}
	defer conn.Close()

	sec, _ := observed.StreamSettings["security"].(string)
	if v.VerifyTLS && strings.EqualFold(sec, "tls") {
		sni := host
		if tlsObj, ok := observed.StreamSettings["tlsSettings"].(map[string]any); ok {
			if name, _ := tlsObj["serverName"].(string); strings.TrimSpace(name) != "" {
				sni = strings.TrimSpace(name)
			}
		}
		tlsConn := tls.Client(conn, &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12})
		_ = tlsConn.SetDeadline(time.Now().Add(timeout))
		if herr := tlsConn.HandshakeContext(dialCtx); herr != nil {
			return ServiceHealthCheckResult{
				Healthy:    false,
				ProbeKind:  "tls_handshake",
				Target:     target,
				LatencyMs:  time.Since(start).Milliseconds(),
				ReasonCode: "tls_handshake_failed",
				Detail:     fmt.Sprintf("TLS handshake to %s (sni=%s) failed: %v", target, sni, herr),
				CheckedAt:  checkedAt,
			}, herr
		}
		_ = tlsConn.Close()
		return ServiceHealthCheckResult{
			Healthy:   true,
			ProbeKind: "tls_handshake",
			Target:    target,
			LatencyMs: time.Since(start).Milliseconds(),
			Detail:    fmt.Sprintf("TCP + TLS handshake succeeded on %s", target),
			CheckedAt: checkedAt,
		}, nil
	}

	return ServiceHealthCheckResult{
		Healthy:   true,
		ProbeKind: "tcp_dial",
		Target:    target,
		LatencyMs: time.Since(start).Milliseconds(),
		Detail:    fmt.Sprintf("TCP listener accepted connection on %s", target),
		CheckedAt: checkedAt,
	}, nil
}

func (e *Engine) verifyAndCompensateHealth(
	ctx context.Context,
	l *lease,
	op *storage.Operation,
	before *Snapshot,
	observed *Snapshot,
	expectedAfter map[string]any,
	updateErr error,
) (*storage.Operation, error) {
	if e.healthVerifier == nil && !e.requireHealthCheck {
		op.ServiceHealthStatus = "readback_only_health_not_probed"
		if updateErr != nil {
			e.recordError(op, "update_reported_error_but_verified", updateErr.Error())
		}
		if err := e.transitionWithStage(op, StateApplied, StageCommitted, "", "configuration read-back verified"); err != nil {
			return op, err
		}
		return op, nil
	}

	if e.healthVerifier == nil {
		msg := "independent post-change service health verification is required, but no verifier is configured"
		op.ServiceHealthStatus = "unverified"
		e.recordError(op, CodeServiceHealthFailed, msg)
		if err := e.transitionWithStage(op, StateVerificationFailed, StageRollbackRequired, CodeServiceHealthFailed, msg); err != nil {
			return op, err
		}
		return e.compensateFailedHealth(ctx, l, op, before, expectedAfter, msg)
	}

	hres, herr := e.healthVerifier.VerifyServiceHealth(ctx, *op, before, observed)
	checkedAt := hres.CheckedAt
	if checkedAt.IsZero() {
		checkedAt = e.clock()
	}
	if herr == nil && hres.Healthy {
		op.ServiceHealthVerifiedAt = checkedAt
		op.ServiceHealthStatus = "healthy"
		if updateErr != nil {
			e.recordError(op, "update_reported_error_but_verified", updateErr.Error())
		}
		detail := "configuration read-back and post-change service health verified"
		if hres.Detail != "" {
			detail += ": " + hres.Detail
		}
		if err := e.transitionWithStage(op, StateApplied, StageCommitted, "", detail); err != nil {
			return op, err
		}
		return op, nil
	}

	reason := firstNonEmpty(hres.Detail, hres.ReasonCode)
	if herr != nil {
		if reason != "" {
			reason += ": " + herr.Error()
		} else {
			reason = herr.Error()
		}
	}
	if reason == "" {
		reason = "post-change service health check returned unhealthy"
	}
	op.ServiceHealthStatus = "unhealthy"
	e.recordError(op, CodeServiceHealthFailed, reason)
	if err := e.transitionWithStage(op, StateVerificationFailed, StageRollbackRequired, CodeServiceHealthFailed, reason); err != nil {
		return op, err
	}
	return e.compensateFailedHealth(ctx, l, op, before, expectedAfter, reason)
}

func (e *Engine) compensateFailedHealth(
	ctx context.Context,
	l *lease,
	op *storage.Operation,
	before *Snapshot,
	expectedAfter map[string]any,
	healthErr string,
) (*storage.Operation, error) {
	if err := e.verifyLease(l); err != nil {
		e.recordError(op, CodeLockNotHeld, err.Error())
		_ = e.transitionWithStage(op, StateManualInterventionNeeded, StageManualInterventionRequired, CodeLockNotHeld, err.Error())
		return op, snapshotErr(CodeServiceHealthFailed, "post-change health check failed (%s) and lease expired before compensating rollback: %v", healthErr, err)
	}
	// Never overwrite unexpected live modifications: verify live remote state matches our expectedAfter.
	live, fetchErr := FetchSnapshot(ctx, e.mcp, e.snapshotConfig(op.NodeID, op.InboundID))
	if fetchErr != nil {
		e.recordError(op, CodeSnapshotUnavailable, fetchErr.Error())
		_ = e.transitionWithStage(op, StateManualInterventionNeeded, StageManualInterventionRequired, CodeSnapshotUnavailable, fetchErr.Error())
		return op, snapshotErr(CodeServiceHealthFailed, "post-change health check failed (%s) and compensating fetch failed: %v", healthErr, fetchErr)
	}
	remoteClass := ClassifyRemoteState(before, expectedAfter, live)
	if remoteClass != RemoteIntendedPresent {
		msg := fmt.Sprintf("live configuration (%s) no longer matches expected post-change state; refusing unsafe auto-rollback", remoteClass)
		e.recordError(op, CodeDriftDetected, msg)
		_ = e.transitionWithStage(op, StateConflictDetected, StageConflictDetected, CodeDriftDetected, msg)
		return op, snapshotErr(CodeDriftDetected, "%s (triggered by health failure: %s)", msg, healthErr)
	}
	if !op.RollbackEligible() {
		msg := "before-snapshot ineligible for compensating rollback"
		e.recordError(op, CodeRollbackIneligible, msg)
		_ = e.transitionWithStage(op, StateManualInterventionNeeded, StageManualInterventionRequired, CodeRollbackIneligible, msg)
		return op, snapshotErr(CodeRollbackIneligible, "%s", msg)
	}
	if err := e.transitionWithStage(op, StateRollingBack, StageRollbackRequired, CodeAutoRollback, healthErr); err != nil {
		return op, err
	}
	restoredRev, rErr := e.restoreBefore(ctx, l, op, before)
	op.RestoredRevision = restoredRev
	if rErr != nil {
		code := "compensating_rollback_failed"
		var se *SnapshotError
		if asSnapshotError(rErr, &se) {
			code = se.Code
		}
		e.recordError(op, code, rErr.Error())
		_ = e.transitionWithStage(op, StateRollbackFailed, StageManualInterventionRequired, code, rErr.Error())
		return op, snapshotErr(CodeServiceHealthFailed, "post-change health check failed (%s) and compensating rollback failed: %v", healthErr, rErr)
	}
	op.RollbackVerifiedAt = e.clock()
	if err := e.transitionWithStage(op, StateRolledBack, StageRolledBack, CodeServiceHealthFailed, healthErr); err != nil {
		return op, err
	}
	return op, snapshotErr(CodeServiceHealthFailed, "post-change service health failed (%s); verified compensating rollback restored revision %s", healthErr, restoredRev)
}
