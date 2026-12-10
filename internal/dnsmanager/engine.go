package dnsmanager

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"clivpn/internal/remediate"
	"clivpn/internal/storage"
)

// EngineConfig configures the isolated transactional DNS recovery engine.
type EngineConfig struct {
	Enabled                    bool
	ProviderName               string
	AllowedZones               []string
	ManagedRecordOwner         string
	SnapshotKeyPath            string
	LockLeaseDuration          time.Duration
	LockAcquireTimeout         time.Duration
	VerifyTimeout              time.Duration
	AllowSubdomainProvisioning bool
}

// PauseCheckFunc reports whether DNS automation is currently paused (fail-closed on error).
type PauseCheckFunc func() (paused bool, reason string, err error)

// Engine executes zone-allowlisted, lock-serialized, encrypted-snapshot-backed,
// independently verified DNS recovery operations with safe compensating rollback.
type Engine struct {
	store         *storage.Store
	provider      Provider
	authVerifier  AuthoritativeVerifier
	healthChecker ServiceHealthChecker
	pauseCheck    PauseCheckFunc
	cfg           EngineConfig
	locks         *lockManager
	now           func() time.Time

	krMu sync.Mutex
	kr   *remediate.KeyRing
}

// NewEngine constructs a DNS recovery engine bound to one storage store and provider.
func NewEngine(
	store *storage.Store,
	provider Provider,
	authVerifier AuthoritativeVerifier,
	healthChecker ServiceHealthChecker,
	pauseCheck PauseCheckFunc,
	cfg EngineConfig,
	nowFn func() time.Time,
) *Engine {
	if nowFn == nil {
		nowFn = time.Now
	}
	if strings.TrimSpace(cfg.ManagedRecordOwner) == "" {
		cfg.ManagedRecordOwner = "clivpn-managed"
	}
	if cfg.LockLeaseDuration <= 0 {
		cfg.LockLeaseDuration = 5 * time.Minute
	}
	if cfg.LockAcquireTimeout <= 0 {
		cfg.LockAcquireTimeout = 10 * time.Second
	}
	if cfg.VerifyTimeout <= 0 {
		cfg.VerifyTimeout = 15 * time.Second
	}
	return &Engine{
		store:         store,
		provider:      provider,
		authVerifier:  authVerifier,
		healthChecker: healthChecker,
		pauseCheck:    pauseCheck,
		cfg:           cfg,
		locks:         newLockManager(store, nowFn, cfg.LockLeaseDuration, cfg.LockAcquireTimeout),
		now:           nowFn,
	}
}

// Provider returns the active DNS provider (may be nil when disabled).
func (e *Engine) Provider() Provider { return e.provider }

// HasIndependentHealthVerifier reports whether a post-switch service health
// verifier is wired. Without it no recovery may be declared, and the closed
// loop refuses to mutate production at all.
func (e *Engine) HasIndependentHealthVerifier() bool {
	return e != nil && e.healthChecker != nil
}

// DiscoverInventory runs read-only DNS inventory discovery for configured allowed zones
// without altering remote DNS records, comments, TTLs, proxy settings, or ownership metadata.
func (e *Engine) DiscoverInventory(ctx context.Context, opts DiscoveryOptions) (DiscoveryReport, error) {
	if e == nil {
		return DiscoveryReport{}, errors.New("dns engine is nil")
	}
	if opts.Now == nil {
		opts.Now = e.now
	}
	return DiscoverInventory(ctx, e.store, e.provider, e.cfg, opts)
}

// Paused reports whether the engine currently refuses recovery mutations through the shared
// pause reader: the persistent operator pause controls or the emergency stop.
func (e *Engine) Paused() (bool, string) {
	if e.pauseCheck == nil {
		return false, ""
	}
	paused, reason, err := e.pauseCheck()
	if err != nil {
		return true, err.Error()
	}
	return paused, reason
}

func (e *Engine) keyRing() (*remediate.KeyRing, error) {
	e.krMu.Lock()
	defer e.krMu.Unlock()
	if e.kr != nil {
		return e.kr, nil
	}
	if strings.TrimSpace(e.cfg.SnapshotKeyPath) == "" {
		return nil, remediate.ErrSnapshotKeyUnavailable
	}
	existing, err := e.store.ListDNSSnapshotKeyIDs()
	if err != nil {
		return nil, err
	}
	kr, err := remediate.LoadKeyRing(e.cfg.SnapshotKeyPath, existing)
	if err != nil {
		return nil, err
	}
	e.kr = kr
	return kr, nil
}

func (e *Engine) checkNotPaused() error {
	if e.pauseCheck == nil {
		return nil
	}
	paused, reason, err := e.pauseCheck()
	if err != nil {
		return fmt.Errorf("%w: unreadable pause state: %v", ErrPaused, err)
	}
	if paused {
		return fmt.Errorf("%w: %s", ErrPaused, reason)
	}
	return nil
}

func (e *Engine) isZoneAllowed(zone string) bool {
	clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	if clean == "" {
		return false
	}
	for _, z := range e.cfg.AllowedZones {
		if strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(z), "."), clean) {
			return true
		}
	}
	return false
}

func (e *Engine) transition(op *storage.AutomationOperationRecord, toState, reason, detail string) error {
	from := op.Status
	now := e.now().UTC()
	next := *op
	next.Status = toState
	next.UpdatedAt = now
	if isTerminalAutoState(toState) {
		next.CompletedAt = now
	}
	tr := storage.AutomationTransitionRecord{
		OperationID: op.OperationID,
		FromState:   from,
		ToState:     toState,
		At:          now,
		Reason:      reason,
		Detail:      detail,
	}
	if err := e.store.TransitionAutomationOperation(next, from, tr); err != nil {
		return err
	}
	*op = next
	return nil
}

func isTerminalAutoState(s string) bool {
	switch s {
	case storage.AutoStateRecovered, storage.AutoStateAborted, storage.AutoStateConflictDetected,
		storage.AutoStateRolledBack, storage.AutoStateManualInterventionReq:
		return true
	default:
		return false
	}
}

func (e *Engine) audit(incID, opID, svcID, actor, evType, summary, detail string) {
	if e.store == nil {
		return
	}
	_ = e.store.InsertAutomationAuditEvent(storage.AutomationAuditEvent{
		EventID:        newID("aud"),
		IncidentID:     incID,
		OperationID:    opID,
		ServiceID:      svcID,
		Actor:          actor,
		EventType:      evType,
		Summary:        summary,
		DetailRedacted: detail,
		CreatedAt:      e.now().UTC(),
	})
}

func (e *Engine) quarantineService(incID, opID, svcID, reason string) {
	if e.store == nil {
		return
	}
	_, _ = e.store.SetServiceFrozen(svcID, true, "system:quarantine", reason, e.now().UTC())
	if incID != "" {
		if inc, err := e.store.GetServiceIncident(incID); err == nil {
			inc.Status = "quarantined"
			inc.Quarantined = true
			inc.QuarantineReason = reason
			_ = e.store.UpsertServiceIncident(inc)
		}
	}
	e.audit(incID, opID, svcID, "system", "service_quarantined", "service quarantined", reason)
}

// ExecuteRecoveryPlan validates and executes a deterministic DNS recovery plan
// with full before-state snapshot, locking, drift check, read-back, health verification,
// and automatic verified rollback on failure.
func (e *Engine) ExecuteRecoveryPlan(ctx context.Context, plan storage.RecoveryPlanRecord, actor string) (storage.AutomationOperationRecord, error) {
	if e.store == nil || e.provider == nil {
		return storage.AutomationOperationRecord{}, errors.New("dnsmanager store and provider are required")
	}
	if !e.cfg.Enabled {
		return storage.AutomationOperationRecord{}, errors.New("dns_manager is disabled by default")
	}
	if err := e.checkNotPaused(); err != nil {
		return storage.AutomationOperationRecord{}, err
	}

	now := e.now().UTC()
	if strings.TrimSpace(plan.PlanID) == "" || strings.TrimSpace(plan.ServiceID) == "" {
		return storage.AutomationOperationRecord{}, fmt.Errorf("%w: missing plan_id or service_id", ErrPlanInvalidOrExpired)
	}
	if !plan.PolicyEligible {
		return storage.AutomationOperationRecord{}, fmt.Errorf("%w: plan is not policy-eligible (%s)", ErrPlanInvalidOrExpired, plan.RejectionReason)
	}
	if plan.ExpiresAt.IsZero() || !now.Before(plan.ExpiresAt) {
		return storage.AutomationOperationRecord{}, fmt.Errorf("%w: plan expired at %s", ErrPlanInvalidOrExpired, plan.ExpiresAt.Format(time.RFC3339))
	}
	if plan.Status != "approved" && plan.Status != "authorized" {
		return storage.AutomationOperationRecord{}, fmt.Errorf("%w: plan status %q is not approved", ErrPlanInvalidOrExpired, plan.Status)
	}
	if plan.ProposedAction != ActionFailoverDNS && plan.ProposedAction != ActionRestoreDNS {
		return storage.AutomationOperationRecord{}, fmt.Errorf("%w: unsupported action %q", ErrPlanInvalidOrExpired, plan.ProposedAction)
	}

	ep, err := e.store.GetServiceEndpoint(plan.ServiceID)
	if err != nil {
		return storage.AutomationOperationRecord{}, fmt.Errorf("load service endpoint %q: %w", plan.ServiceID, err)
	}
	if ep.Frozen {
		return storage.AutomationOperationRecord{}, fmt.Errorf("%w: %s (%s)", ErrServiceFrozen, ep.ServiceID, ep.FrozenReason)
	}
	blocking, err := e.store.ListBlockingAutomationOperations(ep.ServiceID)
	if err != nil {
		return storage.AutomationOperationRecord{}, err
	}
	if len(blocking) > 0 {
		return storage.AutomationOperationRecord{}, fmt.Errorf("%w: operation %s (%s) requires manual intervention",
			ErrConflictQuarantined, blocking[0].OperationID, blocking[0].Status)
	}

	if !e.isZoneAllowed(ep.DNSZone) {
		return storage.AutomationOperationRecord{}, fmt.Errorf("%w: %q", ErrZoneUnauthorized, ep.DNSZone)
	}
	if err := e.provider.ValidateZoneAuthorization(ctx, ep.DNSZone); err != nil {
		return storage.AutomationOperationRecord{}, fmt.Errorf("%w: %v", ErrZoneUnauthorized, err)
	}

	targetHost := firstNonEmpty(plan.TargetHostname, ep.RecordName)
	recType := firstNonEmpty(ep.RecordType, "A")
	recKey := CanonicalRecordKey(e.provider.Name(), ep.DNSZone, targetHost, recType)

	compat := ValidateRecoveryCompatibility(ep, plan.ProposedAction, targetHost, plan.TargetDestination, 60, nil, now)
	if !compat.Compatible {
		return storage.AutomationOperationRecord{}, fmt.Errorf("%w: %s", ErrCompatibilityFailed, strings.Join(compat.Reasons, "; "))
	}

	// Idempotent duplicate protection keyed by plan:<plan_id>.
	dedupeKey := "plan:" + plan.PlanID
	ops, _ := e.store.ListAutomationOperations(ep.ServiceID, 20)
	for _, existing := range ops {
		if existing.DedupeKey == dedupeKey {
			return existing, nil
		}
	}

	op := storage.AutomationOperationRecord{
		OperationID:    newID("op"),
		DedupeKey:      dedupeKey,
		IncidentID:     plan.IncidentID,
		PlanID:         plan.PlanID,
		ServiceID:      ep.ServiceID,
		RecordKey:      recKey,
		Action:         plan.ProposedAction,
		AutomationMode: plan.AutomationMode,
		Actor:          actor,
		Status:         storage.AutoStateDetected,
		CreatedAt:      now,
		UpdatedAt:      now,
		ExpiresAt:      plan.ExpiresAt,
	}
	if err := e.store.InsertAutomationOperation(op); err != nil {
		if errors.Is(err, storage.ErrConflict) {
			ops2, _ := e.store.ListAutomationOperations(ep.ServiceID, 20)
			for _, ex := range ops2 {
				if ex.DedupeKey == dedupeKey {
					return ex, nil
				}
			}
		}
		return storage.AutomationOperationRecord{}, err
	}
	_ = e.store.AppendAutomationTransition(storage.AutomationTransitionRecord{
		OperationID: op.OperationID, FromState: "", ToState: storage.AutoStateDetected,
		At: now, Reason: "incident_detected", Detail: plan.RootCause,
	})

	for _, next := range []string{
		storage.AutoStateDiagnosed,
		storage.AutoStatePlanned,
		storage.AutoStateValidated,
		storage.AutoStateAuthorized,
	} {
		if err := e.transition(&op, next, "policy_gate", next); err != nil {
			return op, err
		}
	}

	// Acquire durable per-record lease before inspecting/mutating remote state.
	lease, err := e.locks.Acquire(ctx, recKey, op.OperationID)
	if err != nil {
		op.ErrorCode = "lock_acquire_failed"
		op.ErrorDetail = err.Error()
		_ = e.transition(&op, storage.AutoStateAborted, "lock_acquire_failed", err.Error())
		return op, err
	}
	defer func() { _ = lease.Release() }()

	kr, err := e.keyRing()
	if err != nil {
		op.ErrorCode = "snapshot_key_unavailable"
		op.ErrorDetail = err.Error()
		_ = e.transition(&op, storage.AutoStateAborted, "snapshot_key_unavailable", err.Error())
		return op, err
	}

	live, err := e.provider.GetRecord(ctx, ep.DNSZone, targetHost, recType)
	if err != nil {
		op.ErrorCode = "provider_get_failed"
		op.ErrorDetail = err.Error()
		_ = e.transition(&op, storage.AutoStateAborted, "provider_get_failed", err.Error())
		return op, err
	}

	// Verify explicit record ownership tag.
	if !strings.EqualFold(strings.TrimSpace(live.OwnerTag), strings.TrimSpace(e.cfg.ManagedRecordOwner)) {
		op.ErrorCode = "record_ownership_mismatch"
		op.ErrorDetail = fmt.Sprintf("owner_tag %q != expected %q", live.OwnerTag, e.cfg.ManagedRecordOwner)
		_ = e.transition(&op, storage.AutoStateAborted, "record_ownership_mismatch", op.ErrorDetail)
		e.audit(op.IncidentID, op.OperationID, op.ServiceID, actor, "ownership_rejected", "record ownership mismatch", op.ErrorDetail)
		return op, fmt.Errorf("%w: %s", ErrRecordOwnershipMismatch, op.ErrorDetail)
	}

	// Optimistic concurrency / external drift check against registry & last known destination.
	liveRev := RecordRevisionHash(live)
	if strings.TrimSpace(ep.CurrentDestination) != "" && !strings.EqualFold(strings.TrimSpace(live.Content), strings.TrimSpace(ep.CurrentDestination)) {
		op.ObservedRevision = liveRev
		op.ErrorCode = "external_drift_detected"
		op.ErrorDetail = fmt.Sprintf("live content %q != expected %q", live.Content, ep.CurrentDestination)
		_ = e.transition(&op, storage.AutoStateConflictDetected, "external_drift_detected", op.ErrorDetail)
		e.quarantineService(op.IncidentID, op.OperationID, op.ServiceID, op.ErrorDetail)
		return op, fmt.Errorf("%w: %s", ErrDriftDetected, op.ErrorDetail)
	}
	if managed, merr := e.store.GetManagedDNSRecord(recKey); merr == nil && strings.TrimSpace(managed.RevisionHash) != "" {
		if managed.RevisionHash != liveRev {
			op.ObservedRevision = liveRev
			op.ErrorCode = "external_revision_drift"
			op.ErrorDetail = "live dns record revision drifted from stored managed revision"
			_ = e.transition(&op, storage.AutoStateConflictDetected, "external_revision_drift", op.ErrorDetail)
			e.quarantineService(op.IncidentID, op.OperationID, op.ServiceID, op.ErrorDetail)
			return op, fmt.Errorf("%w: %s", ErrDriftDetected, op.ErrorDetail)
		}
	}

	// Save encrypted before-state snapshot before writing.
	beforeSnap, err := ProtectDNSSnapshot(kr, op.OperationID, recKey, "before", e.provider.Name(), live, e.now().UTC())
	if err != nil {
		op.ErrorCode = "snapshot_protect_failed"
		op.ErrorDetail = err.Error()
		_ = e.transition(&op, storage.AutoStateAborted, "snapshot_protect_failed", err.Error())
		return op, err
	}
	if err := e.store.SaveDNSSnapshot(beforeSnap); err != nil {
		op.ErrorCode = "snapshot_save_failed"
		op.ErrorDetail = err.Error()
		_ = e.transition(&op, storage.AutoStateAborted, "snapshot_save_failed", err.Error())
		return op, err
	}

	intended := live
	intended.Content = strings.TrimSpace(plan.TargetDestination)
	intended.OwnerTag = e.cfg.ManagedRecordOwner
	intendedRev := RecordRevisionHash(intended)

	op.BeforeSnapshotID = beforeSnap.SnapshotID
	op.BeforeRevision = liveRev
	op.ExpectedRevision = intendedRev
	op.AttemptCount++

	// Final pause & lease checks immediately before external API call.
	if err := lease.Verify(e.now().UTC()); err != nil {
		op.ErrorCode = "lease_lost"
		op.ErrorDetail = err.Error()
		_ = e.transition(&op, storage.AutoStateAborted, "lease_lost", err.Error())
		return op, err
	}
	if err := e.checkNotPaused(); err != nil {
		op.ErrorCode = "paused_before_execute"
		op.ErrorDetail = err.Error()
		_ = e.transition(&op, storage.AutoStateAborted, "paused_before_execute", err.Error())
		return op, err
	}

	if err := e.transition(&op, storage.AutoStateExecuting, "sending_provider_update", fmt.Sprintf("target=%s", intended.Content)); err != nil {
		return op, err
	}

	_, uerr := e.provider.UpdateRecord(ctx, intended)
	if uerr != nil {
		if errors.Is(uerr, context.DeadlineExceeded) || isTimeoutError(uerr) {
			op.ErrorCode = "api_timeout_outcome_unknown"
			op.ErrorDetail = uerr.Error()
			_ = e.transition(&op, storage.AutoStateOutcomeUnknown, "api_timeout_outcome_unknown", uerr.Error())
			return e.reconcileWithLease(ctx, op, live, intended)
		}
		// Inspect remote state before assuming nothing happened.
		obs, gerr := e.provider.GetRecord(ctx, ep.DNSZone, targetHost, recType)
		if gerr == nil && ClassifyRemoteDNSState(live, intended, obs, e.cfg.ManagedRecordOwner) == RemoteOriginalPresent {
			op.ObservedRevision = RecordRevisionHash(obs)
			op.ErrorCode = "provider_update_rejected"
			op.ErrorDetail = uerr.Error()
			_ = e.transition(&op, storage.AutoStateAborted, "provider_update_rejected", uerr.Error())
			return op, uerr
		}
		op.ErrorCode = "provider_update_ambiguous"
		op.ErrorDetail = uerr.Error()
		_ = e.transition(&op, storage.AutoStateOutcomeUnknown, "provider_update_ambiguous", uerr.Error())
		return e.reconcileWithLease(ctx, op, live, intended)
	}

	if err := e.transition(&op, storage.AutoStateVerifying, "verifying_readback_and_health", intended.Content); err != nil {
		return op, err
	}
	return e.verifyAndFinalizeWithLease(ctx, op, ep, kr, live, intended)
}

func (e *Engine) verifyAndFinalizeWithLease(
	ctx context.Context,
	op storage.AutomationOperationRecord,
	ep storage.ServiceEndpointRecord,
	kr *remediate.KeyRing,
	beforeRec, intendedRec DNSRecord,
) (storage.AutomationOperationRecord, error) {
	vctx, cancel := context.WithTimeout(ctx, e.cfg.VerifyTimeout)
	defer cancel()

	// 1. Independent provider API read-back.
	observed, gerr := e.provider.GetRecord(vctx, beforeRec.Zone, beforeRec.Name, beforeRec.Type)
	if gerr != nil {
		op.ErrorCode = "dns_readback_error"
		op.ErrorDetail = gerr.Error()
		_ = e.transition(&op, storage.AutoStateRollbackRequired, "dns_readback_error", gerr.Error())
		return e.autoCompensateWithLease(ctx, op, kr, beforeRec, intendedRec, ErrReadbackFailed)
	}
	obsRev := RecordRevisionHash(observed)
	op.ObservedRevision = obsRev
	if afterSnap, serr := ProtectDNSSnapshot(kr, op.OperationID, op.RecordKey, "after", e.provider.Name(), observed, e.now().UTC()); serr == nil {
		_ = e.store.SaveDNSSnapshot(afterSnap)
		op.AfterSnapshotID = afterSnap.SnapshotID
	}

	if obsRev != RecordRevisionHash(intendedRec) {
		state := ClassifyRemoteDNSState(beforeRec, intendedRec, observed, e.cfg.ManagedRecordOwner)
		if state == RemoteConflictingExternal {
			op.ErrorCode = "post_write_conflict_detected"
			op.ErrorDetail = "observed record matches neither before nor intended state"
			_ = e.transition(&op, storage.AutoStateConflictDetected, "post_write_conflict", op.ErrorDetail)
			e.quarantineService(op.IncidentID, op.OperationID, op.ServiceID, op.ErrorDetail)
			return op, fmt.Errorf("%w: %s", ErrDriftDetected, op.ErrorDetail)
		}
		op.ErrorCode = "dns_readback_mismatch"
		op.ErrorDetail = fmt.Sprintf("observed content %q != intended %q", observed.Content, intendedRec.Content)
		_ = e.transition(&op, storage.AutoStateRollbackRequired, "dns_readback_mismatch", op.ErrorDetail)
		return e.autoCompensateWithLease(ctx, op, kr, beforeRec, intendedRec, ErrReadbackFailed)
	}

	// 2. Optional authoritative DNS resolver check.
	if e.authVerifier != nil {
		if verr := e.authVerifier.VerifyRecord(vctx, intendedRec.Name, intendedRec.Type, intendedRec.Content, intendedRec.TTL); verr != nil {
			op.ErrorCode = "authoritative_dns_verify_failed"
			op.ErrorDetail = verr.Error()
			_ = e.transition(&op, storage.AutoStateRollbackRequired, "authoritative_dns_verify_failed", verr.Error())
			return e.autoCompensateWithLease(ctx, op, kr, beforeRec, intendedRec, ErrReadbackFailed)
		}
	}
	op.DNSReadbackOK = true

	// 3. Separate service/application health check (API success != service health!).
	if e.healthChecker == nil {
		op.ErrorCode = "missing_health_checker"
		op.ErrorDetail = "service health verifier is required before declaring recovery"
		_ = e.transition(&op, storage.AutoStateRollbackRequired, "missing_health_checker", op.ErrorDetail)
		return e.autoCompensateWithLease(ctx, op, kr, beforeRec, intendedRec, ErrHealthCheckFailed)
	}
	hc := e.healthChecker.CheckServiceHealth(vctx, ep, intendedRec.Name, intendedRec.Content)
	if !hc.Healthy || !hc.TLSCertValid {
		op.ErrorCode = "post_switch_health_failed"
		op.ErrorDetail = firstNonEmpty(hc.Error, fmt.Sprintf("healthy=%v tls_valid=%v status=%d", hc.Healthy, hc.TLSCertValid, hc.HTTPStatus))
		_ = e.transition(&op, storage.AutoStateRollbackRequired, "post_switch_health_failed", op.ErrorDetail)
		return e.autoCompensateWithLease(ctx, op, kr, beforeRec, intendedRec, ErrHealthCheckFailed)
	}
	op.ServiceHealthOK = true

	now := e.now().UTC()
	ep.CurrentDestination = intendedRec.Content
	ep.RecordName = intendedRec.Name
	ep.HealthStatus = "healthy"
	ep.LastVerifiedAt = now
	ep.UpdatedAt = now
	_ = e.store.UpsertServiceEndpoint(ep)
	_ = e.store.UpsertManagedDNSRecord(storage.ManagedDNSRecord{
		RecordKey: op.RecordKey, Provider: e.provider.Name(), ProviderRecordID: observed.ID,
		ServiceID: ep.ServiceID, Zone: observed.Zone, Name: observed.Name, RecordType: observed.Type,
		Content: observed.Content, TTL: observed.TTL, Proxied: observed.Proxied,
		OwnerTag: observed.OwnerTag, OwnershipVerified: true, RevisionHash: obsRev,
		LastVerifiedAt: now, UpdatedAt: now,
	})
	if err := e.transition(&op, storage.AutoStateRecovered, "verified_recovered", "dns read-back and service health verified"); err != nil {
		return op, err
	}
	if op.PlanID != "" {
		if pl, perr := e.store.GetRecoveryPlan(op.PlanID); perr == nil {
			pl.Status = "executed"
			_ = e.store.UpsertRecoveryPlan(pl)
		}
	}
	if op.IncidentID != "" {
		if inc, ierr := e.store.GetServiceIncident(op.IncidentID); ierr == nil {
			inc.Status = "resolved"
			inc.ResolvedAt = now
			_ = e.store.UpsertServiceIncident(inc)
		}
	}
	e.audit(op.IncidentID, op.OperationID, op.ServiceID, op.Actor, "recovery_verified", "dns recovery verified", intendedRec.Content)
	return op, nil
}

func (e *Engine) autoCompensateWithLease(
	ctx context.Context,
	op storage.AutomationOperationRecord,
	kr *remediate.KeyRing,
	beforeRec, intendedRec DNSRecord,
	triggerErr error,
) (storage.AutomationOperationRecord, error) {
	liveObs, gerr := e.provider.GetRecord(ctx, beforeRec.Zone, beforeRec.Name, beforeRec.Type)
	if gerr == nil {
		state := ClassifyRemoteDNSState(beforeRec, intendedRec, liveObs, e.cfg.ManagedRecordOwner)
		if state == RemoteConflictingExternal {
			op.ObservedRevision = RecordRevisionHash(liveObs)
			op.ErrorCode = "rollback_blocked_by_external_conflict"
			op.ErrorDetail = "refusing to overwrite conflicting external DNS change during rollback"
			_ = e.transition(&op, storage.AutoStateConflictDetected, "rollback_conflict", op.ErrorDetail)
			e.quarantineService(op.IncidentID, op.OperationID, op.ServiceID, op.ErrorDetail)
			return op, fmt.Errorf("%w: %s", ErrConflictQuarantined, op.ErrorDetail)
		}
		if state == RemoteOriginalPresent {
			op.RestoredRevision = RecordRevisionHash(liveObs)
			op.RollbackVerified = true
			_ = e.transition(&op, storage.AutoStateRolledBack, "original_already_present", "remote state intact")
			if triggerErr != nil {
				return op, fmt.Errorf("%w: %s (rolled back)", triggerErr, op.ErrorDetail)
			}
			return op, nil
		}
	}

	if _, rerr := e.provider.RestoreRecord(ctx, beforeRec); rerr != nil {
		op.ErrorCode = "rollback_write_failed"
		op.ErrorDetail = rerr.Error()
		_ = e.transition(&op, storage.AutoStateManualInterventionReq, "rollback_write_failed", rerr.Error())
		e.quarantineService(op.IncidentID, op.OperationID, op.ServiceID, "rollback failed: "+rerr.Error())
		return op, fmt.Errorf("%w: %v", ErrRollbackFailed, rerr)
	}

	verified, verr := e.provider.GetRecord(ctx, beforeRec.Zone, beforeRec.Name, beforeRec.Type)
	if verr != nil || RecordRevisionHash(verified) != RecordRevisionHash(beforeRec) {
		detail := "restored record read-back mismatch"
		if verr != nil {
			detail = verr.Error()
		}
		op.ErrorCode = "rollback_readback_failed"
		op.ErrorDetail = detail
		_ = e.transition(&op, storage.AutoStateManualInterventionReq, "rollback_readback_failed", detail)
		e.quarantineService(op.IncidentID, op.OperationID, op.ServiceID, detail)
		return op, fmt.Errorf("%w: %s", ErrRollbackFailed, detail)
	}

	now := e.now().UTC()
	op.RestoredRevision = RecordRevisionHash(verified)
	op.RollbackVerified = true
	if snap, serr := ProtectDNSSnapshot(kr, op.OperationID, op.RecordKey, "restored", e.provider.Name(), verified, now); serr == nil {
		_ = e.store.SaveDNSSnapshot(snap)
	}
	if ep, eerr := e.store.GetServiceEndpoint(op.ServiceID); eerr == nil {
		ep.CurrentDestination = verified.Content
		ep.UpdatedAt = now
		_ = e.store.UpsertServiceEndpoint(ep)
	}
	_ = e.store.UpsertManagedDNSRecord(storage.ManagedDNSRecord{
		RecordKey: op.RecordKey, Provider: e.provider.Name(), ProviderRecordID: verified.ID,
		ServiceID: op.ServiceID, Zone: verified.Zone, Name: verified.Name, RecordType: verified.Type,
		Content: verified.Content, TTL: verified.TTL, Proxied: verified.Proxied,
		OwnerTag: verified.OwnerTag, OwnershipVerified: true, RevisionHash: op.RestoredRevision,
		LastVerifiedAt: now, UpdatedAt: now,
	})
	_ = e.transition(&op, storage.AutoStateRolledBack, "verified_rollback", "restored previous DNS record and verified via read-back")
	e.audit(op.IncidentID, op.OperationID, op.ServiceID, op.Actor, "rollback_verified", "automatic compensating rollback verified", verified.Content)
	if triggerErr != nil {
		return op, fmt.Errorf("%w: reverted to %s", triggerErr, verified.Content)
	}
	return op, nil
}

func (e *Engine) reconcileWithLease(ctx context.Context, op storage.AutomationOperationRecord, beforeRec, intendedRec DNSRecord) (storage.AutomationOperationRecord, error) {
	kr, err := e.keyRing()
	if err != nil {
		_ = e.transition(&op, storage.AutoStateManualInterventionReq, "reconcile_key_missing", err.Error())
		e.quarantineService(op.IncidentID, op.OperationID, op.ServiceID, err.Error())
		return op, err
	}
	obs, gerr := e.provider.GetRecord(ctx, beforeRec.Zone, beforeRec.Name, beforeRec.Type)
	if gerr != nil {
		_ = e.transition(&op, storage.AutoStateManualInterventionReq, "reconcile_read_failed", gerr.Error())
		e.quarantineService(op.IncidentID, op.OperationID, op.ServiceID, gerr.Error())
		return op, gerr
	}
	switch ClassifyRemoteDNSState(beforeRec, intendedRec, obs, e.cfg.ManagedRecordOwner) {
	case RemoteOriginalPresent:
		op.ObservedRevision = RecordRevisionHash(obs)
		_ = e.transition(&op, storage.AutoStateAborted, "reconciled_original_present", "timed-out update did not mutate DNS")
		return op, nil
	case RemoteIntendedPresent:
		ep, eerr := e.store.GetServiceEndpoint(op.ServiceID)
		if eerr != nil {
			_ = e.transition(&op, storage.AutoStateManualInterventionReq, "reconcile_endpoint_missing", eerr.Error())
			e.quarantineService(op.IncidentID, op.OperationID, op.ServiceID, eerr.Error())
			return op, eerr
		}
		_ = e.transition(&op, storage.AutoStateVerifying, "reconciled_intended_present", "verifying health after timed-out write")
		return e.verifyAndFinalizeWithLease(ctx, op, ep, kr, beforeRec, intendedRec)
	default:
		op.ObservedRevision = RecordRevisionHash(obs)
		_ = e.transition(&op, storage.AutoStateConflictDetected, "reconciled_conflict", "unexpected remote DNS state")
		e.quarantineService(op.IncidentID, op.OperationID, op.ServiceID, "unexpected remote DNS state during reconciliation")
		return op, ErrConflictQuarantined
	}
}

// RollbackOperation executes a verified operator-initiated rollback from the encrypted
// before-state snapshot. Rollback remains available even while automation is paused.
func (e *Engine) RollbackOperation(ctx context.Context, operationID, actor string) (storage.AutomationOperationRecord, error) {
	if e.store == nil || e.provider == nil {
		return storage.AutomationOperationRecord{}, errors.New("dnsmanager store and provider are required")
	}
	op, err := e.store.GetAutomationOperation(operationID)
	if err != nil {
		return storage.AutomationOperationRecord{}, err
	}
	if op.Status == storage.AutoStateRolledBack {
		return op, nil
	}
	if op.Status != storage.AutoStateRecovered && op.Status != storage.AutoStateRollbackRequired && op.Status != storage.AutoStateVerifying {
		return op, fmt.Errorf("operation %s in status %q is not eligible for rollback", op.OperationID, op.Status)
	}
	if strings.TrimSpace(op.BeforeSnapshotID) == "" {
		return op, fmt.Errorf("%w: operation %s has no before snapshot", ErrRollbackFailed, op.OperationID)
	}
	kr, err := e.keyRing()
	if err != nil {
		return op, err
	}
	snap, err := e.store.GetDNSSnapshot(op.BeforeSnapshotID)
	if err != nil {
		return op, err
	}
	beforeRec, err := UnprotectDNSSnapshot(kr, snap)
	if err != nil {
		return op, err
	}
	if !e.isZoneAllowed(beforeRec.Zone) {
		return op, fmt.Errorf("%w: %q", ErrZoneUnauthorized, beforeRec.Zone)
	}

	lease, err := e.locks.Acquire(ctx, op.RecordKey, op.OperationID)
	if err != nil {
		return op, err
	}
	defer func() { _ = lease.Release() }()

	if op.Status != storage.AutoStateRollbackRequired {
		_ = e.transition(&op, storage.AutoStateRollbackRequired, "manual_rollback_requested", actor)
	}
	op.Actor = firstNonEmpty(actor, op.Actor)
	intended := beforeRec
	if ep, eerr := e.store.GetServiceEndpoint(op.ServiceID); eerr == nil && ep.CurrentDestination != "" {
		intended.Content = ep.CurrentDestination
	}
	return e.autoCompensateWithLease(ctx, op, kr, beforeRec, intended, nil)
}

// Reconcile resolves interrupted or outcome_unknown operations after a daemon restart.
func (e *Engine) Reconcile(ctx context.Context) error {
	if e.store == nil || e.provider == nil {
		return nil
	}
	unfinished, err := e.store.ListUnfinishedAutomationOperations()
	if err != nil {
		return err
	}
	for _, op := range unfinished {
		switch op.Status {
		case storage.AutoStateDetected, storage.AutoStateDiagnosed, storage.AutoStatePlanned, storage.AutoStateValidated, storage.AutoStateAuthorized:
			// Safe to abort pre-execution operations after restart; nothing was sent remotely.
			_ = e.transition(&op, storage.AutoStateAborted, "startup_recovery_pre_execute", "aborted pre-execution operation after restart")
		case storage.AutoStateExecuting, storage.AutoStateVerifying, storage.AutoStateOutcomeUnknown, storage.AutoStateRollbackRequired:
			if strings.TrimSpace(op.BeforeSnapshotID) == "" {
				_ = e.transition(&op, storage.AutoStateManualInterventionReq, "startup_missing_snapshot", "no before snapshot for reconciliation")
				e.quarantineService(op.IncidentID, op.OperationID, op.ServiceID, "missing before snapshot on restart")
				continue
			}
			lease, lerr := e.locks.AcquireForReconcile(ctx, op.RecordKey, op.OperationID)
			if lerr != nil {
				continue
			}
			kr, kerr := e.keyRing()
			if kerr == nil {
				if snap, serr := e.store.GetDNSSnapshot(op.BeforeSnapshotID); serr == nil {
					if beforeRec, uerr := UnprotectDNSSnapshot(kr, snap); uerr == nil {
						intended := beforeRec
						if pl, perr := e.store.GetRecoveryPlan(op.PlanID); perr == nil && pl.TargetDestination != "" {
							intended.Content = pl.TargetDestination
						}
						if op.Status == storage.AutoStateExecuting {
							_ = e.transition(&op, storage.AutoStateOutcomeUnknown, "startup_reconcile", "interrupted during remote execution")
						}
						if op.Status == storage.AutoStateRollbackRequired {
							_, _ = e.autoCompensateWithLease(ctx, op, kr, beforeRec, intended, nil)
						} else {
							_, _ = e.reconcileWithLease(ctx, op, beforeRec, intended)
						}
					}
				}
			}
			_ = lease.Release()
		}
		_, _ = e.store.ReleaseDNSLocksByOperation(op.OperationID)
	}
	return nil
}

func isTimeoutError(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func newID(prefix string) string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s-%s", prefix, hex.EncodeToString(b[:]))
}

// HTTPServiceHealthChecker performs an independent TLS + HTTP health probe against targetDest
// using targetHost for TLS ServerName (SNI) and HTTP Host header verification.
type HTTPServiceHealthChecker struct {
	Path    string
	Port    int
	Timeout time.Duration
	UseTLS  bool
}

func (h *HTTPServiceHealthChecker) CheckServiceHealth(ctx context.Context, ep storage.ServiceEndpointRecord, targetHost, targetDest string) HealthCheckResult {
	timeout := h.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	port := h.Port
	if port <= 0 {
		port = 443
	}
	path := h.Path
	if path == "" {
		path = "/healthz"
	}
	scheme := "https"
	if !h.UseTLS {
		scheme = "http"
	}
	addr := net.JoinHostPort(strings.TrimSpace(targetDest), fmt.Sprintf("%d", port))
	dialer := &net.Dialer{Timeout: timeout}
	tr := &http.Transport{
		DialContext: func(dctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(dctx, network, addr)
		},
	}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Timeout: timeout, Transport: tr}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s://%s%s", scheme, targetHost, path), nil)
	if err != nil {
		return HealthCheckResult{Healthy: false, TargetHost: targetHost, TargetDest: targetDest, Error: err.Error()}
	}
	req.Host = targetHost
	t0 := time.Now()
	resp, err := hc.Do(req)
	lat := float64(time.Since(t0).Microseconds()) / 1000.0
	if err != nil {
		return HealthCheckResult{Healthy: false, TargetHost: targetHost, TargetDest: targetDest, LatencyMs: lat, Error: err.Error()}
	}
	defer resp.Body.Close()
	res := HealthCheckResult{
		Healthy:      resp.StatusCode >= 200 && resp.StatusCode < 300,
		TargetHost:   targetHost,
		TargetDest:   targetDest,
		HTTPStatus:   resp.StatusCode,
		LatencyMs:    lat,
		TLSCertValid: !h.UseTLS,
	}
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		leaf := resp.TLS.PeerCertificates[0]
		res.TLSCertValid = time.Now().UTC().Before(leaf.NotAfter)
		res.CertExpiresAt = leaf.NotAfter.UTC()
	}
	if !res.Healthy {
		res.Error = fmt.Sprintf("http status %d", resp.StatusCode)
	}
	return res
}
