// Package remediate is clivpn's transactional anti-DPI remediation engine.
//
// Every inbound mutation passes through one centralized safety boundary in
// this package. There is no alternative code path that bypasses snapshot
// validation, per-inbound locking, pause checks, read-back verification or
// audit logging.
//
// Safety model:
//
//  1. A mutation may only be prepared from an authoritative, fully validated
//     inbound snapshot retrieved from the live MCP API. There is no fallback to
//     partial local metadata; a failed snapshot results in zero update calls.
//  2. The snapshot is stored under a versioned authenticated-encryption
//     envelope with an integrity hash and a drift-detection revision.
//  3. Every operation has a persistent operation ID, a durable state machine
//     and an append-only transition ledger.
//  4. A per-inbound lease serializes CLIVPN writers. It cannot prevent a
//     concurrent change made directly through the 3x-ui panel, because the
//     external API offers no revision-based conditional write or fencing token.
//  5. Immediately before an external write the live state is re-fetched and its
//     revision compared with the prepared revision; drift aborts the operation.
//  6. After an external write the live state is independently re-fetched and
//     verified. `applied` is impossible before that verification succeeds.
//  7. Ambiguous outcomes are never resolved by assumption: they are reconciled
//     or explicitly quarantined for manual intervention.
//
// A successful configuration read-back proves only that the configuration was
// stored as intended. It does not prove service runtime health and does not
// prove end-to-end ISP performance.
package remediate

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"clivpn/internal/config"
	"clivpn/internal/mcp"
	"clivpn/internal/storage"
)

// Actions.
const (
	ActionRotatePort     = "ROTATE_PORT"
	ActionRotateReality  = "ROTATE_REALITY_TARGET"
	ActionDisableInbound = "DISABLE_DEGRADED_INBOUND"
)

// Settings keys for the persistent operator kill-switch.
const (
	SettingPaused   = "remediation_paused"
	SettingPausedBy = "remediation_paused_by"
	SettingPausedAt = "remediation_paused_at"
)

// Operation reason codes.
const (
	CodePaused              = "remediation_paused"
	CodePauseUnreadable     = "pause_state_unreadable"
	CodeInboundBlocked      = "inbound_blocked"
	CodeOperationExpired    = "operation_expired"
	CodeDriftDetected       = "conflict_detected"
	CodeNotPrepared         = "operation_not_prepared"
	CodeIdempotentReplay    = "idempotent_replay"
	CodeSnapshotUnavailable = "snapshot_unavailable"
	CodeRollbackIneligible  = "rollback_ineligible"
	CodeNeverExecuted       = "never_executed"
	CodeNoRemoteChange      = "no_remote_change"
	CodeAutoRollback        = "automatic_compensation"
	CodeReconciled          = "reconciled"
	CodeAmbiguousOwnership  = "ambiguous_remote_ownership"
)

// MCP is the subset of the MCP client the engine needs (mockable in tests).
type MCP interface {
	CallTool(ctx context.Context, name string, args map[string]any) (*mcp.ToolResult, error)
}

// Plan is one recommended anti-DPI action (dry-run preview).
type Plan struct {
	Index                   int            `json:"index"`
	NodeID                  string         `json:"node_id"`
	InboundID               int            `json:"inbound_id"`
	Action                  string         `json:"action"`
	Reason                  string         `json:"reason"`
	After                   map[string]any `json:"after"` // changed fields preview
	ExpectedRevision        string         `json:"expected_revision,omitempty"`
	LabRunID                string         `json:"lab_run_id,omitempty"`
	AuthorizationRef        string         `json:"authorization_ref,omitempty"`
	ExplicitApproval        bool           `json:"explicit_approval,omitempty"`
	RequireExplicitApproval bool           `json:"require_explicit_approval,omitempty"`
	Autonomous              bool           `json:"autonomous,omitempty"`
}

// Options configures engine internals. The zero value is production-safe.
type Options struct {
	// Now overrides the clock. Tests use it for deterministic expiry and
	// staleness behaviour.
	Now func() time.Time
	// SnapshotKeyPath overrides the snapshot protection key location.
	SnapshotKeyPath string
	// OwnerID overrides the lock owner identity.
	OwnerID string
	// HealthVerifier performs independent post-change runtime health verification
	// (never equating panel write 200 to healthy user traffic).
	HealthVerifier ServiceHealthVerifier
	// RequireHealthCheck fails closed if true and post-change health verification
	// cannot establish healthy service runtime behavior.
	RequireHealthCheck bool
	// PortConflictChecker checks host/firewall listener availability before mutation.
	PortConflictChecker PortConflictChecker
	// RequireCapabilityProof fails closed when capability compatibility cannot be proven.
	RequireCapabilityProof bool
	// OnChangeEvent receives sanitized non-blocking notifications on key remediation
	// lifecycle milestones (execution authorization, verification, rollback).
	OnChangeEvent func(ChangeLifecycleEvent)
}

// ChangeLifecycleEvent summarizes a remediation state milestone for downstream observability.
type ChangeLifecycleEvent struct {
	OperationID      string    `json:"operation_id"`
	NodeID           string    `json:"node_id"`
	InboundID        int       `json:"inbound_id"`
	Action           string    `json:"action"`
	State            State     `json:"state"`
	LifecycleStage   string    `json:"lifecycle_stage"`
	Actor            string    `json:"actor"`
	ErrorCode        string    `json:"error_code,omitempty"`
	Detail           string    `json:"detail,omitempty"`
	RollbackVerified bool      `json:"rollback_verified,omitempty"`
	HealthStatus     string    `json:"health_status,omitempty"`
	Timestamp        time.Time `json:"timestamp"`
}

// Engine generates and executes remediation plans.
type Engine struct {
	store *storage.Store
	mcp   MCP
	cfg   config.RemediationConfig

	locks *lockManager
	krMu  sync.Mutex
	keys  *KeyRing
	now   func() time.Time

	keyPath            string
	healthVerifier     ServiceHealthVerifier
	requireHealthCheck bool
	portChecker        PortConflictChecker
	requireCapProof    bool

	changeMu      sync.RWMutex
	onChangeEvent func(ChangeLifecycleEvent)
}

// New builds an engine. mcp may be nil for dry-run-only usage.
//
// The snapshot protection key is loaded lazily so a missing key fails closed at
// the first prepare/rollback rather than at construction.
func New(store *storage.Store, client MCP, cfg config.RemediationConfig) *Engine {
	return NewWithOptions(store, client, cfg, Options{})
}

// NewWithOptions builds an engine with explicit internals.
func NewWithOptions(store *storage.Store, client MCP, cfg config.RemediationConfig, opts Options) *Engine {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	keyPath := opts.SnapshotKeyPath
	if keyPath == "" {
		keyPath = cfg.SnapshotKeyPath
	}
	locks := newLockManager(store,
		time.Duration(cfg.LockLeaseSeconds)*time.Second,
		time.Duration(cfg.LockAcquireTimeoutSeconds)*time.Second,
		now)
	if opts.OwnerID != "" {
		locks.ownerID = opts.OwnerID
	}
	return &Engine{
		store:              store,
		mcp:                client,
		cfg:                cfg,
		locks:              locks,
		now:                now,
		keyPath:            keyPath,
		healthVerifier:     opts.HealthVerifier,
		requireHealthCheck: opts.RequireHealthCheck,
		portChecker:        opts.PortConflictChecker,
		requireCapProof:    opts.RequireCapabilityProof,
		onChangeEvent:      opts.OnChangeEvent,
	}
}

// SetOnChangeEvent attaches an optional non-blocking lifecycle callback invoked after
// major state transitions are durably persisted.
func (e *Engine) SetOnChangeEvent(fn func(ChangeLifecycleEvent)) {
	if e == nil {
		return
	}
	e.changeMu.Lock()
	e.onChangeEvent = fn
	e.changeMu.Unlock()
}

func (e *Engine) notifyLifecycleChange(op storage.Operation, detail string) {
	if e == nil {
		return
	}
	e.changeMu.RLock()
	fn := e.onChangeEvent
	e.changeMu.RUnlock()
	if fn == nil {
		return
	}
	switch op.State {
	case StateApplying, StateApplied, StateRolledBack, StateRollbackFailed, StateVerificationFailed, StateManualInterventionNeeded:
	default:
		return
	}
	ts := op.UpdatedAt.UTC()
	if ts.IsZero() {
		ts = e.clock().UTC()
	}
	msg := detail
	if msg == "" {
		msg = op.ErrorDetail
	}
	fn(ChangeLifecycleEvent{
		OperationID:      op.OperationID,
		NodeID:           op.NodeID,
		InboundID:        op.InboundID,
		Action:           op.Action,
		State:            op.State,
		LifecycleStage:   LifecycleStageOf(op),
		Actor:            op.Actor,
		ErrorCode:        op.ErrorCode,
		Detail:           msg,
		RollbackVerified: !op.RollbackVerifiedAt.IsZero(),
		HealthStatus:     op.ServiceHealthStatus,
		Timestamp:        ts,
	})
}

// clock returns the engine's current time.
func (e *Engine) currentTime() time.Time { return e.now() }

// snapshotConfig identifies the inbound a snapshot must describe.
func (e *Engine) snapshotConfig(nodeID string, inboundID int) SnapshotConfig {
	tool := e.cfg.MCPGetTool
	if tool == "" {
		tool = "get_inbound"
	}
	return SnapshotConfig{GetTool: tool, NodeID: nodeID, InboundID: inboundID}
}

func (e *Engine) updateTool() string {
	if e.cfg.MCPUpdateTool == "" {
		return "update_inbound"
	}
	return e.cfg.MCPUpdateTool
}

func (e *Engine) prepareTTL() time.Duration {
	if e.cfg.PrepareTTLSeconds <= 0 {
		return 15 * time.Minute
	}
	return time.Duration(e.cfg.PrepareTTLSeconds) * time.Second
}

// Plan analyzes probed (score >= 40) or persistently disrupted Direct inbounds
// and returns an ordered, deterministic list of recommended actions. It never
// mutates anything.
func (e *Engine) Plan(ctx context.Context) ([]Plan, error) {
	inbs, err := e.store.Inbounds()
	if err != nil {
		return nil, err
	}
	now := e.clock()
	probes := map[string]int{}
	if sums, err := e.store.ProbeSummaries(now.Add(-6 * time.Hour)); err == nil {
		for _, s := range sums {
			probes[fmt.Sprintf("%s|%d", s.NodeID, s.InboundID)] = s.Score
		}
	}
	// Count recent ROUTE_DISRUPTED alerts per inbound (persistence signal).
	disrupted := map[string]int{}
	disruptedASN := map[string]uint{}
	if alerts, err := e.store.Alerts(500); err == nil {
		for _, a := range alerts {
			if a.Kind == "ROUTE_DISRUPTED" && now.Sub(a.Time) <= 2*time.Hour {
				k := fmt.Sprintf("%s|%d", a.NodeID, a.InboundID)
				disrupted[k]++
				disruptedASN[k] = a.ASN
			}
		}
	}
	rankings, _ := e.store.AllRankings(now)
	orderedInbs := make([]storage.Inbound, len(inbs))
	copy(orderedInbs, inbs)
	sort.Slice(orderedInbs, func(a, b int) bool {
		if orderedInbs[a].NodeID != orderedInbs[b].NodeID {
			return orderedInbs[a].NodeID < orderedInbs[b].NodeID
		}
		return orderedInbs[a].ID < orderedInbs[b].ID
	})

	reservedByNode := map[string]map[uint16]bool{}
	for _, i := range orderedInbs {
		if reservedByNode[i.NodeID] == nil {
			reservedByNode[i.NodeID] = map[uint16]bool{}
		}
		reservedByNode[i.NodeID][i.Port] = true
	}
	if twins, terr := e.store.ListInboundDigitalTwins(storage.InboundTwinFilter{IncludeStale: false}); terr == nil {
		for _, tw := range twins {
			if tw.ListenerPort > 0 {
				if reservedByNode[tw.NodeID] == nil {
					reservedByNode[tw.NodeID] = map[uint16]bool{}
				}
				reservedByNode[tw.NodeID][tw.ListenerPort] = true
			}
		}
	}

	var plans []Plan
	for _, i := range orderedInbs {
		if !i.Direct {
			continue
		}
		key := fmt.Sprintf("%s|%d", i.NodeID, i.ID)
		score := probes[key]
		if score >= 40 {
			if p := e.pickPort(i.Port, reservedByNode[i.NodeID]); p != 0 {
				reservedByNode[i.NodeID][p] = true
				plans = append(plans, Plan{
					NodeID: i.NodeID, InboundID: i.ID, Action: ActionRotatePort,
					Reason: fmt.Sprintf("probe score %d >= 40; rotate to clean port %d", score, p),
					After:  map[string]any{"port": p},
				})
			}
			if i.Security == "reality" && len(e.cfg.RealityTargets) > 0 {
				spare := e.cfg.RealityTargets[0]
				plans = append(plans, Plan{
					NodeID: i.NodeID, InboundID: i.ID, Action: ActionRotateReality,
					Reason: fmt.Sprintf("probe score %d >= 40; swap REALITY target to %s (review only in v1.4.0)", score, spare),
					After:  map[string]any{"reality_target": spare},
				})
			}
		}
		if disrupted[key] >= 2 {
			if e.hasHealthyAlternative(rankings, disruptedASN[key], i.NodeID, i.ID) {
				plans = append(plans, Plan{
					NodeID: i.NodeID, InboundID: i.ID, Action: ActionDisableInbound,
					Reason: fmt.Sprintf("%d ROUTE_DISRUPTED alerts in 2h; healthy Direct alternatives exist", disrupted[key]),
					After:  map[string]any{"enable": false},
				})
			}
		}
	}
	sort.SliceStable(plans, func(a, b int) bool {
		if plans[a].NodeID != plans[b].NodeID {
			return plans[a].NodeID < plans[b].NodeID
		}
		if plans[a].InboundID != plans[b].InboundID {
			return plans[a].InboundID < plans[b].InboundID
		}
		return actionOrder(plans[a].Action) < actionOrder(plans[b].Action)
	})
	for idx := range plans {
		plans[idx].Index = idx + 1
	}
	return plans, nil
}

func actionOrder(a string) int {
	switch a {
	case ActionRotatePort:
		return 0
	case ActionRotateReality:
		return 1
	default:
		return 2
	}
}

func (e *Engine) pickPort(current uint16, used map[uint16]bool) uint16 {
	for _, p := range e.cfg.PortCandidates {
		if p != current && !used[p] {
			return p
		}
	}
	return 0
}

func (e *Engine) hasHealthyAlternative(rankings []storage.Ranking, asn uint, nodeID string, inboundID int) bool {
	if asn == 0 {
		return false
	}
	for _, r := range rankings {
		if r.ASN == asn && r.Score >= 60 && (r.NodeID != nodeID || r.InboundID != inboundID) {
			return true
		}
	}
	return false
}

// Preview fetches the authoritative inbound state and returns a read-only
// before/after pair. It creates no database record and never mutates anything.
//
// Unlike the previous implementation it never falls back to partial local
// metadata: if the authoritative snapshot cannot be validated, Preview fails.
func (e *Engine) Preview(ctx context.Context, p Plan) (before, after map[string]any, err error) {
	if e.mcp == nil {
		return nil, nil, snapshotErr(CodeMCPUnavailable, "MCP client unavailable; cannot preview remediation")
	}
	mutation, err := MutationFromPlan(p)
	if err != nil {
		return nil, nil, err
	}
	snap, err := FetchSnapshot(ctx, e.mcp, e.snapshotConfig(p.NodeID, p.InboundID))
	if err != nil {
		return nil, nil, err
	}
	afterState, err := mutation.Apply(snap)
	if err != nil {
		return nil, nil, err
	}
	return snap.Raw, afterState, nil
}

// keyRing loads the snapshot protection key, failing closed.
//
// A key is never silently regenerated when protected snapshots already exist,
// because that would make every existing backup unreadable.
func (e *Engine) keyRing() (*KeyRing, error) {
	e.krMu.Lock()
	defer e.krMu.Unlock()
	if e.keys != nil {
		return e.keys, nil
	}
	existing, err := e.existingKeyIDs()
	if err != nil {
		return nil, fmt.Errorf("%w: inspect stored snapshots: %v", ErrSnapshotKeyUnavailable, err)
	}
	ring, err := LoadKeyRing(e.keyPath, existing)
	if err != nil {
		return nil, err
	}
	e.keys = ring
	return ring, nil
}

func (e *Engine) existingKeyIDs() ([]string, error) {
	ops, err := e.store.Operations(1000)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []string
	for _, op := range ops {
		if op.SnapshotKeyID == "" || seen[op.SnapshotKeyID] {
			continue
		}
		seen[op.SnapshotKeyID] = true
		out = append(out, op.SnapshotKeyID)
	}
	sort.Strings(out)
	return out, nil
}

// Prepare validates the plan, captures an authoritative snapshot, persists the
// protected operation record and releases the preparation lease.
//
// Prepare sends no external mutation. A snapshot failure aborts with zero
// update calls.
func (e *Engine) Prepare(ctx context.Context, p Plan, actor string) (*storage.Operation, error) {
	if e.mcp == nil {
		return nil, snapshotErr(CodeMCPUnavailable, "MCP client unavailable")
	}
	mutation, err := MutationFromPlan(p)
	if err != nil {
		return nil, err
	}
	if err := e.assertInboundNotProtected(p.NodeID, p.InboundID); err != nil {
		return nil, err
	}
	if err := e.assertInboundAvailable(p.NodeID, p.InboundID); err != nil {
		return nil, err
	}
	preflightRep, preErr := e.Preflight(ctx, p, PreflightOptions{
		Actor:                   actor,
		AuthorizationRef:        p.AuthorizationRef,
		LabRunID:                p.LabRunID,
		ExpectedRevision:        p.ExpectedRevision,
		ExplicitApproval:        p.ExplicitApproval,
		RequireExplicitApproval: p.RequireExplicitApproval,
		Autonomous:              p.Autonomous,
	})
	if preErr != nil {
		return nil, preErr
	}
	ring, err := e.keyRing()
	if err != nil {
		return nil, err
	}

	// The preparation lease guarantees the snapshot is captured while no other
	// CLIVPN writer is mid-mutation on this inbound. It is released before the
	// operator confirmation window so a short lease is never held indefinitely.
	lease, err := e.locks.Acquire(ctx, p.NodeID, p.InboundID, "prepare")
	if err != nil {
		return nil, err
	}
	defer func() { _ = e.locks.Release(lease) }()

	snap, err := FetchSnapshot(ctx, e.mcp, e.snapshotConfig(p.NodeID, p.InboundID))
	if err != nil {
		return nil, err
	}
	after, err := mutation.Apply(snap)
	if err != nil {
		return nil, err
	}
	if err := AssertOnlyAllowedFieldsChanged(snap.Raw, after); err != nil {
		return nil, err
	}

	beforeCanon, err := json.Marshal(snap.Raw)
	if err != nil {
		return nil, snapshotErr(CodeInsufficient, "encode snapshot: %v", err)
	}
	afterCanon, err := json.Marshal(after)
	if err != nil {
		return nil, snapshotErr(CodeInsufficient, "encode after-state: %v", err)
	}
	beforeEnvelope, err := ring.Protect(beforeCanon)
	if err != nil {
		return nil, err
	}
	afterEnvelope, err := ring.Protect(afterCanon)
	if err != nil {
		return nil, err
	}

	operationID, err := newOperationID()
	if err != nil {
		return nil, err
	}
	authRef := strings.TrimSpace(p.AuthorizationRef)
	if authRef == "" && (p.ExplicitApproval || (!isAutonomousActor(actor) && preflightRep.LifecycleStage == StageAuthorized)) {
		authRef = "auth:" + operationID + ":" + strings.TrimSpace(actor)
	}
	now := e.clock()
	op := storage.Operation{
		OperationID:           operationID,
		CreatedAt:             now,
		UpdatedAt:             now,
		NodeID:                p.NodeID,
		InboundID:             p.InboundID,
		Action:                p.Action,
		Actor:                 actor,
		State:                 "",
		BeforeJSON:            beforeEnvelope,
		AfterJSON:             afterEnvelope,
		BeforeSHA256:          snap.Hash,
		AfterSHA256:           SHA256Hex(mustCanonical(afterCanon)),
		BeforeRevision:        snap.Revision,
		SnapshotSchemaVersion: storage.SnapshotSchemaVersion,
		SnapshotKeyID:         ring.KeyID(),
		ExpiresAt:             now.Add(e.prepareTTL()),
		LifecycleStage:        preflightRep.LifecycleStage,
		ImpactJSON:            mustMarshalPreflightJSON(preflightRep.Impact),
		PortPlanJSON:          mustMarshalPreflightJSON(preflightRep.PortPlan),
		AuthorizationRef:      authRef,
		LabRunID:              firstNonEmpty(p.LabRunID, preflightRep.Impact.LabRunID),
	}
	id, err := e.store.InsertOperation(op)
	if err != nil {
		return nil, fmt.Errorf("persist operation: %w", err)
	}
	op.ID = id
	if err := e.transition(&op, StatePrepared, "", ""); err != nil {
		return nil, err
	}
	return &op, nil
}

func mustCanonical(raw []byte) []byte {
	canon, err := CanonicalJSON(raw)
	if err != nil {
		return raw
	}
	return canon
}

// assertInboundNotBlocked denies mutations on an inbound that has an
// unresolved blocking operation.
func (e *Engine) assertInboundNotBlocked(nodeID string, inboundID int) error {
	blocking, err := e.store.BlockingOperationsForInbound(nodeID, inboundID)
	if err != nil {
		return fmt.Errorf("%s: inspect blocking operations: %w", CodeInboundBlocked, err)
	}
	if len(blocking) == 0 {
		return nil
	}
	ids := make([]string, 0, len(blocking))
	for _, op := range blocking {
		ids = append(ids, op.OperationID)
	}
	return snapshotErr(CodeInboundBlocked,
		"inbound %s/%d has unresolved operation(s) %s; reconcile them before mutating",
		nodeID, inboundID, strings.Join(ids, ", "))
}

// assertNoInFlightOperation denies a new mutation while a prior operation on
// the same inbound may still be executing remotely.
//
// A `prepared` operation does not block: it has never transmitted a request.
func (e *Engine) assertNoInFlightOperation(nodeID string, inboundID int) error {
	op, ok, err := e.store.InFlightOperationForInbound(nodeID, inboundID)
	if err != nil {
		return fmt.Errorf("%s: inspect in-flight operations: %w", CodeInboundBlocked, err)
	}
	if !ok || op.State == StatePrepared {
		return nil
	}
	return snapshotErr(CodeInboundBlocked,
		"operation %s on %s/%d is %q and its remote outcome may still be unresolved; "+
			"run 'clivpn remediate reconcile' before mutating this inbound",
		op.OperationID, nodeID, inboundID, op.State)
}

// assertInboundAvailable combines the blocking and in-flight guards.
func (e *Engine) assertInboundAvailable(nodeID string, inboundID int) error {
	if err := e.assertInboundNotBlocked(nodeID, inboundID); err != nil {
		return err
	}
	return e.assertNoInFlightOperation(nodeID, inboundID)
}

// CodeInboundProtected is the reason code of a mutation refused by a manual protection.
const CodeInboundProtected = "inbound_protected"

// assertInboundNotProtected denies a new mutation of an inbound that an operator protected
// manually. A manual protection is never overridden by automation and is lifted only by an
// explicit operator action. Protective rollback and reconciliation stay available.
func (e *Engine) assertInboundNotProtected(nodeID string, inboundID int) error {
	protected, err := e.store.IsInboundProtected(nodeID, inboundID)
	if err != nil {
		return snapshotErr(CodeInboundProtected, "inspect inbound protections: %v", err)
	}
	if protected {
		return snapshotErr(CodeInboundProtected,
			"inbound %s/%d is protected by a manual operator lock; lift the protection before mutating",
			nodeID, inboundID)
	}
	return nil
}

// PauseState is the persistent operator kill-switch state.
type PauseState struct {
	Paused bool      `json:"paused"`
	By     string    `json:"by,omitempty"`
	At     time.Time `json:"at,omitempty"`
}

// PauseState reads the persistent pause flag.
//
// Any read failure is returned as an error; callers must deny new mutations
// when the state cannot be read reliably.
func (e *Engine) PauseState(ctx context.Context) (PauseState, error) {
	var st PauseState
	raw, err := e.store.Setting(SettingPaused)
	if err != nil {
		return st, fmt.Errorf("%s: %w", CodePauseUnreadable, err)
	}
	if raw == "" {
		return st, nil
	}
	paused, err := strconv.ParseBool(strings.TrimSpace(raw))
	if err != nil {
		return st, fmt.Errorf("%s: stored value %q is not a boolean", CodePauseUnreadable, raw)
	}
	st.Paused = paused
	if by, err := e.store.Setting(SettingPausedBy); err == nil {
		st.By = by
	}
	if at, err := e.store.Setting(SettingPausedAt); err == nil && at != "" {
		if sec, err := strconv.ParseInt(at, 10, 64); err == nil {
			st.At = time.Unix(sec, 0)
		}
	}
	return st, nil
}

// Pause blocks all new mutations. Monitoring, telemetry, reporting, read-only
// previews, reconciliation and protective rollback remain available.
func (e *Engine) Pause(ctx context.Context, actor string) error {
	if err := e.store.SetSetting(SettingPaused, "true"); err != nil {
		return fmt.Errorf("persist pause: %w", err)
	}
	if err := e.store.SetSetting(SettingPausedBy, actor); err != nil {
		return fmt.Errorf("persist pause actor: %w", err)
	}
	return e.store.SetSetting(SettingPausedAt, strconv.FormatInt(e.clock().Unix(), 10))
}

// Resume clears the pause flag. It never enables autonomous optimization:
// auto_apply remains disabled by configuration in Milestone 1.
func (e *Engine) Resume(ctx context.Context, actor string) error {
	if err := e.store.SetSetting(SettingPaused, "false"); err != nil {
		return fmt.Errorf("persist resume: %w", err)
	}
	if err := e.store.SetSetting(SettingPausedBy, actor); err != nil {
		return fmt.Errorf("persist resume actor: %w", err)
	}
	return e.store.SetSetting(SettingPausedAt, strconv.FormatInt(e.clock().Unix(), 10))
}

// assertNotPaused denies a new mutation when remediation or the global emergency stop
// is active, or when either pause state cannot be read reliably.
func (e *Engine) assertNotPaused(ctx context.Context) error {
	st, err := e.PauseState(ctx)
	if err != nil {
		return snapshotErr(CodePauseUnreadable, "%v", err)
	}
	if st.Paused {
		return snapshotErr(CodePaused, "remediation is paused (by %s); run 'clivpn remediate resume' to allow new mutations", st.By)
	}
	rawStop, err := e.store.Setting("autopilot_emergency_stop")
	if err != nil {
		return snapshotErr(CodePauseUnreadable, "read emergency stop: %v", err)
	}
	if strings.TrimSpace(rawStop) != "" {
		var stop struct {
			Engaged bool   `json:"engaged"`
			By      string `json:"by"`
		}
		if err := json.Unmarshal([]byte(rawStop), &stop); err != nil {
			return snapshotErr(CodePauseUnreadable, "unreadable emergency stop: %v", err)
		}
		if stop.Engaged {
			return snapshotErr(CodePaused, "emergency stop is engaged (by %s); release emergency stop before allowing new mutations", stop.By)
		}
	}
	return nil
}

// Status is a read-only operational summary.
type Status struct {
	Pause             PauseState
	AutoApply         bool
	HealthCheckArmed  bool
	ActiveLocks       []storage.Lock
	Unfinished        []storage.Operation
	Blocking          []storage.Operation
	ProtectedInbounds []storage.InboundProtection
	SnapshotKeyID     string
	SnapshotKeyPath   string
	SupportedProtos   []string
	SnapshotSchema    int
}

// Status returns a read-only view of the remediation subsystem.
func (e *Engine) Status(ctx context.Context) (Status, error) {
	var st Status
	pause, err := e.PauseState(ctx)
	if err != nil {
		return st, err
	}
	st.Pause = pause
	st.AutoApply = e.cfg.AutoApply
	st.HealthCheckArmed = e.healthVerifier != nil || e.requireHealthCheck
	if locks, err := e.store.Locks(); err == nil {
		st.ActiveLocks = locks
	}
	if unfinished, err := e.store.UnfinishedOperations(); err == nil {
		st.Unfinished = unfinished
	}
	if protections, err := e.store.ListInboundProtections(); err == nil {
		st.ProtectedInbounds = protections
	}
	st.SupportedProtos = SupportedProtocols()
	st.SnapshotSchema = storage.SnapshotSchemaVersion
	st.SnapshotKeyPath = e.keyPath
	if ring, err := e.keyRing(); err == nil {
		st.SnapshotKeyID = ring.KeyID()
	}
	if ops, err := e.store.Operations(200); err == nil {
		for _, op := range ops {
			if IsBlocking(op.State) {
				st.Blocking = append(st.Blocking, op)
			}
		}
	}
	return st, nil
}

// Diff renders a redacted, human-readable before/after diff of changed fields.
//
// Values of sensitive or structured fields are never printed, so no UUID,
// password, private key or full inbound configuration can reach a terminal,
// a log or a Telegram message.
func Diff(before, after map[string]any) string {
	keys := map[string]bool{}
	for k := range before {
		keys[k] = true
	}
	for k := range after {
		keys[k] = true
	}
	var ordered []string
	for k := range keys {
		ordered = append(ordered, k)
	}
	sort.Strings(ordered)
	var b strings.Builder
	for _, k := range ordered {
		bv, bok := before[k]
		av, aok := after[k]
		if bok && aok && fmt.Sprint(bv) == fmt.Sprint(av) {
			continue
		}
		fmt.Fprintf(&b, "  %s: %s -> %s\n", k, redactedValue(k, bv, bok), redactedValue(k, av, aok))
	}
	if b.Len() == 0 {
		return "  (no field changes)\n"
	}
	return b.String()
}

// sensitiveFields are never rendered, even in a diff summary.
var sensitiveFields = map[string]bool{
	"settings":       true,
	"streamSettings": true,
	"sniffing":       true,
	"allocate":       true,
	"password":       true,
	"privateKey":     true,
	"publicKey":      true,
	"clients":        true,
	"credentials":    true,
}

func redactedValue(field string, v any, present bool) string {
	if !present {
		return "(absent)"
	}
	if sensitiveFields[field] {
		return "[redacted]"
	}
	switch v.(type) {
	case map[string]any, []any:
		return "[redacted-structure]"
	}
	return fmt.Sprint(v)
}
