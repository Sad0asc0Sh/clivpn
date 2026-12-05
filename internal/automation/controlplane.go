package automation

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"clivpn/internal/storage"
)

// SettingEmergencyStop persists the top-level emergency stop together with the pause state it
// replaced, so releasing the stop restores exactly what the operator had configured before.
const SettingEmergencyStop = "autopilot_emergency_stop"

// CoordinationLeaseName is the single-writer lease that serializes autopilot cycles between
// the panel daemon, the CLI, and any second process pointed at the same database.
const CoordinationLeaseName = "autopilot-cycle"

var (
	// ErrEmergencyStop reports that the emergency stop is engaged.
	ErrEmergencyStop = errors.New("emergency stop is engaged")
	// ErrEmergencyAck reports that releasing the emergency stop needs an explicit acknowledgment.
	ErrEmergencyAck = errors.New("releasing the emergency stop requires explicit acknowledgment")
	// ErrLeaseHeld reports that another coordinator instance holds the cycle lease.
	ErrLeaseHeld = errors.New("autopilot coordination lease is held by another instance")
)

// EmergencyStopState is the durable emergency stop record.
type EmergencyStopState struct {
	Engaged bool               `json:"engaged"`
	By      string             `json:"by,omitempty"`
	At      time.Time          `json:"at,omitempty"`
	Reason  string             `json:"reason,omitempty"`
	Prior   EmergencyStopPrior `json:"prior"`
}

// EmergencyStopPrior is the pause state that existed before the emergency stop. Releasing the
// stop restores exactly this state, so a pause the operator had set beforehand is never lost
// and nothing the operator paused is resumed by an automated process.
type EmergencyStopPrior struct {
	AutomationPaused bool            `json:"automation_paused"`
	DNSPaused        bool            `json:"dns_paused"`
	N8NPaused        bool            `json:"n8n_paused"`
	Components       map[string]bool `json:"components,omitempty"`
}

// PauseHook adapts a component's own pause gate to the emergency stop. The component keeps its
// existing control and key; CLIVPN adds no parallel pause mechanism for it.
type PauseHook struct {
	Name   string
	Paused func() (bool, error)
	Pause  func(actor, reason string) error
	Resume func(actor string) error
}

func readEmergencyStop(store *storage.Store) (EmergencyStopState, error) {
	var st EmergencyStopState
	if store == nil {
		return st, nil
	}
	raw, err := store.Setting(SettingEmergencyStop)
	if err != nil {
		return st, err
	}
	if strings.TrimSpace(raw) == "" {
		return st, nil
	}
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		return st, fmt.Errorf("unreadable %s: %w", SettingEmergencyStop, err)
	}
	return st, nil
}

// emergencyStopEngaged fails closed: an unreadable stop record counts as engaged.
func emergencyStopEngaged(store *storage.Store) bool {
	st, err := readEmergencyStop(store)
	return err != nil || st.Engaged
}

// RegisterPauseHook attaches a component's pause gate to the emergency stop.
func (o *Orchestrator) RegisterPauseHook(hook PauseHook) error {
	name := strings.TrimSpace(hook.Name)
	if name == "" {
		return errors.New("pause hook name is required")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, h := range o.hooks {
		if h.Name == name {
			return fmt.Errorf("pause hook %q is already registered", name)
		}
	}
	o.hooks = append(o.hooks, hook)
	sort.Slice(o.hooks, func(i, j int) bool { return o.hooks[i].Name < o.hooks[j].Name })
	return nil
}

func (o *Orchestrator) hooksSnapshot() []PauseHook {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]PauseHook(nil), o.hooks...)
}

// EngageEmergencyStop stops every automated mutation through the gates that already exist:
// the automation, DNS, and n8n pause controls plus every registered component pause gate.
// Monitoring, read-only inspection, and operator-initiated rollback keep working.
func (o *Orchestrator) EngageEmergencyStop(actor, reason string) error {
	if o.store == nil {
		return errors.New("store is required")
	}
	o.mu.Lock()
	defer o.mu.Unlock()

	cur, err := readEmergencyStop(o.store)
	if err != nil {
		return err
	}
	if cur.Engaged {
		return fmt.Errorf("%w since %s by %s", ErrEmergencyStop, cur.At.Format(time.RFC3339), cur.By)
	}
	actor = firstNonEmpty(actor, "operator")
	reason = firstNonEmpty(reason, "operator emergency stop")

	// Snapshot the pause state first so nothing the operator had set is lost.
	flags := o.safety.flags()
	prior := EmergencyStopPrior{
		AutomationPaused: flags.Automation,
		DNSPaused:        flags.DNS,
		N8NPaused:        flags.N8N,
		Components:       map[string]bool{},
	}
	for _, h := range o.hooks {
		if h.Paused == nil {
			continue
		}
		paused, perr := h.Paused()
		if perr != nil {
			return fmt.Errorf("cannot read %s pause state; emergency stop not engaged: %w", h.Name, perr)
		}
		prior.Components[h.Name] = paused
	}

	if err := o.safety.PauseGlobal(actor, reason); err != nil {
		return err
	}
	if err := o.safety.PauseDNS(actor, reason); err != nil {
		return err
	}
	if err := o.safety.PauseN8N(actor, reason); err != nil {
		return err
	}
	for _, h := range o.hooks {
		if h.Pause != nil {
			if err := h.Pause(actor, reason); err != nil {
				return fmt.Errorf("pausing %s: %w", h.Name, err)
			}
		}
	}

	cur = EmergencyStopState{Engaged: true, By: actor, At: o.now().UTC(), Reason: reason, Prior: prior}
	raw, err := json.Marshal(cur)
	if err != nil {
		return err
	}
	if err := o.store.SetSetting(SettingEmergencyStop, string(raw)); err != nil {
		return err
	}
	o.audit(storage.AutomationAuditEvent{
		Actor:     actor,
		EventType: "emergency_stop_engaged",
		Summary:   fmt.Sprintf("emergency stop engaged by %s: %s", actor, reason),
	})
	return nil
}

// ReleaseEmergencyStop lifts the emergency stop. It requires an explicit acknowledgment, resumes
// every gate, and then re-applies the pauses the operator had set before the stop.
func (o *Orchestrator) ReleaseEmergencyStop(actor string, acknowledged bool) error {
	if !acknowledged {
		return ErrEmergencyAck
	}
	if o.store == nil {
		return errors.New("store is required")
	}
	o.mu.Lock()
	defer o.mu.Unlock()

	cur, err := readEmergencyStop(o.store)
	if err == nil && !cur.Engaged {
		return errors.New("emergency stop is not engaged")
	}
	if err != nil {
		// An unreadable record is treated as engaged; it can always be cleared by an operator.
		cur = EmergencyStopState{Engaged: true}
	}
	actor = firstNonEmpty(actor, "operator")
	restored := "restored operator pause that predated the emergency stop"

	var firstErr error
	note := func(e error) {
		if e != nil && firstErr == nil {
			firstErr = e
		}
	}
	note(o.safety.ResumeGlobal(actor))
	note(o.safety.ResumeDNS(actor))
	note(o.safety.ResumeN8N(actor))
	for _, h := range o.hooks {
		if h.Resume != nil {
			note(h.Resume(actor))
		}
	}
	if cur.Prior.AutomationPaused {
		note(o.safety.PauseGlobal(actor, restored))
	}
	if cur.Prior.DNSPaused {
		note(o.safety.PauseDNS(actor, restored))
	}
	if cur.Prior.N8NPaused {
		note(o.safety.PauseN8N(actor, restored))
	}
	for _, h := range o.hooks {
		if h.Pause != nil && cur.Prior.Components[h.Name] {
			note(h.Pause(actor, restored))
		}
	}
	if firstErr != nil {
		// Keep the stop record so the operator can retry the release.
		return fmt.Errorf("emergency stop partially released, still engaged: %w", firstErr)
	}
	if err := o.store.SetSetting(SettingEmergencyStop, ""); err != nil {
		return err
	}
	o.audit(storage.AutomationAuditEvent{
		Actor:     actor,
		EventType: "emergency_stop_released",
		Summary:   fmt.Sprintf("emergency stop released by %s; prior operator pauses restored", actor),
	})
	return nil
}

// EmergencyStopState returns the current emergency stop record.
func (o *Orchestrator) EmergencyStopState() (EmergencyStopState, error) {
	return readEmergencyStop(o.store)
}

func (o *Orchestrator) assertNotEmergencyStopped() error {
	if o.safety.IsEmergencyStopped() {
		return fmt.Errorf("%w: release it with the emergency-stop release command first", ErrEmergencyStop)
	}
	return nil
}

// --- Single-writer coordination ---

// SetCoordinatorHolder names this coordinator instance for the single-writer lease.
func (o *Orchestrator) SetCoordinatorHolder(holder string) {
	o.mu.Lock()
	o.coordinator = strings.TrimSpace(holder)
	o.mu.Unlock()
}

// holder identifies this coordinator in the lease table.
func (o *Orchestrator) holder() string {
	o.mu.Lock()
	if o.coordinator != "" {
		h := o.coordinator
		o.mu.Unlock()
		return h
	}
	o.mu.Unlock()
	o.holderOnce.Do(func() {
		host, _ := os.Hostname()
		o.defaultHolder = fmt.Sprintf("%s/%d", host, os.Getpid())
	})
	return "clivpn:" + o.defaultHolder
}

func (o *Orchestrator) leaseTTL() time.Duration {
	interval := 60 * time.Second
	if o.cfg != nil && o.cfg.Automation.ProbeIntervalSeconds > 0 {
		interval = time.Duration(o.cfg.Automation.ProbeIntervalSeconds) * time.Second
	}
	ttl := 2 * interval
	if ttl < 90*time.Second {
		ttl = 90 * time.Second
	}
	return ttl
}

// holdCoordinationLease takes or renews the single-writer lease. Another live coordinator is
// never preempted: the cycle is skipped so the same incident cannot be acted on twice.
func (o *Orchestrator) holdCoordinationLease() error {
	now := o.now().UTC()
	holder := o.holder()
	ok, current, err := o.store.AcquireCoordinationLease(storage.CoordinationLease{
		Name:        CoordinationLeaseName,
		Holder:      holder,
		AcquiredAt:  now,
		HeartbeatAt: now,
		ExpiresAt:   now.Add(o.leaseTTL()),
	}, now)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%w: %s", ErrLeaseHeld, current)
	}
	return nil
}

// ReleaseCoordination drops the coordination lease when this instance holds it. The panel
// daemon calls it on shutdown and one-shot CLI evaluations call it right after a cycle.
func (o *Orchestrator) ReleaseCoordination() error {
	if o.store == nil {
		return nil
	}
	return o.store.ReleaseCoordinationLease(CoordinationLeaseName, o.holder())
}

// --- Manual inbound protection ---

// ProtectInbound records a durable manual protection on one inbound. Every automated mutation
// path refuses protected inbounds until an operator explicitly lifts the protection.
func (o *Orchestrator) ProtectInbound(nodeID string, inboundID int, reason, actor string) error {
	if o.store == nil {
		return errors.New("store is required")
	}
	p := storage.InboundProtection{
		NodeID:    nodeID,
		InboundID: inboundID,
		Reason:    firstNonEmpty(reason, "manual operator protection"),
		Actor:     firstNonEmpty(actor, "operator"),
		CreatedAt: o.now().UTC(),
	}
	if err := o.store.UpsertInboundProtection(p); err != nil {
		return err
	}
	o.audit(storage.AutomationAuditEvent{
		Actor:     p.Actor,
		EventType: "inbound_protected",
		Summary:   fmt.Sprintf("inbound %s/%d protected by %s: %s", nodeID, inboundID, p.Actor, p.Reason),
	})
	return nil
}

// UnprotectInbound lifts a manual protection. Only an operator action calls this.
func (o *Orchestrator) UnprotectInbound(nodeID string, inboundID int, actor string) error {
	if o.store == nil {
		return errors.New("store is required")
	}
	if err := o.store.RemoveInboundProtection(nodeID, inboundID); err != nil {
		return err
	}
	o.audit(storage.AutomationAuditEvent{
		Actor:     firstNonEmpty(actor, "operator"),
		EventType: "inbound_unprotected",
		Summary:   fmt.Sprintf("inbound %s/%d protection lifted by %s", nodeID, inboundID, firstNonEmpty(actor, "operator")),
	})
	return nil
}

// ListInboundProtections is the read-only view of manual inbound protections.
func (o *Orchestrator) ListInboundProtections() ([]storage.InboundProtection, error) {
	if o.store == nil {
		return nil, errors.New("store is required")
	}
	return o.store.ListInboundProtections()
}

func (o *Orchestrator) inboundProtectionFor(ep storage.ServiceEndpointRecord) (bool, string) {
	if o.store == nil || strings.TrimSpace(ep.NodeID) == "" || ep.InboundID <= 0 {
		return false, ""
	}
	protected, err := o.store.IsInboundProtected(ep.NodeID, ep.InboundID)
	if err != nil {
		return true, fmt.Sprintf("inbound protection check failed: %v", err)
	}
	if !protected {
		return false, ""
	}
	if list, lerr := o.store.ListInboundProtections(); lerr == nil {
		for _, item := range list {
			if item.NodeID == ep.NodeID && item.InboundID == ep.InboundID {
				return true, item.Reason
			}
		}
	}
	return true, "manual operator protection"
}

// --- Unified audit ---

// audit appends one secret-free event to the single automation audit trail. Autopilot
// transitions, operator controls, emergency stops, protections, and n8n callbacks all land here.
func (o *Orchestrator) audit(ev storage.AutomationAuditEvent) {
	if o.store == nil {
		return
	}
	if strings.TrimSpace(ev.EventID) == "" {
		ev.EventID = newID("aud")
	}
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = o.now().UTC()
	}
	_ = o.store.InsertAutomationAuditEvent(ev)
}

// AttachDefaultPauseHooks registers the SQLite-backed pause gates for remediation and
// benchmark scheduling on orch so both daemon and CLI emergency-stop operations freeze
// every automated subsystem consistently.
func AttachDefaultPauseHooks(orch *Orchestrator, store *storage.Store) {
	if orch == nil || store == nil {
		return
	}
	now := orch.now
	if now == nil {
		now = time.Now
	}
	_ = orch.RegisterPauseHook(PauseHook{
		Name: "remediation",
		Paused: func() (bool, error) {
			raw, err := store.Setting("remediation_paused")
			if err != nil {
				return false, err
			}
			if strings.TrimSpace(raw) == "" {
				return false, nil
			}
			return strconv.ParseBool(strings.TrimSpace(raw))
		},
		Pause: func(actor, _ string) error {
			if err := store.SetSetting("remediation_paused", "true"); err != nil {
				return err
			}
			if err := store.SetSetting("remediation_paused_by", firstNonEmpty(actor, "emergency-stop")); err != nil {
				return err
			}
			return store.SetSetting("remediation_paused_at", strconv.FormatInt(now().UTC().Unix(), 10))
		},
		Resume: func(actor string) error {
			if err := store.SetSetting("remediation_paused", "false"); err != nil {
				return err
			}
			if err := store.SetSetting("remediation_paused_by", firstNonEmpty(actor, "operator")); err != nil {
				return err
			}
			return store.SetSetting("remediation_paused_at", strconv.FormatInt(now().UTC().Unix(), 10))
		},
	})
	_ = orch.RegisterPauseHook(PauseHook{
		Name: "benchmark",
		Paused: func() (bool, error) {
			v, err := store.Setting("benchmark_paused")
			if err != nil {
				return false, err
			}
			return strings.TrimSpace(v) == "1", nil
		},
		Pause: func(actor, reason string) error {
			if err := store.SetSetting("benchmark_paused", "1"); err != nil {
				return err
			}
			meta := fmt.Sprintf("paused_by=%s at=%s reason=%s", strings.TrimSpace(actor), now().UTC().Format(time.RFC3339), strings.TrimSpace(reason))
			return store.SetSetting("benchmark_pause_meta", meta)
		},
		Resume: func(actor string) error {
			if err := store.SetSetting("benchmark_paused", "0"); err != nil {
				return err
			}
			meta := fmt.Sprintf("resumed_by=%s at=%s", strings.TrimSpace(actor), now().UTC().Format(time.RFC3339))
			return store.SetSetting("benchmark_pause_meta", meta)
		},
	})
}
