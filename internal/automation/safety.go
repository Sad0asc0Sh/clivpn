package automation

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"clivpn/internal/config"
	"clivpn/internal/dnsmanager"
	"clivpn/internal/orchestration"
	"clivpn/internal/storage"
)

// Persistent pause controls. The keys and the meaning of "paused" are owned by
// orchestration.PauseFlags; this package only aliases them.
const (
	SettingAutomationPaused = orchestration.SettingAutomationPaused
	SettingDNSPaused        = orchestration.SettingDNSPaused
	SettingN8NPaused        = orchestration.SettingN8NPaused
)

// DNSEnginePauseCheck is the single pause reader handed to the DNS recovery engine.
func DNSEnginePauseCheck(store *storage.Store) dnsmanager.PauseCheckFunc {
	return func() (bool, string, error) {
		switch {
		case emergencyStopEngaged(store):
			return true, "emergency stop engaged", nil
		case orchestration.ReadPauseFlags(store).PausesDNSRecovery():
			return true, "paused via persistent operator control", nil
		}
		return false, "", nil
	}
}

var (
	ErrGuardPaused      = errors.New("automation blocked by persistent pause control")
	ErrGuardFrozen      = errors.New("service is frozen or quarantined")
	ErrGuardCooldown    = errors.New("service action blocked by cooldown window")
	ErrGuardOscillation = errors.New("service action blocked to prevent oscillation")
	ErrGuardRetryBudget = errors.New("incident retry budget exhausted")
	ErrGuardConcurrency = errors.New("maximum concurrent recovery operations reached")
	ErrGuardStale       = errors.New("evidence is too stale to authorize mutation")
)

type SafetyState struct {
	GlobalPaused      bool                                `json:"global_paused"`
	DNSPaused         bool                                `json:"dns_paused"`
	N8NPaused         bool                                `json:"n8n_paused"`
	ActiveOperations  int                                 `json:"active_operations"`
	FrozenServices    []string                            `json:"frozen_services,omitempty"`
	OpenIncidents     int                                 `json:"open_incidents"`
	PendingPlans      int                                 `json:"pending_plans"`
	LastEvaluatedAt   time.Time                           `json:"last_evaluated_at,omitempty"`
	RecentOps         []storage.AutomationOperationRecord `json:"recent_ops,omitempty"`
	EmergencyStop     bool                                `json:"emergency_stop"`
	EmergencyStopBy   string                              `json:"emergency_stop_by,omitempty"`
	EmergencyStopAt   time.Time                           `json:"emergency_stop_at,omitempty"`
	EmergencyStopWhy  string                              `json:"emergency_stop_reason,omitempty"`
	Coordinator       string                              `json:"coordinator,omitempty"`
	ProtectedInbounds int                                 `json:"protected_inbounds"`
	ComponentPaused   map[string]bool                     `json:"component_paused,omitempty"`
}

type SafetyController struct {
	store *storage.Store
	cfgFn func() config.AutomationConfig
	now   func() time.Time
}

func NewSafetyController(store *storage.Store, cfg config.AutomationConfig, nowFn func() time.Time) *SafetyController {
	return NewDynamicSafetyController(store, func() config.AutomationConfig { return cfg }, nowFn)
}

func NewDynamicSafetyController(store *storage.Store, cfgFn func() config.AutomationConfig, nowFn func() time.Time) *SafetyController {
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	if cfgFn == nil {
		cfgFn = func() config.AutomationConfig { return config.AutomationConfig{} }
	}
	return &SafetyController{store: store, cfgFn: cfgFn, now: nowFn}
}

func (s *SafetyController) cfg() config.AutomationConfig {
	return s.cfgFn()
}

// flags reads the persistent pause controls through the one shared reader.
func (s *SafetyController) flags() orchestration.PauseFlags {
	return orchestration.ReadPauseFlags(s.store)
}

func (s *SafetyController) IsGlobalPaused() bool { return s.flags().Automation }
func (s *SafetyController) IsDNSPaused() bool {
	return s.flags().PausesDNSRecovery()
}
func (s *SafetyController) IsN8NPaused() bool { return s.flags().N8N }

// IsPausedForWorkflow applies the shared pause rule to one n8n workflow.
func (s *SafetyController) IsPausedForWorkflow(workflowName string) bool {
	return s.flags().PausesWorkflow(workflowName)
}

// IsEmergencyStopped reports whether the durable top-level emergency stop is engaged. It keeps
// blocking execution even if an individual pause flag is cleared underneath it.
func (s *SafetyController) IsEmergencyStopped() bool {
	return emergencyStopEngaged(s.store)
}

func (s *SafetyController) setFlag(key string, paused bool, actor, summary string) error {
	if s.store == nil {
		return errors.New("store required")
	}
	val := "false"
	if paused {
		val = "true"
	}
	if err := s.store.SetSetting(key, val); err != nil {
		return err
	}
	return s.store.InsertAutomationAuditEvent(storage.AutomationAuditEvent{
		EventID:   newID("aud"),
		Actor:     actor,
		EventType: fmt.Sprintf("%s_%s", key, val),
		Summary:   summary,
		CreatedAt: s.now().UTC(),
	})
}

func (s *SafetyController) PauseGlobal(actor, reason string) error {
	return s.setFlag(SettingAutomationPaused, true, actor, fmt.Sprintf("global automation paused (%s)", reason))
}
func (s *SafetyController) ResumeGlobal(actor string) error {
	return s.setFlag(SettingAutomationPaused, false, actor, "global automation resumed")
}
func (s *SafetyController) PauseDNS(actor, reason string) error {
	return s.setFlag(SettingDNSPaused, true, actor, fmt.Sprintf("dns automation paused (%s)", reason))
}
func (s *SafetyController) ResumeDNS(actor string) error {
	return s.setFlag(SettingDNSPaused, false, actor, "dns automation resumed")
}
func (s *SafetyController) PauseN8N(actor, reason string) error {
	return s.setFlag(SettingN8NPaused, true, actor, fmt.Sprintf("n8n integration paused (%s)", reason))
}
func (s *SafetyController) ResumeN8N(actor string) error {
	return s.setFlag(SettingN8NPaused, false, actor, "n8n integration resumed")
}

func (s *SafetyController) FreezeService(serviceID, actor, reason string) error {
	if s.store == nil {
		return errors.New("store required")
	}
	n, err := s.store.SetServiceFrozen(serviceID, true, actor, reason, s.now().UTC())
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("service endpoint %q not found", serviceID)
	}
	return s.store.InsertAutomationAuditEvent(storage.AutomationAuditEvent{
		EventID:   newID("aud"),
		ServiceID: serviceID,
		Actor:     actor,
		EventType: "service_frozen",
		Summary:   fmt.Sprintf("service %s frozen: %s", serviceID, reason),
		CreatedAt: s.now().UTC(),
	})
}

func (s *SafetyController) UnfreezeService(serviceID, actor string) error {
	if s.store == nil {
		return errors.New("store required")
	}
	n, err := s.store.SetServiceFrozen(serviceID, false, "", "", s.now().UTC())
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("service endpoint %q not found", serviceID)
	}
	return s.store.InsertAutomationAuditEvent(storage.AutomationAuditEvent{
		EventID:   newID("aud"),
		ServiceID: serviceID,
		Actor:     actor,
		EventType: "service_unfrozen",
		Summary:   fmt.Sprintf("service %s unfrozen by %s", serviceID, actor),
		CreatedAt: s.now().UTC(),
	})
}

// CheckExecutionGuard enforces global pause, DNS pause, per-service freeze, conflict quarantine,
// concurrency caps, cooldown windows, oscillation bounds, retry budget, and evidence freshness.
func (s *SafetyController) CheckExecutionGuard(serviceID, incidentID string, latestObsAt time.Time) error {
	if s.store == nil {
		return errors.New("store required")
	}
	if s.IsGlobalPaused() {
		return fmt.Errorf("%w: global pause active", ErrGuardPaused)
	}
	if s.IsDNSPaused() {
		return fmt.Errorf("%w: dns automation pause active", ErrGuardPaused)
	}
	if s.IsEmergencyStopped() {
		return fmt.Errorf("%w: emergency stop engaged", ErrGuardPaused)
	}
	now := s.now().UTC()
	maxAge := time.Duration(s.cfg().MaxEvidenceAgeSeconds) * time.Second
	if maxAge <= 0 {
		maxAge = 5 * time.Minute
	}
	if latestObsAt.IsZero() || now.Sub(latestObsAt) > maxAge {
		return fmt.Errorf("%w: observation age=%s > max=%s", ErrGuardStale, now.Sub(latestObsAt), maxAge)
	}
	ep, err := s.store.GetServiceEndpoint(serviceID)
	if err != nil {
		return err
	}
	if ep.Frozen {
		return fmt.Errorf("%w: %s", ErrGuardFrozen, ep.FrozenReason)
	}
	if strings.TrimSpace(ep.NodeID) != "" && ep.InboundID > 0 {
		prot, perr := s.store.IsInboundProtected(ep.NodeID, ep.InboundID)
		if perr != nil {
			return fmt.Errorf("%w: inbound protection check failed: %v", ErrGuardFrozen, perr)
		}
		if prot {
			return fmt.Errorf("%w: inbound %s/%d is under manual operator protection", ErrGuardFrozen, ep.NodeID, ep.InboundID)
		}
	}
	blocking, err := s.store.ListBlockingAutomationOperations(serviceID)
	if err == nil && len(blocking) > 0 {
		return fmt.Errorf("%w: blocking operation %s (%s)", ErrGuardFrozen, blocking[0].OperationID, blocking[0].Status)
	}

	c := s.cfg()
	maxConc := c.MaxConcurrentOperations
	if maxConc <= 0 {
		maxConc = 1
	}
	active, err := s.store.CountActiveAutomationOperations()
	if err == nil && active >= maxConc {
		return fmt.Errorf("%w: %d/%d active", ErrGuardConcurrency, active, maxConc)
	}

	if c.CooldownSeconds > 0 {
		sinceCD := now.Add(-time.Duration(c.CooldownSeconds) * time.Second)
		cnt, err := s.store.CountRecentServiceActions(serviceID, sinceCD)
		if err == nil && cnt > 0 {
			return fmt.Errorf("%w: service %s acted within last %ds", ErrGuardCooldown, serviceID, c.CooldownSeconds)
		}
	}

	if c.OscillationWindowSeconds > 0 && c.MaxActionsPerWindow > 0 {
		sinceOsc := now.Add(-time.Duration(c.OscillationWindowSeconds) * time.Second)
		cnt, err := s.store.CountRecentServiceActions(serviceID, sinceOsc)
		if err == nil && cnt >= c.MaxActionsPerWindow {
			return fmt.Errorf("%w: %d actions within %ds window", ErrGuardOscillation, cnt, c.OscillationWindowSeconds)
		}
	}

	if c.MaxRetriesPerIncident > 0 && incidentID != "" {
		ops, err := s.store.ListAutomationOperations("", 100)
		if err == nil {
			incAttempts := 0
			for _, op := range ops {
				if op.IncidentID == incidentID && op.AttemptCount > 0 {
					incAttempts += op.AttemptCount
				}
			}
			if incAttempts >= c.MaxRetriesPerIncident {
				return fmt.Errorf("%w: %d attempts >= limit %d", ErrGuardRetryBudget, incAttempts, c.MaxRetriesPerIncident)
			}
		}
	}

	return nil
}

func (s *SafetyController) State() (SafetyState, error) {
	flags := s.flags()
	st := SafetyState{
		GlobalPaused:  flags.Automation,
		DNSPaused:     flags.DNS,
		N8NPaused:     flags.N8N,
		EmergencyStop: s.IsEmergencyStopped(),
	}
	if s.store == nil {
		return st, nil
	}
	st.ActiveOperations, _ = s.store.CountActiveAutomationOperations()
	if eps, err := s.store.ListServiceEndpoints(); err == nil {
		for _, ep := range eps {
			if ep.Frozen {
				st.FrozenServices = append(st.FrozenServices, ep.ServiceID)
			}
		}
	}
	if incs, err := s.store.ListServiceIncidents("open", 200); err == nil {
		st.OpenIncidents = len(incs)
	}
	if plans, err := s.store.ListRecoveryPlans("awaiting_approval", 200); err == nil {
		st.PendingPlans = len(plans)
	}
	st.RecentOps, _ = s.store.ListAutomationOperations("", 10)
	return st, nil
}

// QuarantineIncident marks an incident and its service quarantined after unresolved drift/failures.
func (s *SafetyController) QuarantineIncident(incidentID, serviceID, actor, reason string) error {
	now := s.now().UTC()
	if s.store == nil {
		return errors.New("store required")
	}
	if inc, err := s.store.GetServiceIncident(incidentID); err == nil {
		inc.Quarantined = true
		inc.QuarantineReason = reason
		inc.Status = "quarantined"
		_ = s.store.UpsertServiceIncident(inc)
	}
	_, _ = s.store.SetServiceFrozen(serviceID, true, actor, "quarantined: "+reason, now)
	return s.store.InsertAutomationAuditEvent(storage.AutomationAuditEvent{
		EventID:    newID("aud"),
		IncidentID: incidentID,
		ServiceID:  serviceID,
		Actor:      actor,
		EventType:  "incident_quarantined",
		Summary:    reason,
		CreatedAt:  now,
	})
}

var _ = dnsmanager.ActionFailoverDNS
