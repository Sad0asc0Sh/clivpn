package automation

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"clivpn/internal/config"
	"clivpn/internal/storage"
)

// ErrProductionMutationBlocked is returned when any ownership, authorization,
// allowlist, evidence, or verification precondition is not satisfied. The
// wrapped reasons are safe to display to the operator.
var ErrProductionMutationBlocked = errors.New("production mutation blocked")

// MutationGateInput is everything the closed loop must independently confirm
// before touching shared production configuration.
type MutationGateInput struct {
	Plan                         storage.RecoveryPlanRecord
	Incident                     storage.ServiceIncidentRecord
	Endpoint                     storage.ServiceEndpointRecord
	Automation                   config.AutomationConfig
	DNS                          config.DNSManagerConfig
	Now                          time.Time
	HasIndependentHealthVerifier bool
	EmergencyStop                bool
	GlobalPaused                 bool
	DNSPaused                    bool
	// PriorDecisions is the bounded decision history for this resource. A
	// rejected or proven-ineffective action is not repeated without new evidence.
	PriorDecisions []storage.DecisionMemoryRecord
}

// predefinedMutationActions are the only action types the closed loop may ever
// execute. Anything else is blocked, regardless of who proposed it.
var predefinedMutationActions = map[string]bool{
	ActionFailoverDNS:             true,
	ActionRestoreDNS:              true,
	ActionFailoverApprovedAltHost: true,
	ActionDiagnosticOnly:          true,
}

func isPredefinedMutationAction(action string) bool {
	return predefinedMutationActions[strings.TrimSpace(action)]
}

func isMutatingDNSAction(action string) bool {
	switch strings.TrimSpace(action) {
	case ActionFailoverDNS, ActionRestoreDNS, ActionFailoverApprovedAltHost:
		return true
	default:
		return false
	}
}

// ValidateProductionMutation evaluates the closed-loop preconditions and
// returns every blocker. Unknown, stale, conflicting, or insufficient evidence
// blocks a production mutation; it is never treated as healthy.
func ValidateProductionMutation(in MutationGateInput) []string {
	var blockers []string
	now := in.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	action := strings.TrimSpace(in.Plan.ProposedAction)
	if action == "" {
		return []string{"action_type_unknown"}
	}
	if !isPredefinedMutationAction(action) {
		return []string{"action_type_not_predefined: " + action}
	}
	if action == ActionDiagnosticOnly {
		return nil
	}
	if in.EmergencyStop {
		blockers = append(blockers, "emergency_stop_engaged")
	}
	if in.GlobalPaused {
		blockers = append(blockers, "automation_paused_by_operator")
	}
	if isMutatingDNSAction(action) && in.DNSPaused {
		blockers = append(blockers, "dns_automation_paused_by_operator")
	}
	// Allowlist: an action outside the operator's explicit list is never run.
	if len(in.Automation.AllowlistedActions) > 0 {
		allowed := false
		for _, a := range in.Automation.AllowlistedActions {
			if strings.TrimSpace(a) == action {
				allowed = true
				break
			}
		}
		if !allowed {
			blockers = append(blockers, "action_not_allowlisted: "+action)
		}
	}
	// Explicit resource ownership and operator authorization of the endpoint.
	if !in.Endpoint.OwnershipVerified {
		blockers = append(blockers, "resource_ownership_unverified")
	}
	if !in.Endpoint.Authorized {
		blockers = append(blockers, "resource_not_authorized_by_operator")
	}
	if strings.TrimSpace(in.Endpoint.ServiceID) == "" {
		blockers = append(blockers, "resource_identity_unknown")
	}
	// Plan preconditions: approved, unexpired, eligible, not quarantined.
	if in.Plan.Status != "approved" && in.Plan.Status != "authorized" {
		blockers = append(blockers, fmt.Sprintf("plan_status_not_authorized: %q", in.Plan.Status))
	}
	if !in.Plan.ExpiresAt.IsZero() && now.After(in.Plan.ExpiresAt) {
		blockers = append(blockers, "plan_expired")
	}
	if !in.Plan.PolicyEligible {
		blockers = append(blockers, "plan_not_policy_eligible")
	}
	if in.Incident.Quarantined {
		blockers = append(blockers, "incident_quarantined")
	}
	// Evidence freshness: expired or unknown freshness blocks.
	if !in.Incident.EvidenceExpiresAt.IsZero() {
		if now.After(in.Incident.EvidenceExpiresAt) {
			blockers = append(blockers, "incident_evidence_stale")
		}
	} else if in.Incident.LastObservedAt.IsZero() {
		blockers = append(blockers, "incident_evidence_freshness_unknown")
	}
	maxAge := time.Duration(in.Automation.MaxEvidenceAgeSeconds) * time.Second
	if maxAge > 0 && !in.Incident.LastObservedAt.IsZero() && now.Sub(in.Incident.LastObservedAt) > maxAge {
		blockers = append(blockers, "incident_evidence_exceeds_max_age")
	}
	// Independent verification must exist before any production claim.
	if isMutatingDNSAction(action) && !in.HasIndependentHealthVerifier {
		blockers = append(blockers, "independent_health_verifier_missing")
	}
	// Do not repeat a rejected or proven-ineffective action without new evidence.
	if d, ok := SuppressingDecision(in.PriorDecisions, action, in.Incident.FirstDetectedAt); ok {
		blockers = append(blockers, fmt.Sprintf("repeated_action_without_new_evidence: %s (%s)", d.DecisionID, d.ImprovementState))
	}
	// DNS-specific ownership scope.
	if isMutatingDNSAction(action) {
		if strings.TrimSpace(in.Endpoint.DNSZone) == "" || strings.TrimSpace(in.Endpoint.RecordName) == "" {
			blockers = append(blockers, "dns_resource_scope_incomplete")
		}
		if len(in.DNS.AllowedZones) > 0 {
			zoneAllowed := false
			for _, z := range in.DNS.AllowedZones {
				if strings.EqualFold(strings.TrimSpace(z), strings.TrimSpace(in.Endpoint.DNSZone)) {
					zoneAllowed = true
					break
				}
			}
			if !zoneAllowed {
				blockers = append(blockers, "dns_zone_not_allowlisted: "+in.Endpoint.DNSZone)
			}
		}
	}
	return dedupeStrings(blockers)
}

// validateProductionMutation is the orchestrator binding of the pure gate.
func (o *Orchestrator) validateProductionMutation(plan storage.RecoveryPlanRecord, inc storage.ServiceIncidentRecord, ep storage.ServiceEndpointRecord, now time.Time) error {
	o.mu.Lock()
	autoCfg := config.AutomationConfig{}
	dnsCfg := config.DNSManagerConfig{}
	if o.cfg != nil {
		autoCfg = o.cfg.Automation
		dnsCfg = o.cfg.DNSManager
	}
	o.mu.Unlock()
	autoCfg.Mode = o.CurrentMode()
	gate, err := o.Status()
	if err != nil {
		return fmt.Errorf("%w: safety state unreadable: %v", ErrProductionMutationBlocked, err)
	}
	hasVerifier := o.dns != nil && o.dns.HasIndependentHealthVerifier()
	var prior []storage.DecisionMemoryRecord
	if o.store != nil {
		decisions, derr := o.store.ListDecisionMemory(storage.DecisionMemoryFilter{ResourceKey: ep.ServiceID, Limit: 50})
		if derr != nil {
			return fmt.Errorf("%w: decision_memory_unreadable: %v", ErrProductionMutationBlocked, derr)
		}
		prior = decisions
	}
	blockers := ValidateProductionMutation(MutationGateInput{
		Plan: plan, Incident: inc, Endpoint: ep, Automation: autoCfg, DNS: dnsCfg,
		Now: now, HasIndependentHealthVerifier: hasVerifier,
		EmergencyStop:  gate.EmergencyStop || o.safety.IsEmergencyStopped(),
		GlobalPaused:   gate.GlobalPaused,
		DNSPaused:      gate.DNSPaused,
		PriorDecisions: prior,
	})
	if len(blockers) == 0 {
		return nil
	}
	o.audit(storage.AutomationAuditEvent{
		IncidentID: plan.IncidentID,
		ServiceID:  plan.ServiceID,
		Actor:      "closed-loop-gate",
		EventType:  "production_mutation_blocked",
		Summary:    strings.Join(blockers, "; "),
	})
	return fmt.Errorf("%w: %s", ErrProductionMutationBlocked, strings.Join(blockers, "; "))
}
