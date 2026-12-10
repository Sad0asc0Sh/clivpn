package automation

import (
	"strings"
	"testing"
	"time"

	"clivpn/internal/config"
	"clivpn/internal/storage"
)

func gateInput(now time.Time) MutationGateInput {
	return MutationGateInput{
		Plan: storage.RecoveryPlanRecord{
			PlanID: "plan-1", IncidentID: "inc-1", ServiceID: "svc-1",
			ProposedAction: ActionFailoverDNS, Status: "approved", PolicyEligible: true,
			ExpiresAt: now.Add(10 * time.Minute),
		},
		Incident: storage.ServiceIncidentRecord{
			IncidentID: "inc-1", ServiceID: "svc-1", Status: "open",
			LastObservedAt: now.Add(-time.Minute), EvidenceExpiresAt: now.Add(4 * time.Minute),
		},
		Endpoint: storage.ServiceEndpointRecord{
			ServiceID: "svc-1", DNSZone: "example.com", RecordName: "edge.example.com",
			OwnershipVerified: true, Authorized: true,
		},
		Automation: config.AutomationConfig{
			AllowlistedActions:    []string{ActionFailoverDNS, ActionRestoreDNS},
			MaxEvidenceAgeSeconds: 300,
		},
		DNS:                          config.DNSManagerConfig{AllowedZones: []string{"example.com"}},
		Now:                          now,
		HasIndependentHealthVerifier: true,
	}
}

func TestPhase11_5_ProductionMutationGate(t *testing.T) {
	now := relNow()
	if b := ValidateProductionMutation(gateInput(now)); len(b) != 0 {
		t.Fatalf("expected gate to pass, got %v", b)
	}

	// Unknown/stale evidence blocks.
	in := gateInput(now)
	in.Incident.EvidenceExpiresAt = now.Add(-time.Minute)
	if b := ValidateProductionMutation(in); !containsString(b, "incident_evidence_stale") {
		t.Fatalf("stale evidence must block: %v", b)
	}
	in = gateInput(now)
	in.Incident.EvidenceExpiresAt = time.Time{}
	in.Incident.LastObservedAt = time.Time{}
	if b := ValidateProductionMutation(in); !containsString(b, "incident_evidence_freshness_unknown") {
		t.Fatalf("unknown freshness must block: %v", b)
	}

	// Ownership, authorization, allowlist, verifier, action type.
	in = gateInput(now)
	in.Endpoint.OwnershipVerified = false
	if b := ValidateProductionMutation(in); !containsString(b, "resource_ownership_unverified") {
		t.Fatalf("unowned resource must block: %v", b)
	}
	in = gateInput(now)
	in.Endpoint.Authorized = false
	if b := ValidateProductionMutation(in); !containsString(b, "resource_not_authorized_by_operator") {
		t.Fatalf("unauthorized resource must block: %v", b)
	}
	in = gateInput(now)
	in.Automation.AllowlistedActions = []string{ActionRestoreDNS}
	if b := ValidateProductionMutation(in); !containsString(b, "action_not_allowlisted: "+ActionFailoverDNS) {
		t.Fatalf("non-allowlisted action must block: %v", b)
	}
	in = gateInput(now)
	in.HasIndependentHealthVerifier = false
	if b := ValidateProductionMutation(in); !containsString(b, "independent_health_verifier_missing") {
		t.Fatalf("missing verifier must block: %v", b)
	}
	in = gateInput(now)
	in.Plan.ProposedAction = "run_shell_command"
	if b := ValidateProductionMutation(in); len(b) != 1 || !strings.Contains(b[0], "action_type_not_predefined") {
		t.Fatalf("arbitrary action must block: %v", b)
	}
	// A non-mutating diagnostic action never needs a verifier but still needs a known type.
	in = gateInput(now)
	in.Plan.ProposedAction = ActionDiagnosticOnly
	in.HasIndependentHealthVerifier = false
	in.Endpoint.OwnershipVerified = false
	if b := ValidateProductionMutation(in); len(b) != 0 {
		t.Fatalf("diagnostic-only action must not require mutation gates: %v", b)
	}
}

func TestPhase11_5_ArbitraryAIActionsCannotPassGate(t *testing.T) {
	now := relNow()
	in := gateInput(now)
	for _, action := range []string{"shell: rm -rf /", "systemctl restart clivpn", "curl http://evil", "apply_ai_patch"} {
		in.Plan.ProposedAction = action
		b := ValidateProductionMutation(in)
		if len(b) == 0 {
			t.Fatalf("action %q must be blocked", action)
		}
	}
}

func containsString(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}
