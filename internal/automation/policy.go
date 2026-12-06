package automation

import (
	"fmt"
	"strings"
	"time"

	"clivpn/internal/config"
	"clivpn/internal/dnsmanager"
	"clivpn/internal/storage"
)

const (
	ModeMonitor        = "monitor"
	ModeShadow         = "shadow"
	ModeApproval       = "approval"
	ModeControlledAuto = "controlled_auto"

	ActionDiagnosticOnly          = "diagnostic_only"
	ActionFailoverDNS             = dnsmanager.ActionFailoverDNS
	ActionRestoreDNS              = dnsmanager.ActionRestoreDNS
	ActionFailoverApprovedAltHost = dnsmanager.ActionFailoverAlternateHost
)

// BuildRecoveryPlan deterministically evaluates an incident and endpoint registry metadata
// to construct a complete RecoveryPlanRecord containing all 11 policy fields.
// AI output is NEVER consulted for authorization or eligibility decisions.
func BuildRecoveryPlan(
	cfg config.AutomationConfig,
	dnsCfg config.DNSManagerConfig,
	ep storage.ServiceEndpointRecord,
	inc storage.ServiceIncidentRecord,
	now time.Time,
) storage.RecoveryPlanRecord {
	return BuildRecoveryPlanWithProtection(cfg, dnsCfg, ep, inc, now, false, "")
}

// BuildRecoveryPlanWithProtection evaluates policy with the endpoint's current manual
// inbound protection status so protected inbounds are never proposed for mutation.
func BuildRecoveryPlanWithProtection(
	cfg config.AutomationConfig,
	dnsCfg config.DNSManagerConfig,
	ep storage.ServiceEndpointRecord,
	inc storage.ServiceIncidentRecord,
	now time.Time,
	inboundProtected bool,
	protectionReason string,
) storage.RecoveryPlanRecord {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	mode := normalizeMode(cfg.Mode)
	ttl := time.Duration(cfg.PlanTTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}

	plan := storage.RecoveryPlanRecord{
		PlanID:          fmt.Sprintf("plan-%s-%s", ep.ServiceID, newID("p")[2:]),
		IncidentID:      inc.IncidentID,
		ServiceID:       ep.ServiceID,
		RootCause:       inc.Category,
		EvidenceRefs:    append([]string(nil), inc.EvidenceRefs...),
		AuthorizedScope: fmt.Sprintf("zone:%s/record:%s", ep.DNSZone, ep.RecordName),
		ProposedAction:  ActionDiagnosticOnly,
		ExpectedResult:  "diagnostic observation only; no infrastructure mutation",
		RiskLevel:       "blocked",
		VerificationReqs: []string{
			"independent_dns_readback",
			"authoritative_dns_match",
			"post_switch_tls_service_health",
		},
		RollbackReqs: []string{
			"encrypted_before_snapshot",
			"per_record_lock",
			"verified_restore_readback",
		},
		AutomationMode: mode,
		PolicyEligible: false,
		Status:         "proposed",
		CreatedAt:      now,
		ExpiresAt:      now.Add(ttl),
	}

	deny := func(reason string) storage.RecoveryPlanRecord {
		plan.PolicyEligible = false
		plan.ProposedAction = ActionDiagnosticOnly
		plan.RiskLevel = "blocked"
		plan.RejectionReason = reason
		plan.Status = "proposed"
		return plan
	}

	if inc.ICMPOnly {
		return deny("ICMP unreachability alone never authorizes DNS mutation")
	}
	if !isActionableCategory(inc.Category) {
		return deny(fmt.Sprintf("category %q requires diagnostic investigation rather than automated DNS mutation", inc.Category))
	}
	if !ep.OwnershipVerified || !ep.Authorized {
		return deny("service endpoint lacks verified ownership and explicit automation authorization")
	}
	// Operator-approved resources only: the lists narrow recovery and never widen it.
	if len(cfg.AuthorizedServers) > 0 && !inList(cfg.AuthorizedServers, ep.NodeID) {
		return deny(fmt.Sprintf("server %q is not in the operator's authorized servers", ep.NodeID))
	}
	if len(cfg.AuthorizedServices) > 0 && !inList(cfg.AuthorizedServices, ep.ServiceID) {
		return deny(fmt.Sprintf("service %q is not in the operator's authorized services", ep.ServiceID))
	}
	if !zoneInList(ep.DNSZone, dnsCfg.AllowedZones) {
		return deny(fmt.Sprintf("DNS zone %q is not in dns_manager.allowed_zones", ep.DNSZone))
	}
	if !ep.CertCompatible || (!ep.CertValidUntil.IsZero() && !now.Before(ep.CertValidUntil)) {
		return deny("endpoint TLS certificate compatibility or validity check failed")
	}
	if ep.Frozen {
		return deny(fmt.Sprintf("service is frozen (%s)", ep.FrozenReason))
	}
	if inboundProtected {
		msg := fmt.Sprintf("inbound %s/%d is under manual operator protection", ep.NodeID, ep.InboundID)
		if reason := strings.TrimSpace(protectionReason); reason != "" {
			msg += " (" + reason + ")"
		}
		return deny(msg)
	}
	if inc.Quarantined {
		return deny(fmt.Sprintf("incident is quarantined (%s)", inc.QuarantineReason))
	}

	// Prefer retaining the existing public hostname whenever an approved backup destination exists.
	targetDest := ""
	for _, b := range ep.ApprovedBackups {
		cand := strings.TrimSpace(b)
		if cand != "" && cand != strings.TrimSpace(ep.CurrentDestination) {
			targetDest = cand
			break
		}
	}

	if targetDest != "" {
		action := ActionFailoverDNS
		if !isActionAllowlisted(cfg.AllowlistedActions, action) {
			return deny(fmt.Sprintf("action %q is not in automation.allowlisted_actions", action))
		}
		plan.PolicyEligible = true
		plan.ProposedAction = action
		plan.TargetHostname = ep.RecordName
		plan.TargetDestination = targetDest
		plan.ExpectedResult = fmt.Sprintf("failover %s destination from %s to approved backup %s while preserving hostname and certificate SNI",
			ep.RecordName, ep.CurrentDestination, targetDest)
		plan.RiskLevel = "low"
	} else if cfg.AllowSubdomainProvisioning && len(ep.ApprovedAlternates) > 0 && isActionAllowlisted(cfg.AllowlistedActions, ActionFailoverApprovedAltHost) {
		limit := cfg.MaxApprovedAlternates
		if limit <= 0 {
			limit = 2
		}
		if len(ep.ApprovedAlternates) > limit {
			return deny("approved_alternates exceeds max_approved_alternates limit; refusing hostname proliferation")
		}
		altHost := strings.TrimSpace(ep.ApprovedAlternates[0])
		if altHost == "" {
			return deny("no usable approved backup destination or alternate hostname")
		}
		plan.PolicyEligible = true
		plan.ProposedAction = ActionFailoverApprovedAltHost
		plan.TargetHostname = altHost
		plan.TargetDestination = altHost
		plan.ExpectedResult = fmt.Sprintf("switch to pre-approved alternate hostname %s", altHost)
		plan.RiskLevel = "medium"
	} else {
		return deny("no distinct approved backup destination available")
	}

	switch mode {
	case ModeMonitor, ModeShadow:
		plan.Status = "proposed"
	case ModeApproval:
		plan.Status = "awaiting_approval"
	case ModeControlledAuto:
		if _, err := config.ValidateControlledAutoAuthorizer(cfg.ControlledAutoAuthorizedBy); err == nil && plan.RiskLevel == "low" {
			plan.Status = "approved"
			plan.ApprovedBy = "policy:controlled_auto:" + strings.TrimSpace(cfg.ControlledAutoAuthorizedBy)
			plan.ApprovedAt = now
		} else {
			plan.Status = "awaiting_approval"
			plan.RejectionReason = "controlled_auto requires explicit controlled_auto_authorized_by and low-risk allowlisted action"
		}
	default:
		plan.Status = "proposed"
	}

	return plan
}

func isActionableCategory(cat string) bool {
	switch cat {
	case CatEndpointUnavailable, CatAppHealthFailure, CatNodeOffline, CatDNSResolutionFailure, CatDNSRecordInconsistency:
		return true
	default:
		return false
	}
}

func normalizeMode(m string) string {
	switch strings.ToLower(strings.TrimSpace(m)) {
	case ModeMonitor, ModeShadow, ModeApproval, ModeControlledAuto:
		return strings.ToLower(strings.TrimSpace(m))
	default:
		return ModeShadow
	}
}

func zoneInList(zone string, allowed []string) bool {
	z := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(zone)), ".")
	if z == "" {
		return false
	}
	for _, a := range allowed {
		if strings.TrimSuffix(strings.ToLower(strings.TrimSpace(a)), ".") == z {
			return true
		}
	}
	return false
}

func isActionAllowlisted(list []string, action string) bool {
	if len(list) == 0 {
		// Default safe allowlist when operator leaves slice empty.
		return action == ActionFailoverDNS || action == ActionRestoreDNS || action == ActionDiagnosticOnly
	}
	return inList(list, action)
}

func inList(list []string, value string) bool {
	v := strings.TrimSpace(value)
	for _, item := range list {
		if strings.TrimSpace(item) == v {
			return true
		}
	}
	return false
}
