package remediate

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"clivpn/internal/capability"
	"clivpn/internal/storage"
)

// DNSResourceRef models one DNS record linked to an inbound.
// ContainsConnectionPort is always false for A, AAAA, CNAME, and TXT records:
// listener ports and advertised ports must never be inferred from host DNS records.
type DNSResourceRef struct {
	InventoryKey           string `json:"inventory_key,omitempty"`
	Zone                   string `json:"zone"`
	FQDN                   string `json:"fqdn"`
	RecordType             string `json:"record_type"`
	Content                string `json:"content,omitempty"`
	Proxied                bool   `json:"proxied"`
	ContainsConnectionPort bool   `json:"contains_connection_port"`
	RequiresDNSChange      bool   `json:"requires_dns_change"`
}

// PortResourcePlan explicitly separates listener port, public advertised port,
// TLS/SNI compatibility metadata, and DNS host records for one proposed mutation.
type PortResourcePlan struct {
	CurrentListenerPort    int              `json:"current_listener_port"`
	TargetListenerPort     int              `json:"target_listener_port"`
	CurrentAdvertisedPort  int              `json:"current_advertised_port,omitempty"`
	TargetAdvertisedPort   int              `json:"target_advertised_port,omitempty"`
	ListenAddr             string           `json:"listen_addr,omitempty"`
	Protocol               string           `json:"protocol,omitempty"`
	Transport              string           `json:"transport,omitempty"`
	Security               string           `json:"security,omitempty"`
	CertSNI                string           `json:"cert_sni,omitempty"`
	DNSRecords             []DNSResourceRef `json:"dns_records,omitempty"`
	PortChanged            bool             `json:"port_changed"`
	ClientConfigAffected   bool             `json:"client_config_affected"`
	SubscriptionSyncNeeded bool             `json:"subscription_sync_needed"`
	PreserveHealthyService bool             `json:"preserve_healthy_service"`
	CompatibilityWarnings  []string         `json:"compatibility_warnings,omitempty"`
}

// EndpointImpact summarizes a managed service endpoint linked to the target inbound.
type EndpointImpact struct {
	ServiceID            string `json:"service_id"`
	FQDN                 string `json:"fqdn"`
	Zone                 string `json:"zone"`
	HealthStatus         string `json:"health_status"`
	Frozen               bool   `json:"frozen"`
	OwnershipVerified    bool   `json:"ownership_verified"`
	Authorized           bool   `json:"authorized"`
	SubscriptionAffected bool   `json:"subscription_affected"`
}

// ListenerConflict identifies another inbound or host listener bound to the target port.
type ListenerConflict struct {
	Source    string `json:"source"`
	NodeID    string `json:"node_id"`
	InboundID int    `json:"inbound_id,omitempty"`
	Port      int    `json:"port"`
	Protocol  string `json:"protocol,omitempty"`
	Remark    string `json:"remark,omitempty"`
}

// UserDisruptionImpact quantifies active user impact and whether explicit operator approval is required.
type UserDisruptionImpact struct {
	TotalClients             int      `json:"total_clients"`
	ActiveClients            int      `json:"active_clients"`
	HealthyServiceAffected   bool     `json:"healthy_service_affected"`
	WillDisruptActiveUsers   bool     `json:"will_disrupt_active_users"`
	RequiresExplicitApproval bool     `json:"requires_explicit_approval"`
	Reasons                  []string `json:"reasons,omitempty"`
}

// PreflightCheck captures one deterministic pre-mutation validation check.
type PreflightCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"` // pass | warn | fail | unverified
	Code   string `json:"code,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// DependencyImpactReport captures the full infrastructure dependency and safety footprint
// before a mutation is authorized or executed.
type DependencyImpactReport struct {
	NodeID             string               `json:"node_id"`
	InboundID          int                  `json:"inbound_id"`
	PanelID            string               `json:"panel_id,omitempty"`
	Tag                string               `json:"tag,omitempty"`
	Remark             string               `json:"remark,omitempty"`
	CurrentRevision    string               `json:"current_revision,omitempty"`
	TwinFound          bool                 `json:"twin_found"`
	TwinStale          bool                 `json:"twin_stale"`
	MetadataIncomplete bool                 `json:"metadata_incomplete"`
	Protected          bool                 `json:"protected"`
	Frozen             bool                 `json:"frozen"`
	EmergencyStop      bool                 `json:"emergency_stop"`
	MutationsPaused    bool                 `json:"mutations_paused"`
	ServiceEndpoints   []EndpointImpact     `json:"service_endpoints,omitempty"`
	AffectedDNSRecords []DNSResourceRef     `json:"affected_dns_records,omitempty"`
	ListenerConflicts  []ListenerConflict   `json:"listener_conflicts,omitempty"`
	CapabilityStatus   string               `json:"capability_status,omitempty"`
	CapabilityReasons  []string             `json:"capability_reasons,omitempty"`
	LabStatus          string               `json:"lab_status,omitempty"`
	LabRunID           string               `json:"lab_run_id,omitempty"`
	Disruption         UserDisruptionImpact `json:"disruption"`
}

// PreflightReport is the complete outcome of Phase 5 pre-mutation validation.
type PreflightReport struct {
	Allowed         bool                   `json:"allowed"`
	RejectionCode   string                 `json:"rejection_code,omitempty"`
	RejectionReason string                 `json:"rejection_reason,omitempty"`
	LifecycleStage  string                 `json:"lifecycle_stage"`
	Checks          []PreflightCheck       `json:"checks"`
	Impact          DependencyImpactReport `json:"impact"`
	PortPlan        PortResourcePlan       `json:"port_plan"`
	EvaluatedAt     time.Time              `json:"evaluated_at"`
}

// PreflightOptions parameterizes one preflight validation check.
type PreflightOptions struct {
	Actor                   string
	AuthorizationRef        string
	LabRunID                string
	ExpectedRevision        string
	ClientVersion           string
	ExplicitApproval        bool
	RequireExplicitApproval bool
	Autonomous              bool
	RequireCapabilityProof  bool
	RequireLabValidation    bool
}

// PortConflictChecker validates host listener availability and firewall compatibility
// against external OS / firewall policy when configured.
type PortConflictChecker interface {
	CheckPortAvailable(ctx context.Context, nodeID string, inboundID, listenerPort int, protocol, listenAddr string) (available bool, detail string, err error)
}

var (
	cloudflareHTTPPorts = map[int]bool{
		80: true, 8080: true, 8880: true, 2052: true, 2082: true, 2086: true, 2095: true,
	}
	cloudflareHTTPSPorts = map[int]bool{
		443: true, 2053: true, 2083: true, 2087: true, 2096: true, 8443: true,
	}
)

// Preflight performs dependency-aware pre-mutation validation without modifying any remote state.
func (e *Engine) Preflight(ctx context.Context, p Plan, opts PreflightOptions) (PreflightReport, error) {
	now := e.clock()
	rep := PreflightReport{
		Allowed:        true,
		LifecycleStage: StageValidated,
		EvaluatedAt:    now,
		Impact: DependencyImpactReport{
			NodeID:    strings.TrimSpace(p.NodeID),
			InboundID: p.InboundID,
		},
	}

	fail := func(code, detail string) (PreflightReport, error) {
		rep.Allowed = false
		rep.RejectionCode = code
		rep.RejectionReason = detail
		rep.LifecycleStage = StageRejected
		return rep, snapshotErr(code, "%s", detail)
	}
	addCheck := func(name, status, code, detail string) {
		rep.Checks = append(rep.Checks, PreflightCheck{Name: name, Status: status, Code: code, Detail: detail})
	}

	actor := strings.TrimSpace(opts.Actor)
	autonomous := opts.Autonomous || p.Autonomous || isAutonomousActor(actor)
	authRef := firstNonEmpty(opts.AuthorizationRef, p.AuthorizationRef)
	labRunID := firstNonEmpty(opts.LabRunID, p.LabRunID)

	// 1. Validate plan and mutation structure.
	if strings.TrimSpace(p.NodeID) == "" || p.InboundID <= 0 {
		addCheck("node_inbound_scope", "fail", CodeIdentityMismatch, "node_id and positive inbound_id are required")
		return fail(CodeIdentityMismatch, "node_id and positive inbound_id are required")
	}
	m, err := MutationFromPlan(p)
	if err != nil {
		code := CodeInvalidValue
		var se *SnapshotError
		if asSnapshotError(err, &se) {
			code = se.Code
		}
		addCheck("mutation_validation", "fail", code, err.Error())
		return rep, err
	}
	addCheck("node_inbound_scope", "pass", "", fmt.Sprintf("%s/%d action=%s", p.NodeID, p.InboundID, p.Action))

	// 2. Check kill-switch, emergency stop, inbound protection locks, and frozen services.
	emergStopped, emergBy := e.emergencyStopActive()
	ps, pauseErr := e.PauseState(ctx)
	if pauseErr != nil {
		addCheck("emergency_stop_and_pause", "fail", CodePauseUnreadable, pauseErr.Error())
		return fail(CodePauseUnreadable, pauseErr.Error())
	}
	rep.Impact.MutationsPaused = ps.Paused
	rep.Impact.EmergencyStop = emergStopped
	if err := e.assertNotPaused(ctx); err != nil {
		var se *SnapshotError
		if asSnapshotError(err, &se) {
			addCheck("emergency_stop_and_pause", "fail", se.Code, se.Detail)
			return rep, err
		}
		reason := "mutations are paused"
		if emergStopped {
			reason = "emergency stop is active"
			if emergBy != "" {
				reason += " by " + emergBy
			}
		}
		addCheck("emergency_stop_and_pause", "fail", CodePaused, reason)
		return fail(CodePaused, reason)
	}
	addCheck("emergency_stop_and_pause", "pass", "", "not paused and emergency stop disengaged")

	if protErr := e.assertInboundNotProtected(p.NodeID, p.InboundID); protErr != nil {
		rep.Impact.Protected = true
		addCheck("protection_and_freeze_locks", "fail", CodeInboundProtected, protErr.Error())
		return rep, protErr
	}
	endpoints := e.collectLinkedEndpoints(p.NodeID, p.InboundID)
	for _, ep := range endpoints {
		if ep.Frozen {
			rep.Impact.Frozen = true
			msg := fmt.Sprintf("linked service endpoint %s (%s) is frozen", ep.ServiceID, ep.RecordName)
			addCheck("protection_and_freeze_locks", "fail", CodeInboundProtected, msg)
			return fail(CodeInboundProtected, msg)
		}
	}
	addCheck("protection_and_freeze_locks", "pass", "", "inbound unprotected and linked services unfrozen")

	// 3. Load twin, live snapshot (when MCP present), and revision checks.
	twin, hasTwin, _ := e.store.GetInboundDigitalTwin(p.NodeID, p.InboundID)
	rep.Impact.TwinFound = hasTwin
	if hasTwin {
		rep.Impact.PanelID = twin.PanelID
		rep.Impact.Tag = twin.Tag
		rep.Impact.Remark = firstNonEmpty(twin.DisplayName, twin.OriginalRemark)
		rep.Impact.TwinStale = twin.Stale
		rep.Impact.MetadataIncomplete = twin.MetadataIncomplete
		rep.Impact.CurrentRevision = twin.ConfigRevision
		rep.Impact.Disruption.TotalClients = twin.ClientCount
		rep.Impact.Disruption.ActiveClients = twin.ActiveClientCount
	}

	var snap *Snapshot
	if e.mcp != nil {
		s, serr := FetchSnapshot(ctx, e.mcp, e.snapshotConfig(p.NodeID, p.InboundID))
		if serr != nil {
			code := CodeSnapshotUnavailable
			var se *SnapshotError
			if asSnapshotError(serr, &se) {
				code = se.Code
			}
			addCheck("configuration_revision", "fail", code, serr.Error())
			return rep, serr
		}
		snap = s
		rep.Impact.CurrentRevision = s.Revision
		if len(s.Clients) > rep.Impact.Disruption.TotalClients {
			rep.Impact.Disruption.TotalClients = len(s.Clients)
		}
		if rep.Impact.Disruption.ActiveClients == 0 && len(s.Clients) > 0 && s.Enable {
			rep.Impact.Disruption.ActiveClients = len(s.Clients)
		}
		if _, err := m.Apply(s); err != nil {
			code := CodeInvalidValue
			var se *SnapshotError
			if asSnapshotError(err, &se) {
				code = se.Code
			}
			addCheck("mutation_validation", "fail", code, err.Error())
			return rep, err
		}
	}

	expRev := firstNonEmpty(opts.ExpectedRevision, p.ExpectedRevision)
	if expRev != "" && rep.Impact.CurrentRevision != "" && expRev != rep.Impact.CurrentRevision {
		msg := fmt.Sprintf("expected configuration revision %s does not match current revision %s", expRev, rep.Impact.CurrentRevision)
		addCheck("configuration_revision", "fail", CodeDriftDetected, msg)
		return fail(CodeDriftDetected, msg)
	}
	if snap != nil {
		addCheck("configuration_revision", "pass", "", fmt.Sprintf("live snapshot verified (rev=%s)", rep.Impact.CurrentRevision))
	} else {
		addCheck("configuration_revision", "warn", CodeMCPUnavailable, "read-only preflight evaluated from local digital twin; live MCP snapshot verified at prepare")
	}

	// 4. Build PortResourcePlan & DependencyImpactReport (listener port vs advertised port vs DNS).
	portPlan := e.buildPortResourcePlan(p, m, snap, twin, hasTwin)
	dnsRefs := e.collectAffectedDNS(p.NodeID, p.InboundID, endpoints, twin, hasTwin)
	portPlan.DNSRecords = dnsRefs
	portPlan.SubscriptionSyncNeeded = portPlan.ClientConfigAffected && (len(endpoints) > 0 || rep.Impact.Disruption.TotalClients > 0)
	rep.Impact.AffectedDNSRecords = dnsRefs

	epImpacts := make([]EndpointImpact, 0, len(endpoints))
	healthyAffected := false
	for _, ep := range endpoints {
		if strings.EqualFold(ep.HealthStatus, "healthy") {
			healthyAffected = true
		}
		epImpacts = append(epImpacts, EndpointImpact{
			ServiceID:            ep.ServiceID,
			FQDN:                 ep.RecordName,
			Zone:                 ep.DNSZone,
			HealthStatus:         ep.HealthStatus,
			Frozen:               ep.Frozen,
			OwnershipVerified:    ep.OwnershipVerified,
			Authorized:           ep.Authorized,
			SubscriptionAffected: portPlan.ClientConfigAffected,
		})
	}
	rep.Impact.ServiceEndpoints = epImpacts
	portPlan.PreserveHealthyService = !portPlan.PortChanged || (!healthyAffected && rep.Impact.Disruption.ActiveClients == 0)

	// 5. Listener port conflict check across live panel, digital twins, legacy inbounds, and external checker.
	if portPlan.PortChanged {
		conflicts := e.detectPortConflicts(ctx, p.NodeID, p.InboundID, portPlan.TargetListenerPort)
		if e.portChecker != nil {
			avail, reason, cerr := e.portChecker.CheckPortAvailable(ctx, p.NodeID, p.InboundID, portPlan.TargetListenerPort, portPlan.Protocol, portPlan.ListenAddr)
			if cerr != nil {
				addCheck("listener_port_conflict", "fail", CodePortConflict, cerr.Error())
				return fail(CodePortConflict, fmt.Sprintf("listener conflict check failed: %v", cerr))
			}
			if !avail {
				conflicts = append(conflicts, ListenerConflict{
					Source:   "host_listener",
					NodeID:   p.NodeID,
					Port:     portPlan.TargetListenerPort,
					Protocol: portPlan.Protocol,
					Remark:   reason,
				})
			}
		}
		rep.Impact.ListenerConflicts = conflicts
		if len(conflicts) > 0 {
			c := conflicts[0]
			msg := fmt.Sprintf("target listener port %d conflicts with %s (%s/%d %s)", portPlan.TargetListenerPort, c.Source, c.NodeID, c.InboundID, c.Remark)
			addCheck("listener_port_conflict", "fail", CodePortConflict, msg)
			return fail(CodePortConflict, msg)
		}
		addCheck("listener_port_conflict", "pass", "", fmt.Sprintf("listener port %d has no observed conflict", portPlan.TargetListenerPort))
	} else {
		addCheck("listener_port_conflict", "pass", "", "no listener port change requested")
	}

	// 6. Firewall, certificate SNI, and Cloudflare proxied DNS compatibility checks.
	if compatErr := checkProxyAndCertCompatibility(&portPlan, dnsRefs); compatErr != nil {
		addCheck("firewall_and_certificate_compat", "fail", CodeCompatibilityFailed, compatErr.Error())
		rep.PortPlan = portPlan
		return fail(CodeCompatibilityFailed, compatErr.Error())
	}
	fwDetail := "compatible with discovered DNS proxy and certificate metadata"
	if len(portPlan.CompatibilityWarnings) > 0 {
		fwDetail = strings.Join(portPlan.CompatibilityWarnings, "; ")
		addCheck("firewall_and_certificate_compat", "warn", "", fwDetail)
	} else {
		addCheck("firewall_and_certificate_compat", "pass", "", fwDetail)
	}

	// 7. Installed component version & protocol compatibility check.
	capStatus, capReasons, capFail := e.evaluateCapabilityCompatibility(now, portPlan.Protocol, portPlan.Transport, opts.ClientVersion, opts.RequireCapabilityProof || e.requireCapProof)
	rep.Impact.CapabilityStatus = capStatus
	rep.Impact.CapabilityReasons = capReasons
	if capFail != "" {
		addCheck("component_version_support", "fail", CodeCompatibilityFailed, capFail)
		rep.PortPlan = portPlan
		return fail(CodeCompatibilityFailed, capFail)
	}
	if capStatus == "unverified" {
		addCheck("component_version_support", "warn", "", "no local core/panel inventory populated; core protocol validated")
	} else {
		addCheck("component_version_support", "pass", "", fmt.Sprintf("capability state=%s", capStatus))
	}

	// 8. Lab validation check (if attached or required).
	if labRunID != "" {
		run, lerr := e.store.GetLabRun(labRunID)
		if lerr != nil || strings.TrimSpace(run.FailureCategory) != "" || strings.EqualFold(run.Status, "failed") || strings.EqualFold(run.Status, "rejected") {
			msg := fmt.Sprintf("lab run %q is invalid or failed validation", labRunID)
			rep.Impact.LabStatus = "failed"
			rep.Impact.LabRunID = labRunID
			addCheck("lab_validation", "fail", CodeLabValidationRequired, msg)
			rep.PortPlan = portPlan
			return fail(CodeLabValidationRequired, msg)
		}
		if portPlan.Protocol != "" {
			if profRev, perr := e.store.GetLabProfileRevision(run.ProfileID, run.ProfileRevision); perr == nil && profRev.Protocol != "" && !strings.EqualFold(portPlan.Protocol, profRev.Protocol) {
				msg := fmt.Sprintf("lab run %q validates %q, not inbound protocol %q", run.LabRunID, profRev.Protocol, portPlan.Protocol)
				rep.Impact.LabStatus = "mismatch"
				rep.Impact.LabRunID = run.LabRunID
				addCheck("lab_validation", "fail", CodeLabValidationRequired, msg)
				rep.PortPlan = portPlan
				return fail(CodeLabValidationRequired, msg)
			}
		}
		rep.Impact.LabRunID = run.LabRunID
		rep.Impact.LabStatus = "verified"
		rep.LifecycleStage = StageLabTested
		addCheck("lab_validation", "pass", "", "verified against lab_run="+run.LabRunID)
	} else if opts.RequireLabValidation {
		msg := "laboratory validation is required before this change can proceed"
		rep.Impact.LabStatus = "missing"
		addCheck("lab_validation", "fail", CodeLabValidationRequired, msg)
		rep.PortPlan = portPlan
		return fail(CodeLabValidationRequired, msg)
	} else {
		rep.Impact.LabStatus = "not_attached"
		addCheck("lab_validation", "warn", "", "no specific lab_run_id attached; static compatibility verified")
	}

	// 9. Active user disruption and explicit operator approval enforcement.
	rep.Impact.Disruption.HealthyServiceAffected = healthyAffected
	rep.Impact.Disruption.WillDisruptActiveUsers = portPlan.ClientConfigAffected && (rep.Impact.Disruption.ActiveClients > 0 || rep.Impact.Disruption.TotalClients > 0 || healthyAffected)
	if portPlan.PortChanged {
		rep.Impact.Disruption.Reasons = append(rep.Impact.Disruption.Reasons, fmt.Sprintf("listener port %d -> %d changes inbound connection target; client/subscription updates required", portPlan.CurrentListenerPort, portPlan.TargetListenerPort))
	}
	if rep.Impact.Disruption.TotalClients > 0 && portPlan.ClientConfigAffected {
		rep.Impact.Disruption.Reasons = append(rep.Impact.Disruption.Reasons, fmt.Sprintf("%d client configuration(s) affected (%d active)", rep.Impact.Disruption.TotalClients, rep.Impact.Disruption.ActiveClients))
	}
	if healthyAffected && !portPlan.PreserveHealthyService {
		rep.Impact.Disruption.Reasons = append(rep.Impact.Disruption.Reasons, "linked healthy service endpoint will be interrupted during port switch")
	}
	if len(dnsRefs) > 0 && portPlan.PortChanged {
		rep.Impact.Disruption.Reasons = append(rep.Impact.Disruption.Reasons, fmt.Sprintf("%d linked DNS host record(s) remain unchanged (DNS A/AAAA/CNAME records do not contain ports)", len(dnsRefs)))
	}
	rep.Impact.Disruption.RequiresExplicitApproval = rep.Impact.Disruption.WillDisruptActiveUsers || portPlan.PortChanged || !e.cfg.AutoApply

	explicitApproved := opts.ExplicitApproval || p.ExplicitApproval || authRef != ""
	if actor == "" {
		addCheck("operator_authorization", "fail", CodeAuthorizationInvalid, "operator actor identity is required")
		rep.PortPlan = portPlan
		return fail(CodeAuthorizationInvalid, "operator actor identity is required")
	}
	if autonomous && !e.cfg.AutoApply {
		msg := "autonomous remediation is disabled (auto_apply=false); explicit operator approval is required"
		addCheck("operator_authorization", "fail", CodeApprovalRequired, msg)
		rep.PortPlan = portPlan
		return fail(CodeApprovalRequired, msg)
	}
	if autonomous && rep.Impact.Disruption.RequiresExplicitApproval && !explicitApproved {
		msg := "requested change affects active users or ports; explicit operator approval is required"
		addCheck("operator_authorization", "fail", CodeApprovalRequired, msg)
		rep.PortPlan = portPlan
		return fail(CodeApprovalRequired, msg)
	}
	if (opts.RequireExplicitApproval || p.RequireExplicitApproval) && !explicitApproved {
		msg := "change is gated on explicit operator approval"
		addCheck("operator_authorization", "fail", CodeApprovalRequired, msg)
		rep.PortPlan = portPlan
		return fail(CodeApprovalRequired, msg)
	}
	if authRef != "" && !autonomous {
		rep.LifecycleStage = StageAuthorized
		addCheck("operator_authorization", "pass", "", fmt.Sprintf("authorized by %s (ref=%s)", actor, authRef))
	} else {
		addCheck("operator_authorization", "pass", "", fmt.Sprintf("operator=%s (explicit_approval=%v)", actor, explicitApproved))
	}

	rep.PortPlan = portPlan
	return rep, nil
}

func (e *Engine) buildPortResourcePlan(p Plan, m Mutation, snap *Snapshot, twin storage.InboundDigitalTwinRecord, hasTwin bool) PortResourcePlan {
	plan := PortResourcePlan{
		Protocol:    strings.ToLower(strings.TrimSpace(twin.Protocol)),
		Transport:   strings.ToLower(strings.TrimSpace(twin.Transport)),
		Security:    strings.ToLower(strings.TrimSpace(twin.Security)),
		CertSNI:     strings.TrimSpace(twin.CertSNI),
		ListenAddr:  strings.TrimSpace(twin.ListenAddr),
		PortChanged: false,
	}
	if snap != nil {
		plan.CurrentListenerPort = snap.Port
		if proto := strings.ToLower(strings.TrimSpace(snap.Protocol)); proto != "" {
			plan.Protocol = proto
		}
		if netName, _ := snap.StreamSettings["network"].(string); netName != "" {
			plan.Transport = strings.ToLower(strings.TrimSpace(netName))
		}
		if sec, _ := snap.StreamSettings["security"].(string); sec != "" {
			plan.Security = strings.ToLower(strings.TrimSpace(sec))
		}
		if listen, _ := snap.Raw["listen"].(string); listen != "" {
			plan.ListenAddr = strings.TrimSpace(listen)
		}
		if plan.CertSNI == "" {
			if tlsObj, ok := snap.StreamSettings["tlsSettings"].(map[string]any); ok {
				if sni, _ := tlsObj["serverName"].(string); sni != "" {
					plan.CertSNI = strings.TrimSpace(sni)
				}
			}
		}
	} else if hasTwin {
		plan.CurrentListenerPort = int(twin.ListenerPort)
	} else if e.store != nil {
		if inbs, err := e.store.Inbounds(); err == nil {
			for _, in := range inbs {
				if in.NodeID == p.NodeID && in.ID == p.InboundID {
					plan.CurrentListenerPort = int(in.Port)
					if plan.Protocol == "" {
						plan.Protocol = strings.ToLower(strings.TrimSpace(in.Protocol))
					}
					if plan.Transport == "" {
						plan.Transport = strings.ToLower(strings.TrimSpace(in.Transport))
					}
					if plan.Security == "" {
						plan.Security = strings.ToLower(strings.TrimSpace(in.Security))
					}
					break
				}
			}
		}
	}

	if hasTwin && twin.AdvertisedPort > 0 {
		plan.CurrentAdvertisedPort = int(twin.AdvertisedPort)
	}
	plan.TargetListenerPort = plan.CurrentListenerPort
	plan.TargetAdvertisedPort = plan.CurrentAdvertisedPort
	if m.Action == ActionRotatePort && m.Port != nil {
		plan.TargetListenerPort = *m.Port
		plan.PortChanged = plan.TargetListenerPort != plan.CurrentListenerPort
		plan.ClientConfigAffected = plan.PortChanged
		// Only adjust advertised port automatically when it matched the listener directly (no external NAT/CDN override).
		if plan.CurrentAdvertisedPort > 0 && plan.CurrentAdvertisedPort == plan.CurrentListenerPort {
			plan.TargetAdvertisedPort = *m.Port
		} else if plan.CurrentAdvertisedPort > 0 {
			plan.CompatibilityWarnings = append(plan.CompatibilityWarnings, fmt.Sprintf("public advertised port %d differs from listener port %d->%d; verify port-forwarding/origin rule", plan.CurrentAdvertisedPort, plan.CurrentListenerPort, plan.TargetListenerPort))
		}
	} else if m.Action == ActionRotateReality {
		plan.ClientConfigAffected = true
	}
	if plan.Security == "" {
		plan.Security = "none"
	}
	return plan
}

func (e *Engine) collectLinkedEndpoints(nodeID string, inboundID int) []storage.ServiceEndpointRecord {
	if e.store == nil {
		return nil
	}
	all, err := e.store.ListServiceEndpoints()
	if err != nil {
		return nil
	}
	var out []storage.ServiceEndpointRecord
	for _, ep := range all {
		if strings.TrimSpace(ep.NodeID) == strings.TrimSpace(nodeID) && ep.InboundID == inboundID {
			out = append(out, ep)
		}
	}
	return out
}

func (e *Engine) collectAffectedDNS(nodeID string, inboundID int, endpoints []storage.ServiceEndpointRecord, twin storage.InboundDigitalTwinRecord, hasTwin bool) []DNSResourceRef {
	if e.store == nil {
		return nil
	}
	byKey := map[string]DNSResourceRef{}
	add := func(ref DNSResourceRef) {
		ref.ContainsConnectionPort = false // DNS A/AAAA/CNAME records do not carry connection ports.
		ref.RequiresDNSChange = false
		k := strings.ToLower(strings.TrimSpace(ref.InventoryKey))
		if k == "" {
			k = strings.ToLower(strings.TrimSpace(ref.Zone + "|" + ref.FQDN + "|" + ref.RecordType))
		}
		if k != "" {
			byKey[k] = ref
		}
	}

	discovered, _ := e.store.ListDiscoveredDNSRecords(storage.DiscoveredDNSFilter{})
	discByKey := make(map[string]storage.DiscoveredDNSRecord, len(discovered))
	discByFQDN := make(map[string][]storage.DiscoveredDNSRecord)
	for _, d := range discovered {
		discByKey[d.InventoryKey] = d
		fqdn := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d.Name), "."))
		discByFQDN[fqdn] = append(discByFQDN[fqdn], d)
	}

	edges, _ := e.store.ListInfraDependencyEdges(storage.InfraEdgeFilter{NodeID: nodeID, InboundID: inboundID})
	for _, edge := range edges {
		if edge.DNSRecordKey != "" {
			if d, ok := discByKey[edge.DNSRecordKey]; ok {
				add(DNSResourceRef{
					InventoryKey: d.InventoryKey,
					Zone:         d.Zone,
					FQDN:         d.Name,
					RecordType:   d.RecordType,
					Content:      d.Content,
					Proxied:      d.Proxied,
				})
				continue
			}
		}
		if edge.FQDN != "" {
			fqdn := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(edge.FQDN), "."))
			for _, d := range discByFQDN[fqdn] {
				add(DNSResourceRef{
					InventoryKey: d.InventoryKey,
					Zone:         d.Zone,
					FQDN:         d.Name,
					RecordType:   d.RecordType,
					Content:      d.Content,
					Proxied:      d.Proxied,
				})
			}
		}
	}
	for _, ep := range endpoints {
		fqdn := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ep.RecordName), "."))
		if recs := discByFQDN[fqdn]; len(recs) > 0 {
			for _, d := range recs {
				add(DNSResourceRef{
					InventoryKey: d.InventoryKey,
					Zone:         d.Zone,
					FQDN:         d.Name,
					RecordType:   d.RecordType,
					Content:      d.Content,
					Proxied:      d.Proxied,
				})
			}
		} else if fqdn != "" {
			add(DNSResourceRef{
				Zone:       ep.DNSZone,
				FQDN:       ep.RecordName,
				RecordType: ep.RecordType,
				Content:    ep.CurrentDestination,
			})
		}
	}
	if hasTwin {
		for _, host := range twin.PublicHostnames {
			fqdn := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
			for _, d := range discByFQDN[fqdn] {
				add(DNSResourceRef{
					InventoryKey: d.InventoryKey,
					Zone:         d.Zone,
					FQDN:         d.Name,
					RecordType:   d.RecordType,
					Content:      d.Content,
					Proxied:      d.Proxied,
				})
			}
		}
	}
	out := make([]DNSResourceRef, 0, len(byKey))
	for _, r := range byKey {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].FQDN != out[j].FQDN {
			return out[i].FQDN < out[j].FQDN
		}
		return out[i].RecordType < out[j].RecordType
	})
	return out
}

func (e *Engine) detectPortConflicts(ctx context.Context, nodeID string, inboundID, targetPort int) []ListenerConflict {
	if targetPort <= 0 {
		return nil
	}
	var out []ListenerConflict
	seen := map[string]bool{}
	appendUnique := func(c ListenerConflict) {
		key := fmt.Sprintf("%s|%s|%d|%d", c.Source, c.NodeID, c.InboundID, c.Port)
		if !seen[key] {
			seen[key] = true
			out = append(out, c)
		}
	}

	// Check live panel via list_inbounds when the MCP server implements it.
	if live := e.tryListLiveInbounds(ctx); len(live) > 0 {
		for _, raw := range live {
			id, idErr := intField(raw, "id")
			port, portErr := intField(raw, "port")
			if idErr != nil || portErr != nil || id == inboundID {
				continue
			}
			if port == targetPort {
				proto, _ := raw["protocol"].(string)
				remark, _ := raw["remark"].(string)
				appendUnique(ListenerConflict{
					Source:    "live_panel",
					NodeID:    nodeID,
					InboundID: id,
					Port:      port,
					Protocol:  proto,
					Remark:    remark,
				})
			}
		}
	}

	if e.store != nil {
		if twins, err := e.store.ListInboundDigitalTwins(storage.InboundTwinFilter{NodeID: nodeID, IncludeStale: false}); err == nil {
			for _, tw := range twins {
				if tw.InboundID != inboundID && int(tw.ListenerPort) == targetPort {
					appendUnique(ListenerConflict{
						Source:    "digital_twin",
						NodeID:    tw.NodeID,
						InboundID: tw.InboundID,
						Port:      int(tw.ListenerPort),
						Protocol:  tw.Protocol,
						Remark:    firstNonEmpty(tw.DisplayName, tw.OriginalRemark),
					})
				}
			}
		}
		if inbs, err := e.store.Inbounds(); err == nil {
			for _, in := range inbs {
				if strings.TrimSpace(in.NodeID) == strings.TrimSpace(nodeID) && in.ID != inboundID && int(in.Port) == targetPort {
					appendUnique(ListenerConflict{
						Source:    "stored_inbound",
						NodeID:    in.NodeID,
						InboundID: in.ID,
						Port:      int(in.Port),
						Protocol:  in.Protocol,
						Remark:    in.Tag,
					})
				}
			}
		}
	}
	return out
}

func (e *Engine) tryListLiveInbounds(ctx context.Context) []map[string]any {
	if e.mcp == nil {
		return nil
	}
	res, err := e.mcp.CallTool(ctx, "list_inbounds", map[string]any{})
	if err != nil || res == nil || res.IsError {
		return nil
	}
	var payload strings.Builder
	for _, block := range res.Content {
		if strings.TrimSpace(block.Text) != "" {
			if payload.Len() > 0 {
				payload.WriteByte('\n')
			}
			payload.WriteString(block.Text)
		}
	}
	raw := strings.TrimSpace(payload.String())
	if raw == "" {
		return nil
	}
	var direct []map[string]any
	if err := json.Unmarshal([]byte(raw), &direct); err == nil {
		return direct
	}
	var wrapped struct {
		Obj []map[string]any `json:"obj"`
	}
	if err := json.Unmarshal([]byte(raw), &wrapped); err == nil && len(wrapped.Obj) > 0 {
		return wrapped.Obj
	}
	return nil
}

func checkProxyAndCertCompatibility(plan *PortResourcePlan, dnsRefs []DNSResourceRef) error {
	if !plan.PortChanged {
		return nil
	}
	isHTTPS := plan.Security == "tls" || plan.Security == "reality" || plan.Transport == "grpc" || plan.Transport == "xhttp" || plan.Transport == "ws"
	for _, d := range dnsRefs {
		if !d.Proxied {
			continue
		}
		if isHTTPS && !cloudflareHTTPSPorts[plan.TargetListenerPort] {
			return fmt.Errorf("Cloudflare proxied DNS record %s does not support HTTPS listener port %d (allowed: 443, 2053, 2083, 2087, 2096, 8443)", d.FQDN, plan.TargetListenerPort)
		}
		if !isHTTPS && !cloudflareHTTPPorts[plan.TargetListenerPort] && !cloudflareHTTPSPorts[plan.TargetListenerPort] {
			return fmt.Errorf("Cloudflare proxied DNS record %s does not support listener port %d", d.FQDN, plan.TargetListenerPort)
		}
	}
	if plan.Security == "tls" && plan.TargetListenerPort != 443 && plan.CertSNI != "" {
		plan.CompatibilityWarnings = append(plan.CompatibilityWarnings, fmt.Sprintf("TLS SNI (%s) moved to non-443 port %d; verify client URI and firewall rule", plan.CertSNI, plan.TargetListenerPort))
	}
	if plan.Security == "reality" && plan.TargetListenerPort != 443 {
		plan.CompatibilityWarnings = append(plan.CompatibilityWarnings, fmt.Sprintf("REALITY on port %d differs from standard HTTPS 443; verify ISP stealth tolerance and firewall permit", plan.TargetListenerPort))
	}
	return nil
}

func (e *Engine) evaluateCapabilityCompatibility(now time.Time, proto, transport, clientVer string, strict bool) (status string, reasons []string, fatal string) {
	if e.store == nil {
		if strict {
			return "unverified", nil, "storage unavailable for capability compatibility proof"
		}
		return "unverified", nil, ""
	}
	defs, _ := e.store.ListCapabilityDefinitions()
	invs, _ := e.store.ListCoreInventory()
	obs, _ := e.store.ListCapabilityObservations("", 500)
	if len(defs) == 0 && len(invs) == 0 {
		if strict {
			return "unverified", []string{"missing_capability_inventory"}, "capability proof required but no local core/panel inventory is populated"
		}
		return "unverified", nil, ""
	}
	reg := capability.NewRegistry()
	for _, d := range defs {
		exp := d.ExpiresAt
		if exp.IsZero() {
			exp = now.Add(24 * time.Hour)
		}
		capCore := capability.NormalizeCore(d.CoreFamily)
		capProto := capability.NormalizeProtocol(d.Protocol)
		capTrans := capability.NormalizeTransport(d.Transport)
		capID := capability.CapabilityIDFor(capCore, capProto, capTrans)
		if capCore == capability.CoreUnknown {
			capID = strings.TrimSpace(d.CapabilityID)
		}
		specState := capability.CapabilityState(strings.ToUpper(strings.TrimSpace(d.SpecState)))
		if !specState.Valid() {
			specState = capability.StateUnknown
		}
		_ = reg.UpsertDefinition(capability.CapabilityDefinition{
			CapabilityID:     capID,
			SchemaVersion:    d.SchemaVersion,
			CoreFamily:       capCore,
			MinCoreVersion:   d.MinCoreVersion,
			MaxCoreVersion:   d.MaxCoreVersion,
			Protocol:         capProto,
			Transport:        capTrans,
			SpecState:        specState,
			DeprecatedSince:  d.DeprecatedSince,
			DeprecationNote:  d.DeprecationNote,
			ClientMinVersion: d.ClientMinVersion,
			DiscoveredAt:     d.DiscoveredAt,
			ExpiresAt:        exp,
		})
	}
	var coreVer string
	coreFam := capability.CoreXray
	for _, inv := range invs {
		exp := inv.ExpiresAt
		if exp.IsZero() {
			exp = now.Add(24 * time.Hour)
		}
		fam := capability.NormalizeCore(inv.CoreFamily)
		if fam != capability.CoreUnknown && coreVer == "" {
			coreFam = fam
			coreVer = inv.Version
		}
		reg.AddInventory(capability.CoreInventory{
			InventoryID:        inv.InventoryID,
			ComponentKind:      inv.ComponentKind,
			CoreFamily:         fam,
			ComponentName:      inv.ComponentName,
			Version:            inv.Version,
			BinaryPath:         inv.BinaryPath,
			BinarySHA256:       inv.BinarySHA256,
			DigestVerified:     inv.DigestVerified,
			PanelVersion:       inv.PanelVersion,
			ClientVersion:      inv.ClientVersion,
			ExposedProtocols:   inv.ExposedProtocols,
			ExposedTransports:  inv.ExposedTransports,
			ExposedMCPTools:    inv.ExposedMCPTools,
			EvidenceSource:     capability.EvidenceSource(inv.EvidenceSource),
			VerificationMethod: inv.VerificationMethod,
			Confidence:         inv.Confidence,
			Available:          inv.Available,
			UnavailableReason:  inv.UnavailableReason,
			DiscoveredAt:       inv.DiscoveredAt,
			ExpiresAt:          exp,
		})
	}
	for _, o := range obs {
		exp := o.ExpiresAt
		if exp.IsZero() {
			exp = now.Add(24 * time.Hour)
		}
		obsCapID := strings.TrimSpace(o.CapabilityID)
		if parts := strings.Split(obsCapID, "/"); len(parts) == 3 {
			obsCapID = capability.CapabilityIDFor(
				capability.NormalizeCore(parts[0]),
				capability.NormalizeProtocol(parts[1]),
				capability.NormalizeTransport(parts[2]),
			)
		}
		obsState := capability.CapabilityState(strings.ToUpper(strings.TrimSpace(o.ObservedState)))
		if !obsState.Valid() {
			obsState = capability.StateUnknown
		}
		_ = reg.RecordObservation(capability.CapabilityObservation{
			ObservationID:      o.ObservationID,
			CapabilityID:       obsCapID,
			CoreFamily:         capability.NormalizeCore(o.CoreFamily),
			CoreVersion:        o.CoreVersion,
			BinarySHA256:       o.BinarySHA256,
			PanelVersion:       o.PanelVersion,
			ClientVersion:      o.ClientVersion,
			ObservedState:      obsState,
			EvidenceSource:     capability.EvidenceSource(o.EvidenceSource),
			VerificationMethod: o.VerificationMethod,
			Confidence:         o.Confidence,
			Detail:             o.Detail,
			ObservedAt:         o.ObservedAt,
			ExpiresAt:          exp,
		})
	}
	pFam := capability.NormalizeProtocol(proto)
	tFam := capability.NormalizeTransport(transport)
	res := reg.Evaluate(capability.EvaluationQuery{
		CoreFamily:    coreFam,
		CoreVersion:   coreVer,
		ClientVersion: clientVer,
		Protocol:      pFam,
		Transport:     tFam,
	}, now)
	if res.PanelExposed == capability.StateUnsupported {
		return string(capability.StateUnsupported), append(res.ReasonCodes, "panel_unsupported"), fmt.Sprintf("installed panel does not expose %s/%s", pFam, tFam)
	}
	if res.EffectiveState == capability.StateUnsupported || res.EffectiveState == capability.StateConflictingEvidence {
		return string(res.EffectiveState), res.ReasonCodes, fmt.Sprintf("component capability check rejected %s/%s (%s): %s", pFam, tFam, res.EffectiveState, strings.Join(res.ReasonCodes, ","))
	}
	if strict && !res.EffectiveState.IsUsable() {
		return string(res.EffectiveState), res.ReasonCodes, fmt.Sprintf("capability %s/%s is %s (proof required)", pFam, tFam, res.EffectiveState)
	}
	return string(res.EffectiveState), res.ReasonCodes, ""
}

func (e *Engine) assertServiceNotFrozen(nodeID string, inboundID int) error {
	for _, ep := range e.collectLinkedEndpoints(nodeID, inboundID) {
		if ep.Frozen {
			return snapshotErr(CodeInboundProtected, "linked service endpoint %s is frozen by %s", ep.ServiceID, ep.FrozenBy)
		}
	}
	return nil
}

func (e *Engine) emergencyStopActive() (bool, string) {
	if e.store == nil {
		return false, ""
	}
	raw, err := e.store.Setting("autopilot_emergency_stop")
	if err != nil || strings.TrimSpace(raw) == "" {
		return false, ""
	}
	var payload struct {
		Engaged bool   `json:"engaged"`
		By      string `json:"by"`
	}
	if err := json.Unmarshal([]byte(raw), &payload); err == nil {
		return payload.Engaged, strings.TrimSpace(payload.By)
	}
	return strings.EqualFold(strings.TrimSpace(raw), "true"), ""
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// Render renders a concise, secret-free human-readable preflight impact report.
func (r PreflightReport) Render() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Preflight: allowed=%v stage=%s target=%s/%d\n", r.Allowed, r.LifecycleStage, r.Impact.NodeID, r.Impact.InboundID)
	if r.RejectionCode != "" {
		fmt.Fprintf(&b, "Rejected:  [%s] %s\n", r.RejectionCode, r.RejectionReason)
	}
	pp := r.PortPlan
	if pp.CurrentListenerPort > 0 || pp.TargetListenerPort > 0 {
		fmt.Fprintf(&b, "Listener:  port %d -> %d (proto=%s transport=%s security=%s)\n",
			pp.CurrentListenerPort, pp.TargetListenerPort, pp.Protocol, pp.Transport, pp.Security)
	}
	if pp.CurrentAdvertisedPort > 0 || pp.TargetAdvertisedPort > 0 {
		fmt.Fprintf(&b, "Public:    advertised port %d -> %d\n", pp.CurrentAdvertisedPort, pp.TargetAdvertisedPort)
	}
	fmt.Fprintf(&b, "Client impact: affected=%v subscription_sync=%v preserve_healthy=%v (clients=%d, active=%d)\n",
		pp.ClientConfigAffected, pp.SubscriptionSyncNeeded, pp.PreserveHealthyService,
		r.Impact.Disruption.TotalClients, r.Impact.Disruption.ActiveClients)
	if len(pp.DNSRecords) > 0 {
		b.WriteString("DNS records (host records only; no connection ports):\n")
		for _, d := range pp.DNSRecords {
			fmt.Fprintf(&b, "  - %s [%s] zone=%s proxied=%v contains_port=%v dns_change=%v\n",
				d.FQDN, d.RecordType, d.Zone, d.Proxied, d.ContainsConnectionPort, d.RequiresDNSChange)
		}
	}
	for _, ep := range r.Impact.ServiceEndpoints {
		fmt.Fprintf(&b, "Service:   %s (%s) health=%s frozen=%v sub_affected=%v\n",
			ep.ServiceID, ep.FQDN, ep.HealthStatus, ep.Frozen, ep.SubscriptionAffected)
	}
	if len(r.Impact.Disruption.Reasons) > 0 {
		b.WriteString("Disruption impact:\n")
		for _, rsn := range r.Impact.Disruption.Reasons {
			fmt.Fprintf(&b, "  ! %s\n", rsn)
		}
	}
	for _, c := range r.Checks {
		fmt.Fprintf(&b, "  [%s] %s: %s\n", c.Status, c.Name, c.Detail)
	}
	return b.String()
}

func mustMarshalPreflightJSON(v any) string {
	if v == nil {
		return ""
	}
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}

func parsePortNumber(s string) (int, bool) {
	p, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || p <= 0 || p > 65535 {
		return 0, false
	}
	return p, true
}
