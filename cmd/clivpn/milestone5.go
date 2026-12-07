package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"clivpn/internal/automation"
	"clivpn/internal/config"
	"clivpn/internal/dnsmanager"
	"clivpn/internal/orchestration"
	"clivpn/internal/storage"
)

// buildAutomationRuntime assembles the same shared control plane the panel daemon uses.
// The CLI never wires its own DNS engine, n8n client, advisor, or pause reader.
func buildAutomationRuntime(cfg *config.Config, st *storage.Store) (*automation.Runtime, error) {
	rt, err := automation.NewRuntime(cfg, st)
	if err != nil {
		return nil, err
	}
	for _, w := range rt.Warnings {
		fmt.Fprintln(os.Stderr, "warning:", w)
	}
	return rt, nil
}

func runAutomationCLI(out io.Writer, args []string) error {
	if len(args) == 0 {
		args = []string{"status"}
	}
	sub := args[0]
	rest := args[1:]

	fs := flag.NewFlagSet("automation "+sub, flag.ContinueOnError)
	fs.SetOutput(out)
	cfgFlag := fs.String("config", "", "config path")
	jsonOut := fs.Bool("json", false, "output JSON")
	scope := fs.String("scope", "global", "pause/resume scope: global|dns|n8n")
	actor := fs.String("actor", "cli-operator", "operator identity")
	reason := fs.String("reason", "operator request", "audit reason")
	serviceID := fs.String("service", "", "service ID")
	planID := fs.String("plan", "", "recovery plan ID")
	opID := fs.String("op", "", "operation ID")
	modeArg := fs.String("mode", "", "automation mode: monitor|shadow|approval|controlled_auto")
	execNow := fs.Bool("execute", false, "execute immediately after approve")
	ack := fs.Bool("ack", false, "acknowledge emergency stop release")
	nodeArg := fs.String("node", "master", "node ID for inbound protection")
	inboundArg := fs.Int("inbound", 0, "inbound ID for inbound protection")

	reordered := reorderFlagsAndPositional(rest, map[string]bool{
		"config": true, "scope": true, "actor": true, "reason": true,
		"service": true, "plan": true, "op": true, "mode": true,
		"node": true, "inbound": true,
	})
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	pos := fs.Args()

	cfgPath := config.Path(*cfgFlag)
	cfg, st, err := loadAIOConfigAndStore(cfgPath)
	if err != nil {
		return err
	}
	defer st.Close()
	rt, err := buildAutomationRuntime(cfg, st)
	if err != nil {
		return err
	}
	rt.SetConfigPath(cfgPath)
	orch := rt.Orchestrator

	switch sub {
	case "status":
		state, err := orch.Status()
		if err != nil {
			return err
		}
		ms := orch.ModeState()
		rctx, rcancel := context.WithTimeout(context.Background(), 10*time.Second)
		rep := rt.Readiness(rctx)
		rcancel()
		res := map[string]any{
			"enabled":                    cfg.Automation.Enabled,
			"mode":                       ms.EffectiveMode,
			"mode_state":                 ms,
			"controlled_auto_authorized": ms.Authorized,
			"allow_subscription_rewrite": cfg.Automation.AllowSubscriptionRewrite,
			"dns_provider":               cfg.DNSManager.Provider,
			"n8n_enabled":                cfg.N8N.Enabled,
			"state":                      state,
			"readiness":                  rep,
		}
		if *jsonOut {
			return writeJSONOut(out, res)
		}
		fmt.Fprintf(out, "Automation Mode: %s | Enabled: %v | Readiness: %s (monitoring=%v controlled_auto=%v) | Authorized: %v\nGlobalPaused: %v | DNSPaused: %v | N8NPaused: %v | Open Incidents: %d | Pending Plans: %d | Active Ops: %d | Frozen: %v\n",
			ms.EffectiveMode, cfg.Automation.Enabled, rep.OverallState, rep.MonitoringReady, rep.ControlledAutoReady, ms.Authorized,
			state.GlobalPaused, state.DNSPaused, state.N8NPaused,
			state.OpenIncidents, state.PendingPlans, state.ActiveOperations, state.FrozenServices)
		if ms.AuthorizationRevoked || ms.Mismatch {
			fmt.Fprintf(out, "Sync Notice: %s\n", ms.ReasonEN)
		}
		if rep.LastCycleDiagnostic != nil && rep.LastCycleDiagnostic.Failed > 0 {
			fmt.Fprintf(out, "Last Cycle Diagnostic: %s\n", rep.LastCycleDiagnostic.SummaryEN)
		}
		return nil

	case "mode":
		m := *modeArg
		if m == "" && len(pos) > 0 {
			m = pos[0]
		}
		if m == "" {
			ms := orch.ModeState()
			if *jsonOut {
				return writeJSONOut(out, map[string]any{"mode": ms.EffectiveMode, "mode_state": ms})
			}
			fmt.Fprintln(out, ms.EffectiveMode)
			return nil
		}
		if err := orch.SetMode(m, *actor); err != nil {
			return err
		}
		ms := orch.ModeState()
		if *jsonOut {
			return writeJSONOut(out, map[string]any{"mode": ms.EffectiveMode, "actor": *actor, "mode_state": ms})
		}
		fmt.Fprintf(out, "automation mode updated to %s\n", ms.EffectiveMode)
		return nil

	case "pause":
		switch strings.ToLower(*scope) {
		case "dns":
			err = orch.PauseDNS(*actor, *reason)
		case "n8n":
			err = orch.PauseN8N(*actor, *reason)
		default:
			err = orch.PauseGlobal(*actor, *reason)
		}
		if err != nil {
			return err
		}
		if *jsonOut {
			return writeJSONOut(out, map[string]any{"paused": true, "scope": *scope, "actor": *actor})
		}
		fmt.Fprintf(out, "paused %s automation\n", *scope)
		return nil

	case "resume":
		switch strings.ToLower(*scope) {
		case "dns":
			err = orch.ResumeDNS(*actor)
		case "n8n":
			err = orch.ResumeN8N(*actor)
		default:
			err = orch.ResumeGlobal(*actor)
		}
		if err != nil {
			return err
		}
		if *jsonOut {
			return writeJSONOut(out, map[string]any{"paused": false, "scope": *scope, "actor": *actor})
		}
		fmt.Fprintf(out, "resumed %s automation\n", *scope)
		return nil

	case "freeze":
		svc := *serviceID
		if svc == "" && len(pos) > 0 {
			svc = pos[0]
		}
		if svc == "" {
			return fmt.Errorf("--service ID is required")
		}
		if err := orch.FreezeService(svc, *actor, *reason); err != nil {
			return err
		}
		if *jsonOut {
			return writeJSONOut(out, map[string]any{"service_id": svc, "frozen": true})
		}
		fmt.Fprintf(out, "frozen service %s\n", svc)
		return nil

	case "unfreeze":
		svc := *serviceID
		if svc == "" && len(pos) > 0 {
			svc = pos[0]
		}
		if svc == "" {
			return fmt.Errorf("--service ID is required")
		}
		if err := orch.UnfreezeService(svc, *actor); err != nil {
			return err
		}
		if *jsonOut {
			return writeJSONOut(out, map[string]any{"service_id": svc, "frozen": false})
		}
		fmt.Fprintf(out, "unfrozen service %s\n", svc)
		return nil

	case "approve":
		pid := *planID
		if pid == "" && len(pos) > 0 {
			pid = pos[0]
		}
		if pid == "" {
			return fmt.Errorf("plan ID is required")
		}
		plan, op, err := orch.ApprovePlan(context.Background(), pid, *actor, *execNow)
		if *jsonOut {
			_ = writeJSONOut(out, map[string]any{"plan": plan, "operation": op, "error": errString(err)})
			return err
		}
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "plan %s approved (status=%s)\n", plan.PlanID, plan.Status)
		return nil

	case "reject":
		pid := *planID
		if pid == "" && len(pos) > 0 {
			pid = pos[0]
		}
		if pid == "" {
			return fmt.Errorf("plan ID is required")
		}
		plan, err := orch.RejectPlan(pid, *actor, *reason)
		if err != nil {
			return err
		}
		if *jsonOut {
			return writeJSONOut(out, plan)
		}
		fmt.Fprintf(out, "plan %s rejected\n", plan.PlanID)
		return nil

	case "rollback":
		oid := *opID
		if oid == "" && len(pos) > 0 {
			oid = pos[0]
		}
		if oid == "" {
			return fmt.Errorf("operation ID is required")
		}
		op, err := orch.RollbackOperation(context.Background(), oid, *actor)
		if *jsonOut {
			_ = writeJSONOut(out, map[string]any{"operation": op, "error": errString(err)})
			return err
		}
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "operation %s rolled back (verified=%v)\n", op.OperationID, op.RollbackVerified)
		return nil

	case "reconcile":
		if err := orch.Reconcile(context.Background()); err != nil {
			return err
		}
		if *jsonOut {
			return writeJSONOut(out, map[string]any{"reconciled": true})
		}
		fmt.Fprintln(out, "reconciliation completed")
		return nil

	case "eval":
		results, err := orch.RunCycle(context.Background())
		// A one-shot CLI evaluation never keeps the single-writer lease from the daemon.
		if rerr := orch.ReleaseCoordination(); rerr != nil && err == nil {
			err = rerr
		}
		if *jsonOut {
			_ = writeJSONOut(out, results)
			return err
		}
		if err != nil {
			failed := 0
			for _, r := range results {
				if r.EvalError != "" {
					failed++
					fmt.Fprintf(out, "evaluation error [%s]: %s\n", r.ServiceID, r.EvalError)
				}
			}
			fmt.Fprintf(out, "evaluated %d service endpoint(s) with %d failure(s)\n", len(results), failed)
			return err
		}
		fmt.Fprintf(out, "evaluated %d service endpoint(s)\n", len(results))
		return nil

	case "emergency-stop":
		action := "status"
		if len(pos) > 0 {
			action = strings.ToLower(strings.TrimSpace(pos[0]))
		}
		switch action {
		case "status":
			es, err := orch.EmergencyStopState()
			if err != nil {
				return err
			}
			if *jsonOut {
				return writeJSONOut(out, es)
			}
			fmt.Fprintf(out, "EmergencyStop=%v By=%q At=%s Reason=%q\n", es.Engaged, es.By, es.At.Format(time.RFC3339), es.Reason)
			return nil
		case "engage":
			if err := orch.EngageEmergencyStop(*actor, *reason); err != nil {
				return err
			}
			if *jsonOut {
				return writeJSONOut(out, map[string]any{"engaged": true, "actor": *actor, "reason": *reason})
			}
			fmt.Fprintf(out, "emergency stop engaged by %s (%s)\n", *actor, *reason)
			return nil
		case "release":
			if err := orch.ReleaseEmergencyStop(*actor, *ack); err != nil {
				return err
			}
			if *jsonOut {
				return writeJSONOut(out, map[string]any{"engaged": false, "actor": *actor})
			}
			fmt.Fprintf(out, "emergency stop released by %s (prior pauses restored)\n", *actor)
			return nil
		default:
			return fmt.Errorf("usage: automation emergency-stop <status|engage|release> [--ack] [--reason R]")
		}

	case "protect-inbound":
		action := "list"
		if len(pos) > 0 {
			action = strings.ToLower(strings.TrimSpace(pos[0]))
		}
		switch action {
		case "list":
			list, err := orch.ListInboundProtections()
			if err != nil {
				return err
			}
			if *jsonOut {
				return writeJSONOut(out, list)
			}
			if len(list) == 0 {
				fmt.Fprintln(out, "no manual inbound protections")
				return nil
			}
			for _, p := range list {
				fmt.Fprintf(out, "%s/%d | actor=%s | reason=%s\n", p.NodeID, p.InboundID, p.Actor, p.Reason)
			}
			return nil
		case "protect", "add":
			if *inboundArg <= 0 {
				return fmt.Errorf("--inbound N (positive integer) is required")
			}
			if err := orch.ProtectInbound(*nodeArg, *inboundArg, *reason, *actor); err != nil {
				return err
			}
			if *jsonOut {
				return writeJSONOut(out, map[string]any{"protected": true, "node_id": *nodeArg, "inbound_id": *inboundArg, "actor": *actor})
			}
			fmt.Fprintf(out, "inbound %s/%d protected\n", *nodeArg, *inboundArg)
			return nil
		case "unprotect", "remove":
			if *inboundArg <= 0 {
				return fmt.Errorf("--inbound N (positive integer) is required")
			}
			if err := orch.UnprotectInbound(*nodeArg, *inboundArg, *actor); err != nil {
				return err
			}
			if *jsonOut {
				return writeJSONOut(out, map[string]any{"protected": false, "node_id": *nodeArg, "inbound_id": *inboundArg, "actor": *actor})
			}
			fmt.Fprintf(out, "inbound %s/%d protection lifted\n", *nodeArg, *inboundArg)
			return nil
		default:
			return fmt.Errorf("usage: automation protect-inbound <list|protect|unprotect> --node N --inbound ID [--reason R]")
		}

	default:
		return fmt.Errorf("unknown automation subcommand %q", sub)
	}
}

func runIncidentsCLI(out io.Writer, args []string) error {
	if len(args) == 0 {
		args = []string{"list"}
	}
	sub := args[0]
	rest := args[1:]

	fs := flag.NewFlagSet("incidents "+sub, flag.ContinueOnError)
	fs.SetOutput(out)
	cfgFlag := fs.String("config", "", "config path")
	status := fs.String("status", "", "filter status")
	limit := fs.Int("limit", 25, "max rows")
	jsonOut := fs.Bool("json", false, "output JSON")
	reordered := reorderFlagsAndPositional(rest, map[string]bool{"config": true, "status": true, "limit": true})
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	pos := fs.Args()

	cfg, st, err := loadAIOConfigAndStore(*cfgFlag)
	if err != nil {
		return err
	}
	defer st.Close()
	rt, err := buildAutomationRuntime(cfg, st)
	if err != nil {
		return err
	}
	orch := rt.Orchestrator

	switch sub {
	case "list":
		incs, err := st.ListServiceIncidents(*status, *limit)
		if err != nil {
			return err
		}
		if *jsonOut {
			return writeJSONOut(out, incs)
		}
		for _, inc := range incs {
			fmt.Fprintf(out, "%s | %-28s | %-8s | %-11s | %s\n", inc.IncidentID, inc.Category, inc.Severity, inc.Status, inc.Summary)
		}
		if len(incs) == 0 {
			fmt.Fprintln(out, "no incidents recorded")
		}
		return nil

	case "show":
		if len(pos) == 0 {
			return fmt.Errorf("incident ID is required")
		}
		inc, err := st.GetServiceIncident(pos[0])
		if err != nil {
			return err
		}
		if *jsonOut {
			return writeJSONOut(out, inc)
		}
		fmt.Fprintf(out, "Incident: %s\nService: %s\nCategory: %s (%s)\nStatus: %s\nSummary: %s\nDiagnostic: %s\nAI Advisory: %s\n",
			inc.IncidentID, inc.ServiceID, inc.Category, inc.Severity, inc.Status, inc.Summary, inc.DiagnosticReport, inc.AISummary)
		return nil

	case "report":
		if len(pos) == 0 {
			return fmt.Errorf("incident ID is required")
		}
		rep, err := orch.SummarizeIncidentReport(context.Background(), pos[0])
		if err != nil {
			return err
		}
		if *jsonOut {
			return writeJSONOut(out, rep)
		}
		fmt.Fprintf(out, "[%s] %s\nAdvisoryOnly=%v CanAuthorizeMutation=%v Source=%s\n%s\n%s\n",
			rep.Severity, rep.Summary, rep.AdvisoryOnly, rep.CanAuthorizeMutation, rep.Source, rep.RootCauseExplanation, rep.SafetyDisclaimer)
		return nil

	default:
		return fmt.Errorf("unknown incidents subcommand %q", sub)
	}
}

func runDNSCLI(out io.Writer, args []string) error {
	if len(args) == 0 {
		args = []string{"status"}
	}
	sub := args[0]
	rest := args[1:]

	fs := flag.NewFlagSet("dns "+sub, flag.ContinueOnError)
	fs.SetOutput(out)
	cfgFlag := fs.String("config", "", "config path")
	jsonOut := fs.Bool("json", false, "output JSON")
	svcID := fs.String("id", "", "service ID")
	zone := fs.String("zone", "", "DNS zone")
	name := fs.String("name", "", "FQDN record name")
	recType := fs.String("type", "A", "DNS record type (A|AAAA|CNAME)")
	dest := fs.String("dest", "", "current destination")
	backups := fs.String("backups", "", "comma-separated approved backups")
	alternates := fs.String("alternates", "", "comma-separated approved alternates")
	sni := fs.String("sni", "", "certificate SNI")
	nodeID := fs.String("node", "", "node ID")
	inbID := fs.Int("inbound", 0, "inbound ID")
	verifyLive := fs.Bool("verify-live", false, "query configured DNS provider to verify live record and ownership tag")

	reordered := reorderFlagsAndPositional(rest, map[string]bool{
		"config": true, "id": true, "zone": true, "name": true, "type": true,
		"dest": true, "backups": true, "alternates": true, "sni": true, "node": true, "inbound": true,
	})
	if err := fs.Parse(reordered); err != nil {
		return err
	}

	cfg, st, err := loadAIOConfigAndStore(*cfgFlag)
	if err != nil {
		return err
	}
	defer st.Close()

	switch sub {
	case "status":
		eps, _ := st.ListServiceEndpoints()
		recs, _ := st.ListManagedDNSRecords()
		locks, _ := st.ListDNSLocks()
		outObj := map[string]any{
			"enabled":              cfg.DNSManager.Enabled,
			"provider":             cfg.DNSManager.Provider,
			"allowed_zones":        cfg.DNSManager.AllowedZones,
			"allow_wildcard_perms": cfg.DNSManager.AllowWildcardPerms,
			"endpoints_count":      len(eps),
			"managed_records":      len(recs),
			"active_locks":         len(locks),
		}
		if *jsonOut {
			return writeJSONOut(out, outObj)
		}
		fmt.Fprintf(out, "DNS Manager Enabled=%v Provider=%q Zones=%v Endpoints=%d Records=%d ActiveLocks=%d\n",
			cfg.DNSManager.Enabled, cfg.DNSManager.Provider, cfg.DNSManager.AllowedZones, len(eps), len(recs), len(locks))
		return nil

	case "endpoints":
		eps, err := st.ListServiceEndpoints()
		if err != nil {
			return err
		}
		if *jsonOut {
			return writeJSONOut(out, eps)
		}
		for _, ep := range eps {
			fmt.Fprintf(out, "%s | %s -> %s | zone=%s | backups=%v | frozen=%v\n",
				ep.ServiceID, ep.RecordName, ep.CurrentDestination, ep.DNSZone, ep.ApprovedBackups, ep.Frozen)
		}
		return nil

	case "records":
		recs, err := st.ListManagedDNSRecords()
		if err != nil {
			return err
		}
		if *jsonOut {
			return writeJSONOut(out, recs)
		}
		for _, r := range recs {
			fmt.Fprintf(out, "%s | %s %s -> %s (TTL=%d owner=%s verified=%v)\n",
				r.RecordKey, r.Name, r.RecordType, r.Content, r.TTL, r.OwnerTag, r.OwnershipVerified)
		}
		return nil

	case "verify":
		rt, derr := buildAutomationRuntime(cfg, st)
		if derr != nil {
			return derr
		}
		defer rt.Close()
		dnsEng := rt.DNS
		eps, _ := st.ListServiceEndpoints()
		type verifyRow struct {
			ServiceID    string `json:"service_id"`
			ZoneAllowed  bool   `json:"zone_allowed"`
			ProviderLive string `json:"provider_live,omitempty"`
			OwnerMatch   bool   `json:"owner_match"`
			CompatOK     bool   `json:"compat_ok"`
			Error        string `json:"error,omitempty"`
		}
		var results []verifyRow
		for _, ep := range eps {
			row := verifyRow{ServiceID: ep.ServiceID}
			for _, z := range cfg.DNSManager.AllowedZones {
				if strings.EqualFold(strings.TrimSpace(z), strings.TrimSpace(ep.DNSZone)) {
					row.ZoneAllowed = true
					break
				}
			}
			row.CompatOK = ep.OwnershipVerified && ep.Authorized && ep.CertCompatible
			if dnsEng != nil && dnsEng.Provider() != nil {
				if err := dnsEng.Provider().ValidateZoneAuthorization(context.Background(), ep.DNSZone); err != nil {
					row.Error = err.Error()
				} else if rec, err := dnsEng.Provider().GetRecord(context.Background(), ep.DNSZone, ep.RecordName, ep.RecordType); err != nil {
					row.Error = err.Error()
				} else {
					row.ProviderLive = rec.Content
					row.OwnerMatch = rec.OwnerTag == cfg.DNSManager.ManagedRecordOwner
				}
			}
			results = append(results, row)
		}
		if *jsonOut {
			return writeJSONOut(out, results)
		}
		for _, r := range results {
			fmt.Fprintf(out, "%s: zone_allowed=%v owner_match=%v compat=%v live=%q err=%s\n", r.ServiceID, r.ZoneAllowed, r.OwnerMatch, r.CompatOK, r.ProviderLive, r.Error)
		}
		return nil

	case "register-endpoint":
		if *svcID == "" || *zone == "" || *name == "" || *dest == "" {
			return fmt.Errorf("--id, --zone, --name, and --dest are required")
		}
		now := time.Now().UTC()
		ep := storage.ServiceEndpointRecord{
			ServiceID:          *svcID,
			NodeID:             *nodeID,
			InboundID:          *inbID,
			DNSZone:            strings.TrimSpace(*zone),
			RecordName:         strings.TrimSpace(*name),
			RecordType:         strings.ToUpper(strings.TrimSpace(*recType)),
			CurrentDestination: strings.TrimSpace(*dest),
			ApprovedBackups:    splitCommaNonEmpty(*backups),
			ApprovedAlternates: splitCommaNonEmpty(*alternates),
			CertSNI:            strings.TrimSpace(*sni),
			CertCompatible:     true,
			OwnershipVerified:  true,
			Authorized:         true,
			HealthStatus:       "unknown",
			ConfigRevision:     fmt.Sprintf("rev-%d", now.Unix()),
			UpdatedAt:          now,
		}
		var liveRec *dnsmanager.DNSRecord
		if *verifyLive && cfg.DNSManager.Enabled {
			rt, rerr := buildAutomationRuntime(cfg, st)
			if rerr != nil {
				return rerr
			}
			defer rt.Close()
			if rt.DNS != nil && rt.DNS.Provider() != nil {
				if err := rt.DNS.Provider().ValidateZoneAuthorization(context.Background(), ep.DNSZone); err != nil {
					return fmt.Errorf("verify DNS zone: %w", err)
				}
				rec, err := rt.DNS.Provider().GetRecord(context.Background(), ep.DNSZone, ep.RecordName, ep.RecordType)
				if err != nil {
					return fmt.Errorf("verify DNS record: %w", err)
				}
				ep.RecordID = rec.ID
				ep.OwnershipVerified = rec.OwnerTag == "" || rec.OwnerTag == cfg.DNSManager.ManagedRecordOwner
				liveRec = &rec
			}
		}
		if err := st.UpsertServiceEndpoint(ep); err != nil {
			return err
		}
		if liveRec != nil || strings.EqualFold(cfg.DNSManager.Provider, "mock") {
			prov := firstNonEmptyStr(cfg.DNSManager.Provider, "mock")
			rec := dnsmanager.DNSRecord{
				ID:       ep.RecordID,
				Zone:     ep.DNSZone,
				Name:     ep.RecordName,
				Type:     ep.RecordType,
				Content:  ep.CurrentDestination,
				TTL:      cfg.DNSManager.DefaultTTL,
				OwnerTag: cfg.DNSManager.ManagedRecordOwner,
			}
			if liveRec != nil {
				rec = *liveRec
			}
			_ = st.UpsertManagedDNSRecord(storage.ManagedDNSRecord{
				RecordKey:         dnsmanager.CanonicalRecordKey(prov, ep.DNSZone, ep.RecordName, ep.RecordType),
				Provider:          prov,
				ProviderRecordID:  rec.ID,
				ServiceID:         ep.ServiceID,
				Zone:              ep.DNSZone,
				Name:              ep.RecordName,
				RecordType:        ep.RecordType,
				Content:           rec.Content,
				TTL:               rec.TTL,
				Proxied:           rec.Proxied,
				OwnerTag:          firstNonEmptyStr(rec.OwnerTag, cfg.DNSManager.ManagedRecordOwner),
				OwnershipVerified: ep.OwnershipVerified,
				RevisionHash:      dnsmanager.RecordRevisionHash(rec),
				LastVerifiedAt:    now,
				UpdatedAt:         now,
			})
		}
		if *jsonOut {
			return writeJSONOut(out, ep)
		}
		fmt.Fprintf(out, "registered endpoint %s (%s -> %s)\n", ep.ServiceID, ep.RecordName, ep.CurrentDestination)
		return nil

	default:
		return fmt.Errorf("unknown dns subcommand %q", sub)
	}
}

func runN8NCLI(out io.Writer, args []string) error {
	if len(args) == 0 {
		args = []string{"status"}
	}
	sub := args[0]
	rest := args[1:]

	fs := flag.NewFlagSet("n8n "+sub, flag.ContinueOnError)
	fs.SetOutput(out)
	cfgFlag := fs.String("config", "", "config path")
	dirFlag := fs.String("dir", filepath.Join("deploy", "n8n"), "n8n workflow templates dir")
	deployFlag := fs.Bool("deploy", false, "deploy or start dedicated n8n container with operator confirmation")
	installFlag := fs.Bool("install", false, "install/converge bundled workflows onto configured n8n instance")
	overwriteDrift := fs.Bool("overwrite-drift", false, "overwrite drifted CLIVPN-managed workflows")
	containerFlag := fs.String("container", "", "dedicated n8n container name override")
	baseURLFlag := fs.String("base-url", "", "n8n base URL override")
	actorFlag := fs.String("actor", "cli-operator", "operator identity")
	yesFlag := fs.Bool("yes", false, "approve container deployment without prompt")
	jsonOut := fs.Bool("json", false, "output JSON")
	reordered := reorderFlagsAndPositional(rest, map[string]bool{
		"config": true, "dir": true, "container": true, "base-url": true, "actor": true,
	})
	if err := fs.Parse(reordered); err != nil {
		return err
	}

	if sub == "validate" {
		reports, err := orchestration.ValidateWorkflowTemplates(*dirFlag)
		if *jsonOut {
			_ = writeJSONOut(out, map[string]any{"valid": err == nil, "templates": reports, "error": errString(err)})
			return err
		}
		if err != nil {
			return err
		}
		for _, r := range reports {
			fmt.Fprintf(out, "%s: valid=%v active=%v nodes=%d webhook=%s\n", r.File, r.Valid, r.Active, r.NodeCount, r.WebhookPath)
		}
		return nil
	}

	cfgPath := config.Path(*cfgFlag)
	cfg, st, err := loadAIOConfigAndStore(cfgPath)
	if err != nil {
		return err
	}
	defer st.Close()
	rt, err := buildAutomationRuntime(cfg, st)
	if err != nil {
		return err
	}
	defer rt.Close()

	switch sub {
	case "setup":
		return runN8NSetupCLI(out, cfg, cfgPath, st, *dirFlag, *containerFlag, *baseURLFlag, *actorFlag, *deployFlag, *installFlag, *overwriteDrift, *yesFlag, *jsonOut)

	case "status":
		h := rt.N8NHealth(context.Background())
		if *jsonOut {
			return writeJSONOut(out, h)
		}
		fmt.Fprintf(out, "n8n Enabled=%v Paused=%v Reachable=%v BaseURL=%q OutboxQueued=%d DeadLetter=%d Error=%s\n",
			h.Enabled, h.Paused, h.Reachable, h.BaseURL, h.OutboxQueued, h.OutboxDeadLetter, h.Error)
		return nil

	case "workflows":
		execs, err := st.ListWorkflowExecutions(30)
		if err != nil {
			return err
		}
		if *jsonOut {
			return writeJSONOut(out, execs)
		}
		for _, w := range execs {
			fmt.Fprintf(out, "%s | %-28s | %-10s | op=%s\n", w.ExecutionID, w.WorkflowName, w.Status, w.OperationID)
		}
		return nil

	case "outbox":
		items, err := st.ListOutbox(30)
		if err != nil {
			return err
		}
		if *jsonOut {
			return writeJSONOut(out, items)
		}
		for _, it := range items {
			fmt.Fprintf(out, "%s | %-28s | %-11s | retries=%d/%d | err=%s\n", it.OutboxID, it.WorkflowName, it.Status, it.RetryCount, it.MaxRetries, it.LastError)
		}
		return nil

	default:
		return fmt.Errorf("unknown n8n subcommand %q", sub)
	}
}

func runN8NSetupCLI(
	out io.Writer,
	cfg *config.Config,
	cfgPath string,
	st *storage.Store,
	dir, containerOverride, baseURLOverride, actor string,
	deploy, install, overwriteDrift, yes, jsonOut bool,
) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	nCfg := cfg.N8N
	if strings.TrimSpace(containerOverride) != "" {
		nCfg.ContainerName = strings.TrimSpace(containerOverride)
	}
	if strings.TrimSpace(baseURLOverride) != "" {
		nCfg.BaseURL = strings.TrimSpace(baseURLOverride)
	}
	if dir == "" || (dir == filepath.Join("deploy", "n8n") && !pathExists(dir)) {
		dir = filepath.Join(filepath.Dir(cfgPath), "n8n")
	}
	detectedContainer, detectedRunning := orchestration.DetectDedicatedN8NContainer(ctx, nil, nCfg.ContainerName)
	if nCfg.Management == "" || nCfg.Management == "none" {
		if detectedRunning {
			nCfg.Management = "docker"
			nCfg.ContainerName = detectedContainer
			if strings.TrimSpace(nCfg.BaseURL) == "" {
				nCfg.BaseURL = orchestration.DefaultDedicatedBaseURL
			}
			if isLoopbackRawURL(nCfg.BaseURL) {
				nCfg.AllowInsecureLoopback = true
			}
			if install {
				nCfg.Enabled = true
			}
		}
	}

	var deployRes *orchestration.DeployResult
	if deploy {
		if !yes {
			return fmt.Errorf("deploying dedicated n8n container requires --yes (operator approval)")
		}
		if strings.TrimSpace(nCfg.BaseURL) == "" {
			nCfg.BaseURL = orchestration.DefaultDedicatedBaseURL
		}
		nCfg.Enabled = true
		nCfg.Management = "docker"
		if isLoopbackRawURL(nCfg.BaseURL) {
			nCfg.AllowInsecureLoopback = true
		}
		if strings.TrimSpace(nCfg.ContainerName) == "" {
			nCfg.ContainerName = "clivpn-n8n"
		}
		d, err := orchestration.DeployDedicated(ctx, nCfg, orchestration.DeployOptions{Dir: dir, Actor: actor})
		if err != nil {
			return err
		}
		deployRes = &d
		if d.SigningSecret != "" {
			secretPath := filepath.Join(filepath.Dir(cfgPath), "n8n_signing.secret")
			if err := os.WriteFile(secretPath, []byte(d.SigningSecret+"\n"), 0o600); err != nil {
				return fmt.Errorf("save n8n signing secret: %w", err)
			}
			nCfg.SigningSecretFile = secretPath
		}
		nCfg.BaseURL = d.BaseURL
		if isLoopbackRawURL(nCfg.BaseURL) {
			nCfg.AllowInsecureLoopback = true
		}
		cfg.N8N = nCfg
		trueVal := true
		cfg.Operator.N8N = &config.OperatorN8NConfig{Enabled: &trueVal, URL: d.BaseURL}
		if err := config.Validate(cfg); err != nil {
			return fmt.Errorf("validate config after n8n deploy: %w", err)
		}
		if err := config.Save(cfgPath, cfg); err != nil {
			return fmt.Errorf("save config after deploy: %w", err)
		}
		if reloaded, rerr := config.Load(cfgPath); rerr != nil {
			return fmt.Errorf("reload config after deploy: %w", rerr)
		} else {
			*cfg = *reloaded
			nCfg = cfg.N8N
		}
		install = true
	} else if install && detectedRunning && nCfg.Management == "docker" && (!cfg.N8N.Enabled || cfg.N8N.Management != "docker") {
		cfg.N8N = nCfg
		trueVal := true
		cfg.Operator.N8N = &config.OperatorN8NConfig{Enabled: &trueVal, URL: nCfg.BaseURL}
		if err := config.Validate(cfg); err == nil {
			if err := config.Save(cfgPath, cfg); err == nil {
				if reloaded, rerr := config.Load(cfgPath); rerr == nil {
					*cfg = *reloaded
					nCfg = cfg.N8N
				}
			}
		}
	}

	mgr, merr := orchestration.NewWorkflowManager(nCfg, nil)
	if merr != nil && install {
		return fmt.Errorf("n8n workflow manager required for --install: %w", merr)
	}
	rep := orchestration.RunSetup(ctx, nCfg, st, mgr, orchestration.SetupOptions{
		Install:        install,
		OverwriteDrift: overwriteDrift,
		Actor:          actor,
	})
	if jsonOut {
		return writeJSONOut(out, map[string]any{
			"detected_container": detectedContainer,
			"detected_running":   detectedRunning,
			"deploy":             deployRes,
			"setup":              rep,
		})
	}

	fmt.Fprintf(out, "n8n Zero-Touch Setup (mode=%s min_version=%s detected_container=%q running=%v ok=%v)\n",
		rep.Mode, rep.MinSupportedVersion, detectedContainer, detectedRunning, rep.OK)
	if deployRes != nil {
		fmt.Fprintf(out, "Deploy: dir=%s base_url=%s started=%v compose_written=%v key_generated=%v\n",
			deployRes.Dir, deployRes.BaseURL, deployRes.Started, deployRes.ComposeFileWritten, deployRes.EncryptionKeyGenerated)
	}
	for _, s := range rep.Steps {
		fmt.Fprintf(out, "  [%s] %s: %s\n", strings.ToUpper(s.Status), s.Title, s.Detail)
	}
	for _, f := range rep.Findings {
		fmt.Fprintf(out, "  FINDING (%s/%s): %s\n", f.Severity, f.Code, f.Message)
	}
	for _, w := range rep.Workflows {
		fmt.Fprintf(out, "  WORKFLOW %-28s state=%-16s published=%v registered=%v %s\n",
			w.Name, w.State, w.Published, w.Registered, w.Detail)
	}
	return nil
}

func splitCommaNonEmpty(raw string) []string {
	var out []string
	for _, p := range strings.Split(raw, ",") {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func pathExists(p string) bool {
	if strings.TrimSpace(p) == "" {
		return false
	}
	_, err := os.Stat(p)
	return err == nil
}

func isLoopbackRawURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}
