package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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
	const autoUsage = "usage: clivpn automation <status|mode|pause|resume|emergency-stop|protect-inbound|freeze|unfreeze|approve|reject|rollback|reconcile|eval> [flags]\n"
	if len(args) == 0 {
		args = []string{"status"}
	}
	sub := args[0]
	if isHelpArg(sub) {
		_, _ = io.WriteString(out, autoUsage)
		return nil
	}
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
	if shown, err := parseFlagsOrHelp(fs, reordered, out, autoUsage); err != nil || shown {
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
			if list == nil {
				list = []storage.InboundProtection{}
			}
			if *jsonOut {
				return writeJSONOut(out, list)
			}
			if len(list) == 0 {
				_, _ = io.WriteString(out, formatEmptyListMessage("Manual inbound protections", "use 'clivpn automation protect-inbound protect --node ID --inbound N'"))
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
	const incUsage = "usage: clivpn incidents <list|show|report|supervise> [--status S] [--limit N] [--json]\n"
	if len(args) == 0 {
		args = []string{"list"}
	}
	sub := args[0]
	if isHelpArg(sub) {
		_, _ = io.WriteString(out, incUsage)
		return nil
	}
	rest := args[1:]

	fs := flag.NewFlagSet("incidents "+sub, flag.ContinueOnError)
	fs.SetOutput(out)
	cfgFlag := fs.String("config", "", "config path")
	status := fs.String("status", "", "filter status")
	limit := fs.Int("limit", 25, "max rows")
	jsonOut := fs.Bool("json", false, "output JSON")
	reordered := reorderFlagsAndPositional(rest, map[string]bool{"config": true, "status": true, "limit": true})
	if shown, err := parseFlagsOrHelp(fs, reordered, out, incUsage); err != nil || shown {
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
		if incs == nil {
			incs = []storage.ServiceIncidentRecord{}
		}
		if *jsonOut {
			return writeJSONOut(out, incs)
		}
		if len(incs) == 0 {
			_, _ = io.WriteString(out, formatEmptyListMessage("Service incidents", "incidents are recorded when health checks detect degradation"))
			return nil
		}
		for _, inc := range incs {
			fmt.Fprintf(out, "%s | %-28s | %-8s | %-11s | %s\n", inc.IncidentID, inc.Category, inc.Severity, inc.Status, inc.Summary)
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

	case "supervise":
		if len(pos) == 0 {
			return fmt.Errorf("incident ID is required")
		}
		rep, err := orch.SuperviseIncident(context.Background(), pos[0])
		if err != nil {
			return err
		}
		if *jsonOut {
			return writeJSONOut(out, rep)
		}
		fmt.Fprintln(out, automation.RenderSupervisionFA(rep))
		return nil

	default:
		return fmt.Errorf("unknown incidents subcommand %q", sub)
	}
}

func runDNSCLI(out io.Writer, args []string) error {
	const dnsUsage = "usage: clivpn dns <discover|inventory|status|endpoints|records|verify|register-endpoint> [flags]\n"
	if len(args) == 0 {
		args = []string{"status"}
	}
	sub := args[0]
	if isHelpArg(sub) {
		_, _ = io.WriteString(out, dnsUsage)
		return nil
	}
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
	classFilter := fs.String("class", "", "inventory class filter (A|AAAA|CNAME|OTHER)")
	stateFilter := fs.String("state", "", "inventory state filter (matched|unmatched|ambiguous|missing_upstream|stale|ownership_unverified|authorized)")
	includeMissing := fs.Bool("include-missing", true, "include missing_upstream records in inventory output")
	timeoutFlag := fs.Duration("timeout", 60*time.Second, "timeout for read-only DNS discovery")

	reordered := reorderFlagsAndPositional(rest, map[string]bool{
		"config": true, "id": true, "zone": true, "name": true, "type": true,
		"dest": true, "backups": true, "alternates": true, "sni": true, "node": true, "inbound": true,
		"class": true, "state": true, "timeout": true,
	})
	if shown, err := parseFlagsOrHelp(fs, reordered, out, dnsUsage); err != nil || shown {
		return err
	}
	visited := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })

	cfg, st, err := loadAIOConfigAndStore(*cfgFlag)
	if err != nil {
		return err
	}
	defer st.Close()

	switch sub {
	case "discover":
		to := *timeoutFlag
		if to <= 0 {
			to = 60 * time.Second
		}
		rt, rerr := automation.NewRuntime(cfg, st)
		if rerr != nil {
			return rerr
		}
		defer rt.Close()
		var targetZones []string
		if z := strings.TrimSpace(*zone); z != "" {
			targetZones = []string{z}
		}
		ctx, cancel := context.WithTimeout(context.Background(), to)
		defer cancel()
		rep, derr := rt.DiscoverDNS(ctx, dnsmanager.DiscoveryOptions{Zones: targetZones})
		if rep.ZoneReports == nil {
			rep.ZoneReports = []dnsmanager.ZoneDiscoveryReport{}
		}
		if *jsonOut {
			if werr := writeJSONOut(out, rep); werr != nil && derr == nil {
				return werr
			}
			return derr
		}
		fmt.Fprintf(out, "DNS Discovery Run=%s Provider=%q OverallStatus=%s TotalRecords=%d (A=%d AAAA=%d CNAME=%d OTHER=%d)\n",
			rep.SyncRunID, rep.Provider, rep.OverallStatus, rep.TotalRecords, rep.ACount, rep.AAAACount, rep.CNAMECount, rep.OtherCount)
		fmt.Fprintf(out, "Reconciliation: matched=%d unmatched=%d ambiguous=%d ownership_unverified=%d authorized=%d missing_upstream=%d\n",
			rep.MatchedCount, rep.UnmatchedCount, rep.AmbiguousCount, rep.OwnershipUnverified, rep.AuthorizedCount, rep.MissingUpstream)
		for _, zr := range rep.ZoneReports {
			fmt.Fprintf(out, "  zone=%s id=%s status=%s complete=%v available=%v records=%d raw=%d dedup=%d pages=%d preserved_snapshot=%v err=%s\n",
				zr.Zone, zr.ZoneID, zr.Status, zr.Complete, zr.ProviderAvailable, zr.TotalRecords, zr.RawRecordsFetched, zr.DuplicatesRemoved, zr.PagesFetched, zr.PreservedPreviousSnapshot, zr.Error)
		}
		return derr

	case "inventory":
		rt, rerr := automation.NewRuntime(cfg, st)
		if rerr != nil {
			return rerr
		}
		defer rt.Close()
		filter := storage.DiscoveredDNSFilter{
			Zone:                   strings.TrimSpace(*zone),
			RecordClass:            strings.TrimSpace(*classFilter),
			State:                  strings.TrimSpace(*stateFilter),
			IncludeMissingUpstream: *includeMissing,
		}
		if visited["type"] {
			filter.RecordType = strings.TrimSpace(*recType)
		}
		recs, err := st.ListDiscoveredDNSRecords(filter)
		if err != nil {
			return err
		}
		if recs == nil {
			recs = []storage.DiscoveredDNSRecord{}
		}
		sum, serr := rt.DNSStatus(context.Background(), time.Now().UTC())
		if serr != nil {
			return serr
		}
		if sum.ZoneStatuses == nil {
			sum.ZoneStatuses = []storage.DNSZoneDiscoveryStatusRecord{}
		}
		if *jsonOut {
			return writeJSONOut(out, map[string]any{
				"summary":        sum,
				"zones":          sum.ZoneStatuses,
				"filtered_count": len(recs),
				"records":        recs,
			})
		}
		fmt.Fprintf(out, "DNS Inventory State=%s Provider=%q Discovered=%d Managed=%d MissingUpstream=%d Stale=%d (A=%d AAAA=%d CNAME=%d OTHER=%d)\n",
			sum.DiscoveryState, sum.Provider, sum.DiscoveredRecords, sum.ManagedRecords, sum.MissingUpstream, sum.StaleRecords,
			sum.ClassCounts[dnsmanager.RecordClassA], sum.ClassCounts[dnsmanager.RecordClassAAAA], sum.ClassCounts[dnsmanager.RecordClassCNAME], sum.ClassCounts[dnsmanager.RecordClassOther])
		if sum.DiscoveryReason != "" {
			fmt.Fprintf(out, "Reason: %s\n", sum.DiscoveryReason)
		}
		for _, zs := range sum.ZoneStatuses {
			fmt.Fprintf(out, "  zone=%s status=%s complete=%v total=%d matched=%d unmatched=%d ambiguous=%d unverified_owner=%d missing=%d last_success=%s err=%s\n",
				zs.Zone, zs.Status, zs.Complete, zs.TotalRecords, zs.MatchedCount, zs.UnmatchedCount, zs.AmbiguousCount, zs.OwnershipUnverifiedCount, zs.MissingUpstreamCount,
				formatTimeOrNever(zs.LastSuccessAt), zs.LastError)
		}
		if len(recs) == 0 {
			_, _ = io.WriteString(out, formatEmptyListMessage("Discovered DNS inventory", "run 'clivpn dns discover' or adjust filters"))
			return nil
		}
		for _, r := range recs {
			fmt.Fprintf(out, "%s | %-6s (class=%-5s) | %-28s -> %-24s | ttl=%d proxied=%v owner=%q ownership_verified=%v state=%s auth=%v stale=%v missing_upstream=%v id=%s rev=%.12s\n",
				r.Zone, r.RecordType, r.RecordClass, r.Name, r.Content, r.TTL, r.Proxied, r.OwnerTag,
				r.OwnershipVerified, r.InventoryState, r.Authorized, r.Stale, r.MissingUpstream, r.ProviderRecordID, r.RevisionHash)
		}
		return nil

	case "status":
		rt, rerr := automation.NewRuntime(cfg, st)
		if rerr != nil {
			return rerr
		}
		defer rt.Close()
		sum, serr := rt.DNSStatus(context.Background(), time.Now().UTC())
		if serr != nil {
			return serr
		}
		if sum.ZoneStatuses == nil {
			sum.ZoneStatuses = []storage.DNSZoneDiscoveryStatusRecord{}
		}
		outObj := map[string]any{
			"enabled":                  cfg.DNSManager.Enabled,
			"provider":                 cfg.DNSManager.Provider,
			"allowed_zones":            cfg.DNSManager.AllowedZones,
			"allow_wildcard_perms":     cfg.DNSManager.AllowWildcardPerms,
			"endpoints_count":          sum.EndpointsCount,
			"managed_records":          sum.ManagedRecords,
			"discovered_records":       sum.DiscoveredRecords,
			"missing_upstream_records": sum.MissingUpstream,
			"stale_records":            sum.StaleRecords,
			"active_locks":             sum.ActiveLocks,
			"discovery_state":          sum.DiscoveryState,
			"discovery_reason":         sum.DiscoveryReason,
			"discovery_executed":       sum.DiscoveryExecuted,
			"provider_available":       sum.ProviderAvailable,
			"verified_zero":            sum.VerifiedZero,
			"stale":                    sum.Stale,
			"last_attempt_at":          sum.LastAttemptAt,
			"last_success_at":          sum.LastSuccessAt,
			"class_counts":             sum.ClassCounts,
			"reconciliation_counts":    sum.ReconciliationCount,
			"zone_statuses":            sum.ZoneStatuses,
		}
		if *jsonOut {
			return writeJSONOut(out, outObj)
		}
		fmt.Fprintf(out, "DNS Manager Enabled=%v Provider=%q Zones=%v Endpoints=%d ManagedRecords=%d DiscoveredRecords=%d DiscoveryState=%s ActiveLocks=%d\n",
			cfg.DNSManager.Enabled, cfg.DNSManager.Provider, cfg.DNSManager.AllowedZones,
			sum.EndpointsCount, sum.ManagedRecords, sum.DiscoveredRecords, sum.DiscoveryState, sum.ActiveLocks)
		fmt.Fprintf(out, "Discovery: executed=%v provider_available=%v verified_zero=%v stale=%v missing_upstream=%d reason=%s\n",
			sum.DiscoveryExecuted, sum.ProviderAvailable, sum.VerifiedZero, sum.Stale, sum.MissingUpstream, sum.DiscoveryReason)
		fmt.Fprintf(out, "Classes: A=%d AAAA=%d CNAME=%d OTHER=%d | Reconcile: matched=%d unmatched=%d ambiguous=%d ownership_unverified=%d authorized=%d\n",
			sum.ClassCounts[dnsmanager.RecordClassA], sum.ClassCounts[dnsmanager.RecordClassAAAA], sum.ClassCounts[dnsmanager.RecordClassCNAME], sum.ClassCounts[dnsmanager.RecordClassOther],
			sum.ReconciliationCount[storage.DNSInventoryMatched], sum.ReconciliationCount[storage.DNSInventoryUnmatched], sum.ReconciliationCount[storage.DNSInventoryAmbiguous],
			sum.ReconciliationCount["ownership_unverified"], sum.ReconciliationCount["authorized"])
		for _, zs := range sum.ZoneStatuses {
			fmt.Fprintf(out, "  zone=%s status=%s complete=%v available=%v total=%d pages=%d last_success=%s err=%s\n",
				zs.Zone, zs.Status, zs.Complete, zs.ProviderAvailable, zs.TotalRecords, zs.PagesFetched, formatTimeOrNever(zs.LastSuccessAt), zs.LastError)
		}
		return nil

	case "endpoints":
		eps, err := st.ListServiceEndpoints()
		if err != nil {
			return err
		}
		if eps == nil {
			eps = []storage.ServiceEndpointRecord{}
		}
		if *jsonOut {
			return writeJSONOut(out, eps)
		}
		if len(eps) == 0 {
			_, _ = io.WriteString(out, formatEmptyListMessage("DNS service endpoints", "use 'clivpn dns register-endpoint' or sync from 3x-ui"))
			return nil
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
		if recs == nil {
			recs = []storage.ManagedDNSRecord{}
		}
		if *jsonOut {
			return writeJSONOut(out, recs)
		}
		if len(recs) == 0 {
			_, _ = io.WriteString(out, formatEmptyListMessage("Managed DNS records", "records appear after endpoint verification or recovery"))
			return nil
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
	const n8nUsage = "usage: clivpn n8n <setup|status|validate|install-templates|workflows|outbox|requeue|flush> [flags]\n"
	if len(args) == 0 {
		args = []string{"status"}
	}
	sub := args[0]
	if isHelpArg(sub) {
		_, _ = io.WriteString(out, n8nUsage)
		return nil
	}
	rest := args[1:]

	fs := flag.NewFlagSet("n8n "+sub, flag.ContinueOnError)
	fs.SetOutput(out)
	cfgFlag := fs.String("config", "", "config path")
	dirFlag := fs.String("dir", "", "n8n workflow templates dir")
	deployFlag := fs.Bool("deploy", false, "deploy or start dedicated n8n container with operator confirmation")
	installFlag := fs.Bool("install", false, "install/converge bundled workflows onto configured n8n instance")
	overwriteDrift := fs.Bool("overwrite-drift", false, "overwrite drifted CLIVPN-managed workflows")
	overwriteFlag := fs.Bool("overwrite", false, "overwrite customized templates when running install-templates")
	containerFlag := fs.String("container", "", "dedicated n8n container name override")
	baseURLFlag := fs.String("base-url", "", "n8n base URL override")
	actorFlag := fs.String("actor", "cli-operator", "operator identity")
	yesFlag := fs.Bool("yes", false, "approve container deployment without prompt")
	setupOwnerFlag := fs.Bool("setup-owner", false, "initialize local n8n owner account over loopback")
	skipOwnerFlag := fs.Bool("skip-owner-setup", false, "skip automatic n8n owner account bootstrap during --deploy")
	ownerEmailFlag := fs.String("owner-email", "", "initial n8n owner email (default admin@clivpn.local)")
	ownerCredsFlag := fs.String("owner-creds-file", "", "path to store 0600 n8n owner credentials file")
	skipReloadFlag := fs.Bool("skip-reload", false, "skip restarting clivpn daemon before callback reachability check")
	idFlag := fs.String("id", "", "target outbox ID to requeue")
	allFlag := fs.Bool("all", false, "requeue all dead-lettered outbox items up to --limit")
	workflowFlag := fs.String("workflow", "", "filter by canonical workflow name")
	limitFlag := fs.Int("limit", 50, "maximum outbox batch size")
	flushFlag := fs.Bool("flush", false, "attempt bounded outbox dispatch after requeue")
	jsonOut := fs.Bool("json", false, "output JSON")
	reordered := reorderFlagsAndPositional(rest, map[string]bool{
		"config": true, "dir": true, "container": true, "base-url": true,
		"actor": true, "owner-email": true, "owner-creds-file": true,
		"id": true, "workflow": true, "limit": true,
	})
	if shown, err := parseFlagsOrHelp(fs, reordered, out, n8nUsage); err != nil || shown {
		return err
	}
	visited := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })

	cfgPath := config.Path(*cfgFlag)

	if sub == "validate" {
		targetDir := ""
		if visited["dir"] {
			targetDir = *dirFlag
		} else {
			repoDir := filepath.Join("deploy", "n8n")
			cfgN8NDir := filepath.Join(filepath.Dir(cfgPath), "n8n")
			switch {
			case orchestration.HasAllBundledTemplates(repoDir):
				targetDir = repoDir
			case orchestration.HasAllBundledTemplates(cfgN8NDir):
				targetDir = cfgN8NDir
			default:
				targetDir = "" // embedded bundle
			}
		}
		reports, err := orchestration.ValidateWorkflowTemplates(targetDir)
		if *jsonOut {
			_ = writeJSONOut(out, map[string]any{"valid": err == nil, "dir": targetDir, "templates": reports, "error": errString(err)})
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

	if sub == "install-templates" {
		targetDir := filepath.Join(filepath.Dir(cfgPath), "n8n")
		if visited["dir"] && strings.TrimSpace(*dirFlag) != "" {
			targetDir = strings.TrimSpace(*dirFlag)
		}
		res, err := orchestration.InstallBundledTemplates(targetDir, *overwriteFlag || *overwriteDrift)
		if *jsonOut {
			_ = writeJSONOut(out, map[string]any{"ok": err == nil, "result": res, "error": errString(err)})
			return err
		}
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "n8n templates installed in %s (written=%d updated=%d current=%d kept=%d)\n",
			res.Dir, len(res.Written), len(res.Updated), len(res.Current), len(res.Kept))
		return nil
	}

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
		return runN8NSetupWithOpts(out, cfg, cfgPath, st, n8nSetupCLIOptions{
			Dir:               *dirFlag,
			DirExplicit:       visited["dir"],
			ContainerOverride: *containerFlag,
			BaseURLOverride:   *baseURLFlag,
			Actor:             *actorFlag,
			Deploy:            *deployFlag,
			Install:           *installFlag,
			OverwriteDrift:    *overwriteDrift,
			Yes:               *yesFlag,
			JSONOut:           *jsonOut,
			SetupOwner:        *setupOwnerFlag,
			SkipOwnerSetup:    *skipOwnerFlag,
			OwnerEmail:        *ownerEmailFlag,
			OwnerCredsFile:    *ownerCredsFlag,
			SkipReload:        *skipReloadFlag,
		})

	case "status":
		h := rt.N8NHealth(context.Background())
		if *jsonOut {
			return writeJSONOut(out, h)
		}
		fmt.Fprintf(out, "n8n Enabled=%v Paused=%v Reachable=%v BaseURL=%q Schema=%s BundledWF=%s OutboxQueued=%d PriorityQueued=%d CoalescedTotal=%d DeadLetter=%d VersionMismatches=%d Error=%s\n",
			h.Enabled, h.Paused, h.Reachable, h.BaseURL, h.SchemaVersion, h.BundledWorkflowVersion,
			h.OutboxQueued, h.OutboxPriorityQueued, h.OutboxCoalescedTotal, h.OutboxDeadLetter, h.WorkflowVersionMismatches, h.Error)
		return nil

	case "workflows":
		execs, err := st.ListWorkflowExecutions(30)
		if err != nil {
			return err
		}
		if execs == nil {
			execs = []storage.WorkflowExecutionRecord{}
		}
		if *jsonOut {
			return writeJSONOut(out, execs)
		}
		if len(execs) == 0 {
			_, _ = io.WriteString(out, formatEmptyListMessage("n8n workflow executions", "executions appear once workflows trigger"))
			return nil
		}
		for _, w := range execs {
			fmt.Fprintf(out, "%s | %-28s | %-10s | event=%-26s | wf_ver=%-6s | op=%s\n",
				w.ExecutionID, w.WorkflowName, w.Status, w.EventType, w.WorkflowVersion, w.OperationID)
		}
		return nil

	case "outbox":
		items, err := st.ListOutbox(30)
		if err != nil {
			return err
		}
		if items == nil {
			items = []storage.AutomationOutboxRecord{}
		}
		if *jsonOut {
			return writeJSONOut(out, items)
		}
		if len(items) == 0 {
			_, _ = io.WriteString(out, formatEmptyListMessage("n8n outbox", "no queued or dispatched items"))
			return nil
		}
		for _, it := range items {
			fmt.Fprintf(out, "%s | %-28s | %-11s | prio=%d | coalesced=%d | retries=%d/%d | event=%s | wf_ver=%s | err=%s\n",
				it.OutboxID, it.WorkflowName, it.Status, it.Priority, it.CoalescedCount, it.RetryCount, it.MaxRetries, it.EventType, it.WorkflowVersion, it.LastError)
		}
		return nil

	case "requeue":
		if rt.N8N == nil {
			return fmt.Errorf("n8n client is unavailable")
		}
		var requeued int
		if strings.TrimSpace(*idFlag) != "" {
			ok, rerr := rt.N8N.RequeueDeadLetter(strings.TrimSpace(*idFlag), *actorFlag)
			if rerr != nil {
				return rerr
			}
			if ok {
				requeued = 1
			}
		} else {
			if !*allFlag && strings.TrimSpace(*workflowFlag) == "" {
				*allFlag = true
			}
			n, rerr := rt.N8N.RequeueAllDeadLetters(*limitFlag, *workflowFlag, *actorFlag)
			if rerr != nil {
				return rerr
			}
			requeued = n
		}
		var sentCount, deferredCount, deadLetter int
		var flushErr error
		if *flushFlag && requeued > 0 {
			sentCount, deferredCount, deadLetter, flushErr = rt.N8N.ProcessOutboxOnce(context.Background(), *limitFlag)
		}
		if *jsonOut {
			_ = writeJSONOut(out, map[string]any{
				"requeued":    requeued,
				"flushed":     *flushFlag,
				"sent":        sentCount,
				"deferred":    deferredCount,
				"dead_letter": deadLetter,
				"flush_error": errString(flushErr),
			})
			return flushErr
		}
		fmt.Fprintf(out, "Requeued %d dead-letter n8n outbox item(s)\n", requeued)
		if *flushFlag {
			fmt.Fprintf(out, "Flush result: sent=%d deferred=%d dead_letter=%d err=%s\n",
				sentCount, deferredCount, deadLetter, errString(flushErr))
		}
		return flushErr

	case "flush":
		if rt.N8N == nil {
			return fmt.Errorf("n8n client is unavailable")
		}
		sentCount, deferredCount, deadLetter, ferr := rt.N8N.ProcessOutboxOnce(context.Background(), *limitFlag)
		if *jsonOut {
			_ = writeJSONOut(out, map[string]any{
				"sent":        sentCount,
				"deferred":    deferredCount,
				"dead_letter": deadLetter,
				"error":       errString(ferr),
			})
			return ferr
		}
		fmt.Fprintf(out, "n8n outbox flush: sent=%d deferred=%d dead_letter=%d err=%s\n",
			sentCount, deferredCount, deadLetter, errString(ferr))
		return ferr

	default:
		return fmt.Errorf("unknown n8n subcommand %q", sub)
	}
}

type n8nSetupCLIOptions struct {
	Dir               string
	DirExplicit       bool
	ContainerOverride string
	BaseURLOverride   string
	Actor             string
	Deploy            bool
	Install           bool
	OverwriteDrift    bool
	Yes               bool
	JSONOut           bool
	SetupOwner        bool
	SkipOwnerSetup    bool
	OwnerEmail        string
	OwnerCredsFile    string
	SkipReload        bool
}

func runN8NSetupCLI(
	out io.Writer,
	cfg *config.Config,
	cfgPath string,
	st *storage.Store,
	dir, containerOverride, baseURLOverride, actor string,
	deploy, install, overwriteDrift, yes, jsonOut bool,
) error {
	return runN8NSetupWithOpts(out, cfg, cfgPath, st, n8nSetupCLIOptions{
		Dir:               dir,
		DirExplicit:       strings.TrimSpace(dir) != "",
		ContainerOverride: containerOverride,
		BaseURLOverride:   baseURLOverride,
		Actor:             actor,
		Deploy:            deploy,
		Install:           install,
		OverwriteDrift:    overwriteDrift,
		Yes:               yes,
		JSONOut:           jsonOut,
	})
}

func runN8NSetupWithOpts(
	out io.Writer,
	cfg *config.Config,
	cfgPath string,
	st *storage.Store,
	opts n8nSetupCLIOptions,
) error {
	nCfg := cfg.N8N
	if strings.TrimSpace(opts.ContainerOverride) != "" {
		nCfg.ContainerName = strings.TrimSpace(opts.ContainerOverride)
	}
	if strings.TrimSpace(opts.BaseURLOverride) != "" {
		nCfg.BaseURL = strings.TrimSpace(opts.BaseURLOverride)
	}

	explicitDir := ""
	if opts.DirExplicit {
		explicitDir = opts.Dir
	}
	dir := resolveN8NTemplatesDir(explicitDir, nCfg.TemplateDir, cfgPath)

	var progress orchestration.ProgressFunc
	var streamOut io.Writer
	if !opts.JSONOut {
		progress = func(stage, detail string) {
			fmt.Fprintf(out, "  [%s] %s\n", stage, detail)
		}
		streamOut = out
	}

	detCtx, detCancel := context.WithTimeout(context.Background(), 15*time.Second)
	detectedContainer, detectedRunning := orchestration.DetectDedicatedN8NContainer(detCtx, nil, nCfg.ContainerName)
	detCancel()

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
			if opts.Install {
				nCfg.Enabled = true
			}
		}
	}

	var tplRes *orchestration.TemplateInstallResult
	if (opts.Deploy || opts.Install) && (!opts.DirExplicit || !pathExists(dir) || !orchestration.HasAllBundledTemplates(dir)) {
		installed, terr := orchestration.InstallBundledTemplates(dir, false)
		tplRes = &installed
		if terr != nil {
			errMsg := orchestration.RedactString(terr.Error())
			if opts.JSONOut {
				_ = writeJSONOut(out, map[string]any{
					"ok":                 false,
					"error":              errMsg,
					"detected_container": detectedContainer,
					"detected_running":   detectedRunning,
					"templates":          tplRes,
				})
				return terr
			}
			return terr
		}
	}

	var deployRes *orchestration.DeployResult
	configChanged := false
	if opts.Deploy {
		if !opts.Yes {
			return fmt.Errorf("deploying dedicated n8n container requires --yes (operator approval)")
		}
		if strings.TrimSpace(nCfg.BaseURL) == "" {
			nCfg.BaseURL = orchestration.DefaultDedicatedBaseURL
		}
		nCfg.Management = "docker"
		if isLoopbackRawURL(nCfg.BaseURL) {
			nCfg.AllowInsecureLoopback = true
		}
		if strings.TrimSpace(nCfg.ContainerName) == "" {
			nCfg.ContainerName = "clivpn-n8n"
		}
		nCfg.TemplateDir = dir

		d, derr := orchestration.DeployDedicated(context.Background(), nCfg, orchestration.DeployOptions{
			Dir:              dir,
			Actor:            opts.Actor,
			Progress:         progress,
			StreamOutput:     streamOut,
			PullStartTimeout: 10 * time.Minute,
			ReadyTimeout:     180 * time.Second,
		})
		deployRes = &d
		if d.SigningSecret != "" && d.Started {
			secretPath := filepath.Join(filepath.Dir(cfgPath), "n8n_signing.secret")
			if werr := os.WriteFile(secretPath, []byte(d.SigningSecret+"\n"), 0o600); werr != nil {
				return fmt.Errorf("save n8n signing secret: %w", werr)
			}
			nCfg.SigningSecretFile = secretPath
		}
		if derr != nil || !d.OK() {
			errMsg := d.FirstError()
			if derr != nil {
				errMsg = orchestration.RedactString(derr.Error())
			}
			if opts.JSONOut {
				_ = writeJSONOut(out, map[string]any{
					"ok":                 false,
					"error":              errMsg,
					"detected_container": detectedContainer,
					"detected_running":   detectedRunning,
					"templates":          tplRes,
					"deploy":             deployRes,
				})
			} else {
				fmt.Fprintf(out, "n8n Deploy Failed (%s):\n", errMsg)
				for _, s := range d.Steps {
					fmt.Fprintf(out, "  [%s] %s: %s\n", strings.ToUpper(s.Status), s.Title, s.Detail)
				}
			}
			if derr != nil {
				return derr
			}
			return fmt.Errorf("dedicated n8n deployment failed: %s", errMsg)
		}

		nCfg.Enabled = true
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
		reloaded, rerr := config.Load(cfgPath)
		if rerr != nil {
			return fmt.Errorf("reload config after deploy: %w", rerr)
		}
		*cfg = *reloaded
		nCfg = cfg.N8N
		configChanged = true
		opts.Install = true
		if !opts.SkipOwnerSetup {
			opts.SetupOwner = true
		}
	} else if opts.Install && detectedRunning && nCfg.Management == "docker" && (!cfg.N8N.Enabled || cfg.N8N.Management != "docker" || nCfg.TemplateDir == "") {
		nCfg.TemplateDir = dir
		cfg.N8N = nCfg
		trueVal := true
		cfg.Operator.N8N = &config.OperatorN8NConfig{Enabled: &trueVal, URL: nCfg.BaseURL}
		if err := config.Validate(cfg); err == nil {
			if err := config.Save(cfgPath, cfg); err == nil {
				if reloaded, rerr := config.Load(cfgPath); rerr == nil {
					*cfg = *reloaded
					nCfg = cfg.N8N
					configChanged = true
				}
			}
		}
	}

	if !opts.Deploy && opts.Install && dir != "" && strings.TrimSpace(nCfg.TemplateDir) == "" {
		nCfg.TemplateDir = dir
	}

	willReload := runtime.GOOS == "linux" && !opts.SkipReload && configChanged && nCfg.Management == "docker" && systemdServiceActive("clivpn")
	mgr, merr := orchestration.NewWorkflowManager(nCfg, nil)
	if merr != nil && opts.Install {
		return fmt.Errorf("n8n workflow manager required for --install: %w", merr)
	}

	setupCtx, setupCancel := context.WithTimeout(context.Background(), 8*time.Minute)
	rep := orchestration.RunSetup(setupCtx, nCfg, st, mgr, orchestration.SetupOptions{
		Install:            opts.Install,
		OverwriteDrift:     opts.OverwriteDrift,
		Actor:              opts.Actor,
		RegistrationWait:   90 * time.Second,
		ReadyWait:          180 * time.Second,
		Progress:           progress,
		SkipCallbackProbe:  willReload,
		WorkflowRetries:    3,
		WorkflowRetryDelay: 3 * time.Second,
		WorkflowTimeout:    2 * time.Minute,
	})
	setupCancel()

	var (
		ownerRes *orchestration.OwnerSetupResult
		ownerErr error
	)
	if opts.SetupOwner && !opts.SkipOwnerSetup && rep.Version != "" {
		credsPath := strings.TrimSpace(opts.OwnerCredsFile)
		if credsPath == "" {
			credsPath = filepath.Join(dir, "secrets", "owner_credentials")
		}
		oCtx, oCancel := context.WithTimeout(context.Background(), 30*time.Second)
		or, oerr := orchestration.EnsureOwnerAccount(oCtx, orchestration.OwnerSetupOptions{
			BaseURL:         nCfg.BaseURL,
			CredentialsFile: credsPath,
			Email:           opts.OwnerEmail,
			Progress:        progress,
		})
		oCancel()
		ownerRes = &or
		ownerErr = oerr
		if oerr == nil {
			if or.Status == "created" {
				auditN8NOwnerInitialized(st, opts.Actor, or)
			}
			rep.Findings = removeFindingByCode(rep.Findings, "owner-account-missing")
			refreshSecurityStepStatus(&rep, "")
		}
	}

	var cbVerified *bool
	if willReload {
		_, _, _, rerr := systemctlRestartOrStart("clivpn", false)
		if rerr == nil {
			if dm, ok := mgr.(*orchestration.DockerCLIManager); ok {
				cbCtx, cbCancel := context.WithTimeout(context.Background(), 25*time.Second)
				okCB, cbFindings := orchestration.VerifyCallbackReachability(cbCtx, nCfg, dm, 20*time.Second, progress)
				cbCancel()
				cbVerified = &okCB
				updateSecurityStepAfterCallback(&rep, cbFindings)
			}
		} else {
			rep.Findings = append(rep.Findings, orchestration.SetupFinding{
				Severity: orchestration.FindingRecommended,
				Code:     "daemon-reload-failed",
				Message:  orchestration.RedactString(rerr.Error()),
			})
		}
	} else if !opts.Deploy && !opts.Install && !opts.SetupOwner && runtime.GOOS == "linux" && nCfg.Management == "docker" {
		if dm, ok := mgr.(*orchestration.DockerCLIManager); ok && systemdServiceActive("clivpn") {
			cbCtx, cbCancel := context.WithTimeout(context.Background(), 20*time.Second)
			okCB, cbFindings := orchestration.VerifyCallbackReachability(cbCtx, nCfg, dm, 15*time.Second, progress)
			cbCancel()
			cbVerified = &okCB
			if okCB {
				rep.Findings = removeFindingByCode(rep.Findings, "callback-unreachable")
				rep.Findings = removeFindingByCode(rep.Findings, "callback-listener-missing")
			} else {
				updateSecurityStepAfterCallback(&rep, cbFindings)
			}
		}
	}

	mutating := opts.Deploy || opts.Install || opts.SetupOwner
	overallOK := rep.OK && ownerErr == nil && (deployRes == nil || deployRes.OK())
	errSummary := ""
	if !overallOK && mutating {
		if ownerErr != nil {
			errSummary = orchestration.RedactString(ownerErr.Error())
		} else {
			errSummary = firstFailedSetupDetail(rep)
		}
	}

	if opts.JSONOut {
		_ = writeJSONOut(out, map[string]any{
			"ok":                 overallOK,
			"error":              errSummary,
			"detected_container": detectedContainer,
			"detected_running":   detectedRunning,
			"templates":          tplRes,
			"deploy":             deployRes,
			"setup":              rep,
			"owner":              ownerRes,
			"callback_verified":  cbVerified,
		})
		if mutating && !overallOK {
			return fmt.Errorf("n8n setup failed: %s", errSummary)
		}
		return nil
	}

	fmt.Fprintf(out, "n8n Zero-Touch Setup (mode=%s min_version=%s detected_container=%q running=%v ok=%v)\n",
		rep.Mode, rep.MinSupportedVersion, detectedContainer, detectedRunning, overallOK)
	if deployRes != nil {
		fmt.Fprintf(out, "Deploy: dir=%s base_url=%s started=%v ready=%v compose_written=%v key_generated=%v\n",
			deployRes.Dir, deployRes.BaseURL, deployRes.Started, deployRes.Ready, deployRes.ComposeFileWritten, deployRes.EncryptionKeyGenerated)
	}
	if ownerRes != nil {
		fmt.Fprintf(out, "Owner: status=%s email=%s creds_file=%s (%s)\n",
			ownerRes.Status, ownerRes.Email, ownerRes.CredentialsFile, ownerRes.Detail)
	}
	if cbVerified != nil {
		fmt.Fprintf(out, "Callback Verified: %v\n", *cbVerified)
	}
	for _, s := range rep.Steps {
		fmt.Fprintf(out, "  [%s] %s: %s\n", strings.ToUpper(s.Status), s.Title, s.Detail)
	}
	for _, f := range rep.Findings {
		fmt.Fprintf(out, "  FINDING (%s/%s): %s\n", f.Severity, f.Code, f.Message)
	}
	for _, w := range rep.Workflows {
		fmt.Fprintf(out, "  WORKFLOW %-28s state=%-16s attempts=%d published=%v registered=%v %s\n",
			w.Name, w.State, w.Attempts, w.Published, w.Registered, w.Detail)
	}
	if mutating && !overallOK {
		return fmt.Errorf("n8n setup failed: %s", errSummary)
	}
	return nil
}

func resolveN8NTemplatesDir(explicit, configured, cfgPath string) string {
	if strings.TrimSpace(explicit) != "" {
		return strings.TrimSpace(explicit)
	}
	if strings.TrimSpace(configured) != "" {
		return strings.TrimSpace(configured)
	}
	repoDir := filepath.Join("deploy", "n8n")
	if orchestration.HasAllBundledTemplates(repoDir) {
		return repoDir
	}
	return filepath.Join(filepath.Dir(cfgPath), "n8n")
}

func systemdServiceActive(unit string) bool {
	if runtime.GOOS != "linux" {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", unit).Run() == nil
}

func systemdUnitInstalled(unit string) bool {
	if runtime.GOOS != "linux" {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "systemctl", "cat", unit).Run() == nil
}

func systemctlRestartOrStart(unit string, startIfInactive bool) (status, detail string, active bool, err error) {
	if runtime.GOOS != "linux" {
		return "inactive", "non-linux host; daemon service check skipped", false, nil
	}
	if systemdServiceActive(unit) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		out, rerr := exec.CommandContext(ctx, "systemctl", "restart", unit).CombinedOutput()
		if rerr != nil {
			return "warn", fmt.Sprintf("daemon restart failed (%v): %s", rerr, strings.TrimSpace(string(out))), false, rerr
		}
		return "ok", fmt.Sprintf("%s systemd service restarted", unit), true, nil
	}
	if startIfInactive && systemdUnitInstalled(unit) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		out, serr := exec.CommandContext(ctx, "systemctl", "start", unit).CombinedOutput()
		if serr != nil {
			return "warn", fmt.Sprintf("daemon start failed (%v): %s", serr, strings.TrimSpace(string(out))), false, serr
		}
		return "ok", fmt.Sprintf("%s systemd service started", unit), true, nil
	}
	return "inactive", fmt.Sprintf("systemd service %s inactive (start with 'systemctl start %s')", unit, unit), false, nil
}

func auditN8NOwnerInitialized(st *storage.Store, actor string, ownerRes orchestration.OwnerSetupResult) {
	if st == nil {
		return
	}
	if strings.TrimSpace(actor) == "" {
		actor = "clivpn"
	}
	_ = st.InsertAutomationAuditEvent(storage.AutomationAuditEvent{
		EventID:        fmt.Sprintf("aud-owner-%d", time.Now().UTC().UnixNano()),
		Actor:          actor,
		EventType:      "n8n_owner_initialized",
		Summary:        fmt.Sprintf("n8n owner account initialized over loopback for %s", ownerRes.Email),
		DetailRedacted: fmt.Sprintf("credentials_file=%s", ownerRes.CredentialsFile),
		CreatedAt:      time.Now().UTC(),
	})
}

func removeFindingByCode(findings []orchestration.SetupFinding, code string) []orchestration.SetupFinding {
	out := make([]orchestration.SetupFinding, 0, len(findings))
	for _, f := range findings {
		if f.Code == code {
			continue
		}
		out = append(out, f)
	}
	return out
}

func updateSecurityStepAfterCallback(rep *orchestration.SetupReport, cbFindings []orchestration.SetupFinding) {
	if rep == nil {
		return
	}
	for _, code := range []string{"callback-url-missing", "callback-url-invalid", "callback-url-differs", "callback-loopback-unreachable", "callback-probe-failed", "callback-unreachable", "callback-listener-missing"} {
		rep.Findings = removeFindingByCode(rep.Findings, code)
	}
	rep.Findings = append(rep.Findings, cbFindings...)
	refreshSecurityStepStatus(rep, "all checks passed (callback verified)")
}

func refreshSecurityStepStatus(rep *orchestration.SetupReport, okDetail string) {
	if rep == nil {
		return
	}
	if strings.TrimSpace(okDetail) == "" {
		okDetail = "all checks passed"
	}
	hasRec := false
	hasReq := false
	for _, f := range rep.Findings {
		switch f.Severity {
		case orchestration.FindingRequired:
			hasReq = true
		case orchestration.FindingRecommended:
			hasRec = true
		}
	}
	for i := range rep.Steps {
		if rep.Steps[i].ID != "security" {
			continue
		}
		switch {
		case hasReq:
			rep.Steps[i].Status = orchestration.StepFail
			rep.Steps[i].Detail = "a required security finding is open; fix it before any workflow change"
		case hasRec:
			rep.Steps[i].Status = orchestration.StepWarn
			rep.Steps[i].Detail = "all required checks passed; recommended hardening remains"
		default:
			rep.Steps[i].Status = orchestration.StepOK
			rep.Steps[i].Detail = okDetail
		}
	}
}

func firstFailedSetupDetail(rep orchestration.SetupReport) string {
	for _, s := range rep.Steps {
		if s.Status == orchestration.StepFail && strings.TrimSpace(s.Detail) != "" {
			return s.Title + ": " + orchestration.RedactString(s.Detail)
		}
	}
	for _, w := range rep.Workflows {
		if w.NeedsAttention && strings.TrimSpace(w.Detail) != "" {
			return w.Name + ": " + orchestration.RedactString(w.Detail)
		}
	}
	return "n8n setup checks did not pass"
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

func formatTimeOrNever(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.UTC().Format(time.RFC3339)
}
