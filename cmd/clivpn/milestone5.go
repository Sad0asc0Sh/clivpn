package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"clivpn/internal/ai"
	"clivpn/internal/automation"
	"clivpn/internal/config"
	"clivpn/internal/dnsmanager"
	"clivpn/internal/orchestration"
	"clivpn/internal/storage"
)

func buildMilestone5Runtime(cfg *config.Config, st *storage.Store) (*dnsmanager.Engine, *orchestration.Client, *automation.Orchestrator, error) {
	var provider dnsmanager.Provider
	switch strings.ToLower(strings.TrimSpace(cfg.DNSManager.Provider)) {
	case "mock":
		mp := dnsmanager.NewMockProvider(cfg.DNSManager.AllowedZones)
		// Hydrate seeded records from local registry so CLI/test mock state is consistent.
		if recs, err := st.ListManagedDNSRecords(); err == nil {
			for _, r := range recs {
				mp.SeedRecord(dnsmanager.DNSRecord{
					ID: r.ProviderRecordID, Zone: r.Zone, Name: r.Name, Type: r.RecordType,
					Content: r.Content, TTL: r.TTL, Proxied: r.Proxied, OwnerTag: r.OwnerTag,
				})
			}
		}
		provider = mp
	case "cloudflare":
		cf, err := dnsmanager.NewCloudflareProvider(dnsmanager.CloudflareConfig{
			BaseURL:               cfg.DNSManager.APIBaseURL,
			APIToken:              cfg.DNSManager.APIToken,
			APITokenEnv:           cfg.DNSManager.APITokenEnv,
			APITokenFile:          cfg.DNSManager.APITokenFile,
			AllowedZones:          cfg.DNSManager.AllowedZones,
			OwnerTag:              cfg.DNSManager.ManagedRecordOwner,
			AllowInsecureLoopback: cfg.DNSManager.AllowInsecureLoopback,
			Timeout:               time.Duration(cfg.DNSManager.VerifyTimeoutSeconds) * time.Second,
		})
		if err != nil {
			return nil, nil, nil, err
		}
		provider = cf
	}

	var dnsEng *dnsmanager.Engine
	if provider != nil {
		var authVer dnsmanager.AuthoritativeVerifier
		if len(cfg.DNSManager.AuthoritativeResolvers) > 0 || cfg.DNSManager.Provider == "cloudflare" {
			authVer = &dnsmanager.NetAuthoritativeVerifier{Resolvers: cfg.DNSManager.AuthoritativeResolvers}
		}
		hc := &dnsmanager.HTTPServiceHealthChecker{
			Timeout: time.Duration(cfg.DNSManager.VerifyTimeoutSeconds) * time.Second,
			UseTLS:  true,
		}
		pauseCheck := func() (bool, string, error) {
			p1, _ := st.Setting(automation.SettingAutomationPaused)
			p2, _ := st.Setting(automation.SettingDNSPaused)
			if p1 == "true" || p2 == "true" {
				return true, "paused via persistent operator control", nil
			}
			return false, "", nil
		}
		snapKey := cfg.Automation.SnapshotKeyPath
		if snapKey == "" {
			snapKey = filepath.Join(filepath.Dir(cfg.Storage.DBPath), "dns_snapshot.key")
		}
		dnsEng = dnsmanager.NewEngine(st, provider, authVer, hc, pauseCheck, dnsmanager.EngineConfig{
			Enabled:                    cfg.DNSManager.Enabled,
			AllowedZones:               cfg.DNSManager.AllowedZones,
			ManagedRecordOwner:         cfg.DNSManager.ManagedRecordOwner,
			SnapshotKeyPath:            snapKey,
			LockLeaseDuration:          time.Duration(cfg.DNSManager.LockLeaseSeconds) * time.Second,
			LockAcquireTimeout:         time.Duration(cfg.DNSManager.LockAcquireTimeoutSeconds) * time.Second,
			VerifyTimeout:              time.Duration(cfg.DNSManager.VerifyTimeoutSeconds) * time.Second,
			AllowSubdomainProvisioning: cfg.Automation.AllowSubdomainProvisioning,
		}, nil)
	}

	n8nClient, err := orchestration.NewClient(cfg.N8N, st, nil)
	if err != nil {
		n8nClient = nil
	}
	advisor := ai.New(ai.Config{
		Enabled:     cfg.AI.Enabled,
		APIBaseURL:  cfg.AI.APIBaseURL,
		APIKey:      cfg.AI.APIKey,
		Model:       cfg.AI.Model,
		Language:    cfg.AI.Language,
		DailyDigest: cfg.AI.DailyDigest,
		ProxyURL:    cfg.AI.ProxyURL,
	}, nil)

	orch := automation.NewOrchestrator(cfg, st, dnsEng, n8nClient, advisor, nil, nil)
	return dnsEng, n8nClient, orch, nil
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

	reordered := reorderFlagsAndPositional(rest, map[string]bool{
		"config": true, "scope": true, "actor": true, "reason": true,
		"service": true, "plan": true, "op": true, "mode": true,
	})
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	pos := fs.Args()

	cfg, st, err := loadAIOConfigAndStore(*cfgFlag)
	if err != nil {
		return err
	}
	defer st.Close()
	_, _, orch, err := buildMilestone5Runtime(cfg, st)
	if err != nil {
		return err
	}

	switch sub {
	case "status":
		state, err := orch.Status()
		if err != nil {
			return err
		}
		res := map[string]any{
			"enabled":                    cfg.Automation.Enabled,
			"mode":                       orch.CurrentMode(),
			"controlled_auto_authorized": cfg.Automation.ControlledAutoAuthorizedBy != "",
			"allow_subscription_rewrite": cfg.Automation.AllowSubscriptionRewrite,
			"dns_provider":               cfg.DNSManager.Provider,
			"n8n_enabled":                cfg.N8N.Enabled,
			"state":                      state,
		}
		if *jsonOut {
			return writeJSONOut(out, res)
		}
		fmt.Fprintf(out, "Automation Mode: %s | Enabled: %v | GlobalPaused: %v | DNSPaused: %v | N8NPaused: %v\nOpen Incidents: %d | Pending Plans: %d | Active Ops: %d | Frozen: %v\n",
			res["mode"], cfg.Automation.Enabled, state.GlobalPaused, state.DNSPaused, state.N8NPaused,
			state.OpenIncidents, state.PendingPlans, state.ActiveOperations, state.FrozenServices)
		return nil

	case "mode":
		m := *modeArg
		if m == "" && len(pos) > 0 {
			m = pos[0]
		}
		if m == "" {
			if *jsonOut {
				return writeJSONOut(out, map[string]string{"mode": orch.CurrentMode()})
			}
			fmt.Fprintln(out, orch.CurrentMode())
			return nil
		}
		if err := orch.SetMode(m, *actor); err != nil {
			return err
		}
		if *jsonOut {
			return writeJSONOut(out, map[string]string{"mode": orch.CurrentMode(), "actor": *actor})
		}
		fmt.Fprintf(out, "automation mode updated to %s\n", orch.CurrentMode())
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
		if err != nil {
			return err
		}
		if *jsonOut {
			return writeJSONOut(out, results)
		}
		fmt.Fprintf(out, "evaluated %d service endpoint(s)\n", len(results))
		return nil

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
	_, _, orch, err := buildMilestone5Runtime(cfg, st)
	if err != nil {
		return err
	}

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
		dnsEng, _, _, derr := buildMilestone5Runtime(cfg, st)
		if derr != nil {
			return derr
		}
		eps, _ := st.ListServiceEndpoints()
		type verifyRow struct {
			ServiceID    string `json:"service_id"`
			ZoneAllowed  bool   `json:"zone_allowed"`
			ProviderLive string `json:"provider_live,omitempty"`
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
				}
			}
			results = append(results, row)
		}
		if *jsonOut {
			return writeJSONOut(out, results)
		}
		for _, r := range results {
			fmt.Fprintf(out, "%s: zone_allowed=%v compat=%v live=%q err=%s\n", r.ServiceID, r.ZoneAllowed, r.CompatOK, r.ProviderLive, r.Error)
		}
		return nil

	case "register-endpoint":
		if *svcID == "" || *zone == "" || *name == "" || *dest == "" {
			return fmt.Errorf("--id, --zone, --name, and --dest are required")
		}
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
			ConfigRevision:     fmt.Sprintf("rev-%d", time.Now().Unix()),
			UpdatedAt:          time.Now().UTC(),
		}
		if err := st.UpsertServiceEndpoint(ep); err != nil {
			return err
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
	jsonOut := fs.Bool("json", false, "output JSON")
	reordered := reorderFlagsAndPositional(rest, map[string]bool{"config": true, "dir": true})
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

	cfg, st, err := loadAIOConfigAndStore(*cfgFlag)
	if err != nil {
		return err
	}
	defer st.Close()
	n8nClient, err := orchestration.NewClient(cfg.N8N, st, nil)
	if err != nil && sub != "workflows" && sub != "outbox" {
		return err
	}

	switch sub {
	case "status":
		h := n8nClient.HealthCheck(context.Background())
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
