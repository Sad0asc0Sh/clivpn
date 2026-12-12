package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"clivpn/internal/automation"
	"clivpn/internal/daemon"
	"clivpn/internal/storage"
)

const inventoryCLIUsage = `Usage: clivpn inventory <subcommand> [options]

Subcommands:
  status                            Show digital twin, DNS discovery, sync status, and dependency graph summary
  sync [--dry-run]                  Trigger read-only on-demand synchronization (panel, DNS, health, graph);
                                    --dry-run previews panel tombstones without writing
  drift                             Inspect detected configuration and dependency drift history
  inbounds                          List versioned inbound digital twins across panels and nodes
  inbound --node NODE --id ID       Inspect one inbound digital twin, edges, and revision history
  graph                             Inspect infrastructure dependency edges (Zone -> DNS -> Endpoint -> Inbound -> Listener -> Node)
  unmatched                         Inspect unmatched DNS records, unmatched inbounds, and ambiguous associations
  diagnose                          Explain why each record/inbound remains unmatched or uncertain
  coverage                          Per-resource monitoring coverage vs actual observations
  associate --record KEY --twin KEY  Record an operator-reviewed explicit record-to-inbound association
  associations                      List operator-reviewed associations
  unassociate --id ID               Remove one operator-reviewed association

Examples:
  clivpn inventory status [--config PATH] [--json]
  clivpn inventory sync [--scope all|panel|dns|health] [--force-full] [--json]
  clivpn inventory drift [--entity-type TYPE] [--zone ZONE] [--limit 20] [--json]
  clivpn inventory inbounds [--node master] [--objective gaming] [--json]
  clivpn inventory inbound --node master --id 1 [--history 10] [--json]
  clivpn inventory graph [--zone dgkkala.ir] [--ambiguous] [--json]
  clivpn inventory unmatched [--zone dgkkala.ir] [--node master] [--json]
`

var inventoryValueFlags = map[string]bool{
	"config":        true,
	"node":          true,
	"panel":         true,
	"id":            true,
	"inbound":       true,
	"objective":     true,
	"zone":          true,
	"state":         true,
	"history":       true,
	"scope":         true,
	"entity-type":   true,
	"limit":         true,
	"record":        true,
	"twin":          true,
	"service":       true,
	"reviewed-by":   true,
	"reason":        true,
	"since-minutes": true,
}

func runInventoryCLI(out io.Writer, args []string) error {
	if len(args) == 0 || isHelpArg(args[0]) {
		_, _ = io.WriteString(out, inventoryCLIUsage)
		return nil
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "status":
		return runInventoryStatusCLI(out, rest)
	case "sync":
		return runInventorySyncCLI(out, rest)
	case "drift":
		return runInventoryDriftCLI(out, rest)
	case "inbounds":
		return runInventoryInboundsCLI(out, rest)
	case "inbound":
		return runInventoryInboundCLI(out, rest)
	case "graph":
		return runInventoryGraphCLI(out, rest)
	case "unmatched":
		return runInventoryUnmatchedCLI(out, rest)
	case "diagnose":
		return runInventoryDiagnoseCLI(out, rest)
	case "coverage":
		return runInventoryCoverageCLI(out, rest)
	case "associate":
		return runInventoryAssociateCLI(out, rest)
	case "associations":
		return runInventoryAssociationsCLI(out, rest)
	case "unassociate":
		return runInventoryUnassociateCLI(out, rest)
	default:
		return fmt.Errorf("unknown inventory subcommand %q\n%s", sub, inventoryCLIUsage)
	}
}

func runInventoryStatusCLI(out io.Writer, args []string) error {
	fs := flag.NewFlagSet("inventory status", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgPath := fs.String("config", "", "config path")
	jsonOut := fs.Bool("json", false, "output json")
	usageText := "Usage: clivpn inventory status [--config PATH] [--json]\n"
	if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(args, inventoryValueFlags), out, usageText); err != nil {
		return err
	} else if shown {
		return nil
	}
	_, store, err := loadAIOConfigAndStore(*cfgPath)
	if err != nil {
		return err
	}
	defer store.Close()

	now := time.Now().UTC()
	rep, err := automation.BuildInfraInventoryReport(store, now)
	if err != nil {
		return err
	}
	dnsZones, err := store.ListZoneDiscoveryStatuses("")
	if err != nil {
		return err
	}
	dnsRecs, err := store.ListDiscoveredDNSRecords(storage.DiscoveredDNSFilter{IncludeMissingUpstream: true})
	if err != nil {
		return err
	}
	if *jsonOut {
		return writeJSONOut(out, map[string]any{
			"generated_at":         now,
			"discovery_executed":   len(dnsZones) > 0,
			"twin_sync_executed":   rep.TotalInboundRecords > 0,
			"discovered_dns_count": len(dnsRecs),
			"dns_zones":            dnsZones,
			"inventory":            rep,
		})
	}
	fmt.Fprintf(out, "Infrastructure Inventory Status (%s)\n", now.Format(time.RFC3339))
	if rep.TotalInboundRecords == 0 && len(dnsZones) == 0 {
		fmt.Fprintln(out, "  State: discovery and inbound twin sync have not persisted records yet")
		return nil
	}
	eps, err := store.ListServiceEndpoints()
	if err != nil {
		return err
	}
	managedRecs, err := store.ListManagedDNSRecords()
	if err != nil {
		return err
	}
	var zoneUnmatched, zoneAmbiguous, zoneMissing int
	for _, z := range dnsZones {
		zoneUnmatched += z.UnmatchedCount
		zoneAmbiguous += z.AmbiguousCount
		zoneMissing += z.MissingUpstreamCount
	}
	authorized, ownershipVerified := 0, 0
	for _, ep := range eps {
		if ep.Authorized {
			authorized++
		}
		if ep.OwnershipVerified {
			ownershipVerified++
		}
	}
	fmt.Fprintf(out, "  Panels/Nodes:         panels=%d nodes=%d\n", rep.PanelCount, rep.NodeCount)
	fmt.Fprintf(out, "  Inbound Twins:        current=%d total=%d enabled=%d disabled=%d stale=%d unique_names=%d duplicate_name_rows=%d protected=%d frozen=%d\n",
		rep.InboundCount, rep.TotalInboundRecords, rep.EnabledCount, rep.DisabledCount, rep.StaleInbounds,
		rep.UniqueInboundNames, rep.DuplicateInboundRows, rep.ProtectedInbounds, rep.FrozenInbounds)
	fmt.Fprintf(out, "  Subscription:         eligible=%d excluded=%d disabled=%d unknown=%d | client attachments=%d in %d inbounds (per-inbound, unique clients unknown)\n",
		rep.SubEligibleInbounds, rep.SubExcludedInbounds, rep.DisabledCount, rep.SubEligibilityUnknown,
		rep.ClientAttachments, rep.ClientAttachmentsKnown)
	fmt.Fprintf(out, "  Objective Split:      speed=%d gaming=%d unknown=%d\n", rep.SpeedInbounds, rep.GamingInbounds, rep.UnknownObjectiveCnt)
	fmt.Fprintf(out, "  DNS Discovery:        zones=%d records=%d record_level_unmatched=%d ambiguous=%d missing_upstream=%d\n",
		len(dnsZones), len(dnsRecs), zoneUnmatched, zoneAmbiguous, zoneMissing)
	fmt.Fprintf(out, "  Registry Reconciliation: endpoints=%d authorized=%d ownership_verified=%d managed_records=%d\n",
		len(eps), authorized, ownershipVerified, len(managedRecs))
	fmt.Fprintf(out, "  Graph Association:    edges=%d graph_verified=%d ambiguous=%d unmatched_dns=%d unmatched_inbounds=%d unmatched_stale=%d\n",
		rep.EdgeCount, rep.VerifiedEdges, rep.AmbiguousCount, rep.UnmatchedDNSCount, rep.UnmatchedInboundCnt, rep.StaleUnmatchedInboundCnt)
	fmt.Fprintf(out, "  Authorized Resources: protected_inbounds=%d frozen_services=%d\n", rep.ProtectedInbounds, rep.FrozenInbounds)
	fmt.Fprintln(out, "  Note: graph_verified counts evidence-backed dependency edges, not verified service ownership; authorization is reported under Registry Reconciliation.")
	for _, z := range dnsZones {
		fmt.Fprintf(out, "    DNS Zone %-14s status=%s complete=%v records=%d matched=%d unmatched=%d ambiguous=%d last_success=%s\n",
			z.Zone, z.Status, z.Complete, z.TotalRecords, z.MatchedCount, z.UnmatchedCount, z.AmbiguousCount, formatTimeOrNever(z.LastSuccessAt))
	}
	return nil
}

func runInventoryInboundsCLI(out io.Writer, args []string) error {
	fs := flag.NewFlagSet("inventory inbounds", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgPath := fs.String("config", "", "config path")
	nodeID := fs.String("node", "", "filter by node id")
	panelID := fs.String("panel", "", "filter by panel id")
	objective := fs.String("objective", "", "filter by objective (speed|gaming)")
	includeStale := fs.Bool("include-stale", true, "include stale or missing-upstream twins")
	jsonOut := fs.Bool("json", false, "output json")
	usageText := "Usage: clivpn inventory inbounds [--node NODE] [--panel PANEL] [--objective speed|gaming] [--include-stale=true|false] [--config PATH] [--json]\n"
	if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(args, inventoryValueFlags), out, usageText); err != nil {
		return err
	} else if shown {
		return nil
	}
	obj := strings.ToLower(strings.TrimSpace(*objective))
	if obj != "" && obj != "speed" && obj != "gaming" {
		return fmt.Errorf("invalid --objective %q (expected speed or gaming)", *objective)
	}
	_, store, err := loadAIOConfigAndStore(*cfgPath)
	if err != nil {
		return err
	}
	defer store.Close()

	twins, err := store.ListInboundDigitalTwins(storage.InboundTwinFilter{
		NodeID:         strings.TrimSpace(*nodeID),
		PanelID:        strings.TrimSpace(*panelID),
		ObjectiveClass: obj,
		IncludeStale:   *includeStale,
	})
	if err != nil {
		return err
	}
	if *jsonOut {
		return writeJSONOut(out, map[string]any{
			"count":    len(twins),
			"inbounds": twins,
		})
	}
	if len(twins) == 0 {
		fmt.Fprint(out, formatEmptyListMessage("Inbound digital twins", "run daemon sync or check filters"))
		return nil
	}
	fmt.Fprintf(out, "Inbound Digital Twins (%d):\n", len(twins))
	for _, tw := range twins {
		ports := strconv.Itoa(int(tw.ListenerPort))
		if tw.AdvertisedPort > 0 && tw.AdvertisedPort != tw.ListenerPort {
			ports = fmt.Sprintf("%d(pub:%d)", tw.ListenerPort, tw.AdvertisedPort)
		}
		hosts := strings.Join(tw.PublicHostnames, ",")
		if hosts == "" {
			hosts = "-"
		}
		clients := "unknown"
		if tw.ClientCountKnown {
			clients = fmt.Sprintf("%d/%d", tw.ActiveClientCount, tw.ClientCount)
		}
		fmt.Fprintf(out, "  node=%-10s id=%-4d rev=%-3d enable=%-5v upstream=%-5v stale=%-5v obj=%-6s proto=%s/%s/%s port=%-12s prot=%-5v frozen=%-5v dns=%d clients=%s name=%q hosts=%s\n",
			tw.NodeID, tw.InboundID, tw.RevisionNumber, tw.Enable, tw.PresentUpstream, tw.Stale,
			tw.ObjectiveClass, tw.Protocol, invOrDash(tw.Transport), invOrDash(tw.Security),
			ports, tw.Protected, tw.Frozen, len(tw.RelatedRecordKeys), clients, tw.DisplayName, hosts)
	}
	return nil
}

func runInventoryInboundCLI(out io.Writer, args []string) error {
	fs := flag.NewFlagSet("inventory inbound", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgPath := fs.String("config", "", "config path")
	nodeID := fs.String("node", "", "node id")
	panelID := fs.String("panel", "", "panel id (optional disambiguation)")
	inboundID := fs.Int("id", 0, "inbound id")
	historyLimit := fs.Int("history", 10, "maximum revision history rows")
	jsonOut := fs.Bool("json", false, "output json")
	usageText := "Usage: clivpn inventory inbound --node NODE --id ID [--panel PANEL] [--history 10] [--config PATH] [--json]\n"
	if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(args, inventoryValueFlags), out, usageText); err != nil {
		return err
	} else if shown {
		return nil
	}
	if *inboundID <= 0 {
		return fmt.Errorf("--id must be a positive inbound id\n%s", usageText)
	}
	_, store, err := loadAIOConfigAndStore(*cfgPath)
	if err != nil {
		return err
	}
	defer store.Close()

	tw, found, err := resolveInventoryInboundTwin(store, strings.TrimSpace(*panelID), strings.TrimSpace(*nodeID), *inboundID)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("inbound digital twin not found (node=%q id=%d)", strings.TrimSpace(*nodeID), *inboundID)
	}
	edges, err := store.ListInfraDependencyEdges(storage.InfraEdgeFilter{TwinKey: tw.TwinKey})
	if err != nil {
		return err
	}
	hist, err := store.ListInboundRevisionHistory(tw.TwinKey, *historyLimit)
	if err != nil {
		return err
	}
	if *jsonOut {
		return writeJSONOut(out, map[string]any{
			"twin":    tw,
			"edges":   edges,
			"history": hist,
		})
	}
	fmt.Fprintf(out, "Inbound Digital Twin: %s (node=%s id=%d panel=%s)\n", tw.TwinKey, tw.NodeID, tw.InboundID, tw.PanelID)
	fmt.Fprintf(out, "  Display Name:     %s (remark=%q tag=%q)\n", tw.DisplayName, tw.OriginalRemark, tw.Tag)
	fmt.Fprintf(out, "  Server/Objective: server=%q objective=%s enabled=%v direct=%v present_upstream=%v stale=%v\n",
		tw.ServerName, tw.ObjectiveClass, tw.Enable, tw.Direct, tw.PresentUpstream, tw.Stale)
	fmt.Fprintf(out, "  Operator Locks:   protected=%v frozen=%v\n", tw.Protected, tw.Frozen)
	fmt.Fprintf(out, "  Network/Ports:    listen=%q listener_port=%d advertised_port=%d proto=%s transport=%s security=%s\n",
		tw.ListenAddr, tw.ListenerPort, tw.AdvertisedPort, tw.Protocol, invOrDash(tw.Transport), invOrDash(tw.Security))
	fmt.Fprintf(out, "  Public Hosts:     %s\n", strings.Join(tw.PublicHostnames, ", "))
	fmt.Fprintf(out, "  Cert Metadata:    sni=%q cert_names=%v alpn=%v has_cert_file=%v\n",
		tw.CertSNI, tw.CertNames, tw.CertALPN, tw.HasCertFile)
	fmt.Fprintf(out, "  Reality Decoy:    target=%q server_names=%v (decoy destination only; not inbound public hostname)\n",
		tw.RealityTarget, tw.RealityServerNames)
	fmt.Fprintf(out, "  Transport Meta:   host=%q path=%q mode=%q service_name=%q sniffing=%v\n",
		tw.TransportHost, tw.TransportPath, tw.TransportMode, tw.ServiceName, tw.SniffingEnabled)
	if tw.ClientCountKnown {
		fmt.Fprintf(out, "  Sessions:         active=%d total=%d\n", tw.ActiveClientCount, tw.ClientCount)
	}
	if tw.TrafficCountersKnown {
		fmt.Fprintf(out, "  Traffic Counters: up=%d down=%d limit=%d\n", tw.UpBytes, tw.DownBytes, tw.TotalBytesLimit)
	}
	fmt.Fprintf(out, "  Revision:         #%d hash=%s metadata_incomplete=%v warnings=%v\n",
		tw.RevisionNumber, tw.ConfigRevision, tw.MetadataIncomplete, tw.ParseWarnings)
	fmt.Fprintf(out, "  Timestamps:       first_seen=%s last_synced=%s last_changed=%s\n",
		formatTimeOrNever(tw.FirstSeenAt), formatTimeOrNever(tw.LastSyncedAt), formatTimeOrNever(tw.LastChangedAt))
	fmt.Fprintf(out, "  Dependency Edges (%d):\n", len(edges))
	for _, e := range edges {
		fmt.Fprintf(out, "    [%s] %s -> %s (ip=%s status=%s conf=%s ambiguous=%v stale=%v evidence=%s reason=%s rev=%s)\n",
			e.EdgeKind, e.SourceLabel, e.TargetLabel, invOrDash(e.IPFamily),
			e.VerificationStatus, e.Confidence, e.Ambiguous, e.Stale, e.EvidenceSource, e.MatchReason, e.LastObservedRevision)
	}
	fmt.Fprintf(out, "  Revision History (%d):\n", len(hist))
	for _, h := range hist {
		fmt.Fprintf(out, "    #%d %s kind=%s fields=%v rev=%s\n",
			h.RevisionNumber, formatTimeOrNever(h.ObservedAt), h.ChangeKind, h.ChangedFields, h.ConfigRevision)
	}
	return nil
}

func resolveInventoryInboundTwin(store *storage.Store, panelID, nodeID string, inboundID int) (storage.InboundDigitalTwinRecord, bool, error) {
	if nodeID != "" && panelID == "" {
		twins, err := store.ListInboundDigitalTwins(storage.InboundTwinFilter{NodeID: nodeID, IncludeStale: true})
		if err != nil {
			return storage.InboundDigitalTwinRecord{}, false, err
		}
		var matches []storage.InboundDigitalTwinRecord
		for _, tw := range twins {
			if tw.InboundID == inboundID {
				matches = append(matches, tw)
			}
		}
		if len(matches) == 1 {
			return matches[0], true, nil
		}
		if len(matches) > 1 {
			panels := make([]string, 0, len(matches))
			for _, m := range matches {
				panels = append(panels, m.PanelID)
			}
			return storage.InboundDigitalTwinRecord{}, false, fmt.Errorf("multiple panels have node=%s id=%d; pass --panel (%s)", nodeID, inboundID, strings.Join(panels, ", "))
		}
		return store.GetInboundDigitalTwin(nodeID, inboundID)
	}
	twins, err := store.ListInboundDigitalTwins(storage.InboundTwinFilter{
		PanelID:      panelID,
		NodeID:       nodeID,
		IncludeStale: true,
	})
	if err != nil {
		return storage.InboundDigitalTwinRecord{}, false, err
	}
	var matches []storage.InboundDigitalTwinRecord
	for _, tw := range twins {
		if tw.InboundID == inboundID {
			matches = append(matches, tw)
		}
	}
	switch len(matches) {
	case 0:
		return storage.InboundDigitalTwinRecord{}, false, nil
	case 1:
		return matches[0], true, nil
	default:
		nodes := make([]string, 0, len(matches))
		for _, m := range matches {
			nodes = append(nodes, fmt.Sprintf("%s/%s", m.PanelID, m.NodeID))
		}
		return storage.InboundDigitalTwinRecord{}, false, fmt.Errorf("multiple twins match inbound id=%d; pass --node/--panel (%s)", inboundID, strings.Join(nodes, ", "))
	}
}

func runInventoryGraphCLI(out io.Writer, args []string) error {
	fs := flag.NewFlagSet("inventory graph", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgPath := fs.String("config", "", "config path")
	zone := fs.String("zone", "", "filter by dns zone")
	nodeID := fs.String("node", "", "filter by node id")
	inboundID := fs.Int("inbound", 0, "filter by inbound id")
	state := fs.String("state", "", "filter by verification status (verified|ambiguous|unmatched|...)")
	onlyAmbiguous := fs.Bool("ambiguous", false, "show only ambiguous associations")
	jsonOut := fs.Bool("json", false, "output json")
	usageText := "Usage: clivpn inventory graph [--zone ZONE] [--node NODE] [--inbound ID] [--state STATUS] [--ambiguous] [--config PATH] [--json]\n"
	if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(args, inventoryValueFlags), out, usageText); err != nil {
		return err
	} else if shown {
		return nil
	}
	_, store, err := loadAIOConfigAndStore(*cfgPath)
	if err != nil {
		return err
	}
	defer store.Close()

	now := time.Now().UTC()
	rep, err := automation.BuildInfraInventoryReport(store, now)
	if err != nil {
		return err
	}
	edges, err := store.ListInfraDependencyEdges(storage.InfraEdgeFilter{
		Zone:               strings.TrimSpace(*zone),
		NodeID:             strings.TrimSpace(*nodeID),
		InboundID:          *inboundID,
		VerificationStatus: strings.TrimSpace(*state),
		OnlyAmbiguous:      *onlyAmbiguous,
	})
	if err != nil {
		return err
	}
	if *jsonOut {
		return writeJSONOut(out, map[string]any{
			"generated_at":          now,
			"edge_count":            len(edges),
			"inbound_count":         rep.InboundCount,
			"unmatched_dns_count":   rep.UnmatchedDNSCount,
			"unmatched_inbounds":    rep.UnmatchedInbounds,
			"unmatched_dns_records": rep.UnmatchedDNSRecords,
			"ambiguous_count":       rep.AmbiguousCount,
			"edges":                 edges,
		})
	}
	if len(edges) == 0 {
		fmt.Fprint(out, formatEmptyListMessage("Infrastructure dependency graph", "run DNS discovery and panel sync first"))
		return nil
	}
	fmt.Fprintf(out, "Infrastructure Dependency Graph (%d edges, unmatched_dns=%d, unmatched_inbounds=%d, ambiguous=%d):\n",
		len(edges), rep.UnmatchedDNSCount, rep.UnmatchedInboundCnt, rep.AmbiguousCount)
	for _, e := range edges {
		fmt.Fprintf(out, "  [%s] %s -> %s | ip=%s status=%s conf=%s ambig=%v stale=%v evidence=%s reason=%s rev=%s verified=%s\n",
			e.EdgeKind, e.SourceLabel, e.TargetLabel, invOrDash(e.IPFamily),
			e.VerificationStatus, e.Confidence, e.Ambiguous, e.Stale,
			e.EvidenceSource, e.MatchReason, e.LastObservedRevision, formatTimeOrNever(e.LastVerifiedAt))
	}
	return nil
}

func runInventoryUnmatchedCLI(out io.Writer, args []string) error {
	fs := flag.NewFlagSet("inventory unmatched", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgPath := fs.String("config", "", "config path")
	zone := fs.String("zone", "", "filter unmatched DNS records and ambiguous edges by zone")
	nodeID := fs.String("node", "", "filter unmatched inbounds and ambiguous edges by node")
	jsonOut := fs.Bool("json", false, "output json")
	usageText := "Usage: clivpn inventory unmatched [--zone ZONE] [--node NODE] [--config PATH] [--json]\n"
	if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(args, inventoryValueFlags), out, usageText); err != nil {
		return err
	} else if shown {
		return nil
	}
	_, store, err := loadAIOConfigAndStore(*cfgPath)
	if err != nil {
		return err
	}
	defer store.Close()

	now := time.Now().UTC()
	rep, err := automation.BuildInfraInventoryReport(store, now)
	if err != nil {
		return err
	}
	zFilter := strings.ToLower(strings.TrimSpace(*zone))
	nFilter := strings.TrimSpace(*nodeID)

	unmatchedDNS := make([]storage.DiscoveredDNSRecord, 0, len(rep.UnmatchedDNSRecords))
	for _, r := range rep.UnmatchedDNSRecords {
		if zFilter != "" && strings.ToLower(r.Zone) != zFilter {
			continue
		}
		unmatchedDNS = append(unmatchedDNS, r)
	}
	unmatchedInbounds := make([]storage.InboundDigitalTwinRecord, 0, len(rep.UnmatchedInbounds))
	for _, tw := range rep.UnmatchedInbounds {
		if nFilter != "" && tw.NodeID != nFilter {
			continue
		}
		unmatchedInbounds = append(unmatchedInbounds, tw)
	}
	ambiguous := make([]storage.InfraDependencyEdgeRecord, 0, len(rep.AmbiguousEdges))
	for _, e := range rep.AmbiguousEdges {
		if zFilter != "" && strings.ToLower(e.Zone) != zFilter {
			continue
		}
		if nFilter != "" && e.NodeID != "" && e.NodeID != nFilter {
			continue
		}
		ambiguous = append(ambiguous, e)
	}
	if *jsonOut {
		return writeJSONOut(out, map[string]any{
			"generated_at":          now,
			"unmatched_dns_records": unmatchedDNS,
			"unmatched_inbounds":    unmatchedInbounds,
			"ambiguous_edges":       ambiguous,
		})
	}
	if len(unmatchedDNS) == 0 && len(unmatchedInbounds) == 0 && len(ambiguous) == 0 {
		fmt.Fprintln(out, "Unmatched/Ambiguous Entities: none (all discovered DNS records and inbounds matched cleanly, or discovery/sync has not run).")
		return nil
	}
	fmt.Fprintf(out, "Unmatched DNS Records (%d):\n", len(unmatchedDNS))
	for _, r := range unmatchedDNS {
		fmt.Fprintf(out, "  zone=%s type=%-5s name=%s content=%s state=%s proxied=%v\n",
			r.Zone, r.RecordType, r.Name, r.Content, r.InventoryState, r.Proxied)
	}
	fmt.Fprintf(out, "Unmatched Inbounds (%d):\n", len(unmatchedInbounds))
	for _, tw := range unmatchedInbounds {
		fmt.Fprintf(out, "  node=%s id=%d name=%q proto=%s/%s port=%d obj=%s stale=%v\n",
			tw.NodeID, tw.InboundID, tw.DisplayName, tw.Protocol, invOrDash(tw.Security), tw.ListenerPort, tw.ObjectiveClass, tw.Stale)
	}
	fmt.Fprintf(out, "Ambiguous Associations (%d):\n", len(ambiguous))
	for _, e := range ambiguous {
		fmt.Fprintf(out, "  [%s] %s -> %s evidence=%s reason=%s status=%s\n",
			e.EdgeKind, e.SourceLabel, e.TargetLabel, e.EvidenceSource, e.MatchReason, e.VerificationStatus)
	}
	return nil
}

func runInventoryCoverageCLI(out io.Writer, args []string) error {
	fs := flag.NewFlagSet("inventory coverage", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgPath := fs.String("config", "", "config path")
	nodeID := fs.String("node", "", "collector node ID (default panel.node_id)")
	minutes := fs.Int("since-minutes", 15, "observation window in minutes")
	jsonOut := fs.Bool("json", false, "output JSON")
	usageText := "Usage: clivpn inventory coverage [--node NODE] [--since-minutes N] [--config PATH] [--json]\n"
	if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(args, inventoryValueFlags), out, usageText); err != nil {
		return err
	} else if shown {
		return nil
	}
	cfg, store, err := loadAIOConfigAndStore(*cfgPath)
	if err != nil {
		return err
	}
	defer store.Close()
	local := strings.TrimSpace(*nodeID)
	if local == "" {
		local = strings.TrimSpace(cfg.Panel.NodeID)
	}
	if local == "" {
		local = "master"
	}
	if *minutes <= 0 {
		*minutes = 15
	}
	_, cov, err := daemon.BuildCollectorInbounds(store, local, time.Now().UTC().Add(-time.Duration(*minutes)*time.Minute))
	if err != nil {
		return err
	}
	if *jsonOut {
		return writeJSONOut(out, cov)
	}
	fmt.Fprintf(out, "Monitoring coverage (node=%s, window=%dm)\n", local, *minutes)
	fmt.Fprintf(out, "  configured: total=%d measured=%d unresolved=%d unavailable=%d stale=%d port_collisions=%d\n",
		cov.Total, cov.Measured, cov.Unresolved, cov.Unavailable, cov.Stale, cov.PortCollision)
	fmt.Fprintf(out, "  observed:   resources=%d configured_only=%d\n", cov.ObservedResources, cov.ConfiguredOnly)
	fmt.Fprintln(out, "  Note: observed traffic proves activity on a port, not service ownership.")
	for _, r := range cov.Resources {
		fmt.Fprintf(out, "  - node=%s inbound=%d port=%d attribution=%s observed=%v attempts=%d\n",
			r.NodeID, r.InboundID, r.Port, invOrDash(r.Attribution), r.Observed, r.Attempts)
	}
	return nil
}

func runInventoryDiagnoseCLI(out io.Writer, args []string) error {
	fs := flag.NewFlagSet("inventory diagnose", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgPath := fs.String("config", "", "config path")
	zone := fs.String("zone", "", "zone filter")
	nodeID := fs.String("node", "", "node filter")
	jsonOut := fs.Bool("json", false, "output JSON")
	usageText := "Usage: clivpn inventory diagnose [--zone ZONE] [--node NODE] [--config PATH] [--json]\n"
	if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(args, inventoryValueFlags), out, usageText); err != nil {
		return err
	} else if shown {
		return nil
	}
	_, store, err := loadAIOConfigAndStore(*cfgPath)
	if err != nil {
		return err
	}
	defer store.Close()
	rep, err := automation.BuildInfraInventoryReport(store, time.Now().UTC())
	if err != nil {
		return err
	}
	zFilter := strings.ToLower(strings.TrimSpace(*zone))
	nFilter := strings.TrimSpace(*nodeID)
	diags := make([]automation.InventoryDiagnostic, 0, len(rep.Diagnostics))
	for _, d := range rep.Diagnostics {
		if zFilter != "" && !strings.Contains(strings.ToLower(d.EntityRef), zFilter) {
			continue
		}
		if nFilter != "" && !strings.Contains(d.EntityRef, nFilter) {
			continue
		}
		diags = append(diags, d)
	}
	if *jsonOut {
		return writeJSONOut(out, diags)
	}
	if len(diags) == 0 {
		fmt.Fprintln(out, "No inventory diagnostics: every observed resource is resolved, or discovery has not run yet.")
		return nil
	}
	counts := map[string]int{}
	for _, d := range diags {
		counts[d.Reason]++
	}
	fmt.Fprintf(out, "Inventory Diagnostics (%d):\n", len(diags))
	for _, d := range diags {
		fmt.Fprintf(out, "  [%s] %s reason=%s classification=%s confidence=%s %s\n",
			d.EntityType, d.EntityRef, invOrDash(d.Reason), invOrDash(d.Classification), invOrDash(d.Confidence), d.Detail)
	}
	fmt.Fprintln(out, "Note: DNS discovery 'unmatched' is record-level before graph association; the dependency graph can further classify a record as ambiguous. The two counts describe different stages.")
	fmt.Fprintln(out, "Reason counts:")
	reasons := make([]string, 0, len(counts))
	for reason := range counts {
		reasons = append(reasons, reason)
	}
	sort.Strings(reasons)
	for _, reason := range reasons {
		fmt.Fprintf(out, "  %-40s %d\n", reason, counts[reason])
	}
	return nil
}

func runInventoryAssociateCLI(out io.Writer, args []string) error {
	fs := flag.NewFlagSet("inventory associate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgPath := fs.String("config", "", "config path")
	record := fs.String("record", "", "discovered DNS record inventory key")
	twin := fs.String("twin", "", "inbound twin key")
	service := fs.String("service", "", "optional service endpoint ID")
	nodeOverride := fs.String("node", "", "optional operator-reviewed node attribution for the twin")
	reviewedBy := fs.String("reviewed-by", "", "operator who reviewed the association")
	reason := fs.String("reason", "", "review reason")
	jsonOut := fs.Bool("json", false, "output JSON")
	usageText := "Usage: clivpn inventory associate --record KEY --twin KEY [--service ID] [--node NODE] [--reviewed-by NAME] [--reason R] [--config PATH] [--json]\n"
	if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(args, inventoryValueFlags), out, usageText); err != nil {
		return err
	} else if shown {
		return nil
	}
	_, store, err := loadAIOConfigAndStore(*cfgPath)
	if err != nil {
		return err
	}
	defer store.Close()
	assoc, err := store.UpsertInventoryAssociation(storage.InventoryAssociation{
		DNSRecordKey: *record, TwinKey: *twin, ServiceID: *service, NodeID: *nodeOverride,
		Reason: *reason, ReviewedBy: *reviewedBy,
	})
	if err != nil {
		return err
	}
	if *jsonOut {
		return writeJSONOut(out, assoc)
	}
	fmt.Fprintf(out, "association saved: %s (record=%s twin=%s service=%s node=%s)\n",
		assoc.AssociationID, assoc.DNSRecordKey, assoc.TwinKey, invOrDash(assoc.ServiceID), invOrDash(assoc.NodeID))
	return nil
}

func runInventoryAssociationsCLI(out io.Writer, args []string) error {
	fs := flag.NewFlagSet("inventory associations", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgPath := fs.String("config", "", "config path")
	jsonOut := fs.Bool("json", false, "output JSON")
	usageText := "Usage: clivpn inventory associations [--config PATH] [--json]\n"
	if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(args, inventoryValueFlags), out, usageText); err != nil {
		return err
	} else if shown {
		return nil
	}
	_, store, err := loadAIOConfigAndStore(*cfgPath)
	if err != nil {
		return err
	}
	defer store.Close()
	list, err := store.ListInventoryAssociations()
	if err != nil {
		return err
	}
	if *jsonOut {
		return writeJSONOut(out, list)
	}
	if len(list) == 0 {
		fmt.Fprintln(out, "No operator-reviewed inventory associations recorded.")
		return nil
	}
	for _, a := range list {
		fmt.Fprintf(out, "%s | record=%s | twin=%s | service=%s | node=%s | reviewed_by=%s | %s\n",
			a.AssociationID, a.DNSRecordKey, a.TwinKey, invOrDash(a.ServiceID), invOrDash(a.NodeID), invOrDash(a.ReviewedBy), a.Reason)
	}
	return nil
}

func runInventoryUnassociateCLI(out io.Writer, args []string) error {
	fs := flag.NewFlagSet("inventory unassociate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgPath := fs.String("config", "", "config path")
	id := fs.String("id", "", "association ID")
	jsonOut := fs.Bool("json", false, "output JSON")
	usageText := "Usage: clivpn inventory unassociate --id ID [--config PATH] [--json]\n"
	if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(args, inventoryValueFlags), out, usageText); err != nil {
		return err
	} else if shown {
		return nil
	}
	_, store, err := loadAIOConfigAndStore(*cfgPath)
	if err != nil {
		return err
	}
	defer store.Close()
	if err := store.DeleteInventoryAssociation(*id); err != nil {
		return err
	}
	if *jsonOut {
		return writeJSONOut(out, map[string]any{"deleted": *id})
	}
	fmt.Fprintf(out, "association removed: %s\n", *id)
	return nil
}

func runInventorySyncCLI(out io.Writer, args []string) error {
	fs := flag.NewFlagSet("inventory sync", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgPath := fs.String("config", "", "config path")
	scope := fs.String("scope", "all", "sync scope (all|panel|dns|health)")
	forceFull := fs.Bool("force-full", false, "force full DNS discovery bypassing change-event cache")
	dryRun := fs.Bool("dry-run", false, "preview panel lifecycle reconciliation without writing")
	jsonOut := fs.Bool("json", false, "output json")
	usageText := "Usage: clivpn inventory sync [--scope all|panel|dns|health] [--force-full] [--dry-run] [--config PATH] [--json]\n"
	if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(args, inventoryValueFlags), out, usageText); err != nil {
		return err
	} else if shown {
		return nil
	}
	cfg, store, err := loadAIOConfigAndStore(*cfgPath)
	if err != nil {
		return err
	}
	defer store.Close()

	rt, err := automation.NewRuntime(cfg, store)
	if err != nil {
		return err
	}
	defer func() { _ = rt.Close() }()

	opts := automation.SyncOptions{
		Trigger:      "cli",
		ForceFullDNS: *forceFull,
		Timeout:      45 * time.Second,
		DryRun:       *dryRun,
	}
	normScope := strings.ToLower(strings.TrimSpace(*scope))
	if *dryRun && normScope != "" && normScope != "all" && normScope != "panel" {
		return fmt.Errorf("--dry-run supports only --scope all|panel (no side effects on dns/health)")
	}
	ctx := context.Background()
	switch normScope {
	case "", "all":
		res, serr := rt.SyncAll(ctx, opts)
		if *jsonOut {
			_ = writeJSONOut(out, res)
			return serr
		}
		fmt.Fprintf(out, "Synchronization Complete (run=%s):\n", res.SyncRunID)
		if res.PanelOutcome != nil {
			fmt.Fprintf(out, "  Panel:  status=%s mode=%s records=%d current=%d stale=%d pruned=%d drift=%d err=%s\n",
				res.PanelOutcome.Status, res.PanelOutcome.SyncMode, res.PanelOutcome.RecordsObserved,
				res.PanelOutcome.CurrentRecords, res.PanelOutcome.StaleRecords, res.PanelOutcome.PrunedRecords,
				res.PanelOutcome.DriftDetected, invOrDash(res.PanelOutcome.Error))
			printPanelPreview(out, res.PanelOutcome)
		}
		if res.DNSOutcome != nil {
			fmt.Fprintf(out, "  DNS:    status=%s mode=%s records=%d drift=%d err=%s\n",
				res.DNSOutcome.Status, res.DNSOutcome.SyncMode, res.DNSOutcome.RecordsObserved, res.DNSOutcome.DriftDetected, invOrDash(res.DNSOutcome.Error))
		}
		if res.HealthOutcome != nil {
			fmt.Fprintf(out, "  Health: status=%s endpoints=%d drift=%d err=%s\n",
				res.HealthOutcome.Status, res.HealthOutcome.RecordsObserved, res.HealthOutcome.DriftDetected, invOrDash(res.HealthOutcome.Error))
		}
		fmt.Fprintf(out, "  Graph:  edges=%d | total_drift=%d\n", res.GraphEdges, len(res.DriftEvents))
		return serr
	case "panel":
		o, serr := rt.Sync.SyncPanel(ctx, opts)
		if *jsonOut {
			_ = writeJSONOut(out, o)
			return serr
		}
		fmt.Fprintf(out, "Panel Sync: status=%s mode=%s records=%d current=%d stale=%d pruned=%d drift=%d\n",
			o.Status, o.SyncMode, o.RecordsObserved, o.CurrentRecords, o.StaleRecords, o.PrunedRecords, o.DriftDetected)
		printPanelPreview(out, &o)
		return serr
	case "dns":
		o, serr := rt.Sync.SyncDNS(ctx, opts)
		if *jsonOut {
			_ = writeJSONOut(out, o)
			return serr
		}
		fmt.Fprintf(out, "DNS Sync: status=%s mode=%s records=%d drift=%d\n", o.Status, o.SyncMode, o.RecordsObserved, o.DriftDetected)
		return serr
	case "health":
		o, serr := rt.Sync.SyncServiceHealth(ctx, "cli")
		if *jsonOut {
			_ = writeJSONOut(out, o)
			return serr
		}
		fmt.Fprintf(out, "Health Sync: status=%s endpoints=%d drift=%d\n", o.Status, o.RecordsObserved, o.DriftDetected)
		return serr
	default:
		return fmt.Errorf("invalid --scope %q (want all|panel|dns|health)", *scope)
	}
}

func printPanelPreview(out io.Writer, o *automation.SyncTargetOutcome) {
	if o == nil || !o.DryRun || o.Preview == nil {
		return
	}
	p := o.Preview
	fmt.Fprintf(out, "  Dry-run (no writes): current=%d stale=%d total=%d preserved_current=%d twins_would_be_stale=%d\n",
		p.Current, p.Stale, p.Total, p.PreservedCurrent, o.TwinsWouldBeStale)
	reasons := make([]string, 0, len(p.TombstonedByReason))
	for reason := range p.TombstonedByReason {
		reasons = append(reasons, reason)
	}
	sort.Strings(reasons)
	for _, reason := range reasons {
		fmt.Fprintf(out, "    would tombstone by reason %s=%d\n", reason, p.TombstonedByReason[reason])
	}
	for i, in := range p.NewlyTombstoned {
		if i >= 50 {
			fmt.Fprintf(out, "    … (%d more)\n", len(p.NewlyTombstoned)-i)
			break
		}
		fmt.Fprintf(out, "    would tombstone: %s/%d tag=%q stale_since=%s\n",
			in.NodeID, in.ID, in.Tag, in.StaleSince.Format(time.RFC3339))
	}
}

func runInventoryDriftCLI(out io.Writer, args []string) error {
	fs := flag.NewFlagSet("inventory drift", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgPath := fs.String("config", "", "config path")
	entityType := fs.String("entity-type", "", "filter by entity type (inbound|dns_record|node|certificate|dependency_edge)")
	zone := fs.String("zone", "", "filter by dns zone")
	limit := fs.Int("limit", 25, "maximum rows")
	jsonOut := fs.Bool("json", false, "output json")
	usageText := "Usage: clivpn inventory drift [--entity-type TYPE] [--zone ZONE] [--limit 25] [--config PATH] [--json]\n"
	if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(args, inventoryValueFlags), out, usageText); err != nil {
		return err
	} else if shown {
		return nil
	}
	_, store, err := loadAIOConfigAndStore(*cfgPath)
	if err != nil {
		return err
	}
	defer store.Close()

	events, err := store.ListInfraDriftEvents(storage.InfraDriftFilter{
		EntityType: strings.TrimSpace(*entityType),
		Zone:       strings.TrimSpace(*zone),
		Limit:      *limit,
	})
	if err != nil {
		return err
	}
	statuses, _ := store.ListInfraSyncStatuses("")
	if *jsonOut {
		return writeJSONOut(out, map[string]any{
			"count":         len(events),
			"sync_statuses": statuses,
			"drift_events":  events,
		})
	}
	if len(events) == 0 {
		fmt.Fprint(out, formatEmptyListMessage("Infrastructure drift events", "run inventory sync to observe baseline/changes"))
		return nil
	}
	fmt.Fprintf(out, "Infrastructure Drift History (%d event(s)):\n", len(events))
	for _, ev := range events {
		actorLabel := "manual/unattributed"
		if ev.ActorTrustworthy && ev.Actor != "" {
			actorLabel = ev.Actor
		}
		fmt.Fprintf(out, "  %s [%s] %s | kind=%s fields=%v actor=%s auto_reverted=%v\n",
			ev.ObservedAt.Format(time.RFC3339), ev.EntityType, ev.EntityLabel,
			ev.ChangeKind, ev.ChangedFields, actorLabel, ev.AutoReverted)
	}
	return nil
}

func invOrDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}
