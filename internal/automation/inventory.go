package automation

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"clivpn/internal/ai"
	"clivpn/internal/optimizer"
	"clivpn/internal/storage"
	"clivpn/internal/xui"
)

// InfraInventoryReport captures the unified persisted digital twin inventory, dependency graph,
// unmatched entities, and ambiguous associations for operator CLI and diagnostics.
type InfraInventoryReport struct {
	GeneratedAt time.Time `json:"generated_at"`
	PanelCount  int       `json:"panel_count"`
	NodeCount   int       `json:"node_count"`
	// InboundCount is the number of current inbound identities. StaleInbounds and
	// TotalInboundRecords are reported separately so a tombstone or a repeated display
	// name can never be mistaken for a live inbound.
	InboundCount             int                                 `json:"inbound_count"`
	EnabledCount             int                                 `json:"enabled_count"`
	DisabledCount            int                                 `json:"disabled_count"`
	StaleInbounds            int                                 `json:"stale_inbounds"`
	TotalInboundRecords      int                                 `json:"total_inbound_records"`
	UniqueInboundNames       int                                 `json:"unique_inbound_names"`
	DuplicateInboundRows     int                                 `json:"duplicate_inbound_rows"`
	ProtectedInbounds        int                                 `json:"protected_inbounds"`
	FrozenInbounds           int                                 `json:"frozen_inbounds"`
	SpeedInbounds            int                                 `json:"speed_inbounds"`
	GamingInbounds           int                                 `json:"gaming_inbounds"`
	UnknownObjectiveCnt      int                                 `json:"unknown_objective_inbounds"`
	SubEligibleInbounds      int                                 `json:"sub_eligible_inbounds"`
	SubExcludedInbounds      int                                 `json:"sub_excluded_inbounds"`
	SubEligibilityUnknown    int                                 `json:"sub_eligibility_unknown"`
	ClientAttachments        int                                 `json:"client_attachments"`
	ClientAttachmentsKnown   int                                 `json:"client_attachments_known"`
	EdgeCount                int                                 `json:"edge_count"`
	VerifiedEdges            int                                 `json:"verified_edges"`
	UnmatchedDNSCount        int                                 `json:"unmatched_dns_count"`
	UnmatchedInboundCnt      int                                 `json:"unmatched_inbound_count"`
	StaleUnmatchedInboundCnt int                                 `json:"stale_unmatched_inbound_count"`
	AmbiguousCount           int                                 `json:"ambiguous_count"`
	Diagnostics              []InventoryDiagnostic               `json:"diagnostics,omitempty"`
	DiagnosticCounts         map[string]int                      `json:"diagnostic_counts,omitempty"`
	Inbounds                 []storage.InboundDigitalTwinRecord  `json:"inbounds"`
	Edges                    []storage.InfraDependencyEdgeRecord `json:"edges"`
	UnmatchedDNSRecords      []storage.DiscoveredDNSRecord       `json:"unmatched_dns_records"`
	UnmatchedInbounds        []storage.InboundDigitalTwinRecord  `json:"unmatched_inbounds"`
	AmbiguousEdges           []storage.InfraDependencyEdgeRecord `json:"ambiguous_edges"`
}

// InventoryDiagnostic explains why one resource remains unmatched, ambiguous, stale, or
// metadata-incomplete. It is an evidence explanation, never an authorization.
type InventoryDiagnostic struct {
	EntityType string `json:"entity_type"` // dns_record | inbound | endpoint | zone
	EntityRef  string `json:"entity_ref"`
	Reason     string `json:"reason"`
	// Classification separates a genuine VPN mapping gap from a legitimate non-inbound
	// record or an unresolved identity: vpn_unbound | non_inbound | ambiguous | stale |
	// unresolved.
	Classification string `json:"classification,omitempty"`
	Detail         string `json:"detail,omitempty"`
	Confidence     string `json:"confidence,omitempty"`
}

// BuildInboundDigitalTwin constructs one sanitized digital twin from normalized 3x-ui
// discovery data. Optional objective overrides are the operator's explicit
// remark/tag-to-objective configuration.
func BuildInboundDigitalTwin(panelID, nodeID, serverName string, inb xui.Inbound, overrides ...map[string]optimizer.Purpose) storage.InboundDigitalTwinRecord {
	var ov map[string]optimizer.Purpose
	if len(overrides) > 0 {
		ov = overrides[0]
	}
	attribution, source := storage.NodeAttributionResolved, "legacy"
	if nodeID == storage.NodeUnresolved {
		attribution, source = storage.NodeAttributionUnresolved, "unresolved"
	}
	return BuildInboundDigitalTwinWithAttribution(panelID, nodeID, serverName, inb, attribution, source, ov)
}

// BuildInboundDigitalTwinWithAttribution is BuildInboundDigitalTwin plus explicit node
// attribution provenance.
func BuildInboundDigitalTwinWithAttribution(panelID, nodeID, serverName string, inb xui.Inbound, attribution, attributionSource string, overrides map[string]optimizer.Purpose) storage.InboundDigitalTwinRecord {
	pid := firstNonEmpty(panelID, inb.PanelID, "panel-default")
	nid := firstNonEmpty(nodeID, "master")
	remark := strings.TrimSpace(inb.Remark)
	tag := strings.TrimSpace(inb.Tag)

	title := remark
	if title == "" {
		title = tag
	}
	objClass := string(optimizer.ClassifyPurpose(title, overrides).Purpose)

	displayName := firstNonEmpty(remark, tag, fmt.Sprintf("%s-%s:%d", nid, inb.Protocol, inb.Port))
	displayName = ai.Redact(displayName)

	ext := make([]storage.ExternalEndpointSpec, 0, len(inb.ExternalEndpoints))
	for _, ep := range inb.ExternalEndpoints {
		ext = append(ext, storage.ExternalEndpointSpec{Dest: ep.Dest, Port: ep.Port})
	}

	tw := storage.InboundDigitalTwinRecord{
		TwinKey:               storage.InboundTwinKey(pid, nid, inb.ID),
		IdentityKey:           storage.InboundIdentityKey(pid, inb.ID),
		PanelID:               pid,
		NodeID:                nid,
		NodeAttribution:       firstNonEmpty(attribution, storage.NodeAttributionResolved),
		NodeAttributionSource: firstNonEmpty(attributionSource, "legacy"),
		ServerName:            strings.TrimSpace(serverName),
		InboundID:             inb.ID,
		Tag:                   tag,
		OriginalRemark:        remark,
		DisplayName:           displayName,
		Enable:                inb.Enable,
		ExcludeFromSub:        inb.ExcludeFromSub,
		ExcludeFromSubKnown:   inb.ExcludeFromSubKnown,
		Direct:                inb.Direct,
		ListenAddr:            strings.TrimSpace(inb.Listen),
		ListenerPort:          inb.Port,
		AdvertisedPort:        inb.AdvertisedPort,
		Protocol:              strings.ToLower(strings.TrimSpace(inb.Protocol)),
		Transport:             strings.ToLower(strings.TrimSpace(inb.Transport)),
		Security:              strings.ToLower(strings.TrimSpace(inb.Security)),
		PublicHostnames:       append([]string(nil), inb.PublicHostnames...),
		ExternalEndpoints:     ext,
		CertSNI:               strings.ToLower(strings.TrimSpace(inb.CertSNI)),
		CertNames:             append([]string(nil), inb.CertNames...),
		CertALPN:              append([]string(nil), inb.CertALPN...),
		HasCertFile:           inb.HasCertFile,
		RealityServerNames:    append([]string(nil), inb.RealityServerNames...),
		RealityTarget:         strings.TrimSpace(inb.RealityTarget),
		TransportHost:         strings.ToLower(strings.TrimSpace(inb.TransportHost)),
		TransportPath:         strings.TrimSpace(inb.TransportPath),
		TransportMode:         strings.ToLower(strings.TrimSpace(inb.TransportMode)),
		ServiceName:           strings.TrimSpace(inb.ServiceName),
		SniffingEnabled:       inb.SniffingEnabled,
		ObjectiveClass:        objClass,
		PresentUpstream:       true,
		MetadataIncomplete:    inb.MetadataIncomplete,
		ParseWarnings:         append([]string(nil), inb.ParseWarnings...),
		ClientCount:           inb.ClientCount,
		ActiveClientCount:     inb.ActiveClientCount,
		ClientCountKnown:      inb.ClientCountKnown,
		UpBytes:               inb.UpBytes,
		DownBytes:             inb.DownBytes,
		TotalBytesLimit:       inb.TotalBytesLimit,
		ExpiryTimeUnix:        inb.ExpiryTimeUnix,
		TrafficCountersKnown:  inb.TrafficCountersKnown,
	}
	switch {
	case !inb.Enable:
		tw.SubExclusionReason = storage.SubExclusionDisabled
	case !inb.ExcludeFromSubKnown:
		// Absence of the panel flag is explicit uncertainty, never an
		// optimistic "eligible".
		tw.SubExclusionReason = storage.SubExclusionUnknown
	case inb.ExcludeFromSub:
		tw.SubExclusionReason = storage.SubExclusionExcluded
	default:
		tw.SubEligible = true
	}
	tw.ConfigRevision = storage.ComputeInboundConfigRevision(tw)
	return tw
}

// SyncXUIInventory persists observed 3x-ui inbounds into versioned digital twins and
// rebuilds the deterministic infrastructure dependency graph in SQLite.
func SyncXUIInventory(store *storage.Store, panelID, defaultNodeID string, panelNodes []xui.Node, inbounds []xui.Inbound, syncedAt time.Time) (InfraInventoryReport, error) {
	if store == nil {
		return InfraInventoryReport{}, errors.New("storage is not initialized")
	}
	if syncedAt.IsZero() {
		syncedAt = time.Now().UTC()
	}
	nid := firstNonEmpty(defaultNodeID, "master")
	nodeNameByID := map[string]string{}
	if storedNodes, err := store.Nodes(); err == nil {
		for _, n := range storedNodes {
			nodeNameByID[n.ID] = n.Name
		}
	}
	for _, pn := range panelNodes {
		if strings.TrimSpace(pn.ID) != "" && strings.TrimSpace(pn.Name) != "" {
			nodeNameByID[strings.TrimSpace(pn.ID)] = strings.TrimSpace(pn.Name)
		}
	}

	twins := make([]storage.InboundDigitalTwinRecord, 0, len(inbounds))
	for _, inb := range inbounds {
		twins = append(twins, BuildInboundDigitalTwin(panelID, nid, nodeNameByID[nid], inb))
	}
	complete := true
	for _, n := range panelNodes {
		if !n.Online {
			complete = false
			break
		}
	}
	return SyncMultiNodeXUIInventory(store, panelID, twins, complete, syncedAt)
}

// SyncMultiNodeXUIInventory reconciles an explicit batch of node-scoped inbound digital twins
// and atomically updates the dependency graph across all panels, nodes, endpoints, and DNS records.
func SyncMultiNodeXUIInventory(store *storage.Store, panelID string, twins []storage.InboundDigitalTwinRecord, complete bool, syncedAt time.Time) (InfraInventoryReport, error) {
	if store == nil {
		return InfraInventoryReport{}, errors.New("storage is not initialized")
	}
	if syncedAt.IsZero() {
		syncedAt = time.Now().UTC()
	}
	if _, err := store.ReconcileInboundTwinsSnapshot(panelID, complete, twins, syncedAt); err != nil {
		return InfraInventoryReport{}, err
	}
	if _, err := RebuildDependencyGraph(store, syncedAt); err != nil {
		return InfraInventoryReport{}, err
	}
	return BuildInfraInventoryReport(store, syncedAt)
}

func makeEdgeKey(kind, srcType, srcID, dstType, dstID, ipFamily, reason string) string {
	canon := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s",
		kind, srcType, srcID, dstType, dstID, ipFamily, reason)
	sum := sha256.Sum256([]byte(canon))
	return "edge-" + hex.EncodeToString(sum[:12])
}

func ipFamilyOfRecordType(rt string) string {
	switch strings.ToUpper(strings.TrimSpace(rt)) {
	case "A":
		return "ipv4"
	case "AAAA":
		return "ipv6"
	case "CNAME":
		return "alias"
	default:
		return ""
	}
}

func hostFromNodeAddr(addr string) string {
	a := strings.TrimSpace(addr)
	if a == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(a); err == nil {
		return strings.ToLower(strings.Trim(h, "[]"))
	}
	return strings.ToLower(strings.Trim(a, "[]"))
}

// RebuildDependencyGraph deterministically constructs and persists
// Zone -> DNS Record -> Public Endpoint -> Inbound -> Listener -> Node
// edges from existing SQLite evidence without unsafe IP/remark/AI guesswork.
func RebuildDependencyGraph(store *storage.Store, now time.Time) ([]storage.InfraDependencyEdgeRecord, error) {
	if store == nil {
		return nil, errors.New("storage is not initialized")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	twins, err := store.ListInboundDigitalTwins(storage.InboundTwinFilter{IncludeStale: true})
	if err != nil {
		return nil, err
	}
	nodes, err := store.Nodes()
	if err != nil {
		return nil, err
	}
	dnsRecs, err := store.ListDiscoveredDNSRecords(storage.DiscoveredDNSFilter{IncludeMissingUpstream: false})
	if err != nil {
		return nil, err
	}
	eps, err := store.ListServiceEndpoints()
	if err != nil {
		return nil, err
	}

	nodeByID := make(map[string]storage.Node, len(nodes))
	nodesByIP := make(map[string][]string)
	for _, n := range nodes {
		nodeByID[n.ID] = n
		if ip := hostFromNodeAddr(n.Addr); ip != "" && ip != "local" {
			nodesByIP[ip] = append(nodesByIP[ip], n.ID)
		}
	}

	// Index twins cleanly by (nodeID, inboundID) and by explicit public hostnames.
	twinByNodeInb := make(map[string][]storage.InboundDigitalTwinRecord)
	twinByKey := make(map[string]storage.InboundDigitalTwinRecord, len(twins))
	for _, tw := range twins {
		twinByKey[tw.TwinKey] = tw
	}
	twinsByExtHost := make(map[string][]storage.InboundDigitalTwinRecord)
	twinsByExtHostPort := make(map[string][]storage.InboundDigitalTwinRecord)
	twinsByCertSNI := make(map[string][]storage.InboundDigitalTwinRecord)
	for _, tw := range twins {
		k := fmt.Sprintf("%s|%d", tw.NodeID, tw.InboundID)
		twinByNodeInb[k] = append(twinByNodeInb[k], tw)

		for _, ep := range tw.ExternalEndpoints {
			dest := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ep.Dest), "."))
			if dest == "" {
				continue
			}
			twinsByExtHost[dest] = append(twinsByExtHost[dest], tw)
			hpKey := fmt.Sprintf("%s|%d", dest, ep.Port)
			twinsByExtHostPort[hpKey] = append(twinsByExtHostPort[hpKey], tw)
		}
		if len(tw.ExternalEndpoints) == 0 {
			for _, h := range tw.PublicHostnames {
				clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
				if clean != "" {
					twinsByExtHost[clean] = append(twinsByExtHost[clean], tw)
					hpKey := fmt.Sprintf("%s|%d", clean, tw.AdvertisedPort)
					twinsByExtHostPort[hpKey] = append(twinsByExtHostPort[hpKey], tw)
				}
			}
		}
		if tw.CertSNI != "" {
			twinsByCertSNI[tw.CertSNI] = append(twinsByCertSNI[tw.CertSNI], tw)
		}
	}

	dnsByTuple := make(map[string][]storage.DiscoveredDNSRecord)
	dnsByZoneName := make(map[string][]storage.DiscoveredDNSRecord)
	dnsByFQDN := make(map[string][]storage.DiscoveredDNSRecord)
	dnsByKey := make(map[string]storage.DiscoveredDNSRecord, len(dnsRecs))
	for _, r := range dnsRecs {
		tk := fmt.Sprintf("%s|%s|%s", r.Zone, r.Name, r.RecordType)
		dnsByTuple[tk] = append(dnsByTuple[tk], r)
		zk := r.Zone + "|" + r.Name
		dnsByZoneName[zk] = append(dnsByZoneName[zk], r)
		dnsByFQDN[r.Name] = append(dnsByFQDN[r.Name], r)
		dnsByKey[r.InventoryKey] = r
	}

	edgeMap := make(map[string]storage.InfraDependencyEdgeRecord)
	addEdge := func(e storage.InfraDependencyEdgeRecord) {
		e.EdgeKey = makeEdgeKey(e.EdgeKind, e.SourceType, e.SourceID, e.TargetType, e.TargetID, e.IPFamily, e.MatchReason)
		if e.LastVerifiedAt.IsZero() {
			e.LastVerifiedAt = now
		}
		e.UpdatedAt = now
		edgeMap[e.EdgeKey] = e
	}

	matchedTwinKeys := make(map[string]bool)
	matchedDNSKeys := make(map[string]bool)
	relatedByTwin := make(map[string]map[string]bool)
	addRelatedDNS := func(twinKey, recKey string) {
		if twinKey == "" || recKey == "" {
			return
		}
		if relatedByTwin[twinKey] == nil {
			relatedByTwin[twinKey] = make(map[string]bool)
		}
		relatedByTwin[twinKey][recKey] = true
	}

	// 1. Zone -> DNS Record & CNAME indirection edges.
	for _, r := range dnsRecs {
		ipFam := ipFamilyOfRecordType(r.RecordType)
		ver := "verified"
		if r.Stale {
			ver = "stale"
		}
		addEdge(storage.InfraDependencyEdgeRecord{
			EdgeKind:             "zone_to_dns",
			SourceType:           "zone",
			SourceID:             "zone:" + r.Zone,
			SourceLabel:          r.Zone,
			TargetType:           "dns_record",
			TargetID:             "dns:" + r.InventoryKey,
			TargetLabel:          fmt.Sprintf("%s %s", r.Name, r.RecordType),
			IPFamily:             ipFam,
			Zone:                 r.Zone,
			DNSRecordKey:         r.InventoryKey,
			FQDN:                 r.Name,
			EvidenceSource:       "dns_discovery",
			MatchReason:          "zone_record_enumeration",
			Confidence:           "high",
			VerificationStatus:   ver,
			Stale:                r.Stale,
			LastObservedRevision: r.RevisionHash,
			LastVerifiedAt:       r.LastSeenAt,
			SyncRunID:            r.SyncRunID,
		})

		if r.RecordType == "CNAME" {
			targetFQDN := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Content), "."))
			targets := dnsByFQDN[targetFQDN]
			if len(targets) == 0 {
				addEdge(storage.InfraDependencyEdgeRecord{
					EdgeKind:             "dns_to_cname_target",
					SourceType:           "dns_record",
					SourceID:             "dns:" + r.InventoryKey,
					SourceLabel:          r.Name + " CNAME",
					TargetType:           "public_endpoint",
					TargetID:             "external:" + targetFQDN,
					TargetLabel:          targetFQDN,
					IPFamily:             "alias",
					Zone:                 r.Zone,
					DNSRecordKey:         r.InventoryKey,
					FQDN:                 r.Name,
					EvidenceSource:       "dns_cname_resolution",
					MatchReason:          "external_cname_target",
					Confidence:           "low",
					VerificationStatus:   "unverified",
					Stale:                r.Stale,
					LastObservedRevision: r.RevisionHash,
					LastVerifiedAt:       r.LastSeenAt,
				})
			} else {
				for _, tgt := range targets {
					if tgt.InventoryKey == r.InventoryKey {
						continue
					}
					tgtTuple := fmt.Sprintf("%s|%s|%s", tgt.Zone, tgt.Name, tgt.RecordType)
					amb := len(dnsByTuple[tgtTuple]) > 1
					conf, verStatus := "high", "verified"
					if tgt.Stale || r.Stale {
						verStatus = "stale"
					}
					if amb {
						conf, verStatus = "ambiguous", "ambiguous"
					}
					addEdge(storage.InfraDependencyEdgeRecord{
						EdgeKind:             "dns_to_cname_target",
						SourceType:           "dns_record",
						SourceID:             "dns:" + r.InventoryKey,
						SourceLabel:          r.Name + " CNAME",
						TargetType:           "dns_record",
						TargetID:             "dns:" + tgt.InventoryKey,
						TargetLabel:          fmt.Sprintf("%s %s", tgt.Name, tgt.RecordType),
						IPFamily:             "alias",
						Zone:                 r.Zone,
						DNSRecordKey:         r.InventoryKey,
						FQDN:                 r.Name,
						EvidenceSource:       "dns_cname_resolution",
						MatchReason:          "cname_target_hostname",
						Confidence:           conf,
						VerificationStatus:   verStatus,
						Ambiguous:            amb,
						Stale:                r.Stale || tgt.Stale,
						LastObservedRevision: r.RevisionHash + "|" + tgt.RevisionHash,
						LastVerifiedAt:       r.LastSeenAt,
					})
				}
			}
		}
	}

	// 2. Inbound -> Listener -> Node edges (stable across remark and port changes).
	for _, tw := range twins {
		listenerID := fmt.Sprintf("listener|%s|%d", tw.NodeID, tw.InboundID)
		listenerLabel := fmt.Sprintf("%s:%d", firstNonEmpty(tw.ListenAddr, "0.0.0.0"), tw.ListenerPort)
		if tw.AdvertisedPort > 0 && tw.AdvertisedPort != tw.ListenerPort {
			listenerLabel += fmt.Sprintf(" (adv:%d)", tw.AdvertisedPort)
		}
		lVer := "verified"
		if tw.Stale || !tw.PresentUpstream {
			lVer = "stale"
		} else if !tw.Enable {
			lVer = "disabled"
		}
		addEdge(storage.InfraDependencyEdgeRecord{
			EdgeKind:             "inbound_to_listener",
			SourceType:           "inbound",
			SourceID:             tw.TwinKey,
			SourceLabel:          fmt.Sprintf("%s/%d (%s)", tw.NodeID, tw.InboundID, firstNonEmpty(tw.DisplayName, tw.Protocol)),
			TargetType:           "listener",
			TargetID:             listenerID,
			TargetLabel:          listenerLabel,
			TwinKey:              tw.TwinKey,
			PanelID:              tw.PanelID,
			NodeID:               tw.NodeID,
			InboundID:            tw.InboundID,
			AdvertisedPort:       tw.AdvertisedPort,
			ListenerPort:         tw.ListenerPort,
			ListenAddr:           tw.ListenAddr,
			EvidenceSource:       "xui_inbound_listener",
			MatchReason:          "inbound_listener_config",
			Confidence:           "high",
			VerificationStatus:   lVer,
			Stale:                tw.Stale || !tw.PresentUpstream,
			LastObservedRevision: tw.ConfigRevision,
			LastVerifiedAt:       tw.LastSyncedAt,
		})

		nodeRec, nodeExists := nodeByID[tw.NodeID]
		nConf, nVer, nReason := "high", "verified", "panel_node_inventory"
		if !nodeExists {
			nConf, nVer, nReason = "low", "unverified", "node_not_in_nodes_table"
		} else if tw.Stale || !tw.PresentUpstream {
			nVer = "stale"
		} else if nodeIP := hostFromNodeAddr(nodeRec.Addr); len(nodesByIP[nodeIP]) > 1 {
			nReason = "shared_server_host"
		}
		addEdge(storage.InfraDependencyEdgeRecord{
			EdgeKind:             "listener_to_node",
			SourceType:           "listener",
			SourceID:             listenerID,
			SourceLabel:          listenerLabel,
			TargetType:           "node",
			TargetID:             "node:" + tw.NodeID,
			TargetLabel:          firstNonEmpty(tw.ServerName, nodeRec.Name, tw.NodeID),
			TwinKey:              tw.TwinKey,
			PanelID:              tw.PanelID,
			NodeID:               tw.NodeID,
			InboundID:            tw.InboundID,
			AdvertisedPort:       tw.AdvertisedPort,
			ListenerPort:         tw.ListenerPort,
			ListenAddr:           tw.ListenAddr,
			EvidenceSource:       "xui_node_inventory",
			MatchReason:          nReason,
			Confidence:           nConf,
			VerificationStatus:   nVer,
			Stale:                tw.Stale || !tw.PresentUpstream,
			LastObservedRevision: tw.ConfigRevision,
			LastVerifiedAt:       tw.LastSyncedAt,
		})
	}

	// Track which (fqdn, twinKey) explicit endpoint bindings already exist to avoid duplicate synthetic edges.
	explicitEndpointTwinSet := make(map[string]bool)

	// 3A. Explicit ServiceEndpoint bindings: DNS Record -> Public Endpoint -> Inbound.
	epCountByTuple := make(map[string]int)
	for _, ep := range eps {
		k := fmt.Sprintf("%s|%s|%s",
			strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ep.DNSZone), ".")),
			strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ep.RecordName), ".")),
			strings.ToUpper(strings.TrimSpace(firstNonEmpty(ep.RecordType, "A"))),
		)
		epCountByTuple[k]++
	}

	for _, ep := range eps {
		epZone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ep.DNSZone), "."))
		epName := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ep.RecordName), "."))
		epType := strings.ToUpper(strings.TrimSpace(firstNonEmpty(ep.RecordType, "A")))
		epNodeID := "endpoint:" + ep.ServiceID

		// Link A, AAAA, and CNAME records under epZone|epName cleanly with distinct IP families.
		matchingDNS := dnsByZoneName[epZone+"|"+epName]
		for _, r := range matchingDNS {
			ipFam := ipFamilyOfRecordType(r.RecordType)
			if ipFam == "" {
				continue
			}
			tuple := fmt.Sprintf("%s|%s|%s", r.Zone, r.Name, r.RecordType)
			amb := len(dnsByTuple[tuple]) > 1 || epCountByTuple[fmt.Sprintf("%s|%s|%s", epZone, epName, epType)] > 1
			reason := "endpoint_fqdn_type_match"
			if r.RecordType != epType {
				reason = "endpoint_fqdn_alternate_ip_family"
			}
			if len(dnsByTuple[tuple]) > 1 {
				reason = "multiple_records_same_hostname"
			} else if amb {
				reason = "multiple_endpoints_same_record"
			}
			conf, ver := "high", "verified"
			if amb {
				conf, ver = "ambiguous", "ambiguous"
			} else if r.Stale {
				ver = "stale"
			} else if !r.OwnershipVerified || !ep.OwnershipVerified || !ep.Authorized {
				ver = "unverified"
			}
			addEdge(storage.InfraDependencyEdgeRecord{
				EdgeKind:             "dns_to_endpoint",
				SourceType:           "dns_record",
				SourceID:             "dns:" + r.InventoryKey,
				SourceLabel:          fmt.Sprintf("%s %s", r.Name, r.RecordType),
				TargetType:           "public_endpoint",
				TargetID:             epNodeID,
				TargetLabel:          firstNonEmpty(ep.DisplayName, epName),
				IPFamily:             ipFam,
				Zone:                 r.Zone,
				DNSRecordKey:         r.InventoryKey,
				FQDN:                 r.Name,
				ServiceID:            ep.ServiceID,
				EvidenceSource:       "service_endpoint_registry",
				MatchReason:          reason,
				Confidence:           conf,
				VerificationStatus:   ver,
				Ambiguous:            amb,
				Stale:                r.Stale,
				LastObservedRevision: r.RevisionHash,
				LastVerifiedAt:       r.LastSeenAt,
			})
			if !amb {
				matchedDNSKeys[r.InventoryKey] = true
			}
			// Associate any CNAME pointing at this matched hostname cleanly.
			for _, cnameCand := range dnsRecs {
				if cnameCand.RecordType == "CNAME" && strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(cnameCand.Content), "."), r.Name) {
					matchedDNSKeys[cnameCand.InventoryKey] = true
				}
			}
		}

		// Link Public Endpoint -> Inbound ONLY via explicit (NodeID, InboundID), never via shared IP alone.
		epNode := strings.TrimSpace(ep.NodeID)
		if epNode != "" && ep.InboundID > 0 {
			cands := twinByNodeInb[fmt.Sprintf("%s|%d", epNode, ep.InboundID)]
			if len(cands) == 1 {
				tw := cands[0]
				amb := epCountByTuple[fmt.Sprintf("%s|%s|%s", epZone, epName, epType)] > 1
				conf, ver := "high", "verified"
				reason := "endpoint_explicit_node_inbound"
				if amb {
					conf, ver, reason = "ambiguous", "ambiguous", "multiple_endpoints_same_record"
				} else if tw.Stale || !tw.PresentUpstream {
					ver = "stale"
				} else if !tw.Enable {
					ver = "disabled"
				} else if !ep.Authorized || !ep.OwnershipVerified {
					ver = "unverified"
				}
				addEdge(storage.InfraDependencyEdgeRecord{
					EdgeKind:             "endpoint_to_inbound",
					SourceType:           "public_endpoint",
					SourceID:             epNodeID,
					SourceLabel:          firstNonEmpty(ep.DisplayName, epName),
					TargetType:           "inbound",
					TargetID:             tw.TwinKey,
					TargetLabel:          fmt.Sprintf("%s/%d (%s)", tw.NodeID, tw.InboundID, tw.DisplayName),
					Zone:                 epZone,
					FQDN:                 epName,
					ServiceID:            ep.ServiceID,
					TwinKey:              tw.TwinKey,
					PanelID:              tw.PanelID,
					NodeID:               tw.NodeID,
					InboundID:            tw.InboundID,
					AdvertisedPort:       tw.AdvertisedPort,
					ListenerPort:         tw.ListenerPort,
					ListenAddr:           tw.ListenAddr,
					EvidenceSource:       "service_endpoint_registry",
					MatchReason:          reason,
					Confidence:           conf,
					VerificationStatus:   ver,
					Ambiguous:            amb,
					Stale:                tw.Stale || !tw.PresentUpstream,
					LastObservedRevision: tw.ConfigRevision + "|" + ep.ConfigRevision,
					LastVerifiedAt:       tw.LastSyncedAt,
				})
				matchedTwinKeys[tw.TwinKey] = true
				explicitEndpointTwinSet[epName+"|"+tw.TwinKey] = true
				for _, r := range matchingDNS {
					addRelatedDNS(tw.TwinKey, r.InventoryKey)
				}
			} else if len(cands) > 1 {
				for _, tw := range cands {
					addEdge(storage.InfraDependencyEdgeRecord{
						EdgeKind:             "ambiguous_association",
						SourceType:           "public_endpoint",
						SourceID:             epNodeID,
						SourceLabel:          epName,
						TargetType:           "inbound",
						TargetID:             tw.TwinKey,
						TargetLabel:          fmt.Sprintf("%s/%d", tw.NodeID, tw.InboundID),
						Zone:                 epZone,
						FQDN:                 epName,
						ServiceID:            ep.ServiceID,
						TwinKey:              tw.TwinKey,
						PanelID:              tw.PanelID,
						NodeID:               tw.NodeID,
						InboundID:            tw.InboundID,
						EvidenceSource:       "service_endpoint_registry",
						MatchReason:          "multiple_panel_twins_for_node_inbound",
						Confidence:           "ambiguous",
						VerificationStatus:   "ambiguous",
						Ambiguous:            true,
						LastObservedRevision: tw.ConfigRevision,
						LastVerifiedAt:       now,
					})
				}
			}
		} else {
			// Endpoint registered without explicit NodeID/InboundID cannot safely pick an inbound via IP alone.
			reason := "missing_explicit_inbound_binding"
			if dest := hostFromNodeAddr(ep.CurrentDestination); dest != "" && len(nodesByIP[dest]) > 0 {
				reason = "shared_destination_no_inbound_id"
			}
			addEdge(storage.InfraDependencyEdgeRecord{
				EdgeKind:             "ambiguous_association",
				SourceType:           "public_endpoint",
				SourceID:             epNodeID,
				SourceLabel:          epName,
				TargetType:           "node",
				TargetID:             firstNonEmpty("node:"+epNode, "unresolved"),
				TargetLabel:          firstNonEmpty(epNode, ep.CurrentDestination),
				Zone:                 epZone,
				FQDN:                 epName,
				ServiceID:            ep.ServiceID,
				NodeID:               epNode,
				EvidenceSource:       "service_endpoint_registry",
				MatchReason:          reason,
				Confidence:           "ambiguous",
				VerificationStatus:   "ambiguous",
				Ambiguous:            true,
				LastObservedRevision: ep.ConfigRevision,
				LastVerifiedAt:       ep.UpdatedAt,
			})
		}
	}

	// 3B. Explicit 3x-ui externalProxy public hostnames linking inbounds cleanly to discovered DNS records.
	for _, tw := range twins {
		extSpecs := tw.ExternalEndpoints
		if len(extSpecs) == 0 && len(tw.PublicHostnames) > 0 {
			for _, h := range tw.PublicHostnames {
				extSpecs = append(extSpecs, storage.ExternalEndpointSpec{Dest: h, Port: tw.AdvertisedPort})
			}
		}
		for _, ext := range extSpecs {
			fqdn := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ext.Dest), "."))
			if fqdn == "" || net.ParseIP(fqdn) != nil {
				continue
			}
			if explicitEndpointTwinSet[fqdn+"|"+tw.TwinKey] {
				continue
			}
			epNodeID := "endpoint:fqdn:" + fqdn
			sameHostPortCount := len(twinsByExtHostPort[fmt.Sprintf("%s|%d", fqdn, ext.Port)])
			ambExt := sameHostPortCount > 1

			conf, ver := "high", "verified"
			reason := "inbound_explicit_external_proxy"
			if ambExt {
				conf, ver, reason = "ambiguous", "ambiguous", "multiple_inbounds_same_public_endpoint"
			} else if tw.Stale || !tw.PresentUpstream {
				ver = "stale"
			} else if !tw.Enable {
				ver = "disabled"
			}

			addEdge(storage.InfraDependencyEdgeRecord{
				EdgeKind:             "endpoint_to_inbound",
				SourceType:           "public_endpoint",
				SourceID:             epNodeID,
				SourceLabel:          fqdn,
				TargetType:           "inbound",
				TargetID:             tw.TwinKey,
				TargetLabel:          fmt.Sprintf("%s/%d (%s)", tw.NodeID, tw.InboundID, tw.DisplayName),
				FQDN:                 fqdn,
				TwinKey:              tw.TwinKey,
				PanelID:              tw.PanelID,
				NodeID:               tw.NodeID,
				InboundID:            tw.InboundID,
				AdvertisedPort:       ext.Port,
				ListenerPort:         tw.ListenerPort,
				ListenAddr:           tw.ListenAddr,
				EvidenceSource:       "xui_external_proxy",
				MatchReason:          reason,
				Confidence:           conf,
				VerificationStatus:   ver,
				Ambiguous:            ambExt,
				Stale:                tw.Stale || !tw.PresentUpstream,
				LastObservedRevision: tw.ConfigRevision,
				LastVerifiedAt:       tw.LastSyncedAt,
			})
			matchedTwinKeys[tw.TwinKey] = true

			for _, r := range dnsByFQDN[fqdn] {
				ipFam := ipFamilyOfRecordType(r.RecordType)
				if ipFam == "" {
					continue
				}
				tuple := fmt.Sprintf("%s|%s|%s", r.Zone, r.Name, r.RecordType)
				ambDNS := len(dnsByTuple[tuple]) > 1 || ambExt
				dConf, dVer, dReason := "high", "verified", "external_proxy_fqdn_dns_match"
				if len(dnsByTuple[tuple]) > 1 {
					dConf, dVer, dReason = "ambiguous", "ambiguous", "multiple_records_same_hostname"
				} else if ambExt {
					dConf, dVer, dReason = "ambiguous", "ambiguous", "multiple_inbounds_same_public_endpoint"
				} else if r.Stale {
					dVer = "stale"
				} else if !r.OwnershipVerified {
					dVer = "unverified"
				}
				addEdge(storage.InfraDependencyEdgeRecord{
					EdgeKind:             "dns_to_endpoint",
					SourceType:           "dns_record",
					SourceID:             "dns:" + r.InventoryKey,
					SourceLabel:          fmt.Sprintf("%s %s", r.Name, r.RecordType),
					TargetType:           "public_endpoint",
					TargetID:             epNodeID,
					TargetLabel:          fqdn,
					IPFamily:             ipFam,
					Zone:                 r.Zone,
					DNSRecordKey:         r.InventoryKey,
					FQDN:                 r.Name,
					EvidenceSource:       "xui_external_proxy",
					MatchReason:          dReason,
					Confidence:           dConf,
					VerificationStatus:   dVer,
					Ambiguous:            ambDNS,
					Stale:                r.Stale,
					LastObservedRevision: r.RevisionHash,
					LastVerifiedAt:       r.LastSeenAt,
				})
				if !ambDNS {
					matchedDNSKeys[r.InventoryKey] = true
				}
				addRelatedDNS(tw.TwinKey, r.InventoryKey)
			}
		}
	}

	// 3C. Operator-reviewed explicit associations for resources discovery could not
	// resolve. They are inventory evidence ("operator_attested"), never authorization:
	// recovery still requires the endpoint's own Authorized/OwnershipVerified flags.
	if assocs, aerr := store.ListInventoryAssociations(); aerr == nil {
		for _, assoc := range assocs {
			tw, twinOK := twinByKey[assoc.TwinKey]
			rec, dnsOK := dnsByKey[assoc.DNSRecordKey]
			if !twinOK || !dnsOK {
				continue
			}
			epNodeID := "endpoint:twin:" + tw.TwinKey
			if svc := firstNonEmpty(assoc.ServiceID, rec.MatchedServiceID); svc != "" {
				epNodeID = "endpoint:" + svc
			}
			stale := rec.Stale || tw.Stale || !tw.PresentUpstream
			addEdge(storage.InfraDependencyEdgeRecord{
				EdgeKind:             "dns_to_endpoint",
				SourceType:           "dns_record",
				SourceID:             "dns:" + rec.InventoryKey,
				SourceLabel:          fmt.Sprintf("%s %s", rec.Name, rec.RecordType),
				TargetType:           "public_endpoint",
				TargetID:             epNodeID,
				TargetLabel:          firstNonEmpty(assoc.ServiceID, rec.Name),
				IPFamily:             ipFamilyOfRecordType(rec.RecordType),
				Zone:                 rec.Zone,
				DNSRecordKey:         rec.InventoryKey,
				FQDN:                 rec.Name,
				ServiceID:            assoc.ServiceID,
				TwinKey:              tw.TwinKey,
				NodeID:               tw.NodeID,
				InboundID:            tw.InboundID,
				EvidenceSource:       "operator_reviewed_association",
				MatchReason:          "explicit_operator_mapping",
				Confidence:           "high",
				VerificationStatus:   "operator_attested",
				Stale:                stale,
				LastObservedRevision: rec.RevisionHash + "|" + tw.ConfigRevision,
				LastVerifiedAt:       assoc.UpdatedAt,
			})
			addEdge(storage.InfraDependencyEdgeRecord{
				EdgeKind:             "endpoint_to_inbound",
				SourceType:           "public_endpoint",
				SourceID:             epNodeID,
				SourceLabel:          firstNonEmpty(assoc.ServiceID, rec.Name),
				TargetType:           "inbound",
				TargetID:             tw.TwinKey,
				TargetLabel:          fmt.Sprintf("%s/%d (%s)", tw.NodeID, tw.InboundID, tw.DisplayName),
				Zone:                 rec.Zone,
				FQDN:                 rec.Name,
				ServiceID:            assoc.ServiceID,
				TwinKey:              tw.TwinKey,
				PanelID:              tw.PanelID,
				NodeID:               tw.NodeID,
				InboundID:            tw.InboundID,
				AdvertisedPort:       tw.AdvertisedPort,
				ListenerPort:         tw.ListenerPort,
				ListenAddr:           tw.ListenAddr,
				EvidenceSource:       "operator_reviewed_association",
				MatchReason:          "explicit_operator_mapping",
				Confidence:           "high",
				VerificationStatus:   "operator_attested",
				Stale:                stale,
				LastObservedRevision: tw.ConfigRevision,
				LastVerifiedAt:       assoc.UpdatedAt,
			})
			matchedDNSKeys[rec.InventoryKey] = true
			matchedTwinKeys[tw.TwinKey] = true
			addRelatedDNS(tw.TwinKey, rec.InventoryKey)
		}
	}

	// 4. Explicit Ambiguous Hostname & Unmatched Inventory Markers (NEVER infer unique inbound by shared IP or cert alone).
	for _, r := range dnsRecs {
		if matchedDNSKeys[r.InventoryKey] {
			continue
		}
		ipFam := ipFamilyOfRecordType(r.RecordType)
		if ipFam == "" {
			continue
		}
		tuple := fmt.Sprintf("%s|%s|%s", r.Zone, r.Name, r.RecordType)
		if len(dnsByTuple[tuple]) > 1 {
			addEdge(storage.InfraDependencyEdgeRecord{
				EdgeKind:             "ambiguous_association",
				SourceType:           "dns_record",
				SourceID:             "dns:" + r.InventoryKey,
				SourceLabel:          fmt.Sprintf("%s %s", r.Name, r.RecordType),
				TargetType:           "public_endpoint",
				TargetID:             "endpoint:ambiguous:" + r.Name,
				TargetLabel:          r.Name,
				IPFamily:             ipFam,
				Zone:                 r.Zone,
				DNSRecordKey:         r.InventoryKey,
				FQDN:                 r.Name,
				EvidenceSource:       "dns_discovery",
				MatchReason:          "multiple_records_same_hostname",
				Confidence:           "ambiguous",
				VerificationStatus:   "ambiguous",
				Ambiguous:            true,
				Stale:                r.Stale,
				LastObservedRevision: r.RevisionHash,
				LastVerifiedAt:       r.LastSeenAt,
			})
			continue
		}

		// Record any cert_sni candidates cleanly as ambiguous/unverified without binding a unique inbound.
		if sniTwins := twinsByCertSNI[r.Name]; len(sniTwins) > 1 {
			addEdge(storage.InfraDependencyEdgeRecord{
				EdgeKind:             "ambiguous_association",
				SourceType:           "dns_record",
				SourceID:             "dns:" + r.InventoryKey,
				SourceLabel:          fmt.Sprintf("%s %s", r.Name, r.RecordType),
				TargetType:           "public_endpoint",
				TargetID:             "endpoint:cert:" + r.Name,
				TargetLabel:          r.Name,
				IPFamily:             ipFam,
				Zone:                 r.Zone,
				DNSRecordKey:         r.InventoryKey,
				FQDN:                 r.Name,
				EvidenceSource:       "xui_tls_cert",
				MatchReason:          "shared_cert_sni_ambiguous",
				Confidence:           "ambiguous",
				VerificationStatus:   "ambiguous",
				Ambiguous:            true,
				Stale:                r.Stale,
				LastObservedRevision: r.RevisionHash,
				LastVerifiedAt:       r.LastSeenAt,
			})
			continue
		}

		// Check if IP coincides with server host IPs (must stay unmatched — never guess unique inbound).
		reason := "no_public_endpoint_or_inbound_binding"
		if r.RecordType == "CNAME" {
			targetFQDN := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Content), "."))
			reason = "cname_unresolved_to_endpoint:" + targetFQDN
		} else if len(nodesByIP[strings.ToLower(strings.TrimSpace(r.Content))]) > 0 {
			reason = "shared_ip_requires_explicit_inbound_binding"
		}
		ver := "unmatched"
		if r.Stale {
			ver = "stale"
		}
		addEdge(storage.InfraDependencyEdgeRecord{
			EdgeKind:             "unmatched_dns",
			SourceType:           "dns_record",
			SourceID:             "dns:" + r.InventoryKey,
			SourceLabel:          fmt.Sprintf("%s %s", r.Name, r.RecordType),
			TargetType:           "none",
			TargetID:             "unmatched",
			TargetLabel:          "unmatched_dns",
			IPFamily:             ipFam,
			Zone:                 r.Zone,
			DNSRecordKey:         r.InventoryKey,
			FQDN:                 r.Name,
			EvidenceSource:       "dns_discovery",
			MatchReason:          reason,
			Confidence:           "unverified",
			VerificationStatus:   ver,
			Stale:                r.Stale,
			LastObservedRevision: r.RevisionHash,
			LastVerifiedAt:       r.LastSeenAt,
		})
	}

	for _, tw := range twins {
		if matchedTwinKeys[tw.TwinKey] {
			continue
		}
		ver := "unmatched"
		if tw.Stale || !tw.PresentUpstream {
			ver = "stale"
		} else if !tw.Enable {
			ver = "disabled"
		}
		addEdge(storage.InfraDependencyEdgeRecord{
			EdgeKind:             "unmatched_inbound",
			SourceType:           "inbound",
			SourceID:             tw.TwinKey,
			SourceLabel:          fmt.Sprintf("%s/%d (%s)", tw.NodeID, tw.InboundID, tw.DisplayName),
			TargetType:           "none",
			TargetID:             "unmatched",
			TargetLabel:          "unmatched_inbound",
			TwinKey:              tw.TwinKey,
			PanelID:              tw.PanelID,
			NodeID:               tw.NodeID,
			InboundID:            tw.InboundID,
			AdvertisedPort:       tw.AdvertisedPort,
			ListenerPort:         tw.ListenerPort,
			ListenAddr:           tw.ListenAddr,
			EvidenceSource:       "xui_inbound_listener",
			MatchReason:          "no_public_endpoint_or_dns_binding",
			Confidence:           "unverified",
			VerificationStatus:   ver,
			Stale:                tw.Stale || !tw.PresentUpstream,
			LastObservedRevision: tw.ConfigRevision,
			LastVerifiedAt:       tw.LastSyncedAt,
		})
	}

	edges := make([]storage.InfraDependencyEdgeRecord, 0, len(edgeMap))
	for _, e := range edgeMap {
		edges = append(edges, e)
	}
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].EdgeKind != edges[j].EdgeKind {
			return edges[i].EdgeKind < edges[j].EdgeKind
		}
		return edges[i].EdgeKey < edges[j].EdgeKey
	})

	relSliceByTwin := make(map[string][]string, len(twins))
	for _, tw := range twins {
		set := relatedByTwin[tw.TwinKey]
		if len(set) == 0 {
			continue
		}
		keys := make([]string, 0, len(set))
		for k := range set {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		relSliceByTwin[tw.TwinKey] = keys
	}

	if err := store.ReplaceInfraDependencyGraph(edges, relSliceByTwin, now); err != nil {
		return nil, err
	}
	return edges, nil
}

// BuildInfraInventoryReport assembles the read-only persisted twin & dependency graph summary.
func BuildInfraInventoryReport(store *storage.Store, now time.Time) (InfraInventoryReport, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	rep := InfraInventoryReport{
		GeneratedAt:         now,
		Inbounds:            []storage.InboundDigitalTwinRecord{},
		Edges:               []storage.InfraDependencyEdgeRecord{},
		UnmatchedDNSRecords: []storage.DiscoveredDNSRecord{},
		UnmatchedInbounds:   []storage.InboundDigitalTwinRecord{},
		AmbiguousEdges:      []storage.InfraDependencyEdgeRecord{},
	}
	if store == nil {
		return rep, errors.New("storage is not initialized")
	}
	nodes, err := store.Nodes()
	if err != nil {
		return rep, err
	}
	rep.NodeCount = len(nodes)

	twins, err := store.ListInboundDigitalTwins(storage.InboundTwinFilter{IncludeStale: true})
	if err != nil {
		return rep, err
	}
	edges, err := store.ListInfraDependencyEdges(storage.InfraEdgeFilter{})
	if err != nil {
		return rep, err
	}
	dnsRecs, err := store.ListDiscoveredDNSRecords(storage.DiscoveredDNSFilter{IncludeMissingUpstream: false})
	if err != nil {
		return rep, err
	}

	dnsByKey := make(map[string]storage.DiscoveredDNSRecord, len(dnsRecs))
	for _, r := range dnsRecs {
		dnsByKey[r.InventoryKey] = r
	}
	twinByKey := make(map[string]storage.InboundDigitalTwinRecord, len(twins))
	panelSet := make(map[string]bool)
	allNames := make(map[string]bool)
	currentRowsByName := make(map[string]int)
	for _, tw := range twins {
		twinByKey[tw.TwinKey] = tw
		panelSet[tw.PanelID] = true
		name := strings.TrimSpace(tw.DisplayName)
		if name != "" {
			allNames[name] = true
		}
		if tw.Stale || !tw.PresentUpstream {
			// A tombstone is counted only as stale. It never contributes to enabled,
			// objective, protection, or frozen counters for the live inventory.
			rep.StaleInbounds++
			continue
		}
		rep.InboundCount++
		if name != "" {
			currentRowsByName[name]++
		}
		if tw.Enable {
			rep.EnabledCount++
		} else {
			rep.DisabledCount++
		}
		if tw.SubEligible {
			rep.SubEligibleInbounds++
		}
		switch tw.SubExclusionReason {
		case storage.SubExclusionExcluded:
			rep.SubExcludedInbounds++
		case storage.SubExclusionUnknown:
			rep.SubEligibilityUnknown++
		}
		if tw.ClientCountKnown {
			rep.ClientAttachments += tw.ClientCount
			rep.ClientAttachmentsKnown++
		}
		if tw.Protected {
			rep.ProtectedInbounds++
		}
		if tw.Frozen {
			rep.FrozenInbounds++
		}
		switch strings.ToLower(strings.TrimSpace(tw.ObjectiveClass)) {
		case "gaming":
			rep.GamingInbounds++
		case "speed":
			rep.SpeedInbounds++
		default:
			// Unknown is explicit: it is never reported as Speed.
			rep.UnknownObjectiveCnt++
		}
	}
	rep.PanelCount = len(panelSet)
	rep.TotalInboundRecords = len(twins)
	rep.UniqueInboundNames = len(allNames)
	for _, n := range currentRowsByName {
		if n > 1 {
			rep.DuplicateInboundRows += n
		}
	}
	rep.Inbounds = twins
	rep.Edges = edges
	rep.EdgeCount = len(edges)

	seenUnmatchedDNS := make(map[string]bool)
	seenUnmatchedTwin := make(map[string]bool)
	for _, e := range edges {
		if e.VerificationStatus == "verified" {
			rep.VerifiedEdges++
		}
		if e.Ambiguous || e.EdgeKind == "ambiguous_association" {
			rep.AmbiguousEdges = append(rep.AmbiguousEdges, e)
		}
		if e.EdgeKind == "unmatched_dns" && e.DNSRecordKey != "" && !seenUnmatchedDNS[e.DNSRecordKey] {
			seenUnmatchedDNS[e.DNSRecordKey] = true
			if r, ok := dnsByKey[e.DNSRecordKey]; ok {
				rep.UnmatchedDNSRecords = append(rep.UnmatchedDNSRecords, r)
			}
		}
		if e.EdgeKind == "unmatched_inbound" && e.TwinKey != "" && !seenUnmatchedTwin[e.TwinKey] {
			seenUnmatchedTwin[e.TwinKey] = true
			if tw, ok := twinByKey[e.TwinKey]; ok {
				rep.UnmatchedInbounds = append(rep.UnmatchedInbounds, tw)
			}
		}
	}
	rep.UnmatchedDNSCount = len(rep.UnmatchedDNSRecords)
	for _, tw := range rep.UnmatchedInbounds {
		if tw.Stale || !tw.PresentUpstream {
			rep.StaleUnmatchedInboundCnt++
		} else {
			rep.UnmatchedInboundCnt++
		}
	}
	rep.AmbiguousCount = len(rep.AmbiguousEdges)
	rep.Diagnostics = buildInventoryDiagnostics(twins, edges, dnsRecs)
	rep.DiagnosticCounts = map[string]int{}
	for _, d := range rep.Diagnostics {
		rep.DiagnosticCounts[d.Classification]++
	}
	return rep, nil
}

// CountInboundIdentities returns the union of current and tombstoned panel inbound
// identities across the legacy inbounds table and the digital twin table. Identity is
// panel-scoped inbound ID (source_key/panel_id + inbound ID), never a node label or a
// display name: node attribution can change while the inbound stays the same. A row
// retired in one table is not stale while the other table still observes the identity.
func CountInboundIdentities(store *storage.Store) (current, stale, total int, err error) {
	if store == nil {
		return 0, 0, 0, errors.New("storage is not initialized")
	}
	currentSet := map[string]bool{}
	staleSet := map[string]bool{}
	twins, err := store.ListInboundDigitalTwins(storage.InboundTwinFilter{IncludeStale: true})
	if err != nil {
		return 0, 0, 0, err
	}
	panelIDs := map[string]bool{}
	for _, tw := range twins {
		if p := strings.TrimSpace(tw.PanelID); p != "" {
			panelIDs[p] = true
		}
	}
	// With one panel, unattributed legacy rows belong to that panel's identity
	// namespace. With several panels they stay explicitly unattributed.
	legacyPanel := ""
	if len(panelIDs) == 1 {
		for p := range panelIDs {
			legacyPanel = p
		}
	}
	legacy, err := store.InboundsIncludingStale()
	if err != nil {
		return 0, 0, 0, err
	}
	for _, i := range legacy {
		k := inboundLogicalKey(i.SourceKey, legacyPanel, i.ID)
		if i.Stale {
			staleSet[k] = true
		} else {
			currentSet[k] = true
		}
	}
	for _, tw := range twins {
		k := inboundLogicalKey("", tw.PanelID, tw.InboundID)
		if tw.Stale || !tw.PresentUpstream {
			staleSet[k] = true
		} else {
			currentSet[k] = true
		}
	}
	for k := range currentSet {
		delete(staleSet, k)
	}
	current = len(currentSet)
	stale = len(staleSet)
	return current, stale, current + stale, nil
}

func inboundLogicalKey(sourceKey, panelID string, inboundID int) string {
	src := strings.TrimPrefix(strings.TrimSpace(sourceKey), "panel:")
	if src == "" {
		src = strings.TrimSpace(panelID)
	}
	if src == "" {
		src = "legacy"
	}
	return fmt.Sprintf("%s|%d", src, inboundID)
}

// buildInventoryDiagnostics explains each unresolved or uncertain association. It is
// bounded and deterministic and never treats a legitimate non-inbound DNS record as a
// failed VPN mapping.
func buildInventoryDiagnostics(twins []storage.InboundDigitalTwinRecord, edges []storage.InfraDependencyEdgeRecord, dnsRecs []storage.DiscoveredDNSRecord) []InventoryDiagnostic {
	const limit = 128
	var out []InventoryDiagnostic
	add := func(d InventoryDiagnostic) {
		if len(out) < limit {
			out = append(out, d)
		}
	}
	for _, e := range edges {
		switch e.EdgeKind {
		case "unmatched_dns":
			add(InventoryDiagnostic{EntityType: "dns_record", EntityRef: e.SourceLabel, Reason: e.MatchReason,
				Classification: "vpn_unbound",
				Detail:         "DNS record has no explicit endpoint or inbound binding; it may be a legitimate non-VPN record",
				Confidence:     e.Confidence})
		case "unmatched_inbound":
			add(InventoryDiagnostic{EntityType: "inbound", EntityRef: e.SourceLabel, Reason: e.MatchReason,
				Classification: "vpn_unbound",
				Detail:         "inbound has no public endpoint or DNS binding", Confidence: e.Confidence})
		case "ambiguous_association":
			add(InventoryDiagnostic{EntityType: e.SourceType, EntityRef: e.SourceLabel, Reason: e.MatchReason,
				Classification: "ambiguous",
				Detail:         "multiple candidates; an operator-reviewed association is required", Confidence: e.Confidence})
		}
		if e.Stale {
			add(InventoryDiagnostic{EntityType: e.SourceType, EntityRef: e.SourceLabel, Reason: "stale_evidence",
				Classification: "stale", Detail: "upstream observation is stale", Confidence: e.Confidence})
		}
	}
	// Record types that can never be an inbound mapping are reported separately rather
	// than as unmatched VPN failures.
	for _, r := range dnsRecs {
		switch strings.ToUpper(strings.TrimSpace(r.RecordType)) {
		case "A", "AAAA", "CNAME":
		default:
			add(InventoryDiagnostic{EntityType: "dns_record", EntityRef: r.Name + " " + r.RecordType,
				Reason: "non_inbound_record_type", Classification: "non_inbound",
				Detail: "record type is not an inbound mapping candidate (e.g. TXT/MX/NS/SRV)", Confidence: "high"})
		}
	}
	for _, tw := range twins {
		ref := fmt.Sprintf("%s/%d", tw.NodeID, tw.InboundID)
		if tw.MetadataIncomplete {
			add(InventoryDiagnostic{EntityType: "inbound", EntityRef: ref, Reason: "metadata_incomplete",
				Classification: "unresolved",
				Detail:         "public endpoint, certificate, or transport metadata unavailable"})
		}
		if len(tw.PublicHostnames) == 0 && len(tw.ExternalEndpoints) == 0 && tw.AdvertisedPort == 0 {
			add(InventoryDiagnostic{EntityType: "inbound", EntityRef: ref, Reason: "no_explicit_public_endpoint",
				Classification: "unresolved",
				Detail:         "listener address/port known, but no public endpoint configured"})
		}
		if tw.NodeAttribution == storage.NodeAttributionUnresolved {
			add(InventoryDiagnostic{EntityType: "inbound", EntityRef: ref, Reason: "node_attribution_unresolved",
				Classification: "unresolved",
				Detail:         "panel metadata does not identify the owning node; identity is preserved but attribution is explicit"})
		}
	}
	return out
}
