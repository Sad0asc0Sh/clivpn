package storage

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// ExternalEndpointSpec mirrors an independently configured external host/port pair on an inbound.
type ExternalEndpointSpec struct {
	Dest string `json:"dest,omitempty"`
	Port uint16 `json:"port,omitempty"`
}

// InboundRevisionSummary carries a redacted, non-credential summary of an inbound revision.
type InboundRevisionSummary struct {
	Tag                 string   `json:"tag,omitempty"`
	OriginalRemark      string   `json:"original_remark,omitempty"`
	DisplayName         string   `json:"display_name,omitempty"`
	Enable              bool     `json:"enable"`
	ExcludeFromSub      bool     `json:"exclude_from_sub,omitempty"`
	ExcludeFromSubKnown bool     `json:"exclude_from_sub_known,omitempty"`
	SubEligible         bool     `json:"sub_eligible,omitempty"`
	SubExclusionReason  string   `json:"sub_exclusion_reason,omitempty"`
	Direct              bool     `json:"direct"`
	ListenAddr          string   `json:"listen_addr,omitempty"`
	ListenerPort        uint16   `json:"listener_port"`
	AdvertisedPort      uint16   `json:"advertised_port,omitempty"`
	Protocol            string   `json:"protocol"`
	Transport           string   `json:"transport"`
	Security            string   `json:"security"`
	PublicHostnames     []string `json:"public_hostnames,omitempty"`
	CertSNI             string   `json:"cert_sni,omitempty"`
	CertNames           []string `json:"cert_names,omitempty"`
	CertALPN            []string `json:"cert_alpn,omitempty"`
	HasCertFile         bool     `json:"has_cert_file,omitempty"`
	RealityServerNames  []string `json:"reality_server_names,omitempty"`
	RealityTarget       string   `json:"reality_target,omitempty"`
	TransportHost       string   `json:"transport_host,omitempty"`
	TransportPath       string   `json:"transport_path,omitempty"`
	TransportMode       string   `json:"transport_mode,omitempty"`
	ServiceName         string   `json:"service_name,omitempty"`
	SniffingEnabled     bool     `json:"sniffing_enabled,omitempty"`
	ObjectiveClass      string   `json:"objective_class"`
	PresentUpstream     bool     `json:"present_upstream"`
	MetadataIncomplete  bool     `json:"metadata_incomplete,omitempty"`
}

// InboundDigitalTwinRecord persists one versioned normalized inbound digital twin in SQLite.
// Client secrets, UUIDs, private keys, and raw unredacted configs are never persisted.
type InboundDigitalTwinRecord struct {
	TwinKey string `json:"twin_key"`
	// IdentityKey is the stable panel-scoped inbound identity (panelID|inboundID). It
	// survives node reassignment so historical revisions are never lost.
	IdentityKey string `json:"identity_key,omitempty"`
	PanelID     string `json:"panel_id"`
	NodeID      string `json:"node_id"`
	// NodeAttribution records whether the node was resolved from authoritative panel
	// metadata or is explicitly unresolved. It is never guessed from a remark or tag.
	NodeAttribution       string `json:"node_attribution,omitempty"`
	NodeAttributionSource string `json:"node_attribution_source,omitempty"`
	ServerName            string `json:"server_name,omitempty"`
	InboundID             int    `json:"inbound_id"`
	Tag                   string `json:"tag,omitempty"`
	OriginalRemark        string `json:"original_remark,omitempty"`
	DisplayName           string `json:"display_name,omitempty"`
	Enable                bool   `json:"enable"`
	// ExcludeFromSub mirrors the panel flag only when the panel reported it.
	// SubEligible is derived, never guessed: unknown metadata yields an explicit
	// "eligibility_unknown" reason instead of an optimistic true.
	ExcludeFromSub       bool                   `json:"exclude_from_sub,omitempty"`
	ExcludeFromSubKnown  bool                   `json:"exclude_from_sub_known,omitempty"`
	SubEligible          bool                   `json:"sub_eligible,omitempty"`
	SubExclusionReason   string                 `json:"sub_exclusion_reason,omitempty"`
	Direct               bool                   `json:"direct"`
	ListenAddr           string                 `json:"listen_addr,omitempty"`
	ListenerPort         uint16                 `json:"listener_port"`
	AdvertisedPort       uint16                 `json:"advertised_port,omitempty"`
	Protocol             string                 `json:"protocol"`
	Transport            string                 `json:"transport"`
	Security             string                 `json:"security"`
	PublicHostnames      []string               `json:"public_hostnames,omitempty"`
	ExternalEndpoints    []ExternalEndpointSpec `json:"external_endpoints,omitempty"`
	CertSNI              string                 `json:"cert_sni,omitempty"`
	CertNames            []string               `json:"cert_names,omitempty"`
	CertALPN             []string               `json:"cert_alpn,omitempty"`
	HasCertFile          bool                   `json:"has_cert_file,omitempty"`
	RealityServerNames   []string               `json:"reality_server_names,omitempty"`
	RealityTarget        string                 `json:"reality_target,omitempty"`
	TransportHost        string                 `json:"transport_host,omitempty"`
	TransportPath        string                 `json:"transport_path,omitempty"`
	TransportMode        string                 `json:"transport_mode,omitempty"`
	ServiceName          string                 `json:"service_name,omitempty"`
	SniffingEnabled      bool                   `json:"sniffing_enabled,omitempty"`
	ObjectiveClass       string                 `json:"objective_class"`
	ConfigRevision       string                 `json:"config_revision"`
	RevisionNumber       int                    `json:"revision_number"`
	PresentUpstream      bool                   `json:"present_upstream"`
	Stale                bool                   `json:"stale"`
	MetadataIncomplete   bool                   `json:"metadata_incomplete,omitempty"`
	ParseWarnings        []string               `json:"parse_warnings,omitempty"`
	ClientCount          int                    `json:"client_count,omitempty"`
	ActiveClientCount    int                    `json:"active_client_count,omitempty"`
	ClientCountKnown     bool                   `json:"client_count_known,omitempty"`
	UpBytes              int64                  `json:"up_bytes,omitempty"`
	DownBytes            int64                  `json:"down_bytes,omitempty"`
	TotalBytesLimit      int64                  `json:"total_bytes_limit,omitempty"`
	ExpiryTimeUnix       int64                  `json:"expiry_time_unix,omitempty"`
	TrafficCountersKnown bool                   `json:"traffic_counters_known,omitempty"`
	Protected            bool                   `json:"protected"`
	Frozen               bool                   `json:"frozen"`
	RelatedRecordKeys    []string               `json:"related_record_keys,omitempty"`
	FirstSeenAt          time.Time              `json:"first_seen_at"`
	LastSyncedAt         time.Time              `json:"last_synced_at"`
	LastChangedAt        time.Time              `json:"last_changed_at"`
	UpdatedAt            time.Time              `json:"updated_at"`
}

// Canonical node attribution states.
const (
	NodeAttributionResolved   = "resolved"
	NodeAttributionUnresolved = "unresolved"
	// NodeUnresolved is the explicit sentinel used when panel metadata cannot attribute
	// an inbound to a node. It is never treated as a real node identity.
	NodeUnresolved = "unresolved"
)

// Canonical subscription-exclusion reasons. Unknown is explicit: absence of panel
// metadata is never interpreted as "not excluded".
const (
	SubExclusionDisabled = "disabled"
	SubExclusionExcluded = "excluded"
	SubExclusionUnknown  = "eligibility_unknown"
)

// InboundTwinKey returns the stable identity for one inbound twin that survives remark and port changes.
func InboundTwinKey(panelID, nodeID string, inboundID int) string {
	p := firstNonEmptyStr(panelID, "panel-default")
	n := firstNonEmptyStr(nodeID, "master")
	return fmt.Sprintf("%s|%s|%d", p, n, inboundID)
}

// InboundIdentityKey is the node-independent identity of one panel inbound.
func InboundIdentityKey(panelID string, inboundID int) string {
	return fmt.Sprintf("%s|%d", firstNonEmptyStr(panelID, "panel-default"), inboundID)
}

// ComputeInboundConfigRevision hashes normalized structural inbound configuration
// (excluding volatile traffic counters and client secrets).
func ComputeInboundConfigRevision(t InboundDigitalTwinRecord) string {
	summary := t.Summary()
	b, _ := json.Marshal(summary)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Summary extracts the sanitized revision summary tracked in history.
func (t InboundDigitalTwinRecord) Summary() InboundRevisionSummary {
	pubHosts := append([]string(nil), t.PublicHostnames...)
	sort.Strings(pubHosts)
	certNames := append([]string(nil), t.CertNames...)
	sort.Strings(certNames)
	certALPN := append([]string(nil), t.CertALPN...)
	sort.Strings(certALPN)
	realNames := append([]string(nil), t.RealityServerNames...)
	sort.Strings(realNames)
	return InboundRevisionSummary{
		Tag:                 strings.TrimSpace(t.Tag),
		OriginalRemark:      strings.TrimSpace(t.OriginalRemark),
		DisplayName:         strings.TrimSpace(t.DisplayName),
		Enable:              t.Enable,
		ExcludeFromSub:      t.ExcludeFromSub,
		ExcludeFromSubKnown: t.ExcludeFromSubKnown,
		SubEligible:         t.SubEligible,
		SubExclusionReason:  strings.TrimSpace(t.SubExclusionReason),
		Direct:              t.Direct,
		ListenAddr:          strings.TrimSpace(t.ListenAddr),
		ListenerPort:        t.ListenerPort,
		AdvertisedPort:      t.AdvertisedPort,
		Protocol:            strings.ToLower(strings.TrimSpace(t.Protocol)),
		Transport:           strings.ToLower(strings.TrimSpace(t.Transport)),
		Security:            strings.ToLower(strings.TrimSpace(t.Security)),
		PublicHostnames:     pubHosts,
		CertSNI:             strings.ToLower(strings.TrimSpace(t.CertSNI)),
		CertNames:           certNames,
		CertALPN:            certALPN,
		HasCertFile:         t.HasCertFile,
		RealityServerNames:  realNames,
		RealityTarget:       strings.TrimSpace(t.RealityTarget),
		TransportHost:       strings.ToLower(strings.TrimSpace(t.TransportHost)),
		TransportPath:       strings.TrimSpace(t.TransportPath),
		TransportMode:       strings.ToLower(strings.TrimSpace(t.TransportMode)),
		ServiceName:         strings.TrimSpace(t.ServiceName),
		SniffingEnabled:     t.SniffingEnabled,
		ObjectiveClass:      strings.ToLower(strings.TrimSpace(t.ObjectiveClass)),
		PresentUpstream:     t.PresentUpstream,
		MetadataIncomplete:  t.MetadataIncomplete,
	}
}

// InboundRevisionRecord captures one historical configuration transition of an inbound twin.
type InboundRevisionRecord struct {
	ID                  int64     `json:"id"`
	TwinKey             string    `json:"twin_key"`
	PanelID             string    `json:"panel_id"`
	NodeID              string    `json:"node_id"`
	InboundID           int       `json:"inbound_id"`
	RevisionNumber      int       `json:"revision_number"`
	ConfigRevision      string    `json:"config_revision"`
	ChangeKind          string    `json:"change_kind"`
	ChangedFields       []string  `json:"changed_fields,omitempty"`
	PreviousSummaryJSON string    `json:"previous_summary_json,omitempty"`
	CurrentSummaryJSON  string    `json:"current_summary_json,omitempty"`
	ObservedAt          time.Time `json:"observed_at"`
}

// InfraDependencyEdgeRecord persists one evidence-backed edge in the infrastructure dependency graph.
type InfraDependencyEdgeRecord struct {
	EdgeKey              string    `json:"edge_key"`
	EdgeKind             string    `json:"edge_kind"`
	SourceType           string    `json:"source_type"`
	SourceID             string    `json:"source_id"`
	SourceLabel          string    `json:"source_label"`
	TargetType           string    `json:"target_type"`
	TargetID             string    `json:"target_id"`
	TargetLabel          string    `json:"target_label"`
	IPFamily             string    `json:"ip_family,omitempty"`
	Zone                 string    `json:"zone,omitempty"`
	DNSRecordKey         string    `json:"dns_record_key,omitempty"`
	FQDN                 string    `json:"fqdn,omitempty"`
	ServiceID            string    `json:"service_id,omitempty"`
	TwinKey              string    `json:"twin_key,omitempty"`
	PanelID              string    `json:"panel_id,omitempty"`
	NodeID               string    `json:"node_id,omitempty"`
	InboundID            int       `json:"inbound_id,omitempty"`
	AdvertisedPort       uint16    `json:"advertised_port,omitempty"`
	ListenerPort         uint16    `json:"listener_port,omitempty"`
	ListenAddr           string    `json:"listen_addr,omitempty"`
	EvidenceSource       string    `json:"evidence_source"`
	MatchReason          string    `json:"match_reason"`
	Confidence           string    `json:"confidence"`
	VerificationStatus   string    `json:"verification_status"`
	Ambiguous            bool      `json:"ambiguous"`
	Stale                bool      `json:"stale"`
	LastObservedRevision string    `json:"last_observed_revision"`
	LastVerifiedAt       time.Time `json:"last_verified_at"`
	SyncRunID            string    `json:"sync_run_id,omitempty"`
	UpdatedAt            time.Time `json:"updated_at"`
}

// InboundTwinFilter narrows queries over inbound_digital_twins.
type InboundTwinFilter struct {
	NodeID         string
	PanelID        string
	ObjectiveClass string
	IncludeStale   bool
}

// InfraEdgeFilter narrows queries over infra_dependency_edges.
type InfraEdgeFilter struct {
	Zone               string
	NodeID             string
	InboundID          int
	TwinKey            string
	EdgeKind           string
	VerificationStatus string
	OnlyAmbiguous      bool
}

func migrateInfraInventory(db *sql.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS inbound_digital_twins (
			twin_key TEXT PRIMARY KEY,
			identity_key TEXT NOT NULL DEFAULT '',
			panel_id TEXT NOT NULL,
			node_id TEXT NOT NULL,
			node_attribution TEXT NOT NULL DEFAULT 'resolved',
			node_attribution_source TEXT NOT NULL DEFAULT 'legacy',
			server_name TEXT NOT NULL DEFAULT '',
			inbound_id INTEGER NOT NULL,
			tag TEXT NOT NULL DEFAULT '',
			original_remark TEXT NOT NULL DEFAULT '',
			display_name TEXT NOT NULL DEFAULT '',
			enable INTEGER NOT NULL DEFAULT 1,
			exclude_from_sub INTEGER NOT NULL DEFAULT 0,
			exclude_from_sub_known INTEGER NOT NULL DEFAULT 0,
			sub_eligible INTEGER NOT NULL DEFAULT 0,
			sub_exclusion_reason TEXT NOT NULL DEFAULT '',
			direct INTEGER NOT NULL DEFAULT 0,
			listen_addr TEXT NOT NULL DEFAULT '',
			listener_port INTEGER NOT NULL DEFAULT 0,
			advertised_port INTEGER NOT NULL DEFAULT 0,
			protocol TEXT NOT NULL DEFAULT '',
			transport TEXT NOT NULL DEFAULT '',
			security TEXT NOT NULL DEFAULT '',
			public_hostnames_json TEXT NOT NULL DEFAULT '[]',
			external_endpoints_json TEXT NOT NULL DEFAULT '[]',
			cert_sni TEXT NOT NULL DEFAULT '',
			cert_names_json TEXT NOT NULL DEFAULT '[]',
			cert_alpn_json TEXT NOT NULL DEFAULT '[]',
			has_cert_file INTEGER NOT NULL DEFAULT 0,
			reality_server_names_json TEXT NOT NULL DEFAULT '[]',
			reality_target TEXT NOT NULL DEFAULT '',
			transport_host TEXT NOT NULL DEFAULT '',
			transport_path TEXT NOT NULL DEFAULT '',
			transport_mode TEXT NOT NULL DEFAULT '',
			service_name TEXT NOT NULL DEFAULT '',
			sniffing_enabled INTEGER NOT NULL DEFAULT 0,
			objective_class TEXT NOT NULL DEFAULT 'unknown',
			config_revision TEXT NOT NULL DEFAULT '',
			revision_number INTEGER NOT NULL DEFAULT 1,
			present_upstream INTEGER NOT NULL DEFAULT 1,
			stale INTEGER NOT NULL DEFAULT 0,
			metadata_incomplete INTEGER NOT NULL DEFAULT 0,
			parse_warnings_json TEXT NOT NULL DEFAULT '[]',
			client_count INTEGER NOT NULL DEFAULT 0,
			active_client_count INTEGER NOT NULL DEFAULT 0,
			client_count_known INTEGER NOT NULL DEFAULT 0,
			up_bytes INTEGER NOT NULL DEFAULT 0,
			down_bytes INTEGER NOT NULL DEFAULT 0,
			total_bytes_limit INTEGER NOT NULL DEFAULT 0,
			expiry_time_unix INTEGER NOT NULL DEFAULT 0,
			traffic_counters_known INTEGER NOT NULL DEFAULT 0,
			related_record_keys_json TEXT NOT NULL DEFAULT '[]',
			first_seen_at INTEGER NOT NULL DEFAULT 0,
			last_synced_at INTEGER NOT NULL DEFAULT 0,
			last_changed_at INTEGER NOT NULL DEFAULT 0,
			updated_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE INDEX IF NOT EXISTS idx_twin_node_inb ON inbound_digital_twins (node_id, inbound_id)`,
		`CREATE INDEX IF NOT EXISTS idx_twin_panel_present ON inbound_digital_twins (panel_id, present_upstream, stale)`,
		`CREATE INDEX IF NOT EXISTS idx_twin_identity ON inbound_digital_twins (identity_key)`,

		`CREATE TABLE IF NOT EXISTS inbound_revision_history (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			twin_key TEXT NOT NULL,
			panel_id TEXT NOT NULL,
			node_id TEXT NOT NULL,
			inbound_id INTEGER NOT NULL,
			revision_number INTEGER NOT NULL,
			config_revision TEXT NOT NULL,
			change_kind TEXT NOT NULL,
			changed_fields_json TEXT NOT NULL DEFAULT '[]',
			previous_summary_json TEXT NOT NULL DEFAULT '{}',
			current_summary_json TEXT NOT NULL DEFAULT '{}',
			observed_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_twin_rev_hist ON inbound_revision_history (twin_key, revision_number DESC, id DESC)`,

		`CREATE TABLE IF NOT EXISTS infra_dependency_edges (
			edge_key TEXT PRIMARY KEY,
			edge_kind TEXT NOT NULL,
			source_type TEXT NOT NULL,
			source_id TEXT NOT NULL,
			source_label TEXT NOT NULL DEFAULT '',
			target_type TEXT NOT NULL,
			target_id TEXT NOT NULL,
			target_label TEXT NOT NULL DEFAULT '',
			ip_family TEXT NOT NULL DEFAULT '',
			zone TEXT NOT NULL DEFAULT '',
			dns_record_key TEXT NOT NULL DEFAULT '',
			fqdn TEXT NOT NULL DEFAULT '',
			service_id TEXT NOT NULL DEFAULT '',
			twin_key TEXT NOT NULL DEFAULT '',
			panel_id TEXT NOT NULL DEFAULT '',
			node_id TEXT NOT NULL DEFAULT '',
			inbound_id INTEGER NOT NULL DEFAULT 0,
			advertised_port INTEGER NOT NULL DEFAULT 0,
			listener_port INTEGER NOT NULL DEFAULT 0,
			listen_addr TEXT NOT NULL DEFAULT '',
			evidence_source TEXT NOT NULL,
			match_reason TEXT NOT NULL,
			confidence TEXT NOT NULL,
			verification_status TEXT NOT NULL,
			ambiguous INTEGER NOT NULL DEFAULT 0,
			stale INTEGER NOT NULL DEFAULT 0,
			last_observed_revision TEXT NOT NULL DEFAULT '',
			last_verified_at INTEGER NOT NULL DEFAULT 0,
			sync_run_id TEXT NOT NULL DEFAULT '',
			updated_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE INDEX IF NOT EXISTS idx_infra_edge_twin ON infra_dependency_edges (twin_key, node_id, inbound_id)`,
		`CREATE INDEX IF NOT EXISTS idx_infra_edge_zone ON infra_dependency_edges (zone, fqdn, edge_kind)`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return fmt.Errorf("infra inventory schema: %w", err)
		}
	}
	// Additive upgrade for databases created before Phase 10. Legacy rows get an explicit
	// "legacy" attribution source instead of a fabricated resolved claim.
	if err := ensureColumns(db, "inbound_digital_twins", []colDef{
		{name: "identity_key", ddl: "TEXT NOT NULL DEFAULT ''"},
		{name: "node_attribution", ddl: "TEXT NOT NULL DEFAULT 'resolved'"},
		{name: "node_attribution_source", ddl: "TEXT NOT NULL DEFAULT 'legacy'"},
		{name: "exclude_from_sub", ddl: "INTEGER NOT NULL DEFAULT 0"},
		{name: "exclude_from_sub_known", ddl: "INTEGER NOT NULL DEFAULT 0"},
		{name: "sub_eligible", ddl: "INTEGER NOT NULL DEFAULT 0"},
		{name: "sub_exclusion_reason", ddl: "TEXT NOT NULL DEFAULT ''"},
	}); err != nil {
		return err
	}
	if _, err := db.Exec(`UPDATE inbound_digital_twins SET identity_key = panel_id || '|' || inbound_id WHERE identity_key = ''`); err != nil {
		return fmt.Errorf("backfill twin identity: %w", err)
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_twin_identity ON inbound_digital_twins (identity_key)`); err != nil {
		return err
	}
	return nil
}

const twinSelectCols = `twin_key,identity_key,panel_id,node_id,node_attribution,node_attribution_source,server_name,inbound_id,tag,original_remark,display_name,
	enable,exclude_from_sub,exclude_from_sub_known,sub_eligible,sub_exclusion_reason,direct,listen_addr,listener_port,advertised_port,protocol,transport,security,
	public_hostnames_json,external_endpoints_json,cert_sni,cert_names_json,cert_alpn_json,has_cert_file,
	reality_server_names_json,reality_target,transport_host,transport_path,transport_mode,service_name,
	sniffing_enabled,objective_class,config_revision,revision_number,present_upstream,stale,
	metadata_incomplete,parse_warnings_json,client_count,active_client_count,client_count_known,
	up_bytes,down_bytes,total_bytes_limit,expiry_time_unix,traffic_counters_known,related_record_keys_json,
	first_seen_at,last_synced_at,last_changed_at,updated_at`

func scanTwinRow(scanner interface{ Scan(...any) error }) (InboundDigitalTwinRecord, error) {
	var r InboundDigitalTwinRecord
	var enable, exclude, excludeKnown, subEligible, direct, hasCert, sniff, present, stale, incomplete, clientKnown, trafficKnown int
	var lPort, aPort uint16
	var pubJSON, extJSON, certNamesJSON, alpnJSON, realNamesJSON, warnJSON, relKeysJSON string
	var firstAt, syncAt, chgAt, updAt int64
	if err := scanner.Scan(
		&r.TwinKey, &r.IdentityKey, &r.PanelID, &r.NodeID, &r.NodeAttribution, &r.NodeAttributionSource,
		&r.ServerName, &r.InboundID, &r.Tag, &r.OriginalRemark, &r.DisplayName,
		&enable, &exclude, &excludeKnown, &subEligible, &r.SubExclusionReason, &direct,
		&r.ListenAddr, &lPort, &aPort, &r.Protocol, &r.Transport, &r.Security,
		&pubJSON, &extJSON, &r.CertSNI, &certNamesJSON, &alpnJSON, &hasCert,
		&realNamesJSON, &r.RealityTarget, &r.TransportHost, &r.TransportPath, &r.TransportMode, &r.ServiceName,
		&sniff, &r.ObjectiveClass, &r.ConfigRevision, &r.RevisionNumber, &present, &stale,
		&incomplete, &warnJSON, &r.ClientCount, &r.ActiveClientCount, &clientKnown,
		&r.UpBytes, &r.DownBytes, &r.TotalBytesLimit, &r.ExpiryTimeUnix, &trafficKnown, &relKeysJSON,
		&firstAt, &syncAt, &chgAt, &updAt,
	); err != nil {
		return InboundDigitalTwinRecord{}, err
	}
	r.Enable = enable == 1
	r.ExcludeFromSub = exclude == 1
	r.ExcludeFromSubKnown = excludeKnown == 1
	r.SubEligible = subEligible == 1
	r.Direct = direct == 1
	r.ListenerPort = lPort
	r.AdvertisedPort = aPort
	r.HasCertFile = hasCert == 1
	r.SniffingEnabled = sniff == 1
	r.PresentUpstream = present == 1
	r.Stale = stale == 1
	r.MetadataIncomplete = incomplete == 1
	r.ClientCountKnown = clientKnown == 1
	r.TrafficCountersKnown = trafficKnown == 1
	_ = json.Unmarshal([]byte(pubJSON), &r.PublicHostnames)
	_ = json.Unmarshal([]byte(extJSON), &r.ExternalEndpoints)
	_ = json.Unmarshal([]byte(certNamesJSON), &r.CertNames)
	_ = json.Unmarshal([]byte(alpnJSON), &r.CertALPN)
	_ = json.Unmarshal([]byte(realNamesJSON), &r.RealityServerNames)
	_ = json.Unmarshal([]byte(warnJSON), &r.ParseWarnings)
	_ = json.Unmarshal([]byte(relKeysJSON), &r.RelatedRecordKeys)
	r.FirstSeenAt = timeFromUnix(firstAt)
	r.LastSyncedAt = timeFromUnix(syncAt)
	r.LastChangedAt = timeFromUnix(chgAt)
	r.UpdatedAt = timeFromUnix(updAt)
	return r, nil
}

// ReconcileInboundTwinsSnapshot atomically reconciles discovered inbounds against persisted digital twins,
// preserving history across renames/port changes, recording revision transitions, and marking missing-upstream
// inbounds stale when complete is true without deleting history.
func (s *Store) ReconcileInboundTwinsSnapshot(panelID string, complete bool, observed []InboundDigitalTwinRecord, syncedAt time.Time) ([]InboundDigitalTwinRecord, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("storage is not initialized")
	}
	panelID = firstNonEmptyStr(panelID, "panel-default")
	if syncedAt.IsZero() {
		syncedAt = time.Now().UTC()
	}
	syncUnix := unixOrZero(syncedAt)

	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	existing := map[string]InboundDigitalTwinRecord{}
	rows, err := tx.Query(`SELECT `+twinSelectCols+` FROM inbound_digital_twins WHERE panel_id=?`, panelID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		cur, serr := scanTwinRow(rows)
		if serr != nil {
			_ = rows.Close()
			return nil, serr
		}
		existing[cur.TwinKey] = cur
	}
	if rerr := rows.Err(); rerr != nil {
		_ = rows.Close()
		return nil, rerr
	}
	_ = rows.Close()

	// Identity index: the panel-scoped inbound identity, not the mutable node label, is
	// what preserves history across node reassignment. Duplicate legacy identities resolve
	// deterministically to the most recently synchronized row.
	identityIndex := map[string]string{}
	for key, cur := range existing {
		id := cur.IdentityKey
		if id == "" {
			id = InboundIdentityKey(cur.PanelID, cur.InboundID)
		}
		if prevKey, ok := identityIndex[id]; ok {
			if !existing[prevKey].LastSyncedAt.Before(cur.LastSyncedAt) {
				continue
			}
		}
		identityIndex[id] = key
	}

	seen := make(map[string]bool, len(observed))
	out := make([]InboundDigitalTwinRecord, 0, len(observed))

	for _, rec := range observed {
		rec.PanelID = panelID
		rec.NodeID = firstNonEmptyStr(rec.NodeID, "master")
		rec.IdentityKey = InboundIdentityKey(panelID, rec.InboundID)
		if rec.TwinKey == "" {
			rec.TwinKey = InboundTwinKey(panelID, rec.NodeID, rec.InboundID)
		}
		if _, exists := existing[rec.TwinKey]; !exists {
			if stableKey, ok := identityIndex[rec.IdentityKey]; ok {
				rec.TwinKey = stableKey
			}
		}
		rec.NodeAttribution = firstNonEmptyStr(rec.NodeAttribution, NodeAttributionResolved)
		rec.NodeAttributionSource = firstNonEmptyStr(rec.NodeAttributionSource, "legacy")
		rec.PresentUpstream = true
		rec.Stale = false
		rec.LastSyncedAt = syncedAt
		rec.UpdatedAt = syncedAt
		if rec.ConfigRevision == "" {
			rec.ConfigRevision = ComputeInboundConfigRevision(rec)
		}

		prev, exists := existing[rec.TwinKey]
		if !exists {
			rec.RevisionNumber = 1
			rec.FirstSeenAt = syncedAt
			rec.LastChangedAt = syncedAt
			if err := upsertInboundTwinTx(tx, rec); err != nil {
				return nil, err
			}
			curJSON, _ := json.Marshal(rec.Summary())
			if err := insertInboundRevisionTx(tx, InboundRevisionRecord{
				TwinKey:            rec.TwinKey,
				PanelID:            rec.PanelID,
				NodeID:             rec.NodeID,
				InboundID:          rec.InboundID,
				RevisionNumber:     1,
				ConfigRevision:     rec.ConfigRevision,
				ChangeKind:         "created",
				CurrentSummaryJSON: string(curJSON),
				ObservedAt:         syncedAt,
			}); err != nil {
				return nil, err
			}
		} else {
			rec.FirstSeenAt = prev.FirstSeenAt
			if rec.FirstSeenAt.IsZero() {
				rec.FirstSeenAt = syncedAt
			}
			if len(rec.RelatedRecordKeys) == 0 {
				rec.RelatedRecordKeys = prev.RelatedRecordKeys
			}
			nodeChanged := prev.NodeID != rec.NodeID || prev.NodeAttribution != rec.NodeAttribution
			changed := prev.ConfigRevision != rec.ConfigRevision || !prev.PresentUpstream || nodeChanged
			if changed {
				rec.RevisionNumber = prev.RevisionNumber + 1
				if rec.RevisionNumber <= 1 {
					rec.RevisionNumber = 2
				}
				rec.LastChangedAt = syncedAt
				kind, fields := diffTwinSummaries(prev, rec)
				if nodeChanged {
					kind = "node_reassigned"
					fields = append(fields, "node_id")
					if prev.NodeAttribution != rec.NodeAttribution {
						fields = append(fields, "node_attribution")
					}
					fields = dedupeSortedStrings(fields)
				}
				prevJSON, _ := json.Marshal(prev.Summary())
				curJSON, _ := json.Marshal(rec.Summary())
				if err := insertInboundRevisionTx(tx, InboundRevisionRecord{
					TwinKey:             rec.TwinKey,
					PanelID:             rec.PanelID,
					NodeID:              rec.NodeID,
					InboundID:           rec.InboundID,
					RevisionNumber:      rec.RevisionNumber,
					ConfigRevision:      rec.ConfigRevision,
					ChangeKind:          kind,
					ChangedFields:       fields,
					PreviousSummaryJSON: string(prevJSON),
					CurrentSummaryJSON:  string(curJSON),
					ObservedAt:          syncedAt,
				}); err != nil {
					return nil, err
				}
			} else {
				rec.RevisionNumber = prev.RevisionNumber
				if rec.RevisionNumber < 1 {
					rec.RevisionNumber = 1
				}
				rec.LastChangedAt = prev.LastChangedAt
			}
			if err := upsertInboundTwinTx(tx, rec); err != nil {
				return nil, err
			}
		}
		seen[rec.TwinKey] = true
		out = append(out, rec)
	}

	if complete {
		for key, prev := range existing {
			if seen[key] {
				continue
			}
			updated := prev
			wasPresent := prev.PresentUpstream
			updated.PresentUpstream = false
			updated.Stale = true
			updated.UpdatedAt = syncedAt
			updated.ConfigRevision = ComputeInboundConfigRevision(updated)
			if wasPresent {
				updated.RevisionNumber = prev.RevisionNumber + 1
				updated.LastChangedAt = syncedAt
				prevJSON, _ := json.Marshal(prev.Summary())
				curJSON, _ := json.Marshal(updated.Summary())
				if err := insertInboundRevisionTx(tx, InboundRevisionRecord{
					TwinKey:             updated.TwinKey,
					PanelID:             updated.PanelID,
					NodeID:              updated.NodeID,
					InboundID:           updated.InboundID,
					RevisionNumber:      updated.RevisionNumber,
					ConfigRevision:      updated.ConfigRevision,
					ChangeKind:          "missing_upstream",
					ChangedFields:       []string{"present_upstream"},
					PreviousSummaryJSON: string(prevJSON),
					CurrentSummaryJSON:  string(curJSON),
					ObservedAt:          syncedAt,
				}); err != nil {
					return nil, err
				}
			}
			if _, err := tx.Exec(`UPDATE inbound_digital_twins SET present_upstream=0, stale=1, config_revision=?, revision_number=?, last_changed_at=?, updated_at=? WHERE twin_key=?`,
				updated.ConfigRevision, updated.RevisionNumber, unixOrZero(updated.LastChangedAt), syncUnix, key); err != nil {
				return nil, err
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

// MarkPanelTwinsStale marks existing twins for panelID stale on provider failure without deleting history.
func (s *Store) MarkPanelTwinsStale(panelID string, at time.Time) error {
	if s == nil || s.db == nil {
		return errors.New("storage is not initialized")
	}
	panelID = firstNonEmptyStr(panelID, "panel-default")
	if at.IsZero() {
		at = time.Now().UTC()
	}
	_, err := s.db.Exec(`UPDATE inbound_digital_twins SET stale=1, updated_at=? WHERE panel_id=?`,
		unixOrZero(at), panelID)
	return err
}

func dedupeSortedStrings(xs []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(xs))
	for _, x := range xs {
		if x == "" || seen[x] {
			continue
		}
		seen[x] = true
		out = append(out, x)
	}
	sort.Strings(out)
	return out
}

func upsertInboundTwinTx(tx *sql.Tx, r InboundDigitalTwinRecord) error {
	pubJSON, _ := json.Marshal(r.PublicHostnames)
	extJSON, _ := json.Marshal(r.ExternalEndpoints)
	certJSON, _ := json.Marshal(r.CertNames)
	alpnJSON, _ := json.Marshal(r.CertALPN)
	realJSON, _ := json.Marshal(r.RealityServerNames)
	warnJSON, _ := json.Marshal(r.ParseWarnings)
	relJSON, _ := json.Marshal(r.RelatedRecordKeys)

	_, err := tx.Exec(`INSERT INTO inbound_digital_twins (
		twin_key,identity_key,panel_id,node_id,node_attribution,node_attribution_source,server_name,inbound_id,tag,original_remark,display_name,
		enable,direct,listen_addr,listener_port,advertised_port,protocol,transport,security,
		public_hostnames_json,external_endpoints_json,cert_sni,cert_names_json,cert_alpn_json,has_cert_file,
		reality_server_names_json,reality_target,transport_host,transport_path,transport_mode,service_name,
		sniffing_enabled,objective_class,config_revision,revision_number,present_upstream,stale,
		metadata_incomplete,parse_warnings_json,client_count,active_client_count,client_count_known,
		up_bytes,down_bytes,total_bytes_limit,expiry_time_unix,traffic_counters_known,related_record_keys_json,
		first_seen_at,last_synced_at,last_changed_at,updated_at,
		exclude_from_sub,exclude_from_sub_known,sub_eligible,sub_exclusion_reason
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(twin_key) DO UPDATE SET
			identity_key=excluded.identity_key,
			node_id=excluded.node_id,
			node_attribution=excluded.node_attribution,
			node_attribution_source=excluded.node_attribution_source,
			server_name=excluded.server_name,
			tag=excluded.tag,
			original_remark=excluded.original_remark,
			display_name=excluded.display_name,
			enable=excluded.enable,
			direct=excluded.direct,
			listen_addr=excluded.listen_addr,
			listener_port=excluded.listener_port,
			advertised_port=excluded.advertised_port,
			protocol=excluded.protocol,
			transport=excluded.transport,
			security=excluded.security,
			public_hostnames_json=excluded.public_hostnames_json,
			external_endpoints_json=excluded.external_endpoints_json,
			cert_sni=excluded.cert_sni,
			cert_names_json=excluded.cert_names_json,
			cert_alpn_json=excluded.cert_alpn_json,
			has_cert_file=excluded.has_cert_file,
			reality_server_names_json=excluded.reality_server_names_json,
			reality_target=excluded.reality_target,
			transport_host=excluded.transport_host,
			transport_path=excluded.transport_path,
			transport_mode=excluded.transport_mode,
			service_name=excluded.service_name,
			sniffing_enabled=excluded.sniffing_enabled,
			objective_class=excluded.objective_class,
			config_revision=excluded.config_revision,
			revision_number=excluded.revision_number,
			present_upstream=excluded.present_upstream,
			stale=excluded.stale,
			metadata_incomplete=excluded.metadata_incomplete,
			parse_warnings_json=excluded.parse_warnings_json,
			client_count=excluded.client_count,
			active_client_count=excluded.active_client_count,
			client_count_known=excluded.client_count_known,
			up_bytes=excluded.up_bytes,
			down_bytes=excluded.down_bytes,
			total_bytes_limit=excluded.total_bytes_limit,
			expiry_time_unix=excluded.expiry_time_unix,
			traffic_counters_known=excluded.traffic_counters_known,
			related_record_keys_json=excluded.related_record_keys_json,
			first_seen_at=CASE WHEN inbound_digital_twins.first_seen_at > 0 THEN inbound_digital_twins.first_seen_at ELSE excluded.first_seen_at END,
			last_synced_at=excluded.last_synced_at,
			last_changed_at=excluded.last_changed_at,
			updated_at=excluded.updated_at,
			exclude_from_sub=excluded.exclude_from_sub,
			exclude_from_sub_known=excluded.exclude_from_sub_known,
			sub_eligible=excluded.sub_eligible,
			sub_exclusion_reason=excluded.sub_exclusion_reason`,
		r.TwinKey, r.IdentityKey, r.PanelID, r.NodeID, r.NodeAttribution, r.NodeAttributionSource,
		r.ServerName, r.InboundID, r.Tag, r.OriginalRemark, r.DisplayName,
		boolInt(r.Enable), boolInt(r.Direct), r.ListenAddr, r.ListenerPort, r.AdvertisedPort, r.Protocol, r.Transport, r.Security,
		string(pubJSON), string(extJSON), r.CertSNI, string(certJSON), string(alpnJSON), boolInt(r.HasCertFile),
		string(realJSON), r.RealityTarget, r.TransportHost, r.TransportPath, r.TransportMode, r.ServiceName,
		boolInt(r.SniffingEnabled), firstNonEmptyStr(r.ObjectiveClass, "unknown"), r.ConfigRevision, r.RevisionNumber, boolInt(r.PresentUpstream), boolInt(r.Stale),
		boolInt(r.MetadataIncomplete), string(warnJSON), r.ClientCount, r.ActiveClientCount, boolInt(r.ClientCountKnown),
		r.UpBytes, r.DownBytes, r.TotalBytesLimit, r.ExpiryTimeUnix, boolInt(r.TrafficCountersKnown), string(relJSON),
		unixOrZero(r.FirstSeenAt), unixOrZero(r.LastSyncedAt), unixOrZero(r.LastChangedAt), unixOrZero(r.UpdatedAt),
		boolInt(r.ExcludeFromSub), boolInt(r.ExcludeFromSubKnown), boolInt(r.SubEligible), r.SubExclusionReason,
	)
	return err
}

func insertInboundRevisionTx(tx *sql.Tx, rec InboundRevisionRecord) error {
	chJSON, _ := json.Marshal(rec.ChangedFields)
	_, err := tx.Exec(`INSERT INTO inbound_revision_history
		(twin_key,panel_id,node_id,inbound_id,revision_number,config_revision,change_kind,
		 changed_fields_json,previous_summary_json,current_summary_json,observed_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		rec.TwinKey, rec.PanelID, rec.NodeID, rec.InboundID, rec.RevisionNumber, rec.ConfigRevision,
		rec.ChangeKind, string(chJSON), rec.PreviousSummaryJSON, rec.CurrentSummaryJSON, unixOrZero(rec.ObservedAt))
	return err
}

func diffTwinSummaries(prev, next InboundDigitalTwinRecord) (string, []string) {
	ps, ns := prev.Summary(), next.Summary()
	var fields []string
	if ps.ListenerPort != ns.ListenerPort {
		fields = append(fields, "listener_port")
	}
	if ps.AdvertisedPort != ns.AdvertisedPort {
		fields = append(fields, "advertised_port")
	}
	if ps.ListenAddr != ns.ListenAddr {
		fields = append(fields, "listen_addr")
	}
	if ps.OriginalRemark != ns.OriginalRemark {
		fields = append(fields, "remark")
	}
	if ps.Tag != ns.Tag {
		fields = append(fields, "tag")
	}
	if ps.Enable != ns.Enable {
		fields = append(fields, "enable")
	}
	if ps.ExcludeFromSub != ns.ExcludeFromSub || ps.ExcludeFromSubKnown != ns.ExcludeFromSubKnown {
		fields = append(fields, "exclude_from_sub")
	}
	if ps.SubEligible != ns.SubEligible || ps.SubExclusionReason != ns.SubExclusionReason {
		fields = append(fields, "sub_eligibility")
	}
	if ps.Protocol != ns.Protocol {
		fields = append(fields, "protocol")
	}
	if ps.Transport != ns.Transport {
		fields = append(fields, "transport")
	}
	if ps.Security != ns.Security {
		fields = append(fields, "security")
	}
	if ps.CertSNI != ns.CertSNI {
		fields = append(fields, "cert_sni")
	}
	if !stringSlicesEqual(ps.CertNames, ns.CertNames) {
		fields = append(fields, "cert_names")
	}
	if !stringSlicesEqual(ps.CertALPN, ns.CertALPN) {
		fields = append(fields, "cert_alpn")
	}
	if ps.HasCertFile != ns.HasCertFile {
		fields = append(fields, "has_cert_file")
	}
	if ps.RealityTarget != ns.RealityTarget {
		fields = append(fields, "reality_target")
	}
	if ps.TransportHost != ns.TransportHost {
		fields = append(fields, "transport_host")
	}
	if ps.TransportPath != ns.TransportPath {
		fields = append(fields, "transport_path")
	}
	if ps.TransportMode != ns.TransportMode {
		fields = append(fields, "transport_mode")
	}
	if ps.ServiceName != ns.ServiceName {
		fields = append(fields, "service_name")
	}
	if ps.ObjectiveClass != ns.ObjectiveClass {
		fields = append(fields, "objective_class")
	}
	if !stringSlicesEqual(ps.PublicHostnames, ns.PublicHostnames) {
		fields = append(fields, "public_hostnames")
	}
	if !prev.PresentUpstream && next.PresentUpstream {
		fields = append(fields, "present_upstream")
	}

	switch {
	case !prev.PresentUpstream && next.PresentUpstream:
		return "restored", fields
	case ps.Enable && !ns.Enable:
		return "disabled", fields
	case !ps.Enable && ns.Enable:
		return "enabled", fields
	case ps.ExcludeFromSub != ns.ExcludeFromSub || ps.ExcludeFromSubKnown != ns.ExcludeFromSubKnown ||
		ps.SubEligible != ns.SubEligible || ps.SubExclusionReason != ns.SubExclusionReason:
		return "sub_eligibility_changed", fields
	case ps.ListenerPort != ns.ListenerPort || ps.AdvertisedPort != ns.AdvertisedPort:
		return "port_changed", fields
	case ps.OriginalRemark != ns.OriginalRemark || ps.Tag != ns.Tag:
		return "renamed", fields
	default:
		return "config_changed", fields
	}
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ReplaceInfraDependencyGraph atomically persists the full infrastructure dependency graph edges
// and refreshes related_record_keys per inbound twin within one SQLite transaction.
func (s *Store) ReplaceInfraDependencyGraph(edges []InfraDependencyEdgeRecord, relatedByTwin map[string][]string, updatedAt time.Time) error {
	if s == nil || s.db == nil {
		return errors.New("storage is not initialized")
	}
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(`DELETE FROM infra_dependency_edges`); err != nil {
		return err
	}

	stmt, err := tx.Prepare(`INSERT INTO infra_dependency_edges (
		edge_key,edge_kind,source_type,source_id,source_label,target_type,target_id,target_label,
		ip_family,zone,dns_record_key,fqdn,service_id,twin_key,panel_id,node_id,inbound_id,
		advertised_port,listener_port,listen_addr,evidence_source,match_reason,confidence,verification_status,
		ambiguous,stale,last_observed_revision,last_verified_at,sync_run_id,updated_at
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, e := range edges {
		if strings.TrimSpace(e.EdgeKey) == "" {
			return errors.New("edge_key is required")
		}
		if _, err := stmt.Exec(
			e.EdgeKey, e.EdgeKind, e.SourceType, e.SourceID, e.SourceLabel,
			e.TargetType, e.TargetID, e.TargetLabel, e.IPFamily, e.Zone,
			e.DNSRecordKey, e.FQDN, e.ServiceID, e.TwinKey, e.PanelID, e.NodeID, e.InboundID,
			e.AdvertisedPort, e.ListenerPort, e.ListenAddr, e.EvidenceSource, e.MatchReason,
			e.Confidence, e.VerificationStatus, boolInt(e.Ambiguous), boolInt(e.Stale),
			e.LastObservedRevision, unixOrZero(e.LastVerifiedAt), e.SyncRunID, unixOrZero(updatedAt),
		); err != nil {
			return err
		}
	}

	if relatedByTwin != nil {
		if _, err := tx.Exec(`UPDATE inbound_digital_twins SET related_record_keys_json='[]'`); err != nil {
			return err
		}
		updStmt, err := tx.Prepare(`UPDATE inbound_digital_twins SET related_record_keys_json=?, updated_at=? WHERE twin_key=?`)
		if err != nil {
			return err
		}
		defer updStmt.Close()
		for twinKey, keys := range relatedByTwin {
			sort.Strings(keys)
			b, _ := json.Marshal(keys)
			if _, err := updStmt.Exec(string(b), unixOrZero(updatedAt), twinKey); err != nil {
				return err
			}
		}
	}

	return tx.Commit()
}

// ListInboundDigitalTwins returns persisted inbound twins dynamically enriched with live
// operator inbound protection and frozen endpoint states.
func (s *Store) ListInboundDigitalTwins(f InboundTwinFilter) ([]InboundDigitalTwinRecord, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("storage is not initialized")
	}
	var where []string
	var args []any
	if n := strings.TrimSpace(f.NodeID); n != "" {
		where = append(where, "node_id=?")
		args = append(args, n)
	}
	if p := strings.TrimSpace(f.PanelID); p != "" {
		where = append(where, "panel_id=?")
		args = append(args, p)
	}
	if obj := strings.ToLower(strings.TrimSpace(f.ObjectiveClass)); obj != "" {
		where = append(where, "objective_class=?")
		args = append(args, obj)
	}
	if !f.IncludeStale {
		// present_upstream alone is insufficient: a panel failure marks a twin
		// stale without clearing its last-known-good presence.
		where = append(where, "present_upstream=1", "stale=0")
	}

	q := `SELECT ` + twinSelectCols + ` FROM inbound_digital_twins`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY node_id ASC, inbound_id ASC, panel_id ASC"

	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []InboundDigitalTwinRecord
	for rows.Next() {
		r, serr := scanTwinRow(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := s.enrichTwinOperatorState(out); err != nil {
		return nil, err
	}
	return out, nil
}

// GetInboundDigitalTwin fetches one digital twin by node ID and inbound ID.
func (s *Store) GetInboundDigitalTwin(nodeID string, inboundID int) (InboundDigitalTwinRecord, bool, error) {
	if s == nil || s.db == nil {
		return InboundDigitalTwinRecord{}, false, errors.New("storage is not initialized")
	}
	list, err := s.ListInboundDigitalTwins(InboundTwinFilter{NodeID: nodeID, IncludeStale: true})
	if err != nil {
		return InboundDigitalTwinRecord{}, false, err
	}
	for _, item := range list {
		if item.InboundID == inboundID {
			return item, true, nil
		}
	}
	return InboundDigitalTwinRecord{}, false, nil
}

func (s *Store) enrichTwinOperatorState(twins []InboundDigitalTwinRecord) error {
	if len(twins) == 0 {
		return nil
	}
	protSet := map[string]bool{}
	if prots, err := s.ListInboundProtections(); err == nil {
		for _, p := range prots {
			protSet[fmt.Sprintf("%s|%d", strings.TrimSpace(p.NodeID), p.InboundID)] = true
		}
	}
	frozenSet := map[string]bool{}
	if eps, err := s.ListServiceEndpoints(); err == nil {
		for _, ep := range eps {
			if ep.Frozen && strings.TrimSpace(ep.NodeID) != "" && ep.InboundID > 0 {
				frozenSet[fmt.Sprintf("%s|%d", strings.TrimSpace(ep.NodeID), ep.InboundID)] = true
			}
		}
	}
	for i := range twins {
		k := fmt.Sprintf("%s|%d", strings.TrimSpace(twins[i].NodeID), twins[i].InboundID)
		twins[i].Protected = protSet[k]
		twins[i].Frozen = frozenSet[k]
	}
	return nil
}

// ListInboundRevisionHistory returns revision transitions for a twin newest first.
func (s *Store) ListInboundRevisionHistory(twinKey string, limit int) ([]InboundRevisionRecord, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("storage is not initialized")
	}
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.Query(`SELECT id,twin_key,panel_id,node_id,inbound_id,revision_number,config_revision,
		change_kind,changed_fields_json,previous_summary_json,current_summary_json,observed_at
		FROM inbound_revision_history WHERE twin_key=? ORDER BY revision_number DESC, id DESC LIMIT ?`,
		twinKey, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []InboundRevisionRecord
	for rows.Next() {
		var r InboundRevisionRecord
		var chJSON string
		var obsAt int64
		if err := rows.Scan(&r.ID, &r.TwinKey, &r.PanelID, &r.NodeID, &r.InboundID,
			&r.RevisionNumber, &r.ConfigRevision, &r.ChangeKind, &chJSON,
			&r.PreviousSummaryJSON, &r.CurrentSummaryJSON, &obsAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(chJSON), &r.ChangedFields)
		r.ObservedAt = timeFromUnix(obsAt)
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListInfraDependencyEdges returns persisted infrastructure dependency graph edges matching filter.
func (s *Store) ListInfraDependencyEdges(f InfraEdgeFilter) ([]InfraDependencyEdgeRecord, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("storage is not initialized")
	}
	var where []string
	var args []any
	if z := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(f.Zone), ".")); z != "" {
		where = append(where, "zone=?")
		args = append(args, z)
	}
	if n := strings.TrimSpace(f.NodeID); n != "" {
		where = append(where, "node_id=?")
		args = append(args, n)
	}
	if f.InboundID > 0 {
		where = append(where, "inbound_id=?")
		args = append(args, f.InboundID)
	}
	if tk := strings.TrimSpace(f.TwinKey); tk != "" {
		where = append(where, "twin_key=?")
		args = append(args, tk)
	}
	if ek := strings.TrimSpace(f.EdgeKind); ek != "" {
		where = append(where, "edge_kind=?")
		args = append(args, ek)
	}
	if vs := strings.TrimSpace(f.VerificationStatus); vs != "" {
		where = append(where, "verification_status=?")
		args = append(args, vs)
	}
	if f.OnlyAmbiguous {
		where = append(where, "ambiguous=1")
	}

	q := `SELECT edge_key,edge_kind,source_type,source_id,source_label,target_type,target_id,target_label,
		ip_family,zone,dns_record_key,fqdn,service_id,twin_key,panel_id,node_id,inbound_id,
		advertised_port,listener_port,listen_addr,evidence_source,match_reason,confidence,verification_status,
		ambiguous,stale,last_observed_revision,last_verified_at,sync_run_id,updated_at
		FROM infra_dependency_edges`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY edge_kind ASC, zone ASC, fqdn ASC, node_id ASC, inbound_id ASC, edge_key ASC"

	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []InfraDependencyEdgeRecord
	for rows.Next() {
		var e InfraDependencyEdgeRecord
		var ambig, stale int
		var verAt, updAt int64
		if err := rows.Scan(
			&e.EdgeKey, &e.EdgeKind, &e.SourceType, &e.SourceID, &e.SourceLabel,
			&e.TargetType, &e.TargetID, &e.TargetLabel, &e.IPFamily, &e.Zone,
			&e.DNSRecordKey, &e.FQDN, &e.ServiceID, &e.TwinKey, &e.PanelID, &e.NodeID, &e.InboundID,
			&e.AdvertisedPort, &e.ListenerPort, &e.ListenAddr, &e.EvidenceSource, &e.MatchReason,
			&e.Confidence, &e.VerificationStatus, &ambig, &stale,
			&e.LastObservedRevision, &verAt, &e.SyncRunID, &updAt,
		); err != nil {
			return nil, err
		}
		e.Ambiguous = ambig == 1
		e.Stale = stale == 1
		e.LastVerifiedAt = timeFromUnix(verAt)
		e.UpdatedAt = timeFromUnix(updAt)
		out = append(out, e)
	}
	return out, rows.Err()
}
