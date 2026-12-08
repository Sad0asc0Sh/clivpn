package dnsmanager

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"clivpn/internal/storage"
)

const (
	// DiscoveryState* classify overall DNS discovery readiness in status outputs.
	DiscoveryStateNotExecuted      = "not_yet_executed"
	DiscoveryStateProviderUnavail  = "provider_unavailable"
	DiscoveryStateVerifiedZero     = "verified_zero"
	DiscoveryStateSynchronized     = "synchronized"
	defaultDiscoveryStaleThreshold = 6 * time.Hour
)

// DiscoveryOptions configures one read-only DNS discovery pass across allowed zones.
type DiscoveryOptions struct {
	Zones          []string
	ProviderName   string
	ProviderReason string
	Now            func() time.Time
	SyncRunID      string
}

// ZoneDiscoveryReport summarizes read-only enumeration and reconciliation for one DNS zone.
type ZoneDiscoveryReport struct {
	Provider                  string         `json:"provider"`
	Zone                      string         `json:"zone"`
	ZoneID                    string         `json:"zone_id,omitempty"`
	Status                    string         `json:"status"`
	Complete                  bool           `json:"complete"`
	ProviderAvailable         bool           `json:"provider_available"`
	PreservedPreviousSnapshot bool           `json:"preserved_previous_snapshot"`
	TotalRecords              int            `json:"total_records"`
	RawRecordsFetched         int            `json:"raw_records_fetched"`
	DuplicatesRemoved         int            `json:"duplicates_removed"`
	PagesFetched              int            `json:"pages_fetched"`
	ACount                    int            `json:"a_count"`
	AAAACount                 int            `json:"aaaa_count"`
	CNAMECount                int            `json:"cname_count"`
	OtherCount                int            `json:"other_count"`
	TypeCounts                map[string]int `json:"type_counts,omitempty"`
	MatchedCount              int            `json:"matched_count"`
	UnmatchedCount            int            `json:"unmatched_count"`
	AmbiguousCount            int            `json:"ambiguous_count"`
	OwnershipUnverifiedCount  int            `json:"ownership_unverified_count"`
	AuthorizedCount           int            `json:"authorized_count"`
	MissingUpstreamCount      int            `json:"missing_upstream_count"`
	DiscoveredAt              time.Time      `json:"discovered_at,omitempty"`
	LastSuccessAt             time.Time      `json:"last_success_at,omitempty"`
	Error                     string         `json:"error,omitempty"`
}

// DiscoveryReport aggregates one read-only discovery run across all target zones.
type DiscoveryReport struct {
	SyncRunID           string                `json:"sync_run_id"`
	Provider            string                `json:"provider"`
	Enabled             bool                  `json:"enabled"`
	RequestedZones      []string              `json:"requested_zones"`
	OverallStatus       string                `json:"overall_status"`
	TotalRecords        int                   `json:"total_records"`
	ACount              int                   `json:"a_count"`
	AAAACount           int                   `json:"aaaa_count"`
	CNAMECount          int                   `json:"cname_count"`
	OtherCount          int                   `json:"other_count"`
	MatchedCount        int                   `json:"matched_count"`
	UnmatchedCount      int                   `json:"unmatched_count"`
	AmbiguousCount      int                   `json:"ambiguous_count"`
	OwnershipUnverified int                   `json:"ownership_unverified_count"`
	AuthorizedCount     int                   `json:"authorized_count"`
	MissingUpstream     int                   `json:"missing_upstream_count"`
	ZoneReports         []ZoneDiscoveryReport `json:"zone_reports"`
	Errors              []string              `json:"errors,omitempty"`
	CompletedAt         time.Time             `json:"completed_at"`
}

// DNSStatusSummary provides an unambiguous view separating managed records,
// discovered provider inventory, unexecuted discovery, provider unavailability, and verified zero zones.
type DNSStatusSummary struct {
	Enabled             bool                                   `json:"enabled"`
	Provider            string                                 `json:"provider"`
	AllowedZones        []string                               `json:"allowed_zones"`
	AllowWildcardPerms  bool                                   `json:"allow_wildcard_perms"`
	EndpointsCount      int                                    `json:"endpoints_count"`
	ManagedRecords      int                                    `json:"managed_records"`
	DiscoveredRecords   int                                    `json:"discovered_records"`
	MissingUpstream     int                                    `json:"missing_upstream_records"`
	StaleRecords        int                                    `json:"stale_records"`
	ActiveLocks         int                                    `json:"active_locks"`
	DiscoveryState      string                                 `json:"discovery_state"`
	DiscoveryReason     string                                 `json:"discovery_reason"`
	DiscoveryExecuted   bool                                   `json:"discovery_executed"`
	ProviderAvailable   bool                                   `json:"provider_available"`
	VerifiedZero        bool                                   `json:"verified_zero"`
	Stale               bool                                   `json:"stale"`
	LastAttemptAt       time.Time                              `json:"last_attempt_at,omitempty"`
	LastSuccessAt       time.Time                              `json:"last_success_at,omitempty"`
	ClassCounts         map[string]int                         `json:"class_counts"`
	ReconciliationCount map[string]int                         `json:"reconciliation_counts"`
	ZoneStatuses        []storage.DNSZoneDiscoveryStatusRecord `json:"zone_statuses"`
}

func newSyncRunID(now time.Time) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("disc-%d-%s", now.Unix(), hex.EncodeToString(b[:]))
}

func isZoneInAllowlist(allowed []string, zone string) bool {
	clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	if clean == "" {
		return false
	}
	for _, z := range allowed {
		if strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(z), "."), clean) {
			return true
		}
	}
	return false
}

func normalizeZones(zones []string) []string {
	var out []string
	seen := make(map[string]bool, len(zones))
	for _, z := range zones {
		clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(z), "."))
		if clean == "" || seen[clean] {
			continue
		}
		seen[clean] = true
		out = append(out, clean)
	}
	return out
}

// DiscoverInventory performs read-only DNS inventory discovery for allowed zones, reconciles
// discovered records with registered service_endpoints without auto-authorizing anything,
// and atomically persists snapshots while preserving previous snapshots if a provider fails.
func DiscoverInventory(ctx context.Context, store *storage.Store, prov Provider, cfg EngineConfig, opts DiscoveryOptions) (DiscoveryReport, error) {
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	now := nowFn().UTC()
	if ctx == nil {
		ctx = context.Background()
	}
	runID := strings.TrimSpace(opts.SyncRunID)
	if runID == "" {
		runID = newSyncRunID(now)
	}

	provName := strings.ToLower(strings.TrimSpace(opts.ProviderName))
	if prov != nil {
		provName = strings.ToLower(strings.TrimSpace(prov.Name()))
	}
	allowed := normalizeZones(cfg.AllowedZones)
	targets := normalizeZones(opts.Zones)
	if len(targets) == 0 {
		targets = allowed
	}

	rep := DiscoveryReport{
		SyncRunID:      runID,
		Provider:       provName,
		Enabled:        cfg.Enabled,
		RequestedZones: targets,
		CompletedAt:    now,
	}

	if store == nil {
		return rep, errors.New("state store is required for dns discovery")
	}

	// Reject any explicitly requested zone outside the strict operator allowlist before talking to provider.
	var unauthZones []string
	for _, z := range targets {
		if !isZoneInAllowlist(allowed, z) {
			unauthZones = append(unauthZones, z)
			rep.ZoneReports = append(rep.ZoneReports, ZoneDiscoveryReport{
				Provider: provName,
				Zone:     z,
				Status:   storage.DNSZoneDiscoveryUnauthorized,
				Error:    fmt.Errorf("%w: %q", ErrZoneUnauthorized, z).Error(),
			})
			rep.Errors = append(rep.Errors, fmt.Sprintf("%s: %v", z, ErrZoneUnauthorized))
		}
	}
	if len(unauthZones) > 0 {
		rep.OverallStatus = storage.DNSZoneDiscoveryUnauthorized
		return rep, fmt.Errorf("%w: %s", ErrZoneUnauthorized, strings.Join(unauthZones, ", "))
	}
	if len(targets) == 0 {
		rep.OverallStatus = storage.DNSZoneDiscoveryProviderUnavailable
		err := errors.New("no allowed_zones configured for dns discovery")
		rep.Errors = append(rep.Errors, err.Error())
		return rep, err
	}

	if !cfg.Enabled || prov == nil {
		reason := strings.TrimSpace(opts.ProviderReason)
		if reason == "" {
			if !cfg.Enabled {
				reason = "dns_manager is disabled in config"
			} else {
				reason = fmt.Sprintf("dns provider %q is unavailable or missing credentials", firstNonEmpty(provName, "none"))
			}
		}
		if provName != "" {
			for _, z := range targets {
				if ferr := store.RecordZoneDiscoveryFailure(provName, z, "", storage.DNSZoneDiscoveryProviderUnavailable, now, reason); ferr != nil {
					rep.Errors = append(rep.Errors, fmt.Sprintf("%s: persist failure status: %v", z, ferr))
					rep.OverallStatus = storage.DNSZoneDiscoveryError
					return rep, fmt.Errorf("persist dns failure status: %w", ferr)
				}
				prev, hasPrev, _ := store.GetZoneDiscoveryStatus(provName, z)
				zr := ZoneDiscoveryReport{
					Provider:                  provName,
					Zone:                      z,
					ZoneID:                    prev.ZoneID,
					Status:                    storage.DNSZoneDiscoveryProviderUnavailable,
					PreservedPreviousSnapshot: hasPrev && prev.LastSuccessAt.Unix() > 0,
					TotalRecords:              prev.TotalRecords,
					LastSuccessAt:             prev.LastSuccessAt,
					Error:                     reason,
				}
				rep.ZoneReports = append(rep.ZoneReports, zr)
			}
		}
		rep.OverallStatus = storage.DNSZoneDiscoveryProviderUnavailable
		rep.Errors = append(rep.Errors, reason)
		return rep, fmt.Errorf("%w: %s", ErrProviderUnavailable, reason)
	}

	endpoints, err := store.ListServiceEndpoints()
	if err != nil {
		rep.OverallStatus = storage.DNSZoneDiscoveryError
		rep.Errors = append(rep.Errors, err.Error())
		return rep, fmt.Errorf("read service_endpoints: %w", err)
	}
	epByTuple := indexEndpointsByTuple(endpoints)
	epByRecordID := indexEndpointsByRecordID(endpoints)

	managedOwner := strings.TrimSpace(cfg.ManagedRecordOwner)
	if managedOwner == "" {
		managedOwner = "clivpn-managed"
	}

	var errs []error
	allOK := true
	for _, z := range targets {
		zRes, zErr := listZoneWithMetadata(ctx, prov, z, now)
		if zErr != nil {
			allOK = false
			failStatus := classifyDiscoveryFailureStatus(zErr, zRes.Partial)
			prev, hasPrev, _ := store.GetZoneDiscoveryStatus(provName, z)
			if rerr := store.RecordZoneDiscoveryFailure(provName, z, zRes.ZoneID, failStatus, now, zErr.Error()); rerr != nil {
				rep.OverallStatus = storage.DNSZoneDiscoveryError
				rep.Errors = append(rep.Errors, rerr.Error())
				return rep, fmt.Errorf("record dns discovery failure for %s: %w", z, rerr)
			}
			zr := ZoneDiscoveryReport{
				Provider:                  provName,
				Zone:                      z,
				ZoneID:                    firstNonEmpty(zRes.ZoneID, prev.ZoneID),
				Status:                    failStatus,
				Complete:                  false,
				ProviderAvailable:         false,
				PreservedPreviousSnapshot: hasPrev && !prev.LastSuccessAt.IsZero(),
				TotalRecords:              prev.TotalRecords,
				RawRecordsFetched:         zRes.RawCount,
				PagesFetched:              zRes.PagesFetched,
				LastSuccessAt:             prev.LastSuccessAt,
				Error:                     zErr.Error(),
			}
			rep.ZoneReports = append(rep.ZoneReports, zr)
			rep.Errors = append(rep.Errors, fmt.Sprintf("%s: %s", z, zErr.Error()))
			errs = append(errs, fmt.Errorf("zone %s: %w", z, zErr))
			continue
		}

		// Reconcile complete zone records read-only against managed endpoints.
		tupleCounts := countDiscoveredByTuple(zRes.Records)
		zoneStatus, storageRecs := reconcileZoneRecords(provName, z, zRes, tupleCounts, epByTuple, epByRecordID, managedOwner, runID, now)

		if serr := store.SaveZoneDiscoverySnapshot(zoneStatus, storageRecs); serr != nil {
			allOK = false
			rep.OverallStatus = storage.DNSZoneDiscoveryError
			rep.Errors = append(rep.Errors, fmt.Sprintf("%s: %v", z, serr))
			return rep, fmt.Errorf("persist dns inventory for %s: %w", z, serr)
		}

		persistedStatus, _, _ := store.GetZoneDiscoveryStatus(provName, z)
		zr := ZoneDiscoveryReport{
			Provider:                 provName,
			Zone:                     z,
			ZoneID:                   zoneStatus.ZoneID,
			Status:                   zoneStatus.Status,
			Complete:                 zoneStatus.Complete,
			ProviderAvailable:        true,
			TotalRecords:             zoneStatus.TotalRecords,
			RawRecordsFetched:        zoneStatus.RawRecordsFetched,
			DuplicatesRemoved:        zRes.DuplicatesRemoved,
			PagesFetched:             zoneStatus.PagesFetched,
			ACount:                   zoneStatus.ACount,
			AAAACount:                zoneStatus.AAAACount,
			CNAMECount:               zoneStatus.CNAMECount,
			OtherCount:               zoneStatus.OtherCount,
			TypeCounts:               zoneStatus.TypeCounts,
			MatchedCount:             zoneStatus.MatchedCount,
			UnmatchedCount:           zoneStatus.UnmatchedCount,
			AmbiguousCount:           zoneStatus.AmbiguousCount,
			OwnershipUnverifiedCount: zoneStatus.OwnershipUnverifiedCount,
			AuthorizedCount:          zoneStatus.AuthorizedCount,
			MissingUpstreamCount:     persistedStatus.MissingUpstreamCount,
			DiscoveredAt:             now,
			LastSuccessAt:            now,
		}
		rep.ZoneReports = append(rep.ZoneReports, zr)
		rep.TotalRecords += zr.TotalRecords
		rep.ACount += zr.ACount
		rep.AAAACount += zr.AAAACount
		rep.CNAMECount += zr.CNAMECount
		rep.OtherCount += zr.OtherCount
		rep.MatchedCount += zr.MatchedCount
		rep.UnmatchedCount += zr.UnmatchedCount
		rep.AmbiguousCount += zr.AmbiguousCount
		rep.OwnershipUnverified += zr.OwnershipUnverifiedCount
		rep.AuthorizedCount += zr.AuthorizedCount
		rep.MissingUpstream += zr.MissingUpstreamCount
	}

	if allOK {
		if rep.TotalRecords == 0 {
			rep.OverallStatus = DiscoveryStateVerifiedZero
		} else {
			rep.OverallStatus = DiscoveryStateSynchronized
		}
		return rep, nil
	}
	rep.OverallStatus = storage.DNSZoneDiscoveryProviderUnavailable
	return rep, errors.Join(errs...)
}

func listZoneWithMetadata(ctx context.Context, prov Provider, zone string, now time.Time) (ZoneDiscoveryResult, error) {
	if ip, ok := prov.(InventoryProvider); ok {
		return ip.ListZoneRecords(ctx, zone)
	}
	recs, err := prov.ListRecords(ctx, zone)
	if err != nil {
		return ZoneDiscoveryResult{Provider: prov.Name(), Zone: zone, DiscoveredAt: now}, err
	}
	return ZoneDiscoveryResult{
		Provider:          prov.Name(),
		Zone:              zone,
		Records:           recs,
		RawCount:          len(recs),
		DeduplicatedCount: len(recs),
		PagesFetched:      1,
		Complete:          true,
		DiscoveredAt:      now,
	}, nil
}

func classifyDiscoveryFailureStatus(err error, partial bool) string {
	switch {
	case errors.Is(err, ErrZoneUnauthorized):
		return storage.DNSZoneDiscoveryUnauthorized
	case partial || errors.Is(err, ErrPartialDiscovery):
		return storage.DNSZoneDiscoveryPartial
	case errors.Is(err, ErrProviderAuthFailed), errors.Is(err, ErrRateLimited), errors.Is(err, ErrProviderUnavailable):
		return storage.DNSZoneDiscoveryProviderUnavailable
	default:
		return storage.DNSZoneDiscoveryProviderUnavailable
	}
}

func tupleKey(zone, name, recordType string) string {
	return fmt.Sprintf("%s|%s|%s",
		strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), ".")),
		strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), ".")),
		strings.ToUpper(strings.TrimSpace(recordType)),
	)
}

func indexEndpointsByTuple(eps []storage.ServiceEndpointRecord) map[string][]storage.ServiceEndpointRecord {
	out := make(map[string][]storage.ServiceEndpointRecord)
	for _, ep := range eps {
		k := tupleKey(ep.DNSZone, ep.RecordName, firstNonEmpty(ep.RecordType, "A"))
		out[k] = append(out[k], ep)
	}
	return out
}

func indexEndpointsByRecordID(eps []storage.ServiceEndpointRecord) map[string][]storage.ServiceEndpointRecord {
	out := make(map[string][]storage.ServiceEndpointRecord)
	for _, ep := range eps {
		if id := strings.TrimSpace(ep.RecordID); id != "" {
			out[id] = append(out[id], ep)
		}
	}
	return out
}

func countDiscoveredByTuple(recs []DNSRecord) map[string]int {
	out := make(map[string]int, len(recs))
	for _, r := range recs {
		out[tupleKey(r.Zone, r.Name, r.Type)]++
	}
	return out
}

func reconcileZoneRecords(
	provider, zone string,
	res ZoneDiscoveryResult,
	tupleCounts map[string]int,
	epByTuple map[string][]storage.ServiceEndpointRecord,
	epByRecordID map[string][]storage.ServiceEndpointRecord,
	managedOwner, runID string,
	now time.Time,
) (storage.DNSZoneDiscoveryStatusRecord, []storage.DiscoveredDNSRecord) {
	status := storage.DNSZoneDiscoveryStatusRecord{
		ZoneKey:           strings.ToLower(provider) + "|" + strings.ToLower(zone),
		Provider:          strings.ToLower(provider),
		Zone:              strings.ToLower(zone),
		ZoneID:            res.ZoneID,
		Status:            storage.DNSZoneDiscoveryOK,
		Complete:          true,
		ProviderAvailable: true,
		TotalRecords:      len(res.Records),
		RawRecordsFetched: res.RawCount,
		TypeCounts:        map[string]int{},
		PagesFetched:      res.PagesFetched,
		LastAttemptAt:     now,
		LastSuccessAt:     now,
		UpdatedAt:         now,
	}

	out := make([]storage.DiscoveredDNSRecord, 0, len(res.Records))
	for _, r := range res.Records {
		recType := strings.ToUpper(strings.TrimSpace(r.Type))
		recClass := ClassifyRecordType(recType)
		status.TypeCounts[recType]++
		switch recClass {
		case RecordClassA:
			status.ACount++
		case RecordClassAAAA:
			status.AAAACount++
		case RecordClassCNAME:
			status.CNAMECount++
		default:
			status.OtherCount++
		}

		// OwnershipVerified strictly requires non-empty clivpn-owner match (never treats empty OwnerTag as verified).
		ownershipOK := managedOwner != "" && strings.TrimSpace(r.OwnerTag) == managedOwner
		if !ownershipOK {
			status.OwnershipUnverifiedCount++
		}

		tk := tupleKey(r.Zone, r.Name, recType)
		upstreamCount := tupleCounts[tk]
		epMatches := epByTuple[tk]

		state := storage.DNSInventoryUnmatched
		matchedSvcID := ""
		authorized := false

		switch {
		case upstreamCount > 1:
			// Multiple upstream records share this exact (zone, fqdn, type); never blindly match or authorize.
			state = storage.DNSInventoryAmbiguous
			status.AmbiguousCount++
			if idEps := epByRecordID[r.ID]; len(idEps) == 1 {
				matchedSvcID = idEps[0].ServiceID
			}
		case len(epMatches) > 1:
			state = storage.DNSInventoryAmbiguous
			status.AmbiguousCount++
		case len(epMatches) == 1:
			ep := epMatches[0]
			state = storage.DNSInventoryMatched
			matchedSvcID = ep.ServiceID
			status.MatchedCount++
			// Discovery NEVER auto-authorizes a record; authorization comes exclusively from an already
			// operator-authorized endpoint whose ownership also checks out against live DNS metadata.
			authorized = ep.Authorized && ep.OwnershipVerified && ownershipOK
		default:
			state = storage.DNSInventoryUnmatched
			status.UnmatchedCount++
		}
		if authorized {
			status.AuthorizedCount++
		}

		out = append(out, storage.DiscoveredDNSRecord{
			InventoryKey:      DiscoveredInventoryKey(provider, zone, firstNonEmpty(r.ID, fmt.Sprintf("%s|%s|%s", r.Name, recType, r.Content))),
			Provider:          strings.ToLower(provider),
			Zone:              strings.ToLower(zone),
			ZoneID:            firstNonEmpty(r.ZoneID, res.ZoneID),
			ProviderRecordID:  r.ID,
			Name:              strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Name), ".")),
			RecordType:        recType,
			RecordClass:       recClass,
			Content:           strings.TrimSpace(r.Content),
			TTL:               r.TTL,
			Proxied:           r.Proxied,
			OwnerTag:          strings.TrimSpace(r.OwnerTag),
			Comment:           r.Comment,
			ModifiedOn:        strings.TrimSpace(r.ModifiedOn),
			RevisionHash:      RecordRevisionHash(r),
			DiscoveredAt:      now,
			LastSeenAt:        now,
			SyncRunID:         runID,
			InventoryState:    state,
			MatchedServiceID:  matchedSvcID,
			OwnershipVerified: ownershipOK,
			Authorized:        authorized,
			UpdatedAt:         now,
		})
	}
	return status, out
}

// InspectInventoryStatus computes a non-mutating DNS status snapshot distinguishing managed records,
// discovered provider inventory, unexecuted discovery, provider unavailability, stale snapshots, and verified zero zones.
func InspectInventoryStatus(store *storage.Store, cfg EngineConfig, prov Provider, now time.Time, staleAfter time.Duration) (DNSStatusSummary, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if staleAfter <= 0 {
		staleAfter = defaultDiscoveryStaleThreshold
	}
	provName := strings.ToLower(strings.TrimSpace(cfg.ProviderName))
	if prov != nil && strings.TrimSpace(prov.Name()) != "" {
		provName = strings.ToLower(strings.TrimSpace(prov.Name()))
	}
	sum := DNSStatusSummary{
		Enabled:      cfg.Enabled,
		Provider:     provName,
		AllowedZones: normalizeZones(cfg.AllowedZones),
		ClassCounts: map[string]int{
			RecordClassA:     0,
			RecordClassAAAA:  0,
			RecordClassCNAME: 0,
			RecordClassOther: 0,
		},
		ReconciliationCount: map[string]int{
			storage.DNSInventoryMatched:         0,
			storage.DNSInventoryUnmatched:       0,
			storage.DNSInventoryAmbiguous:       0,
			storage.DNSInventoryMissingUpstream: 0,
			"ownership_unverified":              0,
			"authorized":                        0,
			"stale":                             0,
		},
	}
	if store == nil {
		sum.DiscoveryState = DiscoveryStateProviderUnavail
		sum.DiscoveryReason = "state store unavailable"
		return sum, errors.New("state store unavailable")
	}

	eps, err := store.ListServiceEndpoints()
	if err != nil {
		return sum, err
	}
	managed, err := store.ListManagedDNSRecords()
	if err != nil {
		return sum, err
	}
	locks, err := store.ListDNSLocks()
	if err != nil {
		return sum, err
	}
	sum.EndpointsCount = len(eps)
	sum.ManagedRecords = len(managed)
	sum.ActiveLocks = len(locks)

	zoneStatuses, err := store.ListZoneDiscoveryStatuses("")
	if err != nil {
		return sum, err
	}
	if provName != "" {
		var filtered []storage.DNSZoneDiscoveryStatusRecord
		for _, zs := range zoneStatuses {
			if zs.Provider == provName {
				filtered = append(filtered, zs)
			}
		}
		if len(filtered) > 0 {
			zoneStatuses = filtered
		}
	}
	sum.ZoneStatuses = zoneStatuses

	allRecs, err := store.ListDiscoveredDNSRecords(storage.DiscoveredDNSFilter{
		Provider:               provName,
		IncludeMissingUpstream: true,
	})
	if err != nil {
		return sum, err
	}
	for _, r := range allRecs {
		if r.MissingUpstream {
			sum.MissingUpstream++
			sum.ReconciliationCount[storage.DNSInventoryMissingUpstream]++
			continue
		}
		sum.DiscoveredRecords++
		sum.ClassCounts[firstNonEmpty(r.RecordClass, RecordClassOther)]++
		sum.ReconciliationCount[r.InventoryState]++
		if !r.OwnershipVerified {
			sum.ReconciliationCount["ownership_unverified"]++
		}
		if r.Authorized {
			sum.ReconciliationCount["authorized"]++
		}
		if r.Stale {
			sum.StaleRecords++
			sum.ReconciliationCount["stale"]++
		}
	}

	statusByZone := make(map[string]storage.DNSZoneDiscoveryStatusRecord, len(zoneStatuses))
	for _, zs := range zoneStatuses {
		statusByZone[zs.Zone] = zs
		if zs.LastAttemptAt.After(sum.LastAttemptAt) {
			sum.LastAttemptAt = zs.LastAttemptAt
		}
		if zs.LastSuccessAt.After(sum.LastSuccessAt) {
			sum.LastSuccessAt = zs.LastSuccessAt
		}
	}

	if len(zoneStatuses) == 0 {
		sum.DiscoveryExecuted = false
		sum.ProviderAvailable = prov != nil && cfg.Enabled
		if !sum.ProviderAvailable {
			sum.DiscoveryState = DiscoveryStateProviderUnavail
			sum.DiscoveryReason = "DNS discovery has not executed and DNS provider is disabled or unavailable"
		} else {
			sum.DiscoveryState = DiscoveryStateNotExecuted
			sum.DiscoveryReason = "DNS discovery has not been executed yet; 0 here reflects uncollected inventory rather than empty DNS zones"
		}
		return sum, nil
	}

	sum.DiscoveryExecuted = true
	anyUnavailable := false
	allAllowedCovered := len(sum.AllowedZones) > 0
	allComplete := true
	anyStale := sum.StaleRecords > 0
	var unavailZones []string

	for _, z := range sum.AllowedZones {
		zs, ok := statusByZone[z]
		if !ok {
			allAllowedCovered = false
			allComplete = false
			continue
		}
		if !zs.ProviderAvailable || zs.Status == storage.DNSZoneDiscoveryProviderUnavailable ||
			zs.Status == storage.DNSZoneDiscoveryUnauthorized || zs.Status == storage.DNSZoneDiscoveryPartial || !zs.Complete {
			anyUnavailable = true
			allComplete = false
			unavailZones = append(unavailZones, z)
		}
		if zs.LastSuccessAt.IsZero() || now.Sub(zs.LastSuccessAt) > staleAfter {
			anyStale = true
		}
	}
	// Also inspect stored zones if allowed_zones wasn't populated cleanly.
	if len(sum.AllowedZones) == 0 {
		allAllowedCovered = len(zoneStatuses) > 0
		for _, zs := range zoneStatuses {
			if !zs.ProviderAvailable || !zs.Complete {
				anyUnavailable = true
				allComplete = false
				unavailZones = append(unavailZones, zs.Zone)
			}
			if zs.LastSuccessAt.IsZero() || now.Sub(zs.LastSuccessAt) > staleAfter {
				anyStale = true
			}
		}
	}

	sum.ProviderAvailable = !anyUnavailable && prov != nil && cfg.Enabled
	sum.Stale = anyStale

	switch {
	case anyUnavailable || prov == nil || !cfg.Enabled:
		sum.DiscoveryState = DiscoveryStateProviderUnavail
		if len(unavailZones) > 0 {
			if sum.DiscoveredRecords > 0 && !sum.LastSuccessAt.IsZero() {
				sum.DiscoveryReason = fmt.Sprintf("provider unavailable for zone(s) %v; preserving cached snapshot of %d record(s) from %s",
					unavailZones, sum.DiscoveredRecords, sum.LastSuccessAt.Format(time.RFC3339))
			} else {
				sum.DiscoveryReason = fmt.Sprintf("provider unavailable for zone(s) %v; no complete snapshot available", unavailZones)
			}
		} else if sum.DiscoveredRecords > 0 && !sum.LastSuccessAt.IsZero() {
			sum.DiscoveryReason = fmt.Sprintf("provider %q is currently disabled or unavailable; preserving cached snapshot of %d record(s) from %s",
				firstNonEmpty(provName, "none"), sum.DiscoveredRecords, sum.LastSuccessAt.Format(time.RFC3339))
		} else {
			sum.DiscoveryReason = fmt.Sprintf("provider %q is disabled or unavailable", firstNonEmpty(provName, "none"))
		}
	case !allAllowedCovered || !allComplete:
		sum.DiscoveryState = DiscoveryStateNotExecuted
		sum.DiscoveryReason = "discovery has not yet completed across all configured allowed zones"
	case sum.DiscoveredRecords == 0:
		sum.DiscoveryState = DiscoveryStateVerifiedZero
		sum.VerifiedZero = true
		sum.DiscoveryReason = fmt.Sprintf("all %d allowed zone(s) returned genuine verified 0 records at %s", len(zoneStatuses), sum.LastSuccessAt.Format(time.RFC3339))
	default:
		sum.DiscoveryState = DiscoveryStateSynchronized
		if anyStale {
			sum.DiscoveryReason = fmt.Sprintf("discovered %d record(s) across %d zone(s) (snapshot older than %s)", sum.DiscoveredRecords, len(zoneStatuses), staleAfter)
		} else {
			sum.DiscoveryReason = fmt.Sprintf("discovered %d record(s) across %d zone(s) (%d matched, %d unmatched, %d ambiguous)",
				sum.DiscoveredRecords, len(zoneStatuses), sum.ReconciliationCount[storage.DNSInventoryMatched], sum.ReconciliationCount[storage.DNSInventoryUnmatched], sum.ReconciliationCount[storage.DNSInventoryAmbiguous])
		}
	}
	return sum, nil
}
