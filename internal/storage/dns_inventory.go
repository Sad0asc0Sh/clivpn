package storage

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Canonical DNS inventory reconciliation states and zone discovery statuses.
const (
	DNSInventoryMatched         = "matched"
	DNSInventoryUnmatched       = "unmatched"
	DNSInventoryAmbiguous       = "ambiguous"
	DNSInventoryMissingUpstream = "missing_upstream"

	DNSZoneDiscoveryNeverRun            = "never_run"
	DNSZoneDiscoveryOK                  = "ok"
	DNSZoneDiscoveryPartial             = "partial"
	DNSZoneDiscoveryProviderUnavailable = "provider_unavailable"
	DNSZoneDiscoveryUnauthorized        = "unauthorized"
	DNSZoneDiscoveryError               = "error"
)

// DiscoveredDNSRecord persists one authoritative record discovered read-only from a DNS provider.
// It is intentionally separate from managed_dns_records so discovery never grants authorization.
type DiscoveredDNSRecord struct {
	InventoryKey      string    `json:"inventory_key"`
	Provider          string    `json:"provider"`
	Zone              string    `json:"zone"`
	ZoneID            string    `json:"zone_id,omitempty"`
	ProviderRecordID  string    `json:"provider_record_id"`
	Name              string    `json:"name"`
	RecordType        string    `json:"record_type"`
	RecordClass       string    `json:"record_class"` // A | AAAA | CNAME | OTHER
	Content           string    `json:"content"`
	TTL               int       `json:"ttl"`
	Proxied           bool      `json:"proxied"`
	OwnerTag          string    `json:"owner_tag,omitempty"`
	Comment           string    `json:"comment,omitempty"`
	ModifiedOn        string    `json:"modified_on,omitempty"`
	RevisionHash      string    `json:"revision_hash"`
	DiscoveredAt      time.Time `json:"discovered_at"`
	LastSeenAt        time.Time `json:"last_seen_at"`
	SyncRunID         string    `json:"sync_run_id,omitempty"`
	InventoryState    string    `json:"inventory_state"` // matched | unmatched | ambiguous | missing_upstream
	MatchedServiceID  string    `json:"matched_service_id,omitempty"`
	OwnershipVerified bool      `json:"ownership_verified"`
	Authorized        bool      `json:"authorized"`
	Stale             bool      `json:"stale"`
	MissingUpstream   bool      `json:"missing_upstream"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// DNSZoneDiscoveryStatusRecord tracks per-zone discovery execution, completeness, and counts.
type DNSZoneDiscoveryStatusRecord struct {
	ZoneKey                  string         `json:"zone_key"`
	Provider                 string         `json:"provider"`
	Zone                     string         `json:"zone"`
	ZoneID                   string         `json:"zone_id,omitempty"`
	Status                   string         `json:"status"`
	Complete                 bool           `json:"complete"`
	ProviderAvailable        bool           `json:"provider_available"`
	TotalRecords             int            `json:"total_records"`
	RawRecordsFetched        int            `json:"raw_records_fetched"`
	ACount                   int            `json:"a_count"`
	AAAACount                int            `json:"aaaa_count"`
	CNAMECount               int            `json:"cname_count"`
	OtherCount               int            `json:"other_count"`
	TypeCounts               map[string]int `json:"type_counts,omitempty"`
	MatchedCount             int            `json:"matched_count"`
	UnmatchedCount           int            `json:"unmatched_count"`
	AmbiguousCount           int            `json:"ambiguous_count"`
	OwnershipUnverifiedCount int            `json:"ownership_unverified_count"`
	AuthorizedCount          int            `json:"authorized_count"`
	MissingUpstreamCount     int            `json:"missing_upstream_count"`
	PagesFetched             int            `json:"pages_fetched"`
	LastAttemptAt            time.Time      `json:"last_attempt_at,omitempty"`
	LastSuccessAt            time.Time      `json:"last_success_at,omitempty"`
	LastError                string         `json:"last_error,omitempty"`
	UpdatedAt                time.Time      `json:"updated_at,omitempty"`
}

// DiscoveredDNSFilter narrows queries over discovered_dns_records.
type DiscoveredDNSFilter struct {
	Provider               string
	Zone                   string
	RecordType             string
	RecordClass            string
	State                  string
	IncludeMissingUpstream bool
}

func migrateDNSInventory(db *sql.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS discovered_dns_records (
			inventory_key TEXT PRIMARY KEY,
			provider TEXT NOT NULL,
			zone TEXT NOT NULL,
			zone_id TEXT NOT NULL DEFAULT '',
			provider_record_id TEXT NOT NULL,
			name TEXT NOT NULL,
			record_type TEXT NOT NULL,
			record_class TEXT NOT NULL DEFAULT 'OTHER',
			content TEXT NOT NULL DEFAULT '',
			ttl INTEGER NOT NULL DEFAULT 0,
			proxied INTEGER NOT NULL DEFAULT 0,
			owner_tag TEXT NOT NULL DEFAULT '',
			comment TEXT NOT NULL DEFAULT '',
			modified_on TEXT NOT NULL DEFAULT '',
			revision_hash TEXT NOT NULL,
			discovered_at INTEGER NOT NULL DEFAULT 0,
			last_seen_at INTEGER NOT NULL DEFAULT 0,
			sync_run_id TEXT NOT NULL DEFAULT '',
			inventory_state TEXT NOT NULL DEFAULT 'unmatched',
			matched_service_id TEXT NOT NULL DEFAULT '',
			ownership_verified INTEGER NOT NULL DEFAULT 0,
			authorized INTEGER NOT NULL DEFAULT 0,
			stale INTEGER NOT NULL DEFAULT 0,
			missing_upstream INTEGER NOT NULL DEFAULT 0,
			updated_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE INDEX IF NOT EXISTS idx_discovered_dns_zone ON discovered_dns_records (provider, zone, name, record_type)`,
		`CREATE INDEX IF NOT EXISTS idx_discovered_dns_state ON discovered_dns_records (inventory_state, missing_upstream, stale)`,

		`CREATE TABLE IF NOT EXISTS dns_zone_discovery_status (
			zone_key TEXT PRIMARY KEY,
			provider TEXT NOT NULL,
			zone TEXT NOT NULL,
			zone_id TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'never_run',
			complete INTEGER NOT NULL DEFAULT 0,
			provider_available INTEGER NOT NULL DEFAULT 0,
			total_records INTEGER NOT NULL DEFAULT 0,
			raw_records_fetched INTEGER NOT NULL DEFAULT 0,
			a_count INTEGER NOT NULL DEFAULT 0,
			aaaa_count INTEGER NOT NULL DEFAULT 0,
			cname_count INTEGER NOT NULL DEFAULT 0,
			other_count INTEGER NOT NULL DEFAULT 0,
			type_counts_json TEXT NOT NULL DEFAULT '{}',
			matched_count INTEGER NOT NULL DEFAULT 0,
			unmatched_count INTEGER NOT NULL DEFAULT 0,
			ambiguous_count INTEGER NOT NULL DEFAULT 0,
			ownership_unverified_count INTEGER NOT NULL DEFAULT 0,
			authorized_count INTEGER NOT NULL DEFAULT 0,
			missing_upstream_count INTEGER NOT NULL DEFAULT 0,
			pages_fetched INTEGER NOT NULL DEFAULT 0,
			last_attempt_at INTEGER NOT NULL DEFAULT 0,
			last_success_at INTEGER NOT NULL DEFAULT 0,
			last_error TEXT NOT NULL DEFAULT '',
			updated_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE INDEX IF NOT EXISTS idx_dns_zone_disc_zone ON dns_zone_discovery_status (provider, zone)`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return fmt.Errorf("dns inventory schema: %w", err)
		}
	}
	return nil
}

// SaveZoneDiscoverySnapshot atomically reconciles a complete discovered snapshot for one zone.
// It rejects incomplete snapshots so partial upstream responses never mark existing records missing.
func (s *Store) SaveZoneDiscoverySnapshot(zoneStatus DNSZoneDiscoveryStatusRecord, records []DiscoveredDNSRecord) error {
	if s == nil || s.db == nil {
		return errors.New("storage is not initialized")
	}
	prov := strings.ToLower(strings.TrimSpace(zoneStatus.Provider))
	zone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zoneStatus.Zone), "."))
	if prov == "" || zone == "" {
		return errors.New("provider and zone are required")
	}
	if !zoneStatus.Complete {
		return errors.New("refusing to save incomplete discovery snapshot; preserve previous snapshot on partial failure")
	}
	zoneStatus.Provider = prov
	zoneStatus.Zone = zone
	if strings.TrimSpace(zoneStatus.ZoneKey) == "" {
		zoneStatus.ZoneKey = prov + "|" + zone
	}
	if strings.TrimSpace(zoneStatus.Status) == "" {
		zoneStatus.Status = DNSZoneDiscoveryOK
	}

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	existingDiscoveredAt := map[string]int64{}
	rows, err := tx.Query(`SELECT inventory_key, discovered_at FROM discovered_dns_records WHERE provider=? AND zone=?`, prov, zone)
	if err != nil {
		return err
	}
	for rows.Next() {
		var k string
		var discAt int64
		if serr := rows.Scan(&k, &discAt); serr != nil {
			_ = rows.Close()
			return serr
		}
		existingDiscoveredAt[k] = discAt
	}
	if rerr := rows.Err(); rerr != nil {
		_ = rows.Close()
		return rerr
	}
	_ = rows.Close()

	upsertStmt, err := tx.Prepare(`INSERT INTO discovered_dns_records
		(inventory_key,provider,zone,zone_id,provider_record_id,name,record_type,record_class,
		 content,ttl,proxied,owner_tag,comment,modified_on,revision_hash,
		 discovered_at,last_seen_at,sync_run_id,inventory_state,matched_service_id,
		 ownership_verified,authorized,stale,missing_upstream,updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(inventory_key) DO UPDATE SET
			zone_id=excluded.zone_id,
			provider_record_id=excluded.provider_record_id,
			name=excluded.name,
			record_type=excluded.record_type,
			record_class=excluded.record_class,
			content=excluded.content,
			ttl=excluded.ttl,
			proxied=excluded.proxied,
			owner_tag=excluded.owner_tag,
			comment=excluded.comment,
			modified_on=excluded.modified_on,
			revision_hash=excluded.revision_hash,
			discovered_at=CASE WHEN discovered_dns_records.discovered_at > 0 THEN discovered_dns_records.discovered_at ELSE excluded.discovered_at END,
			last_seen_at=excluded.last_seen_at,
			sync_run_id=excluded.sync_run_id,
			inventory_state=excluded.inventory_state,
			matched_service_id=excluded.matched_service_id,
			ownership_verified=excluded.ownership_verified,
			authorized=excluded.authorized,
			stale=0,
			missing_upstream=0,
			updated_at=excluded.updated_at`)
	if err != nil {
		return err
	}
	defer upsertStmt.Close()

	seen := make(map[string]bool, len(records))
	for _, r := range records {
		if strings.TrimSpace(r.InventoryKey) == "" {
			return errors.New("discovered record inventory_key is required")
		}
		seen[r.InventoryKey] = true
		discUnix := unixOrZero(r.DiscoveredAt)
		if prevDisc, ok := existingDiscoveredAt[r.InventoryKey]; ok && prevDisc > 0 {
			discUnix = prevDisc
		}
		if _, err := upsertStmt.Exec(
			r.InventoryKey, prov, zone, r.ZoneID, r.ProviderRecordID,
			strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Name), ".")),
			strings.ToUpper(strings.TrimSpace(r.RecordType)),
			firstNonEmptyStr(strings.ToUpper(strings.TrimSpace(r.RecordClass)), "OTHER"),
			r.Content, r.TTL, boolInt(r.Proxied), r.OwnerTag, r.Comment, r.ModifiedOn, r.RevisionHash,
			discUnix, unixOrZero(r.LastSeenAt), r.SyncRunID,
			firstNonEmptyStr(r.InventoryState, DNSInventoryUnmatched),
			r.MatchedServiceID, boolInt(r.OwnershipVerified), boolInt(r.Authorized),
			0, 0, unixOrZero(r.UpdatedAt),
		); err != nil {
			return err
		}
	}

	missingCount := 0
	if len(existingDiscoveredAt) > 0 {
		markMissingStmt, err := tx.Prepare(`UPDATE discovered_dns_records
			SET inventory_state=?, authorized=0, stale=0, missing_upstream=1, updated_at=?
			WHERE inventory_key=?`)
		if err != nil {
			return err
		}
		defer markMissingStmt.Close()
		updUnix := unixOrZero(zoneStatus.UpdatedAt)
		if updUnix == 0 {
			updUnix = unixOrZero(zoneStatus.LastAttemptAt)
		}
		for k := range existingDiscoveredAt {
			if !seen[k] {
				if _, err := markMissingStmt.Exec(DNSInventoryMissingUpstream, updUnix, k); err != nil {
					return err
				}
				missingCount++
			}
		}
	}
	zoneStatus.MissingUpstreamCount = missingCount
	zoneStatus.LastError = ""

	if err := upsertZoneDiscoveryStatusTx(tx, zoneStatus); err != nil {
		return err
	}
	return tx.Commit()
}

// RecordZoneDiscoveryFailure persists a discovery failure for one zone while preserving its
// previous discovered records, record counts, and last_success_at timestamp.
func (s *Store) RecordZoneDiscoveryFailure(provider, zone, zoneID, status string, attemptAt time.Time, errMsg string) error {
	if s == nil || s.db == nil {
		return errors.New("storage is not initialized")
	}
	prov := strings.ToLower(strings.TrimSpace(provider))
	cleanZone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	if prov == "" || cleanZone == "" {
		return errors.New("provider and zone are required")
	}
	zoneKey := prov + "|" + cleanZone
	if strings.TrimSpace(status) == "" {
		status = DNSZoneDiscoveryProviderUnavailable
	}
	if attemptAt.IsZero() {
		attemptAt = time.Now().UTC()
	}

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	cur, exists, err := getZoneDiscoveryStatusTx(tx, zoneKey)
	if err != nil {
		return err
	}
	if !exists {
		cur = DNSZoneDiscoveryStatusRecord{
			ZoneKey:    zoneKey,
			Provider:   prov,
			Zone:       cleanZone,
			TypeCounts: map[string]int{},
		}
	}
	if strings.TrimSpace(zoneID) != "" {
		cur.ZoneID = strings.TrimSpace(zoneID)
	}
	cur.Status = status
	cur.Complete = false
	cur.ProviderAvailable = false
	cur.LastAttemptAt = attemptAt
	cur.LastError = strings.TrimSpace(errMsg)
	cur.UpdatedAt = attemptAt

	// Mark existing non-missing snapshot rows stale without deleting them or marking missing_upstream.
	if _, err := tx.Exec(`UPDATE discovered_dns_records SET stale=1, updated_at=? WHERE provider=? AND zone=? AND missing_upstream=0`,
		unixOrZero(attemptAt), prov, cleanZone); err != nil {
		return err
	}

	if err := upsertZoneDiscoveryStatusTx(tx, cur); err != nil {
		return err
	}
	return tx.Commit()
}

func upsertZoneDiscoveryStatusTx(tx *sql.Tx, st DNSZoneDiscoveryStatusRecord) error {
	tcJSON, err := json.Marshal(st.TypeCounts)
	if err != nil || string(tcJSON) == "null" {
		tcJSON = []byte("{}")
	}
	_, err = tx.Exec(`INSERT INTO dns_zone_discovery_status
		(zone_key,provider,zone,zone_id,status,complete,provider_available,total_records,raw_records_fetched,
		 a_count,aaaa_count,cname_count,other_count,type_counts_json,
		 matched_count,unmatched_count,ambiguous_count,ownership_unverified_count,authorized_count,missing_upstream_count,
		 pages_fetched,last_attempt_at,last_success_at,last_error,updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(zone_key) DO UPDATE SET
			zone_id=CASE WHEN excluded.zone_id != '' THEN excluded.zone_id ELSE dns_zone_discovery_status.zone_id END,
			status=excluded.status,
			complete=excluded.complete,
			provider_available=excluded.provider_available,
			total_records=excluded.total_records,
			raw_records_fetched=excluded.raw_records_fetched,
			a_count=excluded.a_count,
			aaaa_count=excluded.aaaa_count,
			cname_count=excluded.cname_count,
			other_count=excluded.other_count,
			type_counts_json=excluded.type_counts_json,
			matched_count=excluded.matched_count,
			unmatched_count=excluded.unmatched_count,
			ambiguous_count=excluded.ambiguous_count,
			ownership_unverified_count=excluded.ownership_unverified_count,
			authorized_count=excluded.authorized_count,
			missing_upstream_count=excluded.missing_upstream_count,
			pages_fetched=excluded.pages_fetched,
			last_attempt_at=excluded.last_attempt_at,
			last_success_at=CASE WHEN excluded.last_success_at > 0 THEN excluded.last_success_at ELSE dns_zone_discovery_status.last_success_at END,
			last_error=excluded.last_error,
			updated_at=excluded.updated_at`,
		st.ZoneKey, st.Provider, st.Zone, st.ZoneID, st.Status, boolInt(st.Complete), boolInt(st.ProviderAvailable),
		st.TotalRecords, st.RawRecordsFetched, st.ACount, st.AAAACount, st.CNAMECount, st.OtherCount, string(tcJSON),
		st.MatchedCount, st.UnmatchedCount, st.AmbiguousCount, st.OwnershipUnverifiedCount, st.AuthorizedCount, st.MissingUpstreamCount,
		st.PagesFetched, unixOrZero(st.LastAttemptAt), unixOrZero(st.LastSuccessAt), st.LastError, unixOrZero(st.UpdatedAt),
	)
	return err
}

func scanZoneDiscoveryStatus(scanner interface{ Scan(...any) error }) (DNSZoneDiscoveryStatusRecord, error) {
	var st DNSZoneDiscoveryStatusRecord
	var complete, avail int
	var tcJSON string
	var attAt, succAt, updAt int64
	if err := scanner.Scan(
		&st.ZoneKey, &st.Provider, &st.Zone, &st.ZoneID, &st.Status, &complete, &avail,
		&st.TotalRecords, &st.RawRecordsFetched, &st.ACount, &st.AAAACount, &st.CNAMECount, &st.OtherCount, &tcJSON,
		&st.MatchedCount, &st.UnmatchedCount, &st.AmbiguousCount, &st.OwnershipUnverifiedCount, &st.AuthorizedCount, &st.MissingUpstreamCount,
		&st.PagesFetched, &attAt, &succAt, &st.LastError, &updAt,
	); err != nil {
		return DNSZoneDiscoveryStatusRecord{}, err
	}
	st.Complete = complete == 1
	st.ProviderAvailable = avail == 1
	st.TypeCounts = map[string]int{}
	_ = json.Unmarshal([]byte(tcJSON), &st.TypeCounts)
	st.LastAttemptAt = timeFromUnix(attAt)
	st.LastSuccessAt = timeFromUnix(succAt)
	st.UpdatedAt = timeFromUnix(updAt)
	return st, nil
}

const zoneStatusCols = `zone_key,provider,zone,zone_id,status,complete,provider_available,total_records,raw_records_fetched,
	a_count,aaaa_count,cname_count,other_count,type_counts_json,
	matched_count,unmatched_count,ambiguous_count,ownership_unverified_count,authorized_count,missing_upstream_count,
	pages_fetched,last_attempt_at,last_success_at,last_error,updated_at`

func getZoneDiscoveryStatusTx(tx *sql.Tx, zoneKey string) (DNSZoneDiscoveryStatusRecord, bool, error) {
	row := tx.QueryRow(`SELECT `+zoneStatusCols+` FROM dns_zone_discovery_status WHERE zone_key=?`, zoneKey)
	st, err := scanZoneDiscoveryStatus(row)
	if errors.Is(err, sql.ErrNoRows) {
		return DNSZoneDiscoveryStatusRecord{}, false, nil
	}
	if err != nil {
		return DNSZoneDiscoveryStatusRecord{}, false, err
	}
	return st, true, nil
}

// GetZoneDiscoveryStatus returns the persisted discovery status for one provider and zone.
func (s *Store) GetZoneDiscoveryStatus(provider, zone string) (DNSZoneDiscoveryStatusRecord, bool, error) {
	if s == nil || s.db == nil {
		return DNSZoneDiscoveryStatusRecord{}, false, errors.New("storage is not initialized")
	}
	key := strings.ToLower(strings.TrimSpace(provider)) + "|" + strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	row := s.db.QueryRow(`SELECT `+zoneStatusCols+` FROM dns_zone_discovery_status WHERE zone_key=?`, key)
	st, err := scanZoneDiscoveryStatus(row)
	if errors.Is(err, sql.ErrNoRows) {
		return DNSZoneDiscoveryStatusRecord{}, false, nil
	}
	if err != nil {
		return DNSZoneDiscoveryStatusRecord{}, false, err
	}
	return st, true, nil
}

// ListZoneDiscoveryStatuses returns persisted zone discovery statuses ordered by zone.
func (s *Store) ListZoneDiscoveryStatuses(provider string) ([]DNSZoneDiscoveryStatusRecord, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("storage is not initialized")
	}
	q := `SELECT ` + zoneStatusCols + ` FROM dns_zone_discovery_status`
	var args []any
	if p := strings.ToLower(strings.TrimSpace(provider)); p != "" {
		q += ` WHERE provider=?`
		args = append(args, p)
	}
	q += ` ORDER BY zone ASC, provider ASC`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DNSZoneDiscoveryStatusRecord
	for rows.Next() {
		st, serr := scanZoneDiscoveryStatus(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

// ListDiscoveredDNSRecords returns persisted discovered DNS records matching filter.
func (s *Store) ListDiscoveredDNSRecords(f DiscoveredDNSFilter) ([]DiscoveredDNSRecord, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("storage is not initialized")
	}
	var where []string
	var args []any
	if p := strings.ToLower(strings.TrimSpace(f.Provider)); p != "" {
		where = append(where, "provider=?")
		args = append(args, p)
	}
	if z := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(f.Zone), ".")); z != "" {
		where = append(where, "zone=?")
		args = append(args, z)
	}
	if rt := strings.ToUpper(strings.TrimSpace(f.RecordType)); rt != "" {
		where = append(where, "record_type=?")
		args = append(args, rt)
	}
	if rc := strings.ToUpper(strings.TrimSpace(f.RecordClass)); rc != "" {
		where = append(where, "record_class=?")
		args = append(args, rc)
	}
	if st := strings.ToLower(strings.TrimSpace(f.State)); st != "" {
		switch st {
		case "stale":
			where = append(where, "stale=1")
		case "ownership_unverified":
			where = append(where, "ownership_verified=0")
		case "authorized":
			where = append(where, "authorized=1")
		default:
			where = append(where, "inventory_state=?")
			args = append(args, st)
		}
	}
	if !f.IncludeMissingUpstream && strings.ToLower(strings.TrimSpace(f.State)) != DNSInventoryMissingUpstream {
		where = append(where, "missing_upstream=0")
	}

	q := `SELECT inventory_key,provider,zone,zone_id,provider_record_id,name,record_type,record_class,
		content,ttl,proxied,owner_tag,comment,modified_on,revision_hash,
		discovered_at,last_seen_at,sync_run_id,inventory_state,matched_service_id,
		ownership_verified,authorized,stale,missing_upstream,updated_at
		FROM discovered_dns_records`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY zone ASC, name ASC, record_type ASC, provider_record_id ASC"

	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []DiscoveredDNSRecord
	for rows.Next() {
		var r DiscoveredDNSRecord
		var proxied, ownVer, auth, stale, missing int
		var discAt, lastSeen, updAt int64
		if err := rows.Scan(
			&r.InventoryKey, &r.Provider, &r.Zone, &r.ZoneID, &r.ProviderRecordID,
			&r.Name, &r.RecordType, &r.RecordClass, &r.Content, &r.TTL, &proxied,
			&r.OwnerTag, &r.Comment, &r.ModifiedOn, &r.RevisionHash,
			&discAt, &lastSeen, &r.SyncRunID, &r.InventoryState, &r.MatchedServiceID,
			&ownVer, &auth, &stale, &missing, &updAt,
		); err != nil {
			return nil, err
		}
		r.Proxied = proxied == 1
		r.OwnershipVerified = ownVer == 1
		r.Authorized = auth == 1
		r.Stale = stale == 1
		r.MissingUpstream = missing == 1
		r.DiscoveredAt = timeFromUnix(discAt)
		r.LastSeenAt = timeFromUnix(lastSeen)
		r.UpdatedAt = timeFromUnix(updAt)
		out = append(out, r)
	}
	return out, rows.Err()
}
