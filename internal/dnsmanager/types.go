// Package dnsmanager provides isolated, zone-allowlisted, transactional DNS
// record lifecycle management, read-only inventory discovery, and verified
// failover/rollback for authorized CLIVPN service endpoints.
package dnsmanager

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"clivpn/internal/storage"
)

var (
	ErrZoneUnauthorized        = errors.New("dns zone is not in strict operator allowlist")
	ErrRecordOwnershipMismatch = errors.New("dns record lacks verified clivpn ownership tag")
	ErrPlanInvalidOrExpired    = errors.New("recovery plan is invalid, unapproved, or expired")
	ErrDriftDetected           = errors.New("external administrative drift detected on dns record")
	ErrReadbackFailed          = errors.New("independent dns read-back verification failed")
	ErrHealthCheckFailed       = errors.New("post-switch service health verification failed")
	ErrConflictQuarantined     = errors.New("service is quarantined due to unresolved conflict")
	ErrRollbackFailed          = errors.New("compensating dns rollback failed verification")
	ErrPaused                  = errors.New("dns automation is paused")
	ErrServiceFrozen           = errors.New("service automation is frozen")
	ErrCompatibilityFailed     = errors.New("recovery target failed certificate or subscription compatibility")
	ErrProviderUnavailable     = errors.New("dns provider is unavailable")
	ErrProviderAuthFailed      = errors.New("dns provider authentication failed")
	ErrRateLimited             = errors.New("dns provider rate limit exceeded")
	ErrPartialDiscovery        = errors.New("dns zone discovery returned partial response")
)

const (
	ActionFailoverDNS           = "failover_dns_endpoint"
	ActionRestoreDNS            = "restore_dns_endpoint"
	ActionFailoverAlternateHost = "failover_approved_alternate_host"

	RecordClassA     = "A"
	RecordClassAAAA  = "AAAA"
	RecordClassCNAME = "CNAME"
	RecordClassOther = "OTHER"
)

// DNSRecord represents a single authoritative DNS record observed or managed by CLIVPN.
type DNSRecord struct {
	ID         string         `json:"id,omitempty"`
	Zone       string         `json:"zone"`
	ZoneID     string         `json:"zone_id,omitempty"`
	Name       string         `json:"name"`
	Type       string         `json:"type"`
	Content    string         `json:"content"`
	TTL        int            `json:"ttl"`
	Proxied    bool           `json:"proxied"`
	OwnerTag   string         `json:"owner_tag,omitempty"`
	Comment    string         `json:"comment,omitempty"`
	ModifiedOn string         `json:"modified_on,omitempty"`
	Raw        map[string]any `json:"raw,omitempty"`
}

// ClassifyRecordType separates primary tunnel-routing record types (A, AAAA, CNAME) from all other DNS record types.
func ClassifyRecordType(recordType string) string {
	switch strings.ToUpper(strings.TrimSpace(recordType)) {
	case RecordClassA:
		return RecordClassA
	case RecordClassAAAA:
		return RecordClassAAAA
	case RecordClassCNAME:
		return RecordClassCNAME
	default:
		return RecordClassOther
	}
}

// CanonicalRecordKey returns the deterministic storage key for a managed DNS record.
func CanonicalRecordKey(provider, zone, name, recordType string) string {
	return fmt.Sprintf("%s|%s|%s|%s",
		strings.ToLower(strings.TrimSpace(provider)),
		strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), ".")),
		strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), ".")),
		strings.ToUpper(strings.TrimSpace(recordType)),
	)
}

// DiscoveredInventoryKey returns the deterministic storage key for a discovered inventory record
// keyed by stable provider identifier so multiple records sharing a hostname never collide.
func DiscoveredInventoryKey(provider, zone, providerRecordID string) string {
	return fmt.Sprintf("%s|%s|%s",
		strings.ToLower(strings.TrimSpace(provider)),
		strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), ".")),
		strings.TrimSpace(providerRecordID),
	)
}

// RecordRevisionHash computes a deterministic SHA-256 revision over record
// identity, destination, TTL, proxy posture, and owner tag for drift checks.
func RecordRevisionHash(rec DNSRecord) string {
	canon := fmt.Sprintf("%s|%s|%s|%s|%d|%v|%s",
		strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rec.Zone), ".")),
		strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rec.Name), ".")),
		strings.ToUpper(strings.TrimSpace(rec.Type)),
		strings.TrimSpace(rec.Content),
		rec.TTL,
		rec.Proxied,
		strings.TrimSpace(rec.OwnerTag),
	)
	sum := sha256.Sum256([]byte(canon))
	return hex.EncodeToString(sum[:])
}

// ZoneDiscoveryResult captures one read-only enumeration pass of a single authorized DNS zone.
type ZoneDiscoveryResult struct {
	Provider           string      `json:"provider"`
	Zone               string      `json:"zone"`
	ZoneID             string      `json:"zone_id,omitempty"`
	Records            []DNSRecord `json:"records,omitempty"`
	RawCount           int         `json:"raw_count"`
	DeduplicatedCount  int         `json:"deduplicated_count"`
	DuplicatesRemoved  int         `json:"duplicates_removed"`
	PagesFetched       int         `json:"pages_fetched"`
	TotalPagesExpected int         `json:"total_pages_expected,omitempty"`
	TotalCountExpected int         `json:"total_count_expected,omitempty"`
	Complete           bool        `json:"complete"`
	Partial            bool        `json:"partial"`
	DiscoveredAt       time.Time   `json:"discovered_at"`
}

// Provider abstracts a DNS provider without exposing arbitrary deletion or wildcard edits.
type Provider interface {
	Name() string
	ValidateZoneAuthorization(ctx context.Context, zone string) error
	GetRecord(ctx context.Context, zone, name, recordType string) (DNSRecord, error)
	ListRecords(ctx context.Context, zone string) ([]DNSRecord, error)
	CreateRecord(ctx context.Context, rec DNSRecord) (DNSRecord, error)
	UpdateRecord(ctx context.Context, rec DNSRecord) (DNSRecord, error)
	RestoreRecord(ctx context.Context, before DNSRecord) (DNSRecord, error)
}

// InventoryProvider optionally exposes rich zone enumeration metadata (zone ID, page counts, completeness).
type InventoryProvider interface {
	Provider
	ListZoneRecords(ctx context.Context, zone string) (ZoneDiscoveryResult, error)
}

// DNSChangeEvent describes one upstream DNS modification signal emitted by a change feed.
type DNSChangeEvent struct {
	Zone       string    `json:"zone"`
	RecordID   string    `json:"record_id,omitempty"`
	Action     string    `json:"action,omitempty"`
	RecordName string    `json:"record_name,omitempty"`
	RecordType string    `json:"record_type,omitempty"`
	OccurredAt time.Time `json:"occurred_at,omitempty"`
}

// DNSChangeFeedResult carries upstream DNS change-event feed output, or Supported=false
// when the provider lacks change-event streams so the sync engine falls back to polling cleanly.
type DNSChangeFeedResult struct {
	Supported  bool             `json:"supported"`
	HasChanges bool             `json:"has_changes"`
	Cursor     string           `json:"cursor,omitempty"`
	Events     []DNSChangeEvent `json:"events,omitempty"`
	Partial    bool             `json:"partial,omitempty"`
	Reason     string           `json:"reason,omitempty"`
	FetchedAt  time.Time        `json:"fetched_at"`
}

// ChangeEventProvider may be implemented by providers exposing bounded read-only change feeds.
type ChangeEventProvider interface {
	SupportsChangeEvents() bool
	ListChangeEvents(ctx context.Context, zone string, since time.Time, cursor string) (DNSChangeFeedResult, error)
}

// AuthoritativeVerifier independently checks DNS resolution after a provider API write.
type AuthoritativeVerifier interface {
	VerifyRecord(ctx context.Context, fqdn, recordType, expectedContent string, maxTTL int) error
}

// HealthCheckResult records real application/TLS verification separate from DNS read-back.
type HealthCheckResult struct {
	Healthy       bool      `json:"healthy"`
	TargetHost    string    `json:"target_host"`
	TargetDest    string    `json:"target_dest"`
	TLSCertValid  bool      `json:"tls_cert_valid"`
	CertExpiresAt time.Time `json:"cert_expires_at,omitempty"`
	HTTPStatus    int       `json:"http_status,omitempty"`
	LatencyMs     float64   `json:"latency_ms,omitempty"`
	Error         string    `json:"error,omitempty"`
}

// ServiceHealthChecker verifies actual application/TLS health on a destination endpoint.
type ServiceHealthChecker interface {
	CheckServiceHealth(ctx context.Context, ep storage.ServiceEndpointRecord, targetHost, targetDest string) HealthCheckResult
}

// RemoteDNSState classifies the observed DNS provider state during reconciliation or rollback.
type RemoteDNSState string

const (
	RemoteOriginalPresent     RemoteDNSState = "original_present"
	RemoteIntendedPresent     RemoteDNSState = "intended_present"
	RemoteConflictingExternal RemoteDNSState = "conflicting_external"
	RemoteUndetermined        RemoteDNSState = "undetermined"
)

// ClassifyRemoteDNSState compares observed record against before and intended states
// while refusing to overwrite changes owned by another administrator.
func ClassifyRemoteDNSState(before, intended, observed DNSRecord, expectedOwner string) RemoteDNSState {
	obsRev := RecordRevisionHash(observed)
	if obsRev == RecordRevisionHash(before) {
		return RemoteOriginalPresent
	}
	if intended.Name != "" && obsRev == RecordRevisionHash(intended) {
		return RemoteIntendedPresent
	}
	if strings.TrimSpace(expectedOwner) != "" && strings.TrimSpace(observed.OwnerTag) != strings.TrimSpace(expectedOwner) {
		return RemoteConflictingExternal
	}
	return RemoteConflictingExternal
}

// NetAuthoritativeVerifier checks DNS resolution against configured resolvers or lookup hook.
type NetAuthoritativeVerifier struct {
	Resolvers []string
	LookupIP  func(ctx context.Context, fqdn string) ([]string, error)
}

func (v *NetAuthoritativeVerifier) VerifyRecord(ctx context.Context, fqdn, recordType, expectedContent string, _ int) error {
	fqdn = strings.TrimSuffix(strings.TrimSpace(fqdn), ".")
	want := strings.TrimSpace(expectedContent)
	if fqdn == "" || want == "" {
		return fmt.Errorf("%w: empty fqdn or expected content", ErrReadbackFailed)
	}
	var ips []string
	var err error
	if v != nil && v.LookupIP != nil {
		ips, err = v.LookupIP(ctx, fqdn)
	} else {
		var r *net.Resolver
		if v != nil && len(v.Resolvers) > 0 {
			srv := v.Resolvers[0]
			if !strings.Contains(srv, ":") {
				srv += ":53"
			}
			r = &net.Resolver{
				PreferGo: true,
				Dial: func(dctx context.Context, network, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(dctx, network, srv)
				},
			}
		} else {
			r = net.DefaultResolver
		}
		addrs, lerr := r.LookupIPAddr(ctx, fqdn)
		err = lerr
		for _, a := range addrs {
			ips = append(ips, a.IP.String())
		}
	}
	if err != nil {
		return fmt.Errorf("%w: lookup %s (%s): %v", ErrReadbackFailed, fqdn, recordType, err)
	}
	for _, got := range ips {
		if strings.EqualFold(strings.TrimSpace(got), want) {
			return nil
		}
	}
	return fmt.Errorf("%w: %s resolved to %v, want %s", ErrReadbackFailed, fqdn, ips, want)
}
