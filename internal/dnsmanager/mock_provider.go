package dnsmanager

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// ProviderCall records one audited operation executed against MockProvider.
type ProviderCall struct {
	Op     string
	Zone   string
	Name   string
	Type   string
	Target string
}

// MockProvider is a deterministic in-memory DNS provider supporting strict zone
// allowlists, ownership validation, multi-record zones, and fault injection.
type MockProvider struct {
	mu           sync.Mutex
	allowedZones map[string]bool
	records      map[string]DNSRecord // keyed by stable ID
	order        []string
	calls        []ProviderCall

	timeoutNextUpdate   bool
	timeoutApplyRemote  bool
	readbackStaleValue  string
	failRestoreErr      error
	failUpdateErr       error
	listErrors          map[string]error
	partialListErrors   map[string]ZoneDiscoveryResult
	changeEventsEnabled bool
	changeFeedCursor    int
	changeEvents        []DNSChangeEvent
}

// NewMockProvider constructs a mock DNS provider scoped strictly to allowedZones.
func NewMockProvider(allowedZones []string) *MockProvider {
	az := make(map[string]bool, len(allowedZones))
	for _, z := range allowedZones {
		clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(z), "."))
		if clean != "" {
			az[clean] = true
		}
	}
	return &MockProvider{
		allowedZones:      az,
		records:           make(map[string]DNSRecord),
		listErrors:        make(map[string]error),
		partialListErrors: make(map[string]ZoneDiscoveryResult),
	}
}

func (m *MockProvider) Name() string { return "mock" }

// SeedRecord inserts or updates an in-memory record by stable provider ID without mutating caller data.
func (m *MockProvider) SeedRecord(rec DNSRecord) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec.Zone = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rec.Zone), "."))
	rec.Name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rec.Name), "."))
	rec.Type = strings.ToUpper(strings.TrimSpace(rec.Type))
	if strings.TrimSpace(rec.ID) == "" {
		rec.ID = "mock-" + rec.Name + "-" + rec.Type
	}
	if _, exists := m.records[rec.ID]; !exists {
		m.order = append(m.order, rec.ID)
	}
	m.records[rec.ID] = rec
}

// EnableChangeEvents enables or disables simulated upstream DNS change-event feed support in MockProvider.
func (m *MockProvider) EnableChangeEvents(enabled bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.changeEventsEnabled = enabled
}

// EmitChangeEvent queues one change event for tests exercising change-event sync and cursor tracking.
func (m *MockProvider) EmitChangeEvent(ev DNSChangeEvent) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ev.Zone = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ev.Zone), "."))
	m.changeFeedCursor++
	if ev.OccurredAt.IsZero() {
		ev.OccurredAt = time.Now().UTC()
	}
	m.changeEvents = append(m.changeEvents, ev)
}

// SupportsChangeEvents reports whether MockProvider is configured to simulate a change stream.
func (m *MockProvider) SupportsChangeEvents() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.changeEventsEnabled
}

// ListChangeEvents returns simulated change events since cursor when enabled, or Supported=false otherwise.
func (m *MockProvider) ListChangeEvents(ctx context.Context, zone string, _ time.Time, cursor string) (DNSChangeFeedResult, error) {
	if err := m.ValidateZoneAuthorization(ctx, zone); err != nil {
		return DNSChangeFeedResult{}, err
	}
	clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.changeEventsEnabled {
		return DNSChangeFeedResult{
			Supported: false,
			Reason:    "mock change events disabled; polling fallback active",
			FetchedAt: time.Now().UTC(),
		}, nil
	}
	m.calls = append(m.calls, ProviderCall{Op: "events", Zone: clean})
	if err := m.listErrors[clean]; err != nil {
		return DNSChangeFeedResult{}, err
	}
	startIdx := 0
	if cursor != "" {
		_, _ = fmt.Sscanf(cursor, "%d", &startIdx)
	}
	if startIdx < 0 {
		startIdx = 0
	}
	if startIdx > len(m.changeEvents) {
		startIdx = len(m.changeEvents)
	}
	var matching []DNSChangeEvent
	for _, ev := range m.changeEvents[startIdx:] {
		if ev.Zone == "" || ev.Zone == clean {
			matching = append(matching, ev)
		}
	}
	return DNSChangeFeedResult{
		Supported:  true,
		HasChanges: len(matching) > 0,
		Cursor:     fmt.Sprintf("%d", len(m.changeEvents)),
		Events:     matching,
		FetchedAt:  time.Now().UTC(),
	}, nil
}

func (m *MockProvider) SimulateExternalDelete(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.records, strings.TrimSpace(id))
}

func (m *MockProvider) SimulateExternalDrift(zone, name, recordType, newContent, newOwner string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cleanZone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	cleanName := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	rtype := strings.ToUpper(strings.TrimSpace(recordType))
	for id, rec := range m.records {
		if rec.Zone == cleanZone && rec.Name == cleanName && rec.Type == rtype {
			rec.Content = newContent
			if newOwner != "" {
				rec.OwnerTag = newOwner
			}
			m.records[id] = rec
		}
	}
}

func (m *MockProvider) SimulateTimeoutNextUpdate(applyRemotely bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.timeoutNextUpdate = true
	m.timeoutApplyRemote = applyRemotely
}

func (m *MockProvider) SimulateReadbackMismatch(staleContent string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.readbackStaleValue = staleContent
}

func (m *MockProvider) SimulateFailRestore(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.failRestoreErr = err
}

func (m *MockProvider) SimulateFailUpdate(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.failUpdateErr = err
}

// SimulateListError injects a deterministic error returned on the next ListRecords/ListZoneRecords call for zone.
func (m *MockProvider) SimulateListError(zone string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	m.listErrors[clean] = err
}

// SimulatePartialListError injects a partial discovery failure returning partial records with err.
func (m *MockProvider) SimulatePartialListError(zone string, partial []DNSRecord, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	m.partialListErrors[clean] = ZoneDiscoveryResult{
		Provider:          "mock",
		Zone:              clean,
		Records:           append([]DNSRecord(nil), partial...),
		RawCount:          len(partial),
		DeduplicatedCount: len(partial),
		PagesFetched:      1,
		Partial:           true,
	}
	m.listErrors[clean] = err
}

func (m *MockProvider) Calls() []ProviderCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]ProviderCall(nil), m.calls...)
}

func (m *MockProvider) ValidateZoneAuthorization(_ context.Context, zone string) error {
	clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	if clean == "" || !m.allowedZones[clean] {
		return fmt.Errorf("%w: %q", ErrZoneUnauthorized, zone)
	}
	return nil
}

func (m *MockProvider) matchesLocked(zone, name, recordType string) []string {
	cleanZone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	cleanName := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	rtype := strings.ToUpper(strings.TrimSpace(recordType))
	var ids []string
	for _, id := range m.order {
		rec := m.records[id]
		if rec.Zone == cleanZone && rec.Name == cleanName && rec.Type == rtype {
			ids = append(ids, id)
		}
	}
	return ids
}

func (m *MockProvider) GetRecord(ctx context.Context, zone, name, recordType string) (DNSRecord, error) {
	if err := m.ValidateZoneAuthorization(ctx, zone); err != nil {
		return DNSRecord{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, ProviderCall{Op: "get", Zone: zone, Name: name, Type: recordType})
	ids := m.matchesLocked(zone, name, recordType)
	if len(ids) == 0 {
		return DNSRecord{}, fmt.Errorf("record %s (%s) not found in zone %s", name, recordType, zone)
	}
	if len(ids) > 1 {
		return DNSRecord{}, fmt.Errorf("ambiguous multiple dns records (%d) for %s (%s)", len(ids), name, recordType)
	}
	rec := m.records[ids[0]]
	if m.readbackStaleValue != "" && len(m.calls) > 1 {
		rec.Content = m.readbackStaleValue
		m.readbackStaleValue = ""
	}
	return rec, nil
}

// ListRecords enumerates all records in an authorized zone read-only.
func (m *MockProvider) ListRecords(ctx context.Context, zone string) ([]DNSRecord, error) {
	res, err := m.ListZoneRecords(ctx, zone)
	if err != nil {
		return nil, err
	}
	return res.Records, nil
}

// ListZoneRecords enumerates all records in an authorized mock zone with deduplication and scope checks.
func (m *MockProvider) ListZoneRecords(ctx context.Context, zone string) (ZoneDiscoveryResult, error) {
	cleanZone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	out := ZoneDiscoveryResult{
		Provider:     "mock",
		Zone:         cleanZone,
		ZoneID:       "mock-zone-" + cleanZone,
		DiscoveredAt: time.Now().UTC(),
	}
	if err := m.ValidateZoneAuthorization(ctx, cleanZone); err != nil {
		return out, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, ProviderCall{Op: "list", Zone: cleanZone})

	if err, hasErr := m.listErrors[cleanZone]; hasErr && err != nil {
		delete(m.listErrors, cleanZone)
		if part, hasPart := m.partialListErrors[cleanZone]; hasPart {
			delete(m.partialListErrors, cleanZone)
			part.DiscoveredAt = out.DiscoveredAt
			return part, err
		}
		return out, err
	}

	var recs []DNSRecord
	seen := make(map[string]bool)
	for _, id := range m.order {
		rec := m.records[id]
		if rec.Zone != cleanZone {
			continue
		}
		if rec.Name != cleanZone && !strings.HasSuffix(rec.Name, "."+cleanZone) {
			return out, fmt.Errorf("%w: record %q outside zone %q", ErrZoneUnauthorized, rec.Name, cleanZone)
		}
		out.RawCount++
		if seen[rec.ID] {
			out.DuplicatesRemoved++
			continue
		}
		seen[rec.ID] = true
		if rec.ZoneID == "" {
			rec.ZoneID = out.ZoneID
		}
		recs = append(recs, rec)
	}
	sort.Slice(recs, func(i, j int) bool {
		if recs[i].Name != recs[j].Name {
			return recs[i].Name < recs[j].Name
		}
		if recs[i].Type != recs[j].Type {
			return recs[i].Type < recs[j].Type
		}
		return recs[i].ID < recs[j].ID
	})
	out.Records = recs
	out.DeduplicatedCount = len(recs)
	out.PagesFetched = 1
	out.TotalPagesExpected = 1
	out.TotalCountExpected = len(recs)
	out.Complete = true
	return out, nil
}

func (m *MockProvider) CreateRecord(ctx context.Context, rec DNSRecord) (DNSRecord, error) {
	if err := m.ValidateZoneAuthorization(ctx, rec.Zone); err != nil {
		return DNSRecord{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rec.Zone = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rec.Zone), "."))
	rec.Name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rec.Name), "."))
	rec.Type = strings.ToUpper(strings.TrimSpace(rec.Type))
	if len(m.matchesLocked(rec.Zone, rec.Name, rec.Type)) > 0 {
		return DNSRecord{}, fmt.Errorf("record %s already exists", rec.Name)
	}
	if strings.TrimSpace(rec.ID) == "" {
		rec.ID = "mock-" + rec.Name + "-" + rec.Type
	}
	m.order = append(m.order, rec.ID)
	m.records[rec.ID] = rec
	m.calls = append(m.calls, ProviderCall{Op: "create", Zone: rec.Zone, Name: rec.Name, Type: rec.Type, Target: rec.Content})
	return rec, nil
}

func (m *MockProvider) UpdateRecord(ctx context.Context, rec DNSRecord) (DNSRecord, error) {
	if err := m.ValidateZoneAuthorization(ctx, rec.Zone); err != nil {
		return DNSRecord{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	ids := m.matchesLocked(rec.Zone, rec.Name, rec.Type)
	if len(ids) == 0 {
		return DNSRecord{}, fmt.Errorf("record %s not found", rec.Name)
	}
	if len(ids) > 1 {
		return DNSRecord{}, fmt.Errorf("ambiguous multiple dns records (%d) for %s (%s)", len(ids), rec.Name, rec.Type)
	}
	cur := m.records[ids[0]]
	m.calls = append(m.calls, ProviderCall{Op: "update", Zone: rec.Zone, Name: rec.Name, Type: rec.Type, Target: rec.Content})
	if m.failUpdateErr != nil {
		err := m.failUpdateErr
		m.failUpdateErr = nil
		return DNSRecord{}, err
	}
	if m.timeoutNextUpdate {
		m.timeoutNextUpdate = false
		if m.timeoutApplyRemote {
			rec.ID = cur.ID
			m.records[cur.ID] = rec
		}
		return DNSRecord{}, context.DeadlineExceeded
	}
	rec.ID = cur.ID
	m.records[cur.ID] = rec
	return rec, nil
}

func (m *MockProvider) RestoreRecord(ctx context.Context, before DNSRecord) (DNSRecord, error) {
	if err := m.ValidateZoneAuthorization(ctx, before.Zone); err != nil {
		return DNSRecord{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, ProviderCall{Op: "restore", Zone: before.Zone, Name: before.Name, Type: before.Type, Target: before.Content})
	if m.failRestoreErr != nil {
		err := m.failRestoreErr
		m.failRestoreErr = nil
		return DNSRecord{}, err
	}
	if before.ID != "" {
		if _, ok := m.records[before.ID]; ok {
			m.records[before.ID] = before
			return before, nil
		}
	}
	ids := m.matchesLocked(before.Zone, before.Name, before.Type)
	if len(ids) == 0 {
		return DNSRecord{}, errors.New("record disappeared before restore")
	}
	before.ID = ids[0]
	m.records[ids[0]] = before
	return before, nil
}
