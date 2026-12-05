package dnsmanager

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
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
// allowlists, ownership validation, and fault injection for tests and isolated E2E gates.
type MockProvider struct {
	mu           sync.Mutex
	allowedZones map[string]bool
	records      map[string]DNSRecord
	calls        []ProviderCall

	timeoutNextUpdate  bool
	timeoutApplyRemote bool
	readbackStaleValue string
	failRestoreErr     error
	failUpdateErr      error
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
		allowedZones: az,
		records:      make(map[string]DNSRecord),
	}
}

func (m *MockProvider) Name() string { return "mock" }

func (m *MockProvider) SeedRecord(rec DNSRecord) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec.Zone = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rec.Zone), "."))
	rec.Name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rec.Name), "."))
	rec.Type = strings.ToUpper(strings.TrimSpace(rec.Type))
	if rec.ID == "" {
		rec.ID = "mock-" + rec.Name + "-" + rec.Type
	}
	key := CanonicalRecordKey("mock", rec.Zone, rec.Name, rec.Type)
	m.records[key] = rec
}

func (m *MockProvider) SimulateExternalDrift(zone, name, recordType, newContent, newOwner string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := CanonicalRecordKey("mock", zone, name, recordType)
	rec := m.records[key]
	rec.Zone = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	rec.Name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	rec.Type = strings.ToUpper(strings.TrimSpace(recordType))
	rec.Content = newContent
	if newOwner != "" {
		rec.OwnerTag = newOwner
	}
	m.records[key] = rec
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

func (m *MockProvider) GetRecord(ctx context.Context, zone, name, recordType string) (DNSRecord, error) {
	if err := m.ValidateZoneAuthorization(ctx, zone); err != nil {
		return DNSRecord{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, ProviderCall{Op: "get", Zone: zone, Name: name, Type: recordType})
	key := CanonicalRecordKey("mock", zone, name, recordType)
	rec, ok := m.records[key]
	if !ok {
		return DNSRecord{}, fmt.Errorf("record %s (%s) not found in zone %s", name, recordType, zone)
	}
	if m.readbackStaleValue != "" && len(m.calls) > 1 {
		rec.Content = m.readbackStaleValue
		m.readbackStaleValue = ""
	}
	return rec, nil
}

func (m *MockProvider) CreateRecord(ctx context.Context, rec DNSRecord) (DNSRecord, error) {
	if err := m.ValidateZoneAuthorization(ctx, rec.Zone); err != nil {
		return DNSRecord{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	key := CanonicalRecordKey("mock", rec.Zone, rec.Name, rec.Type)
	if _, exists := m.records[key]; exists {
		return DNSRecord{}, fmt.Errorf("record %s already exists", rec.Name)
	}
	if rec.ID == "" {
		rec.ID = "mock-" + rec.Name + "-" + rec.Type
	}
	m.records[key] = rec
	m.calls = append(m.calls, ProviderCall{Op: "create", Zone: rec.Zone, Name: rec.Name, Type: rec.Type, Target: rec.Content})
	return rec, nil
}

func (m *MockProvider) UpdateRecord(ctx context.Context, rec DNSRecord) (DNSRecord, error) {
	if err := m.ValidateZoneAuthorization(ctx, rec.Zone); err != nil {
		return DNSRecord{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	key := CanonicalRecordKey("mock", rec.Zone, rec.Name, rec.Type)
	cur, ok := m.records[key]
	if !ok {
		return DNSRecord{}, fmt.Errorf("record %s not found", rec.Name)
	}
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
			m.records[key] = rec
		}
		return DNSRecord{}, context.DeadlineExceeded
	}
	rec.ID = cur.ID
	m.records[key] = rec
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
	key := CanonicalRecordKey("mock", before.Zone, before.Name, before.Type)
	if _, ok := m.records[key]; !ok {
		return DNSRecord{}, errors.New("record disappeared before restore")
	}
	m.records[key] = before
	return before, nil
}
