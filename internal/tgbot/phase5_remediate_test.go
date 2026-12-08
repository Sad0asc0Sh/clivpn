package tgbot

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"clivpn/internal/remediate"
	"clivpn/internal/storage"
)

type stubHealthVerifier struct {
	healthy bool
	detail  string
}

func (s stubHealthVerifier) VerifyServiceHealth(_ context.Context, _ storage.Operation, _ *remediate.Snapshot, _ *remediate.Snapshot) (remediate.ServiceHealthCheckResult, error) {
	return remediate.ServiceHealthCheckResult{
		Healthy:   s.healthy,
		ProbeKind: "tcp_dial",
		Detail:    s.detail,
		CheckedAt: time.Now().UTC(),
	}, nil
}

func TestPhase5TelegramPreflightDiffAndHealthOutcome(t *testing.T) {
	now := time.Now().UTC()
	store := testStore(t)
	if err := store.UpsertInbounds([]storage.Inbound{{
		ID: 1, NodeID: "master", Port: 443, Protocol: "vless", Transport: "tcp", Direct: true,
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReconcileInboundTwinsSnapshot("panel-1", true, []storage.InboundDigitalTwinRecord{{
		TwinKey: "panel-1|master|1", PanelID: "panel-1", NodeID: "master", InboundID: 1,
		Enable: true, Direct: true, ListenerPort: 443, AdvertisedPort: 2096,
		Protocol: "vless", Transport: "tcp", Security: "reality",
		PublicHostnames: []string{"edge.dgkkala.ir"}, ClientCount: 4, ActiveClientCount: 2,
		ClientCountKnown: true, PresentUpstream: true,
	}}, now); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveZoneDiscoverySnapshot(storage.DNSZoneDiscoveryStatusRecord{
		ZoneKey: "cloudflare|dgkkala.ir", Provider: "cloudflare", Zone: "dgkkala.ir", Status: "complete", Complete: true, ProviderAvailable: true,
	}, []storage.DiscoveredDNSRecord{{
		InventoryKey: "cloudflare|dgkkala.ir|r1", Provider: "cloudflare", Zone: "dgkkala.ir",
		ProviderRecordID: "r1", Name: "edge.dgkkala.ir", RecordType: "A", RecordClass: "A",
		Content: "203.0.113.10", Proxied: false, DiscoveredAt: now, LastSeenAt: now,
	}}); err != nil {
		t.Fatal(err)
	}
	if err := store.InsertProbeEvents([]storage.ProbeEvent{{
		Time: now, NodeID: "master", InboundID: 1, Kind: "burst", Score: 60,
	}}); err != nil {
		t.Fatal(err)
	}

	mcpMock := &mockMCP{store: store, current: fullInbound(1, 443)}
	engine := remediate.NewWithOptions(store, mcpMock, testRemediationConfig(t), remediate.Options{
		HealthVerifier:     stubHealthVerifier{healthy: true, detail: "TCP listener reachable"},
		RequireHealthCheck: true,
	})
	mock := newMockTelegram(t)
	bot := newTestBot(t, mock, Dependencies{Store: store, Remediation: engine})

	if err := bot.HandleUpdate(context.Background(), Update{Message: &Message{
		MessageID: 10, Chat: Chat{ID: 42}, Text: "/plan",
	}}); err != nil {
		t.Fatal(err)
	}
	bot.stateMu.Lock()
	var token string
	for k := range bot.plans {
		token = k
	}
	bot.stateMu.Unlock()
	if token == "" {
		t.Fatal("expected callback plan token")
	}

	if err := bot.HandleUpdate(context.Background(), callback("diff:"+token)); err != nil {
		t.Fatal(err)
	}
	reqs := mock.requests()
	diffBody, _ := json.Marshal(reqs[len(reqs)-1].body)
	diffText := string(diffBody)
	for _, want := range []string{"listener_port=443", "advertised_port=2096", "edge.dgkkala.ir[A]", "DNS A/AAAA/CNAME carries no port", "disrupts active users"} {
		if !strings.Contains(diffText, want) {
			t.Fatalf("diff view missing %q in: %s", want, diffText)
		}
	}

	if err := bot.HandleUpdate(context.Background(), callback("apply:"+token)); err != nil {
		t.Fatal(err)
	}
	reqs = mock.requests()
	applyText, _ := reqs[len(reqs)-1].body["text"].(string)
	if !strings.Contains(applyText, "stage=<code>committed</code>") || !strings.Contains(applyText, "health=<b>healthy</b>") {
		t.Fatalf("applied Telegram view missing Phase 5 stage/health proof: %s", applyText)
	}
	ops, err := store.Operations(5)
	if err != nil || len(ops) != 1 || ops[0].LifecycleStage != remediate.StageCommitted || ops[0].ServiceHealthStatus != "healthy" {
		t.Fatalf("persisted operation mismatch: %+v err=%v", ops, err)
	}
}
