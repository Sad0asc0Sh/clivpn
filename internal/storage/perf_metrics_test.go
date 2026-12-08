package storage

import (
	"path/filepath"
	"testing"
	"time"
)

func TestPhase4StorageMigrationsLegacyVsMeasuredZero(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "phase4.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	// Idempotent re-migration succeeds.
	if err := migrate(st.db); err != nil {
		t.Fatalf("idempotent migrate: %v", err)
	}

	now := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	// Legacy-style bucket without HandshakeSamples, SessionDurations, or PeakConcurrentConns pointer.
	zeroConns := 0
	if err := st.MergeBuckets([]Bucket{
		{
			NodeID: "eu-1", InboundID: 1, Port: 443, Protocol: "vless", Transport: "tcp", Security: "tls",
			ASN: 44244, ISP: "Irancell", Province: "Tehran", WindowStart: now,
			Attempts: 10, OK: 10, Samples: []float64{45, 50},
		},
		{
			NodeID: "eu-1", InboundID: 2, Port: 8443, Protocol: "vless", Transport: "ws", Security: "tls",
			ASN: 58224, ISP: "TCI", Province: "Tehran", WindowStart: now,
			Attempts: 5, OK: 5, Fail: 0, Samples: []float64{60},
			HandshakeSamples: []float64{32, 41}, SessionDurations: []float64{12.5},
			PeakConcurrentConns: &zeroConns,
		},
	}); err != nil {
		t.Fatalf("merge buckets: %v", err)
	}

	wins, err := st.ListPassiveRouteWindows(now.Add(-time.Minute), time.Time{}, "eu-1", 0)
	if err != nil {
		t.Fatalf("list passive windows: %v", err)
	}
	if len(wins) != 2 {
		t.Fatalf("expected 2 windows, got %d", len(wins))
	}
	for _, w := range wins {
		switch w.InboundID {
		case 1:
			if w.PeakConcurrentConns != -1 {
				t.Fatalf("legacy bucket without concurrency must remain -1 (missing), got %d", w.PeakConcurrentConns)
			}
			if len(w.HandshakeSamples) != 0 || len(w.SessionDurations) != 0 {
				t.Fatalf("legacy bucket should have empty handshake/duration slices, got %+v %+v", w.HandshakeSamples, w.SessionDurations)
			}
		case 2:
			if w.PeakConcurrentConns != 0 {
				t.Fatalf("explicitly measured zero concurrent conns must preserve 0, got %d", w.PeakConcurrentConns)
			}
			if len(w.HandshakeSamples) != 2 || len(w.SessionDurations) != 1 {
				t.Fatalf("expected decoded handshake/session slices, got %+v %+v", w.HandshakeSamples, w.SessionDurations)
			}
		}
	}

	// Probe sample persistence & query + prune.
	oldObs := time.Now().UTC().AddDate(0, 0, -40)
	freshObs := time.Now().UTC()
	if err := st.RecordServiceProbeSamples([]ServiceProbeSample{
		{
			ServiceID: "svc-old", NodeID: "eu-1", InboundID: 1, RecordName: "edge.dgkkala.ir", DNSZone: "dgkkala.ir",
			SourceID: "panel", ObservedAt: oldObs, ProbeInfraHealthy: true,
			DNSResolvedOK: true, DNSConsistent: true, DNSLatencyMs: 18, DNSLatencyMeasured: true,
			TLSHandshakeOK: true, TLSCertValid: true, HTTPHealthOK: true,
		},
		{
			ServiceID: "svc-new", NodeID: "eu-1", InboundID: 2, RecordName: "edge2.dgkkala.ir", DNSZone: "dgkkala.ir",
			SourceID: "panel", ObservedAt: freshObs, ProbeInfraHealthy: true,
			DNSResolvedOK: true, DNSConsistent: true, DNSLatencyMs: 9.4, DNSLatencyMeasured: true,
			TLSHandshakeOK: true, TLSCertValid: true, TLSCertExpiresAt: freshObs.Add(720 * time.Hour),
			TLSHandshakeMs: 31.2, TLSHandshakeMeasured: true, HTTPHealthOK: true, HTTPStatus: 200,
		},
	}); err != nil {
		t.Fatalf("record probe samples: %v", err)
	}
	if err := st.Prune(30); err != nil {
		t.Fatalf("prune: %v", err)
	}
	kept, err := st.ListServiceProbeSamples(time.Unix(0, 0), "", 10)
	if err != nil {
		t.Fatalf("list probe samples: %v", err)
	}
	if len(kept) != 1 || kept[0].ServiceID != "svc-new" || !kept[0].DNSLatencyMeasured || kept[0].DNSLatencyMs != 9.4 {
		t.Fatalf("unexpected probe samples after prune: %+v", kept)
	}
}
