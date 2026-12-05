package dashboard

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/benchmark/aggregate"
	"clivpn/internal/storage"
)

func openTestStore(t *testing.T) *storage.Store {
	t.Helper()
	st, err := storage.Open(filepath.Join(t.TempDir(), "dash.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestBuildHandlesMissingSourcesWithoutInventingHealthScore(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	m := Build(context.Background(), Sources{
		Version:   "v1.9.0",
		Mode:      "shadow",
		Objective: "balanced",
		Now:       func() time.Time { return now },
	})
	if m.Service.State != StateUnknown || m.Recovery.State != StateUnknown {
		t.Fatalf("expected unknown states with nil sources, got service=%+v recovery=%+v", m.Service, m.Recovery)
	}
	if m.Quality.Grade != GradeMissing || m.Quality.DownloadMbps != nil || m.Quality.UploadMbps != nil {
		t.Fatalf("missing quality must keep rates nil and grade missing: %+v", m.Quality)
	}
	if len(m.ISPCoverage) != 4 {
		t.Fatalf("expected all 4 target ISP families, got %d", len(m.ISPCoverage))
	}
	for _, c := range m.ISPCoverage {
		if c.Coverage != string(benchmark.CoverageInsufficient) {
			t.Fatalf("expected INSUFFICIENT_EVIDENCE for %s, got %s", c.ISP, c.Coverage)
		}
	}
}

func TestBuildDistinguishesLabSyntheticStaleAndMeasuredEvidence(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	st := openTestStore(t)

	// 1. Lab-only aggregate alone stays GradeLabOnly and never sets measured Mbps.
	m := Build(context.Background(), Sources{
		Store:     st,
		Objective: "speed",
		Now:       func() time.Time { return now },
		Aggregates: func() ([]aggregate.Aggregate, error) {
			return []aggregate.Aggregate{{
				Key:          aggregate.PartitionKey{EvidenceSource: benchmark.SourceLabValidation, ISPFamily: benchmark.ISPMCI},
				DownloadMbps: aggregate.MetricSummary{State: "measured", Median: 88.5},
				UploadMbps:   aggregate.MetricSummary{State: "measured", Median: 21.0},
				Fresh:        true,
			}}, nil
		},
	})
	if m.Quality.Grade != GradeLabOnly || m.Quality.DownloadMbps != nil {
		t.Fatalf("lab-only must not populate measured throughput or upgrade grade: %+v", m.Quality)
	}
	foundLab := false
	for _, ev := range m.Evidence {
		if ev.Kind == "benchmark" && ev.Grade == GradeLabOnly {
			foundLab = true
		}
	}
	if !foundLab {
		t.Fatalf("expected benchmark evidence with GradeLabOnly, got %+v", m.Evidence)
	}

	// 2. Real active measurement sets Download/Upload separately and GradeMeasured.
	measuredAt := now.Add(-15 * time.Minute)
	m = Build(context.Background(), Sources{
		Store:     st,
		Objective: "gaming",
		Now:       func() time.Time { return now },
		Aggregates: func() ([]aggregate.Aggregate, error) {
			return []aggregate.Aggregate{{
				Key:                aggregate.PartitionKey{EvidenceSource: benchmark.SourceActiveBenchmark, ISPFamily: benchmark.ISPIrancell, AccessType: "mobile", NodeID: "master"},
				IndependentWindows: 3,
				DownloadMbps:       aggregate.MetricSummary{State: "measured", Median: 42.5},
				UploadMbps:         aggregate.MetricSummary{State: "measured", Median: 12.2},
				RTTP50Ms:           aggregate.MetricSummary{State: "measured", Median: 91.0},
				JitterMs:           aggregate.MetricSummary{State: "measured", Median: 6.5},
				LastMeasuredAt:     measuredAt,
				ExpiresAt:          now.Add(6 * time.Hour),
				Fresh:              true,
			}}, nil
		},
	})
	if m.Quality.Grade != GradeMeasured || m.Quality.DownloadMbps == nil || *m.Quality.DownloadMbps != 42.5 || m.Quality.UploadMbps == nil || *m.Quality.UploadMbps != 12.2 {
		t.Fatalf("measured active benchmark not surfaced accurately: %+v", m.Quality)
	}
}

func TestBuildSurfacesEmergencyStopWorkflowsBudgetAndRecoveries(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	st := openTestStore(t)
	_ = st.UpsertNode(storage.Node{ID: "edge-1", Name: "Edge 1", Online: true, LastHeartbeat: now.Add(-30 * time.Second)})
	_ = st.InsertAutomationOperation(storage.AutomationOperationRecord{
		OperationID: "op-1", IncidentID: "inc-1", ServiceID: "svc-1", Action: "failover_dns",
		Status: storage.AutoStateRecovered, CreatedAt: now.Add(-10 * time.Minute), UpdatedAt: now.Add(-9 * time.Minute),
	})

	m := Build(context.Background(), Sources{
		Version: "v1.9.0",
		Store:   st,
		Now:     func() time.Time { return now },
		TelemetryAt: func() (time.Time, bool) {
			return now.Add(-time.Minute), true
		},
		Autopilot: AutopilotFacts{
			Loaded:            true,
			Enabled:           true,
			Mode:              "approval",
			EmergencyStop:     true,
			EmergencyStopBy:   "admin:1",
			FrozenServices:    []string{"svc-1"},
			ProtectedInbounds: 2,
			PendingPlans:      1,
		},
		N8N: N8NFacts{
			Enabled:          true,
			Reachable:        false,
			CheckedAt:        now.Add(-time.Minute),
			OutboxDeadLetter: 1,
		},
		AI: AIFacts{
			Enabled:         true,
			Provider:        "https://ai.example.com",
			UsedToday:       50,
			MaxPerDay:       50,
			OfflineFallback: true,
		},
	})
	if m.Service.State != StateOK || m.Autopilot.State != StateStopped || m.AI.State != StateDegraded || m.Locks.State != StatePaused {
		t.Fatalf("unexpected component states: service=%+v auto=%+v ai=%+v locks=%+v", m.Service, m.Autopilot, m.AI, m.Locks)
	}
	if len(m.RecentRecoveries) != 1 || m.RecentRecoveries[0].OperationID != "op-1" {
		t.Fatalf("expected recent recovery op-1, got %+v", m.RecentRecoveries)
	}
	if !m.HasAttention() || len(m.Attention) < 3 {
		t.Fatalf("expected multiple attention alerts, got %+v", m.Attention)
	}
}
