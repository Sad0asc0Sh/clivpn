package sync

import (
	"encoding/pem"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"clivpn/internal/storage"
)

func testStore(t *testing.T) *storage.Store {
	t.Helper()
	s, err := storage.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func testAPI(t *testing.T) (*PanelAPI, *storage.Store) {
	store := testStore(t)
	api := &PanelAPI{
		Store:  store,
		Tokens: map[string]string{"tok-node2": "node-2"},
		Assign: func(nodeID string) []Assignment {
			if nodeID != "node-2" {
				return nil
			}
			return []Assignment{{InboundID: 7, Port: 443, Protocol: "vless", Transport: "tcp", Security: "reality"}}
		},
	}
	return api, store
}

func TestNodeConfigAuth(t *testing.T) {
	api, _ := testAPI(t)
	srv := httptest.NewServer(api.Handler())
	defer srv.Close()

	c := NewNodeClient(srv.URL, "tok-node2", "")
	cfg, err := c.FetchConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.NodeID != "node-2" || len(cfg.Inbounds) != 1 || cfg.Inbounds[0].Port != 443 {
		t.Fatalf("bad config: %+v", cfg)
	}

	bad := NewNodeClient(srv.URL, "wrong", "")
	if _, err := bad.FetchConfig(); err == nil {
		t.Fatal("wrong token must be rejected")
	}
}

func TestIngestUpdatesStoreAndHeartbeat(t *testing.T) {
	api, store := testAPI(t)
	srv := httptest.NewServer(api.Handler())
	defer srv.Close()

	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	c := NewNodeClient(srv.URL, "tok-node2", "")
	err := c.Push(IngestPayload{
		NodeID: "node-2",
		Buckets: []storage.Bucket{{
			NodeID: "node-2", InboundID: 7, Port: 443, Protocol: "vless", Transport: "tcp", Security: "reality",
			ASN: 197207, ISP: "MCI", Province: "Tehran", WindowStart: now,
			Attempts: 10, OK: 9, Fail: 1, EarlyDrops: 1, Samples: []float64{30, 40},
			DataPkts: 100, RetransPkts: 5, ActiveFlows: 4, ThrottledFlows: 1, GoodputKBps: 210,
		}},
		Probes:                 []storage.ProbeEvent{{Time: now, NodeID: "node-2", InboundID: 7, Kind: "replay", Score: 20}},
		PPS:                    12.5,
		PortsObserved:          1,
		CollectorStatus:        "running",
		ScannerPacketsFiltered: 77,
	})
	if err != nil {
		t.Fatal(err)
	}
	cells, err := store.Cells(now.Add(-time.Hour))
	if err != nil || len(cells) != 1 {
		t.Fatalf("cells: %v %v", cells, err)
	}
	if cells[0].Attempts != 10 || cells[0].OK != 9 || cells[0].ISP != "MCI" || cells[0].Security != "reality" || cells[0].RetransPkts != 5 || cells[0].GoodputKBps != 210 {
		t.Fatalf("bad cell: %+v", cells[0])
	}
	nodes, _ := store.Nodes()
	if len(nodes) != 1 || nodes[0].ID != "node-2" || !nodes[0].Online || nodes[0].PPS != 12.5 || nodes[0].ScannerPacketsFiltered != 77 {
		t.Fatalf("heartbeat wrong: %+v", nodes)
	}
	sums, _ := store.ProbeSummaries(now.Add(-time.Hour))
	if len(sums) != 1 || sums[0].Replays != 1 {
		t.Fatalf("probe events not stored: %+v", sums)
	}
}

func TestIngestNodeIDMismatchRejected(t *testing.T) {
	api, _ := testAPI(t)
	srv := httptest.NewServer(api.Handler())
	defer srv.Close()
	c := NewNodeClient(srv.URL, "tok-node2", "")
	err := c.Push(IngestPayload{NodeID: "someone-else"})
	if err == nil {
		t.Fatal("node id mismatch must be rejected")
	}
}

func TestJoinCommandFormat(t *testing.T) {
	cmd := JoinCommand("https://panel.example:8443/", "node-2", "tok123", "abc-pin")
	if strings.Contains(cmd, " --token ") {
		t.Fatalf("JoinCommand must never pass secret --token in CLI argv: %s", cmd)
	}
	want := "CLIVPN_ENROLL_TOKEN='tok123' curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/Sad0asc0Sh/clivpn/main/scripts/install.sh | bash -s -- --node --panel-url https://panel.example:8443 --node-id node-2 --pin abc-pin"
	if cmd != want {
		t.Fatalf("got:  %s\nwant: %s", cmd, want)
	}
}

func TestSelfSignedCertAndPin(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath, err := EnsureSelfSigned(dir)
	if err != nil {
		t.Fatal(err)
	}
	if certPath == "" || keyPath == "" {
		t.Fatal("missing cert paths")
	}
	pin, err := CertFingerprint(certPath)
	if err != nil || len(pin) != 64 {
		t.Fatalf("bad pin: %q %v", pin, err)
	}
	// Idempotent second call.
	if _, _, err := EnsureSelfSigned(dir); err != nil {
		t.Fatal(err)
	}
	pin2, _ := CertFingerprint(certPath)
	if pin != pin2 {
		t.Fatal("cert must be reused, not regenerated")
	}
	// Pin verification accepts the right pin and rejects a wrong one.
	pemBytes, _ := os.ReadFile(certPath)
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		t.Fatal("bad pem")
	}
	if err := PinVerify(pin)([][]byte{block.Bytes}, nil); err != nil {
		t.Fatalf("correct pin rejected: %v", err)
	}
	if err := PinVerify(strings.Repeat("0", 64))([][]byte{block.Bytes}, nil); err == nil {
		t.Fatal("wrong pin accepted")
	}
}
