package sync

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"clivpn/internal/storage"
)

func TestFleetEnrollmentRevocationSignedHealthAndUpgrade(t *testing.T) {
	store := testStore(t)
	now := time.Now().UTC().Truncate(time.Second)

	binDir := t.TempDir()
	binContent := []byte("SIGNED-NODE-BINARY-v1.10.0")
	binSum := sha256.Sum256(binContent)
	binSumHex := hex.EncodeToString(binSum[:])
	if err := os.WriteFile(filepath.Join(binDir, "clivpn-amd64"), binContent, 0o755); err != nil {
		t.Fatal(err)
	}

	rawEnroll, enrollHash, enrID, err := GenerateToken(EnrollmentTokenPrefix)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateNodeEnrollment(storage.NodeEnrollmentRecord{
		ID:        enrID,
		NodeID:    "node-eu",
		TokenHash: enrollHash,
		CreatedBy: "test",
		CreatedAt: now,
		ExpiresAt: now.Add(15 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}

	api := &PanelAPI{
		Store:                store,
		BinDir:               binDir,
		PanelVersion:         "v1.10.0",
		MinCompatibleVersion: "v1.10.0",
		Now:                  func() time.Time { return now },
		Assign: func(nodeID string) []Assignment {
			return []Assignment{{InboundID: 3, Port: 443, Protocol: "vless", Transport: "xhttp"}}
		},
	}
	srv := httptest.NewServer(api.Handler())
	defer srv.Close()

	client := NewNodeClient(srv.URL, "", "")
	client.SetMetadata("v1.10.0", "amd64", "debian 12")

	// Before consumption, active enrollment token allows /dl/SHA256SUMS and /dl/clivpn-amd64
	// (read-only, without consuming) and must NOT authorize /api/v1/nodes/config.
	if sumsPre, _ := http.NewRequest(http.MethodGet, srv.URL+"/dl/SHA256SUMS", nil); sumsPre != nil {
		sumsPre.Header.Set("Authorization", "Bearer "+rawEnroll)
		rPre, rerr := http.DefaultClient.Do(sumsPre)
		if rerr != nil || rPre.StatusCode != http.StatusOK {
			t.Fatalf("unused enroll token must be allowed on /dl/SHA256SUMS, err=%v status=%v", rerr, rPre)
		}
		rPre.Body.Close()
	}
	if _, err := NewNodeClient(srv.URL, rawEnroll, "").FetchConfigCtx(context.Background()); err == nil {
		t.Fatal("unused enroll token must NOT authorize /api/v1/nodes/config")
	}

	// Wrong node_id with valid token must fail.
	if _, err := client.EnrollCtx(context.Background(), EnrollmentRequest{
		NodeID: "evil-node", EnrollToken: rawEnroll, AgentVersion: "v1.10.0",
	}); err == nil {
		t.Fatal("expected mismatching node_id enrollment to fail")
	}

	// Single-use enrollment succeeds once.
	resp, err := client.EnrollCtx(context.Background(), EnrollmentRequest{
		NodeID: "node-eu", EnrollToken: rawEnroll, AgentVersion: "v1.10.0", Arch: "amd64", OSInfo: "debian 12",
		Capabilities: []string{"af_packet", "upgrade"},
	})
	if err != nil {
		t.Fatalf("EnrollCtx failed: %v", err)
	}
	if !strings.HasPrefix(resp.NodeToken, NodeTokenPrefix) || resp.KeyID == "" {
		t.Fatalf("unexpected bound token: %+v", resp)
	}

	// Reusing single-use enrollment token fails on /enroll AND on /dl/* once consumed.
	client2 := NewNodeClient(srv.URL, "", "")
	if _, err := client2.EnrollCtx(context.Background(), EnrollmentRequest{
		NodeID: "node-eu", EnrollToken: rawEnroll, AgentVersion: "v1.10.0",
	}); err == nil {
		t.Fatal("reused enrollment token must fail")
	}
	if dlUsedReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/dl/clivpn-amd64", nil); dlUsedReq != nil {
		dlUsedReq.Header.Set("Authorization", "Bearer "+rawEnroll)
		rUsed, rerr := http.DefaultClient.Do(dlUsedReq)
		if rerr != nil || rUsed.StatusCode != http.StatusUnauthorized {
			t.Fatalf("consumed enroll token must be rejected on /dl/*, err=%v status=%v", rerr, rUsed)
		}
		rUsed.Body.Close()
	}

	// Spoofed inner bucket node_id must return 403.
	err = client.PushCtx(context.Background(), IngestPayload{
		NodeID: "node-eu",
		Buckets: []storage.Bucket{{
			NodeID: "victim-node", InboundID: 3, Port: 443, ASN: 197207, ISP: "MCI", Province: "Tehran", WindowStart: now, Attempts: 1, OK: 1,
		}},
	})
	if err == nil {
		t.Fatal("spoofed inner bucket node_id must be rejected")
	}

	// Signed health report works.
	if err := client.ReportHealthCtx(context.Background(), NodeHealthReport{
		NodeID: "node-eu", AgentVersion: "v1.10.0", CollectorStatus: "running", PortsObserved: 2, PPS: 9.5, Timestamp: now.Unix(),
	}); err != nil {
		t.Fatalf("ReportHealthCtx: %v", err)
	}

	// Replay same nonce+signature -> rejected 403; unsigned -> rejected 401.
	repRaw, _ := json.Marshal(NodeHealthReport{NodeID: "node-eu", AgentVersion: "v1.10.0", Timestamp: now.Unix()})
	reqUnsigned, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/nodes/health", bytes.NewReader(repRaw))
	reqUnsigned.Header.Set("Authorization", "Bearer "+resp.NodeToken)
	rUnsigned, err := http.DefaultClient.Do(reqUnsigned)
	if err != nil {
		t.Fatal(err)
	}
	rUnsigned.Body.Close()
	if rUnsigned.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unsigned health report got %d want 401", rUnsigned.StatusCode)
	}

	nonce := "fixed-nonce-1"
	sig := SignNodeRequest(HashToken(resp.NodeToken), http.MethodPost, "/api/v1/nodes/health", now.Unix(), nonce, repRaw)
	doSigned := func() int {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/nodes/health", bytes.NewReader(repRaw))
		req.Header.Set("Authorization", "Bearer "+resp.NodeToken)
		req.Header.Set("X-CLIVPN-Timestamp", "0")
		req.Header.Set("X-CLIVPN-Timestamp", strings.TrimSpace(jsonNumber(now.Unix())))
		req.Header.Set("X-CLIVPN-Nonce", nonce)
		req.Header.Set("X-CLIVPN-Signature", sig)
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		return r.StatusCode
	}
	if code := doSigned(); code != http.StatusOK {
		t.Fatalf("first signed health got %d want 200", code)
	}
	if code := doSigned(); code != http.StatusForbidden {
		t.Fatalf("replayed nonce health got %d want 403", code)
	}

	// Queue staged upgrade -> returned in FetchConfigCtx -> verified artifact download & SHA256SUMS.
	if err := store.CreateNodeUpgrade(storage.NodeUpgradeRecord{
		ID: "up-1", NodeID: "node-eu", FromVersion: "v1.10.0", TargetVersion: "v1.10.1",
		Arch: "amd64", ArtifactSHA256: binSumHex, State: "queued", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	cfgResp, err := client.FetchConfigCtx(context.Background())
	if err != nil || cfgResp.DesiredUpgrade == nil || cfgResp.DesiredUpgrade.UpgradeID != "up-1" {
		t.Fatalf("expected DesiredUpgrade in ConfigResp, got %+v err=%v", cfgResp, err)
	}
	dlPath, err := client.DownloadVerifiedBinaryCtx(context.Background(), cfgResp.DesiredUpgrade.ArtifactURL, t.TempDir(), cfgResp.DesiredUpgrade.ArtifactSHA256)
	if err != nil {
		t.Fatalf("DownloadVerifiedBinaryCtx: %v", err)
	}
	gotBin, _ := os.ReadFile(dlPath)
	if string(gotBin) != string(binContent) {
		t.Fatalf("downloaded binary mismatch")
	}

	// Authenticated /dl/SHA256SUMS.
	sumsReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/dl/SHA256SUMS", nil)
	sumsReq.Header.Set("Authorization", "Bearer "+resp.NodeToken)
	sumsResp, err := http.DefaultClient.Do(sumsReq)
	if err != nil || sumsResp.StatusCode != http.StatusOK {
		t.Fatalf("/dl/SHA256SUMS failed: err=%v status=%v", err, sumsResp)
	}
	sumsResp.Body.Close()

	// Immediate revocation invalidates subsequent requests without restart or delay.
	if err := store.RevokeNodeCredentials("node-eu", now); err != nil {
		t.Fatal(err)
	}
	if _, err := client.FetchConfigCtx(context.Background()); err == nil {
		t.Fatal("revoked node credential must immediately fail")
	}
}

func TestDualPinCaseInsensitiveVerification(t *testing.T) {
	dir := t.TempDir()
	certPath, _, err := EnsureSelfSigned(dir)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := CertFingerprint(certPath)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes, _ := os.ReadFile(certPath)
	block, _ := pem.Decode(pemBytes)

	dual := strings.Repeat("a", 64) + ", sha256:" + strings.ToUpper(pin)
	if err := PinVerify(dual)([][]byte{block.Bytes}, nil); err != nil {
		t.Fatalf("dual normalized pin failed: %v", err)
	}
	if err := PinVerify(strings.Repeat("b", 64)+","+strings.Repeat("c", 64))([][]byte{block.Bytes}, nil); err == nil {
		t.Fatal("non-matching dual pin accepted")
	}
}

func jsonNumber(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
