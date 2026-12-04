package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"clivpn/internal/benchmark"
	"clivpn/internal/benchmark/agent"
	"clivpn/internal/benchmark/endpoint"
)

func TestBenchAgentVersionAndSelfTest(t *testing.T) {
	var out bytes.Buffer
	if err := runAgentCLI(&out, []string{"version"}); err != nil {
		t.Fatalf("version err: %v", err)
	}
	if !strings.Contains(out.String(), "clivpn-bench-agent ") {
		t.Fatalf("unexpected version output: %s", out.String())
	}

	const tok = "self-test-secret"
	srv, err := endpoint.NewServer(endpoint.Config{
		EndpointID:       "ep-selftest",
		TokenHashes:      []string{agent.HashToken(tok)},
		MaxConcurrency:   2,
		MaxDownloadBytes: 4 << 20,
		MaxUploadBytes:   4 << 20,
		DailyBudgetBytes: 16 << 20,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewTLSServer(srv.Handler())
	defer ts.Close()
	sum := sha256.Sum256(ts.Certificate().Raw)
	pin := hex.EncodeToString(sum[:])

	out.Reset()
	err = runAgentCLI(&out, []string{
		"self-test",
		"--endpoint-id", "ep-selftest",
		"--endpoint-url", ts.URL,
		"--endpoint-token", tok,
		"--pin-sha256", pin,
		"--download-mb", "1",
		"--upload-mb", "1",
		"--probes", "5",
		"--json",
	})
	if err != nil {
		t.Fatalf("self-test failed: %v", err)
	}
	var sub benchmark.ResultSubmission
	if err := json.Unmarshal(out.Bytes(), &sub); err != nil {
		t.Fatalf("decode self-test JSON: %v\n%s", err, out.String())
	}
	if sub.DLTransferredBytes != 1<<20 || sub.ULTransferredBytes != 1<<20 || !sub.DLGoodputMbps.Usable() || !sub.ULGoodputMbps.Usable() {
		t.Fatalf("unexpected self-test submission: %+v", sub)
	}
}
