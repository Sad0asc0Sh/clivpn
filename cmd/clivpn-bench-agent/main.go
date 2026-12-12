// clivpn-bench-agent is the lightweight, cross-platform (Linux/Windows)
// authenticated benchmark agent for CLIVPN AIO Milestone 2. It accepts only
// bounded, predefined benchmark jobs over TLS and never executes arbitrary commands.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/benchmark/agent"
	"clivpn/internal/benchmark/endpoint"
)

var version = "v1.13.1"

func main() {
	if err := runAgentCLI(os.Stdout, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func runAgentCLI(out io.Writer, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: clivpn-bench-agent <version|run|self-test> [flags]")
	}
	switch args[0] {
	case "version":
		fmt.Fprintf(out, "clivpn-bench-agent %s\n", version)
		return nil
	case "run":
		return runAgentLoop(out, args[1:])
	case "self-test":
		return runAgentSelfTest(out, args[1:])
	default:
		return fmt.Errorf("unknown command %q (supported: version, run, self-test)", args[0])
	}
}

func resolveSecretFlag(val, filePath string) (string, error) {
	if strings.TrimSpace(val) != "" {
		return strings.TrimSpace(val), nil
	}
	if strings.TrimSpace(filePath) != "" {
		b, err := os.ReadFile(filePath)
		if err != nil {
			return "", fmt.Errorf("read token file %q: %w", filePath, err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	return "", nil
}

func runAgentLoop(out io.Writer, args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	panelURL := fs.String("panel-url", "", "https://panel:port base URL")
	agentID := fs.String("agent-id", "", "registered benchmark agent ID")
	token := fs.String("token", "", "scoped bearer token")
	tokenFile := fs.String("token-file", "", "path to file containing scoped token")
	pinSHA := fs.String("pin-sha256", "", "panel TLS certificate SHA-256 pin")
	caCert := fs.String("ca-cert", "", "custom CA cert PEM path")
	epID := fs.String("endpoint-id", "", "allowlisted endpoint ID")
	epURL := fs.String("endpoint-url", "", "allowlisted endpoint base URL")
	epToken := fs.String("endpoint-token", "", "benchmark endpoint bearer token")
	pollInt := fs.Duration("poll-interval", 30*time.Second, "job polling interval")
	region := fs.String("region", "", "coarse region/province label")
	accType := fs.String("access-type", string(benchmark.AccessUnknown), "unknown|mobile|fixed_broadband|fiber|dsl|datacenter_vps")
	allowLoop := fs.Bool("allow-loopback-http", false, "allow plain http only on loopback for local testing")
	if err := fs.Parse(args); err != nil {
		return err
	}

	tok, err := resolveSecretFlag(*token, *tokenFile)
	if err != nil {
		return err
	}
	if tok == "" {
		return fmt.Errorf("--token or --token-file is required")
	}
	al, err := endpoint.NewAllowlist([]endpoint.AllowlistEntry{{
		EndpointID: *epID,
		BaseURL:    *epURL,
		Purpose:    "both",
		Region:     *region,
	}}, *allowLoop)
	if err != nil {
		return err
	}
	acc, _ := benchmark.ParseAccessType(*accType, false)
	pc, err := agent.NewPanelClient(agent.ClientConfig{
		PanelURL:      *panelURL,
		AgentID:       *agentID,
		Token:         tok,
		PinSHA256:     *pinSHA,
		CACertPath:    *caCert,
		AgentVersion:  version,
		Capabilities:  []string{"rtt", "download", "upload", "loaded_rtt"},
		AccessType:    acc,
		Region:        *region,
		Allowlist:     al,
		EndpointToken: *epToken,
		PollInterval:  *pollInt,
	})
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Fprintf(out, "clivpn-bench-agent %s started (agent_id=%s endpoint=%s)\n", version, *agentID, *epID)
	return pc.RunLoop(ctx)
}

func runAgentSelfTest(out io.Writer, args []string) error {
	fs := flag.NewFlagSet("self-test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	epID := fs.String("endpoint-id", "local-ep", "allowlisted endpoint ID")
	epURL := fs.String("endpoint-url", "", "endpoint base URL")
	epToken := fs.String("endpoint-token", "", "endpoint bearer token")
	pinSHA := fs.String("pin-sha256", "", "optional endpoint TLS cert SHA-256 pin")
	caCert := fs.String("ca-cert", "", "optional endpoint CA PEM path")
	kind := fs.String("kind", string(benchmark.JobCombinedSpeed), "download|upload|rtt|combined_speed|gaming_quality")
	dlMB := fs.Int64("download-mb", 1, "download MiB")
	ulMB := fs.Int64("upload-mb", 1, "upload MiB")
	probes := fs.Int("probes", 5, "RTT probes")
	allowLoop := fs.Bool("allow-loopback-http", false, "allow plain http only on loopback")
	asJSON := fs.Bool("json", false, "json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	al, err := endpoint.NewAllowlist([]endpoint.AllowlistEntry{{
		EndpointID: *epID,
		BaseURL:    *epURL,
		Purpose:    "both",
	}}, *allowLoop)
	if err != nil {
		return err
	}
	hc, err := agent.NewPanelHTTPClient(*pinSHA, *caCert)
	if err != nil {
		return err
	}
	runner, err := agent.NewRunner(agent.RunnerConfig{
		Allowlist:     al,
		EndpointToken: *epToken,
		HTTPClient:    hc,
		AgentVersion:  version,
	})
	if err != nil {
		return err
	}
	sub, err := runner.ExecuteJob(context.Background(), agent.JobSpec{
		JobID:           "self-test-1",
		AgentID:         "ag_selftest",
		EndpointID:      *epID,
		JobKind:         benchmark.JobKind(*kind),
		WorkloadID:      "wl-self-test",
		WorkloadVersion: benchmark.DefaultWorkloadVersion,
		EvidenceSource:  benchmark.SourceActiveBenchmark,
		Params: benchmark.JobParams{
			DownloadBytes: *dlMB << 20,
			UploadBytes:   *ulMB << 20,
			ProbeCount:    *probes,
			Parallelism:   1,
			WarmupMs:      20,
			TimeoutMs:     30000,
		},
	})
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(sub)
	}
	fmt.Fprintf(out, "Self-Test endpoint=%s attempts=%d success=%d dl=%s ul=%s p95=%s jitter=%s loss=%s\n",
		sub.EndpointID, sub.Attempts, sub.Successes, sub.DLGoodputMbps.String(),
		sub.ULGoodputMbps.String(), sub.RTTP95Ms.String(), sub.JitterMs.String(), sub.PacketLossRate.String())
	return nil
}
