package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/benchmark/endpoint"
	xuisync "clivpn/internal/sync"
)

// ClientConfig configures the panel-facing HTTP/TLS benchmark agent client.
type ClientConfig struct {
	PanelURL             string
	AgentID              string
	Token                string
	PinSHA256            string
	CACertPath           string
	AgentVersion         string
	Capabilities         []string
	AccessType           benchmark.AccessType
	PathClassification   benchmark.PathClassification
	AgentNetworkIdentity string
	Region               string
	Allowlist            *endpoint.Allowlist
	EndpointToken        string
	PollInterval         time.Duration
	MaxJobBytes          int64
	HTTPClient           *http.Client
	EndpointHTTP         *http.Client
	Now                  func() time.Time
}

// NewPanelHTTPClient constructs an authenticated HTTPS client verifying TLS
// using SHA-256 certificate pinning (for self-signed panel certs) or a custom/system CA.
func NewPanelHTTPClient(pinSHA256, caCertPath string) (*http.Client, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if strings.TrimSpace(caCertPath) != "" {
		pemBytes, err := os.ReadFile(caCertPath)
		if err != nil {
			return nil, fmt.Errorf("read ca_cert: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("invalid PEM in ca_cert %q", caCertPath)
		}
		tlsCfg.RootCAs = pool
	}
	if pin := strings.ToLower(strings.TrimSpace(pinSHA256)); pin != "" {
		// Standard self-signed panel TLS mode: authenticate leaf cert via SHA-256 pin.
		tlsCfg.InsecureSkipVerify = true
		tlsCfg.VerifyPeerCertificate = xuisync.PinVerify(pin)
	}
	return endpoint.NoRedirectClient(&http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			Proxy:           nil,
			DialContext:     endpoint.SafeDialContext(true, true),
			TLSClientConfig: tlsCfg,
		},
	}), nil
}

// PanelClient handles signed heartbeats, bounded job polling, and idempotent
// result submission with the CLIVPN panel.
type PanelClient struct {
	cfg    ClientConfig
	base   string
	hc     *http.Client
	runner *Runner
	nowFn  func() time.Time
}

// NewPanelClient validates config and builds a ready-to-run PanelClient.
func NewPanelClient(cfg ClientConfig) (*PanelClient, error) {
	if strings.TrimSpace(cfg.PanelURL) == "" {
		return nil, fmt.Errorf("panel_url is required")
	}
	if strings.TrimSpace(cfg.AgentID) == "" || strings.TrimSpace(cfg.Token) == "" {
		return nil, fmt.Errorf("agent_id and scoped token are required")
	}
	if cfg.Allowlist == nil {
		return nil, fmt.Errorf("endpoint allowlist is required")
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 30 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	hc := cfg.HTTPClient
	if hc == nil {
		var err error
		hc, err = NewPanelHTTPClient(cfg.PinSHA256, cfg.CACertPath)
		if err != nil {
			return nil, err
		}
	} else {
		hc = endpoint.NoRedirectClient(hc)
	}
	epHTTP := cfg.EndpointHTTP
	if epHTTP == nil {
		epHTTP = hc
	}
	runner, err := NewRunner(RunnerConfig{
		Allowlist:            cfg.Allowlist,
		EndpointToken:        cfg.EndpointToken,
		HTTPClient:           epHTTP,
		AgentVersion:         cfg.AgentVersion,
		MaxJobBytes:          cfg.MaxJobBytes,
		PathClassification:   cfg.PathClassification,
		AgentNetworkIdentity: cfg.AgentNetworkIdentity,
		Now:                  cfg.Now,
	})
	if err != nil {
		return nil, err
	}
	return &PanelClient{
		cfg:    cfg,
		base:   strings.TrimRight(strings.TrimSpace(cfg.PanelURL), "/"),
		hc:     hc,
		runner: runner,
		nowFn:  cfg.Now,
	}, nil
}

func (c *PanelClient) postSigned(ctx context.Context, path string, payload any) (int, []byte, error) {
	var body []byte
	var err error
	if payload != nil {
		body, err = json.Marshal(payload)
		if err != nil {
			return 0, nil, err
		}
	} else {
		body = []byte("{}")
	}
	nonce, err := GenerateNonce()
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	SignRequest(req, c.cfg.AgentID, c.cfg.Token, nonce, c.nowFn().UTC(), body)

	resp, err := c.hc.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, raw, nil
}

// Heartbeat reports agent readiness and coarse metadata to the panel.
func (c *PanelClient) Heartbeat(ctx context.Context) error {
	payload := struct {
		AgentID      string               `json:"agent_id"`
		AgentVersion string               `json:"agent_version"`
		Capabilities []string             `json:"capabilities,omitempty"`
		Region       string               `json:"region,omitempty"`
		AccessType   benchmark.AccessType `json:"access_type,omitempty"`
		SentAt       time.Time            `json:"sent_at"`
	}{
		AgentID:      c.cfg.AgentID,
		AgentVersion: c.cfg.AgentVersion,
		Capabilities: c.cfg.Capabilities,
		Region:       c.cfg.Region,
		AccessType:   c.cfg.AccessType,
		SentAt:       c.nowFn().UTC(),
	}
	code, raw, err := c.postSigned(ctx, "/api/v1/benchmark/heartbeat", payload)
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		return fmt.Errorf("heartbeat HTTP %d: %s", code, strings.TrimSpace(string(raw)))
	}
	return nil
}

// PollJob asks the panel for the next leased predefined job.
func (c *PanelClient) PollJob(ctx context.Context) (*JobSpec, bool, error) {
	payload := struct {
		AgentID string `json:"agent_id"`
	}{AgentID: c.cfg.AgentID}
	code, raw, err := c.postSigned(ctx, "/api/v1/benchmark/jobs/poll", payload)
	if err != nil {
		return nil, false, err
	}
	if code == http.StatusNoContent {
		return nil, false, nil
	}
	if code != http.StatusOK {
		return nil, false, fmt.Errorf("poll job HTTP %d: %s", code, strings.TrimSpace(string(raw)))
	}
	var job JobSpec
	if err := json.Unmarshal(raw, &job); err != nil {
		return nil, false, fmt.Errorf("decode job spec: %w", err)
	}
	return &job, true, nil
}

// SubmitResult sends a signed, idempotent ResultSubmission to the panel.
func (c *PanelClient) SubmitResult(ctx context.Context, sub benchmark.ResultSubmission) error {
	if sub.PayloadSHA256 == "" {
		sub.PayloadSHA256 = sub.CanonicalPayloadHash()
	}
	code, raw, err := c.postSigned(ctx, "/api/v1/benchmark/results", sub)
	if err != nil {
		return err
	}
	if code != http.StatusOK && code != http.StatusCreated {
		return fmt.Errorf("submit result HTTP %d: %s", code, strings.TrimSpace(string(raw)))
	}
	return nil
}

// Step executes one poll-execute-submit cycle if a job is leased.
func (c *PanelClient) Step(ctx context.Context) (executed bool, err error) {
	job, hasJob, err := c.PollJob(ctx)
	if err != nil {
		return false, err
	}
	if !hasJob || job == nil {
		return false, nil
	}
	sub, err := c.runner.ExecuteJob(ctx, *job)
	if err != nil {
		return false, err
	}
	if sub.Region == "" {
		sub.Region = c.cfg.Region
	}
	if sub.AccessType == "" {
		sub.AccessType = c.cfg.AccessType
	}
	sub.PayloadSHA256 = sub.CanonicalPayloadHash()
	return true, c.SubmitResult(ctx, sub)
}

// RunLoop runs heartbeats and polls for jobs until ctx is canceled.
func (c *PanelClient) RunLoop(ctx context.Context) error {
	_ = c.Heartbeat(ctx)
	if _, err := c.Step(ctx); err != nil && ctx.Err() == nil {
		_ = err
	}
	hbTick := time.NewTicker(time.Minute)
	defer hbTick.Stop()
	pollTick := time.NewTicker(c.cfg.PollInterval)
	defer pollTick.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-hbTick.C:
			_ = c.Heartbeat(ctx)
		case <-pollTick.C:
			_, _ = c.Step(ctx)
		}
	}
}
