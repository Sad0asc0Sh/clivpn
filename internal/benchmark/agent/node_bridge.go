package agent

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/benchmark/endpoint"
)

// NodeBridgeConfig configures the explicitly isolated node-side measurement
// adapter. Production node tokens are rejected so benchmark identity stays
// separate from node ingestion credentials, and AccessType is always locked to
// AccessDatacenterVPS so node measurements are never mistaken for Iranian last-mile ISP evidence.
type NodeBridgeConfig struct {
	PanelURL       string
	PanelPinSHA256 string
	CACertPath     string
	NodeTokenCheck string // optional: supplied so bridge refuses accidental credential reuse
	AgentID        string
	BenchmarkToken string
	EndpointID     string
	EndpointURL    string
	EndpointToken  string
	Region         string
	AgentVersion   string
	PollInterval   time.Duration
	HTTPClient     *http.Client
}

// NewNodeMeasurementBridge builds an isolated PanelClient for a CLIVPN node.
func NewNodeMeasurementBridge(cfg NodeBridgeConfig) (*PanelClient, error) {
	if strings.TrimSpace(cfg.BenchmarkToken) == "" {
		return nil, fmt.Errorf("separate benchmark token is required")
	}
	if cfg.NodeTokenCheck != "" && cfg.BenchmarkToken == cfg.NodeTokenCheck {
		return nil, fmt.Errorf("benchmark agent must not reuse production node token")
	}
	al, err := endpoint.NewAllowlist([]endpoint.AllowlistEntry{
		{
			EndpointID: cfg.EndpointID,
			BaseURL:    cfg.EndpointURL,
			Purpose:    "both",
			Region:     cfg.Region,
		},
	}, false)
	if err != nil {
		return nil, err
	}
	return NewPanelClient(ClientConfig{
		PanelURL:           cfg.PanelURL,
		AgentID:            cfg.AgentID,
		Token:              cfg.BenchmarkToken,
		PinSHA256:          cfg.PanelPinSHA256,
		CACertPath:         cfg.CACertPath,
		AgentVersion:       cfg.AgentVersion,
		Capabilities:       []string{"rtt", "download", "upload", "node_bridge"},
		AccessType:         benchmark.AccessDatacenterVPS,
		PathClassification: benchmark.PathDirect,
		Region:             cfg.Region,
		Allowlist:          al,
		EndpointToken:      cfg.EndpointToken,
		PollInterval:       cfg.PollInterval,
		HTTPClient:         cfg.HTTPClient,
	})
}
