package automation

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"clivpn/internal/storage"
)

func newID(prefix string) string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s-%s", prefix, hex.EncodeToString(b[:]))
}

// Observation captures an independent multi-layer health reading for a managed service.
// ICMPReachable is intentionally separated from TLS/TCP/HTTP application checks.
type Observation struct {
	SourceID             string    `json:"source_id"`
	ISP                  string    `json:"isp,omitempty"`
	ObservedAt           time.Time `json:"observed_at"`
	ProbeInfraHealthy    bool      `json:"probe_infra_healthy"`
	ICMPReachable        *bool     `json:"icmp_reachable,omitempty"`
	DNSResolvedOK        bool      `json:"dns_resolved_ok"`
	DNSLatencyMs         float64   `json:"dns_latency_ms,omitempty"`
	DNSLatencyMeasured   bool      `json:"dns_latency_measured,omitempty"`
	ResolvedIPs          []string  `json:"resolved_ips,omitempty"`
	AuthoritativeIPs     []string  `json:"authoritative_ips,omitempty"`
	DNSConsistent        bool      `json:"dns_consistent"`
	DNSNote              string    `json:"dns_note,omitempty"`
	TLSHandshakeOK       bool      `json:"tls_handshake_ok"`
	TLSHandshakeMs       float64   `json:"tls_handshake_ms,omitempty"`
	TLSHandshakeMeasured bool      `json:"tls_handshake_measured,omitempty"`
	TLSCertValid         bool      `json:"tls_cert_valid"`
	TLSCertExpiresAt     time.Time `json:"tls_cert_expires_at,omitempty"`
	TLSError             string    `json:"tls_error,omitempty"`
	TCPConnectOK         bool      `json:"tcp_connect_ok"`
	HTTPHealthOK         bool      `json:"http_health_ok"`
	HTTPStatus           int       `json:"http_status,omitempty"`
	AppError             string    `json:"app_error,omitempty"`
	NodeOnline           bool      `json:"node_online"`
	CPUPercent           float64   `json:"cpu_percent,omitempty"`
	MemoryPercent        float64   `json:"memory_percent,omitempty"`
	DiskPercent          float64   `json:"disk_percent,omitempty"`
	FDUsageRatio         float64   `json:"fd_usage_ratio,omitempty"`
	GoodputMbps          float64   `json:"goodput_mbps,omitempty"`
	BaselineGoodputMbps  float64   `json:"baseline_goodput_mbps,omitempty"`
	RTTP50Ms             float64   `json:"rtt_p50_ms,omitempty"`
	PacketLossPct        float64   `json:"packet_loss_pct,omitempty"`
	SuccessRate          float64   `json:"success_rate,omitempty"`
	SuccessMeasured      bool      `json:"success_measured,omitempty"`
	EarlyDropRate        float64   `json:"early_drop_rate,omitempty"`
	EarlyDropMeasured    bool      `json:"early_drop_measured,omitempty"`
	EvidenceRef          string    `json:"evidence_ref,omitempty"`
}

type NodeStatusSnapshot struct {
	NodeID        string  `json:"node_id"`
	ISP           string  `json:"isp,omitempty"`
	Online        bool    `json:"online"`
	Degraded      bool    `json:"degraded"`
	PacketLossPct float64 `json:"packet_loss_pct,omitempty"`
}

type ServiceProber interface {
	Observe(ctx context.Context, ep storage.ServiceEndpointRecord) ([]Observation, error)
}

// NetServiceProber executes live DNS, TCP, TLS certificate, and HTTPS health probes directly
// from the panel network without conflating ICMP echo with application health.
type NetServiceProber struct {
	Timeout time.Duration
	Now     func() time.Time
}

func (p *NetServiceProber) Observe(ctx context.Context, ep storage.ServiceEndpointRecord) ([]Observation, error) {
	nowFn := p.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	obs := Observation{
		SourceID:          "panel-direct-probe",
		ObservedAt:        nowFn().UTC(),
		ProbeInfraHealthy: true,
		NodeOnline:        true,
		EvidenceRef:       fmt.Sprintf("probe://%s/%s", ep.ServiceID, ep.RecordName),
	}

	targetHost := strings.TrimSpace(ep.RecordName)
	if targetHost != "" {
		tDNS := time.Now()
		ips, err := net.DefaultResolver.LookupHost(pctx, targetHost)
		dnsDurMs := float64(time.Since(tDNS).Microseconds()) / 1000.0
		if err != nil {
			obs.DNSResolvedOK = false
			obs.DNSConsistent = false
			obs.DNSNote = err.Error()
		} else {
			obs.DNSResolvedOK = len(ips) > 0
			if obs.DNSResolvedOK && dnsDurMs >= 0 {
				obs.DNSLatencyMs = dnsDurMs
				obs.DNSLatencyMeasured = true
			}
			obs.ResolvedIPs = ips
			obs.DNSConsistent = true
			if ep.CurrentDestination != "" {
				matched := false
				for _, ip := range ips {
					if ip == ep.CurrentDestination {
						matched = true
						break
					}
				}
				obs.DNSConsistent = matched
				if !matched {
					obs.DNSNote = fmt.Sprintf("resolved %v != expected %s", ips, ep.CurrentDestination)
				}
			}
		}
	}

	dialTarget := strings.TrimSpace(ep.CurrentDestination)
	if dialTarget == "" {
		dialTarget = targetHost
	}
	if dialTarget == "" {
		return []Observation{obs}, nil
	}

	dialer := &net.Dialer{Timeout: timeout}
	tStart := time.Now()
	tcpConn, err := dialer.DialContext(pctx, "tcp", net.JoinHostPort(dialTarget, "443"))
	obs.RTTP50Ms = float64(time.Since(tStart).Milliseconds())
	if err != nil {
		obs.TCPConnectOK = false
		obs.AppError = err.Error()
		return []Observation{obs}, nil
	}
	obs.TCPConnectOK = true
	_ = tcpConn.Close()

	sni := strings.TrimSpace(ep.CertSNI)
	if sni == "" {
		sni = targetHost
	}
	tlsDialer := &tls.Dialer{
		NetDialer: dialer,
		Config:    &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12},
	}
	tTLS := time.Now()
	tlsConn, err := tlsDialer.DialContext(pctx, "tcp", net.JoinHostPort(dialTarget, "443"))
	tlsDurMs := float64(time.Since(tTLS).Microseconds()) / 1000.0
	if err != nil {
		obs.TLSHandshakeOK = false
		obs.TLSCertValid = false
		obs.TLSError = err.Error()
		return []Observation{obs}, nil
	}
	obs.TLSHandshakeOK = true
	if tlsDurMs >= 0 {
		obs.TLSHandshakeMs = tlsDurMs
		obs.TLSHandshakeMeasured = true
	}
	if tc, ok := tlsConn.(*tls.Conn); ok {
		state := tc.ConnectionState()
		if len(state.PeerCertificates) > 0 {
			obs.TLSCertExpiresAt = state.PeerCertificates[0].NotAfter.UTC()
			obs.TLSCertValid = nowFn().UTC().Before(obs.TLSCertExpiresAt)
		} else {
			obs.TLSCertValid = true
		}
	}
	_ = tlsConn.Close()

	hc := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: func(c context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(c, network, net.JoinHostPort(dialTarget, "443"))
			},
			TLSClientConfig: &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12},
		},
	}
	req, _ := http.NewRequestWithContext(pctx, http.MethodHead, "https://"+sni+"/", nil)
	resp, herr := hc.Do(req)
	if herr != nil {
		obs.HTTPHealthOK = false
		obs.AppError = herr.Error()
	} else {
		_ = resp.Body.Close()
		obs.HTTPStatus = resp.StatusCode
		obs.HTTPHealthOK = resp.StatusCode < 500
	}
	return []Observation{obs}, nil
}
