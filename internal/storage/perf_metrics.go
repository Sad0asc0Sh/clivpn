package storage

import (
	"database/sql"
	"encoding/json"
	"strings"
	"time"
)

// PassiveRouteWindow is one persisted 5-minute passive telemetry row with decoded
// distribution slices so upstream performance analyzers never coerce missing slices
// into measured zeros.
type PassiveRouteWindow struct {
	WindowStart time.Time
	NodeID      string
	InboundID   int
	Port        uint16
	Protocol    string
	Transport   string
	Security    string
	ASN         uint
	ISP         string
	Province    string
	// Attribution is the inbound-attribution evidence state, never an ownership claim.
	Attribution         string
	Attempts            int
	OK                  int
	HandshakeFail       int
	EarlyDrops          int
	RTTSamples          []float64
	P50                 float64
	P95                 float64
	HandshakeSamples    []float64
	HandshakeP50        float64
	HandshakeP95        float64
	SessionDurations    []float64
	PeakConcurrentConns int // < 0 means not measured by collector
	DataPkts            int
	RetransPkts         int
	ActiveFlows         int
	ThrottledFlows      int
	GoodputKBps         float64
	UpDataPkts          int
	UpRetransPkts       int
	UpThrottledFlows    int
	UpGoodputKBps       float64
	UDPAttempts         int
	UDPOK               int
	UDPEarlyDrops       int
	QUICInitialPkts     int
	GoodputSamples      int
	UpGoodputSamples    int
}

// ServiceProbeSample stores one non-secret multi-layer service probe reading
// (DNS latency, TLS handshake & cert validity, TCP connect, HTTP health).
type ServiceProbeSample struct {
	ID                   int64     `json:"id"`
	ServiceID            string    `json:"service_id"`
	NodeID               string    `json:"node_id"`
	InboundID            int       `json:"inbound_id"`
	RecordName           string    `json:"record_name"`
	DNSZone              string    `json:"dns_zone"`
	SourceID             string    `json:"source_id"`
	ISP                  string    `json:"isp,omitempty"`
	ObservedAt           time.Time `json:"observed_at"`
	ProbeInfraHealthy    bool      `json:"probe_infra_healthy"`
	DNSResolvedOK        bool      `json:"dns_resolved_ok"`
	DNSConsistent        bool      `json:"dns_consistent"`
	DNSLatencyMs         float64   `json:"dns_latency_ms,omitempty"`
	DNSLatencyMeasured   bool      `json:"dns_latency_measured"`
	TLSHandshakeOK       bool      `json:"tls_handshake_ok"`
	TLSCertValid         bool      `json:"tls_cert_valid"`
	TLSCertExpiresAt     time.Time `json:"tls_cert_expires_at,omitempty"`
	TLSHandshakeMs       float64   `json:"tls_handshake_ms,omitempty"`
	TLSHandshakeMeasured bool      `json:"tls_handshake_measured"`
	TLSError             string    `json:"tls_error,omitempty"`
	TCPConnectOK         bool      `json:"tcp_connect_ok"`
	TCPConnectMs         float64   `json:"tcp_connect_ms,omitempty"`
	TCPConnectMeasured   bool      `json:"tcp_connect_measured"`
	HTTPHealthOK         bool      `json:"http_health_ok"`
	HTTPStatus           int       `json:"http_status,omitempty"`
}

func migratePerfTelemetry(db *sql.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS service_probe_samples (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			service_id TEXT NOT NULL,
			node_id TEXT NOT NULL DEFAULT '',
			inbound_id INTEGER NOT NULL DEFAULT 0,
			record_name TEXT NOT NULL DEFAULT '',
			dns_zone TEXT NOT NULL DEFAULT '',
			source_id TEXT NOT NULL DEFAULT '',
			isp TEXT NOT NULL DEFAULT '',
			observed_at INTEGER NOT NULL,
			probe_infra_healthy INTEGER NOT NULL DEFAULT 1,
			dns_resolved_ok INTEGER NOT NULL DEFAULT 0,
			dns_consistent INTEGER NOT NULL DEFAULT 0,
			dns_latency_ms REAL NOT NULL DEFAULT 0,
			dns_latency_measured INTEGER NOT NULL DEFAULT 0,
			tls_handshake_ok INTEGER NOT NULL DEFAULT 0,
			tls_cert_valid INTEGER NOT NULL DEFAULT 0,
			tls_cert_expires_at INTEGER NOT NULL DEFAULT 0,
			tls_handshake_ms REAL NOT NULL DEFAULT 0,
			tls_handshake_measured INTEGER NOT NULL DEFAULT 0,
			tls_error TEXT NOT NULL DEFAULT '',
			tcp_connect_ok INTEGER NOT NULL DEFAULT 0,
			tcp_connect_ms REAL NOT NULL DEFAULT 0,
			tcp_connect_measured INTEGER NOT NULL DEFAULT 0,
			http_health_ok INTEGER NOT NULL DEFAULT 0,
			http_status INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE INDEX IF NOT EXISTS idx_probe_samples_ts ON service_probe_samples (observed_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_probe_samples_svc ON service_probe_samples (service_id, observed_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_probe_samples_inb ON service_probe_samples (node_id, inbound_id, observed_at DESC)`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return err
		}
	}
	return ensureColumns(db, "service_probe_samples", []colDef{
		{name: "tcp_connect_measured", ddl: "INTEGER NOT NULL DEFAULT 0"},
	})
}

// RecordServiceProbeSamples inserts multi-layer probe samples transactionally.
func (s *Store) RecordServiceProbeSamples(samples []ServiceProbeSample) error {
	if len(samples) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(`INSERT INTO service_probe_samples (
		service_id, node_id, inbound_id, record_name, dns_zone, source_id, isp, observed_at,
		probe_infra_healthy, dns_resolved_ok, dns_consistent, dns_latency_ms, dns_latency_measured,
		tls_handshake_ok, tls_cert_valid, tls_cert_expires_at, tls_handshake_ms, tls_handshake_measured,
		tls_error, tcp_connect_ok, tcp_connect_ms, tcp_connect_measured, http_health_ok, http_status
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, sm := range samples {
		if sm.ObservedAt.IsZero() {
			sm.ObservedAt = time.Now().UTC()
		}
		if _, err := stmt.Exec(
			strings.TrimSpace(sm.ServiceID),
			strings.TrimSpace(sm.NodeID),
			sm.InboundID,
			strings.TrimSpace(sm.RecordName),
			strings.TrimSpace(sm.DNSZone),
			strings.TrimSpace(sm.SourceID),
			strings.TrimSpace(sm.ISP),
			sm.ObservedAt.Unix(),
			boolInt(sm.ProbeInfraHealthy),
			boolInt(sm.DNSResolvedOK),
			boolInt(sm.DNSConsistent),
			sm.DNSLatencyMs,
			boolInt(sm.DNSLatencyMeasured),
			boolInt(sm.TLSHandshakeOK),
			boolInt(sm.TLSCertValid),
			unixOrZero(sm.TLSCertExpiresAt),
			sm.TLSHandshakeMs,
			boolInt(sm.TLSHandshakeMeasured),
			strings.TrimSpace(sm.TLSError),
			boolInt(sm.TCPConnectOK),
			sm.TCPConnectMs,
			boolInt(sm.TCPConnectMeasured),
			boolInt(sm.HTTPHealthOK),
			sm.HTTPStatus,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListServiceProbeSamples queries recent probe samples optionally filtered by serviceID.
func (s *Store) ListServiceProbeSamples(since time.Time, serviceID string, limit int) ([]ServiceProbeSample, error) {
	if limit <= 0 || limit > 5000 {
		limit = 500
	}
	q := `SELECT id, service_id, node_id, inbound_id, record_name, dns_zone, source_id, isp, observed_at,
		probe_infra_healthy, dns_resolved_ok, dns_consistent, dns_latency_ms, dns_latency_measured,
		tls_handshake_ok, tls_cert_valid, tls_cert_expires_at, tls_handshake_ms, tls_handshake_measured,
		tls_error, tcp_connect_ok, tcp_connect_ms, COALESCE(tcp_connect_measured,0), http_health_ok, http_status
		FROM service_probe_samples WHERE observed_at>=?`
	args := []any{since.Unix()}
	if strings.TrimSpace(serviceID) != "" {
		q += ` AND service_id=?`
		args = append(args, strings.TrimSpace(serviceID))
	}
	q += ` ORDER BY observed_at DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ServiceProbeSample
	for rows.Next() {
		var r ServiceProbeSample
		var obsAt, certExp int64
		var infH, dnsOK, dnsCon, dnsMeas, tlsOK, certVal, tlsMeas, tcpOK, tcpMeas, httpOK int
		if err := rows.Scan(
			&r.ID, &r.ServiceID, &r.NodeID, &r.InboundID, &r.RecordName, &r.DNSZone, &r.SourceID, &r.ISP, &obsAt,
			&infH, &dnsOK, &dnsCon, &r.DNSLatencyMs, &dnsMeas,
			&tlsOK, &certVal, &certExp, &r.TLSHandshakeMs, &tlsMeas,
			&r.TLSError, &tcpOK, &r.TCPConnectMs, &tcpMeas, &httpOK, &r.HTTPStatus,
		); err != nil {
			return nil, err
		}
		r.ObservedAt = timeFromUnix(obsAt)
		r.ProbeInfraHealthy = infH == 1
		r.DNSResolvedOK = dnsOK == 1
		r.DNSConsistent = dnsCon == 1
		r.DNSLatencyMeasured = dnsMeas == 1
		r.TLSHandshakeOK = tlsOK == 1
		r.TLSCertValid = certVal == 1
		r.TLSCertExpiresAt = timeFromUnix(certExp)
		r.TLSHandshakeMeasured = tlsMeas == 1
		r.TCPConnectOK = tcpOK == 1
		r.TCPConnectMeasured = tcpMeas == 1
		r.HTTPHealthOK = httpOK == 1
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListPassiveRouteWindows returns 5-minute passive telemetry windows optionally filtered
// by node and/or inbound ID over [since, until). If until is zero, no upper bound applies.
func (s *Store) ListPassiveRouteWindows(since, until time.Time, nodeID string, inboundID int) ([]PassiveRouteWindow, error) {
	q := `SELECT window_start, node_id, inbound_id, port, protocol, transport, COALESCE(security,''),
		COALESCE(attribution,''), asn, isp, province, attempts, handshake_ok, handshake_fail, early_drops,
		COALESCE(rtt_samples,''), COALESCE(rtt_p50,0), COALESCE(rtt_p95,0),
		COALESCE(handshake_samples,''), COALESCE(handshake_p50,0), COALESCE(handshake_p95,0),
		COALESCE(session_durations,''), COALESCE(peak_concurrent_conns,-1),
		COALESCE(data_pkts,0), COALESCE(retrans_pkts,0), COALESCE(active_flows,0), COALESCE(throttled_flows,0), COALESCE(goodput_kbps,0),
		COALESCE(up_data_pkts,0), COALESCE(up_retrans_pkts,0), COALESCE(up_throttled_flows,0), COALESCE(up_goodput_kbps,0),
		COALESCE(udp_attempts,0), COALESCE(udp_ok,0), COALESCE(udp_early_drops,0), COALESCE(quic_initial_pkts,0),
		COALESCE(goodput_samples,0), COALESCE(up_goodput_samples,0)
		FROM route_metrics_5m WHERE window_start>=?`
	args := []any{since.Unix()}
	if !until.IsZero() {
		q += ` AND window_start<?`
		args = append(args, until.Unix())
	}
	if strings.TrimSpace(nodeID) != "" {
		q += ` AND node_id=?`
		args = append(args, strings.TrimSpace(nodeID))
	}
	if inboundID > 0 {
		q += ` AND inbound_id=?`
		args = append(args, inboundID)
	}
	q += ` ORDER BY window_start ASC, node_id ASC, inbound_id ASC`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PassiveRouteWindow
	for rows.Next() {
		var w PassiveRouteWindow
		var ws int64
		var rttJSON, hsJSON, durJSON string
		if err := rows.Scan(
			&ws, &w.NodeID, &w.InboundID, &w.Port, &w.Protocol, &w.Transport, &w.Security,
			&w.Attribution, &w.ASN, &w.ISP, &w.Province, &w.Attempts, &w.OK, &w.HandshakeFail, &w.EarlyDrops,
			&rttJSON, &w.P50, &w.P95,
			&hsJSON, &w.HandshakeP50, &w.HandshakeP95,
			&durJSON, &w.PeakConcurrentConns,
			&w.DataPkts, &w.RetransPkts, &w.ActiveFlows, &w.ThrottledFlows, &w.GoodputKBps,
			&w.UpDataPkts, &w.UpRetransPkts, &w.UpThrottledFlows, &w.UpGoodputKBps,
			&w.UDPAttempts, &w.UDPOK, &w.UDPEarlyDrops, &w.QUICInitialPkts,
			&w.GoodputSamples, &w.UpGoodputSamples,
		); err != nil {
			return nil, err
		}
		w.WindowStart = time.Unix(ws, 0).UTC()
		if strings.TrimSpace(rttJSON) != "" {
			_ = json.Unmarshal([]byte(rttJSON), &w.RTTSamples)
		}
		if strings.TrimSpace(hsJSON) != "" {
			_ = json.Unmarshal([]byte(hsJSON), &w.HandshakeSamples)
		}
		if strings.TrimSpace(durJSON) != "" {
			_ = json.Unmarshal([]byte(durJSON), &w.SessionDurations)
		}
		out = append(out, w)
	}
	return out, rows.Err()
}
