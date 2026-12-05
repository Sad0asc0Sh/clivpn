package optimizer

import (
	"fmt"
	"math"
	"strings"
	"time"
)

// MetricState distinguishes an observed value from an absent or unusable one.
// A measurement is never silently coerced to zero or to a healthy value.
type MetricState string

const (
	// MetricMeasured means the value was actually observed. A measured zero is
	// a real observation and is NOT equivalent to a missing value.
	MetricMeasured MetricState = "measured"
	// MetricMissing means the source did not report the metric at all.
	MetricMissing MetricState = "missing"
	// MetricUnsupported means the source cannot measure this metric.
	MetricUnsupported MetricState = "unsupported"
	// MetricInvalid means a value was reported but is not usable (NaN, Inf,
	// negative, out of range, or otherwise self-contradictory).
	MetricInvalid MetricState = "invalid"
)

// Metric is one optional numeric observation with explicit provenance state.
type Metric struct {
	State MetricState `json:"state"`
	Value float64     `json:"value,omitempty"`
	// Detail carries a machine-readable explanation for non-measured states.
	Detail string `json:"detail,omitempty"`
}

// Measured records an observed value. The value is not validated here; the
// evaluation gates reject NaN, Inf, negative and out-of-range values.
func Measured(v float64) Metric { return Metric{State: MetricMeasured, Value: v} }

// Missing records that the source reported nothing for this metric.
func Missing(detail string) Metric { return Metric{State: MetricMissing, Detail: detail} }

// Unsupported records that the source is incapable of producing this metric.
func Unsupported(detail string) Metric { return Metric{State: MetricUnsupported, Detail: detail} }

// Invalid records that a reported value cannot be used.
func Invalid(detail string) Metric { return Metric{State: MetricInvalid, Detail: detail} }

// Usable reports whether the metric carries a real observation.
func (m Metric) Usable() bool { return m.State == MetricMeasured }

// String renders the metric for human-readable output.
func (m Metric) String() string {
	switch m.State {
	case MetricMeasured:
		return fmt.Sprintf("%g", m.Value)
	default:
		if m.Detail == "" {
			return string(m.State)
		}
		return string(m.State) + "(" + m.Detail + ")"
	}
}

func finite(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) }

func fraction(v float64) bool { return finite(v) && v >= 0 && v <= 1 }

// nonNegativeFinite rejects NaN, Inf and negative values.
func nonNegativeFinite(v float64) bool { return finite(v) && v >= 0 }

// positiveFinite rejects NaN, Inf and non-positive values.
func positiveFinite(v float64) bool { return finite(v) && v > 0 }

// Measurement is one controlled, comparable benchmark observation.
//
// Identity and provenance fields (NodeID, InboundID, ConfigRevision, Protocol,
// Transport, Security, Source, WorkloadID, ASN, ISP, Province) are part of the
// comparability contract: two measurements from different contexts must never
// be compared as if they were paired.
type Measurement struct {
	// Identity and provenance.
	NodeID         string `json:"node_id,omitempty"`
	InboundID      int    `json:"inbound_id,omitempty"`
	ConfigRevision string `json:"config_revision,omitempty"`
	Protocol       string `json:"protocol,omitempty"`
	Transport      string `json:"transport,omitempty"`
	Security       string `json:"security,omitempty"`
	Source         string `json:"source,omitempty"`
	TrustLevel     string `json:"trust_level,omitempty"`
	WorkloadID     string `json:"workload_id,omitempty"`
	ASN            uint   `json:"asn,omitempty"`
	ISP            string `json:"isp,omitempty"`
	Province       string `json:"province,omitempty"`

	// Observation window.
	MeasuredAt          time.Time     `json:"measured_at"`
	ObservationDuration time.Duration `json:"observation_duration,omitempty"`

	// Sample accounting.
	Attempts  int    `json:"attempts"`
	Successes Metric `json:"successes"`
	Failures  Metric `json:"failures"`

	// Quality metrics. Rates are fractions in [0,1]; throughput is application
	// goodput in Mbit/s; latency and jitter are milliseconds.
	SuccessRate        Metric `json:"success_rate"`
	DownloadMbps       Metric `json:"download_mbps"`
	UploadMbps         Metric `json:"upload_mbps"`
	P50Millis          Metric `json:"p50_millis"`
	P95Millis          Metric `json:"p95_millis"`
	JitterMillis       Metric `json:"jitter_millis"`
	RetransmissionRate Metric `json:"retransmission_rate"`
}

// metricIssue describes one unusable metric.
type metricIssue struct {
	field  string
	state  MetricState
	detail string
}

// validate checks the structural and numeric validity of a measurement,
// independent of any policy. It never treats a missing value as zero.
func (m Measurement) validate() []metricIssue {
	var issues []metricIssue
	add := func(field string, metric Metric) {
		if metric.State == MetricMeasured {
			return
		}
		issues = append(issues, metricIssue{field: field, state: metric.State, detail: metric.Detail})
	}

	// Sample accounting must be internally consistent.
	if m.Attempts < 0 {
		issues = append(issues, metricIssue{field: "attempts", state: MetricInvalid, detail: "negative_attempts"})
	}
	if m.Successes.Usable() && !nonNegativeFinite(m.Successes.Value) {
		issues = append(issues, metricIssue{field: "successes", state: MetricInvalid, detail: "negative_or_non_finite"})
	}
	if m.Failures.Usable() && !nonNegativeFinite(m.Failures.Value) {
		issues = append(issues, metricIssue{field: "failures", state: MetricInvalid, detail: "negative_or_non_finite"})
	}
	if m.Successes.Usable() && m.Failures.Usable() && m.Attempts > 0 {
		sum := m.Successes.Value + m.Failures.Value
		if sum > float64(m.Attempts)+1e-9 {
			issues = append(issues, metricIssue{field: "attempts", state: MetricInvalid, detail: "counts_exceed_attempts"})
		}
	}
	if m.ObservationDuration < 0 {
		issues = append(issues, metricIssue{field: "observation_duration", state: MetricInvalid, detail: "negative_duration"})
	}

	// Reported values must be usable numbers in their documented domain.
	checkValue := func(field string, metric Metric, ok func(float64) bool, detail string) {
		if !metric.Usable() {
			add(field, metric)
			return
		}
		if !ok(metric.Value) {
			issues = append(issues, metricIssue{field: field, state: MetricInvalid, detail: detail})
		}
	}
	checkValue("success_rate", m.SuccessRate, fraction, "rate_out_of_range")
	checkValue("download_mbps", m.DownloadMbps, nonNegativeFinite, "negative_or_non_finite")
	checkValue("upload_mbps", m.UploadMbps, nonNegativeFinite, "negative_or_non_finite")
	checkValue("p50_millis", m.P50Millis, nonNegativeFinite, "negative_or_non_finite")
	checkValue("p95_millis", m.P95Millis, nonNegativeFinite, "negative_or_non_finite")
	checkValue("jitter_millis", m.JitterMillis, nonNegativeFinite, "negative_or_non_finite")
	checkValue("retransmission_rate", m.RetransmissionRate, fraction, "rate_out_of_range")

	// P95 must not be below P50 when both were observed.
	if m.P50Millis.Usable() && m.P95Millis.Usable() &&
		finite(m.P50Millis.Value) && finite(m.P95Millis.Value) &&
		m.P95Millis.Value+1e-9 < m.P50Millis.Value {
		issues = append(issues, metricIssue{field: "p95_millis", state: MetricInvalid, detail: "p95_below_p50"})
	}
	return issues
}

// issuesByState filters validation issues.
func issuesByState(issues []metricIssue, states ...MetricState) []metricIssue {
	want := make(map[MetricState]bool, len(states))
	for _, s := range states {
		want[s] = true
	}
	var out []metricIssue
	for _, i := range issues {
		if want[i.state] {
			out = append(out, i)
		}
	}
	return out
}

// describe renders issues as stable "field:state:detail" strings.
func describe(issues []metricIssue) []string {
	out := make([]string, 0, len(issues))
	for _, i := range issues {
		detail := i.detail
		if detail == "" {
			detail = string(i.state)
		}
		out = append(out, fmt.Sprintf("%s:%s:%s", i.field, i.state, detail))
	}
	return out
}

// contextKey identifies the benchmark context a measurement belongs to.
type contextKey struct {
	WorkloadID     string
	Source         string
	ASN            uint
	NodeID         string
	InboundID      int
	ConfigRevision string
	Protocol       string
	Transport      string
	Security       string
}

func (m Measurement) context() contextKey {
	return contextKey{
		WorkloadID:     strings.TrimSpace(m.WorkloadID),
		Source:         strings.TrimSpace(m.Source),
		ASN:            m.ASN,
		NodeID:         strings.TrimSpace(m.NodeID),
		InboundID:      m.InboundID,
		ConfigRevision: strings.TrimSpace(m.ConfigRevision),
		Protocol:       strings.TrimSpace(m.Protocol),
		Transport:      strings.TrimSpace(m.Transport),
		Security:       strings.TrimSpace(m.Security),
	}
}
