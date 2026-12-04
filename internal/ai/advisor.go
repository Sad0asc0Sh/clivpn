// Package ai is an opt-in, privacy-guarded Direct-route optimization advisor.
// It sends ONLY anonymized aggregated route summaries to an OpenAI-compatible
// endpoint — never raw IPs, user UUIDs, private keys, or panel credentials.
package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"clivpn/internal/geoip"
)

// Config mirrors the ai: section of config.yaml.
type Config struct {
	Enabled     bool   `yaml:"enabled"`
	APIBaseURL  string `yaml:"api_base_url"`
	APIKey      string `yaml:"api_key,omitempty"`
	Model       string `yaml:"model"`
	Language    string `yaml:"language"` // fa | en
	DailyDigest bool   `yaml:"daily_digest"`
	ProxyURL    string `yaml:"proxy_url,omitempty"`
}

// RouteSummary is one anonymized aggregated route row. It deliberately has no
// field capable of carrying a raw IP, UUID, key, or credential.
type RouteSummary struct {
	ISP           string  `json:"isp"`
	Province      string  `json:"province,omitempty"`
	NodeID        string  `json:"node"`
	InboundID     int     `json:"inbound"`
	Protocol      string  `json:"protocol"`
	Transport     string  `json:"transport"`
	Security      string  `json:"security,omitempty"`
	Success       float64 `json:"success_pct"`
	P50           float64 `json:"p50_rtt_ms"`
	P95           float64 `json:"p95_rtt_ms,omitempty"`
	EarlyDrop     float64 `json:"early_drop_pct"`
	RetransPct    float64 `json:"retrans_pct"`
	ThrottlePct   float64 `json:"throttle_pct"`
	GoodputKBps   float64 `json:"goodput_kbps"`
	UpRetransPct  float64 `json:"up_retrans_pct,omitempty"`
	UpThrottlePct float64 `json:"up_throttle_pct,omitempty"`
	UpGoodputKBps float64 `json:"up_goodput_kbps,omitempty"`
	ProbeScore    int     `json:"probe_score"`
}

// BenchmarkEvidenceSummary is a sanitized statistical aggregate summary
// produced by active benchmarks. It carries no raw IPs, credentials, keys,
// user payloads, or snapshots, and DeploymentAuthorized is always false.
type BenchmarkEvidenceSummary struct {
	ISPFamily            string    `json:"isp_family"`
	ASN                  uint      `json:"asn,omitempty"`
	EvidenceSource       string    `json:"evidence_source"`
	CoverageStatus       string    `json:"coverage_status"`
	EvidenceQuality      string    `json:"evidence_quality"`
	OperationalEligible  bool      `json:"operational_eligible"`
	VerifiedAgents       int       `json:"verified_agents"`
	IndependentWindows   int       `json:"independent_windows"`
	CompletedWorkloads   int       `json:"completed_workloads"`
	Attempts             int       `json:"attempts"`
	SuccessRate          float64   `json:"success_rate"`
	DownloadMedianMbps   float64   `json:"download_median_mbps"`
	UploadMedianMbps     float64   `json:"upload_median_mbps"`
	RTTP50Ms             float64   `json:"rtt_p50_ms"`
	RTTP95Ms             float64   `json:"rtt_p95_ms"`
	JitterMs             float64   `json:"jitter_ms,omitempty"`
	JitterState          string    `json:"jitter_state"`
	PacketLossState      string    `json:"packet_loss_state"`
	LastMeasuredAt       time.Time `json:"last_measured_at,omitempty"`
	DeploymentAuthorized bool      `json:"deployment_authorized"`
}

// ISPCoverageSummary summarizes per-ISP measurement coverage status.
type ISPCoverageSummary struct {
	ISPFamily          string    `json:"isp_family"`
	DisplayCode        string    `json:"display_code"`
	CoverageStatus     string    `json:"coverage_status"`
	VerifiedAgents     int       `json:"verified_agents"`
	IndependentWindows int       `json:"independent_windows"`
	LastMeasuredAt     time.Time `json:"last_measured_at,omitempty"`
	Caveats            []string  `json:"caveats,omitempty"`
}

// CapabilitySummary summarizes read-only discovered protocol/core capability
// state without exposing host file paths, credentials, or panel secrets.
type CapabilitySummary struct {
	RegistryRevision     string   `json:"registry_revision,omitempty"`
	KnownCores           []string `json:"known_cores,omitempty"`
	PanelAvailable       bool     `json:"panel_available"`
	UnknownCount         int      `json:"unknown_count"`
	ConflictingCount     int      `json:"conflicting_count"`
	DeploymentAuthorized bool     `json:"deployment_authorized"` // always false
}

// LabValidationSummary summarizes an isolated laboratory run. Laboratory runs
// never constitute operational Iranian ISP field evidence or deployment approval.
type LabValidationSummary struct {
	LabRunID               string  `json:"lab_run_id"`
	ProfileID              string  `json:"profile_id"`
	ProfileRevision        int     `json:"profile_revision"`
	Status                 string  `json:"status"`
	ExecutionKind          string  `json:"execution_kind"`
	IsolationBackend       string  `json:"isolation_backend,omitempty"`
	MTUVerdict             string  `json:"mtu_verdict,omitempty"`
	DLGoodputMbps          float64 `json:"dl_goodput_mbps,omitempty"`
	ULGoodputMbps          float64 `json:"ul_goodput_mbps,omitempty"`
	RTTP50Ms               float64 `json:"rtt_p50_ms,omitempty"`
	RealRuntimeValidated   bool    `json:"real_runtime_validated"`
	SyntheticFixturePassed bool    `json:"synthetic_fixture_passed"`
	OperationalEligible    bool    `json:"operational_eligible"`  // always false
	DeploymentAuthorized   bool    `json:"deployment_authorized"` // always false
}

// Input is the full anonymized snapshot handed to the model.
type Input struct {
	GeneratedAt       time.Time                  `json:"generated_at"`
	Routes            []RouteSummary             `json:"routes"`
	BenchmarkEvidence []BenchmarkEvidenceSummary `json:"benchmark_evidence,omitempty"`
	ISPCoverage       []ISPCoverageSummary       `json:"isp_coverage,omitempty"`
	Capability        *CapabilitySummary         `json:"capability,omitempty"`
	LabValidations    []LabValidationSummary     `json:"lab_validations,omitempty"`
}

var (
	ipv4Re   = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)
	ipv6Re   = regexp.MustCompile(`\b[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}\b`)
	uuidRe   = regexp.MustCompile(`\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b`)
	secretRe = regexp.MustCompile(`(?i)(?:bearer\s+[A-Za-z0-9._\-]+|sk-[A-Za-z0-9\-_]{8,}|clivpn_ba_[A-Za-z0-9\-_]+|-----BEGIN [A-Z ]+-----)`)
)

// redact strips any IP, UUID, token, or key header that might have leaked into
// a label field. This is a defense-in-depth guard on top of the aggregate-only struct design.
func redact(s string) string {
	s = secretRe.ReplaceAllString(s, "[redacted-secret]")
	s = ipv4Re.ReplaceAllString(s, "[redacted-ip]")
	s = ipv6Re.ReplaceAllString(s, "[redacted-ip]")
	s = uuidRe.ReplaceAllString(s, "[redacted-id]")
	return s
}

// Sanitize returns a copy of the input with all label fields redacted and
// deployment authorization forced to false.
func Sanitize(in Input) Input {
	out := Input{
		GeneratedAt: in.GeneratedAt,
		Routes:      make([]RouteSummary, len(in.Routes)),
	}
	for i, r := range in.Routes {
		r.ISP = redact(r.ISP)
		r.Province = geoip.CleanProvince(redact(r.Province))
		r.NodeID = redact(r.NodeID)
		r.Security = redact(r.Security)
		out.Routes[i] = r
	}
	if len(in.BenchmarkEvidence) > 0 {
		out.BenchmarkEvidence = make([]BenchmarkEvidenceSummary, len(in.BenchmarkEvidence))
		for i, b := range in.BenchmarkEvidence {
			b.ISPFamily = redact(b.ISPFamily)
			b.EvidenceSource = redact(b.EvidenceSource)
			b.CoverageStatus = redact(b.CoverageStatus)
			b.EvidenceQuality = redact(b.EvidenceQuality)
			b.JitterState = redact(b.JitterState)
			b.PacketLossState = redact(b.PacketLossState)
			if b.EvidenceSource == "synthetic_demo" || b.EvidenceSource == "imported_test_fixture" || b.EvidenceSource == "lab_validation" {
				b.OperationalEligible = false
			}
			b.DeploymentAuthorized = false
			out.BenchmarkEvidence[i] = b
		}
	}
	if in.Capability != nil {
		cs := *in.Capability
		cs.RegistryRevision = redact(cs.RegistryRevision)
		if len(cs.KnownCores) > 0 {
			cores := make([]string, len(cs.KnownCores))
			for i, kc := range cs.KnownCores {
				cores[i] = redact(kc)
			}
			cs.KnownCores = cores
		}
		cs.DeploymentAuthorized = false
		out.Capability = &cs
	}
	if len(in.LabValidations) > 0 {
		out.LabValidations = make([]LabValidationSummary, len(in.LabValidations))
		for i, lv := range in.LabValidations {
			lv.LabRunID = redact(lv.LabRunID)
			lv.ProfileID = redact(lv.ProfileID)
			lv.Status = redact(lv.Status)
			lv.ExecutionKind = redact(lv.ExecutionKind)
			lv.IsolationBackend = redact(lv.IsolationBackend)
			lv.MTUVerdict = redact(lv.MTUVerdict)
			lv.OperationalEligible = false
			lv.DeploymentAuthorized = false
			out.LabValidations[i] = lv
		}
	}
	if len(in.ISPCoverage) > 0 {
		out.ISPCoverage = make([]ISPCoverageSummary, len(in.ISPCoverage))
		for i, c := range in.ISPCoverage {
			c.ISPFamily = redact(c.ISPFamily)
			c.DisplayCode = redact(c.DisplayCode)
			c.CoverageStatus = redact(c.CoverageStatus)
			if len(c.Caveats) > 0 {
				cavs := make([]string, len(c.Caveats))
				for j, cv := range c.Caveats {
					cavs[j] = redact(cv)
				}
				c.Caveats = cavs
			}
			out.ISPCoverage[i] = c
		}
	}
	return out
}

// BuildPayload marshals the sanitized input for transmission.
func BuildPayload(in Input) ([]byte, error) {
	return json.Marshal(Sanitize(in))
}

// Advisor queries an OpenAI-compatible chat-completions endpoint.
type Advisor struct {
	cfg Config
	hc  *http.Client
}

// New builds an advisor. A nil httpClient uses a 60s-timeout default.
func New(cfg Config, httpClient *http.Client) *Advisor {
	if cfg.Language == "" {
		cfg.Language = "fa"
	}
	if cfg.Model == "" {
		cfg.Model = "gpt-4o-mini"
	}
	if httpClient == nil {
		tr := &http.Transport{}
		if cfg.ProxyURL != "" {
			if u, err := url.Parse(cfg.ProxyURL); err == nil {
				tr.Proxy = http.ProxyURL(u)
			}
		}
		httpClient = &http.Client{Timeout: 60 * time.Second, Transport: tr}
	}
	return &Advisor{cfg: cfg, hc: httpClient}
}

func (a *Advisor) endpoint() string {
	base := strings.TrimRight(a.cfg.APIBaseURL, "/")
	if strings.HasSuffix(base, "/chat/completions") {
		return base
	}
	return base + "/chat/completions"
}

func systemPrompt(lang string) string {
	if lang == "en" {
		return "You are a network anti-DPI advisor for a 3x-ui proxy panel serving Iranian ISPs. " +
			"Given anonymized aggregated route metrics (ISP/province, protocol/transport/security [reality/tls/none], " +
			"success%, p50/p95 RTT, early-drop%, retrans_pct, throttle_pct, goodput_kbps, up_retrans_pct, up_throttle_pct, up_goodput_kbps, probe_score) " +
			"plus optional sanitized benchmark_evidence, isp_coverage, capability, and isolated lab_validations summaries, " +
			"produce a concise actionable analysis: identify which exact Direct protocol+transport+security stack performs best per ISP for both Download and Upload, " +
			"pinpoint routes suffering mid-stream DPI packet loss (retrans_pct/up_retrans_pct >= 8%) or burst-then-throttle capping (throttle_pct/up_throttle_pct >= 30% or low goodput_kbps/up_goodput_kbps) even if handshake success is 100%, " +
			"highlight inbounds with probing risk (probe_score >= 40), highlight missing ISP coverage (INSUFFICIENT_EVIDENCE) and capability UNKNOWN/CONFLICTING states, and suggest concrete review candidates " +
			"(port rotation, REALITY target/SNI swap, transport switch e.g. tcp -> xhttp/ws). Treat lab_validations (both real containerized real_runtime_validated and synthetic fixtures) strictly as local isolated checks—NEVER as Iranian ISP field evidence. Your role is strictly advisory: deterministic policy gates remain authoritative; never authorize deployment, never output auto-apply commands, and never invent raw IPs, measurements, or credentials. Be brief."
	}
	return "شما مشاور ضد-DPI شبکه برای پنل 3x-ui و ISPهای ایران هستید. " +
		"با دریافت متریک‌های تجمیعی و ناشناس مسیرها (ISP/استان، پروتکل/ترنسپورت/امنیت [reality/tls/none]، درصد موفقیت هندشیک، RTT p50/p95، افت زودهنگام، retrans_pct، throttle_pct، goodput_kbps، متریک‌های آپلود up_retrans_pct/up_throttle_pct/up_goodput_kbps و امتیاز probing) و خلاصه شواهد اندازه‌گیری (benchmark_evidence، isp_coverage، capability و lab_validations)، " +
		"یک تحلیل کوتاه و مشورتی ارائه دهید: مشخص کنید کدام ترکیب پروتکل+ترنسپورت+امنیت Direct برای هر ISP بهترین سرعت واقعی دانلود و آپلود را دارد، " +
		"کدام مسیرها با وجود موفقیت ۱۰۰٪ هندشیک دچار افت بسته بین مسیر (retrans_pct/up_retrans_pct >= 8%) یا تروتل دانلود/آپلود (throttle_pct/up_throttle_pct >= 30%) شده‌اند، " +
		"کدام اینباندها ریسک probing دارند (امتیاز >= 40)، کمبود پوشش اپراتورها (INSUFFICIENT_EVIDENCE) و وضعیت‌های UNKNOWN قابلیت‌ها را صریح بیان کنید. نتایج lab_validations (حتی real_runtime_validated در کانتینر ایزوله) را هرگز به عنوان شواهد واقعی ISPهای ایران تلقی نکنید. نقش شما فقط مشورتی است؛ موتور قطعی سیاست مرجع نهایی است؛ هرگز مجوز اعمال خودکار ندهید و IP خام، اندازه\u200cگیری یا اعتبارنامه جعل نکنید. مختصر باشید."
}

// Analyze sends the anonymized snapshot and returns the model's analysis text.
func (a *Advisor) Analyze(ctx context.Context, in Input) (string, error) {
	if !a.cfg.Enabled {
		return "", fmt.Errorf("ai advisor is disabled (set ai.enabled: true)")
	}
	if a.cfg.APIBaseURL == "" {
		return "", fmt.Errorf("ai.api_base_url is not configured")
	}
	payload, err := BuildPayload(in)
	if err != nil {
		return "", err
	}
	userMsg := "Anonymized aggregated route data:\n" + string(payload)
	if a.cfg.Language != "en" {
		userMsg = "داده‌های تجمیعی و ناشناس مسیرها:\n" + string(payload)
	}
	body, _ := json.Marshal(map[string]any{
		"model": a.cfg.Model,
		"messages": []map[string]string{
			{"role": "system", "content": systemPrompt(a.cfg.Language)},
			{"role": "user", "content": userMsg},
		},
		"temperature": 0.2,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.endpoint(), bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if a.cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+a.cfg.APIKey)
	}
	resp, err := a.hc.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("ai endpoint: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", fmt.Errorf("ai response decode: %w", err)
	}
	if len(out.Choices) == 0 {
		return "", fmt.Errorf("ai response: no choices")
	}
	return strings.TrimSpace(out.Choices[0].Message.Content), nil
}

// DemoAnalysis is a canned fixture for `clivpn ai-analyze --demo`.
func DemoAnalysis() string {
	return `تحلیل مسیرها (نمونه):
• برای MCI (همراه اول) — Tehran بهترین عملکرد: vless+xhttp+reality روی master/44 (موفقیت 100%، Retrans 0.4%، Throttle 0%، Goodput 480 KB/s، RTT 42ms).
• برای Irancell (ایرانسل) — Tehran: vless+tcp+reality روی master/1 با وجود موفقیت 100% دچار تروتل DPI است (Retrans 11.2%، Throttle 50%، Goodput 24 KB/s) → انتقال کاربران به vless+xhttp+reality یا vless+ws+tls توصیه می‌شود.
• ریسک probing: master/1 امتیاز 60 (>=40) → چرخش پورت به 2087 و تعویض هدف REALITY به www.cloudflare.com:443 توصیه می‌شود.`
}
