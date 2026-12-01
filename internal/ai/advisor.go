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
	ISP        string  `json:"isp"`
	Province   string  `json:"province"`
	NodeID     string  `json:"node"`
	InboundID  int     `json:"inbound"`
	Protocol   string  `json:"protocol"`
	Transport  string  `json:"transport"`
	Success    float64 `json:"success_pct"`
	P50        float64 `json:"p50_rtt_ms"`
	EarlyDrop  float64 `json:"early_drop_pct"`
	ProbeScore int     `json:"probe_score"`
}

// Input is the full anonymized snapshot handed to the model.
type Input struct {
	GeneratedAt time.Time      `json:"generated_at"`
	Routes      []RouteSummary `json:"routes"`
}

var (
	ipv4Re = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)
	ipv6Re = regexp.MustCompile(`\b[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}\b`)
	uuidRe = regexp.MustCompile(`\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b`)
)

// redact strips any IP/UUID that might have leaked into a label field. This is
// a defense-in-depth guard on top of the aggregate-only struct design.
func redact(s string) string {
	s = ipv4Re.ReplaceAllString(s, "[redacted-ip]")
	s = ipv6Re.ReplaceAllString(s, "[redacted-ip]")
	s = uuidRe.ReplaceAllString(s, "[redacted-id]")
	return s
}

// Sanitize returns a copy of the input with all label fields redacted.
func Sanitize(in Input) Input {
	out := Input{GeneratedAt: in.GeneratedAt, Routes: make([]RouteSummary, len(in.Routes))}
	for i, r := range in.Routes {
		r.ISP = redact(r.ISP)
		r.Province = redact(r.Province)
		r.NodeID = redact(r.NodeID)
		out.Routes[i] = r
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
		return "You are a network anti-DPI advisor for a 3x-ui proxy panel. " +
			"Given anonymized aggregated route metrics (ISP/province, protocol/transport, success%, p50 RTT, early-drop%, probe score), " +
			"produce a concise actionable analysis: which Direct protocols/transports perform best per ISP, " +
			"which inbounds show DPI/probing risk (probe score >= 40), and concrete parameter changes " +
			"(port rotation, REALITY target/SNI swap, transport switch). Never invent raw IPs or credentials. Be brief."
	}
	return "شما مشاور ضد-DPI شبکه برای پنل 3x-ui هستید. " +
		"با دریافت متریک‌های تجمیعی و ناشناس مسیرها (ISP/استان، پروتکل/ترنسپورت، درصد موفقیت، RTT p50، افت زودهنگام، امتیاز probing)، " +
		"یک تحلیل کوتاه و عملی ارائه دهید: کدام پروتکل/ترنسپورت Direct برای هر ISP بهترین عملکرد را دارد، " +
		"کدام اینباندها ریسک DPI/probing دارند (امتیاز >= 40)، و تغییرات مشخص پارامترها " +
		"(چرخش پورت، تعویض هدف/SNI REALITY، تغییر ترنسپورت). هرگز IP خام یا اعتبارنامه جعل نکنید. مختصر باشید."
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

// DemoAnalysis is a canned fixture for `xui-insight ai-analyze --demo`.
func DemoAnalysis() string {
	return `تحلیل مسیرها (نمونه):
• برای AS197207 (Tehran) بهترین عملکرد: vless+ws روی master/2 (موفقیت 88%، RTT 60ms).
• برای AS44244 (Tehran): vless+tcp روی master/1 افت کرده (موفقیت 55%، افت زودهنگام 18%) — احتمال DPI.
• ریسک probing: master/1 امتیاز 60 (>=40) → چرخش پورت به 2087 و تعویض هدف REALITY به www.cloudflare.com:443 توصیه می‌شود.
• اقدام پیشنهادی: برای AS44244 ترنسپورت ws را جایگزین tcp کنید؛ اینباند master/2 را به عنوان جایگزین سالم نگه دارید.`
}