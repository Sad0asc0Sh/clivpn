package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// ConnectivityResult reports the truth of an OpenAI-compatible AI provider
// check using a real bounded completion probe rather than trusting key presence.
type ConnectivityResult struct {
	State       string    `json:"state"` // disabled | configured | degraded | operational
	Configured  bool      `json:"configured"`
	Reachable   bool      `json:"reachable"`
	Operational bool      `json:"operational"`
	LatencyMS   int64     `json:"latency_ms,omitempty"`
	Model       string    `json:"model,omitempty"`
	HTTPStatus  int       `json:"http_status,omitempty"`
	Detail      string    `json:"detail"`
	CheckedAt   time.Time `json:"checked_at"`
}

func isLoopbackAIHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// CheckConnectivity validates AI provider URL/credentials and executes a minimal
// bounded completion request (max_tokens=16) verifying a valid non-empty response.
func (a *Advisor) CheckConnectivity(ctx context.Context) ConnectivityResult {
	now := time.Now().UTC()
	if a != nil {
		now = a.now()
	}
	res := ConnectivityResult{
		State:     "disabled",
		CheckedAt: now,
	}
	if a == nil || !a.cfg.Enabled || strings.TrimSpace(a.cfg.APIBaseURL) == "" {
		res.Detail = "AI disabled or api_base_url unconfigured (deterministic offline reports active)"
		return res
	}
	res.Model = a.cfg.Model
	u, err := url.Parse(strings.TrimSpace(a.cfg.APIBaseURL))
	if err != nil || u.Hostname() == "" {
		res.State = "degraded"
		res.Detail = "invalid ai.api_base_url"
		return res
	}
	if strings.EqualFold(u.Scheme, "http") && !isLoopbackAIHost(u.Hostname()) {
		res.State = "degraded"
		res.Detail = "non-loopback AI endpoint must use https://"
		return res
	}
	if !strings.EqualFold(u.Scheme, "https") && !strings.EqualFold(u.Scheme, "http") {
		res.State = "degraded"
		res.Detail = fmt.Sprintf("unsupported AI URL scheme %q", u.Scheme)
		return res
	}
	res.Configured = true
	if strings.TrimSpace(a.cfg.APIKey) == "" && !isLoopbackAIHost(u.Hostname()) {
		res.State = "configured"
		res.Detail = "AI API key missing (connectivity probe skipped)"
		return res
	}
	if err := a.reserve(RequestKindConnectivityTest, ""); err != nil {
		res.State = "configured"
		if errors.Is(err, ErrBudgetExhausted) {
			res.Detail = "daily AI request budget exhausted before connectivity probe"
		} else {
			res.Detail = redact(err.Error())
		}
		return res
	}

	pctx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		pctx, cancel = context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
	}

	body, _ := json.Marshal(map[string]any{
		"model": a.cfg.Model,
		"messages": []map[string]string{
			{"role": "system", "content": "Health probe. Reply only OK."},
			{"role": "user", "content": "OK"},
		},
		"max_tokens":  16,
		"temperature": 0,
	})

	start := time.Now()
	raw, err := a.providerPost(pctx, body)
	res.LatencyMS = time.Since(start).Milliseconds()
	if err != nil {
		res.State = "degraded"
		res.Detail = redact(err.Error())
		return res
	}
	res.Reachable = true
	res.HTTPStatus = 200

	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || len(out.Choices) == 0 || strings.TrimSpace(out.Choices[0].Message.Content) == "" {
		res.State = "degraded"
		res.Detail = "AI endpoint responded HTTP 200 without valid non-empty completion choice"
		return res
	}
	res.Operational = true
	res.State = "operational"
	res.Detail = fmt.Sprintf("real bounded completion verified (model=%s latency=%dms)", a.cfg.Model, res.LatencyMS)
	return res
}
