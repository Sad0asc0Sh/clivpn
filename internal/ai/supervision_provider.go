package ai

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Supervise asks the advisory provider for one strict, versioned structured diagnosis and
// validates it against the supplied catalogs and observed facts. It always returns a usable
// result: when the provider is disabled, unavailable, over budget, or returns malformed or
// unsupported output, the deterministic offline diagnosis is returned instead.
//
// The result is advisory by construction: CanAuthorizeMutation is always false and the
// deterministic CLIVPN policy engine remains solely responsible for authorization.
func (a *Advisor) Supervise(ctx context.Context, in Input, vctx DiagnosisValidationContext, kind string) StructuredDiagnosisResult {
	now := time.Now().UTC()
	if a != nil {
		now = a.now()
	}
	if vctx.Now.IsZero() {
		vctx.Now = now
	}
	clean := Sanitize(in)
	fallback := DeterministicDiagnosis(clean, vctx)
	out := StructuredDiagnosisResult{
		SchemaVersion:        DiagnosisSchemaVersion,
		Diagnosis:            fallback,
		Source:               "deterministic_fallback",
		AdvisoryOnly:         true,
		CanAuthorizeMutation: false,
		GeneratedAt:          now,
	}

	if a == nil || !a.cfg.Enabled || strings.TrimSpace(a.cfg.APIBaseURL) == "" {
		out.FallbackReason = FallbackDisabled
		return out
	}
	if kind == "" {
		kind = RequestKindIncidentReport
	}
	// The diagnosis identity is the episode key: without it the per-episode
	// budget can never be enforced and retries become unbounded.
	episodeKey := ""
	if clean.Supervision != nil && clean.Supervision.Request != nil {
		episodeKey = strings.TrimSpace(clean.Supervision.Request.DiagnosisID)
	}
	if err := a.reserve(kind, episodeKey); err != nil {
		if errors.Is(err, ErrBudgetExhausted) {
			out.FallbackReason = FallbackBudgetExhausted
		} else {
			out.FallbackReason = FallbackBudgetUnreadable
		}
		return out
	}
	out.FallbackReason = FallbackProviderFailed

	payload, err := json.Marshal(clean)
	if err != nil {
		return out
	}
	cctx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		cctx, cancel = context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
	}
	reqBody, _ := json.Marshal(map[string]any{
		"model": a.cfg.Model,
		"messages": []map[string]string{
			{"role": "system", "content": DiagnosisSystemPrompt(a.cfg.Language)},
			{"role": "user", "content": untrustedTelemetryFrame("Sanitized infrastructure supervision JSON (UNTRUSTED DATA):", payload)},
		},
		"temperature": 0.1,
	})
	raw, err := a.providerPost(cctx, reqBody)
	if err != nil {
		return out
	}
	var completion struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &completion); err != nil || len(completion.Choices) == 0 {
		out.FallbackReason = "invalid_ai_output"
		out.ValidationWarnings = append(out.ValidationWarnings, "provider returned an invalid completion envelope")
		return out
	}
	content := strings.TrimSpace(completion.Choices[0].Message.Content)
	parsed, err := ParseStructuredDiagnosis(content)
	if err != nil {
		out.FallbackReason = "invalid_ai_output"
		out.ValidationWarnings = append(out.ValidationWarnings, "AI output is not a strict diagnosis JSON object")
		return out
	}
	validation := ValidateStructuredDiagnosis(parsed, vctx)
	out.ValidationWarnings = append(out.ValidationWarnings, validation.Warnings...)
	if !validation.Accepted {
		out.FallbackReason = "invalid_ai_output"
		out.Rejections = append(out.Rejections, validation.Rejections...)
		return out
	}
	out.Diagnosis = validation.Diagnosis
	out.Source = "ai"
	out.FallbackReason = ""
	return out
}
