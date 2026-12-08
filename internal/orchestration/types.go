package orchestration

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

const (
	// Allowlisted workflow identifiers matching Section 11 deliverables.
	WorkflowIncidentNotification  = "incident_notification"
	WorkflowAuthorizedDNSRecovery = "authorized_dns_recovery"
	WorkflowRecoveryVerification  = "recovery_verification"
	WorkflowRecoveryFailureReport = "recovery_failure_report"

	DefaultMaxBodyBytes = 256 * 1024
	DefaultClockSkew    = 5 * time.Minute
)

var DefaultWorkflowPaths = map[string]string{
	WorkflowIncidentNotification:  "/webhook/clivpn/incident-notification",
	WorkflowAuthorizedDNSRecovery: "/webhook/clivpn/authorized-dns-recovery",
	WorkflowRecoveryVerification:  "/webhook/clivpn/recovery-verification",
	WorkflowRecoveryFailureReport: "/webhook/clivpn/recovery-failure-report",
}

var (
	ErrWorkflowNotAllowlisted    = errors.New("workflow is not in n8n allowlist")
	ErrOrchestrationPaused       = errors.New("n8n integration is paused")
	ErrInvalidSignature          = errors.New("invalid orchestration HMAC signature")
	ErrReplayDetected            = errors.New("orchestration replay nonce detected")
	ErrTimestampSkew             = errors.New("orchestration request timestamp outside allowed skew")
	ErrPayloadTooLarge           = errors.New("orchestration payload exceeds size limit")
	ErrInsecureTransport         = errors.New("orchestration requires HTTPS for non-loopback endpoints")
	ErrMissingSecret             = errors.New("orchestration signing secret is not configured")
	ErrUnauthorizedCallback      = errors.New("orchestration callback missing required authentication headers")
	ErrUnsupportedSchemaVersion  = errors.New("unsupported orchestration event schema version")
	ErrInvalidEventEnvelope      = errors.New("invalid orchestration event envelope")
	ErrQueueBackpressure         = errors.New("orchestration outbox queue backpressure limit reached")
	ErrOutOfOrderCallback        = errors.New("out-of-order orchestration callback")
	ErrWorkflowVersionMismatch   = errors.New("orchestration workflow version mismatch")
	ErrUnauthorizedMutationClaim = errors.New("n8n callback cannot authorize infrastructure mutation")
	ErrUnsupportedCallbackStatus = errors.New("unsupported orchestration callback status")
)

type WorkflowDispatchRequest struct {
	SchemaVersion   string         `json:"schema_version,omitempty"`
	WorkflowVersion string         `json:"workflow_version,omitempty"`
	EventID         string         `json:"event_id,omitempty"`
	EventType       string         `json:"event_type,omitempty"`
	Source          string         `json:"source,omitempty"`
	Timestamp       string         `json:"timestamp,omitempty"`
	ResourceScope   *ResourceScope `json:"resource_scope,omitempty"`
	ConfigRevision  string         `json:"config_revision,omitempty"`
	EvidenceRefs    []string       `json:"evidence_refs,omitempty"`
	Severity        string         `json:"severity,omitempty"`
	Priority        int            `json:"priority,omitempty"`
	Sequence        int64          `json:"sequence,omitempty"`
	CoalesceKey     string         `json:"coalesce_key,omitempty"`
	ExecutionID     string         `json:"execution_id,omitempty"`
	OperationID     string         `json:"operation_id"`
	WorkflowName    string         `json:"workflow_name"`
	IdempotencyKey  string         `json:"idempotency_key"`
	IncidentID      string         `json:"incident_id,omitempty"`
	PlanID          string         `json:"plan_id,omitempty"`
	ServiceID       string         `json:"service_id,omitempty"`
	CorrelationID   string         `json:"correlation_id,omitempty"`
	Payload         map[string]any `json:"payload,omitempty"`
}

type WorkflowDispatchResult struct {
	ExecutionID      string `json:"execution_id"`
	OperationID      string `json:"operation_id"`
	WorkflowName     string `json:"workflow_name"`
	IdempotencyKey   string `json:"idempotency_key"`
	N8NExecutionID   string `json:"n8n_execution_id,omitempty"`
	Status           string `json:"status"`
	Accepted         bool   `json:"accepted"`
	Deduplicated     bool   `json:"deduplicated,omitempty"`
	Coalesced        bool   `json:"coalesced,omitempty"`
	Message          string `json:"message,omitempty"`
	RedactedResponse string `json:"redacted_response,omitempty"`
}

type WorkflowCallbackPayload struct {
	Version         string         `json:"version,omitempty"`
	WorkflowVersion string         `json:"workflow_version,omitempty"`
	EventType       string         `json:"event_type,omitempty"`
	ExecutionID     string         `json:"execution_id"`
	OperationID     string         `json:"operation_id,omitempty"`
	WorkflowName    string         `json:"workflow_name"`
	N8NExecutionID  string         `json:"n8n_execution_id,omitempty"`
	IdempotencyKey  string         `json:"idempotency_key,omitempty"`
	Status          string         `json:"status"`
	Summary         string         `json:"summary,omitempty"`
	Detail          string         `json:"detail,omitempty"`
	Timestamp       string         `json:"timestamp,omitempty"`
	Sequence        int64          `json:"sequence,omitempty"`
	Nonce           string         `json:"nonce,omitempty"`
	Details         map[string]any `json:"details,omitempty"`
}

type OrchestrationHealth struct {
	Enabled                   bool      `json:"enabled"`
	Paused                    bool      `json:"paused"`
	BaseURL                   string    `json:"base_url,omitempty"`
	Reachable                 bool      `json:"reachable"`
	AllowedWorkflows          []string  `json:"allowed_workflows,omitempty"`
	SchemaVersion             string    `json:"schema_version,omitempty"`
	BundledWorkflowVersion    string    `json:"bundled_workflow_version,omitempty"`
	OutboxQueued              int       `json:"outbox_queued"`
	OutboxPriorityQueued      int       `json:"outbox_priority_queued,omitempty"`
	OutboxCoalescedTotal      int       `json:"outbox_coalesced_total,omitempty"`
	OutboxDeadLetter          int       `json:"outbox_dead_letter"`
	ExecutionsTotal           int       `json:"executions_total"`
	WorkflowVersionMismatches int       `json:"workflow_version_mismatches,omitempty"`
	CheckedAt                 time.Time `json:"checked_at"`
	Error                     string    `json:"error,omitempty"`
}

// IsCanonicalWorkflow returns true only for the 4 fixed, allowlisted workflow IDs.
func IsCanonicalWorkflow(name string) bool {
	switch strings.TrimSpace(name) {
	case WorkflowIncidentNotification, WorkflowAuthorizedDNSRecovery, WorkflowRecoveryVerification, WorkflowRecoveryFailureReport:
		return true
	default:
		return false
	}
}

func newID(prefix string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s-%s", prefix, hex.EncodeToString(b[:]))
}

var sensitiveKeyTokens = []string{
	"secret", "token", "password", "passwd", "api_key", "apikey",
	"authorization", "auth", "cookie", "credential", "private_key",
	"signing", "bearer", "session_key", "cloudflare",
}

var (
	proxyURIPattern = regexp.MustCompile(`(?i)\b(vless|vmess|trojan|ss|ssr|hy2|hysteria2|tuic|socks5?)://[^\s"'<>]+`)
	bearerPattern   = regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9\-._~+/]+=*`)
	secretEqPattern = regexp.MustCompile(`(?i)(token|secret|password|api_key|apikey|key)\s*[:=]\s*["']?([A-Za-z0-9\-._~+/=]{6,})["']?`)
	uuidPattern     = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
)

func isSensitiveKey(k string) bool {
	lk := strings.ToLower(strings.TrimSpace(k))
	if lk == "" {
		return false
	}
	// Match whole key segments, never arbitrary substrings: "authorized" is a benign
	// boolean flag, while "auth", "auth_token", and "authorization_ref" are sensitive.
	segments := strings.FieldsFunc(lk, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	})
	for _, seg := range segments {
		for _, tok := range sensitiveKeyTokens {
			if seg == tok {
				return true
			}
		}
	}
	// Compound forms that span separators.
	for _, tok := range []string{"api_key", "apikey", "private_key", "session_key", "signing_key"} {
		if strings.Contains(lk, tok) {
			return true
		}
	}
	return false
}

// RedactString strips bearer tokens, proxy URIs, inline credential pairs, and UUID credentials.
func RedactString(s string) string {
	if s == "" {
		return ""
	}
	out := proxyURIPattern.ReplaceAllString(s, "[REDACTED_PROXY_URI]")
	out = bearerPattern.ReplaceAllString(out, "Bearer [REDACTED]")
	out = secretEqPattern.ReplaceAllString(out, "$1=[REDACTED]")
	out = uuidPattern.ReplaceAllString(out, "[REDACTED_UUID]")
	if len(out) > 4096 {
		out = out[:4096] + "...[truncated]"
	}
	return out
}

// RedactAny recursively redacts maps, slices, and strings up to a bounded recursion depth.
func RedactAny(v any) any {
	return redactDepth(v, 0)
}

func redactDepth(v any, depth int) any {
	if depth > 12 {
		return "[REDACTED_DEPTH_LIMIT]"
	}
	switch x := v.(type) {
	case nil:
		return nil
	case string:
		return RedactString(x)
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if isSensitiveKey(k) {
				out[k] = "[REDACTED]"
				continue
			}
			out[k] = redactDepth(val, depth+1)
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(x))
		for k, val := range x {
			if isSensitiveKey(k) {
				out[k] = "[REDACTED]"
				continue
			}
			out[k] = RedactString(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i := range x {
			out[i] = redactDepth(x[i], depth+1)
		}
		return out
	case []string:
		out := make([]string, len(x))
		for i := range x {
			out[i] = RedactString(x[i])
		}
		return out
	default:
		return v
	}
}

// RedactJSON decodes arbitrary JSON, redacts sensitive keys/patterns recursively,
// and falls back to raw string redaction if input is non-JSON.
func RedactJSON(raw []byte) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return "{}"
	}
	var obj any
	if err := json.Unmarshal(raw, &obj); err != nil {
		b, _ := json.Marshal(map[string]string{"raw": RedactString(trimmed)})
		return string(b)
	}
	b, err := json.Marshal(RedactAny(obj))
	if err != nil {
		return `{"error":"redaction_failed"}`
	}
	if len(b) > 64*1024 {
		b = b[:64*1024]
	}
	return string(b)
}
