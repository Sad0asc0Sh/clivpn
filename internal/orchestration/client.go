package orchestration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"clivpn/internal/config"
	"clivpn/internal/storage"
)

const SettingN8NPaused = "n8n_paused"

// Client dispatches authenticated, idempotent, allowlisted workflow triggers to self-hosted n8n.
type Client struct {
	cfg        config.N8NConfig
	store      *storage.Store
	httpClient *http.Client
	now        func() time.Time
}

func NewClient(cfg config.N8NConfig, store *storage.Store, nowFn func() time.Time) (*Client, error) {
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	if cfg.RequestTimeoutSeconds <= 0 {
		cfg.RequestTimeoutSeconds = 15
	}
	if cfg.MaxResponseBytes <= 0 {
		cfg.MaxResponseBytes = 64 * 1024
	}
	if cfg.CallbackMaxBytes <= 0 {
		cfg.CallbackMaxBytes = DefaultMaxBodyBytes
	}
	if cfg.MaxClockSkewSeconds <= 0 {
		cfg.MaxClockSkewSeconds = 300
	}
	if cfg.MaxRetries <= 0 {
		cfg.MaxRetries = 3
	}
	if cfg.Enabled && strings.TrimSpace(cfg.BaseURL) != "" {
		if err := ValidateEndpointURL(cfg.BaseURL, cfg.AllowInsecureLoopback); err != nil {
			return nil, err
		}
	}
	hc := &http.Client{
		Timeout: time.Duration(cfg.RequestTimeoutSeconds) * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			// Refuse HTTP redirects so bearer tokens & HMAC payloads cannot leak off-origin.
			return http.ErrUseLastResponse
		},
	}
	return &Client{
		cfg:        cfg,
		store:      store,
		httpClient: hc,
		now:        nowFn,
	}, nil
}

// ValidateEndpointURL enforces HTTPS for non-loopback targets, permitting plain HTTP only for
// explicit loopback testing when allowInsecureLoopback is true.
func ValidateEndpointURL(rawURL string, allowInsecureLoopback bool) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("invalid n8n url %q: %w", rawURL, err)
	}
	if u.Host == "" {
		return fmt.Errorf("invalid n8n url %q: empty host", rawURL)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if allowInsecureLoopback && isLoopbackHost(u.Hostname()) {
			return nil
		}
		return fmt.Errorf("%w: %s", ErrInsecureTransport, u.Redacted())
	default:
		return fmt.Errorf("%w: unsupported scheme %q", ErrInsecureTransport, u.Scheme)
	}
}

func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(strings.ToLower(host))
	if h == "localhost" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// IsWorkflowAllowlisted checks both the canonical allowlist and operator-configured AllowedWorkflows.
func (c *Client) IsWorkflowAllowlisted(name string) bool {
	w := strings.TrimSpace(name)
	if !IsCanonicalWorkflow(w) {
		return false
	}
	if len(c.cfg.AllowedWorkflows) == 0 {
		return true
	}
	for _, allowed := range c.cfg.AllowedWorkflows {
		if strings.TrimSpace(allowed) == w {
			return true
		}
	}
	return false
}

func (c *Client) WorkflowPath(name string) (string, error) {
	w := strings.TrimSpace(name)
	if !c.IsWorkflowAllowlisted(w) {
		return "", fmt.Errorf("%w: %q", ErrWorkflowNotAllowlisted, w)
	}
	if p := strings.TrimSpace(c.cfg.WorkflowPaths[w]); p != "" {
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		return p, nil
	}
	if p, ok := DefaultWorkflowPaths[w]; ok {
		return p, nil
	}
	return "", fmt.Errorf("%w: no path mapped for %q", ErrWorkflowNotAllowlisted, w)
}

func (c *Client) ResolveSigningSecret() string {
	if c.cfg.SigningSecretEnv != "" {
		if v := strings.TrimSpace(os.Getenv(c.cfg.SigningSecretEnv)); v != "" {
			return v
		}
	}
	if c.cfg.SigningSecretFile != "" {
		if b, err := os.ReadFile(c.cfg.SigningSecretFile); err == nil {
			if v := strings.TrimSpace(string(b)); v != "" {
				return v
			}
		}
	}
	return strings.TrimSpace(c.cfg.SigningSecret)
}

func (c *Client) ResolveBearerToken() string {
	if c.cfg.AuthBearerTokenEnv != "" {
		if v := strings.TrimSpace(os.Getenv(c.cfg.AuthBearerTokenEnv)); v != "" {
			return v
		}
	}
	return strings.TrimSpace(c.cfg.AuthBearerToken)
}

func (c *Client) IsPaused() bool {
	if c.store == nil {
		return false
	}
	if v, _ := c.store.Setting(SettingN8NPaused); strings.EqualFold(strings.TrimSpace(v), "true") {
		return true
	}
	return false
}

// IsPausedForWorkflow reports whether dispatch for the named workflow is currently paused.
// n8n_paused pauses all workflows; automation_paused or dns_paused pauses DNS recovery
// orchestration while preserving incident notification, verification, and failure reports.
func (c *Client) IsPausedForWorkflow(workflowName string) bool {
	if c.IsPaused() {
		return true
	}
	if c.store == nil {
		return false
	}
	if strings.TrimSpace(workflowName) == WorkflowAuthorizedDNSRecovery {
		if v, _ := c.store.Setting("automation_paused"); strings.EqualFold(strings.TrimSpace(v), "true") {
			return true
		}
		if v, _ := c.store.Setting("dns_paused"); strings.EqualFold(strings.TrimSpace(v), "true") {
			return true
		}
	}
	return false
}

func (c *Client) String() string {
	return fmt.Sprintf("orchestration.Client{enabled=%v base_url=%q workflows=%d}", c.cfg.Enabled, c.cfg.BaseURL, len(c.cfg.AllowedWorkflows))
}

func (c *Client) DispatchWorkflow(ctx context.Context, req WorkflowDispatchRequest) (WorkflowDispatchResult, error) {
	if !c.cfg.Enabled {
		return WorkflowDispatchResult{}, errors.New("n8n integration is disabled")
	}
	if c.IsPausedForWorkflow(req.WorkflowName) {
		return WorkflowDispatchResult{}, ErrOrchestrationPaused
	}
	path, err := c.WorkflowPath(req.WorkflowName)
	if err != nil {
		return WorkflowDispatchResult{}, err
	}
	if err := ValidateEndpointURL(c.cfg.BaseURL, c.cfg.AllowInsecureLoopback); err != nil {
		return WorkflowDispatchResult{}, err
	}
	secret := c.ResolveSigningSecret()
	if secret == "" {
		return WorkflowDispatchResult{}, ErrMissingSecret
	}
	if strings.TrimSpace(req.IdempotencyKey) == "" {
		return WorkflowDispatchResult{}, errors.New("idempotency_key is required")
	}
	if strings.TrimSpace(req.ExecutionID) == "" {
		req.ExecutionID = newID("wfexec")
	}

	rawBody, err := json.Marshal(req)
	if err != nil {
		return WorkflowDispatchResult{}, err
	}
	if len(rawBody) > DefaultMaxBodyBytes {
		return WorkflowDispatchResult{}, fmt.Errorf("%w: %d bytes > %d", ErrPayloadTooLarge, len(rawBody), DefaultMaxBodyBytes)
	}
	redactedReq := RedactJSON(rawBody)
	now := c.now().UTC()

	var rec storage.WorkflowExecutionRecord
	if c.store != nil {
		var existed bool
		rec, existed, err = c.store.CreateWorkflowExecutionIdempotent(storage.WorkflowExecutionRecord{
			ExecutionID:         req.ExecutionID,
			OperationID:         req.OperationID,
			WorkflowName:        req.WorkflowName,
			IdempotencyKey:      req.IdempotencyKey,
			Status:              "pending",
			RequestRedactedJSON: redactedReq,
			AttemptCount:        0,
			CreatedAt:           now,
			UpdatedAt:           now,
		})
		if err != nil {
			return WorkflowDispatchResult{}, err
		}
		if existed && (rec.Status == "dispatched" || rec.Status == "running" || rec.Status == "succeeded") {
			return WorkflowDispatchResult{
				ExecutionID:      rec.ExecutionID,
				OperationID:      rec.OperationID,
				WorkflowName:     rec.WorkflowName,
				IdempotencyKey:   rec.IdempotencyKey,
				N8NExecutionID:   rec.N8NExecutionID,
				Status:           rec.Status,
				Accepted:         true,
				Deduplicated:     true,
				RedactedResponse: rec.ResponseRedactedJSON,
				Message:          "idempotent duplicate execution reused",
			}, nil
		}
		if existed && rec.ExecutionID != "" && rec.ExecutionID != req.ExecutionID {
			req.ExecutionID = rec.ExecutionID
			rawBody, err = json.Marshal(req)
			if err != nil {
				return WorkflowDispatchResult{}, err
			}
		}
	} else {
		rec = storage.WorkflowExecutionRecord{
			ExecutionID:    req.ExecutionID,
			OperationID:    req.OperationID,
			WorkflowName:   req.WorkflowName,
			IdempotencyKey: req.IdempotencyKey,
			Status:         "pending",
		}
	}

	targetURL := strings.TrimRight(strings.TrimSpace(c.cfg.BaseURL), "/") + path
	ts := fmt.Sprintf("%d", now.Unix())
	nonce := newID("n8n")
	sig := ComputeSignature(secret, ts, nonce, rawBody)

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(rawBody))
	if err != nil {
		return WorkflowDispatchResult{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set(HeaderTimestamp, ts)
	httpReq.Header.Set(HeaderNonce, nonce)
	httpReq.Header.Set(HeaderSignature, sig)
	httpReq.Header.Set(HeaderIdempotencyKey, req.IdempotencyKey)
	httpReq.Header.Set(HeaderExecutionID, rec.ExecutionID)
	httpReq.Header.Set(HeaderOperationID, req.OperationID)
	httpReq.Header.Set(HeaderWorkflowName, req.WorkflowName)
	if tok := c.ResolveBearerToken(); tok != "" {
		httpReq.Header.Set("Authorization", "Bearer "+tok)
	}

	rec.AttemptCount++
	rec.UpdatedAt = c.now().UTC()
	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		rec.Status = "failed"
		rec.ErrorDetail = RedactString(err.Error())
		if c.store != nil {
			_ = c.store.UpdateWorkflowExecution(rec)
		}
		return WorkflowDispatchResult{
			ExecutionID:    rec.ExecutionID,
			OperationID:    rec.OperationID,
			WorkflowName:   rec.WorkflowName,
			IdempotencyKey: rec.IdempotencyKey,
			Status:         rec.Status,
			Message:        rec.ErrorDetail,
		}, err
	}
	defer resp.Body.Close()

	maxBytes := int64(c.cfg.MaxResponseBytes)
	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		rec.Status = "failed"
		rec.ErrorDetail = RedactString(err.Error())
		if c.store != nil {
			_ = c.store.UpdateWorkflowExecution(rec)
		}
		return WorkflowDispatchResult{ExecutionID: rec.ExecutionID, Status: rec.Status, Message: rec.ErrorDetail}, err
	}
	if int64(len(bodyBytes)) > maxBytes {
		rec.Status = "failed"
		rec.ErrorDetail = ErrPayloadTooLarge.Error()
		if c.store != nil {
			_ = c.store.UpdateWorkflowExecution(rec)
		}
		return WorkflowDispatchResult{ExecutionID: rec.ExecutionID, Status: rec.Status, Message: rec.ErrorDetail}, ErrPayloadTooLarge
	}

	rec.ResponseRedactedJSON = RedactJSON(bodyBytes)
	var parsed map[string]any
	if json.Unmarshal(bodyBytes, &parsed) == nil {
		if eid, ok := parsed["n8n_execution_id"].(string); ok && eid != "" {
			rec.N8NExecutionID = eid
		} else if eid, ok := parsed["executionId"].(string); ok && eid != "" {
			rec.N8NExecutionID = eid
		}
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		rec.Status = "rejected"
		rec.ErrorDetail = fmt.Sprintf("http %d: %s", resp.StatusCode, RedactString(string(bodyBytes)))
		if c.store != nil {
			_ = c.store.UpdateWorkflowExecution(rec)
		}
		return WorkflowDispatchResult{
			ExecutionID:      rec.ExecutionID,
			OperationID:      rec.OperationID,
			WorkflowName:     rec.WorkflowName,
			IdempotencyKey:   rec.IdempotencyKey,
			N8NExecutionID:   rec.N8NExecutionID,
			Status:           rec.Status,
			RedactedResponse: rec.ResponseRedactedJSON,
			Message:          rec.ErrorDetail,
		}, fmt.Errorf("n8n workflow %s returned HTTP %d", req.WorkflowName, resp.StatusCode)
	}

	rec.Status = "dispatched"
	rec.ErrorDetail = ""
	if c.store != nil {
		if uerr := c.store.UpdateWorkflowExecution(rec); uerr != nil {
			return WorkflowDispatchResult{}, fmt.Errorf("persist workflow execution: %w", uerr)
		}
		_ = c.store.InsertAutomationAuditEvent(storage.AutomationAuditEvent{
			EventID:        newID("aud"),
			IncidentID:     req.IncidentID,
			OperationID:    req.OperationID,
			ServiceID:      req.ServiceID,
			Actor:          "n8n-client",
			EventType:      "n8n_workflow_dispatched",
			Summary:        fmt.Sprintf("dispatched workflow %s (execution=%s)", req.WorkflowName, rec.ExecutionID),
			DetailRedacted: rec.ResponseRedactedJSON,
			CreatedAt:      c.now().UTC(),
		})
	}

	return WorkflowDispatchResult{
		ExecutionID:      rec.ExecutionID,
		OperationID:      rec.OperationID,
		WorkflowName:     rec.WorkflowName,
		IdempotencyKey:   rec.IdempotencyKey,
		N8NExecutionID:   rec.N8NExecutionID,
		Status:           rec.Status,
		Accepted:         true,
		RedactedResponse: rec.ResponseRedactedJSON,
	}, nil
}

// HealthCheck checks whether n8n is reachable cleanly without failing CLIVPN services.
func (c *Client) HealthCheck(ctx context.Context) OrchestrationHealth {
	h := OrchestrationHealth{
		Enabled:          c.cfg.Enabled,
		Paused:           c.IsPaused(),
		BaseURL:          strings.TrimSpace(c.cfg.BaseURL),
		AllowedWorkflows: append([]string(nil), c.cfg.AllowedWorkflows...),
		CheckedAt:        c.now().UTC(),
	}
	if len(h.AllowedWorkflows) == 0 {
		h.AllowedWorkflows = []string{
			WorkflowIncidentNotification,
			WorkflowAuthorizedDNSRecovery,
			WorkflowRecoveryVerification,
			WorkflowRecoveryFailureReport,
		}
	}
	if c.store != nil {
		if items, err := c.store.ListOutbox(200); err == nil {
			for _, it := range items {
				switch it.Status {
				case "queued", "sending":
					h.OutboxQueued++
				case "dead_letter":
					h.OutboxDeadLetter++
				}
			}
		}
		if wfs, err := c.store.ListWorkflowExecutions(200); err == nil {
			h.ExecutionsTotal = len(wfs)
		}
	}
	if !c.cfg.Enabled || h.BaseURL == "" {
		return h
	}
	if err := ValidateEndpointURL(h.BaseURL, c.cfg.AllowInsecureLoopback); err != nil {
		h.Error = err.Error()
		return h
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(h.BaseURL, "/")+"/healthz", nil)
	if err != nil {
		h.Error = err.Error()
		return h
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		h.Error = RedactString(err.Error())
		return h
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	h.Reachable = resp.StatusCode >= 200 && resp.StatusCode < 300
	if !h.Reachable {
		h.Error = fmt.Sprintf("healthz HTTP %d", resp.StatusCode)
	}
	return h
}
