package orchestration

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"clivpn/internal/config"
	"clivpn/internal/storage"
)

// CallbackSink receives validated, authenticated callbacks from allowlisted n8n workflows.
// Note: Callbacks report workflow status or verification observations and MUST NEVER grant
// authorization for infrastructure mutations.
type CallbackSink func(ctx context.Context, payload WorkflowCallbackPayload) error

type CallbackHandler struct {
	cfg    config.N8NConfig
	store  *storage.Store
	client *Client
	sink   CallbackSink
	now    func() time.Time
}

func NewCallbackHandler(cfg config.N8NConfig, store *storage.Store, client *Client, sink CallbackSink, nowFn func() time.Time) *CallbackHandler {
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	if cfg.CallbackMaxBytes <= 0 {
		cfg.CallbackMaxBytes = DefaultMaxBodyBytes
	}
	if cfg.MaxClockSkewSeconds <= 0 {
		cfg.MaxClockSkewSeconds = 300
	}
	return &CallbackHandler{
		cfg:    cfg,
		store:  store,
		client: client,
		sink:   sink,
		now:    nowFn,
	}
}

func (h *CallbackHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	maxBytes := int64(h.cfg.CallbackMaxBytes)
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBodyBytes
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "failed reading body")
		return
	}
	if int64(len(body)) > maxBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, ErrPayloadTooLarge.Error())
		return
	}

	secret := ""
	if h.client != nil {
		secret = h.client.ResolveSigningSecret()
	} else {
		secret = strings.TrimSpace(h.cfg.SigningSecret)
	}
	if secret == "" {
		writeJSONError(w, http.StatusServiceUnavailable, ErrMissingSecret.Error())
		return
	}

	tsHeader := r.Header.Get(HeaderTimestamp)
	nonceHeader := r.Header.Get(HeaderNonce)
	sigHeader := r.Header.Get(HeaderSignature)
	now := h.now().UTC()
	maxSkew := time.Duration(h.cfg.MaxClockSkewSeconds) * time.Second

	if _, err := VerifySignedPayload(secret, tsHeader, nonceHeader, sigHeader, body, now, maxSkew); err != nil {
		code := http.StatusUnauthorized
		writeJSONError(w, code, err.Error())
		return
	}

	var payload WorkflowCallbackPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid callback JSON")
		return
	}
	if payload.WorkflowName == "" {
		payload.WorkflowName = strings.TrimSpace(r.Header.Get(HeaderWorkflowName))
	}
	if h.client != nil && !h.client.IsWorkflowAllowlisted(payload.WorkflowName) {
		writeJSONError(w, http.StatusForbidden, ErrWorkflowNotAllowlisted.Error())
		return
	}
	if !IsCanonicalWorkflow(payload.WorkflowName) {
		writeJSONError(w, http.StatusForbidden, ErrWorkflowNotAllowlisted.Error())
		return
	}

	if h.store != nil {
		fresh, nerr := h.store.RecordOrchestrationNonce("n8n-callback", nonceHeader, now, now.Add(maxSkew*2+time.Minute))
		if nerr != nil {
			writeJSONError(w, http.StatusInternalServerError, "nonce check failed")
			return
		}
		if !fresh {
			writeJSONError(w, http.StatusConflict, ErrReplayDetected.Error())
			return
		}
	}

	redacted := RedactJSON(body)
	if h.store != nil {
		var wfRec storage.WorkflowExecutionRecord
		var ferr error
		if payload.ExecutionID != "" {
			wfRec, ferr = h.store.GetWorkflowExecution(payload.ExecutionID)
		} else if payload.IdempotencyKey != "" {
			wfRec, ferr = h.store.GetWorkflowExecutionByIdempotencyKey(payload.IdempotencyKey)
		} else {
			ferr = errors.New("missing correlation id")
		}
		if ferr == nil {
			if payload.N8NExecutionID != "" {
				wfRec.N8NExecutionID = payload.N8NExecutionID
			}
			wfRec.Status = normalizeCallbackStatus(payload.Status)
			wfRec.ResponseRedactedJSON = redacted
			wfRec.CallbackReceivedAt = now
			if wfRec.Status == "failed" && payload.Detail != "" {
				wfRec.ErrorDetail = RedactString(payload.Detail)
			}
			wfRec.UpdatedAt = now
			_ = h.store.UpdateWorkflowExecution(wfRec)
		}
		_ = h.store.InsertAutomationAuditEvent(storage.AutomationAuditEvent{
			EventID:        newID("aud"),
			OperationID:    payload.OperationID,
			Actor:          "n8n-callback",
			EventType:      "n8n_callback_received",
			Summary:        fmt.Sprintf("callback %s for workflow %s (%s)", payload.Status, payload.WorkflowName, payload.ExecutionID),
			DetailRedacted: redacted,
			CreatedAt:      now,
		})
	}

	if h.sink != nil {
		if serr := h.sink(r.Context(), payload); serr != nil {
			writeJSONError(w, http.StatusUnprocessableEntity, RedactString(serr.Error()))
			return
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":           true,
		"execution_id": payload.ExecutionID,
		"operation_id": payload.OperationID,
		"workflow":     payload.WorkflowName,
		"status":       normalizeCallbackStatus(payload.Status),
	})
}

func normalizeCallbackStatus(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "ok", "success", "succeeded", "completed", "verified", "done":
		return "succeeded"
	case "fail", "failed", "error", "aborted", "rejected":
		return "failed"
	case "timed_out", "timeout":
		return "timed_out"
	default:
		return "running"
	}
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":    false,
		"error": msg,
	})
}

// NewCallbackHTTPServer builds the bounded TLS/loopback HTTP server hosting /api/v1/n8n/callback.
func NewCallbackHTTPServer(cfg config.N8NConfig, handler *CallbackHandler) (*http.Server, bool, error) {
	listen := strings.TrimSpace(cfg.CallbackListen)
	if listen == "" {
		listen = "127.0.0.1:9455"
	}
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return nil, false, fmt.Errorf("invalid callback_listen %q: %w", listen, err)
	}
	hasTLS := strings.TrimSpace(cfg.CallbackTLSCert) != "" && strings.TrimSpace(cfg.CallbackTLSKey) != ""
	if !hasTLS && (!cfg.AllowInsecureLoopback || !isLoopbackHost(host)) {
		return nil, false, fmt.Errorf("%w: non-loopback callback listener %q requires TLS cert/key", ErrInsecureTransport, listen)
	}

	mux := http.NewServeMux()
	mux.Handle("/api/v1/n8n/callback", handler)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	srv := &http.Server{
		Addr:              listen,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	if hasTLS {
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	return srv, hasTLS, nil
}
