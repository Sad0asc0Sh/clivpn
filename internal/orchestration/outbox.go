package orchestration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"clivpn/internal/storage"
)

// EnqueueEvent strictly validates an EventEnvelope and durably queues it in automation_outbox
// with priority ordering, duplicate suppression, repetitive-event coalescing, and bounded queue backpressure.
func (c *Client) EnqueueEvent(env EventEnvelope) (string, error) {
	req, err := BuildEventDispatch(env)
	if err != nil {
		return "", err
	}
	return c.EnqueueWorkflow(req)
}

// DispatchEvent validates an EventEnvelope and attempts asynchronous delivery; if n8n is unreachable,
// overloaded, or disabled temporarily during transient degradation, it falls back cleanly to durable outbox queuing.
func (c *Client) DispatchEvent(ctx context.Context, env EventEnvelope) (WorkflowDispatchResult, error) {
	req, err := BuildEventDispatch(env)
	if err != nil {
		return WorkflowDispatchResult{}, err
	}
	res, err := c.DispatchWorkflow(ctx, req)
	if err == nil {
		return res, nil
	}
	if errors.Is(err, ErrWorkflowNotAllowlisted) || errors.Is(err, ErrOrchestrationPaused) ||
		errors.Is(err, ErrUnsupportedSchemaVersion) || errors.Is(err, ErrWorkflowVersionMismatch) ||
		errors.Is(err, ErrPayloadTooLarge) || errors.Is(err, ErrInsecureTransport) {
		return res, err
	}
	execID, qerr := c.EnqueueWorkflow(req)
	if qerr != nil {
		return res, qerr
	}
	return WorkflowDispatchResult{
		ExecutionID:    execID,
		OperationID:    req.OperationID,
		WorkflowName:   req.WorkflowName,
		IdempotencyKey: req.IdempotencyKey,
		Status:         "queued",
		Message:        "queued in durable outbox: " + RedactString(err.Error()),
	}, nil
}

// EnqueueWorkflow durably queues an idempotent workflow trigger into automation_outbox.
// n8n availability issues never block caller decision paths.
func (c *Client) EnqueueWorkflow(req WorkflowDispatchRequest) (string, error) {
	if c.store == nil {
		return "", errors.New("orchestration store is required")
	}
	if !c.IsWorkflowAllowlisted(req.WorkflowName) {
		return "", fmt.Errorf("%w: %q", ErrWorkflowNotAllowlisted, req.WorkflowName)
	}
	if strings.TrimSpace(req.SchemaVersion) != "" && strings.TrimSpace(req.SchemaVersion) != EventSchemaVersion {
		return "", fmt.Errorf("%w: %q", ErrUnsupportedSchemaVersion, req.SchemaVersion)
	}
	if strings.TrimSpace(req.IdempotencyKey) == "" {
		return "", errors.New("idempotency_key is required")
	}
	if strings.TrimSpace(req.ExecutionID) == "" {
		req.ExecutionID = newID("wfexec")
	}
	if req.Priority <= 0 || req.Priority > PriorityRoutine {
		if spec, ok := canonicalEventRoutes[strings.TrimSpace(req.EventType)]; ok {
			req.Priority = spec.priority
		} else {
			req.Priority = PriorityNormal
		}
	}
	if req.Payload != nil {
		if sanitized, ok := RedactAny(req.Payload).(map[string]any); ok {
			req.Payload = sanitized
		}
	}
	payloadBytes, err := json.Marshal(req)
	if err != nil {
		return "", err
	}
	if len(payloadBytes) > DefaultMaxBodyBytes {
		return "", fmt.Errorf("%w: %d bytes > %d", ErrPayloadTooLarge, len(payloadBytes), DefaultMaxBodyBytes)
	}
	now := c.now().UTC()
	redactedPayload := RedactJSON(payloadBytes)
	rec, _, err := c.store.CreateWorkflowExecutionIdempotent(storage.WorkflowExecutionRecord{
		ExecutionID:         req.ExecutionID,
		OperationID:         req.OperationID,
		WorkflowName:        req.WorkflowName,
		IdempotencyKey:      req.IdempotencyKey,
		Status:              "pending",
		RequestRedactedJSON: redactedPayload,
		EventID:             req.EventID,
		EventType:           req.EventType,
		SchemaVersion:       req.SchemaVersion,
		WorkflowVersion:     req.WorkflowVersion,
		CorrelationID:       req.CorrelationID,
		LastSequence:        req.Sequence,
		CreatedAt:           now,
		UpdatedAt:           now,
	})
	if err != nil {
		return "", err
	}
	maxRetries := c.cfg.MaxRetries
	if maxRetries <= 0 {
		maxRetries = 3
	}
	maxDepth := c.cfg.MaxQueueDepth
	if maxDepth <= 0 {
		maxDepth = 500
	}
	coalesceWin := time.Duration(c.cfg.CoalesceWindowSeconds) * time.Second
	if c.cfg.CoalesceWindowSeconds == 0 && strings.TrimSpace(req.CoalesceKey) != "" {
		coalesceWin = 60 * time.Second
	}
	_, coalesced, err := c.store.EnqueueOrCoalesceOutbox(storage.AutomationOutboxRecord{
		OutboxID:        newID("obx"),
		OperationID:     rec.OperationID,
		ExecutionID:     rec.ExecutionID,
		WorkflowName:    rec.WorkflowName,
		IdempotencyKey:  rec.IdempotencyKey,
		PayloadJSON:     redactedPayload,
		Status:          "queued",
		Priority:        req.Priority,
		EventID:         req.EventID,
		EventType:       req.EventType,
		CoalesceKey:     req.CoalesceKey,
		CoalescedCount:  1,
		CorrelationID:   req.CorrelationID,
		WorkflowVersion: req.WorkflowVersion,
		MaxRetries:      maxRetries,
		NextAttemptAt:   now,
		CreatedAt:       now,
		UpdatedAt:       now,
	}, coalesceWin, maxDepth)
	if err != nil {
		if errors.Is(err, storage.ErrQueueBackpressure) {
			_ = c.store.InsertAutomationAuditEvent(storage.AutomationAuditEvent{
				EventID:     newID("aud"),
				OperationID: req.OperationID,
				Actor:       "n8n-outbox",
				EventType:   "n8n_outbox_backpressure",
				Summary:     fmt.Sprintf("outbox queue at capacity; shed %s (%s)", req.WorkflowName, req.EventType),
				CreatedAt:   now,
			})
			return "", fmt.Errorf("%w: %v", ErrQueueBackpressure, err)
		}
		return "", err
	}
	if coalesced {
		_ = c.store.InsertAutomationAuditEvent(storage.AutomationAuditEvent{
			EventID:     newID("aud"),
			OperationID: req.OperationID,
			Actor:       "n8n-outbox",
			EventType:   "n8n_outbox_coalesced",
			Summary:     fmt.Sprintf("coalesced repetitive %s/%s (%s)", req.WorkflowName, req.EventType, req.CoalesceKey),
			CreatedAt:   now,
		})
	}
	return rec.ExecutionID, nil
}

// ProcessOutboxOnce delivers due outbox items by priority to self-hosted n8n with exponential
// retry backoff, crash recovery of stalled sending rows, dead-letter tracking, and outage backpressure.
func (c *Client) ProcessOutboxOnce(ctx context.Context, limit int) (sent int, deferred int, deadLetter int, err error) {
	if c.store == nil || !c.cfg.Enabled {
		return 0, 0, 0, nil
	}
	if c.IsPaused() {
		return 0, 0, 0, nil
	}
	now := c.now().UTC()
	_, _ = c.store.RecoverStuckOutbox(now, 5*time.Minute)

	items, err := c.store.ClaimDueOutbox(now, limit)
	if err != nil {
		return 0, 0, 0, err
	}
	degraded := false
	for _, it := range items {
		if ctx.Err() != nil {
			_ = c.store.UpdateOutboxStatus(it.OutboxID, "queued", it.RetryCount, now, "context cancelled before dispatch", now)
			deferred++
			continue
		}
		if c.IsPausedForWorkflow(it.WorkflowName) {
			_ = c.store.UpdateOutboxStatus(it.OutboxID, "queued", it.RetryCount, now.Add(10*time.Second), "paused for workflow", now)
			deferred++
			continue
		}
		// During n8n outage/overload detected earlier in this batch, defer lower-priority routine items cleanly without exhausting retries.
		if degraded && it.Priority >= PriorityNormal {
			_ = c.store.UpdateOutboxStatus(it.OutboxID, "queued", it.RetryCount, c.now().UTC().Add(30*time.Second), "deferred during n8n degradation", c.now().UTC())
			deferred++
			continue
		}
		var req WorkflowDispatchRequest
		if uerr := json.Unmarshal([]byte(it.PayloadJSON), &req); uerr != nil {
			_ = c.store.UpdateOutboxStatus(it.OutboxID, "dead_letter", it.RetryCount+1, now, "invalid outbox JSON", now)
			deadLetter++
			continue
		}
		req.ExecutionID = it.ExecutionID
		_, derr := c.DispatchWorkflow(ctx, req)
		if derr == nil {
			_ = c.store.UpdateOutboxStatus(it.OutboxID, "sent", it.RetryCount, now, "", c.now().UTC())
			sent++
			continue
		}
		if errors.Is(derr, ErrWorkflowNotAllowlisted) || errors.Is(derr, ErrInsecureTransport) || errors.Is(derr, ErrPayloadTooLarge) || errors.Is(derr, ErrWorkflowVersionMismatch) || errors.Is(derr, ErrUnsupportedSchemaVersion) {
			_ = c.store.UpdateOutboxStatus(it.OutboxID, "dead_letter", it.RetryCount+1, now, RedactString(derr.Error()), c.now().UTC())
			deadLetter++
			continue
		}
		degraded = true
		nextRetry := it.RetryCount + 1
		maxR := it.MaxRetries
		if maxR <= 0 {
			maxR = 3
		}
		if nextRetry >= maxR {
			dlNow := c.now().UTC()
			_ = c.store.UpdateOutboxStatus(it.OutboxID, "dead_letter", nextRetry, dlNow, RedactString(derr.Error()), dlNow)
			if execRec, eerr := c.store.GetWorkflowExecution(it.ExecutionID); eerr == nil {
				execRec.Status = "failed"
				execRec.DeadLetteredAt = dlNow
				execRec.ErrorDetail = RedactString(derr.Error())
				execRec.UpdatedAt = dlNow
				_ = c.store.UpdateWorkflowExecution(execRec)
			}
			_ = c.store.InsertAutomationAuditEvent(storage.AutomationAuditEvent{
				EventID:     newID("aud"),
				OperationID: it.OperationID,
				Actor:       "n8n-outbox",
				EventType:   "n8n_outbox_dead_letter",
				Summary:     fmt.Sprintf("outbox item %s (%s) moved to dead_letter after %d retries", it.OutboxID, it.WorkflowName, nextRetry),
				CreatedAt:   dlNow,
			})
			deadLetter++
			continue
		}
		backoff := 5 * time.Second * time.Duration(1<<uint(nextRetry-1))
		if backoff > 5*time.Minute {
			backoff = 5 * time.Minute
		}
		_ = c.store.UpdateOutboxStatus(it.OutboxID, "queued", nextRetry, c.now().UTC().Add(backoff), RedactString(derr.Error()), c.now().UTC())
		deferred++
	}
	return sent, deferred, deadLetter, nil
}

// RequeueDeadLetter restores a dead-lettered outbox item to queued status for controlled recovery.
func (c *Client) RequeueDeadLetter(outboxID, actor string) (bool, error) {
	if c.store == nil {
		return false, errors.New("orchestration store is required")
	}
	now := c.now().UTC()
	ok, err := c.store.RequeueDeadLetterOutbox(strings.TrimSpace(outboxID), now)
	if err != nil {
		return false, err
	}
	if ok {
		_ = c.store.InsertAutomationAuditEvent(storage.AutomationAuditEvent{
			EventID:   newID("aud"),
			Actor:     firstNonEmptyStr(actor, "operator"),
			EventType: "n8n_outbox_requeued",
			Summary:   fmt.Sprintf("requeued dead-letter outbox item %s", outboxID),
			CreatedAt: now,
		})
	}
	return ok, nil
}

// RequeueAllDeadLetters restores up to limit dead-lettered outbox items cleanly.
func (c *Client) RequeueAllDeadLetters(limit int, workflowFilter, actor string) (int, error) {
	if c.store == nil {
		return 0, errors.New("orchestration store is required")
	}
	now := c.now().UTC()
	n, err := c.store.RequeueAllDeadLetters(limit, workflowFilter, now)
	if err != nil {
		return n, err
	}
	if n > 0 {
		_ = c.store.InsertAutomationAuditEvent(storage.AutomationAuditEvent{
			EventID:   newID("aud"),
			Actor:     firstNonEmptyStr(actor, "operator"),
			EventType: "n8n_outbox_requeued",
			Summary:   fmt.Sprintf("requeued %d dead-letter outbox item(s) filter=%q", n, workflowFilter),
			CreatedAt: now,
		})
	}
	return n, nil
}
