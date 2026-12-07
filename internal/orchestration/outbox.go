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

// EnqueueWorkflow durably queues an idempotent workflow trigger into automation_outbox.
// n8n availability issues never block caller decision paths.
func (c *Client) EnqueueWorkflow(req WorkflowDispatchRequest) (string, error) {
	if c.store == nil {
		return "", errors.New("orchestration store is required")
	}
	if !c.IsWorkflowAllowlisted(req.WorkflowName) {
		return "", fmt.Errorf("%w: %q", ErrWorkflowNotAllowlisted, req.WorkflowName)
	}
	if strings.TrimSpace(req.IdempotencyKey) == "" {
		return "", errors.New("idempotency_key is required")
	}
	if strings.TrimSpace(req.ExecutionID) == "" {
		req.ExecutionID = newID("wfexec")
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
	_, err = c.store.EnqueueOutbox(storage.AutomationOutboxRecord{
		OutboxID:       newID("obx"),
		OperationID:    rec.OperationID,
		ExecutionID:    rec.ExecutionID,
		WorkflowName:   rec.WorkflowName,
		IdempotencyKey: rec.IdempotencyKey,
		PayloadJSON:    redactedPayload,
		Status:         "queued",
		MaxRetries:     maxRetries,
		NextAttemptAt:  now,
		CreatedAt:      now,
		UpdatedAt:      now,
	})
	if err != nil {
		return "", err
	}
	return rec.ExecutionID, nil
}

// ProcessOutboxOnce delivers due outbox items to self-hosted n8n with exponential retry and dead-letter handling.
func (c *Client) ProcessOutboxOnce(ctx context.Context, limit int) (sent int, deferred int, deadLetter int, err error) {
	if c.store == nil || !c.cfg.Enabled {
		return 0, 0, 0, nil
	}
	if c.IsPaused() {
		return 0, 0, 0, nil
	}
	now := c.now().UTC()
	items, err := c.store.ClaimDueOutbox(now, limit)
	if err != nil {
		return 0, 0, 0, err
	}
	for _, it := range items {
		if c.IsPausedForWorkflow(it.WorkflowName) {
			_ = c.store.UpdateOutboxStatus(it.OutboxID, "queued", it.RetryCount, now.Add(10*time.Second), "paused for workflow", now)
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
		if errors.Is(derr, ErrWorkflowNotAllowlisted) || errors.Is(derr, ErrInsecureTransport) || errors.Is(derr, ErrPayloadTooLarge) {
			_ = c.store.UpdateOutboxStatus(it.OutboxID, "dead_letter", it.RetryCount+1, now, RedactString(derr.Error()), c.now().UTC())
			deadLetter++
			continue
		}
		nextRetry := it.RetryCount + 1
		maxR := it.MaxRetries
		if maxR <= 0 {
			maxR = 3
		}
		if nextRetry >= maxR {
			_ = c.store.UpdateOutboxStatus(it.OutboxID, "dead_letter", nextRetry, now, RedactString(derr.Error()), c.now().UTC())
			if execRec, eerr := c.store.GetWorkflowExecution(it.ExecutionID); eerr == nil {
				execRec.Status = "failed"
				execRec.ErrorDetail = RedactString(derr.Error())
				execRec.UpdatedAt = c.now().UTC()
				_ = c.store.UpdateWorkflowExecution(execRec)
			}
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
