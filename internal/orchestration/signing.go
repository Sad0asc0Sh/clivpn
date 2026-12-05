package orchestration

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

const (
	HeaderTimestamp      = "X-CLIVPN-Timestamp"
	HeaderNonce          = "X-CLIVPN-Nonce"
	HeaderSignature      = "X-CLIVPN-Signature"
	HeaderIdempotencyKey = "X-CLIVPN-Idempotency-Key"
	HeaderExecutionID    = "X-CLIVPN-Execution-ID"
	HeaderOperationID    = "X-CLIVPN-Operation-ID"
	HeaderWorkflowName   = "X-CLIVPN-Workflow"
)

// CanonicalPayload returns the exact signed preimage binding timestamp, nonce, and body.
func CanonicalPayload(timestamp, nonce string, body []byte) []byte {
	ts := strings.TrimSpace(timestamp)
	nc := strings.TrimSpace(nonce)
	preimage := make([]byte, 0, len(ts)+len(nc)+len(body)+2)
	preimage = append(preimage, ts...)
	preimage = append(preimage, '\n')
	preimage = append(preimage, nc...)
	preimage = append(preimage, '\n')
	preimage = append(preimage, body...)
	return preimage
}

// ComputeSignature generates a prefixed sha256 HMAC signature over timestamp, nonce, and body.
func ComputeSignature(secret, timestamp, nonce string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(CanonicalPayload(timestamp, nonce, body))
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// ParseTimestamp accepts RFC3339/RFC3339Nano or integer Unix seconds.
func ParseTimestamp(raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, errors.New("empty timestamp")
	}
	if unixSec, err := strconv.ParseInt(s, 10, 64); err == nil {
		return time.Unix(unixSec, 0).UTC(), nil
	}
	if ts, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return ts.UTC(), nil
	}
	if ts, err := time.Parse(time.RFC3339, s); err == nil {
		return ts.UTC(), nil
	}
	return time.Time{}, fmt.Errorf("invalid timestamp format %q", s)
}

// VerifySignedPayload validates timestamp freshness, constant-time HMAC signature, and nonce format.
// Replay storage is intentionally performed only after this passes.
func VerifySignedPayload(secret, timestamp, nonce, signature string, body []byte, now time.Time, maxSkew time.Duration) (time.Time, error) {
	if strings.TrimSpace(secret) == "" {
		return time.Time{}, ErrMissingSecret
	}
	if strings.TrimSpace(timestamp) == "" || strings.TrimSpace(nonce) == "" || strings.TrimSpace(signature) == "" {
		return time.Time{}, ErrUnauthorizedCallback
	}
	ts, err := ParseTimestamp(timestamp)
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: %v", ErrTimestampSkew, err)
	}
	if maxSkew <= 0 {
		maxSkew = DefaultClockSkew
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	skew := now.UTC().Sub(ts)
	if math.Abs(skew.Seconds()) > maxSkew.Seconds() {
		return time.Time{}, fmt.Errorf("%w: delta=%.0fs limit=%.0fs", ErrTimestampSkew, skew.Seconds(), maxSkew.Seconds())
	}

	gotHex := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(signature)), "sha256=")
	gotBytes, err := hex.DecodeString(gotHex)
	if err != nil || len(gotBytes) != sha256.Size {
		return time.Time{}, ErrInvalidSignature
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(CanonicalPayload(timestamp, nonce, body))
	expectedBytes := mac.Sum(nil)
	if !hmac.Equal(gotBytes, expectedBytes) {
		return time.Time{}, ErrInvalidSignature
	}
	return ts, nil
}
