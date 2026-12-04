// Package agent implements the authenticated, read-only Milestone 2 benchmark
// agent, scoped credential signing/verification, bounded job execution runner,
// TLS panel client, and isolated CLIVPN node measurement bridge.
package agent

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	HeaderAgentID   = "X-CLIVPN-Agent-ID"
	HeaderTimestamp = "X-CLIVPN-Timestamp"
	HeaderNonce     = "X-CLIVPN-Nonce"
	HeaderSignature = "X-CLIVPN-Signature"
)

// GenerateAgentID returns a stable random identifier prefixed with "ag_".
func GenerateAgentID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "ag_" + hex.EncodeToString(b[:]), nil
}

// GenerateNonce returns a random 128-bit hex nonce for replay protection.
func GenerateNonce() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// GenerateID returns a prefixed random identifier (e.g., "res", "job").
func GenerateID(prefix string) (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	p := strings.TrimSpace(prefix)
	if p == "" {
		return hex.EncodeToString(b[:]), nil
	}
	return p + "_" + hex.EncodeToString(b[:]), nil
}

// GenerateToken generates a high-entropy scoped bearer credential, returning
// the raw token (to be displayed once), its SHA-256 hex digest (for DB storage),
// and a short key ID.
func GenerateToken() (rawToken, tokenHash, keyID string, err error) {
	var tokBytes [32]byte
	if _, err := rand.Read(tokBytes[:]); err != nil {
		return "", "", "", err
	}
	var kid [6]byte
	if _, err := rand.Read(kid[:]); err != nil {
		return "", "", "", err
	}
	rawToken = "clivpn_ba_" + base64.RawURLEncoding.EncodeToString(tokBytes[:])
	tokenHash = HashToken(rawToken)
	keyID = "k_" + hex.EncodeToString(kid[:])
	return rawToken, tokenHash, keyID, nil
}

// HashToken returns the canonical SHA-256 lowercase hex digest of rawToken.
func HashToken(rawToken string) string {
	sum := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(sum[:])
}

func bodyDigestHex(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func signatureInput(method, path, ts, nonce, bodySHA string) string {
	return method + "\n" + path + "\n" + ts + "\n" + nonce + "\n" + bodySHA
}

// ComputeSignature computes HMAC-SHA256 keyed by the SHA-256 tokenHash so the
// server can verify signatures using only the stored token hash in SQLite.
func ComputeSignature(tokenHash, method, path, ts, nonce string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(strings.ToLower(strings.TrimSpace(tokenHash))))
	mac.Write([]byte(signatureInput(method, path, ts, nonce, bodyDigestHex(body))))
	return hex.EncodeToString(mac.Sum(nil))
}

// SignRequest attaches Bearer token auth and HMAC-SHA256 replay-resistant headers
// to req using rawToken.
func SignRequest(req *http.Request, agentID, rawToken, nonce string, now time.Time, body []byte) {
	ts := now.UTC().Format(time.RFC3339Nano)
	tokenHash := HashToken(rawToken)
	sig := ComputeSignature(tokenHash, req.Method, req.URL.Path, ts, nonce, body)
	req.Header.Set("Authorization", "Bearer "+rawToken)
	req.Header.Set(HeaderAgentID, agentID)
	req.Header.Set(HeaderTimestamp, ts)
	req.Header.Set(HeaderNonce, nonce)
	req.Header.Set(HeaderSignature, sig)
}

// TokenLookup returns the stored SHA-256 token hash and whether the agent is
// currently enrolled and unrevoked.
type TokenLookup func(agentID string) (storedTokenHash string, active bool, err error)

// VerifyRequest authenticates a signed panel benchmark API request, enforcing
// Bearer token hash match, active/unrevoked status, clock-skew bounds, and
// HMAC-SHA256 body/path/nonce integrity. Callers must also record (agentID, nonce)
// persistently to prevent replay within maxSkew.
func VerifyRequest(req *http.Request, body []byte, lookup TokenLookup, maxSkew time.Duration, now time.Time) (agentID, nonce string, err error) {
	agentID = strings.TrimSpace(req.Header.Get(HeaderAgentID))
	if agentID == "" {
		return "", "", fmt.Errorf("missing %s header", HeaderAgentID)
	}
	authHdr := req.Header.Get("Authorization")
	if !strings.HasPrefix(authHdr, "Bearer ") {
		return agentID, "", fmt.Errorf("missing bearer token")
	}
	rawToken := strings.TrimPrefix(authHdr, "Bearer ")
	if rawToken == "" {
		return agentID, "", fmt.Errorf("empty bearer token")
	}

	tsRaw := strings.TrimSpace(req.Header.Get(HeaderTimestamp))
	if tsRaw == "" {
		return agentID, "", fmt.Errorf("missing %s header", HeaderTimestamp)
	}
	reqTime, err := time.Parse(time.RFC3339Nano, tsRaw)
	if err != nil {
		return agentID, "", fmt.Errorf("invalid %s header", HeaderTimestamp)
	}
	skew := now.Sub(reqTime)
	if skew < 0 {
		skew = -skew
	}
	if maxSkew <= 0 {
		maxSkew = 2 * time.Minute
	}
	if skew > maxSkew {
		return agentID, "", fmt.Errorf("request clock skew %s exceeds %s", skew, maxSkew)
	}

	nonce = strings.TrimSpace(req.Header.Get(HeaderNonce))
	if len(nonce) < 16 {
		return agentID, "", fmt.Errorf("invalid or missing %s", HeaderNonce)
	}
	sigHex := strings.ToLower(strings.TrimSpace(req.Header.Get(HeaderSignature)))
	if sigHex == "" {
		return agentID, "", fmt.Errorf("missing %s", HeaderSignature)
	}

	if lookup == nil {
		return agentID, "", fmt.Errorf("token lookup unavailable")
	}
	storedHash, active, err := lookup(agentID)
	if err != nil {
		return agentID, "", fmt.Errorf("agent lookup failed: %w", err)
	}
	storedHash = strings.ToLower(strings.TrimSpace(storedHash))
	if !active || len(storedHash) != 64 {
		return agentID, "", fmt.Errorf("agent not enrolled or revoked")
	}

	presentedHash := HashToken(rawToken)
	if subtle.ConstantTimeCompare([]byte(presentedHash), []byte(storedHash)) != 1 {
		return agentID, "", fmt.Errorf("invalid agent credentials")
	}

	expectedSigHex := ComputeSignature(storedHash, req.Method, req.URL.Path, tsRaw, nonce, body)
	expectedBytes, _ := hex.DecodeString(expectedSigHex)
	providedBytes, decErr := hex.DecodeString(sigHex)
	if decErr != nil || !hmac.Equal(providedBytes, expectedBytes) {
		return agentID, "", fmt.Errorf("signature verification failed")
	}
	return agentID, nonce, nil
}

// RateLimiter enforces per-agent sliding 1-minute request rate limits.
type RateLimiter struct {
	mu      sync.Mutex
	maxMin  int
	buckets map[string][]time.Time
}

// NewRateLimiter creates a per-agent sliding-window rate limiter.
func NewRateLimiter(maxPerMin int) *RateLimiter {
	if maxPerMin <= 0 {
		maxPerMin = 60
	}
	return &RateLimiter{
		maxMin:  maxPerMin,
		buckets: make(map[string][]time.Time),
	}
}

// Allow reports whether agentID is within its 1-minute request budget at now.
func (rl *RateLimiter) Allow(agentID string, now time.Time) bool {
	if rl == nil {
		return true
	}
	cutoff := now.Add(-time.Minute)
	rl.mu.Lock()
	defer rl.mu.Unlock()
	hist := rl.buckets[agentID]
	kept := hist[:0]
	for _, ts := range hist {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= rl.maxMin {
		rl.buckets[agentID] = kept
		return false
	}
	kept = append(kept, now)
	rl.buckets[agentID] = kept
	return true
}
