package sync

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	EnrollmentTokenPrefix = "clivpn_enr_"
	NodeTokenPrefix       = "clivpn_nd_"
	DefaultMaxSkew        = 120 * time.Second
)

// HashToken returns the canonical SHA-256 hex digest of a node or enrollment token.
func HashToken(tok string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(tok)))
	return hex.EncodeToString(sum[:])
}

// GenerateToken mints a cryptographically random secret prefixed with prefix
// alongside its SHA-256 hash and a non-secret 12-hex key ID.
func GenerateToken(prefix string) (rawToken, tokenHash, keyID string, err error) {
	buf := make([]byte, 32)
	if _, err = rand.Read(buf); err != nil {
		return "", "", "", err
	}
	rawToken = prefix + hex.EncodeToString(buf)
	tokenHash = HashToken(rawToken)
	keyID = "nk_" + tokenHash[:12]
	return rawToken, tokenHash, keyID, nil
}

// SignNodeRequest produces an HMAC-SHA256 signature keyed by tokenHash over
// method, path, unix timestamp string, nonce, and SHA-256 body digest.
func SignNodeRequest(tokenHash, method, path string, ts int64, nonce string, body []byte) string {
	bodySum := sha256.Sum256(body)
	canonical := fmt.Sprintf("%s\n%s\n%d\n%s\n%s",
		strings.ToUpper(strings.TrimSpace(method)),
		path,
		ts,
		nonce,
		hex.EncodeToString(bodySum[:]),
	)
	mac := hmac.New(sha256.New, []byte(strings.ToLower(strings.TrimSpace(tokenHash))))
	_, _ = mac.Write([]byte(canonical))
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyNodeRequest verifies timestamp skew, nonce presence, and constant-time HMAC signature.
func VerifyNodeRequest(tokenHash, method, path, tsHeader, nonce, sigHeader string, body []byte, now time.Time, maxSkew time.Duration) error {
	if strings.TrimSpace(tokenHash) == "" {
		return errors.New("missing token hash")
	}
	if strings.TrimSpace(nonce) == "" || len(nonce) > 128 {
		return errors.New("missing or oversized nonce")
	}
	ts, err := strconv.ParseInt(strings.TrimSpace(tsHeader), 10, 64)
	if err != nil || ts <= 0 {
		return errors.New("invalid request timestamp")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if maxSkew <= 0 {
		maxSkew = DefaultMaxSkew
	}
	reqTime := time.Unix(ts, 0).UTC()
	diff := now.Sub(reqTime)
	if diff < 0 {
		diff = -diff
	}
	if diff > maxSkew {
		return fmt.Errorf("timestamp skew %s exceeds %s", diff.Round(time.Second), maxSkew)
	}
	expected := SignNodeRequest(tokenHash, method, path, ts, nonce, body)
	got := strings.ToLower(strings.TrimSpace(sigHeader))
	if len(got) != len(expected) || subtle.ConstantTimeCompare([]byte(got), []byte(expected)) != 1 {
		return errors.New("hmac signature mismatch")
	}
	return nil
}
