package dnsmanager

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"clivpn/internal/remediate"
	"clivpn/internal/storage"
)

// ProtectDNSSnapshot canonically serializes and AES-256-GCM protects a DNS record snapshot.
func ProtectDNSSnapshot(kr *remediate.KeyRing, opID, recordKey, phase, provider string, rec DNSRecord, now time.Time) (storage.DNSSnapshotRecord, error) {
	if kr == nil {
		return storage.DNSSnapshotRecord{}, remediate.ErrSnapshotKeyUnavailable
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return storage.DNSSnapshotRecord{}, err
	}
	canon, err := remediate.CanonicalJSON(raw)
	if err != nil {
		return storage.DNSSnapshotRecord{}, err
	}
	payloadSHA := remediate.SHA256Hex(canon)
	revHash := RecordRevisionHash(rec)
	env, err := kr.Protect(canon)
	if err != nil {
		return storage.DNSSnapshotRecord{}, err
	}
	return storage.DNSSnapshotRecord{
		SnapshotID:            fmt.Sprintf("dnssnap-%s-%s-%d", opID, phase, now.UnixNano()),
		OperationID:           opID,
		RecordKey:             recordKey,
		Phase:                 phase,
		Provider:              provider,
		Zone:                  rec.Zone,
		RecordName:            rec.Name,
		RecordType:            rec.Type,
		SnapshotSchemaVersion: storage.SnapshotSchemaVersion,
		KeyID:                 kr.KeyID(),
		EnvelopeJSON:          env,
		PayloadSHA256:         payloadSHA,
		RevisionHash:          revHash,
		CreatedAt:             now.UTC(),
	}, nil
}

// UnprotectDNSSnapshot decrypts and integrity-verifies a stored DNS snapshot before rollback.
func UnprotectDNSSnapshot(kr *remediate.KeyRing, snap storage.DNSSnapshotRecord) (DNSRecord, error) {
	if kr == nil {
		return DNSRecord{}, remediate.ErrSnapshotKeyUnavailable
	}
	if snap.SnapshotSchemaVersion != storage.SnapshotSchemaVersion || strings.TrimSpace(snap.EnvelopeJSON) == "" {
		return DNSRecord{}, fmt.Errorf("%w: snapshot %s ineligible for restore", ErrRollbackFailed, snap.SnapshotID)
	}
	plain, err := kr.Unprotect(snap.EnvelopeJSON)
	if err != nil {
		return DNSRecord{}, err
	}
	gotSHA := remediate.SHA256Hex(plain)
	if subtle.ConstantTimeCompare([]byte(gotSHA), []byte(strings.ToLower(snap.PayloadSHA256))) != 1 {
		return DNSRecord{}, fmt.Errorf("%w: snapshot payload sha256 mismatch", remediate.ErrSnapshotTampered)
	}
	var rec DNSRecord
	if err := json.Unmarshal(plain, &rec); err != nil {
		return DNSRecord{}, err
	}
	if subtle.ConstantTimeCompare([]byte(RecordRevisionHash(rec)), []byte(strings.ToLower(snap.RevisionHash))) != 1 {
		return DNSRecord{}, fmt.Errorf("%w: snapshot revision mismatch", remediate.ErrSnapshotTampered)
	}
	return rec, nil
}

// RedactedDiff renders a secret-free diff map for audit logs and Persian Telegram views.
func RedactedDiff(before, after DNSRecord) map[string]any {
	return map[string]any{
		"zone":        before.Zone,
		"record_name": before.Name,
		"record_type": before.Type,
		"from": map[string]any{
			"content": before.Content,
			"ttl":     before.TTL,
			"proxied": before.Proxied,
		},
		"to": map[string]any{
			"content": after.Content,
			"ttl":     after.TTL,
			"proxied": after.Proxied,
		},
	}
}
