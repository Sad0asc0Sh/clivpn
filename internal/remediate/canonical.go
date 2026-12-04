package remediate

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
)

// VolatileFields are inbound fields that change continuously and are therefore
// excluded from the drift-detection revision.
//
// They are excluded only because the verified 3x-ui inbound contract reports
// them as cumulative traffic counters, not configuration. Excluding them keeps
// drift detection focused on administrative configuration changes. They are
// still preserved verbatim in the stored snapshot and in the payload sent to
// the update tool.
var VolatileFields = []string{"up", "down"}

// canonicalize converts arbitrary decoded JSON into a deterministic tree.
//
// Object keys are sorted by encoding/json, whitespace is never emitted, and
// every number is normalized to a single representation so that two logically
// identical payloads always serialize identically.
func canonicalize(v any) (any, error) {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			norm, err := canonicalize(val)
			if err != nil {
				return nil, err
			}
			out[k] = norm
		}
		return out, nil
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			norm, err := canonicalize(val)
			if err != nil {
				return nil, err
			}
			out[i] = norm
		}
		return out, nil
	case json.Number:
		return normalizeNumber(t)
	case float64:
		return normalizeFloat(t)
	case nil, bool, string:
		return v, nil
	default:
		return nil, fmt.Errorf("unsupported JSON value type %T", v)
	}
}

func normalizeNumber(n json.Number) (any, error) {
	if i, err := strconv.ParseInt(n.String(), 10, 64); err == nil {
		return i, nil
	}
	f, err := strconv.ParseFloat(n.String(), 64)
	if err != nil {
		return nil, fmt.Errorf("invalid number %q", n.String())
	}
	return normalizeFloat(f)
}

func normalizeFloat(f float64) (any, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return nil, fmt.Errorf("non-finite number cannot be canonicalized")
	}
	if f == math.Trunc(f) && math.Abs(f) < 1<<53 {
		return int64(f), nil
	}
	return f, nil
}

// CanonicalJSON returns the deterministic serialization of a JSON document.
func CanonicalJSON(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var tree any
	if err := dec.Decode(&tree); err != nil {
		return nil, fmt.Errorf("canonical decode: %w", err)
	}
	// Reject trailing content so a truncated or concatenated payload cannot be
	// silently accepted as a complete document.
	if dec.More() {
		return nil, fmt.Errorf("canonical decode: trailing content after JSON document")
	}
	norm, err := canonicalize(tree)
	if err != nil {
		return nil, err
	}
	out, err := json.Marshal(norm)
	if err != nil {
		return nil, fmt.Errorf("canonical encode: %w", err)
	}
	return out, nil
}

// SHA256Hex returns the lowercase hex SHA-256 of a byte slice.
func SHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// canonicalObject decodes a JSON object into a normalized map.
func canonicalObject(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("decode object: %w", err)
	}
	if dec.More() {
		return nil, fmt.Errorf("decode object: trailing content")
	}
	if m == nil {
		return nil, fmt.Errorf("decode object: JSON null is not an object")
	}
	return m, nil
}

// withoutVolatile returns a shallow copy of an object with the volatile
// top-level fields removed.
func withoutVolatile(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if isVolatile(k) {
			continue
		}
		out[k] = v
	}
	return out
}

func isVolatile(field string) bool {
	for _, v := range VolatileFields {
		if v == field {
			return true
		}
	}
	return false
}

// SnapshotHash returns the integrity hash of a configuration document. It is
// computed over the canonical form, so it never depends on map ordering or on
// the whitespace of the API response.
func SnapshotHash(raw []byte) (string, error) {
	canon, err := CanonicalJSON(raw)
	if err != nil {
		return "", err
	}
	return SHA256Hex(canon), nil
}

// RevisionHash returns the drift-detection revision of a configuration
// document: the SHA-256 of its canonical form with volatile counters removed.
func RevisionHash(raw []byte) (string, error) {
	obj, err := canonicalObject(raw)
	if err != nil {
		return "", err
	}
	canon, err := json.Marshal(withoutVolatile(obj))
	if err != nil {
		return "", fmt.Errorf("revision encode: %w", err)
	}
	return SHA256Hex(canon), nil
}

// stableKeys returns the sorted key set of an object, for deterministic output.
func stableKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
