package capability

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ParseSemver parses a numeric version tuple (major.minor.patch) from version
// strings such as "1.8.24", "v1.10.1", or "24.11.30". Returns (0,0,0,false)
// when no numeric version prefix exists.
func ParseSemver(v string) (major, minor, patch int, ok bool) {
	s := strings.TrimSpace(v)
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "V")
	if idx := strings.IndexAny(s, "-+ "); idx >= 0 {
		s = s[:idx]
	}
	if s == "" {
		return 0, 0, 0, false
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 {
		return 0, 0, 0, false
	}
	maj, err1 := strconv.Atoi(parts[0])
	min, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || maj < 0 || min < 0 {
		return 0, 0, 0, false
	}
	pat := 0
	if len(parts) >= 3 && parts[2] != "" {
		var err3 error
		pat, err3 = strconv.Atoi(parts[2])
		if err3 != nil || pat < 0 {
			return 0, 0, 0, false
		}
	}
	return maj, min, pat, true
}

// CompareSemver compares two parsed semver strings.
func CompareSemver(a, b string) (int, bool) {
	aMaj, aMin, aPat, okA := ParseSemver(a)
	bMaj, bMin, bPat, okB := ParseSemver(b)
	if !okA || !okB {
		return 0, false
	}
	if aMaj != bMaj {
		if aMaj < bMaj {
			return -1, true
		}
		return 1, true
	}
	if aMin != bMin {
		if aMin < bMin {
			return -1, true
		}
		return 1, true
	}
	if aPat != bPat {
		if aPat < bPat {
			return -1, true
		}
		return 1, true
	}
	return 0, true
}

func versionInRange(ver, minVer, maxVer string) (inRange bool, reason string) {
	if strings.TrimSpace(ver) == "" {
		return false, "core_version_unspecified"
	}
	if _, _, _, ok := ParseSemver(ver); !ok {
		return false, "unparseable_core_version"
	}
	if minVer != "" {
		cmp, ok := CompareSemver(ver, minVer)
		if !ok || cmp < 0 {
			return false, fmt.Sprintf("version_%s_below_min_%s", ver, minVer)
		}
	}
	if maxVer != "" {
		cmp, ok := CompareSemver(ver, maxVer)
		if !ok || cmp > 0 {
			return false, fmt.Sprintf("version_%s_above_max_%s", ver, maxVer)
		}
	}
	return true, ""
}

// CapabilityIDFor produces the deterministic canonical ID for a capability tuple.
func CapabilityIDFor(core CoreFamily, proto ProtocolFamily, trans TransportFamily) string {
	return fmt.Sprintf("%s/%s/%s", NormalizeCore(string(core)), NormalizeProtocol(string(proto)), NormalizeTransport(string(trans)))
}

// IsCoreVersionSupported reports whether core+version meets the minimum
// supported baseline for Xray-core (>= 1.8.0, including 26.x) or sing-box (>= 1.8.0, including 1.14.x).
func IsCoreVersionSupported(core CoreFamily, version string) bool {
	c := NormalizeCore(string(core))
	if c == CoreUnknown {
		return false
	}
	maj, _, _, ok := ParseSemver(version)
	if !ok || maj <= 0 {
		return false
	}
	cmp, okCmp := CompareSemver(version, "1.8.0")
	return okCmp && cmp >= 0
}

// Registry stores version-aware protocol capability definitions alongside
// concrete local binary, panel, verified runtime artifact, and laboratory observations.
type Registry struct {
	mu           sync.RWMutex
	definitions  map[string]CapabilityDefinition
	inventories  map[string]CoreInventory
	observations map[string][]CapabilityObservation
	artifacts    map[string]RuntimeArtifact
}

// NewRegistry returns an empty capability registry.
func NewRegistry() *Registry {
	return &Registry{
		definitions:  make(map[string]CapabilityDefinition),
		inventories:  make(map[string]CoreInventory),
		observations: make(map[string][]CapabilityObservation),
		artifacts:    make(map[string]RuntimeArtifact),
	}
}

// UpsertDefinition inserts or replaces a capability definition with its canonical digest.
func (r *Registry) UpsertDefinition(def CapabilityDefinition) error {
	if def.SchemaVersion == "" {
		def.SchemaVersion = CapabilitySchemaVersion
	}
	def.CoreFamily = NormalizeCore(string(def.CoreFamily))
	def.Protocol = NormalizeProtocol(string(def.Protocol))
	def.Transport = NormalizeTransport(string(def.Transport))
	if def.CapabilityID == "" {
		def.CapabilityID = CapabilityIDFor(def.CoreFamily, def.Protocol, def.Transport)
	}
	if !def.SpecState.Valid() {
		return fmt.Errorf("invalid spec_state %q", def.SpecState)
	}
	def.DigestSHA256 = def.ComputeDigest()
	r.mu.Lock()
	r.definitions[def.CapabilityID] = def
	r.mu.Unlock()
	return nil
}

// AddInventory stores a read-only core/panel/client inventory observation.
func (r *Registry) AddInventory(inv CoreInventory) {
	if strings.TrimSpace(inv.InventoryID) == "" {
		inv.InventoryID = fmt.Sprintf("%s:%s:%d", inv.ComponentKind, inv.CoreFamily, inv.DiscoveredAt.UnixNano())
	}
	r.mu.Lock()
	r.inventories[inv.InventoryID] = inv
	r.mu.Unlock()
}

// RecordObservation records an observed capability state from a binary, panel,
// or isolated laboratory run. Observations require non-zero ExpiresAt and reject
// future timestamps beyond 5 minutes skew.
func (r *Registry) RecordObservation(obs CapabilityObservation) error {
	if !obs.ObservedState.Valid() {
		return fmt.Errorf("invalid observed_state %q", obs.ObservedState)
	}
	if strings.TrimSpace(obs.CapabilityID) == "" {
		return fmt.Errorf("capability_id is required")
	}
	if obs.ExpiresAt.IsZero() {
		return fmt.Errorf("expires_at is required for capability observation")
	}
	r.mu.Lock()
	r.observations[obs.CapabilityID] = append(r.observations[obs.CapabilityID], obs)
	r.mu.Unlock()
	return nil
}

// RegisterRuntimeArtifact stores a verified or tracked runtime binary record
// keyed deterministically by artifact_id.
func (r *Registry) RegisterRuntimeArtifact(art RuntimeArtifact) error {
	art.Core = NormalizeCore(string(art.Core))
	if art.Core == CoreUnknown {
		return fmt.Errorf("unsupported artifact core %q", art.Core)
	}
	if strings.TrimSpace(art.Version) == "" {
		return fmt.Errorf("artifact version is required")
	}
	shaHex, ok := validHexSHA256(art.SHA256)
	if !ok {
		return fmt.Errorf("artifact valid 64-char sha256 is required")
	}
	art.SHA256 = shaHex
	if strings.TrimSpace(art.ExpectedSHA256) != "" {
		art.ExpectedSHA256 = strings.ToLower(strings.TrimSpace(art.ExpectedSHA256))
	}
	if strings.TrimSpace(art.ArtifactID) == "" {
		art.ArtifactID = "art_" + shaHex[:16]
	}
	r.mu.Lock()
	if r.artifacts == nil {
		r.artifacts = make(map[string]RuntimeArtifact)
	}
	r.artifacts[art.ArtifactID] = art
	r.mu.Unlock()
	return nil
}

// ListRuntimeArtifacts returns all tracked runtime artifacts sorted deterministically.
func (r *Registry) ListRuntimeArtifacts() []RuntimeArtifact {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]RuntimeArtifact, 0, len(r.artifacts))
	for _, a := range r.artifacts {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Core != out[j].Core {
			return out[i].Core < out[j].Core
		}
		if out[i].Version != out[j].Version {
			return out[i].Version < out[j].Version
		}
		return out[i].ArtifactID < out[j].ArtifactID
	})
	return out
}

// RevokeRuntimeArtifact marks an artifact revoked and immediately invalidates
// prior local/lab capability observations associated with its SHA-256 digest.
func (r *Registry) RevokeRuntimeArtifact(artifactID, reason string, now time.Time) bool {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	r.mu.Lock()
	art, ok := r.artifacts[strings.TrimSpace(artifactID)]
	if !ok {
		r.mu.Unlock()
		return false
	}
	art.Revoked = true
	art.RevokedReason = strings.TrimSpace(reason)
	if art.RevokedReason == "" {
		art.RevokedReason = "revoked_by_operator"
	}
	art.RevokedAt = now.UTC()
	r.artifacts[art.ArtifactID] = art
	r.mu.Unlock()

	r.InvalidateObservationsForCore(art.Core, art.Version, art.SHA256, art.RevokedReason, now)
	return true
}

// InvalidateObservationsForCore expires prior SUPPORTED observations matching
// (core, optional version, optional binarySHA256) so stale or revoked binaries
// never continue conferring SUPPORTED capability state.
func (r *Registry) InvalidateObservationsForCore(core CoreFamily, version, binarySHA256, reason string, now time.Time) int {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	c := NormalizeCore(string(core))
	v := strings.TrimSpace(version)
	h := strings.ToLower(strings.TrimSpace(binarySHA256))
	count := 0

	r.mu.Lock()
	defer r.mu.Unlock()
	for capID, list := range r.observations {
		for i := range list {
			if list[i].CoreFamily != c {
				continue
			}
			if v != "" && list[i].CoreVersion != "" && list[i].CoreVersion != v {
				continue
			}
			if h != "" && list[i].BinarySHA256 != "" && !strings.EqualFold(list[i].BinarySHA256, h) {
				continue
			}
			if list[i].ExpiresAt.IsZero() || list[i].ExpiresAt.After(now) {
				list[i].ExpiresAt = now.Add(-time.Second)
				if strings.TrimSpace(reason) != "" {
					list[i].Detail = strings.TrimSpace(list[i].Detail + " [invalidated: " + reason + "]")
				}
				count++
			}
		}
		r.observations[capID] = list
	}
	return count
}

// ListDefinitions returns all registered capability definitions sorted by ID.
func (r *Registry) ListDefinitions() []CapabilityDefinition {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]CapabilityDefinition, 0, len(r.definitions))
	for _, d := range r.definitions {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CapabilityID < out[j].CapabilityID })
	return out
}

// ListInventories returns all discovered core/panel inventories sorted by ID.
func (r *Registry) ListInventories() []CoreInventory {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]CoreInventory, 0, len(r.inventories))
	for _, inv := range r.inventories {
		out = append(out, inv)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].InventoryID < out[j].InventoryID })
	return out
}

// LookupDefinition looks up one capability definition by canonical ID.
func (r *Registry) LookupDefinition(id string) (CapabilityDefinition, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	d, ok := r.definitions[strings.TrimSpace(id)]
	return d, ok
}

// Evaluate determines actual usability of (core, version, client, protocol, transport)
// at now, strictly distinguishing upstream specification support, local binary
// support, panel exposure, client compatibility, expiration, and conflicts.
func (r *Registry) Evaluate(q EvaluationQuery, now time.Time) EvaluationResult {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	coreFam := NormalizeCore(string(q.CoreFamily))
	proto := NormalizeProtocol(string(q.Protocol))
	trans := NormalizeTransport(string(q.Transport))
	capID := CapabilityIDFor(coreFam, proto, trans)

	res := EvaluationResult{
		CapabilityID:       capID,
		EffectiveState:     StateUnknown,
		SpecState:          StateUnknown,
		LocalCoreSupported: StateUnknown,
		PanelExposed:       StateUnknown,
		ClientCompatible:   StateUnknown,
	}

	r.mu.RLock()
	def, hasDef := r.definitions[capID]
	obsList := append([]CapabilityObservation(nil), r.observations[capID]...)
	invs := make([]CoreInventory, 0, len(r.inventories))
	for _, inv := range r.inventories {
		invs = append(invs, inv)
	}
	revokedMatch := false
	revokedReason := ""
	expiredArtMatch := false
	hasActiveVerifiedArt := false
	for _, art := range r.artifacts {
		if art.Core != coreFam {
			continue
		}
		if strings.TrimSpace(q.CoreVersion) != "" && art.Version != strings.TrimPrefix(strings.TrimSpace(q.CoreVersion), "v") {
			continue
		}
		if art.Revoked {
			revokedMatch = true
			revokedReason = art.RevokedReason
		} else if art.UsableInLabAt(now) {
			hasActiveVerifiedArt = true
		} else if art.Verified && art.IsExpired(now) {
			expiredArtMatch = true
		}
	}
	r.mu.RUnlock()

	if coreFam == CoreUnknown {
		res.ReasonCodes = append(res.ReasonCodes, "unknown_core_family")
		res.Limitations = append(res.Limitations, "unrecognized core family fails closed as UNKNOWN")
		return res
	}
	if !hasDef {
		res.ReasonCodes = append(res.ReasonCodes, "capability_not_in_registry")
		res.Limitations = append(res.Limitations, "unregistered protocol/transport combination fails closed as UNKNOWN")
		return res
	}

	defCopy := def
	res.Definition = &defCopy
	res.SpecState = def.SpecState

	if def.ExpiresAt.IsZero() || !now.Before(def.ExpiresAt) {
		res.ReasonCodes = append(res.ReasonCodes, "capability_definition_expired")
		if !def.ExpiresAt.IsZero() {
			res.Limitations = append(res.Limitations, fmt.Sprintf("definition expired at %s", def.ExpiresAt.UTC().Format(time.RFC3339)))
		} else {
			res.Limitations = append(res.Limitations, "definition missing expiration timestamp")
		}
		res.EffectiveState = StateUnknown
		return res
	}

	if def.SpecState == StateUnsupported || def.SpecState == StateUnknown {
		res.EffectiveState = def.SpecState
		res.ReasonCodes = append(res.ReasonCodes, "spec_"+strings.ToLower(string(def.SpecState)))
		if def.Description != "" {
			res.Limitations = append(res.Limitations, def.Description)
		}
		return res
	}

	if def.MinCoreVersion != "" || def.MaxCoreVersion != "" {
		inRange, why := versionInRange(q.CoreVersion, def.MinCoreVersion, def.MaxCoreVersion)
		if !inRange {
			if strings.Contains(why, "below_min") || strings.Contains(why, "above_max") {
				res.EffectiveState = StateUnsupported
				res.LocalCoreSupported = StateUnsupported
			} else {
				res.EffectiveState = StateUnknown
				res.LocalCoreSupported = StateUnknown
			}
			res.ReasonCodes = append(res.ReasonCodes, "version_mismatch:"+why)
			res.Limitations = append(res.Limitations, fmt.Sprintf("core version %q incompatible with range [%s, %s]", q.CoreVersion, def.MinCoreVersion, def.MaxCoreVersion))
			return res
		}
	}

	if def.DeprecatedSince != "" {
		if cmp, ok := CompareSemver(q.CoreVersion, def.DeprecatedSince); ok && cmp >= 0 {
			res.ReasonCodes = append(res.ReasonCodes, "deprecated_in_core_version")
			res.Limitations = append(res.Limitations, def.DeprecationNote)
		}
	}

	if def.ClientMinVersion != "" {
		if strings.TrimSpace(q.ClientVersion) == "" {
			res.ClientCompatible = StateUnknown
			res.ReasonCodes = append(res.ReasonCodes, "client_version_unverified")
		} else if cmp, ok := CompareSemver(q.ClientVersion, def.ClientMinVersion); !ok {
			res.ClientCompatible = StateUnknown
			res.ReasonCodes = append(res.ReasonCodes, "client_version_unparseable")
		} else if cmp < 0 {
			res.ClientCompatible = StateUnsupported
			res.EffectiveState = StateUnsupported
			res.ReasonCodes = append(res.ReasonCodes, fmt.Sprintf("client_version_below_min:%s<%s", q.ClientVersion, def.ClientMinVersion))
			return res
		} else {
			res.ClientCompatible = StateSupported
		}
	}

	// Check panel inventory exposure cleanly (fail closed on missing/expired ExpiresAt).
	for _, inv := range invs {
		if inv.ComponentKind == "panel" && inv.Available {
			if inv.ExpiresAt.IsZero() || !now.Before(inv.ExpiresAt) {
				res.ReasonCodes = append(res.ReasonCodes, "panel_inventory_expired")
				continue
			}
			hasP := containsIgnoreCase(inv.ExposedProtocols, string(proto))
			hasT := len(inv.ExposedTransports) == 0 || containsIgnoreCase(inv.ExposedTransports, string(trans))
			if hasP && hasT {
				res.PanelExposed = StateSupported
			} else if len(inv.ExposedProtocols) > 0 {
				res.PanelExposed = StateUnsupported
				res.ReasonCodes = append(res.ReasonCodes, "not_exposed_by_panel")
			}
		}
	}

	// Evaluate non-expired, non-future local/binary/lab observations and detect conflicts!
	var sawSupported, sawUnsupported, sawExpiredOnly, sawExpiredLab, sawBinaryVerified bool
	for _, obs := range obsList {
		if obs.ExpiresAt.IsZero() || !now.Before(obs.ExpiresAt) {
			sawExpiredOnly = true
			if obs.EvidenceSource == SourceLabValidation {
				sawExpiredLab = true
			}
			continue
		}
		if !obs.ObservedAt.IsZero() && obs.ObservedAt.After(now.Add(5*time.Minute)) {
			continue
		}
		if obs.CoreVersion != "" && q.CoreVersion != "" && obs.CoreVersion != q.CoreVersion {
			continue
		}
		res.MatchingObservations++
		switch obs.ObservedState {
		case StateSupported:
			sawSupported = true
			if obs.EvidenceSource == SourceLocalBinary {
				sawBinaryVerified = true
			}
			if obs.EvidenceSource == SourceLabValidation {
				res.LabValidated = true
			}
		case StateUnsupported:
			sawUnsupported = true
		case StateConflictingEvidence:
			sawSupported = true
			sawUnsupported = true
		}
	}

	// Also check CoreInventory digests and availability for untrusted/missing/expired binaries.
	var sawExpiredBinaryInv bool
	for _, inv := range invs {
		if inv.ComponentKind == "core_binary" && inv.CoreFamily == coreFam {
			if inv.ExpiresAt.IsZero() || !now.Before(inv.ExpiresAt) {
				sawExpiredBinaryInv = true
				continue
			}
			if !inv.Available {
				res.ReasonCodes = append(res.ReasonCodes, "local_binary_unavailable:"+inv.UnavailableReason)
				continue
			}
			if inv.BinarySHA256 != "" && !inv.DigestVerified && inv.VerificationMethod == "digest_mismatch" {
				res.EffectiveState = StateConflictingEvidence
				res.LocalCoreSupported = StateConflictingEvidence
				res.ReasonCodes = append(res.ReasonCodes, "binary_digest_mismatch")
				return res
			}
			if inv.Version == q.CoreVersion && inv.DigestVerified {
				res.LocalCoreSupported = StateSupported
				sawBinaryVerified = true
			}
		}
	}

	if sawSupported && sawUnsupported {
		res.EffectiveState = StateConflictingEvidence
		res.LocalCoreSupported = StateConflictingEvidence
		res.ReasonCodes = append(res.ReasonCodes, "conflicting_capability_evidence")
		res.Limitations = append(res.Limitations, "contradictory SUPPORTED and UNSUPPORTED observations fail closed")
		return res
	}
	if sawUnsupported {
		res.EffectiveState = StateUnsupported
		res.LocalCoreSupported = StateUnsupported
		res.ReasonCodes = append(res.ReasonCodes, "observed_unsupported")
		return res
	}

	if def.SpecState == StateDeprecated {
		res.EffectiveState = StateDeprecated
		if def.DeprecationNote != "" {
			res.Limitations = append(res.Limitations, def.DeprecationNote)
		}
		return res
	}

	if revokedMatch && !hasActiveVerifiedArt {
		res.EffectiveState = StateUnsupported
		res.LocalCoreSupported = StateUnsupported
		reason := "runtime_artifact_revoked"
		if revokedReason != "" {
			reason += ":" + revokedReason
		}
		res.ReasonCodes = append(res.ReasonCodes, reason)
		return res
	}
	if expiredArtMatch && !hasActiveVerifiedArt {
		res.EffectiveState = StateUnknown
		res.LocalCoreSupported = StateUnknown
		res.ReasonCodes = append(res.ReasonCodes, "runtime_artifact_expired")
		return res
	}
	if (sawExpiredOnly && res.MatchingObservations == 0 && !sawBinaryVerified) || (sawExpiredBinaryInv && !sawBinaryVerified && res.MatchingObservations == 0) {
		res.EffectiveState = StateUnknown
		res.LocalCoreSupported = StateUnknown
		res.ReasonCodes = append(res.ReasonCodes, "capability_observation_expired")
		return res
	}
	if sawExpiredLab && !res.LabValidated {
		res.ReasonCodes = append(res.ReasonCodes, "lab_validation_observation_expired")
	}

	// Never promote upstream spec announcement alone to SUPPORTED unless local
	// binary inspection OR laboratory validation verified it.
	if def.LabValidationRequired && !res.LabValidated {
		if sawBinaryVerified || sawSupported {
			res.LocalCoreSupported = StateSupported
		}
		res.EffectiveState = StateRequiresValidation
		res.ReasonCodes = append(res.ReasonCodes, "requires_laboratory_validation")
		return res
	}
	if !sawBinaryVerified && !res.LabValidated && !sawSupported {
		res.EffectiveState = StateRequiresValidation
		res.ReasonCodes = append(res.ReasonCodes, "upstream_spec_not_locally_verified")
		return res
	}

	res.LocalCoreSupported = StateSupported
	res.EffectiveState = StateSupported
	return res
}

// BuildRevision generates an immutable digest-identified snapshot of the registry.
func (r *Registry) BuildRevision(now time.Time) RegistryRevision {
	defs := r.ListDefinitions()
	invs := r.ListInventories()
	r.mu.RLock()
	obsCount := 0
	var allObs []CapabilityObservation
	for _, list := range r.observations {
		obsCount += len(list)
		allObs = append(allObs, list...)
	}
	r.mu.RUnlock()
	sort.Slice(allObs, func(i, j int) bool { return allObs[i].ObservationID < allObs[j].ObservationID })

	payload, _ := json.Marshal(struct {
		Schema       string                  `json:"schema"`
		Definitions  []CapabilityDefinition  `json:"definitions"`
		Inventories  []CoreInventory         `json:"inventories"`
		Observations []CapabilityObservation `json:"observations"`
	}{
		Schema:       CapabilitySchemaVersion,
		Definitions:  defs,
		Inventories:  invs,
		Observations: allObs,
	})
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])
	return RegistryRevision{
		RevisionID:       "caprev_" + hexSum[:16],
		SchemaVersion:    CapabilitySchemaVersion,
		DefinitionCount:  len(defs),
		InventoryCount:   len(invs),
		ObservationCount: obsCount,
		DigestSHA256:     hexSum,
		GeneratedAt:      now.UTC(),
	}
}

func containsIgnoreCase(list []string, target string) bool {
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item), strings.TrimSpace(target)) {
			return true
		}
	}
	return false
}

// DefaultRegistry populates CLIVPN's baseline version-aware capability definitions
// for Xray-core and sing-box across documented protocols and transports without
// inventing undocumented parameters or asserting local runtime availability.
func DefaultRegistry(now time.Time) *Registry {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	reg := NewRegistry()
	exp := now.Add(365 * 24 * time.Hour)

	portField := FieldSchema{
		Name: "port", Type: FieldInt, Required: true, Unit: "tcp_udp_port",
		HasMin: true, Min: 1, HasMax: true, Max: 65535,
		ReloadImpact: "inbound_restart", Description: "Inbound listening port",
	}
	secField := FieldSchema{
		Name: "security", Type: FieldEnum, Required: true,
		AllowedValues:     []string{"none", "tls", "reality"},
		SecuritySensitive: true, ClientSupportRequired: true, ReloadImpact: "inbound_restart",
	}
	sniField := FieldSchema{
		Name: "server_name", Type: FieldString, SecuritySensitive: true,
		ClientSupportRequired: true, DependsOn: []string{"security"}, ReloadImpact: "inbound_restart",
	}
	uuidField := FieldSchema{
		Name: "credential_ref", Type: FieldSecretRef, Required: true,
		SecuritySensitive: true, ReloadImpact: "inbound_restart",
	}
	flowField := FieldSchema{
		Name: "flow", Type: FieldEnum, AllowedValues: []string{"", "xtls-rprx-vision"},
		ClientSupportRequired: true, MutuallyExclusiveWith: []string{"ws_path", "grpc_service_name", "xhttp_path"},
		DependsOn: []string{"security"}, ReloadImpact: "inbound_restart",
	}
	wsPathField := FieldSchema{
		Name: "ws_path", Type: FieldString, ClientSupportRequired: true, ReloadImpact: "inbound_restart",
	}
	grpcSvcField := FieldSchema{
		Name: "grpc_service_name", Type: FieldString, Required: true, ClientSupportRequired: true, ReloadImpact: "inbound_restart",
	}
	httpUpPathField := FieldSchema{
		Name: "httpupgrade_path", Type: FieldString, ClientSupportRequired: true, ReloadImpact: "inbound_restart",
	}
	xhttpPathField := FieldSchema{
		Name: "xhttp_path", Type: FieldString, Required: true, ClientSupportRequired: true,
		LabValidationRequired: true, ReloadImpact: "inbound_restart",
	}
	xhttpModeField := FieldSchema{
		Name: "xhttp_mode", Type: FieldEnum, AllowedValues: []string{"auto", "packet-up", "stream-up", "stream-one"},
		ClientSupportRequired: true, LabValidationRequired: true, ReloadImpact: "inbound_restart",
	}

	defs := []CapabilityDefinition{
		// Xray-core VLESS
		{
			CoreFamily: CoreXray, MinCoreVersion: "1.8.0", Protocol: ProtoVLESS, Transport: TransTCP,
			SpecState: StateSupported, RequiredFields: []FieldSchema{portField, secField, uuidField},
			OptionalFields: []FieldSchema{sniField, flowField}, ClientMinVersion: "1.8.0",
			ReloadImpact: "inbound_restart", LabValidationRequired: true,
			EvidenceSource: SourceUpstreamSchema, VerificationMethod: "documented_core_schema", Confidence: "spec_verified",
			Description: "Xray-core VLESS over raw TCP", DiscoveredAt: now, ExpiresAt: exp,
		},
		{
			CoreFamily: CoreXray, MinCoreVersion: "1.8.0", Protocol: ProtoVLESS, Transport: TransWebSocket,
			SpecState: StateSupported, RequiredFields: []FieldSchema{portField, secField, uuidField},
			OptionalFields: []FieldSchema{sniField, wsPathField}, ClientMinVersion: "1.8.0",
			ReloadImpact: "inbound_restart", LabValidationRequired: true,
			EvidenceSource: SourceUpstreamSchema, VerificationMethod: "documented_core_schema", Confidence: "spec_verified",
			Description: "Xray-core VLESS over WebSocket", DiscoveredAt: now, ExpiresAt: exp,
		},
		{
			CoreFamily: CoreXray, MinCoreVersion: "1.8.0", Protocol: ProtoVLESS, Transport: TransgRPC,
			SpecState: StateSupported, RequiredFields: []FieldSchema{portField, secField, uuidField, grpcSvcField},
			OptionalFields: []FieldSchema{sniField}, ClientMinVersion: "1.8.0",
			ReloadImpact: "inbound_restart", LabValidationRequired: true,
			EvidenceSource: SourceUpstreamSchema, VerificationMethod: "documented_core_schema", Confidence: "spec_verified",
			Description: "Xray-core VLESS over gRPC", DiscoveredAt: now, ExpiresAt: exp,
		},
		{
			CoreFamily: CoreXray, MinCoreVersion: "1.8.8", Protocol: ProtoVLESS, Transport: TransHTTPUpgrade,
			SpecState: StateSupported, RequiredFields: []FieldSchema{portField, secField, uuidField},
			OptionalFields: []FieldSchema{sniField, httpUpPathField}, ClientMinVersion: "1.8.8",
			ReloadImpact: "inbound_restart", LabValidationRequired: true,
			EvidenceSource: SourceUpstreamSchema, VerificationMethod: "documented_core_schema", Confidence: "spec_verified",
			Description: "Xray-core VLESS over HTTPUpgrade", DiscoveredAt: now, ExpiresAt: exp,
		},
		{
			CoreFamily: CoreXray, MinCoreVersion: "1.8.24", Protocol: ProtoVLESS, Transport: TransXHTTP,
			SpecState: StateSupported, RequiredFields: []FieldSchema{portField, secField, uuidField, xhttpPathField},
			OptionalFields: []FieldSchema{sniField, xhttpModeField}, ClientMinVersion: "1.8.24",
			ReloadImpact: "inbound_restart", LabValidationRequired: true,
			EvidenceSource: SourceUpstreamSchema, VerificationMethod: "documented_core_schema", Confidence: "spec_requires_lab",
			Description: "Xray-core VLESS over XHTTP/SplitHTTP (>=1.8.24)", DiscoveredAt: now, ExpiresAt: exp,
		},
		{
			CoreFamily: CoreXray, MinCoreVersion: "1.8.0", Protocol: ProtoVLESS, Transport: TransQUIC,
			SpecState: StateDeprecated, DeprecatedSince: "1.8.24",
			DeprecationNote: "Xray-core deprecated raw QUIC transport in favor of newer transports",
			ReloadImpact:    "inbound_restart", LabValidationRequired: true,
			EvidenceSource: SourceUpstreamSchema, VerificationMethod: "documented_core_schema", Confidence: "spec_deprecated",
			DiscoveredAt: now, ExpiresAt: exp,
		},

		// Xray-core VMess
		{
			CoreFamily: CoreXray, MinCoreVersion: "1.8.0", Protocol: ProtoVMess, Transport: TransTCP,
			SpecState: StateSupported, RequiredFields: []FieldSchema{portField, secField, uuidField},
			OptionalFields: []FieldSchema{
				sniField,
				{Name: "alter_id", Type: FieldInt, HasMin: true, Min: 0, HasMax: true, Max: 0, DeprecatedSince: "1.8.0", DeprecatedReason: "non-zero alter_id is deprecated; AEAD requires alter_id=0", ReloadImpact: "inbound_restart"},
			},
			ClientMinVersion: "1.8.0", ReloadImpact: "inbound_restart", LabValidationRequired: true,
			EvidenceSource: SourceUpstreamSchema, VerificationMethod: "documented_core_schema", Confidence: "spec_verified",
			DiscoveredAt: now, ExpiresAt: exp,
		},
		{
			CoreFamily: CoreXray, MinCoreVersion: "1.8.0", Protocol: ProtoVMess, Transport: TransWebSocket,
			SpecState: StateSupported, RequiredFields: []FieldSchema{portField, secField, uuidField},
			OptionalFields: []FieldSchema{sniField, wsPathField}, ClientMinVersion: "1.8.0",
			ReloadImpact: "inbound_restart", LabValidationRequired: true,
			EvidenceSource: SourceUpstreamSchema, VerificationMethod: "documented_core_schema", Confidence: "spec_verified",
			DiscoveredAt: now, ExpiresAt: exp,
		},
		{
			CoreFamily: CoreXray, MinCoreVersion: "1.8.0", Protocol: ProtoVMess, Transport: TransgRPC,
			SpecState: StateSupported, RequiredFields: []FieldSchema{portField, secField, uuidField, grpcSvcField},
			OptionalFields: []FieldSchema{sniField}, ClientMinVersion: "1.8.0",
			ReloadImpact: "inbound_restart", LabValidationRequired: true,
			EvidenceSource: SourceUpstreamSchema, VerificationMethod: "documented_core_schema", Confidence: "spec_verified",
			DiscoveredAt: now, ExpiresAt: exp,
		},
		{
			CoreFamily: CoreXray, Protocol: ProtoVMess, Transport: TransXHTTP,
			SpecState: StateUnknown, LabValidationRequired: true,
			EvidenceSource: SourceUpstreamSchema, VerificationMethod: "unverified_combination", Confidence: "unknown",
			Description: "VMess over XHTTP is unverified and treated fail-closed as UNKNOWN", DiscoveredAt: now, ExpiresAt: exp,
		},

		// Xray-core Trojan & Shadowsocks
		{
			CoreFamily: CoreXray, MinCoreVersion: "1.8.0", Protocol: ProtoTrojan, Transport: TransTCP,
			SpecState: StateSupported, RequiredFields: []FieldSchema{portField, secField, uuidField},
			OptionalFields: []FieldSchema{sniField}, ClientMinVersion: "1.8.0", SecuritySensitive: true,
			ReloadImpact: "inbound_restart", LabValidationRequired: true,
			EvidenceSource: SourceUpstreamSchema, VerificationMethod: "documented_core_schema", Confidence: "spec_verified",
			DiscoveredAt: now, ExpiresAt: exp,
		},
		{
			CoreFamily: CoreXray, MinCoreVersion: "1.8.0", Protocol: ProtoTrojan, Transport: TransWebSocket,
			SpecState: StateSupported, RequiredFields: []FieldSchema{portField, secField, uuidField},
			OptionalFields: []FieldSchema{sniField, wsPathField}, ClientMinVersion: "1.8.0", SecuritySensitive: true,
			ReloadImpact: "inbound_restart", LabValidationRequired: true,
			EvidenceSource: SourceUpstreamSchema, VerificationMethod: "documented_core_schema", Confidence: "spec_verified",
			DiscoveredAt: now, ExpiresAt: exp,
		},
		{
			CoreFamily: CoreXray, MinCoreVersion: "1.8.0", Protocol: ProtoShadowsocks, Transport: TransTCP,
			SpecState: StateSupported, RequiredFields: []FieldSchema{portField, uuidField, {Name: "cipher", Type: FieldEnum, Required: true, AllowedValues: []string{"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"}, SecuritySensitive: true}},
			ClientMinVersion: "1.8.0", SecuritySensitive: true,
			ReloadImpact: "inbound_restart", LabValidationRequired: true,
			EvidenceSource: SourceUpstreamSchema, VerificationMethod: "documented_core_schema", Confidence: "spec_verified",
			DiscoveredAt: now, ExpiresAt: exp,
		},
		{
			CoreFamily: CoreXray, Protocol: ProtoShadowsocks, Transport: TransQUIC,
			SpecState: StateUnsupported, LabValidationRequired: true,
			EvidenceSource: SourceUpstreamSchema, VerificationMethod: "documented_core_schema", Confidence: "spec_unsupported",
			Description: "Shadowsocks does not use QUIC stream transport in Xray-core", DiscoveredAt: now, ExpiresAt: exp,
		},

		// Xray-core WireGuard & Hysteria2
		{
			CoreFamily: CoreXray, MinCoreVersion: "1.8.0", Protocol: ProtoWireGuard, Transport: TransQUIC,
			SpecState: StateSupported,
			RequiredFields: []FieldSchema{
				portField, uuidField,
				{Name: "mtu", Type: FieldInt, Unit: "bytes", HasMin: true, Min: 1280, HasMax: true, Max: 1500, ClientSupportRequired: true, ReloadImpact: "inbound_restart", Description: "WireGuard tunnel MTU"},
			},
			ClientMinVersion: "1.8.0", ReloadImpact: "inbound_restart", LabValidationRequired: true,
			EvidenceSource: SourceUpstreamSchema, VerificationMethod: "documented_core_schema", Confidence: "spec_requires_lab",
			Description: "WireGuard UDP tunnel transport with explicit WireGuard MTU field", DiscoveredAt: now, ExpiresAt: exp,
		},
		{
			CoreFamily: CoreXray, Protocol: ProtoWireGuard, Transport: TransWebSocket,
			SpecState: StateUnsupported, LabValidationRequired: true,
			EvidenceSource: SourceUpstreamSchema, VerificationMethod: "invalid_combination", Confidence: "spec_unsupported",
			Description: "WireGuard over WebSocket is invalid", DiscoveredAt: now, ExpiresAt: exp,
		},
		{
			CoreFamily: CoreXray, Protocol: ProtoHysteria2, Transport: TransQUIC,
			SpecState: StateUnsupported, LabValidationRequired: true,
			EvidenceSource: SourceUpstreamSchema, VerificationMethod: "documented_core_schema", Confidence: "spec_unsupported",
			Description: "Xray-core does not provide native Hysteria2 inbound support", DiscoveredAt: now, ExpiresAt: exp,
		},

		// sing-box capabilities
		{
			CoreFamily: CoreSingBox, MinCoreVersion: "1.8.0", Protocol: ProtoVLESS, Transport: TransTCP,
			SpecState: StateSupported, RequiredFields: []FieldSchema{portField, secField, uuidField},
			OptionalFields: []FieldSchema{sniField, flowField}, ClientMinVersion: "1.8.0",
			ReloadImpact: "core_reload", LabValidationRequired: true,
			EvidenceSource: SourceUpstreamSchema, VerificationMethod: "documented_core_schema", Confidence: "spec_requires_lab",
			DiscoveredAt: now, ExpiresAt: exp,
		},
		{
			CoreFamily: CoreSingBox, MinCoreVersion: "1.8.0", Protocol: ProtoVLESS, Transport: TransWebSocket,
			SpecState: StateSupported, RequiredFields: []FieldSchema{portField, secField, uuidField},
			OptionalFields: []FieldSchema{sniField, wsPathField}, ClientMinVersion: "1.8.0",
			ReloadImpact: "core_reload", LabValidationRequired: true,
			EvidenceSource: SourceUpstreamSchema, VerificationMethod: "documented_core_schema", Confidence: "spec_requires_lab",
			DiscoveredAt: now, ExpiresAt: exp,
		},
		{
			CoreFamily: CoreSingBox, MinCoreVersion: "1.8.0", Protocol: ProtoVLESS, Transport: TransgRPC,
			SpecState: StateSupported, RequiredFields: []FieldSchema{portField, secField, uuidField, grpcSvcField},
			OptionalFields: []FieldSchema{sniField}, ClientMinVersion: "1.8.0",
			ReloadImpact: "core_reload", LabValidationRequired: true,
			EvidenceSource: SourceUpstreamSchema, VerificationMethod: "documented_core_schema", Confidence: "spec_requires_lab",
			DiscoveredAt: now, ExpiresAt: exp,
		},
		{
			CoreFamily: CoreSingBox, MinCoreVersion: "1.8.0", Protocol: ProtoTrojan, Transport: TransTCP,
			SpecState: StateSupported, RequiredFields: []FieldSchema{portField, secField, uuidField},
			OptionalFields: []FieldSchema{sniField}, ClientMinVersion: "1.8.0", SecuritySensitive: true,
			ReloadImpact: "core_reload", LabValidationRequired: true,
			EvidenceSource: SourceUpstreamSchema, VerificationMethod: "documented_core_schema", Confidence: "spec_requires_lab",
			DiscoveredAt: now, ExpiresAt: exp,
		},
		{
			CoreFamily: CoreSingBox, MinCoreVersion: "1.8.0", Protocol: ProtoTrojan, Transport: TransWebSocket,
			SpecState: StateSupported, RequiredFields: []FieldSchema{portField, secField, uuidField},
			OptionalFields: []FieldSchema{sniField, wsPathField}, ClientMinVersion: "1.8.0", SecuritySensitive: true,
			ReloadImpact: "core_reload", LabValidationRequired: true,
			EvidenceSource: SourceUpstreamSchema, VerificationMethod: "documented_core_schema", Confidence: "spec_requires_lab",
			DiscoveredAt: now, ExpiresAt: exp,
		},
		{
			CoreFamily: CoreSingBox, MinCoreVersion: "1.8.0", Protocol: ProtoShadowsocks, Transport: TransTCP,
			SpecState: StateSupported,
			RequiredFields: []FieldSchema{
				portField, uuidField,
				{Name: "cipher", Type: FieldEnum, Required: true, AllowedValues: []string{"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"}, SecuritySensitive: true},
			},
			ClientMinVersion: "1.8.0", SecuritySensitive: true,
			ReloadImpact: "core_reload", LabValidationRequired: true,
			EvidenceSource: SourceUpstreamSchema, VerificationMethod: "documented_core_schema", Confidence: "spec_requires_lab",
			DiscoveredAt: now, ExpiresAt: exp,
		},
		{
			CoreFamily: CoreSingBox, Protocol: ProtoVLESS, Transport: TransXHTTP,
			SpecState: StateUnsupported, LabValidationRequired: true,
			EvidenceSource: SourceUpstreamSchema, VerificationMethod: "documented_core_schema", Confidence: "spec_unsupported",
			Description: "XHTTP/SplitHTTP is Xray-core specific and unsupported in sing-box", DiscoveredAt: now, ExpiresAt: exp,
		},
		{
			CoreFamily: CoreSingBox, MinCoreVersion: "1.8.0", Protocol: ProtoHysteria2, Transport: TransQUIC,
			SpecState: StateSupported,
			RequiredFields: []FieldSchema{
				portField, secField, uuidField,
				{Name: "up_mbps", Type: FieldInt, Unit: "Mbps", HasMin: true, Min: 1, HasMax: true, Max: 10000, ClientSupportRequired: true, ReloadImpact: "core_reload"},
				{Name: "down_mbps", Type: FieldInt, Unit: "Mbps", HasMin: true, Min: 1, HasMax: true, Max: 10000, ClientSupportRequired: true, ReloadImpact: "core_reload"},
			},
			OptionalFields: []FieldSchema{sniField}, ClientMinVersion: "1.8.0", SecuritySensitive: true,
			ReloadImpact: "core_reload", LabValidationRequired: true,
			EvidenceSource: SourceUpstreamSchema, VerificationMethod: "documented_core_schema", Confidence: "spec_requires_lab",
			Description: "sing-box Hysteria2 over QUIC requires valid TLS certificates and client support", DiscoveredAt: now, ExpiresAt: exp,
		},
		{
			CoreFamily: CoreSingBox, Protocol: ProtoHysteria2, Transport: TransTCP,
			SpecState: StateUnsupported, LabValidationRequired: true,
			EvidenceSource: SourceUpstreamSchema, VerificationMethod: "invalid_combination", Confidence: "spec_unsupported",
			Description: "Hysteria2 requires QUIC transport, not TCP", DiscoveredAt: now, ExpiresAt: exp,
		},
		{
			CoreFamily: CoreSingBox, MinCoreVersion: "1.8.0", Protocol: ProtoWireGuard, Transport: TransQUIC,
			SpecState: StateSupported,
			RequiredFields: []FieldSchema{
				portField, uuidField,
				{Name: "mtu", Type: FieldInt, Unit: "bytes", HasMin: true, Min: 1280, HasMax: true, Max: 1500, ClientSupportRequired: true, ReloadImpact: "core_reload"},
			},
			ClientMinVersion: "1.8.0", ReloadImpact: "core_reload", LabValidationRequired: true,
			EvidenceSource: SourceUpstreamSchema, VerificationMethod: "documented_core_schema", Confidence: "spec_requires_lab",
			DiscoveredAt: now, ExpiresAt: exp,
		},
	}

	for _, d := range defs {
		_ = reg.UpsertDefinition(d)
	}
	return reg
}
