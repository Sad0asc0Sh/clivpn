package capability

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestCapabilityRegistryStatesVersionConflictsAndExpiry(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	reg := DefaultRegistry(now)

	// 1. Unknown protocol/transport and unknown core ALWAYS fail closed.
	unk := reg.Evaluate(EvaluationQuery{
		CoreFamily:  CoreUnknown,
		CoreVersion: "1.8.24",
		Protocol:    ProtoVLESS,
		Transport:   TransTCP,
	}, now)
	if unk.EffectiveState != StateUnknown || unk.EffectiveState.IsUsable() {
		t.Fatalf("unknown core must fail closed as UNKNOWN, got %+v", unk)
	}

	unreg := reg.Evaluate(EvaluationQuery{
		CoreFamily:  CoreXray,
		CoreVersion: "1.8.24",
		Protocol:    ProtocolFamily("InventedProto"),
		Transport:   TransTCP,
	}, now)
	if unreg.EffectiveState != StateUnknown || unreg.EffectiveState.IsUsable() {
		t.Fatalf("unregistered capability must fail closed as UNKNOWN, got %+v", unreg)
	}

	// 2. Upstream spec announcement alone does NOT mark capability locally SUPPORTED.
	specOnly := reg.Evaluate(EvaluationQuery{
		CoreFamily:    CoreXray,
		CoreVersion:   "1.8.24",
		ClientVersion: "1.8.24",
		Protocol:      ProtoVLESS,
		Transport:     TransXHTTP,
	}, now)
	if specOnly.EffectiveState != StateRequiresValidation || specOnly.EffectiveState.IsUsable() {
		t.Fatalf("upstream spec without local binary/lab verification must be REQUIRES_VALIDATION, got %+v", specOnly)
	}

	// 3. Invalid protocol/transport combos & cross-core incompatibility.
	if hy2Xray := reg.Evaluate(EvaluationQuery{CoreFamily: CoreXray, CoreVersion: "1.8.24", Protocol: ProtoHysteria2, Transport: TransQUIC}, now); hy2Xray.EffectiveState != StateUnsupported {
		t.Fatalf("Hysteria2 must be UNSUPPORTED on xray-core, got %+v", hy2Xray)
	}
	if xhttpSing := reg.Evaluate(EvaluationQuery{CoreFamily: CoreSingBox, CoreVersion: "1.10.1", Protocol: ProtoVLESS, Transport: TransXHTTP}, now); xhttpSing.EffectiveState != StateUnsupported {
		t.Fatalf("XHTTP must be UNSUPPORTED on sing-box, got %+v", xhttpSing)
	}
	if wgWS := reg.Evaluate(EvaluationQuery{CoreFamily: CoreXray, CoreVersion: "1.8.24", Protocol: ProtoWireGuard, Transport: TransWebSocket}, now); wgWS.EffectiveState != StateUnsupported {
		t.Fatalf("WireGuard+WebSocket must be UNSUPPORTED, got %+v", wgWS)
	}

	// 4. Version mismatch rejected.
	oldXray := reg.Evaluate(EvaluationQuery{
		CoreFamily:    CoreXray,
		CoreVersion:   "1.8.1",
		ClientVersion: "1.8.1",
		Protocol:      ProtoVLESS,
		Transport:     TransXHTTP,
	}, now)
	if oldXray.EffectiveState != StateUnsupported {
		t.Fatalf("expected XHTTP below min version 1.8.24 to be UNSUPPORTED, got %+v", oldXray)
	}

	// 5. Deprecated feature flagged cleanly.
	quicDep := reg.Evaluate(EvaluationQuery{
		CoreFamily:  CoreXray,
		CoreVersion: "1.8.24",
		Protocol:    ProtoVLESS,
		Transport:   TransQUIC,
	}, now)
	if quicDep.EffectiveState != StateDeprecated {
		t.Fatalf("expected QUIC deprecated in xray 1.8.24, got %+v", quicDep)
	}

	// 6. Supported only after BOTH local core observation AND lab validation are recorded.
	capID := CapabilityIDFor(CoreXray, ProtoVLESS, TransXHTTP)
	_ = reg.RecordObservation(CapabilityObservation{
		ObservationID: "obs-bin-1", CapabilityID: capID, CoreFamily: CoreXray, CoreVersion: "1.8.24",
		ObservedState: StateSupported, EvidenceSource: SourceLocalBinary, ObservedAt: now, ExpiresAt: now.Add(24 * time.Hour),
	})
	_ = reg.RecordObservation(CapabilityObservation{
		ObservationID: "obs-lab-1", CapabilityID: capID, CoreFamily: CoreXray, CoreVersion: "1.8.24",
		ObservedState: StateSupported, EvidenceSource: SourceLabValidation, ObservedAt: now, ExpiresAt: now.Add(24 * time.Hour),
	})
	supported := reg.Evaluate(EvaluationQuery{
		CoreFamily:    CoreXray,
		CoreVersion:   "1.8.24",
		ClientVersion: "1.8.24",
		Protocol:      ProtoVLESS,
		Transport:     TransXHTTP,
	}, now)
	if supported.EffectiveState != StateSupported || !supported.EffectiveState.IsUsable() || !supported.LabValidated {
		t.Fatalf("expected SUPPORTED after binary+lab observations, got %+v", supported)
	}

	// 7. Conflicting evidence fails closed as CONFLICTING_EVIDENCE.
	_ = reg.RecordObservation(CapabilityObservation{
		ObservationID: "obs-conflict-1", CapabilityID: capID, CoreFamily: CoreXray, CoreVersion: "1.8.24",
		ObservedState: StateUnsupported, EvidenceSource: SourcePanelAPI, ObservedAt: now, ExpiresAt: now.Add(24 * time.Hour),
	})
	conflicted := reg.Evaluate(EvaluationQuery{
		CoreFamily:    CoreXray,
		CoreVersion:   "1.8.24",
		ClientVersion: "1.8.24",
		Protocol:      ProtoVLESS,
		Transport:     TransXHTTP,
	}, now)
	if conflicted.EffectiveState != StateConflictingEvidence || conflicted.EffectiveState.IsUsable() {
		t.Fatalf("conflicting evidence must fail closed as CONFLICTING_EVIDENCE, got %+v", conflicted)
	}

	// 8. Expired observation & expired definition revert to UNKNOWN.
	future := now.Add(400 * 24 * time.Hour)
	expired := reg.Evaluate(EvaluationQuery{
		CoreFamily:  CoreXray,
		CoreVersion: "1.8.24",
		Protocol:    ProtoVLESS,
		Transport:   TransTCP,
	}, future)
	if expired.EffectiveState != StateUnknown {
		t.Fatalf("expired definition must return UNKNOWN, got %+v", expired)
	}

	// Expired observation while definition is still valid reverts to UNKNOWN.
	obsExpID := CapabilityIDFor(CoreXray, ProtoVMess, TransTCP)
	_ = reg.RecordObservation(CapabilityObservation{
		ObservationID: "obs-old-1", CapabilityID: obsExpID, CoreFamily: CoreXray, CoreVersion: "1.8.24",
		ObservedState: StateSupported, EvidenceSource: SourceLocalBinary,
		ObservedAt: now.Add(-48 * time.Hour), ExpiresAt: now.Add(-time.Hour),
	})
	expObsEval := reg.Evaluate(EvaluationQuery{
		CoreFamily:    CoreXray,
		CoreVersion:   "1.8.24",
		ClientVersion: "1.8.24",
		Protocol:      ProtoVMess,
		Transport:     TransTCP,
	}, now)
	if expObsEval.EffectiveState != StateUnknown {
		t.Fatalf("expired observation must revert capability to UNKNOWN, got %+v", expObsEval)
	}
	// Verify deprecated field metadata on VMess/TCP alter_id.
	vmessDef, ok := reg.LookupDefinition(obsExpID)
	if !ok {
		t.Fatalf("missing VMess/TCP definition")
	}
	foundDeprecatedAlterID := false
	for _, f := range vmessDef.OptionalFields {
		if f.Name == "alter_id" && f.DeprecatedSince == "1.8.0" {
			foundDeprecatedAlterID = true
		}
	}
	if !foundDeprecatedAlterID {
		t.Fatal("expected deprecated alter_id field metadata in VMess/TCP")
	}

	rev := reg.BuildRevision(now)
	if len(rev.DigestSHA256) != 64 || rev.DefinitionCount == 0 {
		t.Fatalf("invalid registry revision: %+v", rev)
	}
}

func TestBinaryDiscoveryIntegrityMissingTimeoutAndPanelReadonly(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

	// 1. Missing binary cleanly returns Available=false without erroring or auto-downloading.
	missingInv, err := DiscoverBinary(context.Background(), BinarySpec{
		CoreFamily: CoreXray,
		Path:       "/nonexistent/xray-missing-bin",
	}, time.Second, now)
	if err != nil || missingInv.Available || missingInv.UnavailableReason != "binary_not_found" {
		t.Fatalf("expected clean missing binary report, got inv=%+v err=%v", missingInv, err)
	}

	// 2. Digest mismatch rejects binary cleanly with ErrBinaryDigestMismatch.
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	actualSHA, err := ComputeFileSHA256(selfExe)
	if err != nil {
		t.Fatalf("ComputeFileSHA256: %v", err)
	}
	badDigestInv, err := DiscoverBinary(context.Background(), BinarySpec{
		CoreFamily:     CoreXray,
		Path:           selfExe,
		ExpectedSHA256: strings.Repeat("0", 64),
	}, time.Second, now)
	if !errors.Is(err, ErrBinaryDigestMismatch) || badDigestInv.DigestVerified {
		t.Fatalf("expected ErrBinaryDigestMismatch, got inv=%+v err=%v", badDigestInv, err)
	}

	// Check version parsing deterministically + test inventory digest rejection in Registry.
	reg := DefaultRegistry(now)
	reg.AddInventory(badDigestInv)
	badEval := reg.Evaluate(EvaluationQuery{
		CoreFamily:  CoreXray,
		CoreVersion: "1.8.24",
		Protocol:    ProtoVLESS,
		Transport:   TransTCP,
	}, now)
	if badEval.EffectiveState != StateConflictingEvidence {
		t.Fatalf("digest mismatch inventory must fail closed as CONFLICTING_EVIDENCE, got %+v", badEval)
	}

	if v, ok := ParseCoreVersion(CoreXray, "Xray 1.8.24 (custom)"); !ok || v != "1.8.24" {
		t.Fatalf("ParseCoreVersion xray = %q ok=%v", v, ok)
	}
	if v, ok := ParseCoreVersion(CoreSingBox, "sing-box version 1.10.1\nEnvironment: go1.23"); !ok || v != "1.10.1" {
		t.Fatalf("ParseCoreVersion sing-box = %q ok=%v", v, ok)
	}
	if _, err := DiscoverBinary(context.Background(), BinarySpec{CoreFamily: CoreXray, Path: "relative/xray"}, time.Second, now); !errors.Is(err, ErrUnsafeBinaryPath) {
		t.Fatalf("expected ErrUnsafeBinaryPath for relative path, got %v", err)
	}

	// 3. Test bounded real subprocess binary discovery + digest match + timeout kill on Unix.
	if runtime.GOOS != "windows" {
		tmp := t.TempDir()
		xrayFake := filepath.Join(tmp, "xray")
		if err := os.WriteFile(xrayFake, []byte("#!/bin/sh\necho \"Xray 1.8.24 (Xray, Penetrates Everything.)\"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		xraySHA, err := ComputeFileSHA256(xrayFake)
		if err != nil {
			t.Fatal(err)
		}
		xInv, err := DiscoverBinary(context.Background(), BinarySpec{
			CoreFamily:     CoreXray,
			Path:           xrayFake,
			ExpectedSHA256: xraySHA,
		}, 2*time.Second, now)
		if err != nil || !xInv.Available || !xInv.DigestVerified || xInv.Version != "1.8.24" {
			t.Fatalf("xray bounded discovery failed: inv=%+v err=%v", xInv, err)
		}

		sbFake := filepath.Join(tmp, "sing-box")
		if err := os.WriteFile(sbFake, []byte("#!/bin/sh\necho \"sing-box version 1.10.1\"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		sbInv, err := DiscoverBinary(context.Background(), BinarySpec{CoreFamily: CoreSingBox, Path: sbFake}, 2*time.Second, now)
		if err != nil || !sbInv.Available || sbInv.Version != "1.10.1" {
			t.Fatalf("sing-box bounded discovery failed: inv=%+v err=%v", sbInv, err)
		}

		hangFake := filepath.Join(tmp, "xray-hang")
		if err := os.WriteFile(hangFake, []byte("#!/bin/sh\nsleep 10\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		hangInv, err := DiscoverBinary(context.Background(), BinarySpec{CoreFamily: CoreXray, Path: hangFake}, 150*time.Millisecond, now)
		if err == nil || hangInv.Available || hangInv.UnavailableReason != "discovery_timeout_or_canceled" {
			t.Fatalf("expected timeout termination for hung binary, got inv=%+v err=%v", hangInv, err)
		}
	}
	_ = actualSHA

	// 4. Read-only panel discovery.
	reader := fakePanelReader{
		meta: PanelSnapshotMeta{
			PanelName:    "3x-ui",
			PanelVersion: "2.4.0",
			Available:    true,
			Inbounds: []PanelInboundMeta{
				{NodeID: "master", InboundID: 1, Protocol: "vless", Transport: "tcp", Security: "reality"},
				{NodeID: "master", InboundID: 2, Protocol: "vless", Transport: "xhttp", Security: "tls"},
			},
			MCPToolNames: []string{"list_inbounds", "list_clients"},
		},
	}
	pInv, err := DiscoverPanel(context.Background(), reader, now)
	if err != nil || !pInv.Available || pInv.PanelVersion != "2.4.0" || len(pInv.ExposedMCPTools) != 2 {
		t.Fatalf("unexpected panel discovery inventory: %+v err=%v", pInv, err)
	}
}

type fakePanelReader struct {
	meta PanelSnapshotMeta
	err  error
}

func (f fakePanelReader) ReadPanelMetadata(context.Context) (PanelSnapshotMeta, error) {
	return f.meta, f.err
}

func TestMTUCapabilitySemanticsNeverDefineUniversalInboundMTU(t *testing.T) {
	vlessTCP := LookupMTUControl(CoreXray, ProtoVLESS, TransTCP)
	if vlessTCP.ExistsInImplementation || vlessTCP.State != StateUnsupported || vlessTCP.ProductionMutationAllowed {
		t.Fatalf("VLESS/TCP must NOT expose universal inbound MTU: %+v", vlessTCP)
	}
	wg := LookupMTUControl(CoreXray, ProtoWireGuard, TransQUIC)
	if !wg.ExistsInImplementation || wg.Category != MTUCategoryTunnel || wg.Scope != ScopeTunnel || wg.ProductionMutationAllowed {
		t.Fatalf("WireGuard MTU semantics incorrect: %+v", wg)
	}
	for _, c := range DefaultMTUControls() {
		if c.ProductionMutationAllowed {
			t.Fatalf("no MTU control may allow production mutation in M3: %+v", c)
		}
	}
	ov := EstimateEncapsulationOverhead(false, ProtoWireGuard, TransQUIC)
	if ov.ApproxHeaderBytes <= 0 || ov.MaxPayloadEstimate >= 1500 {
		t.Fatalf("unexpected overhead estimate: %+v", ov)
	}
}
