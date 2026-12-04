package storage

import (
	"errors"
	"testing"
	"time"
)

func TestMilestone3TablesImmutableRevisionsLabRunsAndPruning(t *testing.T) {
	s := openTest(t)
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)

	// 1. Core Inventory
	if err := s.UpsertCoreInventory(CoreInventoryRecord{
		InventoryID:        "core_binary:xray-core",
		ComponentKind:      "core_binary",
		CoreFamily:         "xray-core",
		ComponentName:      "xray",
		Version:            "1.8.24",
		BinarySHA256:       "abcd1234",
		DigestVerified:     true,
		ExposedProtocols:   []string{"VLESS", "VMess"},
		ExposedTransports:  []string{"TCP", "XHTTP"},
		EvidenceSource:     "local_binary_inspection",
		VerificationMethod: "bounded_version_exec",
		Confidence:         "local_binary_verified",
		Available:          false,
		UnavailableReason:  "binary_not_found",
		DiscoveredAt:       now,
		ExpiresAt:          now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatalf("UpsertCoreInventory: %v", err)
	}
	invs, err := s.ListCoreInventory()
	if err != nil || len(invs) != 1 || invs[0].Available {
		t.Fatalf("ListCoreInventory unexpected: %+v err=%v", invs, err)
	}

	// 2. Capability Definitions, Observations & Registry Revisions
	if err := s.UpsertCapabilityDefinition(CapabilityDefinitionRecord{
		CapabilityID:       "xray:vless:xhttp",
		SchemaVersion:      "cap-registry/v1",
		CoreFamily:         "xray-core",
		MinCoreVersion:     "1.8.24",
		Protocol:           "VLESS",
		Transport:          "XHTTP",
		SpecState:          "SUPPORTED",
		PayloadJSON:        "{}",
		EvidenceSource:     "versioned_upstream_schema",
		VerificationMethod: "schema",
		Confidence:         "high",
		DiscoveredAt:       now,
		ExpiresAt:          now.Add(24 * time.Hour),
		DigestSHA256:       "defhash",
	}); err != nil {
		t.Fatalf("UpsertCapabilityDefinition: %v", err)
	}
	defs, err := s.ListCapabilityDefinitions()
	if err != nil || len(defs) != 1 {
		t.Fatalf("ListCapabilityDefinitions unexpected: %+v err=%v", defs, err)
	}

	if err := s.InsertCapabilityObservation(CapabilityObservationRecord{
		ObservationID:  "obs-expired",
		CapabilityID:   "xray:vless:xhttp",
		CoreFamily:     "xray-core",
		ObservedState:  "UNKNOWN",
		EvidenceSource: "local_binary_inspection",
		ObservedAt:     now.Add(-48 * time.Hour),
		ExpiresAt:      now.Add(-1 * time.Hour),
	}); err != nil {
		t.Fatalf("InsertCapabilityObservation expired: %v", err)
	}
	if err := s.InsertCapabilityObservation(CapabilityObservationRecord{
		ObservationID:  "obs-fresh",
		CapabilityID:   "xray:vless:xhttp",
		CoreFamily:     "xray-core",
		ObservedState:  "SUPPORTED",
		EvidenceSource: "panel_api_readonly",
		ObservedAt:     now,
		ExpiresAt:      now.Add(12 * time.Hour),
	}); err != nil {
		t.Fatalf("InsertCapabilityObservation fresh: %v", err)
	}

	if err := s.SaveCapabilityRegistryRevision(CapabilityRegistryRevisionRecord{
		RevisionID: "caprev-1", SchemaVersion: "cap-registry/v1",
		DefinitionCount: 1, InventoryCount: 1, ObservationCount: 2,
		DigestSHA256: "revh", GeneratedAt: now,
	}); err != nil {
		t.Fatalf("SaveCapabilityRegistryRevision: %v", err)
	}
	revs, err := s.ListCapabilityRegistryRevisions(10)
	if err != nil || len(revs) != 1 {
		t.Fatalf("ListCapabilityRegistryRevisions unexpected: %+v err=%v", revs, err)
	}

	// 3. Immutable Laboratory Profile & Revisions
	rev1 := LabProfileRevisionRecord{
		ProfileID: "prof-m3-1", Revision: 1, ParentRevision: 0, Label: "VLESS XHTTP",
		CoreFamily: "xray-core", CoreVersion: "1.8.24", ClientVersion: "1.8.24",
		Protocol: "VLESS", Transport: "XHTTP", SchemaVersion: "lab-profile/v1",
		ConfigDigest: "sha256:immutable1", LabEnvironment: "isolated-local",
		CreatedAt: now, CreatedSource: "cli", Status: "DRAFT", PayloadJSON: `{"port":18444}`,
	}
	if err := s.CreateLabProfileRevision(rev1); err != nil {
		t.Fatalf("CreateLabProfileRevision v1: %v", err)
	}
	// Duplicate revision must return ErrConflict and NEVER mutate digest/payload
	dup := rev1
	dup.ConfigDigest = "sha256:tampered"
	dup.PayloadJSON = `{"port":9999}`
	if derr := s.CreateLabProfileRevision(dup); !errors.Is(derr, ErrConflict) {
		t.Fatalf("expected ErrConflict overwriting immutable revision, got %v", derr)
	}
	gotRev1, err := s.GetLabProfileRevision("prof-m3-1", 1)
	if err != nil || gotRev1.ConfigDigest != "sha256:immutable1" || gotRev1.PayloadJSON != `{"port":18444}` {
		t.Fatalf("immutable revision mutated: %+v err=%v", gotRev1, err)
	}

	if err := s.UpdateLabProfileRevisionStatus("prof-m3-1", 1, "SCHEMA_VALIDATED", now.Add(time.Minute)); err != nil {
		t.Fatalf("UpdateLabProfileRevisionStatus: %v", err)
	}
	gotProf, err := s.GetLabProfile("prof-m3-1")
	if err != nil || gotProf.Status != "SCHEMA_VALIDATED" || gotProf.CurrentRevision != 1 {
		t.Fatalf("GetLabProfile unexpected: %+v err=%v", gotProf, err)
	}

	// 4. LabRun ALWAYS forces OperationalEligible=false and DeploymentApproved=false in DB
	runOld := LabRunRecord{
		LabRunID: "run-old", ProfileID: "prof-m3-1", ProfileRevision: 1, ConfigDigest: "sha256:immutable1",
		Status: "PASSED", ExecutionKind: "synthetic_local_fixture", CoreFamily: "xray-core",
		OperationalEligible: true, DeploymentApproved: true, // tampered inputs must be forced 0
		CleanupVerified: true, StartedAt: now.Add(-30 * 24 * time.Hour), CompletedAt: now.Add(-30 * 24 * time.Hour),
		Stages: []LabValidationStageRecord{
			{LabRunID: "run-old", Stage: "schema_validation", Outcome: "passed", ExecutionKind: "real_core_runtime", StartedAt: now, CompletedAt: now},
		},
	}
	if err := s.SaveLabRun(runOld); err != nil {
		t.Fatalf("SaveLabRun old: %v", err)
	}
	loadedRun, err := s.GetLabRun("run-old")
	if err != nil {
		t.Fatalf("GetLabRun: %v", err)
	}
	if loadedRun.OperationalEligible || loadedRun.DeploymentApproved {
		t.Fatalf("storage layer failed to enforce operational_eligible=0/deployment_approved=0: %+v", loadedRun)
	}
	if len(loadedRun.Stages) != 1 || loadedRun.Stages[0].Stage != "schema_validation" {
		t.Fatalf("expected persisted stage row, got %+v", loadedRun.Stages)
	}

	runFresh := runOld
	runFresh.LabRunID = "run-fresh"
	runFresh.StartedAt = now
	runFresh.CompletedAt = now
	if err := s.SaveLabRun(runFresh); err != nil {
		t.Fatalf("SaveLabRun fresh: %v", err)
	}

	// 5. Revocation preserves immutable history while locking further status transition
	if err := s.RevokeLabProfile("prof-m3-1", "stale tls fingerprint", now.Add(2*time.Minute)); err != nil {
		t.Fatalf("RevokeLabProfile: %v", err)
	}
	revokedProf, _ := s.GetLabProfile("prof-m3-1")
	if revokedProf.Status != "REVOKED" || revokedProf.RevokedReason != "stale tls fingerprint" {
		t.Fatalf("profile revocation failed: %+v", revokedProf)
	}

	// 6. PruneMilestone3 prunes expired observations & old lab runs without deleting immutable profiles
	if err := s.PruneMilestone3(14, now); err != nil {
		t.Fatalf("PruneMilestone3: %v", err)
	}
	obsLeft, err := s.ListCapabilityObservations("", 10)
	if err != nil || len(obsLeft) != 1 || obsLeft[0].ObservationID != "obs-fresh" {
		t.Fatalf("expected only fresh observation after prune, got %+v err=%v", obsLeft, err)
	}
	runsLeft, err := s.ListLabRuns("", 10)
	if err != nil || len(runsLeft) != 1 || runsLeft[0].LabRunID != "run-fresh" {
		t.Fatalf("expected only fresh lab run after prune, got %+v err=%v", runsLeft, err)
	}
	if _, err := s.GetLabProfile("prof-m3-1"); err != nil {
		t.Fatalf("PruneMilestone3 must retain profile records: %v", err)
	}
}
