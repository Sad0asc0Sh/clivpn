package storage

import (
	"path/filepath"
	"testing"
	"time"
)

func TestMilestone4CRUDChecksRecoveryAndPruning(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "m4.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Date(2026, 12, 4, 17, 0, 0, 0, time.UTC)

	// 1. Runtime artifact CRUD & revocation
	if err := s.UpsertLabRuntimeArtifact(LabRuntimeArtifactRecord{
		ArtifactID: "art_xray_26", CoreFamily: "xray-core", Version: "26.11.9", Platform: "linux", Arch: "amd64",
		ELFMachine: "EM_X86_64", SourceType: "approved_upstream", ReleaseTag: "v26.11.9",
		SHA256:         "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		ExpectedSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		FileSizeBytes:  16000000, Verified: true, VerifiedAt: now, VerifiedBy: "test",
	}); err != nil {
		t.Fatalf("UpsertLabRuntimeArtifact: %v", err)
	}
	arts, err := s.ListLabRuntimeArtifacts(false)
	if err != nil || len(arts) != 1 || !arts[0].Verified {
		t.Fatalf("ListLabRuntimeArtifacts unexpected: %+v err=%v", arts, err)
	}
	if n, err := s.RevokeLabRuntimeArtifact("art_xray_26", "cve-check", now.Add(time.Minute)); err != nil || n != 1 {
		t.Fatalf("RevokeLabRuntimeArtifact failed: n=%d err=%v", n, err)
	}
	activeArts, err := s.ListLabRuntimeArtifacts(false)
	if err != nil || len(activeArts) != 0 {
		t.Fatalf("revoked artifact must be filtered when includeRevoked=false: %+v", activeArts)
	}

	// 2. Idempotent research job enqueue + interrupted recovery
	j1, dedup, err := s.EnqueueLabResearchJobIdempotent(LabResearchJobRecord{
		JobID: "rjob-1", DedupeKey: "prof-1:r1:xray", ProfileID: "prof-1", ProfileRevision: 1,
		CoreFamily: "xray-core", Status: "queued", EstimatedBytes: 96 << 10,
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil || dedup || j1.Status != "queued" {
		t.Fatalf("EnqueueLabResearchJobIdempotent first call unexpected: j=%+v dedup=%v err=%v", j1, dedup, err)
	}
	jDup, dedup2, err := s.EnqueueLabResearchJobIdempotent(LabResearchJobRecord{
		JobID: "rjob-2", DedupeKey: "prof-1:r1:xray", ProfileID: "prof-1", ProfileRevision: 1,
		CoreFamily: "xray-core", Status: "queued", EstimatedBytes: 96 << 10,
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil || !dedup2 || jDup.JobID != "rjob-1" {
		t.Fatalf("expected deduplication back to rjob-1, got j=%+v dedup=%v err=%v", jDup, dedup2, err)
	}
	if err := s.UpdateLabResearchJobStatus("rjob-1", "running", "run-m4-1", "", 0, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if recN, err := s.RecoverInterruptedLabJobs(now.Add(2 * time.Minute)); err != nil || recN != 1 {
		t.Fatalf("expected 1 interrupted job recovered, got n=%d err=%v", recN, err)
	}
	jobs, err := s.ListLabResearchJobs("interrupted", 10)
	if err != nil || len(jobs) != 1 || jobs[0].ErrorDetail != "interrupted_by_restart" {
		t.Fatalf("ListLabResearchJobs interrupted unexpected: %+v err=%v", jobs, err)
	}

	// 3. Probe metrics, Knowledge & MTU assessments + DB CHECK constraints
	if err := s.SaveLabProbeMetrics(LabProbeMetricsRecord{
		LabRunID: "run-m4-1", Ready: true, ClientReady: true, TunnelVerified: true,
		EndpointInstanceID: "inst-1", DLGoodputMbps: 245.5, ULGoodputMbps: 180.2,
		RTTP50Ms: 2.1, RTTP95Ms: 4.4, JitterMs: 0.3, Attempts: 9, Successes: 9, RecordedAt: now,
	}); err != nil {
		t.Fatalf("SaveLabProbeMetrics: %v", err)
	}
	gotProbe, err := s.GetLabProbeMetrics("run-m4-1")
	if err != nil || !gotProbe.TunnelVerified || gotProbe.DLGoodputMbps != 245.5 {
		t.Fatalf("GetLabProbeMetrics unexpected: %+v err=%v", gotProbe, err)
	}
	if err := s.SaveLabKnowledge(LabKnowledgeRecord{
		KnowledgeID: "kn-run-m4-1", LabRunID: "run-m4-1", ProfileID: "prof-1", ProfileRevision: 1,
		CoreFamily: "xray-core", CoreVersion: "26.11.9", IsolationBackend: "docker",
		RealRuntimeValidated: true, Verdict: "PASSED", MTUVerdict: "MTU_COMPATIBLE",
		DLGoodputMbps: 245.5, ULGoodputMbps: 180.2, RTTP50Ms: 2.1, ObservedAt: now,
	}); err != nil {
		t.Fatalf("SaveLabKnowledge: %v", err)
	}
	if err := s.SaveLabMTUAssessment(LabMTUAssessmentRecord{
		AssessmentID: "mtu-1", LabRunID: "run-m4-1", CoreFamily: "xray-core", Protocol: "VLESS", Transport: "WebSocket",
		RecommendedCeiling: 1420, Verdict: "MTU_COMPATIBLE", ProbeVerified: true, AssessedAt: now,
	}); err != nil {
		t.Fatalf("SaveLabMTUAssessment: %v", err)
	}
	// DB CHECK constraint MUST forbid inserting production_approved=1 or non-lab evidence_source!
	if _, err := s.db.Exec(`INSERT INTO lab_knowledge_records (knowledge_id,lab_run_id,profile_id,profile_revision,core_family,isolation_backend,production_approved,evidence_source,verdict,observed_at) VALUES ('bad','r','p',1,'xray-core','docker',1,'lab_validation','PASSED',?)`, now.Unix()); err == nil {
		t.Fatalf("DB CHECK constraint must forbid production_approved=1 in lab_knowledge_records")
	}
	if _, err := s.db.Exec(`INSERT INTO lab_knowledge_records (knowledge_id,lab_run_id,profile_id,profile_revision,core_family,isolation_backend,production_approved,evidence_source,verdict,observed_at) VALUES ('bad2','r','p',1,'xray-core','docker',0,'active_benchmark','PASSED',?)`, now.Unix()); err == nil {
		t.Fatalf("DB CHECK constraint must forbid non-lab evidence_source in lab_knowledge_records")
	}

	// Pruning older than retention keeps artifacts and knowledge records cleanly.
	_ = s.SaveLabResourceUsage(LabResourceUsageRecord{UsageID: "u-old", LabRunID: "run-old", Backend: "docker", CapturedAt: now.AddDate(0, 0, -30)})
	if err := s.PruneMilestone4(14, now); err != nil {
		t.Fatalf("PruneMilestone4: %v", err)
	}
	remRes, _ := s.ListLabResourceUsage("run-old")
	if len(remRes) != 0 {
		t.Fatalf("expected old resource snapshot pruned, got %+v", remRes)
	}
	knList, _ := s.ListLabKnowledge("prof-1", true, 10)
	if len(knList) != 1 || knList[0].ProductionApproved {
		t.Fatalf("knowledge ledger should survive retention pruning and remain production_approved=false: %+v", knList)
	}
}
