package evidence

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/benchmark/agent"
	"clivpn/internal/benchmark/aggregate"
	"clivpn/internal/benchmark/scheduler"
	"clivpn/internal/geoip"
	"clivpn/internal/storage"
)

// PanelHandler exposes the authenticated, replay-protected benchmark agent API
// under /api/v1/benchmark/ completely isolated from node ingestion credentials.
type PanelHandler struct {
	Store       *storage.Store
	Scheduler   *scheduler.Scheduler
	Resolver    *geoip.Resolver
	Config      benchmark.Config
	RateLimiter *agent.RateLimiter
	Now         func() time.Time
	// ResolveIP is an optional test/override GeoIP hook; when nil, Resolver is used.
	// Raw IP addresses are processed in memory only and never persisted to SQLite.
	ResolveIP func(ip string) geoip.Info
}

// NewPanelHandler constructs the panel benchmark HTTP handler.
func NewPanelHandler(store *storage.Store, sched *scheduler.Scheduler, resolver *geoip.Resolver, cfg benchmark.Config) *PanelHandler {
	if cfg.MaxClockSkewSeconds <= 0 {
		cfg.MaxClockSkewSeconds = 120
	}
	if cfg.MaxRequestBytes <= 0 {
		cfg.MaxRequestBytes = 2 << 20
	}
	if cfg.AgentRateLimitPerMin <= 0 {
		cfg.AgentRateLimitPerMin = 60
	}
	return &PanelHandler{
		Store:       store,
		Scheduler:   sched,
		Resolver:    resolver,
		Config:      cfg,
		RateLimiter: agent.NewRateLimiter(cfg.AgentRateLimitPerMin),
		Now:         time.Now,
	}
}

func (h *PanelHandler) nowFn() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

func remoteIPOnly(remoteAddr string) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err != nil {
		return strings.TrimSpace(remoteAddr)
	}
	return host
}

func (h *PanelHandler) classifyRemoteIP(remoteAddr string) geoip.Info {
	ipStr := remoteIPOnly(remoteAddr)
	if ip := net.ParseIP(ipStr); ip != nil {
		if h.ResolveIP != nil {
			return geoip.NormalizeInfo(h.ResolveIP(ipStr))
		}
		if h.Resolver != nil && h.Resolver.HasData() {
			return geoip.NormalizeInfo(h.Resolver.Resolve(ipStr))
		}
	}
	return geoip.Unknown
}

// Handler returns the http.Handler serving /api/v1/benchmark/*.
func (h *PanelHandler) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/benchmark/heartbeat", h.handleHeartbeat)
	mux.HandleFunc("/api/v1/benchmark/jobs/poll", h.handlePollJob)
	mux.HandleFunc("/api/v1/benchmark/results", h.handleSubmitResult)
	return mux
}

func (h *PanelHandler) authenticateAndRead(w http.ResponseWriter, r *http.Request) (storage.BenchmarkAgent, []byte, bool) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return storage.BenchmarkAgent{}, nil, false
	}
	if !h.Config.Enabled {
		writeErr(w, http.StatusServiceUnavailable, "benchmark_disabled")
		return storage.BenchmarkAgent{}, nil, false
	}
	maxBytes := int64(h.Config.MaxRequestBytes)
	if maxBytes <= 0 {
		maxBytes = 2 << 20
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeErr(w, http.StatusRequestEntityTooLarge, "request_body_too_large")
			return storage.BenchmarkAgent{}, nil, false
		}
		writeErr(w, http.StatusBadRequest, "read_body_failed")
		return storage.BenchmarkAgent{}, nil, false
	}

	now := h.nowFn().UTC()
	var loadedAgent storage.BenchmarkAgent
	lookup := func(id string) (string, bool, error) {
		ag, err := h.Store.BenchmarkAgentByID(id)
		if err != nil {
			return "", false, err
		}
		loadedAgent = ag
		active := ag.EnrollmentStatus == "enrolled" && ag.RevokedAt.IsZero()
		return ag.TokenHash, active, nil
	}

	maxSkew := time.Duration(h.Config.MaxClockSkewSeconds) * time.Second
	if maxSkew <= 0 {
		maxSkew = 2 * time.Minute
	}
	agentID, nonce, err := agent.VerifyRequest(r, body, lookup, maxSkew, now)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, err.Error())
		return storage.BenchmarkAgent{}, nil, false
	}
	if !h.RateLimiter.Allow(agentID, now) {
		writeErr(w, http.StatusTooManyRequests, "agent_rate_limit_exceeded")
		return storage.BenchmarkAgent{}, nil, false
	}

	freshNonce, err := h.Store.RecordBenchmarkNonce(agentID, nonce, now, now.Add(2*maxSkew+time.Minute))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "nonce_store_error")
		return storage.BenchmarkAgent{}, nil, false
	}
	if !freshNonce {
		writeErr(w, http.StatusConflict, "replay_nonce_detected")
		return storage.BenchmarkAgent{}, nil, false
	}
	return loadedAgent, body, true
}

func (h *PanelHandler) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	ag, body, ok := h.authenticateAndRead(w, r)
	if !ok {
		return
	}
	var req struct {
		AgentID      string   `json:"agent_id"`
		AgentVersion string   `json:"agent_version"`
		Capabilities []string `json:"capabilities"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json")
		return
	}
	if req.AgentID != "" && req.AgentID != ag.AgentID {
		writeErr(w, http.StatusForbidden, "agent_id_mismatch")
		return
	}
	obs := h.classifyRemoteIP(r.RemoteAddr)
	now := h.nowFn().UTC()
	if err := h.Store.UpdateBenchmarkAgentHeartbeat(ag.AgentID, req.AgentVersion, req.Capabilities, obs.ISP, obs.ASN, obs.Country, obs.Province, now); err != nil {
		writeErr(w, http.StatusInternalServerError, "heartbeat_update_failed")
		return
	}
	writeJSONStatus(w, http.StatusOK, map[string]any{
		"ok":           true,
		"agent_id":     ag.AgentID,
		"observed_isp": obs.ISP,
		"observed_asn": obs.ASN,
	})
}

func (h *PanelHandler) handlePollJob(w http.ResponseWriter, r *http.Request) {
	ag, body, ok := h.authenticateAndRead(w, r)
	if !ok {
		return
	}
	var req struct {
		AgentID string `json:"agent_id"`
	}
	if len(body) > 0 {
		_ = json.Unmarshal(body, &req)
		if req.AgentID != "" && req.AgentID != ag.AgentID {
			writeErr(w, http.StatusForbidden, "agent_id_mismatch")
			return
		}
	}
	if h.Scheduler == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	job, err := h.Scheduler.DispatchNext(r.Context(), ag.AgentID)
	if err != nil {
		if errors.Is(err, scheduler.ErrSchedulerDisabled) || errors.Is(err, scheduler.ErrSchedulerPaused) ||
			errors.Is(err, scheduler.ErrEndpointBackoff) || errors.Is(err, scheduler.ErrResourcePressure) {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if job == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	var params benchmark.JobParams
	_ = json.Unmarshal([]byte(job.ParamsJSON), &params)
	spec := agent.JobSpec{
		JobID:              job.JobID,
		LeaseToken:         job.LeaseToken,
		AgentID:            job.AgentID,
		EndpointID:         job.EndpointID,
		JobKind:            benchmark.JobKind(job.JobKind),
		WorkloadID:         job.WorkloadID,
		WorkloadVersion:    job.WorkloadVersion,
		Params:             params,
		ByteBudget:         job.ByteBudget,
		NodeID:             job.NodeID,
		InboundID:          job.InboundID,
		ConfigRevision:     job.ConfigRevision,
		Protocol:           job.Protocol,
		Transport:          job.Transport,
		Security:           job.Security,
		CoreVersion:        job.CoreVersion,
		ClientVersion:      job.ClientVersion,
		PathClassification: benchmark.PathClassification(job.ExpectedPathClass),
		ExperimentID:       job.ExperimentID,
		ExperimentArm:      job.ExperimentArm,
		PairID:             job.PairID,
		EvidenceSource:     benchmark.SourceActiveBenchmark,
	}
	writeJSONStatus(w, http.StatusOK, spec)
}

func (h *PanelHandler) handleSubmitResult(w http.ResponseWriter, r *http.Request) {
	ag, body, ok := h.authenticateAndRead(w, r)
	if !ok {
		return
	}
	var sub benchmark.ResultSubmission
	if err := json.Unmarshal(body, &sub); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_result_json")
		return
	}
	if sub.AgentID != ag.AgentID {
		writeErr(w, http.StatusForbidden, "agent_id_mismatch")
		return
	}

	// Idempotent retry check BEFORE inspecting mutable job completion state so
	// exact retries of an already-persisted result still return 200 OK while
	// conflicting payloads for the same result_id return 409 Conflict.
	canonicalHash := sub.CanonicalPayloadHash()
	replayed, idempConflict, err := h.Store.CheckBenchmarkResultIdempotency(sub.ResultID, sub.JobID, ag.AgentID, canonicalHash)
	if err != nil && !idempConflict {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if idempConflict {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	if replayed {
		writeJSONStatus(w, http.StatusOK, map[string]any{
			"ok":                true,
			"idempotent_replay": true,
			"result_id":         sub.ResultID,
		})
		return
	}

	job, err := h.Store.BenchmarkJobByID(sub.JobID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "job_not_found")
		return
	}

	if strings.TrimSpace(sub.LeaseToken) == "" {
		if hdrTok := strings.TrimSpace(r.Header.Get("X-CLIVPN-Lease-Token")); hdrTok != "" {
			sub.LeaseToken = hdrTok
		}
	}

	now := h.nowFn().UTC()
	if job.State != "leased" && job.State != "running" {
		writeErr(w, http.StatusConflict, fmt.Sprintf("job %s in non-executable state %q", job.JobID, job.State))
		return
	}
	if !job.ExpiresAt.IsZero() && now.After(job.ExpiresAt) {
		writeErr(w, http.StatusConflict, "job_lease_expired")
		return
	}
	if job.LeaseToken != "" && sub.LeaseToken != job.LeaseToken {
		writeErr(w, http.StatusConflict, "job_lease_token_mismatch")
		return
	}

	// Refresh observed GeoIP provenance from incoming connection in memory (no raw IP stored).
	obs := h.classifyRemoteIP(r.RemoteAddr)
	if !geoip.IsUnknownISP(obs.ISP) || obs.ASN != 0 {
		ag.ObservedISP = obs.ISP
		ag.ObservedASN = obs.ASN
		ag.ObservedCountry = obs.Country
		ag.ObservedRegion = obs.Province
	}

	maxSkew := time.Duration(h.Config.MaxClockSkewSeconds) * time.Second
	vOpts := benchmark.DefaultValidateOptions()
	if maxSkew > 0 {
		vOpts.MaxClockSkew = maxSkew
	}
	vOpts.AuthoritativeSource = benchmark.SourceActiveBenchmark
	if strings.TrimSpace(job.EndpointID) != "" {
		if ep, epErr := h.Store.BenchmarkEndpointByID(job.EndpointID); epErr == nil {
			vOpts.AuthoritativeEndpointInstanceID = strings.TrimSpace(ep.AuthoritativeInstanceID)
		}
	}
	vOpts.CorroborationSecret = strings.TrimSpace(h.Config.CorroborationSecret)
	vOpts.InboundTraversalSecret = strings.TrimSpace(h.Config.InboundTraversalSecret)
	rep := benchmark.ValidateSubmission(sub, ag, job, vOpts, now)
	if !rep.Valid {
		writeJSONStatus(w, http.StatusUnprocessableEntity, map[string]any{
			"ok":               false,
			"error":            "result_validation_failed",
			"rejected_reasons": rep.RejectedReasons,
			"flags":            rep.Flags,
		})
		return
	}

	san := rep.SanitizedSubmission
	ispFam := ag.ObservedISP
	if strings.TrimSpace(ispFam) == "" {
		ispFam = "unknown"
	}
	// Bind ALL job identity fields strictly from authoritative job record so an
	// agent submission can never override node, inbound, revision, workload,
	// protocol, or experiment metadata.
	rec := storage.BenchmarkResultRecord{
		ResultID:             san.ResultID,
		JobID:                job.JobID,
		LeaseToken:           job.LeaseToken,
		AgentID:              ag.AgentID,
		EndpointID:           job.EndpointID,
		SchemaVersion:        san.SchemaVersion,
		PayloadSHA256:        canonicalHash,
		EvidenceSource:       string(benchmark.SourceActiveBenchmark),
		PathClassification:   string(san.PathClassification),
		AgentNetworkIdentity: san.AgentNetworkIdentity,
		DestinationIdentity:  san.DestinationIdentity,
		EndpointInstanceID:   san.EndpointInstanceID,
		ConnectionContext:    san.ConnectionContext,
		CorroborationToken:   san.CorroborationToken,
		LabRunID:             san.LabRunID,
		ProfileID:            san.ProfileID,
		ProfileRevision:      san.ProfileRevision,
		CoreBinarySHA256:     san.CoreBinarySHA256,
		RegistryRevision:     san.RegistryRevision,
		ValidationStages:     san.ValidationStages,
		NodeID:               job.NodeID,
		InboundID:            job.InboundID,
		ConfigRevision:       job.ConfigRevision,
		Protocol:             job.Protocol,
		Transport:            job.Transport,
		Security:             job.Security,
		CoreVersion:          firstNonEmptyStr(job.CoreVersion, san.CoreVersion),
		ClientVersion:        firstNonEmptyStr(job.ClientVersion, san.ClientVersion),
		WorkloadID:           job.WorkloadID,
		WorkloadVersion:      firstNonEmptyStr(job.WorkloadVersion, san.WorkloadVersion),
		ISPFamily:            ispFam,
		ASN:                  ag.ObservedASN,
		Region:               firstNonEmptyStr(san.Region, firstNonEmptyStr(ag.ObservedRegion, ag.Region)),
		AccessType:           string(firstAccessType(san.AccessType, ag.AccessType)),
		AccessTypeVerified:   ag.AccessTypeVerified,
		ExperimentID:         job.ExperimentID,
		ExperimentArm:        job.ExperimentArm,
		PairID:               job.PairID,
		MeasuredAt:           san.MeasuredAt,
		ReceivedAt:           now,
		WindowStart:          san.WindowStart,
		WindowEnd:            san.WindowEnd,
		WarmupMs:             san.WarmupMs,
		DurationMs:           san.DurationMs,
		Parallelism:          san.Parallelism,
		Attempts:             san.Attempts,
		Successes:            san.Successes,
		Failures:             san.Failures,
		Timeouts:             san.Timeouts,
		ConnectFailures:      san.ConnectFailures,
		Interrupted:          san.Interrupted,
		Completed:            san.Completed,
		DLAttemptedBytes:     san.DLAttemptedBytes,
		DLTransferredBytes:   san.DLTransferredBytes,
		DLDurationMs:         san.DLDurationMs,
		DLGoodputMbps:        san.DLGoodputMbps.Value,
		DLGoodputState:       string(san.DLGoodputMbps.State),
		ULAttemptedBytes:     san.ULAttemptedBytes,
		ULTransferredBytes:   san.ULTransferredBytes,
		ULDurationMs:         san.ULDurationMs,
		ULGoodputMbps:        san.ULGoodputMbps.Value,
		ULGoodputState:       string(san.ULGoodputMbps.State),
		WarmupBytes:          san.WarmupBytes,
		ProbeBytes:           san.ProbeBytes,
		InterruptedBytes:     san.InterruptedBytes,
		EstimatedWireBytes:   san.EstimatedWireBytes,
		ConnectMs:            san.ConnectMs.Value,
		ConnectState:         string(san.ConnectMs.State),
		RTTP50Ms:             san.RTTP50Ms.Value,
		RTTP50State:          string(san.RTTP50Ms.State),
		RTTP95Ms:             san.RTTP95Ms.Value,
		RTTP95State:          string(san.RTTP95Ms.State),
		RTTP99Ms:             san.RTTP99Ms.Value,
		RTTP99State:          string(san.RTTP99Ms.State),
		LoadedRTTMs:          san.LoadedRTTMs.Value,
		LoadedRTTState:       string(san.LoadedRTTMs.State),
		JitterMs:             san.JitterMs.Value,
		JitterState:          string(san.JitterMs.State),
		PacketLossRate:       san.PacketLossRate.Value,
		PacketLossState:      string(san.PacketLossRate.State),
		RetransRate:          san.RetransmissionRate.Value,
		RetransState:         string(san.RetransmissionRate.State),
		CancelReason:         san.CancelReason,
		ValidationStatus:     rep.Status,
		ValidationFlags:      rep.Flags,
	}

	attemptRecs := make([]storage.BenchmarkAttemptRecord, 0, len(san.AttemptRecords))
	for _, a := range san.AttemptRecords {
		attID := a.AttemptID
		if strings.TrimSpace(attID) == "" {
			attID = fmt.Sprintf("%s-%d", san.ResultID, a.Seq)
		}
		attemptRecs = append(attemptRecs, storage.BenchmarkAttemptRecord{
			AttemptID:        attID,
			ResultID:         san.ResultID,
			JobID:            job.JobID,
			Seq:              a.Seq,
			Direction:        a.Direction,
			AttemptedBytes:   a.AttemptedBytes,
			TransferredBytes: a.TransferredBytes,
			WarmupMs:         a.WarmupMs,
			DurationMs:       a.DurationMs,
			ConnectMs:        a.ConnectMs,
			RTTMs:            a.RTTMs,
			GoodputMbps:      a.GoodputMbps,
			Succeeded:        a.Succeeded,
			TimedOut:         a.TimedOut,
			ConnectFailed:    a.ConnectFailed,
			Interrupted:      a.Interrupted,
			ErrorCode:        a.ErrorCode,
			RecordedAt:       a.RecordedAt,
		})
	}

	totalBytes, _ := benchmark.TotalAccountedAppBytes(san)
	toState := "completed"
	if san.Successes == 0 || strings.TrimSpace(san.CancelReason) != "" {
		toState = "failed"
	}

	replayed, conflict, stateConflict, err := h.Store.CompleteBenchmarkJobWithResult(
		rec, attemptRecs, job.LeaseToken, job.AllowMultiResult, toState, totalBytes, now, san.CancelReason,
	)
	if conflict || stateConflict {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if replayed {
		writeJSONStatus(w, http.StatusOK, map[string]any{
			"ok":                true,
			"idempotent_replay": true,
			"result_id":         rec.ResultID,
		})
		return
	}

	if h.Scheduler != nil {
		h.Scheduler.RecordJobOutcome(job.EndpointID, toState == "failed", totalBytes)
	}
	_, _ = RefreshAggregates(h.Store, aggregate.DefaultOptions(), now)

	writeJSONStatus(w, http.StatusCreated, map[string]any{
		"ok":                  true,
		"result_id":           rec.ResultID,
		"job_state":           toState,
		"path_classification": rec.PathClassification,
		"validation_status":   rep.Status,
		"validation_flags":    rep.Flags,
	})
}

func firstNonEmptyStr(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

func firstAccessType(a benchmark.AccessType, b string) benchmark.AccessType {
	if a != "" && a != benchmark.AccessUnknown {
		return a
	}
	return benchmark.AccessType(b)
}

func writeJSONStatus(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSONStatus(w, code, map[string]any{"ok": false, "error": msg})
}
