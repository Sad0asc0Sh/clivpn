package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/benchmark/endpoint"
)

// JobSpec is the panel-issued specification for one predefined benchmark job.
// Arbitrary shell commands or destination URLs are structurally disallowed.
type JobSpec struct {
	JobID                string                       `json:"job_id"`
	LeaseToken           string                       `json:"lease_token,omitempty"`
	AgentID              string                       `json:"agent_id"`
	EndpointID           string                       `json:"endpoint_id"`
	JobKind              benchmark.JobKind            `json:"job_kind"`
	WorkloadID           string                       `json:"workload_id"`
	WorkloadVersion      string                       `json:"workload_version"`
	Params               benchmark.JobParams          `json:"params"`
	ByteBudget           int64                        `json:"byte_budget,omitempty"`
	NodeID               string                       `json:"node_id,omitempty"`
	InboundID            int                          `json:"inbound_id,omitempty"`
	ConfigRevision       string                       `json:"config_revision,omitempty"`
	Protocol             string                       `json:"protocol,omitempty"`
	Transport            string                       `json:"transport,omitempty"`
	Security             string                       `json:"security,omitempty"`
	CoreVersion          string                       `json:"core_version,omitempty"`
	ClientVersion        string                       `json:"client_version,omitempty"`
	Region               string                       `json:"region,omitempty"`
	AccessType           benchmark.AccessType         `json:"access_type,omitempty"`
	PathClassification   benchmark.PathClassification `json:"path_classification,omitempty"`
	AgentNetworkIdentity string                       `json:"agent_network_identity,omitempty"`
	CorroborationToken   string                       `json:"corroboration_token,omitempty"`
	ExperimentID         string                       `json:"experiment_id,omitempty"`
	ExperimentArm        string                       `json:"experiment_arm,omitempty"`
	PairID               string                       `json:"pair_id,omitempty"`
	EvidenceSource       benchmark.EvidenceSource     `json:"evidence_source,omitempty"`
}

// RunnerConfig bounds what endpoints and resources a Runner may touch.
type RunnerConfig struct {
	Allowlist            *endpoint.Allowlist
	EndpointToken        string
	HTTPClient           *http.Client
	AgentVersion         string
	MaxJobBytes          int64
	PathClassification   benchmark.PathClassification
	AgentNetworkIdentity string
	Now                  func() time.Time
}

// Runner executes predefined, bounded benchmark workloads strictly against an
// allowlisted endpoint.
type Runner struct {
	cfg   RunnerConfig
	hc    *http.Client
	nowFn func() time.Time
}

// NewRunner constructs a benchmark job runner enforcing no-redirect and byte caps.
func NewRunner(cfg RunnerConfig) (*Runner, error) {
	if cfg.Allowlist == nil {
		return nil, fmt.Errorf("endpoint allowlist is required")
	}
	if cfg.MaxJobBytes <= 0 {
		cfg.MaxJobBytes = 128 << 20
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	hc := endpoint.NoRedirectClient(cfg.HTTPClient)
	if hc.Timeout <= 0 {
		hc.Timeout = 60 * time.Second
	}
	return &Runner{
		cfg:   cfg,
		hc:    hc,
		nowFn: cfg.Now,
	}, nil
}

type syntheticPatternReader struct {
	rem  int64
	slab []byte
	pos  int
}

func newSyntheticReader(n int64) *syntheticPatternReader {
	slab := make([]byte, 32<<10)
	for i := range slab {
		slab[i] = byte((i*31 + 17) & 0xff)
	}
	return &syntheticPatternReader{rem: n, slab: slab}
}

func (r *syntheticPatternReader) Read(p []byte) (int, error) {
	if r.rem <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > r.rem {
		p = p[:r.rem]
	}
	n := copy(p, r.slab[r.pos:])
	r.pos += n
	if r.pos >= len(r.slab) {
		r.pos = 0
	}
	r.rem -= int64(n)
	return n, nil
}

// ExecuteJob runs one bounded predefined benchmark job and builds a
// server-verifiable ResultSubmission.
func (r *Runner) ExecuteJob(ctx context.Context, spec JobSpec) (benchmark.ResultSubmission, error) {
	if !spec.JobKind.Valid() {
		return benchmark.ResultSubmission{}, fmt.Errorf("unsupported job_kind %q", spec.JobKind)
	}
	if strings.TrimSpace(spec.JobID) == "" || strings.TrimSpace(spec.AgentID) == "" {
		return benchmark.ResultSubmission{}, fmt.Errorf("job_id and agent_id are required")
	}
	epURL, epEntry, err := r.cfg.Allowlist.Resolve(spec.EndpointID, endpoint.PathRTT)
	if err != nil {
		return benchmark.ResultSubmission{}, err
	}
	_ = epURL

	timeout := benchmark.SafeDurationMs(spec.Params.TimeoutMs, 5*time.Minute)
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	jobCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	parallelism := spec.Params.Parallelism
	if parallelism <= 0 {
		parallelism = 1
	}
	if parallelism > 4 {
		parallelism = 4
	}
	dlBytes := spec.Params.DownloadBytes
	ulBytes := spec.Params.UploadBytes
	if dlBytes < 0 || ulBytes < 0 {
		return benchmark.ResultSubmission{}, fmt.Errorf("negative transfer bytes requested")
	}
	if epEntry.MaxDownloadBytes > 0 && dlBytes > epEntry.MaxDownloadBytes {
		return benchmark.ResultSubmission{}, fmt.Errorf("requested download_bytes %d exceeds endpoint max %d", dlBytes, epEntry.MaxDownloadBytes)
	}
	if epEntry.MaxUploadBytes > 0 && ulBytes > epEntry.MaxUploadBytes {
		return benchmark.ResultSubmission{}, fmt.Errorf("requested upload_bytes %d exceeds endpoint max %d", ulBytes, epEntry.MaxUploadBytes)
	}

	probeCount := spec.Params.ProbeCount
	if probeCount <= 0 {
		if spec.JobKind == benchmark.JobGamingQuality {
			probeCount = 20
		} else {
			probeCount = 10
		}
	}
	if probeCount > 100 {
		probeCount = 100
	}

	var estWarmupBytes int64
	if (spec.JobKind == benchmark.JobDownload || spec.JobKind == benchmark.JobCombinedSpeed) && dlBytes > 0 && spec.Params.WarmupMs > 0 {
		wb := dlBytes / 8
		if wb > 256<<10 {
			wb = 256 << 10
		}
		if wb > 4096 {
			estWarmupBytes = wb
		}
	}
	plannedProbes := 0
	if spec.JobKind == benchmark.JobRTT || spec.JobKind == benchmark.JobCombinedSpeed || spec.JobKind == benchmark.JobGamingQuality {
		plannedProbes += probeCount
	}
	if spec.Params.MeasureLoadedRTT && (dlBytes > 0 || ulBytes > 0) {
		plannedProbes += 16
	}
	estProbeBytes, okProbe := benchmark.SafeMulInt64(int64(plannedProbes), benchmark.ApproxProbeBytesPerRTT)
	totalTransferReq, okXfer := benchmark.SafeAddInt64(dlBytes, ulBytes)
	totalWithWarmup, okWarm := benchmark.SafeAddInt64(totalTransferReq, estWarmupBytes)
	totalPlannedBytes, okAll := benchmark.SafeAddInt64(totalWithWarmup, estProbeBytes)
	if !okProbe || !okXfer || !okWarm || !okAll {
		return benchmark.ResultSubmission{}, fmt.Errorf("requested benchmark byte budget overflow")
	}
	if totalPlannedBytes > r.cfg.MaxJobBytes {
		return benchmark.ResultSubmission{}, fmt.Errorf("requested bytes %d (incl warmup=%d probes=%d) exceed agent max_job_bytes %d",
			totalPlannedBytes, estWarmupBytes, estProbeBytes, r.cfg.MaxJobBytes)
	}
	if spec.ByteBudget > 0 && totalPlannedBytes > spec.ByteBudget {
		return benchmark.ResultSubmission{}, fmt.Errorf("requested bytes %d (incl warmup=%d probes=%d) exceed job byte_budget %d",
			totalPlannedBytes, estWarmupBytes, estProbeBytes, spec.ByteBudget)
	}

	workloadVer := strings.TrimSpace(spec.WorkloadVersion)
	if workloadVer == "" {
		workloadVer = benchmark.DefaultWorkloadVersion
	}
	src := spec.EvidenceSource
	if src == "" {
		src = benchmark.SourceActiveBenchmark
	}
	resID, err := GenerateID("res")
	if err != nil {
		return benchmark.ResultSubmission{}, err
	}

	winStart := r.nowFn().UTC()
	var (
		mu                 sync.Mutex
		attempts           []benchmark.AttemptRecord
		connectMs          []float64
		rttSamples         []float64
		loadedRTT          []float64
		dlAttBytes         int64
		dlXferBytes        int64
		dlDur              time.Duration
		ulAttBytes         int64
		ulXferBytes        int64
		ulDur              time.Duration
		warmupBytes        int64
		probeBytes         int64
		interruptedBytes   int64
		endpointInstanceID string
		instanceMismatch   bool
		observedCorrToken  string
		seq                int
		cancelWhy          string
	)
	recordAttempt := func(rec benchmark.AttemptRecord) {
		mu.Lock()
		defer mu.Unlock()
		seq++
		rec.Seq = seq
		if rec.AttemptID == "" {
			rec.AttemptID = fmt.Sprintf("%s-%d", resID, seq)
		}
		attempts = append(attempts, rec)
	}
	recordConnect := func(ms float64) {
		if ms >= 0 {
			mu.Lock()
			connectMs = append(connectMs, ms)
			mu.Unlock()
		}
	}
	recordInstance := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" {
			return
		}
		mu.Lock()
		if endpointInstanceID == "" {
			endpointInstanceID = id
		} else if endpointInstanceID != id {
			instanceMismatch = true
			if cancelWhy == "" {
				cancelWhy = "endpoint_instance_mismatch"
			}
		}
		mu.Unlock()
	}
	recordCorroboration := func(proof string) {
		proof = strings.TrimSpace(proof)
		if proof == "" {
			return
		}
		mu.Lock()
		if observedCorrToken == "" {
			observedCorrToken = proof
		}
		mu.Unlock()
	}

	runRTTProbe := func(isLoaded bool) {
		u, _, err := r.cfg.Allowlist.Resolve(spec.EndpointID, endpoint.PathRTT)
		if err != nil {
			recordAttempt(benchmark.AttemptRecord{Direction: "rtt", ErrorCode: "allowlist_error", RecordedAt: r.nowFn().UTC()})
			return
		}
		trace, ct := newConnectTrace(r.nowFn)
		req, err := http.NewRequestWithContext(httptrace.WithClientTrace(jobCtx, trace), http.MethodGet, u.String(), nil)
		if err != nil {
			recordAttempt(benchmark.AttemptRecord{Direction: "rtt", ErrorCode: "request_build", RecordedAt: r.nowFn().UTC()})
			return
		}
		r.setEndpointJobHeaders(req, spec.JobID, spec.LeaseToken)

		t0 := r.nowFn()
		resp, err := r.hc.Do(req)
		elapsed := r.nowFn().Sub(t0)
		dialMs := ct.DialMs()
		if dialMs >= 0 {
			recordConnect(dialMs)
		}
		rec := benchmark.AttemptRecord{
			Direction:  "rtt",
			DurationMs: roundMillisNonZero(elapsed, true),
			RecordedAt: r.nowFn().UTC(),
		}
		if dialMs >= 0 {
			rec.ConnectMs = dialMs
		}
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				rec.TimedOut = true
				rec.ErrorCode = "timeout"
			} else if errors.Is(err, context.Canceled) {
				rec.Interrupted = true
				rec.ErrorCode = "canceled"
				mu.Lock()
				cancelWhy = "context_canceled"
				mu.Unlock()
			} else {
				rec.ConnectFailed = true
				rec.ErrorCode = "transport_error"
			}
			recordAttempt(rec)
			return
		}
		recordInstance(resp.Header.Get(endpoint.HeaderEndpointInstance))
		recordCorroboration(resp.Header.Get(endpoint.HeaderCorroborationProof))
		readN, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		probeCost := benchmark.ApproxProbeBytesPerRTT
		if readN > probeCost {
			probeCost = readN
		}
		mu.Lock()
		probeBytes, _ = benchmark.SafeAddInt64(probeBytes, probeCost)
		mu.Unlock()
		if resp.StatusCode != http.StatusOK {
			rec.ErrorCode = fmt.Sprintf("http_%d", resp.StatusCode)
			recordAttempt(rec)
			return
		}
		rttMs := float64(elapsed.Microseconds()) / 1000.0
		rec.RTTMs = rttMs
		rec.Succeeded = true
		rec.TransferredBytes = readN
		recordAttempt(rec)
		mu.Lock()
		if isLoaded {
			loadedRTT = append(loadedRTT, rttMs)
		} else {
			rttSamples = append(rttSamples, rttMs)
		}
		mu.Unlock()
	}

	// 1. Unloaded RTT probes (for rtt, combined_speed, gaming_quality).
	if spec.JobKind == benchmark.JobRTT || spec.JobKind == benchmark.JobCombinedSpeed || spec.JobKind == benchmark.JobGamingQuality {
		for i := 0; i < probeCount; i++ {
			if jobCtx.Err() != nil {
				cancelWhy = contextErrReason(jobCtx.Err())
				break
			}
			runRTTProbe(false)
		}
	}

	// Start optional loaded RTT background prober during transfer phases.
	var loadedCancel context.CancelFunc
	var loadedWG sync.WaitGroup
	startLoadedProber := func() {
		if !spec.Params.MeasureLoadedRTT {
			return
		}
		var lctx context.Context
		lctx, loadedCancel = context.WithCancel(jobCtx)
		loadedWG.Add(1)
		go func() {
			defer loadedWG.Done()
			ticker := time.NewTicker(40 * time.Millisecond)
			defer ticker.Stop()
			// Run one immediate loaded probe plus periodic probes while transfer runs.
			runRTTProbe(true)
			for i := 0; i < 15; i++ {
				select {
				case <-lctx.Done():
					return
				case <-ticker.C:
					runRTTProbe(true)
				}
			}
		}()
	}
	stopLoadedProber := func() {
		if loadedCancel != nil {
			loadedCancel()
			loadedWG.Wait()
			loadedCancel = nil
		}
	}

	// 2. Download phase (warmup accounted separately & discarded from steady-state goodput).
	if (spec.JobKind == benchmark.JobDownload || spec.JobKind == benchmark.JobCombinedSpeed) && dlBytes > 0 && jobCtx.Err() == nil {
		if estWarmupBytes > 0 {
			gotW, _, wInst, wProof, _ := r.singleDownload(jobCtx, spec.EndpointID, spec.JobID, spec.LeaseToken, estWarmupBytes)
			recordInstance(wInst)
			recordCorroboration(wProof)
			warmupBytes, _ = benchmark.SafeAddInt64(warmupBytes, gotW)
		}
		startLoadedProber()
		dlStart := r.nowFn()
		var wg sync.WaitGroup
		perWorker := dlBytes / int64(parallelism)
		rem := dlBytes % int64(parallelism)
		for w := 0; w < parallelism; w++ {
			want := perWorker
			if w == 0 {
				want += rem
			}
			if want <= 0 {
				continue
			}
			wg.Add(1)
			go func(n int64) {
				defer wg.Done()
				got, dialMs, instID, proof, dErr := r.singleDownload(jobCtx, spec.EndpointID, spec.JobID, spec.LeaseToken, n)
				recordInstance(instID)
				recordCorroboration(proof)
				if dialMs >= 0 {
					recordConnect(dialMs)
				}
				rec := benchmark.AttemptRecord{
					Direction:        "download",
					AttemptedBytes:   n,
					TransferredBytes: got,
					WarmupMs:         spec.Params.WarmupMs,
					RecordedAt:       r.nowFn().UTC(),
				}
				if dErr != nil {
					if errors.Is(dErr, context.DeadlineExceeded) {
						rec.TimedOut = true
						rec.ErrorCode = "timeout"
					} else if errors.Is(dErr, context.Canceled) {
						rec.Interrupted = true
						rec.ErrorCode = "canceled"
					} else if got > 0 {
						rec.Interrupted = true
						rec.ErrorCode = dErr.Error()
					} else {
						rec.ConnectFailed = true
						rec.ErrorCode = dErr.Error()
					}
				} else if got == n {
					rec.Succeeded = true
				} else {
					rec.Interrupted = true
					rec.ErrorCode = "short_read"
				}
				mu.Lock()
				dlAttBytes += n
				if rec.Succeeded {
					dlXferBytes += got
				} else if got > 0 {
					interruptedBytes, _ = benchmark.SafeAddInt64(interruptedBytes, got)
				}
				mu.Unlock()
				recordAttempt(rec)
			}(want)
		}
		wg.Wait()
		stopLoadedProber()
		if dlXferBytes > 0 {
			dlDur = normalizeTransferDuration(r.nowFn().Sub(dlStart), dlXferBytes)
		}
	}

	// 3. Upload phase.
	if (spec.JobKind == benchmark.JobUpload || spec.JobKind == benchmark.JobCombinedSpeed) && ulBytes > 0 && jobCtx.Err() == nil {
		startLoadedProber()
		ulStart := r.nowFn()
		var wg sync.WaitGroup
		perWorker := ulBytes / int64(parallelism)
		rem := ulBytes % int64(parallelism)
		for w := 0; w < parallelism; w++ {
			want := perWorker
			if w == 0 {
				want += rem
			}
			if want <= 0 {
				continue
			}
			wg.Add(1)
			go func(n int64) {
				defer wg.Done()
				confirmed, written, dialMs, instID, proof, uErr := r.singleUpload(jobCtx, spec.EndpointID, spec.JobID, spec.LeaseToken, n)
				recordInstance(instID)
				recordCorroboration(proof)
				if dialMs >= 0 {
					recordConnect(dialMs)
				}
				rec := benchmark.AttemptRecord{
					Direction:        "upload",
					AttemptedBytes:   n,
					TransferredBytes: confirmed,
					WarmupMs:         spec.Params.WarmupMs,
					RecordedAt:       r.nowFn().UTC(),
				}
				if uErr != nil {
					if errors.Is(uErr, context.DeadlineExceeded) {
						rec.TimedOut = true
						rec.ErrorCode = "timeout"
					} else if errors.Is(uErr, context.Canceled) {
						rec.Interrupted = true
						rec.ErrorCode = "canceled"
					} else {
						rec.ConnectFailed = true
						rec.ErrorCode = uErr.Error()
					}
				} else if confirmed == n {
					rec.Succeeded = true
				} else {
					rec.Interrupted = true
					rec.ErrorCode = "server_short_receive"
				}
				mu.Lock()
				ulAttBytes += n
				if rec.Succeeded {
					ulXferBytes += confirmed
				} else {
					partial := confirmed
					if written > partial {
						partial = written
					}
					if partial > 0 {
						interruptedBytes, _ = benchmark.SafeAddInt64(interruptedBytes, partial)
					}
				}
				mu.Unlock()
				recordAttempt(rec)
			}(want)
		}
		wg.Wait()
		stopLoadedProber()
		if ulXferBytes > 0 {
			ulDur = normalizeTransferDuration(r.nowFn().Sub(ulStart), ulXferBytes)
		}
	}

	winEnd := r.nowFn().UTC()
	if winEnd.Before(winStart) {
		winEnd = winStart
	}

	var totAtt, totSucc, totFail, totTO, totConnFail, totInt, totComp int
	for _, a := range attempts {
		totAtt++
		if a.Succeeded {
			totSucc++
			totComp++
		} else {
			totFail++
			if a.TimedOut {
				totTO++
			}
			if a.ConnectFailed {
				totConnFail++
			}
			if a.Interrupted {
				totInt++
			}
		}
	}

	authRel, _ := benchmark.ComputeReliability(totAtt, totSucc, totFail, totTO, totConnFail, totInt, totComp)
	dlDurMs := dlDur.Milliseconds()
	ulDurMs := ulDur.Milliseconds()
	dlMetric := benchmark.ComputeGoodputMetric(dlAttBytes, dlXferBytes, benchmark.SafeDurationMs(dlDurMs, 24*time.Hour), "download_not_measured")
	ulMetric := benchmark.ComputeGoodputMetric(ulAttBytes, ulXferBytes, benchmark.SafeDurationMs(ulDurMs, 24*time.Hour), "upload_not_measured")
	lat := benchmark.ComputeLatencyStats(connectMs, rttSamples, loadedRTT)

	if cancelWhy == "" && jobCtx.Err() != nil {
		cancelWhy = contextErrReason(jobCtx.Err())
	}

	pathClass := spec.PathClassification
	if pathClass == "" {
		pathClass = r.cfg.PathClassification
	}
	if pathClass == "" {
		pathClass = benchmark.PathUnverified
	}

	destIdent := epURL.Host
	if h := epURL.Hostname(); net.ParseIP(h) != nil {
		if p := epURL.Port(); p != "" {
			destIdent = fmt.Sprintf("endpoint:%s:%s", spec.EndpointID, p)
		} else {
			destIdent = "endpoint:" + spec.EndpointID
		}
	}

	sub := benchmark.ResultSubmission{
		SchemaVersion:        benchmark.ResultSchemaVersion,
		ResultID:             resID,
		JobID:                spec.JobID,
		LeaseToken:           spec.LeaseToken,
		AgentID:              spec.AgentID,
		EndpointID:           spec.EndpointID,
		EvidenceSource:       src,
		GoodputKind:          benchmark.GoodputApplication,
		PathClassification:   pathClass,
		TrustLevel:           benchmark.DeriveTrustLevel(src, pathClass),
		AgentNetworkIdentity: firstNonEmpty(spec.AgentNetworkIdentity, r.cfg.AgentNetworkIdentity),
		DestinationIdentity:  destIdent,
		EndpointInstanceID:   endpointInstanceID,
		ConnectionContext:    fmt.Sprintf("tls_http:%s", epURL.Scheme),
		CorroborationToken:   firstNonEmpty(observedCorrToken, spec.CorroborationToken),
		NodeID:               spec.NodeID,
		InboundID:            spec.InboundID,
		ConfigRevision:       spec.ConfigRevision,
		Protocol:             spec.Protocol,
		Transport:            spec.Transport,
		Security:             spec.Security,
		CoreVersion:          spec.CoreVersion,
		ClientVersion:        firstNonEmpty(spec.ClientVersion, r.cfg.AgentVersion),
		WorkloadID:           spec.WorkloadID,
		WorkloadVersion:      workloadVer,
		Region:               spec.Region,
		AccessType:           spec.AccessType,
		ExperimentID:         spec.ExperimentID,
		ExperimentArm:        spec.ExperimentArm,
		PairID:               spec.PairID,

		MeasuredAt:   winEnd,
		WindowStart:  winStart,
		WindowEnd:    winEnd,
		WarmupMs:     spec.Params.WarmupMs,
		DurationMs:   roundMillisNonZero(winEnd.Sub(winStart), totAtt > 0),
		Parallelism:  parallelism,
		CancelReason: cancelWhy,

		Attempts:        totAtt,
		Successes:       totSucc,
		Failures:        totFail,
		Timeouts:        totTO,
		ConnectFailures: totConnFail,
		Interrupted:     totInt,
		Completed:       totComp,
		SuccessRate:     authRel,

		DLAttemptedBytes:   dlAttBytes,
		DLTransferredBytes: dlXferBytes,
		DLDurationMs:       dlDurMs,
		DLGoodputMbps:      dlMetric,

		ULAttemptedBytes:   ulAttBytes,
		ULTransferredBytes: ulXferBytes,
		ULDurationMs:       ulDurMs,
		ULGoodputMbps:      ulMetric,

		WarmupBytes:      warmupBytes,
		ProbeBytes:       probeBytes,
		InterruptedBytes: interruptedBytes,

		ConnectMs:          lat.ConnectMs,
		RTTP50Ms:           lat.P50Ms,
		RTTP95Ms:           lat.P95Ms,
		RTTP99Ms:           lat.P99Ms,
		LoadedRTTMs:        lat.LoadedRTTMs,
		JitterMs:           lat.JitterMs,
		JitterDefinition:   lat.JitterDefinition,
		PacketLossRate:     lat.PacketLossRate,
		RetransmissionRate: lat.RetransmissionRate,
		AttemptRecords:     attempts,
	}
	sub.MeasurementClass = benchmark.ClassifyMeasurement(sub)
	if appTot, ok := benchmark.TotalAccountedAppBytes(sub); ok && appTot > 0 {
		if wb, ok := benchmark.EstimateWireBytes(appTot, totAtt); ok {
			sub.EstimatedWireBytes = wb
		}
	}
	sub.PayloadSHA256 = sub.CanonicalPayloadHash()
	if instanceMismatch {
		return sub, fmt.Errorf("endpoint instance identity changed mid-job")
	}
	return sub, nil
}

type connectTracker struct {
	mu     sync.Mutex
	starts map[string]time.Time
	dialMs float64
	nowFn  func() time.Time
}

func newConnectTrace(nowFn func() time.Time) (*httptrace.ClientTrace, *connectTracker) {
	ct := &connectTracker{
		starts: make(map[string]time.Time, 2),
		dialMs: -1,
		nowFn:  nowFn,
	}
	trace := &httptrace.ClientTrace{
		ConnectStart: func(network, addr string) {
			ct.mu.Lock()
			ct.starts[network+"|"+addr] = ct.nowFn()
			ct.mu.Unlock()
		},
		ConnectDone: func(network, addr string, err error) {
			ct.mu.Lock()
			st, ok := ct.starts[network+"|"+addr]
			delete(ct.starts, network+"|"+addr)
			if err == nil && ok && !st.IsZero() {
				ct.dialMs = float64(ct.nowFn().Sub(st).Microseconds()) / 1000.0
			}
			ct.mu.Unlock()
		},
	}
	return trace, ct
}

func (ct *connectTracker) DialMs() float64 {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	return ct.dialMs
}

// setEndpointAuth attaches Bearer token authentication for controlled endpoints.
func (r *Runner) setEndpointAuth(req *http.Request) {
	if r.cfg.EndpointToken != "" {
		req.Header.Set("Authorization", "Bearer "+r.cfg.EndpointToken)
	}
}

func (r *Runner) setEndpointJobHeaders(req *http.Request, jobID, leaseToken string) {
	r.setEndpointAuth(req)
	if strings.TrimSpace(jobID) != "" {
		req.Header.Set(endpoint.HeaderJobID, strings.TrimSpace(jobID))
	}
	if strings.TrimSpace(leaseToken) != "" {
		req.Header.Set(endpoint.HeaderLeaseToken, strings.TrimSpace(leaseToken))
	}
}

func (r *Runner) singleDownload(ctx context.Context, endpointID, jobID, leaseToken string, numBytes int64) (int64, float64, string, string, error) {
	u, _, err := r.cfg.Allowlist.Resolve(endpointID, endpoint.PathDownload)
	if err != nil {
		return 0, -1, "", "", err
	}
	q := u.Query()
	q.Set("bytes", fmt.Sprintf("%d", numBytes))
	u.RawQuery = q.Encode()

	trace, ct := newConnectTrace(r.nowFn)
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, u.String(), nil)
	if err != nil {
		return 0, ct.DialMs(), "", "", err
	}
	r.setEndpointJobHeaders(req, jobID, leaseToken)

	resp, err := r.hc.Do(req)
	dialMs := ct.DialMs()
	if err != nil {
		return 0, dialMs, "", "", err
	}
	defer resp.Body.Close()
	instID := resp.Header.Get(endpoint.HeaderEndpointInstance)
	proof := resp.Header.Get(endpoint.HeaderCorroborationProof)
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return 0, dialMs, instID, proof, fmt.Errorf("download_http_%d", resp.StatusCode)
	}
	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, numBytes+1))
	if n > numBytes {
		return n, dialMs, instID, proof, fmt.Errorf("download_exceeded_requested_bytes")
	}
	return n, dialMs, instID, proof, err
}

func (r *Runner) singleUpload(ctx context.Context, endpointID, jobID, leaseToken string, numBytes int64) (confirmed int64, written int64, dialMs float64, instID string, proof string, err error) {
	u, _, err := r.cfg.Allowlist.Resolve(endpointID, endpoint.PathUpload)
	if err != nil {
		return 0, 0, -1, "", "", err
	}

	trace, ct := newConnectTrace(r.nowFn)
	bodyReader := newSyntheticReader(numBytes)
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodPost, u.String(), bodyReader)
	if err != nil {
		return 0, 0, ct.DialMs(), "", "", err
	}
	req.ContentLength = numBytes
	req.Header.Set("Content-Type", "application/octet-stream")
	r.setEndpointJobHeaders(req, jobID, leaseToken)

	resp, err := r.hc.Do(req)
	dialMs = ct.DialMs()
	written = numBytes - bodyReader.rem
	if err != nil {
		return 0, written, dialMs, "", "", err
	}
	defer resp.Body.Close()
	instID = resp.Header.Get(endpoint.HeaderEndpointInstance)
	proof = resp.Header.Get(endpoint.HeaderCorroborationProof)
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if resp.StatusCode != http.StatusOK {
		return 0, written, dialMs, instID, proof, fmt.Errorf("upload_http_%d", resp.StatusCode)
	}
	var ack struct {
		OK            bool  `json:"ok"`
		ReceivedBytes int64 `json:"received_bytes"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(raw), &ack); err != nil || !ack.OK {
		return 0, written, dialMs, instID, proof, fmt.Errorf("invalid_upload_ack")
	}
	confirmed = ack.ReceivedBytes
	if confirmed > numBytes {
		confirmed = numBytes
	}
	if confirmed < 0 {
		confirmed = 0
	}
	return confirmed, written, dialMs, instID, proof, nil
}

func roundMillisNonZero(d time.Duration, forceMin bool) int64 {
	if d <= 0 {
		if forceMin {
			return 1
		}
		return 0
	}
	ms := d.Milliseconds()
	if ms == 0 && forceMin {
		return 1
	}
	return ms
}

func normalizeTransferDuration(d time.Duration, transferred int64) time.Duration {
	if transferred > 0 && d < time.Millisecond {
		return time.Millisecond
	}
	return d
}

func contextErrReason(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	if errors.Is(err, context.Canceled) {
		return "canceled"
	}
	return err.Error()
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
