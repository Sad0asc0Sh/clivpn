package endpoint

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// HeaderEndpointInstance is emitted by controlled benchmark endpoints to allow
// independent corroboration of destination service instance identity.
const (
	HeaderEndpointInstance   = "X-CLIVPN-Endpoint-Instance"
	HeaderJobID              = "X-CLIVPN-Job-ID"
	HeaderLeaseToken         = "X-CLIVPN-Lease-Token"
	HeaderCorroborationProof = "X-CLIVPN-Corroboration-Proof"
)

// Config bounds a controlled benchmark endpoint's auth, concurrency, transfer
// sizes, request rate, and daily byte budget.
type Config struct {
	EndpointID          string
	InstanceID          string
	CorroborationSecret string
	Listen              string
	TokenHashes         []string
	MaxConcurrency      int
	MaxDownloadBytes    int64
	MaxUploadBytes      int64
	DailyBudgetBytes    int64
	RateLimitPerMin     int
	RequestTimeout      time.Duration
	Now                 func() time.Time
}

// DefaultConfig returns conservative default bounds for a controlled endpoint.
func DefaultConfig() Config {
	return Config{
		MaxConcurrency:   4,
		MaxDownloadBytes: 64 << 20,
		MaxUploadBytes:   64 << 20,
		DailyBudgetBytes: 2048 << 20,
		RateLimitPerMin:  120,
		RequestTimeout:   60 * time.Second,
		Now:              time.Now,
	}
}

// ServerMetrics exposes bounded self-observability counters without storing
// client traffic or IPs.
type ServerMetrics struct {
	EndpointID          string `json:"endpoint_id"`
	InstanceID          string `json:"instance_id"`
	ActiveConcurrency   int64  `json:"active_concurrency"`
	MaxConcurrency      int    `json:"max_concurrency"`
	DailyBudgetDay      string `json:"daily_budget_day"`
	DailyBytesUsed      int64  `json:"daily_bytes_used"`
	DailyBudgetBytes    int64  `json:"daily_budget_bytes"`
	TotalDownloadBytes  int64  `json:"total_download_bytes"`
	TotalUploadBytes    int64  `json:"total_upload_bytes"`
	HealthRequests      int64  `json:"health_requests"`
	RTTRequests         int64  `json:"rtt_requests"`
	RejectedAuth        int64  `json:"rejected_auth"`
	RejectedRateLimit   int64  `json:"rejected_rate_limit"`
	RejectedBudget      int64  `json:"rejected_budget"`
	RejectedConcurrency int64  `json:"rejected_concurrency"`
	RejectedValidation  int64  `json:"rejected_validation"`
}

// Server serves authenticated synthetic benchmark traffic strictly from memory
// without persisting uploaded bytes, proxying URLs, or touching disk files.
type Server struct {
	cfg        Config
	instanceID string
	tokenSet   []string
	sem        chan struct{}
	slab       []byte
	nowFn      func() time.Time

	rateMu     sync.Mutex
	rateWindow map[string][]time.Time

	budgetMu   sync.Mutex
	budgetDay  string
	budgetUsed int64

	activeConc    atomic.Int64
	totalDLBytes  atomic.Int64
	totalULBytes  atomic.Int64
	healthReqs    atomic.Int64
	rttReqs       atomic.Int64
	rejAuth       atomic.Int64
	rejRate       atomic.Int64
	rejBudget     atomic.Int64
	rejConc       atomic.Int64
	rejValidation atomic.Int64
}

// NewServer creates a controlled benchmark endpoint server.
func NewServer(cfg Config) (*Server, error) {
	def := DefaultConfig()
	if strings.TrimSpace(cfg.EndpointID) == "" {
		return nil, fmt.Errorf("endpoint_id is required")
	}
	if cfg.MaxConcurrency <= 0 {
		cfg.MaxConcurrency = def.MaxConcurrency
	}
	if cfg.MaxDownloadBytes <= 0 {
		cfg.MaxDownloadBytes = def.MaxDownloadBytes
	}
	if cfg.MaxUploadBytes <= 0 {
		cfg.MaxUploadBytes = def.MaxUploadBytes
	}
	if cfg.DailyBudgetBytes <= 0 {
		cfg.DailyBudgetBytes = def.DailyBudgetBytes
	}
	if cfg.RateLimitPerMin <= 0 {
		cfg.RateLimitPerMin = def.RateLimitPerMin
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = def.RequestTimeout
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	var hashes []string
	for _, h := range cfg.TokenHashes {
		clean := strings.ToLower(strings.TrimSpace(h))
		if len(clean) != 64 {
			return nil, fmt.Errorf("token_hash must be 64-char sha256 hex, got len %d", len(clean))
		}
		if _, err := hex.DecodeString(clean); err != nil {
			return nil, fmt.Errorf("invalid token_hash hex: %w", err)
		}
		hashes = append(hashes, clean)
	}
	if len(hashes) == 0 {
		return nil, fmt.Errorf("at least one authorized token_hash is required")
	}

	// Deterministic 64 KiB synthetic payload slab generated once in memory.
	// Uses a non-uniform pattern so incompressible/real-payload assumptions are
	// not trivially defeated while performing zero disk I/O.
	slab := make([]byte, 64<<10)
	var x uint64 = 0x9e3779b97f4a7c15
	for i := range slab {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		slab[i] = byte(x)
	}

	instID := strings.TrimSpace(cfg.InstanceID)
	if instID == "" {
		var rnd [4]byte
		_, _ = rand.Read(rnd[:])
		instID = cfg.EndpointID + "-" + hex.EncodeToString(rnd[:])
	}

	return &Server{
		cfg:        cfg,
		instanceID: instID,
		tokenSet:   hashes,
		sem:        make(chan struct{}, cfg.MaxConcurrency),
		slab:       slab,
		nowFn:      cfg.Now,
		rateWindow: make(map[string][]time.Time),
		budgetDay:  cfg.Now().UTC().Format("2006-01-02"),
	}, nil
}

func (s *Server) authenticate(r *http.Request) (string, bool) {
	hdr := r.Header.Get("Authorization")
	if !strings.HasPrefix(hdr, "Bearer ") {
		return "", false
	}
	tok := strings.TrimPrefix(hdr, "Bearer ")
	if tok == "" {
		return "", false
	}
	sum := sha256.Sum256([]byte(tok))
	presented := hex.EncodeToString(sum[:])

	matched := false
	matchedHash := ""
	for _, expected := range s.tokenSet {
		if subtle.ConstantTimeCompare([]byte(presented), []byte(expected)) == 1 {
			matched = true
			matchedHash = expected
		}
	}
	return matchedHash, matched
}

func (s *Server) allowRate(clientKey string, now time.Time) bool {
	cutoff := now.Add(-time.Minute)
	s.rateMu.Lock()
	defer s.rateMu.Unlock()

	hist := s.rateWindow[clientKey]
	kept := hist[:0]
	for _, ts := range hist {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= s.cfg.RateLimitPerMin {
		s.rateWindow[clientKey] = kept
		return false
	}
	kept = append(kept, now)
	s.rateWindow[clientKey] = kept
	return true
}

func (s *Server) reserveBudget(n int64, now time.Time) (remaining int64, ok bool) {
	if n < 0 {
		return 0, false
	}
	day := now.UTC().Format("2006-01-02")
	s.budgetMu.Lock()
	defer s.budgetMu.Unlock()
	if s.budgetDay != day {
		s.budgetDay = day
		s.budgetUsed = 0
	}
	if s.budgetUsed+n > s.cfg.DailyBudgetBytes {
		return s.cfg.DailyBudgetBytes - s.budgetUsed, false
	}
	s.budgetUsed += n
	return s.cfg.DailyBudgetBytes - s.budgetUsed, true
}

func (s *Server) refundUnusedBudget(unused int64, now time.Time) {
	if unused <= 0 {
		return
	}
	day := now.UTC().Format("2006-01-02")
	s.budgetMu.Lock()
	defer s.budgetMu.Unlock()
	if s.budgetDay != day {
		return
	}
	s.budgetUsed -= unused
	if s.budgetUsed < 0 {
		s.budgetUsed = 0
	}
}

func (s *Server) addActualBytesBudget(n int64, now time.Time) bool {
	if n <= 0 {
		return true
	}
	day := now.UTC().Format("2006-01-02")
	s.budgetMu.Lock()
	defer s.budgetMu.Unlock()
	if s.budgetDay != day {
		s.budgetDay = day
		s.budgetUsed = 0
	}
	if s.budgetUsed+n > s.cfg.DailyBudgetBytes {
		return false
	}
	s.budgetUsed += n
	return true
}

func (s *Server) dailyRemaining(now time.Time) (day string, used, remaining int64) {
	day = now.UTC().Format("2006-01-02")
	s.budgetMu.Lock()
	defer s.budgetMu.Unlock()
	if s.budgetDay != day {
		return day, 0, s.cfg.DailyBudgetBytes
	}
	rem := s.cfg.DailyBudgetBytes - s.budgetUsed
	if rem < 0 {
		rem = 0
	}
	return day, s.budgetUsed, rem
}

func (s *Server) InstanceID() string { return s.instanceID }

// Metrics returns a consistent snapshot of endpoint resource usage.
func (s *Server) Metrics() ServerMetrics {
	day, used, _ := s.dailyRemaining(s.nowFn())
	return ServerMetrics{
		EndpointID:          s.cfg.EndpointID,
		InstanceID:          s.instanceID,
		ActiveConcurrency:   s.activeConc.Load(),
		MaxConcurrency:      s.cfg.MaxConcurrency,
		DailyBudgetDay:      day,
		DailyBytesUsed:      used,
		DailyBudgetBytes:    s.cfg.DailyBudgetBytes,
		TotalDownloadBytes:  s.totalDLBytes.Load(),
		TotalUploadBytes:    s.totalULBytes.Load(),
		HealthRequests:      s.healthReqs.Load(),
		RTTRequests:         s.rttReqs.Load(),
		RejectedAuth:        s.rejAuth.Load(),
		RejectedRateLimit:   s.rejRate.Load(),
		RejectedBudget:      s.rejBudget.Load(),
		RejectedConcurrency: s.rejConc.Load(),
		RejectedValidation:  s.rejValidation.Load(),
	}
}

// Handler returns the HTTP handler serving strictly the predefined benchmark paths.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(PathHealth, s.wrapProtected(false, s.handleHealth))
	mux.HandleFunc(PathRTT, s.wrapProtected(false, s.handleRTT))
	mux.HandleFunc(PathDownload, s.wrapProtected(true, s.handleDownload))
	mux.HandleFunc(PathUpload, s.wrapProtected(true, s.handleUpload))
	return mux
}

func (s *Server) wrapProtected(acquireSlot bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		now := s.nowFn()
		clientHash, ok := s.authenticate(r)
		if !ok {
			s.rejAuth.Add(1)
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if !s.allowRate(clientHash, now) {
			s.rejRate.Add(1)
			writeJSONError(w, http.StatusTooManyRequests, "rate_limit_exceeded")
			return
		}
		if acquireSlot {
			select {
			case s.sem <- struct{}{}:
				s.activeConc.Add(1)
				defer func() {
					s.activeConc.Add(-1)
					<-s.sem
				}()
			default:
				s.rejConc.Add(1)
				writeJSONError(w, http.StatusServiceUnavailable, "concurrency_limit_reached")
				return
			}
		}
		s.emitCorroborationHeaders(w, r)
		next(w, r)
	}
}

func (s *Server) computeCorroborationProof(jobID, leaseToken string) string {
	secret := strings.TrimSpace(s.cfg.CorroborationSecret)
	jobID = strings.TrimSpace(jobID)
	leaseToken = strings.TrimSpace(leaseToken)
	if secret == "" || jobID == "" || leaseToken == "" || strings.TrimSpace(s.instanceID) == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(jobID + "\n" + leaseToken + "\n" + s.instanceID))
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *Server) emitCorroborationHeaders(w http.ResponseWriter, r *http.Request) {
	if proof := s.computeCorroborationProof(r.Header.Get(HeaderJobID), r.Header.Get(HeaderLeaseToken)); proof != "" {
		w.Header().Set(HeaderCorroborationProof, proof)
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	s.healthReqs.Add(1)
	w.Header().Set(HeaderEndpointInstance, s.instanceID)
	proof := s.computeCorroborationProof(r.Header.Get(HeaderJobID), r.Header.Get(HeaderLeaseToken))
	if proof != "" {
		w.Header().Set(HeaderCorroborationProof, proof)
	}
	_, _, rem := s.dailyRemaining(s.nowFn())
	payload := map[string]any{
		"ok":                           true,
		"endpoint_id":                  s.cfg.EndpointID,
		"endpoint_instance_id":         s.instanceID,
		"max_download_bytes":           s.cfg.MaxDownloadBytes,
		"max_upload_bytes":             s.cfg.MaxUploadBytes,
		"daily_budget_remaining_bytes": rem,
		"active_concurrency":           s.activeConc.Load(),
		"max_concurrency":              s.cfg.MaxConcurrency,
	}
	if proof != "" {
		payload["corroboration_proof"] = proof
	}
	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) handleRTT(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	s.rttReqs.Add(1)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set(HeaderEndpointInstance, s.instanceID)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                   true,
		"endpoint_id":          s.cfg.EndpointID,
		"endpoint_instance_id": s.instanceID,
		"server_time_unix_ns":  s.nowFn().UnixNano(),
	})
}

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	rawBytes := strings.TrimSpace(r.URL.Query().Get("bytes"))
	if rawBytes == "" {
		s.rejValidation.Add(1)
		writeJSONError(w, http.StatusBadRequest, "missing_bytes_parameter")
		return
	}
	n, err := strconv.ParseInt(rawBytes, 10, 64)
	if err != nil || n <= 0 {
		s.rejValidation.Add(1)
		writeJSONError(w, http.StatusBadRequest, "invalid_bytes_parameter")
		return
	}
	if n > s.cfg.MaxDownloadBytes {
		s.rejValidation.Add(1)
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("requested_bytes_exceed_max:%d", s.cfg.MaxDownloadBytes))
		return
	}
	now := s.nowFn()
	if _, ok := s.reserveBudget(n, now); !ok {
		s.rejBudget.Add(1)
		writeJSONError(w, http.StatusTooManyRequests, "daily_budget_exhausted")
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
	w.Header().Set("X-CLIVPN-Bench-Bytes", strconv.FormatInt(n, 10))
	w.Header().Set(HeaderEndpointInstance, s.instanceID)
	w.WriteHeader(http.StatusOK)

	var sent int64
	slabLen := int64(len(s.slab))
	for sent < n {
		if err := r.Context().Err(); err != nil {
			break
		}
		chunk := n - sent
		if chunk > slabLen {
			chunk = slabLen
		}
		nw, err := w.Write(s.slab[:chunk])
		sent += int64(nw)
		if err != nil {
			break
		}
	}
	s.totalDLBytes.Add(sent)
	if sent < n {
		s.refundUnusedBudget(n-sent, now)
	}
}

func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	now := s.nowFn()
	_, _, rem := s.dailyRemaining(now)
	if rem <= 0 {
		s.rejBudget.Add(1)
		writeJSONError(w, http.StatusTooManyRequests, "daily_budget_exhausted")
		return
	}
	if r.ContentLength > s.cfg.MaxUploadBytes {
		s.rejValidation.Add(1)
		writeJSONError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("upload_exceeds_max_bytes:%d", s.cfg.MaxUploadBytes))
		return
	}
	if r.ContentLength > rem {
		s.rejBudget.Add(1)
		writeJSONError(w, http.StatusTooManyRequests, "daily_budget_exhausted")
		return
	}

	readCap := s.cfg.MaxUploadBytes
	budgetTight := false
	if rem < readCap {
		readCap = rem
		budgetTight = true
	}

	// Enforce strict upload byte limit and remaining daily budget before consuming body.
	r.Body = http.MaxBytesReader(w, r.Body, readCap)
	start := s.nowFn()
	n, err := io.Copy(io.Discard, r.Body)
	if n > 0 {
		s.totalULBytes.Add(n)
	}
	if err != nil {
		if n > 0 {
			_ = s.addActualBytesBudget(n, now)
		}
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			if budgetTight {
				s.rejBudget.Add(1)
				writeJSONError(w, http.StatusTooManyRequests, "daily_budget_exhausted")
				return
			}
			s.rejValidation.Add(1)
			writeJSONError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("upload_exceeds_max_bytes:%d", s.cfg.MaxUploadBytes))
			return
		}
		writeJSONError(w, http.StatusBadRequest, "upload_read_error")
		return
	}
	if !s.addActualBytesBudget(n, now) {
		s.rejBudget.Add(1)
		writeJSONError(w, http.StatusTooManyRequests, "daily_budget_exhausted")
		return
	}
	durMs := s.nowFn().Sub(start).Milliseconds()
	if durMs < 0 {
		durMs = 0
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set(HeaderEndpointInstance, s.instanceID)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                   true,
		"endpoint_id":          s.cfg.EndpointID,
		"endpoint_instance_id": s.instanceID,
		"received_bytes":       n,
		"duration_ms":          durMs,
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"ok": false, "error": msg})
}
