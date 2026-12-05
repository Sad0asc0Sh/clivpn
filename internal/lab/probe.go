package lab

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/benchmark/agent"
	"clivpn/internal/benchmark/endpoint"
	"clivpn/internal/capability"
	"golang.org/x/net/proxy"
)

// ProbeConfig configures a local air-gapped end-to-end tunnel probe running
// inside `--network=container:<coreCID>` against a server core listening on ServerAddr.
type ProbeConfig struct {
	CoreFamily       capability.CoreFamily
	CoreBinaryPath   string
	ServerAddr       string
	SocksAddr        string
	ClientConfigPath string
	EndpointID       string
	DownloadBytes    int64
	UploadBytes      int64
	ProbeCount       int
	ReadyTimeout     time.Duration
}

// ProbeResult captures real application-layer goodput, RTT, loaded RTT, IPDV
// jitter, and endpoint instance corroboration measured through the live tunnel.
type ProbeResult struct {
	Ready              bool    `json:"ready"`
	ServerDialMs       float64 `json:"server_dial_ms"`
	ClientReady        bool    `json:"client_ready"`
	TunnelVerified     bool    `json:"tunnel_verified"`
	EndpointInstanceID string  `json:"endpoint_instance_id,omitempty"`

	DownloadAttemptedBytes   int64   `json:"download_attempted_bytes"`
	DownloadTransferredBytes int64   `json:"download_transferred_bytes"`
	DownloadDurationMs       int64   `json:"download_duration_ms"`
	DownloadGoodputMbps      float64 `json:"download_goodput_mbps"`

	UploadAttemptedBytes   int64   `json:"upload_attempted_bytes"`
	UploadTransferredBytes int64   `json:"upload_transferred_bytes"`
	UploadDurationMs       int64   `json:"upload_duration_ms"`
	UploadGoodputMbps      float64 `json:"upload_goodput_mbps"`

	ConnectMs         float64                    `json:"connect_ms"`
	RTTP50Ms          float64                    `json:"rtt_p50_ms"`
	RTTP95Ms          float64                    `json:"rtt_p95_ms"`
	RTTP99Ms          float64                    `json:"rtt_p99_ms"`
	LoadedRTTMs       float64                    `json:"loaded_rtt_ms"`
	LoadedRTTMeasured bool                       `json:"loaded_rtt_measured"`
	JitterMs          float64                    `json:"jitter_ms"`
	MeasurementClass  benchmark.MeasurementClass `json:"measurement_class,omitempty"`
	SmokeTestOnly     bool                       `json:"smoke_test_only"`

	Attempts       int    `json:"attempts"`
	Successes      int    `json:"successes"`
	Failures       int    `json:"failures"`
	Error          string `json:"error,omitempty"`
	CoreClientLogs string `json:"core_client_logs,omitempty"`
}

// RunInternalProbe executes an air-gapped loopback proxy traversal check inside
// the shared container network namespace (`lo` only):
// client HTTP -> SOCKS5 (client core) -> server core -> in-memory endpoint.Server.
func RunInternalProbe(ctx context.Context, cfg ProbeConfig) (ProbeResult, error) {
	var out ProbeResult
	if cfg.ReadyTimeout <= 0 {
		cfg.ReadyTimeout = 5 * time.Second
	}
	if cfg.DownloadBytes <= 0 {
		cfg.DownloadBytes = 64 << 10
	}
	if cfg.UploadBytes <= 0 {
		cfg.UploadBytes = 32 << 10
	}
	if cfg.ProbeCount <= 0 {
		cfg.ProbeCount = 6
	}
	if cfg.EndpointID == "" {
		cfg.EndpointID = "ep-lab-loopback"
	}

	if err := ensureLoopbackAddr(cfg.ServerAddr); err != nil {
		out.Error = err.Error()
		return out, err
	}
	if err := ensureLoopbackAddr(cfg.SocksAddr); err != nil {
		out.Error = err.Error()
		return out, err
	}
	if strings.TrimSpace(cfg.CoreBinaryPath) == "" || strings.TrimSpace(cfg.ClientConfigPath) == "" {
		out.Error = "core binary path and client config path are required"
		return out, fmt.Errorf("%s", out.Error)
	}

	// 1. Wait for server core TCP listener on 127.0.0.1:<ServerPort>.
	srvDialMs, err := pollTCPReady(ctx, cfg.ServerAddr, cfg.ReadyTimeout)
	if err != nil {
		out.Error = err.Error()
		return out, err
	}
	out.Ready = true
	out.ServerDialMs = srvDialMs

	// 2. Start in-memory controlled benchmark endpoint on 127.0.0.1:0.
	tok := randomHex(16)
	instID := "lab-inst-" + randomHex(6)
	epSrv, err := endpoint.NewServer(endpoint.Config{
		EndpointID:       cfg.EndpointID,
		InstanceID:       instID,
		TokenHashes:      []string{agent.HashToken(tok)},
		MaxConcurrency:   4,
		MaxDownloadBytes: cfg.DownloadBytes + (1 << 20),
		MaxUploadBytes:   cfg.UploadBytes + (1 << 20),
		DailyBudgetBytes: 64 << 20,
		RateLimitPerMin:  600,
		RequestTimeout:   30 * time.Second,
	})
	if err != nil {
		out.Error = err.Error()
		return out, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		out.Error = err.Error()
		return out, err
	}
	httpSrv := &http.Server{Handler: epSrv.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = httpSrv.Serve(ln) }()
	defer func() {
		sctx, scancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = httpSrv.Shutdown(sctx)
		scancel()
	}()
	baseURL := "http://" + ln.Addr().String()

	// 3. Start isolated client core inside the same loopback netns and wait for SOCKS5 listener.
	clientSup, err := StartSupervisedProcess(ctx, cfg.CoreBinaryPath, []string{"run", "-c", cfg.ClientConfigPath}, "/tmp", 200)
	if err != nil {
		out.Error = fmt.Sprintf("start client core: %v", err)
		return out, err
	}
	defer func() { _ = clientSup.Stop(500 * time.Millisecond) }()

	if err := clientSup.WaitTCPReady(ctx, cfg.SocksAddr, cfg.ReadyTimeout); err != nil {
		out.CoreClientLogs = clientSup.Logs()
		out.Error = err.Error()
		return out, err
	}
	out.ClientReady = true

	// 4. Construct SOCKS5-tunneled HTTP client so traffic genuinely traverses client->server->endpoint.Server.
	socksDialer, err := proxy.SOCKS5("tcp", cfg.SocksAddr, nil, proxy.Direct)
	if err != nil {
		out.CoreClientLogs = clientSup.Logs()
		out.Error = err.Error()
		return out, err
	}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			if cd, ok := socksDialer.(proxy.ContextDialer); ok {
				return cd.DialContext(dctx, network, addr)
			}
			return socksDialer.Dial(network, addr)
		},
		MaxIdleConnsPerHost: 4,
	}
	defer tr.CloseIdleConnections()
	hc := &http.Client{
		Timeout:   20 * time.Second,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 5. Verify tunnel /health + exact EndpointInstanceID.
	hReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+endpoint.PathHealth, nil)
	hReq.Header.Set("Authorization", "Bearer "+tok)
	hResp, err := hc.Do(hReq)
	out.Attempts++
	if err != nil {
		out.Failures++
		out.CoreClientLogs = clientSup.Logs()
		out.Error = fmt.Sprintf("tunneled /health error: %v", err)
		return out, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(hResp.Body, 4096))
	_ = hResp.Body.Close()
	gotInst := strings.TrimSpace(hResp.Header.Get(endpoint.HeaderEndpointInstance))
	if hResp.StatusCode != http.StatusOK || gotInst != instID {
		out.Failures++
		out.CoreClientLogs = clientSup.Logs()
		out.Error = fmt.Sprintf("tunneled /health mismatch status=%d inst=%q want=%q", hResp.StatusCode, gotInst, instID)
		return out, fmt.Errorf("%s", out.Error)
	}
	out.Successes++
	out.TunnelVerified = true
	out.EndpointInstanceID = gotInst

	// 6. Measure unloaded RTT + TCP connect timing + IPDV jitter.
	var rtts, loadedRTTs, connects []float64
	runOneRTT := func() (float64, error) {
		var cStart time.Time
		var dialMs = -1.0
		trace := &httptrace.ClientTrace{
			ConnectStart: func(_, _ string) { cStart = time.Now() },
			ConnectDone: func(_, _ string, cerr error) {
				if cerr == nil && !cStart.IsZero() {
					dialMs = float64(time.Since(cStart).Microseconds()) / 1000.0
				}
			},
		}
		req, _ := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, baseURL+endpoint.PathRTT, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		t0 := time.Now()
		resp, err := hc.Do(req)
		if err != nil {
			return 0, err
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return 0, fmt.Errorf("rtt status %d", resp.StatusCode)
		}
		if dialMs >= 0 {
			connects = append(connects, math.Max(0.05, dialMs))
		}
		return math.Max(0.05, float64(time.Since(t0).Microseconds())/1000.0), nil
	}

	for i := 0; i < cfg.ProbeCount; i++ {
		out.Attempts++
		ms, rErr := runOneRTT()
		if rErr != nil {
			out.Failures++
			out.Error = rErr.Error()
			out.CoreClientLogs = clientSup.Logs()
			return out, rErr
		}
		out.Successes++
		rtts = append(rtts, ms)
	}

	// 7. Download transfer + concurrent loaded RTT measurement.
	lctx, lcancel := context.WithCancel(ctx)
	var lwg sync.WaitGroup
	var lmu sync.Mutex
	lwg.Add(1)
	go func() {
		defer lwg.Done()
		for i := 0; i < 6; i++ {
			if lctx.Err() != nil {
				return
			}
			t0 := time.Now()
			req, _ := http.NewRequestWithContext(lctx, http.MethodGet, baseURL+endpoint.PathRTT, nil)
			req.Header.Set("Authorization", "Bearer "+tok)
			resp, rerr := hc.Do(req)
			if rerr == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					lmu.Lock()
					loadedRTTs = append(loadedRTTs, math.Max(0.05, float64(time.Since(t0).Microseconds())/1000.0))
					lmu.Unlock()
				}
			}
			select {
			case <-lctx.Done():
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}()

	out.Attempts++
	dlT0 := time.Now()
	dReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s%s?bytes=%d", baseURL, endpoint.PathDownload, cfg.DownloadBytes), nil)
	dReq.Header.Set("Authorization", "Bearer "+tok)
	dResp, err := hc.Do(dReq)
	if err != nil {
		lcancel()
		lwg.Wait()
		out.Failures++
		out.CoreClientLogs = clientSup.Logs()
		out.Error = fmt.Sprintf("tunneled download failed: %v", err)
		return out, err
	}
	gotDL, err := io.Copy(io.Discard, io.LimitReader(dResp.Body, cfg.DownloadBytes+1))
	_ = dResp.Body.Close()
	lcancel()
	lwg.Wait()
	if err != nil || dResp.StatusCode != http.StatusOK || gotDL != cfg.DownloadBytes {
		out.Failures++
		out.CoreClientLogs = clientSup.Logs()
		out.Error = fmt.Sprintf("tunneled download incomplete status=%d got=%d want=%d err=%v", dResp.StatusCode, gotDL, cfg.DownloadBytes, err)
		return out, fmt.Errorf("%s", out.Error)
	}
	dlMs := time.Since(dlT0).Milliseconds()
	if dlMs <= 0 {
		dlMs = 1
	}
	out.Successes++
	out.DownloadAttemptedBytes = cfg.DownloadBytes
	out.DownloadTransferredBytes = gotDL
	out.DownloadDurationMs = dlMs
	out.DownloadGoodputMbps = (float64(gotDL) * 8.0) / (float64(dlMs) * 1000.0)

	// 8. Upload transfer through tunnel.
	out.Attempts++
	ulPayload := bytes.Repeat([]byte("V"), int(cfg.UploadBytes))
	ulT0 := time.Now()
	uReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+endpoint.PathUpload, bytes.NewReader(ulPayload))
	uReq.ContentLength = cfg.UploadBytes
	uReq.Header.Set("Authorization", "Bearer "+tok)
	uResp, err := hc.Do(uReq)
	if err != nil {
		out.Failures++
		out.CoreClientLogs = clientSup.Logs()
		out.Error = fmt.Sprintf("tunneled upload failed: %v", err)
		return out, err
	}
	ackRaw, _ := io.ReadAll(io.LimitReader(uResp.Body, 4096))
	_ = uResp.Body.Close()
	var ack struct {
		OK            bool  `json:"ok"`
		ReceivedBytes int64 `json:"received_bytes"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(ackRaw), &ack); err != nil || !ack.OK || ack.ReceivedBytes != cfg.UploadBytes || uResp.StatusCode != http.StatusOK {
		out.Failures++
		out.CoreClientLogs = clientSup.Logs()
		out.Error = fmt.Sprintf("tunneled upload ack invalid status=%d ack=%s", uResp.StatusCode, string(ackRaw))
		return out, fmt.Errorf("%s", out.Error)
	}
	ulMs := time.Since(ulT0).Milliseconds()
	if ulMs <= 0 {
		ulMs = 1
	}
	out.Successes++
	out.UploadAttemptedBytes = cfg.UploadBytes
	out.UploadTransferredBytes = ack.ReceivedBytes
	out.UploadDurationMs = ulMs
	out.UploadGoodputMbps = (float64(ack.ReceivedBytes) * 8.0) / (float64(ulMs) * 1000.0)

	// 9. Summarize latencies via Milestone 2 stats helpers cleanly.
	lat := benchmark.ComputeLatencyStats(connects, rtts, loadedRTTs)
	out.ConnectMs = lat.ConnectMs.Value
	out.RTTP50Ms = lat.P50Ms.Value
	out.RTTP95Ms = lat.P95Ms.Value
	out.RTTP99Ms = lat.P99Ms.Value
	if lat.LoadedRTTMs.Usable() {
		out.LoadedRTTMs = lat.LoadedRTTMs.Value
		out.LoadedRTTMeasured = true
	} else {
		// Never copy unloaded RTT into LoadedRTTMs when no loaded samples were captured.
		out.LoadedRTTMs = 0
		out.LoadedRTTMeasured = false
	}
	out.JitterMs = lat.JitterMs.Value
	out.MeasurementClass = benchmark.ClassifyMeasurement(benchmark.ResultSubmission{
		DLTransferredBytes: out.DownloadTransferredBytes,
		DLDurationMs:       out.DownloadDurationMs,
		ULTransferredBytes: out.UploadTransferredBytes,
		ULDurationMs:       out.UploadDurationMs,
		Attempts:           out.Attempts,
	})
	out.SmokeTestOnly = out.MeasurementClass == benchmark.ClassFunctionalSmoke
	out.CoreClientLogs = clientSup.Logs()
	return out, nil
}

func ensureLoopbackAddr(addr string) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil || port == "" {
		return fmt.Errorf("%w: invalid address %q", ErrUnauthorizedDestination, addr)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("%w: non-loopback address %q forbidden", ErrUnauthorizedDestination, addr)
	}
	return nil
}

func pollTCPReady(ctx context.Context, addr string, timeout time.Duration) (float64, error) {
	deadline := time.Now().Add(timeout)
	for {
		t0 := time.Now()
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return math.Max(0.05, float64(time.Since(t0).Microseconds())/1000.0), nil
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			return 0, fmt.Errorf("%w: listener %s did not accept connections within %s (%v)", ErrRuntimeStartFailed, addr, timeout, err)
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(30 * time.Millisecond):
		}
	}
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
