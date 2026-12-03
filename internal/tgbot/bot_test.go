package tgbot

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"clivpn/internal/ai"
	"clivpn/internal/config"
	"clivpn/internal/doctor"
	"clivpn/internal/mcp"
	"clivpn/internal/remediate"
	"clivpn/internal/storage"
)

type recordedRequest struct {
	method string
	body   map[string]any
}

type mockTelegram struct {
	srv *httptest.Server
	mu  sync.Mutex
	req []recordedRequest
	hit atomic.Int32
}

func newMockTelegram(t *testing.T) *mockTelegram {
	t.Helper()
	mock := &mockTelegram{}
	mock.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mock.hit.Add(1)
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		method := strings.TrimPrefix(r.URL.Path, "/botTEST/")
		mock.mu.Lock()
		mock.req = append(mock.req, recordedRequest{method: method, body: body})
		mock.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if method == "sendMessage" {
			_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":123,"chat":{"id":42}}}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"result":true}`))
	}))
	t.Cleanup(mock.srv.Close)
	return mock
}

func (m *mockTelegram) requests() []recordedRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]recordedRequest, len(m.req))
	copy(out, m.req)
	return out
}

func newTestBot(t *testing.T, mock *mockTelegram, deps Dependencies) *Bot {
	t.Helper()
	bot, err := New(Config{
		Token: "TEST", APIBaseURL: mock.srv.URL, AdminChatIDs: []int64{42},
		Language: "en", Version: "v1.2.0",
	}, deps)
	if err != nil {
		t.Fatal(err)
	}
	return bot
}

func testStore(t *testing.T) *storage.Store {
	t.Helper()
	store, err := storage.Open(filepath.Join(t.TempDir(), "clivpn-test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func callback(data string) Update {
	return Update{UpdateID: 2, CallbackQuery: &CallbackQuery{
		ID: "callback-1", Data: data,
		Message: &Message{MessageID: 99, Chat: Chat{ID: 42}},
	}}
}

func TestNonWhitelistedChatIsStrictlyIgnored(t *testing.T) {
	mock := newMockTelegram(t)
	bot := newTestBot(t, mock, Dependencies{})
	unauthorizedMessage := Update{UpdateID: 1, Message: &Message{
		MessageID: 10, Chat: Chat{ID: 999}, Text: "/start",
	}}
	if err := bot.HandleUpdate(context.Background(), unauthorizedMessage); err != nil {
		t.Fatal(err)
	}
	unauthorizedCallback := callback("matrix")
	unauthorizedCallback.CallbackQuery.Message.Chat.ID = 999
	if err := bot.HandleUpdate(context.Background(), unauthorizedCallback); err != nil {
		t.Fatal(err)
	}
	if hits := mock.hit.Load(); hits != 0 {
		t.Fatalf("unauthorized updates caused %d Bot API calls; want zero", hits)
	}
}

func TestStartDashboardAndCallbackRouting(t *testing.T) {
	t.Run("start", func(t *testing.T) {
		mock := newMockTelegram(t)
		bot := newTestBot(t, mock, Dependencies{Store: testStore(t)})
		update := Update{UpdateID: 1, Message: &Message{MessageID: 10, Chat: Chat{ID: 42}, Text: "/start"}}
		if err := bot.HandleUpdate(context.Background(), update); err != nil {
			t.Fatal(err)
		}
		req := mock.requests()
		if len(req) != 1 || req[0].method != "sendMessage" {
			t.Fatalf("/start requests = %+v", req)
		}
		if text := req[0].body["text"]; !strings.Contains(fmt.Sprint(text), "clivpn v1.2.0") || !strings.Contains(fmt.Sprint(text), "Admin Panel") {
			t.Fatalf("dashboard text = %v", text)
		}
		if _, ok := req[0].body["reply_markup"]; !ok {
			t.Fatal("dashboard has no inline keyboard")
		}
	})

	views := []struct {
		data string
		want string
	}{
		{"matrix", "Health matrix"},
		{"speed", "Direct protocol/transport comparison"},
		{"nodes", "Node status"},
		{"probes", "Probing status"},
		{"doctor", "System health check"},
		{"ai", "AI route &amp; anti-DPI analysis"},
	}
	for _, view := range views {
		t.Run(view.data, func(t *testing.T) {
			mock := newMockTelegram(t)
			deps := Dependencies{
				Store: testStore(t),
				Doctor: func(context.Context) []doctor.Check {
					return []doctor.Check{{Name: "Test", Status: doctor.Pass, Detail: "ok"}}
				},
				Advisor: advisorFunc(func(context.Context, ai.Input) (string, error) {
					return "Use vless+xhttp for this ISP.", nil
				}),
				AIInput: func() (ai.Input, error) { return ai.Input{GeneratedAt: time.Now()}, nil },
			}
			bot := newTestBot(t, mock, deps)
			if err := bot.HandleUpdate(context.Background(), callback(view.data)); err != nil {
				t.Fatal(err)
			}
			req := mock.requests()
			if len(req) == 0 || req[0].method != "answerCallbackQuery" {
				t.Fatalf("callback was not answered first: %+v", req)
			}
			last := req[len(req)-1]
			if last.method != "editMessageText" {
				t.Fatalf("last request = %s, want editMessageText", last.method)
			}
			if text := fmt.Sprint(last.body["text"]); !strings.Contains(text, view.want) {
				t.Fatalf("routed text %q does not contain %q", text, view.want)
			}
		})
	}
}

type advisorFunc func(context.Context, ai.Input) (string, error)

func (f advisorFunc) Analyze(ctx context.Context, in ai.Input) (string, error) {
	return f(ctx, in)
}

type mockMCP struct {
	mu                sync.Mutex
	store             *storage.Store
	current           map[string]any
	updates           []map[string]any
	snapshotBeforePut bool
	failUpdates       int
}

func (m *mockMCP) CallTool(ctx context.Context, name string, args map[string]any) (*mcp.ToolResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if name == "get_inbound" {
		raw, _ := json.Marshal(m.current)
		return &mcp.ToolResult{Content: []mcp.ContentBlock{{Type: "text", Text: string(raw)}}}, nil
	}
	if name != "update_inbound" {
		return nil, fmt.Errorf("unexpected MCP tool %s", name)
	}
	if len(m.updates) == 0 {
		entries, err := m.store.RemediationHistory(1)
		if err == nil && len(entries) == 1 && entries[0].Status == "pending" && strings.Contains(entries[0].BeforeJSON, `"port":443`) {
			m.snapshotBeforePut = true
		}
	}
	if m.failUpdates > 0 {
		m.failUpdates--
		return nil, context.DeadlineExceeded
	}
	clone := map[string]any{}
	for key, value := range args {
		clone[key] = value
	}
	m.updates = append(m.updates, clone)
	m.current = clone
	return &mcp.ToolResult{Content: []mcp.ContentBlock{{Type: "text", Text: `{"ok":true}`}}}, nil
}

func TestInteractiveRemediationApplySnapshotAndRollback(t *testing.T) {
	store := testStore(t)
	if err := store.UpsertInbounds([]storage.Inbound{{
		ID: 1, NodeID: "master", Port: 443, Protocol: "vless", Transport: "tcp", Direct: true,
	}}); err != nil {
		t.Fatal(err)
	}
	if err := store.InsertProbeEvents([]storage.ProbeEvent{{
		Time: time.Now(), NodeID: "master", InboundID: 1, Kind: "burst", Score: 40,
	}}); err != nil {
		t.Fatal(err)
	}
	mcpMock := &mockMCP{store: store, current: map[string]any{
		"id": 1, "node_id": "master", "port": 443, "protocol": "vless", "transport": "tcp", "enable": true,
	}}
	engine := remediate.New(store, mcpMock, config.RemediationConfig{
		PortCandidates: []uint16{8443}, MCPGetTool: "get_inbound", MCPUpdateTool: "update_inbound",
	})
	mock := newMockTelegram(t)
	bot := newTestBot(t, mock, Dependencies{Store: store, Remediation: engine})

	if err := bot.HandleUpdate(context.Background(), Update{Message: &Message{
		MessageID: 10, Chat: Chat{ID: 42}, Text: "/plan",
	}}); err != nil {
		t.Fatal(err)
	}
	bot.stateMu.Lock()
	if len(bot.plans) != 1 {
		bot.stateMu.Unlock()
		t.Fatalf("stored plans = %d, want 1", len(bot.plans))
	}
	var token string
	for key := range bot.plans {
		token = key
	}
	bot.stateMu.Unlock()

	if err := bot.HandleUpdate(context.Background(), callback("diff:"+token)); err != nil {
		t.Fatal(err)
	}
	history, err := store.RemediationHistory(1)
	if err != nil || len(history) != 0 {
		t.Fatalf("read-only preview must not create a log: %+v, err=%v", history, err)
	}
	if err := bot.HandleUpdate(context.Background(), callback("apply:"+token)); err != nil {
		t.Fatal(err)
	}
	applied, err := store.RemediationByID(1)
	if err != nil || applied.Status != "applied" {
		t.Fatalf("applied log = %+v, err=%v", applied, err)
	}
	mcpMock.mu.Lock()
	if !mcpMock.snapshotBeforePut {
		mcpMock.mu.Unlock()
		t.Fatal("MCP update happened before a full pending before_json snapshot was saved")
	}
	if len(mcpMock.updates) != 1 || fmt.Sprint(mcpMock.updates[0]["port"]) != "8443" {
		mcpMock.mu.Unlock()
		t.Fatalf("apply updates = %+v", mcpMock.updates)
	}
	mcpMock.mu.Unlock()
	requests := mock.requests()
	lastBody, _ := json.Marshal(requests[len(requests)-1].body)
	if !strings.Contains(string(lastBody), "rollback:1") {
		t.Fatalf("apply result has no one-tap rollback button: %s", lastBody)
	}

	if err := bot.HandleUpdate(context.Background(), callback("rollback:1")); err != nil {
		t.Fatal(err)
	}
	rolledBack, err := store.RemediationByID(1)
	if err != nil || rolledBack.Status != "rolled_back" {
		t.Fatalf("rollback log = %+v, err=%v", rolledBack, err)
	}
	mcpMock.mu.Lock()
	defer mcpMock.mu.Unlock()
	if len(mcpMock.updates) != 2 || fmt.Sprint(mcpMock.updates[1]["port"]) != "443" {
		t.Fatalf("rollback updates = %+v", mcpMock.updates)
	}
}

func TestApplyFailureRetainsSnapshotForExactRetry(t *testing.T) {
	store := testStore(t)
	if err := store.UpsertInbounds([]storage.Inbound{{ID: 1, NodeID: "master", Port: 443, Direct: true}}); err != nil {
		t.Fatal(err)
	}
	if err := store.InsertProbeEvents([]storage.ProbeEvent{{Time: time.Now(), NodeID: "master", InboundID: 1, Kind: "burst", Score: 40}}); err != nil {
		t.Fatal(err)
	}
	mcpMock := &mockMCP{store: store, failUpdates: 1, current: map[string]any{"id": 1, "node_id": "master", "port": 443}}
	engine := remediate.New(store, mcpMock, config.RemediationConfig{
		PortCandidates: []uint16{8443}, MCPGetTool: "get_inbound", MCPUpdateTool: "update_inbound",
	})
	mock := newMockTelegram(t)
	bot := newTestBot(t, mock, Dependencies{Store: store, Remediation: engine})
	if _, _, err := bot.plan(context.Background()); err != nil {
		t.Fatal(err)
	}
	bot.stateMu.Lock()
	var token string
	for key := range bot.plans {
		token = key
	}
	bot.stateMu.Unlock()
	if err := bot.HandleUpdate(context.Background(), callback("apply:"+token)); err != nil {
		t.Fatal(err)
	}
	entry, err := store.RemediationByID(1)
	if err != nil || entry.Status != "failed" {
		t.Fatalf("failed apply log = %+v, err=%v", entry, err)
	}
	bot.stateMu.Lock()
	_, retained := bot.prepared[token]
	bot.stateMu.Unlock()
	if !retained {
		t.Fatal("uncertain apply lost its exact snapshot/token")
	}
	requests := mock.requests()
	lastBody, _ := json.Marshal(requests[len(requests)-1].body)
	if !strings.Contains(string(lastBody), "apply:"+token) || !strings.Contains(string(lastBody), "remediation_log id=1") {
		t.Fatalf("uncertain result lacks exact retry/log ID: %s", lastBody)
	}

	if err := bot.HandleUpdate(context.Background(), callback("apply:"+token)); err != nil {
		t.Fatal(err)
	}
	entry, err = store.RemediationByID(1)
	if err != nil || entry.Status != "applied" {
		t.Fatalf("retried apply log = %+v, err=%v", entry, err)
	}
	history, err := store.RemediationHistory(10)
	if err != nil || len(history) != 1 {
		t.Fatalf("retry created a duplicate log: %+v, err=%v", history, err)
	}
}

func TestEditTreatsNotModifiedResponseAsSuccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"ok":false,"description":"Bad Request: message is not modified"}`))
	}))
	defer srv.Close()
	mock := &mockTelegram{srv: srv}
	bot := newTestBot(t, mock, Dependencies{})
	if err := bot.edit(context.Background(), 42, 99, "same", nil); err != nil {
		t.Fatalf("not-modified response must be idempotent: %v", err)
	}
}

func TestMessageLengthGuard(t *testing.T) {
	inputs := []string{
		strings.Repeat("<b>سلام &amp; 🚀</b>\n", 1000),
		strings.Repeat("🚀سلام", 3000),
	}
	for _, input := range inputs {
		pages := SplitMessage(input)
		if len(pages) < 2 {
			t.Fatal("long message was not paginated")
		}
		for i, page := range pages {
			if len(page) > MaxMessageBytes {
				t.Fatalf("page %d has %d bytes", i, len(page))
			}
			if !utf8.ValidString(page) {
				t.Fatalf("page %d is invalid UTF-8", i)
			}
		}
		want := stripDecorativeHTML(input)
		if joined := strings.Join(pages, ""); joined != want {
			t.Fatal("pagination changed message content")
		}
		for _, page := range pages {
			if strings.Contains(page, "<b>") || strings.Contains(page, "</b>") || strings.Contains(page, "<pre>") {
				t.Fatal("paginated output contains an unbalanced decorative tag")
			}
		}
	}
	invalid := strings.Repeat(string([]byte{0x80}), MaxMessageBytes+1)
	for _, page := range SplitMessage(invalid) {
		if !utf8.ValidString(page) || len(page) > MaxMessageBytes {
			t.Fatal("invalid UTF-8 input was not sanitized safely")
		}
	}

	mock := newMockTelegram(t)
	bot := newTestBot(t, mock, Dependencies{})
	if err := bot.send(context.Background(), 42, inputs[0], nil); err != nil {
		t.Fatal(err)
	}
	for _, req := range mock.requests() {
		if len(fmt.Sprint(req.body["text"])) > MaxMessageBytes {
			t.Fatalf("Bot API received an oversized message: %d bytes", len(fmt.Sprint(req.body["text"])))
		}
	}
}

func TestPhase6Presentation(t *testing.T) {
	store := testStore(t)
	now := time.Now().Truncate(5 * time.Minute)
	if err := store.UpsertInbounds([]storage.Inbound{
		{ID: 44, NodeID: "master", Port: 2053, Protocol: "vless", Transport: "xhttp", Security: "reality", Tag: "direct-xhttp", Direct: true},
		{ID: 1, NodeID: "master", Port: 443, Protocol: "vless", Transport: "tcp", Security: "reality", Tag: "direct-tcp", Direct: true},
		{ID: 2, NodeID: "node-1", Port: 8443, Protocol: "vless", Transport: "ws", Security: "tls", Tag: "direct-ws", Direct: true},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.MergeBuckets([]storage.Bucket{
		{
			NodeID: "master", InboundID: 44, Port: 2053, Protocol: "vless", Transport: "xhttp", Security: "reality",
			ASN: 197207, ISP: "MCI (همراه اول)", Province: "Tehran", WindowStart: now,
			Attempts: 50, OK: 50, Samples: []float64{42, 42, 70},
			DataPkts: 250, RetransPkts: 1, ActiveFlows: 10, ThrottledFlows: 0, GoodputKBps: 480,
		},
		{
			NodeID: "master", InboundID: 1, Port: 443, Protocol: "vless", Transport: "tcp", Security: "reality",
			ASN: 44244, ISP: "Irancell (ایرانسل)", Province: "Tehran", WindowStart: now,
			Attempts: 50, OK: 50, Samples: []float64{48, 48, 190},
			DataPkts: 200, RetransPkts: 22, ActiveFlows: 10, ThrottledFlows: 5, GoodputKBps: 24,
		},
		{
			NodeID: "node-1", InboundID: 2, Port: 8443, Protocol: "vless", Transport: "ws", Security: "tls",
			ASN: 44244, ISP: "Irancell (ایرانسل)", Province: "Tehran", WindowStart: now,
			Attempts: 50, OK: 48, Samples: []float64{62, 62, 110},
			DataPkts: 180, RetransPkts: 2, ActiveFlows: 8, ThrottledFlows: 0, GoodputKBps: 310,
		},
		{
			NodeID: "master", InboundID: 44, Port: 2053, Protocol: "vless", Transport: "xhttp", Security: "reality",
			ASN: 58224, ISP: "Iran Telecommunication Company PJS", Province: "unknown", WindowStart: now,
			Attempts: 40, OK: 39, Samples: []float64{50, 50, 85},
			DataPkts: 120, RetransPkts: 1, ActiveFlows: 5, ThrottledFlows: 0, GoodputKBps: 420,
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertNode(storage.Node{
		ID: "master", Name: "master", Addr: "local", LastHeartbeat: time.Now(), Online: true,
		PortsObserved: 3, PPS: 18.4, CollectorStatus: "running", ScannerPacketsFiltered: 1420,
	}); err != nil {
		t.Fatal(err)
	}

	mock := newMockTelegram(t)
	bot, err := New(Config{
		Token: "TEST", APIBaseURL: mock.srv.URL, AdminChatIDs: []int64{42},
		Language: "fa", Version: "v1.1.7",
	}, Dependencies{Store: store})
	if err != nil {
		t.Fatal(err)
	}

	matText, _, err := bot.matrix(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("Telegram 📊 ماتریس سلامت:\n%s", matText)
	if strings.Contains(matText, "unknown") {
		t.Fatalf("matrix must not render (unknown): %s", matText)
	}
	for _, want := range []string{
		"MCI (همراه اول) — Tehran",
		"Irancell (ایرانسل) — Tehran",
		"TCI (مخابرات)",
		"vless+xhttp+reality",
		"vless+tcp+reality",
		"vless+ws+tls",
		"Retrans%",
		"Throttle%",
		"Goodput",
		"480 KB/s",
		"24 KB/s",
		"🟢 عالی",
		"🔴 مختل",
	} {
		if !strings.Contains(matText, want) {
			t.Fatalf("FA matrix missing %q:\n%s", want, matText)
		}
	}

	spdText, _, err := bot.speed(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("Telegram ⚡ سرعت پروتکل‌ها:\n%s", spdText)
	if strings.Contains(spdText, "unknown") {
		t.Fatalf("speed must not render (unknown): %s", spdText)
	}
	for _, want := range []string{
		"MCI (همراه اول) — Tehran",
		"Irancell (ایرانسل) — Tehran",
		"TCI (مخابرات)",
		"master/44",
		"node-1/2",
		"vless+xhttp+reality",
		"vless+ws+tls",
		"vless+tcp+reality",
		"480 KB/s",
		"310 KB/s",
		"Retrans 11.0%",
	} {
		if !strings.Contains(spdText, want) {
			t.Fatalf("FA speed missing %q:\n%s", want, spdText)
		}
	}

	nodesText, _, err := bot.nodes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(nodesText, "اسکنر فیلترشده: 1420") {
		t.Fatalf("nodes view missing filtered scanner count: %s", nodesText)
	}

	// Unknown ISP rows must be hidden once real ISP rows exist, and zero goodput shows "-".
	if err := store.MergeBuckets([]storage.Bucket{
		{
			NodeID: "node-1", InboundID: 2, Port: 8443, Protocol: "vless", Transport: "ws", Security: "tls",
			ASN: 0, ISP: "unknown", Province: "unknown", WindowStart: now,
			Attempts: 5, OK: 5, ActiveFlows: 1, GoodputKBps: 0,
		},
		{
			NodeID: "master", InboundID: 44, Port: 2053, Protocol: "vless", Transport: "xhttp", Security: "reality",
			ASN: 43754, ISP: "Asiatech (آسیاتک)", Province: "", WindowStart: now,
			Attempts: 12, OK: 12, Samples: []float64{38}, ActiveFlows: 1, GoodputKBps: 0,
		},
	}); err != nil {
		t.Fatal(err)
	}
	mat2, _, err := bot.matrix(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(mat2, "unknown") {
		t.Fatalf("unknown ISP row should be hidden when real ISPs exist:\n%s", mat2)
	}
	if strings.Contains(mat2, "| 0 KB/s") || !strings.Contains(mat2, "| - |") || !strings.Contains(mat2, "Asiatech (آسیاتک)") {
		t.Fatalf("zero goodput must render '-' not '0 KB/s':\n%s", mat2)
	}
}
