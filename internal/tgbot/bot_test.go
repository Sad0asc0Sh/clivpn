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
	"clivpn/internal/tuner"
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
		if err == nil && len(entries) == 1 &&
			entries[0].Status == "applying" && entries[0].BeforeJSON != "" {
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

// fullInbound builds a complete, restorable inbound payload. The remediation
// engine fails closed on a partial snapshot, so a mock panel must return one.
func fullInbound(id, port int) map[string]any {
	return map[string]any{
		"id":       id,
		"node_id":  "master",
		"port":     port,
		"protocol": "vless",
		"enable":   true,
		"remark":   "direct",
		"tag":      "inbound-1",
		"up":       0,
		"down":     0,
		"settings": map[string]any{
			"decryption": "none",
			"clients": []any{
				map[string]any{"id": "11111111-2222-3333-4444-555555555555", "email": "a@example.com", "flow": ""},
			},
		},
		"streamSettings": map[string]any{
			"network":  "tcp",
			"security": "reality",
			"realitySettings": map[string]any{
				"dest":        "www.speedtest.net:443",
				"serverNames": []any{"www.speedtest.net"},
				"privateKey":  "demo-private-key",
				"publicKey":   "demo-public-key",
			},
		},
		"sniffing": map[string]any{"enabled": true, "destOverride": []any{"http", "tls"}},
		"allocate": map[string]any{"strategy": "always"},
	}
}

// testRemediationConfig returns a remediation config with an isolated snapshot
// protection key.
func testRemediationConfig(t *testing.T) config.RemediationConfig {
	t.Helper()
	return config.RemediationConfig{
		PortCandidates:  []uint16{8443},
		MCPGetTool:      "get_inbound",
		MCPUpdateTool:   "update_inbound",
		SnapshotKeyPath: filepath.Join(t.TempDir(), "snapshot.key"),
	}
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
	mcpMock := &mockMCP{store: store, current: fullInbound(1, 443)}
	engine := remediate.New(store, mcpMock, testRemediationConfig(t))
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
		t.Fatal("MCP update happened before a durable operation record with its snapshot was saved")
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

func TestApplyFailureIsResolvedAndRetriedWithoutDuplicateMutation(t *testing.T) {
	store := testStore(t)
	if err := store.UpsertInbounds([]storage.Inbound{{ID: 1, NodeID: "master", Port: 443, Direct: true}}); err != nil {
		t.Fatal(err)
	}
	if err := store.InsertProbeEvents([]storage.ProbeEvent{{Time: time.Now(), NodeID: "master", InboundID: 1, Kind: "burst", Score: 40}}); err != nil {
		t.Fatal(err)
	}
	mcpMock := &mockMCP{store: store, failUpdates: 1, current: fullInbound(1, 443)}
	engine := remediate.New(store, mcpMock, testRemediationConfig(t))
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

	// The update transport failed and the live configuration is unchanged, so
	// the outcome is resolved against the server rather than assumed: the
	// operation is aborted with no remote change.
	entry, err := store.RemediationByID(1)
	if err != nil || entry.Status != "aborted" {
		t.Fatalf("failed apply log = %+v, err=%v", entry, err)
	}
	mcpMock.mu.Lock()
	if len(mcpMock.updates) != 0 {
		mcpMock.mu.Unlock()
		t.Fatalf("a failed transport must not leave a recorded mutation: %+v", mcpMock.updates)
	}
	mcpMock.mu.Unlock()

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

	// Retrying the same action must never replay a resolved operation: a fresh
	// preparation is taken and exactly one mutation is transmitted.
	if err := bot.HandleUpdate(context.Background(), callback("apply:"+token)); err != nil {
		t.Fatal(err)
	}
	retried, err := store.RemediationByID(2)
	if err != nil || retried.Status != "applied" {
		t.Fatalf("retried apply log = %+v, err=%v", retried, err)
	}
	history, err := store.RemediationHistory(10)
	if err != nil || len(history) != 2 {
		t.Fatalf("expected the aborted attempt and the applied retry: %+v, err=%v", history, err)
	}
	if history[0].Status != "applied" || history[1].Status != "aborted" {
		t.Fatalf("history = %+v, want the newest applied over the aborted attempt", history)
	}
	mcpMock.mu.Lock()
	defer mcpMock.mu.Unlock()
	if len(mcpMock.updates) != 1 || fmt.Sprint(mcpMock.updates[0]["port"]) != "8443" {
		t.Fatalf("the retry must transmit exactly one mutation: %+v", mcpMock.updates)
	}
}

func TestUnauthorizedChatCannotChangePauseState(t *testing.T) {
	store := testStore(t)
	mcpMock := &mockMCP{store: store, current: fullInbound(1, 443)}
	engine := remediate.New(store, mcpMock, testRemediationConfig(t))
	mock := newMockTelegram(t)
	bot := newTestBot(t, mock, Dependencies{Store: store, Remediation: engine})

	// Chat 999 is not whitelisted; chat 42 is.
	for _, data := range []string{"pause", "resume"} {
		unauthorized := callback(data)
		unauthorized.CallbackQuery.Message.Chat.ID = 999
		if err := bot.HandleUpdate(context.Background(), unauthorized); err != nil {
			t.Fatal(err)
		}
	}
	for _, text := range []string{"/pause", "/resume"} {
		if err := bot.HandleUpdate(context.Background(), Update{Message: &Message{
			MessageID: 10, Chat: Chat{ID: 999}, Text: text,
		}}); err != nil {
			t.Fatal(err)
		}
	}

	st, err := engine.PauseState(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Paused {
		t.Fatal("an unauthorized chat must not be able to pause mutations")
	}
	if hits := mock.hit.Load(); hits != 0 {
		t.Fatalf("unauthorized updates caused %d Bot API calls; want zero", hits)
	}

	// An authorized administrator can still pause.
	if err := bot.HandleUpdate(context.Background(), callback("pause")); err != nil {
		t.Fatal(err)
	}
	st, err = engine.PauseState(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !st.Paused || st.By != "telegram:42" {
		t.Fatalf("pause = %+v, want paused by telegram:42", st)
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

func TestV130ExecutiveLocationsUpDownKernelAndISPFilters(t *testing.T) {
	store := testStore(t)
	now := time.Now().Truncate(5 * time.Minute)
	baseTime := now.Add(-6 * time.Hour)
	if err := store.UpsertInbounds([]storage.Inbound{
		{ID: 44, NodeID: "master", Port: 2053, Protocol: "vless", Transport: "xhttp", Security: "reality", Direct: true},
		{ID: 27, NodeID: "1", Port: 8443, Protocol: "vless", Transport: "ws", Security: "tls", Direct: true},
		{ID: 40, NodeID: "master", Port: 443, Protocol: "vless", Transport: "tcp", Security: "reality", Direct: true},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertNode(storage.Node{ID: "master", Name: "master", Online: true, LastHeartbeat: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertNode(storage.Node{ID: "1", Name: "1", Online: true, LastHeartbeat: time.Now()}); err != nil {
		t.Fatal(err)
	}

	// Baseline 6h ago so 24h trend deltas compute cleanly.
	if err := store.MergeBuckets([]storage.Bucket{
		{
			NodeID: "master", InboundID: 44, Port: 2053, Protocol: "vless", Transport: "xhttp", Security: "reality",
			ASN: 197207, ISP: "MCI (همراه اول)", Province: "Tehran", WindowStart: baseTime,
			Attempts: 50, OK: 35, Samples: []float64{95},
			DataPkts: 200, RetransPkts: 10, ActiveFlows: 10, GoodputKBps: 200,
			UpDataPkts: 100, UpRetransPkts: 5, UpGoodputKBps: 80,
		},
		{
			NodeID: "1", InboundID: 27, Port: 8443, Protocol: "vless", Transport: "ws", Security: "tls",
			ASN: 44244, ISP: "Irancell (ایرانسل)", Province: "Tehran", WindowStart: baseTime,
			Attempts: 50, OK: 49, Samples: []float64{55},
			DataPkts: 200, RetransPkts: 1, ActiveFlows: 10, GoodputKBps: 420,
			UpDataPkts: 100, UpRetransPkts: 1, UpGoodputKBps: 220,
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Current 1h telemetry:
	// - master/44 (MCI) improved vs 24h ago
	// - 1/27 (Irancell) degraded & has Upload throttling
	// - master/40 (TCI) is healthy (100% success, 0% retrans, 0% throttle) with ProbeScore=100 -> must NOT be marked 🟡 تروتل!
	if err := store.MergeBuckets([]storage.Bucket{
		{
			NodeID: "master", InboundID: 44, Port: 2053, Protocol: "vless", Transport: "xhttp", Security: "reality",
			ASN: 197207, ISP: "MCI (همراه اول)", Province: "Tehran", WindowStart: now,
			Attempts: 50, OK: 50, Samples: []float64{40, 60},
			DataPkts: 250, RetransPkts: 1, ActiveFlows: 10, GoodputKBps: 520,
			UpDataPkts: 150, UpRetransPkts: 1, UpGoodputKBps: 260,
		},
		{
			NodeID: "1", InboundID: 27, Port: 8443, Protocol: "vless", Transport: "ws", Security: "tls",
			ASN: 44244, ISP: "Irancell (ایرانسل)", Province: "Tehran", WindowStart: now,
			Attempts: 50, OK: 35, Samples: []float64{130, 190},
			DataPkts: 180, RetransPkts: 2, ActiveFlows: 10, GoodputKBps: 210,
			UpDataPkts: 120, UpRetransPkts: 18, UpThrottledFlows: 4, UpGoodputKBps: 18,
		},
		{
			NodeID: "master", InboundID: 40, Port: 443, Protocol: "vless", Transport: "tcp", Security: "reality",
			ASN: 58224, ISP: "TCI (مخابرات)", Province: "", WindowStart: now,
			Attempts: 40, OK: 40, Samples: nil, // unmeasured RTT -> must show "-"
			DataPkts: 120, RetransPkts: 0, ActiveFlows: 5, GoodputKBps: 450,
			UpDataPkts: 80, UpRetransPkts: 0, UpGoodputKBps: 190,
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.InsertProbeEvents([]storage.ProbeEvent{
		{Time: time.Now(), NodeID: "master", InboundID: 40, Kind: "replay", Score: 100},
	}); err != nil {
		t.Fatal(err)
	}

	mock := newMockTelegram(t)
	bot, err := New(Config{
		Token: "TEST", APIBaseURL: mock.srv.URL, AdminChatIDs: []int64{42},
		Language: "fa", Version: "v1.3.0",
		NodeLabels: map[string]string{"master": "🇩🇪 آلمان", "1": "🇺🇸 آمریکا"},
	}, Dependencies{
		Store: store,
		KernelCheck: func() tuner.Report {
			return tuner.Report{
				Supported: true, BBRAvailable: true, ConfigExists: true, BackupExists: true,
				Params: []tuner.ParamStatus{
					{Key: "net.ipv4.tcp_congestion_control", Current: "bbr", Recommended: "bbr", OK: true},
					{Key: "net.ipv4.tcp_rmem", Current: "4096 262144 33554432", Recommended: "4096 262144 33554432", OK: true},
				},
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1) Dashboard has 2-line Executive Verdict + new buttons.
	dash, dashKB, err := bot.dashboard(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"بهترین مسیر الان", "🇩🇪 آلمان #44", "هشدار آپلود", "🇺🇸 آمریکا #27"} {
		if !strings.Contains(dash, want) {
			t.Fatalf("dashboard executive verdict missing %q:\n%s", want, dash)
		}
	}
	kbRaw, _ := json.Marshal(dashKB)
	for _, cb := range []string{
		`"callback_data":"ux:dash"`,
		`"callback_data":"ux:autopilot"`,
		`"callback_data":"ux:infra"`,
		`"callback_data":"ux:isp"`,
		`"callback_data":"ux:ops"`,
		`"callback_data":"ux:settings"`,
		`"callback_data":"ux:estop:confirm"`,
	} {
		if !strings.Contains(string(kbRaw), cb) {
			t.Fatalf("simplified main keyboard missing %s: %s", cb, kbRaw)
		}
	}
	if len(dashKB.InlineKeyboard) != 4 {
		t.Fatalf("simplified main keyboard must have 4 rows (6 primary sections + persistent emergency stop), got %d", len(dashKB.InlineKeyboard))
	}

	// Verify moved technical views remain reachable through simplified section keyboards.
	_, ispKB, err := bot.uxISPView(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ispKBRaw, _ := json.Marshal(ispKB)
	if !strings.Contains(string(ispKBRaw), `"callback_data":"locations"`) || !strings.Contains(string(ispKBRaw), `"callback_data":"updown"`) {
		t.Fatalf("ISP view keyboard missing contextual locations/updown links: %s", ispKBRaw)
	}
	_, advKB, err := bot.uxAdvancedView(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	advKBRaw, _ := json.Marshal(advKB)
	if !strings.Contains(string(advKBRaw), `"callback_data":"kernel"`) {
		t.Fatalf("advanced view missing kernel callback: %s", advKBRaw)
	}

	// 2) Matrix shows Location names, TCI probed route as 🟢 عالی 🛡️ (NOT 🟡 تروتل), "-" for unmeasured RTT, and ISP filters work.
	mat, matKB, err := bot.matrixFiltered(context.Background(), "all")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"🇩🇪 آلمان #40", "🟢 عالی 🛡️", " | - | ", "🇺🇸 آمریکا #27"} {
		if !strings.Contains(mat, want) {
			t.Fatalf("matrix missing %q:\n%s", want, mat)
		}
	}
	if strings.Contains(mat, "🟡 تروتل</b>") || strings.Contains(mat, "• 🟡 تروتل <b>🇩🇪 آلمان #40") {
		t.Fatalf("healthy probed TCI route must NOT be mislabeled 🟡 تروتل:\n%s", mat)
	}
	if strings.Contains(mat, "| 0ms") {
		t.Fatalf("unmeasured RTT must display '-' not '0ms':\n%s", mat)
	}
	matKBRaw, _ := json.Marshal(matKB)
	for _, f := range []string{"matrix:mci", "matrix:irancell", "matrix:tci", "matrix:shatel", "matrix:all"} {
		if !strings.Contains(string(matKBRaw), f) {
			t.Fatalf("matrix keyboard missing ISP filter %q: %s", f, matKBRaw)
		}
	}

	matMCI, _, err := bot.matrixFiltered(context.Background(), "mci")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(matMCI, "<b>MCI (همراه اول)") || strings.Contains(matMCI, "<b>Irancell") || strings.Contains(matMCI, "<b>TCI") {
		t.Fatalf("matrix:mci filter failed:\n%s", matMCI)
	}

	// 3) Locations view compares Germany vs USA with 24h trend deltas.
	locText, _, err := bot.locations(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"مقایسه لوکیشن‌ها", "🇩🇪 آلمان (master)", "🇺🇸 آمریکا (1)", "📈", "📉", "⬇️ 520 KB/s", "⬆️ 260 KB/s"} {
		if !strings.Contains(locText, want) {
			t.Fatalf("locations view missing %q:\n%s", want, locText)
		}
	}

	// 4) Upload & Download view shows ⬇️/⬆️ breakdown + Upload throttling warning.
	udText, _, err := bot.updown(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"آپلود و دانلود", "⬇️ 520 KB/s | ⬆️ 260 KB/s", "⬇️ 210 KB/s | ⬆️ 18 KB/s", "🟢 عالی 🛡️"} {
		if !strings.Contains(udText, want) {
			t.Fatalf("updown view missing %q:\n%s", want, udText)
		}
	}

	// 5) Kernel view renders BBR/Upload status.
	kText, _, err := bot.kernelView(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"BBR", "net.ipv4.tcp_congestion_control", "net.ipv4.tcp_rmem", "بهینه هستند"} {
		if !strings.Contains(kText, want) {
			t.Fatalf("kernel view missing %q:\n%s", want, kText)
		}
	}
}
