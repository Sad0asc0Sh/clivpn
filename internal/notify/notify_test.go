package notify

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"clivpn/internal/analyzer"
)

func disruptedAlert() analyzer.Alert {
	return analyzer.Alert{
		Time: time.Now(), Kind: analyzer.KindRouteDisrupted,
		NodeID: "master", InboundID: 1, ASN: 44244, Province: "Tehran",
		Success: 45, P50: 220, EarlyDrop: 30,
		Alternatives: []analyzer.Alternative{
			{NodeID: "master", InboundID: 2, Score: 76, Success: 88, P50: 60},
		},
	}
}

func outageAlert() analyzer.Alert {
	return analyzer.Alert{Time: time.Now(), Kind: analyzer.KindNetworkOutage, ASN: 197207, Province: "Tehran", Nodes: 2}
}

func TestPersianFormatting(t *testing.T) {
	n := New(Config{Language: "fa"})
	msg := n.Format(disruptedAlert())
	for _, want := range []string{"اختلال مسیر", "نود: master", "اینباند: 1", "جایگزین‌های سالم Direct", "موفقیت: 45%"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("FA message missing %q:\n%s", want, msg)
		}
	}
	outage := n.Format(outageAlert())
	if !strings.Contains(outage, "اختلال سراسری شبکه") || !strings.Contains(outage, "IP سرور را تعویض نکنید") {
		t.Fatalf("outage FA message wrong:\n%s", outage)
	}
	if !strings.Contains(outage, "2 نود") {
		t.Fatalf("outage must mention node count:\n%s", outage)
	}
}

func TestEnglishFormatting(t *testing.T) {
	n := New(Config{Language: "en"})
	msg := n.Format(disruptedAlert())
	if !strings.Contains(msg, "Route disrupted") || !strings.Contains(msg, "Healthy Direct alternatives") {
		t.Fatalf("EN message wrong:\n%s", msg)
	}
	outage := n.Format(outageAlert())
	if !strings.Contains(outage, "do NOT rotate server IPs") {
		t.Fatalf("EN outage advice missing:\n%s", outage)
	}
}

func TestCooldownDedupAndRecoveryBypass(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	n := New(Config{
		Language:        "fa",
		CooldownMinutes: 30,
		Telegram:        ChannelConfig{BotToken: "TOK", ChatID: "123", APIBaseURL: srv.URL},
	})
	a := disruptedAlert()
	if res := n.Send(a); len(res) != 1 || !res[0].OK {
		t.Fatalf("first send must deliver: %+v", res)
	}
	if res := n.Send(a); res != nil {
		t.Fatalf("second send within cooldown must be deduped: %+v", res)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 HTTP hit, got %d", hits.Load())
	}
	rec := analyzer.Alert{Time: time.Now(), Kind: analyzer.KindRecovered, NodeID: "master", InboundID: 1, ASN: 44244, Province: "Tehran"}
	if res := n.Send(rec); len(res) != 1 {
		t.Fatal("RECOVERED must bypass cooldown")
	}
	if hits.Load() != 2 {
		t.Fatalf("expected 2 HTTP hits, got %d", hits.Load())
	}
}

func TestTelegramAndBaleDelivery(t *testing.T) {
	var gotPath, gotChat string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		var body map[string]string
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &body)
		gotChat = body["chat_id"]
		w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	n := New(Config{
		Telegram: ChannelConfig{BotToken: "TG-TOK", ChatID: "111", APIBaseURL: srv.URL},
		Bale:     ChannelConfig{BotToken: "BALE-TOK", ChatID: "222", APIBaseURL: srv.URL},
	})
	res := n.TestAlert()
	if len(res) != 2 {
		t.Fatalf("both channels must be attempted: %+v", res)
	}
	for _, r := range res {
		if !r.OK || r.StatusCode != 200 {
			t.Fatalf("delivery failed: %+v", r)
		}
	}
	if gotPath != "/botBALE-TOK/sendMessage" || gotChat != "222" {
		t.Fatalf("bale request wrong: %s chat=%s", gotPath, gotChat)
	}
}

func TestActionableTelegramAlertKeyboard(t *testing.T) {
	for _, kind := range []string{analyzer.KindRouteDisrupted, analyzer.KindProbingWarning} {
		t.Run(kind, func(t *testing.T) {
			var body map[string]any
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Error(err)
				}
				_, _ = w.Write([]byte(`{"ok":true}`))
			}))
			defer srv.Close()
			n := New(Config{Telegram: ChannelConfig{BotToken: "T", ChatID: "42", APIBaseURL: srv.URL}})
			alert := disruptedAlert()
			alert.Kind = kind
			if results := n.Send(alert); len(results) != 1 || !results[0].OK {
				t.Fatalf("delivery = %+v", results)
			}
			markup, ok := body["reply_markup"]
			if !ok {
				t.Fatal("actionable alert has no inline keyboard")
			}
			raw, _ := json.Marshal(markup)
			for _, callback := range []string{"matrix", "plan", "ai"} {
				if !strings.Contains(string(raw), `"callback_data":"`+callback+`"`) {
					t.Fatalf("keyboard %s lacks callback %s", raw, callback)
				}
			}
		})
	}
}

func TestBaleDefaultBaseURL(t *testing.T) {
	n := New(Config{Bale: ChannelConfig{BotToken: "x", ChatID: "y"}})
	if n.cfg.Bale.APIBaseURL != "https://tapi.bale.ai" {
		t.Fatalf("bale default base = %s", n.cfg.Bale.APIBaseURL)
	}
	if n.cfg.Telegram.APIBaseURL != "https://api.telegram.org" {
		t.Fatalf("telegram default base = %s", n.cfg.Telegram.APIBaseURL)
	}
}

func TestTestAlertReportsExactStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	n := New(Config{Telegram: ChannelConfig{BotToken: "T", ChatID: "1", APIBaseURL: srv.URL}})
	res := n.TestAlert()
	if len(res) != 1 || res[0].StatusCode != 403 || res[0].OK {
		t.Fatalf("must report exact HTTP status: %+v", res)
	}
}

func TestUnconfiguredNotifier(t *testing.T) {
	n := New(Config{})
	if n.Configured() {
		t.Fatal("empty config must be unconfigured")
	}
	if res := n.Send(disruptedAlert()); len(res) != 0 {
		t.Fatalf("no channels configured: %+v", res)
	}
}

func TestDPIThrottlingFormattingAndKeyboard(t *testing.T) {
	alert := analyzer.Alert{
		Time: time.Now(), Kind: analyzer.KindDPIThrottling,
		NodeID: "master", InboundID: 1, Protocol: "vless", Transport: "tcp", Security: "reality",
		ASN: 58224, ISP: "TCI (مخابرات)", Province: "unknown",
		Success: 100, P50: 48, RetransPct: 11.5, ThrottlePct: 50, GoodputKBps: 24,
		Alternatives: []analyzer.Alternative{
			{NodeID: "master", InboundID: 44, Protocol: "vless", Transport: "xhttp", Security: "reality", Score: 95.2, RetransPct: 0.4, GoodputKBps: 480, P50: 42},
		},
	}
	faMsg := New(Config{Language: "fa"}).Format(alert)
	if strings.Contains(faMsg, "unknown") {
		t.Fatalf("FA message must not contain unknown province: %s", faMsg)
	}
	for _, want := range []string{"DPI_THROTTLING", "master/1 (vless+tcp+reality)", "TCI (مخابرات)", "100%", "Retrans: 11.5%", "Throttle: 50%", "24 KB/s", "master/44 (vless+xhttp+reality)"} {
		if !strings.Contains(faMsg, want) {
			t.Fatalf("FA DPI_THROTTLING missing %q:\n%s", want, faMsg)
		}
	}

	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&body)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	n := New(Config{Language: "en", Telegram: ChannelConfig{BotToken: "T", ChatID: "42", APIBaseURL: srv.URL}})
	if res := n.Send(alert); len(res) != 1 || !res[0].OK {
		t.Fatalf("send failed: %+v", res)
	}
	enText, _ := body["text"].(string)
	if !strings.Contains(enText, "DPI throttling detected") || !strings.Contains(enText, "Healthy non-throttled Direct alternatives") {
		t.Fatalf("EN DPI_THROTTLING text wrong:\n%s", enText)
	}
	if _, ok := body["reply_markup"]; !ok {
		t.Fatal("DPI_THROTTLING alert must attach actionable inline keyboard")
	}
}

func TestUploadThrottledAndNodeLabelsFormatting(t *testing.T) {
	n := New(Config{Language: "fa"})
	n.SetNodeLabels(map[string]string{"master": "🇩🇪 آلمان", "1": "🇺🇸 آمریکا"})
	alert := analyzer.Alert{
		Time: time.Now(), Kind: analyzer.KindUploadThrottled,
		NodeID: "master", InboundID: 40, Protocol: "vless", Transport: "ws", Security: "tls",
		ASN: 58224, ISP: "TCI (مخابرات)",
		Success: 100, P50: 0, UpRetransPct: 12.5, UpThrottlePct: 50, UpGoodputKBps: 16,
		Alternatives: []analyzer.Alternative{
			{NodeID: "1", InboundID: 27, Protocol: "vless", Transport: "xhttp", Security: "reality", Score: 92.0, UpRetransPct: 0.3, UpGoodputKBps: 240, P50: 65},
		},
	}
	msg := n.Format(alert)
	for _, want := range []string{"UPLOAD_THROTTLED", "🇩🇪 آلمان #40", "🇺🇸 آمریکا #27", "Up Retrans: 12.5%", "16 KB/s", "RTT p50: -"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("FA UPLOAD_THROTTLED missing %q:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, "0ms") {
		t.Fatalf("0ms must render '-' instead: %s", msg)
	}
}
