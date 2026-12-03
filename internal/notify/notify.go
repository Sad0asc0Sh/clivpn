// Package notify delivers Persian/English alerts to Telegram and Bale with
// per-route cooldown deduplication and automatic recovery notifications.
package notify

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"clivpn/internal/analyzer"
	"clivpn/internal/geoip"
)

// ChannelConfig is one bot channel (Telegram or Bale).
type ChannelConfig struct {
	BotToken   string `yaml:"bot_token"`
	ChatID     string `yaml:"chat_id"`
	ProxyURL   string `yaml:"proxy_url,omitempty"`    // socks5:// or http://
	APIBaseURL string `yaml:"api_base_url,omitempty"` // e.g. Cloudflare Worker mirror
}

// Config mirrors the alerts section of config.yaml.
type Config struct {
	Telegram        ChannelConfig `yaml:"telegram"`
	Bale            ChannelConfig `yaml:"bale"`
	Language        string        `yaml:"language"`         // fa (default) | en
	CooldownMinutes int           `yaml:"cooldown_minutes"` // default 30
}

// InlineKeyboardButton is one Telegram callback button.
type InlineKeyboardButton struct {
	Text         string `json:"text"`
	CallbackData string `json:"callback_data"`
}

// InlineKeyboardMarkup is attached to Telegram alerts and bot responses.
type InlineKeyboardMarkup struct {
	InlineKeyboard [][]InlineKeyboardButton `json:"inline_keyboard"`
}

// DeliveryResult reports the exact outcome of one channel delivery.
type DeliveryResult struct {
	Channel    string
	StatusCode int
	OK         bool
	Err        error
}

// CooldownStore persists per-route cooldowns across daemon restarts.
type CooldownStore interface {
	Cooldown(key string) (time.Time, bool, error)
	SetCooldown(key string, t time.Time) error
}

// Notifier formats and delivers alerts.
type Notifier struct {
	cfg      Config
	mu       sync.Mutex
	lastSent map[string]time.Time
	clients  map[string]*http.Client
	store    CooldownStore
}

func New(cfg Config) *Notifier {
	if cfg.Language == "" {
		cfg.Language = "fa"
	}
	if cfg.CooldownMinutes <= 0 {
		cfg.CooldownMinutes = 30
	}
	if cfg.Telegram.APIBaseURL == "" {
		cfg.Telegram.APIBaseURL = "https://api.telegram.org"
	}
	if cfg.Bale.APIBaseURL == "" {
		cfg.Bale.APIBaseURL = "https://tapi.bale.ai"
	}
	n := &Notifier{cfg: cfg, lastSent: map[string]time.Time{}, clients: map[string]*http.Client{}}
	for name, ch := range map[string]ChannelConfig{"telegram": cfg.Telegram, "bale": cfg.Bale} {
		tr := &http.Transport{}
		if ch.ProxyURL != "" {
			if u, err := url.Parse(ch.ProxyURL); err == nil {
				tr.Proxy = http.ProxyURL(u) // supports http:// and socks5://
			}
		}
		n.clients[name] = &http.Client{Timeout: 20 * time.Second, Transport: tr}
	}
	return n
}

// SetCooldownStore attaches a persistent cooldown store (SQLite). When set,
// cooldowns survive daemon restarts.
func (n *Notifier) SetCooldownStore(s CooldownStore) {
	n.mu.Lock()
	n.store = s
	n.mu.Unlock()
}

// Configured reports whether at least one channel is usable.
func (n *Notifier) Configured() bool {
	return (n.cfg.Telegram.BotToken != "" && n.cfg.Telegram.ChatID != "") ||
		(n.cfg.Bale.BotToken != "" && n.cfg.Bale.ChatID != "")
}

func cooldownKey(a analyzer.Alert) string {
	return fmt.Sprintf("%s|%s|%d|%d|%s", a.Kind, a.NodeID, a.InboundID, a.ASN, a.Province)
}

// Send delivers an alert to all configured channels, honoring the per-route
// cooldown (persisted when a store is attached). RECOVERED alerts bypass the
// cooldown. Returns nil when skipped.
func (n *Notifier) Send(a analyzer.Alert) []DeliveryResult {
	key := cooldownKey(a)
	n.mu.Lock()
	store := n.store
	if a.Kind != analyzer.KindRecovered {
		last, ok := n.lastSent[key]
		if store != nil {
			if t, found, err := store.Cooldown(key); err == nil && found && (!ok || t.After(last)) {
				last, ok = t, true
			}
		}
		if ok && time.Since(last) < time.Duration(n.cfg.CooldownMinutes)*time.Minute {
			n.mu.Unlock()
			return nil
		}
	}
	now := time.Now()
	n.lastSent[key] = now
	if store != nil {
		_ = store.SetCooldown(key, now)
	}
	n.mu.Unlock()
	var keyboard *InlineKeyboardMarkup
	if a.Kind == analyzer.KindRouteDisrupted || a.Kind == analyzer.KindDPIThrottling || a.Kind == analyzer.KindProbingWarning {
		keyboard = AlertKeyboard(n.cfg.Language)
	}
	return n.deliver(n.Format(a), keyboard)
}

// AlertKeyboard connects actionable push alerts to the interactive bot.
func AlertKeyboard(language string) *InlineKeyboardMarkup {
	labels := [3]string{"📊 ماتریس الان", "🔧 پلن ضد-DPI", "🤖 تحلیل AI"}
	if language == "en" {
		labels = [3]string{"📊 Matrix now", "🔧 Anti-DPI plan", "🤖 AI analysis"}
	}
	return &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{{
		{Text: labels[0], CallbackData: "matrix"},
		{Text: labels[1], CallbackData: "plan"},
		{Text: labels[2], CallbackData: "ai"},
	}}}
}

// SendText delivers an arbitrary message (e.g. the AI daily digest) to all
// configured channels without cooldown deduplication.
func (n *Notifier) SendText(text string) []DeliveryResult {
	return n.deliver(text, nil)
}

// SendTextWithKeyboard delivers text with an optional Telegram inline keyboard.
func (n *Notifier) SendTextWithKeyboard(text string, keyboard *InlineKeyboardMarkup) []DeliveryResult {
	return n.deliver(text, keyboard)
}

// TestAlert sends a test message to every configured channel and reports the
// exact HTTP status of each.
func (n *Notifier) TestAlert() []DeliveryResult {
	msg := "clivpn test alert"
	if n.cfg.Language == "fa" {
		msg = "پیام آزمایشی clivpn — اتصال اعلان‌ها برقرار است."
	}
	return n.deliver(msg, nil)
}

func (n *Notifier) deliver(text string, keyboard *InlineKeyboardMarkup) []DeliveryResult {
	var results []DeliveryResult
	for _, ch := range []struct {
		name string
		cfg  ChannelConfig
	}{{"telegram", n.cfg.Telegram}, {"bale", n.cfg.Bale}} {
		if ch.cfg.BotToken == "" || ch.cfg.ChatID == "" {
			continue
		}
		endpoint := strings.TrimRight(ch.cfg.APIBaseURL, "/") + "/bot" + ch.cfg.BotToken + "/sendMessage"
		body := map[string]any{"chat_id": ch.cfg.ChatID, "text": text}
		if ch.name == "telegram" && keyboard != nil {
			body["reply_markup"] = keyboard
		}
		payload, _ := json.Marshal(body)
		resp, err := n.clients[ch.name].Post(endpoint, "application/json", bytes.NewReader(payload))
		r := DeliveryResult{Channel: ch.name}
		if err != nil {
			r.Err = err
		} else {
			r.StatusCode = resp.StatusCode
			r.OK = resp.StatusCode == http.StatusOK
			resp.Body.Close()
		}
		results = append(results, r)
	}
	return results
}

// Format renders one alert in the configured language (fa default).
func (n *Notifier) Format(a analyzer.Alert) string {
	if n.cfg.Language == "en" {
		return formatEN(a)
	}
	return formatFA(a)
}

func ispLabel(a analyzer.Alert) string {
	isp := a.ISP
	if isp != "" && isp != "unknown" {
		isp = geoip.NormalizeISP(a.ASN, isp, "")
	} else if a.ASN != 0 {
		isp = geoip.NormalizeISP(a.ASN, "", "")
		if isp == "unknown" {
			isp = fmt.Sprintf("AS%d", a.ASN)
		}
	}
	return geoip.FormatISPLabel(isp, a.Province)
}

func routeLabel(nodeID string, inboundID int, protocol, transport, security string) string {
	base := fmt.Sprintf("%s/%d", nodeID, inboundID)
	if protocol == "" {
		return base
	}
	stack := protocol
	if transport != "" {
		stack += "+" + transport
	}
	if security != "" {
		stack += "+" + security
	}
	return fmt.Sprintf("%s (%s)", base, stack)
}

func formatFA(a analyzer.Alert) string {
	var b strings.Builder
	switch a.Kind {
	case analyzer.KindRouteDisrupted:
		fmt.Fprintf(&b, "اختلال مسیر (ROUTE_DISRUPTED)\nنود: %s | اینباند: %d", a.NodeID, a.InboundID)
		if a.Protocol != "" {
			fmt.Fprintf(&b, " (%s)", strings.TrimPrefix(strings.TrimSuffix(routeLabel("", 0, a.Protocol, a.Transport, a.Security), ")"), "/0 ("))
		}
		fmt.Fprintf(&b, "\nISP: %s\nموفقیت: %.0f%% | RTT p50: %.0fms | افت زودهنگام: %.0f%%\n",
			ispLabel(a), a.Success, a.P50, a.EarlyDrop)
		if len(a.Alternatives) > 0 {
			b.WriteString("جایگزین‌های سالم Direct پیشنهادی:\n")
			for i, alt := range a.Alternatives {
				fmt.Fprintf(&b, "  %d. %s — امتیاز %.1f، موفقیت %.0f%%، RTT %.0fms\n",
					i+1, routeLabel(alt.NodeID, alt.InboundID, alt.Protocol, alt.Transport, alt.Security), alt.Score, alt.Success, alt.P50)
			}
		}
	case analyzer.KindDPIThrottling:
		fmt.Fprintf(&b, "تروتل و افت سرعت DPI (DPI_THROTTLING)\nمسیر: %s\nISP: %s\nموفقیت هندشیک: %.0f%% | Retrans: %.1f%% | Throttle: %.0f%% | Goodput: %.0f KB/s | RTT p50: %.0fms\n",
			routeLabel(a.NodeID, a.InboundID, a.Protocol, a.Transport, a.Security), ispLabel(a),
			a.Success, a.RetransPct, a.ThrottlePct, a.GoodputKBps, a.P50)
		if len(a.Alternatives) > 0 {
			b.WriteString("جایگزین‌های سالم و غیرتروتل Direct پیشنهادی:\n")
			for i, alt := range a.Alternatives {
				fmt.Fprintf(&b, "  %d. %s — امتیاز %.1f، Retrans %.1f%%، Goodput %.0f KB/s، RTT %.0fms\n",
					i+1, routeLabel(alt.NodeID, alt.InboundID, alt.Protocol, alt.Transport, alt.Security),
					alt.Score, alt.RetransPct, alt.GoodputKBps, alt.P50)
			}
		}
	case analyzer.KindNetworkOutage:
		fmt.Fprintf(&b, "اختلال سراسری شبکه (NETWORK_OUTAGE)\nISP: %s\nهمه مسیرهای فعال روی %d نود به‌طور همزمان دچار اختلال شدند (احتمال قطعی سراسری یا وایت‌لیست).\nتوصیه مهم: IP سرور را تعویض نکنید؛ مشکل از سمت شبکه است.",
			ispLabel(a), a.Nodes)
	case analyzer.KindTunnelDown:
		fmt.Fprintf(&b, "قطع لینک تانل (TUNNEL_LINK_DOWN)\nنود: %s | اینباند: %d\nلینک رله/تانل روی همه ISPهای مشاهده‌شده از کار افتاده است؛ مشکل سمت لینک بالادستی است، نه ISPها.",
			a.NodeID, a.InboundID)
	case analyzer.KindRecovered:
		fmt.Fprintf(&b, "بازیابی مسیر (RECOVERED)\nمسیر: %s\nISP: %s\nمسیر پس از 2 پنجره 5دقیقه‌ای سالم متوالی به حالت عادی برگشت.",
			routeLabel(a.NodeID, a.InboundID, a.Protocol, a.Transport, a.Security), ispLabel(a))
	case analyzer.KindProbingWarning:
		fmt.Fprintf(&b, "هشدار probing فعال (PROBING_WARNING)\nنود: %s | اینباند: %d\nامتیاز: %.0f از 100\nتوصیه: چرخش پورت/SNI/هدف REALITY را بررسی کنید.",
			a.NodeID, a.InboundID, a.Success)
	default:
		fmt.Fprintf(&b, "%s — نود %s اینباند %d", a.Kind, a.NodeID, a.InboundID)
	}
	return b.String()
}

func formatEN(a analyzer.Alert) string {
	var b strings.Builder
	switch a.Kind {
	case analyzer.KindRouteDisrupted:
		fmt.Fprintf(&b, "Route disrupted (ROUTE_DISRUPTED)\nNode: %s | Inbound: %d", a.NodeID, a.InboundID)
		if a.Protocol != "" {
			fmt.Fprintf(&b, " (%s)", strings.TrimPrefix(strings.TrimSuffix(routeLabel("", 0, a.Protocol, a.Transport, a.Security), ")"), "/0 ("))
		}
		fmt.Fprintf(&b, "\nISP: %s\nSuccess: %.0f%% | p50 RTT: %.0fms | Early drops: %.0f%%\n",
			ispLabel(a), a.Success, a.P50, a.EarlyDrop)
		if len(a.Alternatives) > 0 {
			b.WriteString("Healthy Direct alternatives:\n")
			for i, alt := range a.Alternatives {
				fmt.Fprintf(&b, "  %d. %s — score %.1f, success %.0f%%, RTT %.0fms\n",
					i+1, routeLabel(alt.NodeID, alt.InboundID, alt.Protocol, alt.Transport, alt.Security), alt.Score, alt.Success, alt.P50)
			}
		}
	case analyzer.KindDPIThrottling:
		fmt.Fprintf(&b, "DPI throttling detected (DPI_THROTTLING)\nRoute: %s\nISP: %s\nHandshake success: %.0f%% | Retrans: %.1f%% | Throttle: %.0f%% | Goodput: %.0f KB/s | p50 RTT: %.0fms\n",
			routeLabel(a.NodeID, a.InboundID, a.Protocol, a.Transport, a.Security), ispLabel(a),
			a.Success, a.RetransPct, a.ThrottlePct, a.GoodputKBps, a.P50)
		if len(a.Alternatives) > 0 {
			b.WriteString("Healthy non-throttled Direct alternatives:\n")
			for i, alt := range a.Alternatives {
				fmt.Fprintf(&b, "  %d. %s — score %.1f, Retrans %.1f%%, Goodput %.0f KB/s, RTT %.0fms\n",
					i+1, routeLabel(alt.NodeID, alt.InboundID, alt.Protocol, alt.Transport, alt.Security),
					alt.Score, alt.RetransPct, alt.GoodputKBps, alt.P50)
			}
		}
	case analyzer.KindNetworkOutage:
		fmt.Fprintf(&b, "Mass network outage (NETWORK_OUTAGE)\nISP: %s\nAll active routes across %d nodes degraded simultaneously (nationwide outage or whitelist event).\nImportant: do NOT rotate server IPs; the issue is network-side.",
			ispLabel(a), a.Nodes)
	case analyzer.KindTunnelDown:
		fmt.Fprintf(&b, "Tunnel link down (TUNNEL_LINK_DOWN)\nNode: %s | Inbound: %d\nThe relay/tunnel link failed across all observed ISPs; the upstream link is the problem, not the ISPs.",
			a.NodeID, a.InboundID)
	case analyzer.KindRecovered:
		fmt.Fprintf(&b, "Route recovered (RECOVERED)\nRoute: %s\nISP: %s\nThe route returned healthy for 2 consecutive 5-minute windows.",
			routeLabel(a.NodeID, a.InboundID, a.Protocol, a.Transport, a.Security), ispLabel(a))
	case analyzer.KindProbingWarning:
		fmt.Fprintf(&b, "Active probing warning (PROBING_WARNING)\nNode: %s | Inbound: %d\nScore: %.0f/100\nRecommendation: consider rotating Port/SNI/REALITY target.",
			a.NodeID, a.InboundID, a.Success)
	default:
		fmt.Fprintf(&b, "%s — node %s inbound %d", a.Kind, a.NodeID, a.InboundID)
	}
	return b.String()
}
