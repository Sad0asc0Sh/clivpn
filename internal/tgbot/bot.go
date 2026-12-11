// Package tgbot implements clivpn's outbound-only interactive Telegram panel.
package tgbot

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"clivpn/internal/ai"
	"clivpn/internal/automation"
	"clivpn/internal/config"
	"clivpn/internal/dashboard"
	"clivpn/internal/doctor"
	"clivpn/internal/notify"
	"clivpn/internal/orchestration"
	"clivpn/internal/remediate"
	"clivpn/internal/storage"
	"clivpn/internal/subproxy"
	"clivpn/internal/tuner"
)

const (
	// MaxMessageBytes is Telegram's maximum UTF-8 message size.
	MaxMessageBytes   = 4096
	defaultAPIBase    = "https://api.telegram.org"
	defaultVersion    = "v1.13.0"
	planTTL           = 15 * time.Minute
	defaultPollSecond = 25
)

// Telegram markup types are shared with actionable push notifications.
type InlineKeyboardButton = notify.InlineKeyboardButton
type InlineKeyboardMarkup = notify.InlineKeyboardMarkup

// Chat, Message, CallbackQuery and Update model only the Bot API fields used.
type Chat struct {
	ID int64 `json:"id"`
}

type Message struct {
	MessageID int    `json:"message_id"`
	Chat      Chat   `json:"chat"`
	Text      string `json:"text"`
}

type CallbackQuery struct {
	ID      string   `json:"id"`
	Message *Message `json:"message"`
	Data    string   `json:"data"`
}

type Update struct {
	UpdateID      int64          `json:"update_id"`
	Message       *Message       `json:"message"`
	CallbackQuery *CallbackQuery `json:"callback_query"`
}

// Config contains runtime-only Telegram settings derived from app config.
type Config struct {
	Token             string
	APIBaseURL        string
	ProxyURL          string
	AlertChatID       string
	AdminChatIDs      []int64
	Language          string
	Version           string
	NodeLabels        map[string]string
	PollTimeoutSecond int
	HTTPClient        *http.Client
}

// FromConfig reuses the alert credentials/network settings and computes the
// effective administrator whitelist without duplicating Telegram secrets.
func FromConfig(cfg *config.Config) Config {
	return Config{
		Token:        cfg.Alerts.Telegram.BotToken,
		APIBaseURL:   cfg.Alerts.Telegram.APIBaseURL,
		ProxyURL:     cfg.Alerts.Telegram.ProxyURL,
		AlertChatID:  cfg.Alerts.Telegram.ChatID,
		AdminChatIDs: cfg.TelegramAdminIDs(),
		Language:     cfg.TelegramBot.Language,
		Version:      defaultVersion,
		NodeLabels:   cfg.NodeLabels,
	}
}

// Advisor is implemented by ai.Advisor and test fakes.
type Advisor interface {
	Analyze(ctx context.Context, in ai.Input) (string, error)
}

// Remediator is the safe prepare/execute/rollback surface of remediate.Engine.
//
// Every mutation goes through this interface, which is the only path the
// Telegram panel has to the remediation safety boundary. The panel cannot
// supply an arbitrary after-state: it can only reference a prepared operation.
type Remediator interface {
	Plan(ctx context.Context) ([]remediate.Plan, error)
	Preview(ctx context.Context, p remediate.Plan) (before, after map[string]any, err error)
	Prepare(ctx context.Context, p remediate.Plan, operator string) (*storage.Operation, error)
	Execute(ctx context.Context, ref, operator string) (*storage.Operation, error)
	Rollback(ctx context.Context, ref, operator string) (*storage.Operation, error)
	Pause(ctx context.Context, operator string) error
	Resume(ctx context.Context, operator string) error
	PauseState(ctx context.Context) (remediate.PauseState, error)
	Status(ctx context.Context) (remediate.Status, error)
	Reconcile(ctx context.Context) ([]storage.Operation, error)
	Report(ref string) (remediate.Report, error)
	Operation(ref string) (storage.Operation, error)
}

// PreflightInspector is optionally implemented by remediate.Engine to provide
// dependency impact, DNS-vs-port separation, and disruption warnings prior to confirmation.
type PreflightInspector interface {
	Preflight(ctx context.Context, p remediate.Plan, opts remediate.PreflightOptions) (remediate.PreflightReport, error)
}

// AutomationController exposes bounded automation & control-plane actions cleanly.
type AutomationController interface {
	Status() (automation.SafetyState, error)
	CurrentMode() string
	SetMode(mode, actor string) error
	PauseGlobal(actor, reason string) error
	ResumeGlobal(actor string) error
	PauseDNS(actor, reason string) error
	ResumeDNS(actor string) error
	PauseN8N(actor, reason string) error
	ResumeN8N(actor string) error
	EngageEmergencyStop(actor, reason string) error
	ReleaseEmergencyStop(actor string, acknowledged bool) error
	EmergencyStopState() (automation.EmergencyStopState, error)
	ProtectInbound(nodeID string, inboundID int, reason, actor string) error
	UnprotectInbound(nodeID string, inboundID int, actor string) error
	ListInboundProtections() ([]storage.InboundProtection, error)
	FreezeService(serviceID, actor, reason string) error
	UnfreezeService(serviceID, actor string) error
	ApprovePlan(ctx context.Context, planID, actor string, executeNow bool) (storage.RecoveryPlanRecord, *storage.AutomationOperationRecord, error)
	RejectPlan(planID, actor, reason string) (storage.RecoveryPlanRecord, error)
	RollbackOperation(ctx context.Context, opID, actor string) (storage.AutomationOperationRecord, error)
	SummarizeIncidentReport(ctx context.Context, incidentID string) (ai.AdvisoryIncidentReport, error)
	SuperviseIncident(ctx context.Context, incidentID string) (automation.SupervisionReport, error)
}

// Dependencies connects the router to live panel services.
type Dependencies struct {
	Config           *config.Config
	Store            *storage.Store
	Remediation      Remediator
	Advisor          Advisor
	AIInput          func() (ai.Input, error)
	Dashboard        func(ctx context.Context) dashboard.Model
	Objective        string
	Doctor           func(ctx context.Context) []doctor.Check
	KernelCheck      func() tuner.Report
	Sync             func(ctx context.Context) (string, error)
	InfraSync        func(ctx context.Context) (automation.SyncAllResult, error)
	MCPStatus        func(ctx context.Context) string
	Repair           func(ctx context.Context, action string) (string, error)
	BenchmarkConfig  config.BenchmarkConfig
	BenchmarkStop    func(operator, reason string) (int, error)
	CapabilityConfig config.CapabilityConfig
	LabConfig        config.LabConfig
	Automation       AutomationController
	AutomationConfig config.AutomationConfig
	DNSConfig        config.DNSManagerConfig
	N8NConfig        config.N8NConfig
	N8NHealth        func(ctx context.Context) orchestration.OrchestrationHealth
	N8NRequeue       func(ctx context.Context, actor string) (int, error)
	N8NFlush         func(ctx context.Context) (processed, delivered, deadLetter int, err error)
	Readiness        func(ctx context.Context) automation.ReadinessReport
	ConfigPath       string
	AIConfig         config.AIConfig
	SubProxyConfig   subproxy.Config
	Notifications    config.OperatorNotificationView
}

// Client is a minimal standard-library Telegram Bot API client.
type Client struct {
	token   string
	baseURL string
	hc      *http.Client
}

// NewClient constructs a client with optional HTTP/SOCKS5 proxy support.
func NewClient(cfg notify.ChannelConfig, hc *http.Client) (*Client, error) {
	base := strings.TrimRight(cfg.APIBaseURL, "/")
	if base == "" {
		base = defaultAPIBase
	}
	if hc == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		if cfg.ProxyURL != "" {
			proxy, err := url.Parse(cfg.ProxyURL)
			if err != nil {
				return nil, fmt.Errorf("telegram proxy_url: %w", err)
			}
			tr.Proxy = http.ProxyURL(proxy)
		}
		hc = &http.Client{Timeout: 40 * time.Second, Transport: tr}
	}
	return &Client{token: cfg.BotToken, baseURL: base, hc: hc}, nil
}

type apiEnvelope struct {
	OK          bool            `json:"ok"`
	Description string          `json:"description"`
	Result      json.RawMessage `json:"result"`
}

func safeError(err error, token string) string {
	if err == nil {
		return ""
	}
	return strings.ReplaceAll(err.Error(), token, "[redacted-token]")
}

func (c *Client) call(ctx context.Context, method string, payload, result any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	endpoint := c.baseURL + "/bot" + c.token + "/" + method
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("telegram %s: %s", method, safeError(err, c.token))
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("telegram %s: %s", method, safeError(err, c.token))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return fmt.Errorf("telegram %s response: %w", method, err)
	}
	var envelope apiEnvelope
	decodeErr := json.Unmarshal(raw, &envelope)
	if resp.StatusCode != http.StatusOK {
		if decodeErr == nil && envelope.Description != "" {
			return fmt.Errorf("telegram %s: %s (HTTP %d)", method, envelope.Description, resp.StatusCode)
		}
		return fmt.Errorf("telegram %s: HTTP %d", method, resp.StatusCode)
	}
	if decodeErr != nil {
		return fmt.Errorf("telegram %s response: %w", method, decodeErr)
	}
	if !envelope.OK {
		if envelope.Description == "" {
			envelope.Description = "unknown Bot API error"
		}
		return fmt.Errorf("telegram %s: %s", method, envelope.Description)
	}
	if result != nil && len(envelope.Result) > 0 {
		if err := json.Unmarshal(envelope.Result, result); err != nil {
			return fmt.Errorf("telegram %s result: %w", method, err)
		}
	}
	return nil
}

// GetUpdates performs one long-poll request.
func (c *Client) GetUpdates(ctx context.Context, offset int64, timeout int) ([]Update, error) {
	var updates []Update
	err := c.call(ctx, "getUpdates", map[string]any{
		"offset": offset, "timeout": timeout,
		"allowed_updates": []string{"message", "callback_query"},
	}, &updates)
	return updates, err
}

// SendMessage sends one HTML-safe message and returns its Telegram message ID.
func (c *Client) SendMessage(ctx context.Context, chatID int64, text string, keyboard *InlineKeyboardMarkup) (Message, error) {
	var msg Message
	payload := map[string]any{
		"chat_id": chatID, "text": text, "parse_mode": "HTML",
		"disable_web_page_preview": true,
	}
	if keyboard != nil {
		payload["reply_markup"] = keyboard
	}
	err := c.call(ctx, "sendMessage", payload, &msg)
	return msg, err
}

// EditMessageText replaces an existing panel message.
func (c *Client) EditMessageText(ctx context.Context, chatID int64, messageID int, text string, keyboard *InlineKeyboardMarkup) error {
	payload := map[string]any{
		"chat_id": chatID, "message_id": messageID, "text": text, "parse_mode": "HTML",
		"disable_web_page_preview": true,
	}
	if keyboard != nil {
		payload["reply_markup"] = keyboard
	} else {
		payload["reply_markup"] = &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{}}
	}
	return c.call(ctx, "editMessageText", payload, nil)
}

// AnswerCallbackQuery clears Telegram's client-side callback spinner.
func (c *Client) AnswerCallbackQuery(ctx context.Context, id string) error {
	return c.call(ctx, "answerCallbackQuery", map[string]any{"callback_query_id": id}, nil)
}

type telegramAPI interface {
	GetUpdates(ctx context.Context, offset int64, timeout int) ([]Update, error)
	SendMessage(ctx context.Context, chatID int64, text string, keyboard *InlineKeyboardMarkup) (Message, error)
	EditMessageText(ctx context.Context, chatID int64, messageID int, text string, keyboard *InlineKeyboardMarkup) error
	AnswerCallbackQuery(ctx context.Context, id string) error
}

type plannedAction struct {
	plan    remediate.Plan
	expires time.Time
}

type preparedAction struct {
	operationID string
	logID       int64
}

// Bot routes whitelisted commands and callbacks to live panel operations.
type Bot struct {
	cfg    Config
	api    telegramAPI
	deps   Dependencies
	admins map[int64]bool

	stateMu  sync.Mutex
	plans    map[string]plannedAction
	prepared map[string]preparedAction
	actionMu sync.Mutex
	aiMu     sync.Mutex

	// OnError receives asynchronous handler/polling errors, if configured.
	OnError func(error)
}

// New validates runtime settings and constructs a bot. An empty whitelist is
// valid but intentionally denies every command.
func New(cfg Config, deps Dependencies) (*Bot, error) {
	if strings.TrimSpace(cfg.Token) == "" {
		return nil, fmt.Errorf("telegram bot token is empty")
	}
	if cfg.APIBaseURL == "" {
		cfg.APIBaseURL = defaultAPIBase
	}
	if cfg.Language != "en" {
		cfg.Language = "fa"
	}
	if cfg.Version == "" {
		cfg.Version = defaultVersion
	}
	// Keep the server-side poll below the default client's 40s deadline.
	if cfg.PollTimeoutSecond <= 0 || cfg.PollTimeoutSecond > 30 {
		cfg.PollTimeoutSecond = defaultPollSecond
	}
	client, err := NewClient(notify.ChannelConfig{
		BotToken: cfg.Token, APIBaseURL: cfg.APIBaseURL, ProxyURL: cfg.ProxyURL,
	}, cfg.HTTPClient)
	if err != nil {
		return nil, err
	}
	admins := make(map[int64]bool, len(cfg.AdminChatIDs)+1)
	for _, id := range cfg.AdminChatIDs {
		if id != 0 {
			admins[id] = true
		}
	}
	if id, err := strconv.ParseInt(strings.TrimSpace(cfg.AlertChatID), 10, 64); err == nil && id != 0 {
		admins[id] = true
	}
	return &Bot{
		cfg: cfg, api: client, deps: deps, admins: admins,
		plans: map[string]plannedAction{}, prepared: map[string]preparedAction{},
	}, nil
}

// NewFromConfig builds a bot directly from application configuration.
func NewFromConfig(cfg *config.Config, deps Dependencies) (*Bot, error) {
	return New(FromConfig(cfg), deps)
}

func (b *Bot) isAdmin(chatID int64) bool { return b.admins[chatID] }

func (b *Bot) report(err error) {
	if err != nil && b.OnError != nil {
		b.OnError(err)
	}
}

// Run long-polls Telegram until cancellation, backing off on transient errors.
// It never opens a listener or configures a webhook.
func (b *Bot) Run(ctx context.Context) error {
	var offset int64
	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return nil
		}
		updates, err := b.api.GetUpdates(ctx, offset, b.cfg.PollTimeoutSecond)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			b.report(err)
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil
			case <-timer.C:
			}
			if backoff < 30*time.Second {
				backoff *= 2
				if backoff > 30*time.Second {
					backoff = 30 * time.Second
				}
			}
			continue
		}
		backoff = time.Second
		for _, update := range updates {
			if update.UpdateID >= offset {
				offset = update.UpdateID + 1
			}
			b.report(b.HandleUpdate(ctx, update))
		}
	}
}

// HandleUpdate applies the whitelist before any Bot API response. Unauthorized
// messages and callbacks return nil without answering or sending anything.
func (b *Bot) HandleUpdate(ctx context.Context, update Update) error {
	if update.Message != nil {
		if !b.isAdmin(update.Message.Chat.ID) {
			return nil
		}
		return b.handleMessage(ctx, update.Message)
	}
	if update.CallbackQuery != nil {
		cb := update.CallbackQuery
		if cb.Message == nil || !b.isAdmin(cb.Message.Chat.ID) {
			return nil
		}
		return b.handleCallback(ctx, cb)
	}
	return nil
}

func commandName(text string) string {
	fields := strings.Fields(strings.TrimSpace(text))
	if len(fields) == 0 {
		return ""
	}
	cmd := strings.ToLower(fields[0])
	if at := strings.IndexByte(cmd, '@'); at >= 0 {
		cmd = cmd[:at]
	}
	return cmd
}

func (b *Bot) handleMessage(ctx context.Context, msg *Message) error {
	chatID := msg.Chat.ID
	if looksLikeSecretMessage(msg.Text) {
		warn := localized(b.cfg.Language,
			"🔒 <b>هشدار امنیتی:</b> هرگز توکن یا کلید API را در پیام عادی تلگرام ارسال نکنید؛ پیام پردازش یا ذخیره نشد. برای ثبت کلیدها در سرور دستور <code>clivpn init</code> را اجرا کنید.",
			"🔒 <b>Security warning:</b> Never send API keys or tokens in Telegram chat messages. This message was ignored; configure secrets on the host using <code>clivpn init</code>.")
		return b.reply(ctx, chatID, 0, warn, backKeyboard(b.cfg.Language), nil)
	}
	fields := strings.Fields(strings.TrimSpace(msg.Text))
	arg := ""
	if len(fields) > 1 {
		arg = strings.ToLower(fields[1])
	}
	switch commandName(msg.Text) {
	case "/start", "/menu":
		text, keyboard, err := b.dashboard(ctx)
		return b.reply(ctx, chatID, 0, text, keyboard, err)
	case "/matrix":
		text, keyboard, err := b.matrixFiltered(ctx, arg)
		return b.reply(ctx, chatID, 0, text, keyboard, err)
	case "/speed":
		text, keyboard, err := b.speedFiltered(ctx, arg)
		return b.reply(ctx, chatID, 0, text, keyboard, err)
	case "/locations":
		text, keyboard, err := b.locations(ctx)
		return b.reply(ctx, chatID, 0, text, keyboard, err)
	case "/updown":
		text, keyboard, err := b.updown(ctx)
		return b.reply(ctx, chatID, 0, text, keyboard, err)
	case "/kernel", "/tune":
		text, keyboard, err := b.kernelView(ctx)
		return b.reply(ctx, chatID, 0, text, keyboard, err)
	case "/probes":
		text, keyboard, err := b.probes(ctx)
		return b.reply(ctx, chatID, 0, text, keyboard, err)
	case "/nodes":
		text, keyboard, err := b.nodes(ctx)
		return b.reply(ctx, chatID, 0, text, keyboard, err)
	case "/alerts":
		text, keyboard, err := b.alerts(ctx)
		return b.reply(ctx, chatID, 0, text, keyboard, err)
	case "/plan":
		text, keyboard, err := b.plan(ctx)
		return b.reply(ctx, chatID, 0, text, keyboard, err)
	case "/pause":
		return b.pauseMutations(ctx, chatID, 0)
	case "/resume":
		return b.resumeMutations(ctx, chatID, 0)
	case "/safety", "/status":
		return b.safetyStatus(ctx, chatID, 0)
	case "/reconcile":
		return b.reconcileOperations(ctx, chatID, 0)
	case "/aio", "/benchmark":
		text, keyboard, err := b.benchMenuView(ctx)
		return b.reply(ctx, chatID, 0, text, keyboard, err)
	case "/doctor":
		text, keyboard, err := b.doctorView(ctx)
		return b.reply(ctx, chatID, 0, text, keyboard, err)
	case "/ai":
		return b.runAI(ctx, chatID)
	case "/sync":
		return b.runSync(ctx, chatID, 0)
	case "/autopilot", "/automation", "/incidents", "/dns", "/n8n":
		switch commandName(msg.Text) {
		case "/incidents":
			text, keyboard, err := b.autoIncidentsView(ctx)
			return b.reply(ctx, chatID, 0, text, keyboard, err)
		case "/dns":
			text, keyboard, err := b.autoDNSView(ctx)
			return b.reply(ctx, chatID, 0, text, keyboard, err)
		case "/n8n":
			text, keyboard, err := b.autoN8NView(ctx)
			return b.reply(ctx, chatID, 0, text, keyboard, err)
		default:
			text, keyboard, err := b.uxAutopilotView(ctx)
			return b.reply(ctx, chatID, 0, text, keyboard, err)
		}
	case "/settings":
		text, keyboard, err := b.uxSettingsView(ctx)
		return b.reply(ctx, chatID, 0, text, keyboard, err)
	case "/ops":
		text, keyboard, err := b.uxOpsView(ctx)
		return b.reply(ctx, chatID, 0, text, keyboard, err)
	case "/isp", "/quality":
		text, keyboard, err := b.uxQualityView(ctx)
		return b.reply(ctx, chatID, 0, text, keyboard, err)
	case "/infra":
		text, keyboard, err := b.uxInfraView(ctx)
		return b.reply(ctx, chatID, 0, text, keyboard, err)
	case "/inventory":
		text, keyboard, err := b.autoInventoryView(ctx)
		return b.reply(ctx, chatID, 0, text, keyboard, err)
	case "/emergency", "/stop":
		text, keyboard, err := b.uxEmergencyConfirmView(ctx)
		return b.reply(ctx, chatID, 0, text, keyboard, err)
	default:
		text, keyboard, err := b.dashboard(ctx)
		return b.reply(ctx, chatID, 0, text, keyboard, err)
	}
}

func (b *Bot) handleCallback(ctx context.Context, cb *CallbackQuery) error {
	// Authorization has already happened. Answer only whitelisted callbacks.
	_ = b.api.AnswerCallbackQuery(ctx, cb.ID)
	chatID, messageID := cb.Message.Chat.ID, cb.Message.MessageID
	switch cb.Data {
	case "menu", "refresh":
		text, keyboard, err := b.dashboard(ctx)
		return b.reply(ctx, chatID, messageID, text, keyboard, err)
	case "matrix":
		text, keyboard, err := b.matrixFiltered(ctx, "all")
		return b.reply(ctx, chatID, messageID, text, keyboard, err)
	case "speed":
		text, keyboard, err := b.speedFiltered(ctx, "all")
		return b.reply(ctx, chatID, messageID, text, keyboard, err)
	case "locations":
		text, keyboard, err := b.locations(ctx)
		return b.reply(ctx, chatID, messageID, text, keyboard, err)
	case "updown":
		text, keyboard, err := b.updown(ctx)
		return b.reply(ctx, chatID, messageID, text, keyboard, err)
	case "kernel":
		text, keyboard, err := b.kernelView(ctx)
		return b.reply(ctx, chatID, messageID, text, keyboard, err)
	case "probes":
		text, keyboard, err := b.probes(ctx)
		return b.reply(ctx, chatID, messageID, text, keyboard, err)
	case "nodes":
		text, keyboard, err := b.nodes(ctx)
		return b.reply(ctx, chatID, messageID, text, keyboard, err)
	case "alerts":
		text, keyboard, err := b.alerts(ctx)
		return b.reply(ctx, chatID, messageID, text, keyboard, err)
	case "doctor":
		text, keyboard, err := b.doctorView(ctx)
		return b.reply(ctx, chatID, messageID, text, keyboard, err)
	case "plan":
		text, keyboard, err := b.plan(ctx)
		return b.reply(ctx, chatID, messageID, text, keyboard, err)
	case "history":
		text, keyboard, err := b.history(ctx)
		return b.reply(ctx, chatID, messageID, text, keyboard, err)
	case "pause":
		return b.pauseMutations(ctx, chatID, messageID)
	case "resume":
		return b.resumeMutations(ctx, chatID, messageID)
	case "safety":
		return b.safetyStatus(ctx, chatID, messageID)
	case "reconcile":
		return b.reconcileOperations(ctx, chatID, messageID)
	case "ai":
		return b.runAI(ctx, chatID)
	case "sync":
		return b.runSync(ctx, chatID, messageID)
	}
	if strings.HasPrefix(cb.Data, "matrix:") {
		text, keyboard, err := b.matrixFiltered(ctx, strings.TrimPrefix(cb.Data, "matrix:"))
		return b.reply(ctx, chatID, messageID, text, keyboard, err)
	}
	if strings.HasPrefix(cb.Data, "speed:") {
		text, keyboard, err := b.speedFiltered(ctx, strings.TrimPrefix(cb.Data, "speed:"))
		return b.reply(ctx, chatID, messageID, text, keyboard, err)
	}
	if strings.HasPrefix(cb.Data, "diff:") {
		return b.diffPlan(ctx, chatID, messageID, strings.TrimPrefix(cb.Data, "diff:"))
	}
	if strings.HasPrefix(cb.Data, "apply:") {
		return b.applyPlan(ctx, chatID, messageID, strings.TrimPrefix(cb.Data, "apply:"))
	}
	if strings.HasPrefix(cb.Data, "rollback:") {
		id, err := strconv.ParseInt(strings.TrimPrefix(cb.Data, "rollback:"), 10, 64)
		if err != nil {
			return b.reply(ctx, chatID, messageID, "", nil, fmt.Errorf("invalid rollback ID"))
		}
		return b.rollback(ctx, chatID, messageID, id)
	}
	if strings.HasPrefix(cb.Data, "bench:") {
		return b.handleBenchmarkCallback(ctx, chatID, messageID, cb.Data)
	}
	if strings.HasPrefix(cb.Data, "perf:") {
		return b.handlePerfCallback(ctx, chatID, messageID, cb.Data)
	}
	if strings.HasPrefix(cb.Data, "m3:") {
		return b.handleMilestone3Callback(ctx, chatID, messageID, cb.Data)
	}
	if strings.HasPrefix(cb.Data, "m4:") {
		return b.handleMilestone4Callback(ctx, chatID, messageID, cb.Data)
	}
	if strings.HasPrefix(cb.Data, "auto:") {
		return b.handleMilestone5Callback(ctx, chatID, messageID, cb.Data)
	}
	if strings.HasPrefix(cb.Data, "infra:") {
		return b.handleInfraCallback(ctx, chatID, messageID, cb.Data)
	}
	if strings.HasPrefix(cb.Data, "ux:") {
		return b.handleMilestone6Callback(ctx, chatID, messageID, cb.Data)
	}
	return b.reply(ctx, chatID, messageID, "", nil, fmt.Errorf("unknown callback"))
}

func (b *Bot) reply(ctx context.Context, chatID int64, messageID int, text string, keyboard *InlineKeyboardMarkup, viewErr error) error {
	if viewErr != nil {
		text = b.errorView(viewErr)
		keyboard = backKeyboard(b.cfg.Language)
	}
	if messageID > 0 {
		return b.edit(ctx, chatID, messageID, text, keyboard)
	}
	return b.send(ctx, chatID, text, keyboard)
}

func (b *Bot) send(ctx context.Context, chatID int64, text string, keyboard *InlineKeyboardMarkup) error {
	pages := SplitMessage(text)
	for i, page := range pages {
		var markup *InlineKeyboardMarkup
		if i == len(pages)-1 {
			markup = keyboard
		}
		if _, err := b.api.SendMessage(ctx, chatID, page, markup); err != nil {
			return err
		}
	}
	return nil
}

func (b *Bot) edit(ctx context.Context, chatID int64, messageID int, text string, keyboard *InlineKeyboardMarkup) error {
	// Callback messages are edited in place. Truncate long views instead of
	// sending untracked continuation messages that would become stale later.
	page := SplitMessage(text)[0]
	if err := b.api.EditMessageText(ctx, chatID, messageID, page, keyboard); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "message is not modified") {
			return nil
		}
		return err
	}
	return nil
}

func (b *Bot) runAI(ctx context.Context, chatID int64) error {
	status, err := b.api.SendMessage(ctx, chatID, b.aiStatusView(), nil)
	if err != nil {
		return err
	}
	b.aiMu.Lock()
	defer b.aiMu.Unlock()
	input := ai.Input{GeneratedAt: time.Now()}
	if b.deps.AIInput != nil {
		input, err = b.deps.AIInput()
	} else if b.deps.Store == nil {
		err = fmt.Errorf("panel store is unavailable")
	} else {
		input = automation.BuildAIInputWithPolicy(b.deps.Store, b.deps.Config, time.Hour, b.currentObjective())
	}
	if err == nil {
		report := ""
		source := "deterministic_fallback"
		fallbackReason := ""
		confidence := "insufficient_evidence"
		if len(input.BenchmarkEvidence) > 0 && len(input.Routes) > 0 {
			confidence = "medium"
		} else if len(input.Routes) > 0 {
			confidence = "low"
		}
		if b.deps.Advisor == nil {
			fallbackReason = ai.FallbackDisabled
			report = ai.DeterministicAnalysisReport(input, b.cfg.Language)
		} else {
			analysisCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
			if fa, ok := b.deps.Advisor.(interface {
				AnalyzeOrFallback(context.Context, ai.Input) ai.AnalysisResult
			}); ok {
				res := fa.AnalyzeOrFallback(analysisCtx, input)
				cancel()
				report = res.Text
				source = res.Source
				fallbackReason = res.FallbackReason
			} else {
				var aerr error
				report, aerr = b.deps.Advisor.Analyze(analysisCtx, input)
				cancel()
				if aerr != nil {
					fallbackReason = ai.FallbackProviderFailed
					report = ai.DeterministicAnalysisReport(input, b.cfg.Language) + "\n\n<i>" + html.EscapeString(localizeRawText(b.cfg.Language, aerr.Error())) + "</i>"
				} else {
					source = "ai"
				}
			}
		}
		if b.deps.Store != nil && strings.TrimSpace(report) != "" {
			repRaw, _ := json.Marshal(map[string]any{
				"source":          source,
				"fallback_reason": fallbackReason,
				"objective":       input.Objective,
			})
			_ = b.deps.Store.InsertAIReport(storage.AIReportRecord{
				Timestamp:          time.Now().UTC(),
				Kind:               "on_demand",
				Source:             source,
				FallbackReason:     fallbackReason,
				SummaryFA:          report,
				ReportJSON:         string(repRaw),
				EvidenceConfidence: confidence,
			})
		}
		outText := b.aiResultView(report)
		if source != "" {
			srcLine := fmt.Sprintf("\n\n<i>%s: %s", localized(b.cfg.Language, "منبع", "Source"), html.EscapeString(source))
			if fallbackReason != "" {
				srcLine += fmt.Sprintf(" | fallback=%s", html.EscapeString(fallbackReason))
			}
			srcLine += fmt.Sprintf(" | %s: %s</i>", localized(b.cfg.Language, "اعتماد شواهد", "Confidence"), html.EscapeString(localizeLifecycleState(b.cfg.Language, confidence)))
			outText += srcLine
		}
		return b.edit(ctx, chatID, status.MessageID, outText, backKeyboard(b.cfg.Language))
	}
	return b.reply(ctx, chatID, status.MessageID, "", nil, err)
}

func (b *Bot) runSync(ctx context.Context, chatID int64, messageID int) error {
	if messageID == 0 {
		msg, err := b.api.SendMessage(ctx, chatID, b.syncStatusView(), nil)
		if err != nil {
			return err
		}
		messageID = msg.MessageID
	} else if err := b.edit(ctx, chatID, messageID, b.syncStatusView(), nil); err != nil {
		return err
	}
	if b.deps.Sync == nil {
		return b.reply(ctx, chatID, messageID, "", nil, fmt.Errorf("3x-ui sync is unavailable"))
	}
	result, err := b.deps.Sync(ctx)
	if err != nil {
		return b.reply(ctx, chatID, messageID, "", nil, err)
	}
	return b.edit(ctx, chatID, messageID, b.syncResultView(result), backKeyboard(b.cfg.Language))
}

func (b *Bot) plan(ctx context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Remediation == nil {
		return "", nil, fmt.Errorf("anti-DPI remediation is unavailable")
	}
	b.stateMu.Lock()
	b.prunePlansLocked()
	pendingApply := len(b.prepared) > 0
	b.stateMu.Unlock()
	if pendingApply {
		return "", nil, fmt.Errorf("an apply outcome is uncertain; retry it before creating new plans")
	}
	plans, err := b.deps.Remediation.Plan(ctx)
	if err != nil {
		return "", nil, err
	}
	tokens := make([]string, len(plans))
	b.stateMu.Lock()
	b.prunePlansLocked()
	for i, plan := range plans {
		tokenBytes := make([]byte, 8)
		if _, err := rand.Read(tokenBytes); err != nil {
			b.stateMu.Unlock()
			return "", nil, fmt.Errorf("create callback token: %w", err)
		}
		tokens[i] = hex.EncodeToString(tokenBytes)
		b.plans[tokens[i]] = plannedAction{plan: plan, expires: time.Now().Add(planTTL)}
	}
	b.stateMu.Unlock()
	return remediationPlansView(b.cfg.Language, plans, tokens)
}

func (b *Bot) prunePlansLocked() {
	now := time.Now()
	for token, action := range b.plans {
		_, uncertain := b.prepared[token]
		if !uncertain && now.After(action.expires) {
			delete(b.plans, token)
		}
	}
}

func (b *Bot) planned(token string) (plannedAction, bool) {
	b.stateMu.Lock()
	defer b.stateMu.Unlock()
	action, ok := b.plans[token]
	_, uncertain := b.prepared[token]
	if !ok || (!uncertain && time.Now().After(action.expires)) {
		delete(b.plans, token)
		delete(b.prepared, token)
		return plannedAction{}, false
	}
	return action, true
}

func (b *Bot) prepare(ctx context.Context, token string, action plannedAction, operator string) (preparedAction, error) {
	b.stateMu.Lock()
	prepared, ok := b.prepared[token]
	b.stateMu.Unlock()
	if ok {
		return prepared, nil
	}
	op, err := b.deps.Remediation.Prepare(ctx, action.plan, operator)
	if err != nil {
		return preparedAction{}, err
	}
	prepared = preparedAction{operationID: op.OperationID, logID: op.ID}
	b.stateMu.Lock()
	b.prepared[token] = prepared
	action.expires = time.Now().Add(planTTL)
	b.plans[token] = action
	b.stateMu.Unlock()
	return prepared, nil
}

func (b *Bot) diffPlan(ctx context.Context, chatID int64, messageID int, token string) error {
	b.actionMu.Lock()
	defer b.actionMu.Unlock()
	action, ok := b.planned(token)
	if !ok {
		return b.reply(ctx, chatID, messageID, "", nil, fmt.Errorf("plan expired; open /plan again"))
	}
	before, after, err := b.deps.Remediation.Preview(ctx, action.plan)
	if err != nil {
		return b.reply(ctx, chatID, messageID, "", nil, err)
	}
	var preflight *remediate.PreflightReport
	if pi, ok := b.deps.Remediation.(PreflightInspector); ok {
		rep, _ := pi.Preflight(ctx, action.plan, remediate.PreflightOptions{
			Actor: fmt.Sprintf("telegram:%d", chatID),
		})
		preflight = &rep
	}
	text, keyboard := remediationDiffWithPreflightView(b.cfg.Language, action.plan, token, before, after, preflight)
	return b.edit(ctx, chatID, messageID, text, keyboard)
}

func (b *Bot) applyPlan(ctx context.Context, chatID int64, messageID int, token string) error {
	b.actionMu.Lock()
	defer b.actionMu.Unlock()
	action, ok := b.planned(token)
	if !ok {
		return b.reply(ctx, chatID, messageID, "", nil, fmt.Errorf("plan expired; open /plan again"))
	}
	// Clicking Confirm & Apply is an explicit human administrator approval.
	approvedAction := action
	approvedAction.plan.ExplicitApproval = true
	if strings.TrimSpace(approvedAction.plan.AuthorizationRef) == "" {
		approvedAction.plan.AuthorizationRef = fmt.Sprintf("telegram:%d:%s", chatID, token)
	}
	b.stateMu.Lock()
	_, retry := b.prepared[token]
	conflict := len(b.prepared) > 0 && !retry
	b.stateMu.Unlock()
	if conflict {
		return b.reply(ctx, chatID, messageID, "", nil, fmt.Errorf("another apply outcome is uncertain; retry it first"))
	}
	operator := fmt.Sprintf("telegram:%d", chatID)
	prepared, err := b.prepare(ctx, token, approvedAction, operator)
	if err != nil {
		return b.reply(ctx, chatID, messageID, "", nil, err)
	}
	// A previous attempt that reached a verified terminal outcome must never be
	// replayed under the same operation ID. A fresh preparation is required.
	if existing, oerr := b.deps.Remediation.Operation(prepared.operationID); oerr == nil && remediate.IsTerminal(existing.State) {
		b.stateMu.Lock()
		delete(b.prepared, token)
		b.stateMu.Unlock()
		prepared, err = b.prepare(ctx, token, approvedAction, operator)
		if err != nil {
			return b.reply(ctx, chatID, messageID, "", nil, err)
		}
	}
	op, execErr := b.deps.Remediation.Execute(ctx, prepared.operationID, operator)
	if execErr != nil {
		// Keep this exact operation and callback for an idempotent
		// reconciliation retry. Invalidate every competing plan.
		b.stateMu.Lock()
		for key := range b.plans {
			if key != token {
				delete(b.plans, key)
			}
		}
		b.stateMu.Unlock()
		state := "unknown"
		if op != nil {
			state = op.State
		}
		text, keyboard := remediationApplyErrorView(b.cfg.Language, action.plan, prepared.logID, token, state, execErr)
		return b.edit(ctx, chatID, messageID, text, keyboard)
	}
	// Any successful mutation invalidates all other plan previews.
	b.stateMu.Lock()
	b.plans = map[string]plannedAction{}
	b.prepared = map[string]preparedAction{}
	b.stateMu.Unlock()
	text, keyboard := remediationAppliedOperationView(b.cfg.Language, action.plan, op)
	return b.edit(ctx, chatID, messageID, text, keyboard)
}

func (b *Bot) history(ctx context.Context) (string, *InlineKeyboardMarkup, error) {
	if b.deps.Store == nil {
		return "", nil, fmt.Errorf("panel store is unavailable")
	}
	ops, err := b.deps.Store.Operations(20)
	if err != nil {
		return "", nil, err
	}
	return remediationHistoryView(b.cfg.Language, ops)
}

func (b *Bot) rollback(ctx context.Context, chatID int64, messageID int, id int64) error {
	if b.deps.Remediation == nil {
		return b.reply(ctx, chatID, messageID, "", nil, fmt.Errorf("anti-DPI remediation is unavailable"))
	}
	b.actionMu.Lock()
	defer b.actionMu.Unlock()
	b.stateMu.Lock()
	uncertain := len(b.prepared) > 0
	b.stateMu.Unlock()
	if uncertain {
		return b.reply(ctx, chatID, messageID, "", nil, fmt.Errorf("an apply outcome is uncertain; retry it before rollback"))
	}
	// Rollback remains available while remediation is paused.
	op, err := b.deps.Remediation.Rollback(ctx, strconv.FormatInt(id, 10), fmt.Sprintf("telegram:%d", chatID))
	if err != nil {
		return b.reply(ctx, chatID, messageID, "", nil, err)
	}
	b.stateMu.Lock()
	b.plans = map[string]plannedAction{}
	b.stateMu.Unlock()
	text, keyboard := remediationRolledBackView(b.cfg.Language, id, op.State)
	return b.edit(ctx, chatID, messageID, text, keyboard)
}

// pauseMutations blocks all new remediation mutations. Only whitelisted
// administrators reach this handler.
func (b *Bot) pauseMutations(ctx context.Context, chatID int64, messageID int) error {
	if b.deps.Remediation == nil {
		return b.reply(ctx, chatID, messageID, "", nil, fmt.Errorf("anti-DPI remediation is unavailable"))
	}
	if err := b.deps.Remediation.Pause(ctx, fmt.Sprintf("telegram:%d", chatID)); err != nil {
		return b.reply(ctx, chatID, messageID, "", nil, err)
	}
	return b.safetyStatus(ctx, chatID, messageID)
}

// resumeMutations clears the pause flag. It never enables autonomous
// optimization.
func (b *Bot) resumeMutations(ctx context.Context, chatID int64, messageID int) error {
	if b.deps.Remediation == nil {
		return b.reply(ctx, chatID, messageID, "", nil, fmt.Errorf("anti-DPI remediation is unavailable"))
	}
	if err := b.deps.Remediation.Resume(ctx, fmt.Sprintf("telegram:%d", chatID)); err != nil {
		return b.reply(ctx, chatID, messageID, "", nil, err)
	}
	return b.safetyStatus(ctx, chatID, messageID)
}

// safetyStatus renders the read-only remediation safety status.
func (b *Bot) safetyStatus(ctx context.Context, chatID int64, messageID int) error {
	if b.deps.Remediation == nil {
		return b.reply(ctx, chatID, messageID, "", nil, fmt.Errorf("anti-DPI remediation is unavailable"))
	}
	st, err := b.deps.Remediation.Status(ctx)
	if err != nil {
		return b.reply(ctx, chatID, messageID, "", nil, err)
	}
	text, keyboard := remediationSafetyView(b.cfg.Language, st)
	return b.reply(ctx, chatID, messageID, text, keyboard, nil)
}

// reconcileOperations resolves interrupted or ambiguous operations against the
// live remote state.
func (b *Bot) reconcileOperations(ctx context.Context, chatID int64, messageID int) error {
	if b.deps.Remediation == nil {
		return b.reply(ctx, chatID, messageID, "", nil, fmt.Errorf("anti-DPI remediation is unavailable"))
	}
	ops, err := b.deps.Remediation.Reconcile(ctx)
	if err != nil {
		return b.reply(ctx, chatID, messageID, "", nil, err)
	}
	text, keyboard := remediationReconcileView(b.cfg.Language, ops)
	return b.reply(ctx, chatID, messageID, text, keyboard, nil)
}

func (b *Bot) aiResultView(report string) string {
	if b.cfg.Language == "en" {
		return "<b>🤖 AI route &amp; anti-DPI analysis</b>\n\n" + html.EscapeString(strings.TrimSpace(report))
	}
	return "<b>🤖 تحلیل هوش مصنوعی مسیرها و ضد-DPI</b>\n\n" + html.EscapeString(strings.TrimSpace(report))
}

// localNodeID returns the configured panel-host identity, if available. It is used to
// resolve role-aware heartbeat sources consistently across every Telegram view.
func (b *Bot) localNodeID() string {
	if b.deps.Config != nil {
		return strings.TrimSpace(b.deps.Config.Panel.NodeID)
	}
	return ""
}
