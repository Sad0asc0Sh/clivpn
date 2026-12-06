package config

import (
	"fmt"
	"reflect"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Performance objectives of the unified performance intelligence view.
const (
	ObjectiveBalanced = "balanced"
	ObjectiveSpeed    = "speed"
	ObjectiveGaming   = "gaming"
)

// OperatorConfig is the simplified settings surface. Every field is optional and maps onto an
// existing advanced section: a value set here takes precedence, and an empty value leaves the
// advanced section untouched, so an older configuration file never loses a setting.
type OperatorConfig struct {
	// AutomationMode is monitor | shadow | approval | controlled_auto.
	AutomationMode string `yaml:"automation_mode,omitempty"`
	// PerformanceObjective is balanced | speed | gaming.
	PerformanceObjective string `yaml:"performance_objective,omitempty"`
	// AuthorizedServers narrows automated recovery to these node IDs (empty: no extra restriction).
	AuthorizedServers []string `yaml:"authorized_servers,omitempty"`
	// AuthorizedServices narrows automated recovery to these service IDs (empty: no extra restriction).
	AuthorizedServices []string `yaml:"authorized_services,omitempty"`

	AI            *OperatorAIConfig           `yaml:"ai_supervisor,omitempty"`
	N8N           *OperatorN8NConfig          `yaml:"n8n_connection,omitempty"`
	Budgets       *OperatorBudgetConfig       `yaml:"resource_budgets,omitempty"`
	Notifications *OperatorNotificationConfig `yaml:"notifications,omitempty"`
}

// OperatorAIConfig is the advisory AI provider as the operator sees it. The API key itself
// stays in the advanced ai.api_key field or environment and is never written by the wizard.
type OperatorAIConfig struct {
	Enabled           *bool  `yaml:"enabled,omitempty"`
	Provider          string `yaml:"provider,omitempty"` // OpenAI-compatible base URL
	Model             string `yaml:"model,omitempty"`
	MaxRequestsPerDay int    `yaml:"max_requests_per_day,omitempty"`
}

// OperatorN8NConfig is the n8n connection as the operator sees it.
type OperatorN8NConfig struct {
	Enabled *bool  `yaml:"enabled,omitempty"`
	URL     string `yaml:"url,omitempty"`
}

// OperatorBudgetConfig groups the resource budgets the operator is expected to understand.
type OperatorBudgetConfig struct {
	MaxConcurrentRecoveries   int `yaml:"max_concurrent_recoveries,omitempty"`
	MaxRecoveryActionsPerHour int `yaml:"max_recovery_actions_per_hour,omitempty"`
	AIRequestsPerDay          int `yaml:"ai_requests_per_day,omitempty"`
	BenchmarkDailyMB          int `yaml:"benchmark_daily_mb,omitempty"`
}

// OperatorNotificationConfig holds notification preferences. Pointers distinguish "not set"
// (leave the advanced setting alone) from an explicit false.
type OperatorNotificationConfig struct {
	DailyDigest *bool `yaml:"daily_digest,omitempty"`
	TelegramBot *bool `yaml:"telegram_bot,omitempty"`
}

// SettingOverride records that an operator-level setting took precedence over an advanced one,
// so the effective configuration is always explainable.
type SettingOverride struct {
	OperatorKey string `json:"operator_key"`
	AdvancedKey string `json:"advanced_key"`
	Value       string `json:"value"`
	Previous    string `json:"previous,omitempty"`
}

// OperatorView is the read-only simplified settings report shown by `clivpn settings`.
type OperatorView struct {
	AutomationMode             string                   `json:"automation_mode"`
	ConfigAutomationMode       string                   `json:"config_automation_mode,omitempty"`
	PersistedAutomationMode    string                   `json:"persisted_automation_mode,omitempty"`
	ModeMismatch               bool                     `json:"mode_mismatch,omitempty"`
	AuthorizationRevoked       bool                     `json:"authorization_revoked,omitempty"`
	ControlledAutoAuthorized   bool                     `json:"controlled_auto_authorized"`
	ControlledAutoAuthorizedBy string                   `json:"controlled_auto_authorized_by,omitempty"`
	PerformanceObjective       string                   `json:"performance_objective"`
	AuthorizedServers          []string                 `json:"authorized_servers"`
	AuthorizedServices         []string                 `json:"authorized_services"`
	AI                         OperatorAIStatus         `json:"ai_supervisor"`
	N8N                        OperatorN8NStatus        `json:"n8n_connection"`
	Budgets                    OperatorBudgetView       `json:"resource_budgets"`
	Notifications              OperatorNotificationView `json:"notifications"`
	Overrides                  []SettingOverride        `json:"overrides,omitempty"`
	UnknownKeys                []string                 `json:"unknown_keys,omitempty"`
	LoadWarnings               []string                 `json:"load_warnings,omitempty"`
}

// OperatorAIStatus reports the effective advisory AI configuration (never the API key).
type OperatorAIStatus struct {
	Enabled                      bool   `json:"enabled"`
	Provider                     string `json:"provider,omitempty"`
	Model                        string `json:"model,omitempty"`
	MaxRequestsPerDay            int    `json:"max_requests_per_day"`
	MaxIncidentReportsPerEpisode int    `json:"max_incident_reports_per_episode"`
}

// OperatorN8NStatus reports the effective n8n connection.
type OperatorN8NStatus struct {
	Enabled    bool   `json:"enabled"`
	URL        string `json:"url,omitempty"`
	Management string `json:"management,omitempty"`
}

// OperatorBudgetView reports the effective resource budgets.
type OperatorBudgetView struct {
	MaxConcurrentRecoveries   int `json:"max_concurrent_recoveries"`
	MaxRecoveryActionsPerHour int `json:"max_recovery_actions_per_hour"`
	AIRequestsPerDay          int `json:"ai_requests_per_day"`
	BenchmarkDailyMB          int `json:"benchmark_daily_mb"`
}

// OperatorNotificationView reports the effective notification preferences.
type OperatorNotificationView struct {
	DailyDigest bool `json:"daily_digest"`
	TelegramBot bool `json:"telegram_bot"`
}

// Objective returns the normalized performance objective.
func (c *Config) Objective() string {
	switch strings.ToLower(strings.TrimSpace(c.Operator.PerformanceObjective)) {
	case ObjectiveSpeed, ObjectiveGaming:
		return strings.ToLower(strings.TrimSpace(c.Operator.PerformanceObjective))
	default:
		return ObjectiveBalanced
	}
}

// OperatorSettings builds the simplified read-only settings report.
func (c *Config) OperatorSettings() OperatorView {
	empty := []string{}
	authBy, authErr := ValidateControlledAutoAuthorizer(c.Automation.ControlledAutoAuthorizedBy)
	v := OperatorView{
		AutomationMode:             c.Automation.Mode,
		ConfigAutomationMode:       c.Automation.Mode,
		ControlledAutoAuthorized:   authErr == nil,
		ControlledAutoAuthorizedBy: authBy,
		PerformanceObjective:       c.Objective(),
		AuthorizedServers:          append(empty, c.Automation.AuthorizedServers...),
		AuthorizedServices:         append(empty, c.Automation.AuthorizedServices...),
		AI: OperatorAIStatus{
			Enabled: c.AI.Enabled, Provider: c.AI.APIBaseURL, Model: c.AI.Model,
			MaxRequestsPerDay: c.AI.MaxRequestsPerDay, MaxIncidentReportsPerEpisode: c.AI.MaxIncidentReportsPerEpisode,
		},
		N8N: OperatorN8NStatus{Enabled: c.N8N.Enabled, URL: c.N8N.BaseURL, Management: c.N8N.Management},
		Budgets: OperatorBudgetView{
			MaxConcurrentRecoveries:   c.Automation.MaxConcurrentOperations,
			MaxRecoveryActionsPerHour: c.Automation.MaxActionsPerWindow,
			AIRequestsPerDay:          c.AI.MaxRequestsPerDay,
			BenchmarkDailyMB:          c.Benchmark.Scheduler.GlobalDailyMB,
		},
		Notifications: OperatorNotificationView{DailyDigest: c.AI.DailyDigest, TelegramBot: c.TelegramBot.Enabled},
		Overrides:     append([]SettingOverride(nil), c.Overrides...),
		UnknownKeys:   append([]string(nil), c.UnknownKeys...),
		LoadWarnings:  append([]string(nil), c.LoadWarnings...),
	}
	return v
}

// applyOperatorSettings maps the operator surface onto the advanced sections before any
// validation runs, so every existing clamp and safety invariant applies to the effective values.
func applyOperatorSettings(cfg *Config) error {
	op := cfg.Operator
	note := func(operatorKey, advancedKey, value, previous string) {
		cfg.Overrides = append(cfg.Overrides, SettingOverride{
			OperatorKey: operatorKey, AdvancedKey: advancedKey, Value: value, Previous: previous,
		})
	}
	list := func(items []string) []string {
		out := make([]string, 0, len(items))
		for _, it := range items {
			if t := strings.TrimSpace(it); t != "" {
				out = append(out, t)
			}
		}
		return out
	}

	if raw := strings.TrimSpace(op.AutomationMode); raw != "" {
		m := strings.ToLower(raw)
		switch m {
		case "monitor", "shadow", "approval", "controlled_auto":
		default:
			return fmt.Errorf("operator.automation_mode %q (want monitor|shadow|approval|controlled_auto)", raw)
		}
		if m != cfg.Automation.Mode {
			note("operator.automation_mode", "automation.mode", m, cfg.Automation.Mode)
		}
		cfg.Automation.Mode = m
	}
	switch strings.ToLower(strings.TrimSpace(op.PerformanceObjective)) {
	case "", ObjectiveBalanced:
		cfg.Operator.PerformanceObjective = ObjectiveBalanced
	case ObjectiveSpeed, ObjectiveGaming:
		cfg.Operator.PerformanceObjective = strings.ToLower(strings.TrimSpace(op.PerformanceObjective))
	default:
		return fmt.Errorf("operator.performance_objective %q (want balanced|speed|gaming)", op.PerformanceObjective)
	}
	if len(op.AuthorizedServers) > 0 {
		if servers := list(op.AuthorizedServers); len(servers) > 0 {
			cfg.Automation.AuthorizedServers = servers
			note("operator.authorized_servers", "automation.authorized_servers", strings.Join(servers, ","), "")
		}
	}
	if len(op.AuthorizedServices) > 0 {
		if services := list(op.AuthorizedServices); len(services) > 0 {
			cfg.Automation.AuthorizedServices = services
			note("operator.authorized_services", "automation.authorized_services", strings.Join(services, ","), "")
		}
	}

	if ai := op.AI; ai != nil {
		if ai.Enabled != nil {
			note("operator.ai_supervisor.enabled", "ai.enabled", strconv.FormatBool(*ai.Enabled), strconv.FormatBool(cfg.AI.Enabled))
			cfg.AI.Enabled = *ai.Enabled
		}
		if u := strings.TrimSpace(ai.Provider); u != "" {
			if err := validateExternalServiceURL(u, false); err != nil {
				return fmt.Errorf("operator.ai_supervisor.provider: %w", err)
			}
			note("operator.ai_supervisor.provider", "ai.api_base_url", u, cfg.AI.APIBaseURL)
			cfg.AI.APIBaseURL = u
		}
		if m := strings.TrimSpace(ai.Model); m != "" {
			note("operator.ai_supervisor.model", "ai.model", m, cfg.AI.Model)
			cfg.AI.Model = m
		}
		if ai.MaxRequestsPerDay > 0 {
			note("operator.ai_supervisor.max_requests_per_day", "ai.max_requests_per_day", strconv.Itoa(ai.MaxRequestsPerDay), strconv.Itoa(cfg.AI.MaxRequestsPerDay))
			cfg.AI.MaxRequestsPerDay = ai.MaxRequestsPerDay
		}
	}

	if n := op.N8N; n != nil {
		if n.Enabled != nil {
			note("operator.n8n_connection.enabled", "n8n.enabled", strconv.FormatBool(*n.Enabled), strconv.FormatBool(cfg.N8N.Enabled))
			cfg.N8N.Enabled = *n.Enabled
		}
		if u := strings.TrimSpace(n.URL); u != "" {
			note("operator.n8n_connection.url", "n8n.base_url", u, cfg.N8N.BaseURL)
			cfg.N8N.BaseURL = u
		}
	}

	if b := op.Budgets; b != nil {
		if b.MaxConcurrentRecoveries > 0 {
			note("operator.resource_budgets.max_concurrent_recoveries", "automation.max_concurrent_operations",
				strconv.Itoa(b.MaxConcurrentRecoveries), strconv.Itoa(cfg.Automation.MaxConcurrentOperations))
			cfg.Automation.MaxConcurrentOperations = b.MaxConcurrentRecoveries
		}
		if b.MaxRecoveryActionsPerHour > 0 {
			note("operator.resource_budgets.max_recovery_actions_per_hour", "automation.max_actions_per_window",
				strconv.Itoa(b.MaxRecoveryActionsPerHour), strconv.Itoa(cfg.Automation.MaxActionsPerWindow))
			cfg.Automation.MaxActionsPerWindow = b.MaxRecoveryActionsPerHour
			cfg.Automation.OscillationWindowSeconds = 3600
		}
		if b.AIRequestsPerDay > 0 {
			note("operator.resource_budgets.ai_requests_per_day", "ai.max_requests_per_day",
				strconv.Itoa(b.AIRequestsPerDay), strconv.Itoa(cfg.AI.MaxRequestsPerDay))
			cfg.AI.MaxRequestsPerDay = b.AIRequestsPerDay
		}
		if b.BenchmarkDailyMB > 0 {
			note("operator.resource_budgets.benchmark_daily_mb", "benchmark.scheduler.global_daily_mb",
				strconv.Itoa(b.BenchmarkDailyMB), strconv.Itoa(cfg.Benchmark.Scheduler.GlobalDailyMB))
			cfg.Benchmark.Scheduler.GlobalDailyMB = b.BenchmarkDailyMB
		}
	}

	if n := op.Notifications; n != nil {
		if n.DailyDigest != nil {
			note("operator.notifications.daily_digest", "ai.daily_digest", strconv.FormatBool(*n.DailyDigest), strconv.FormatBool(cfg.AI.DailyDigest))
			cfg.AI.DailyDigest = *n.DailyDigest
		}
		if n.TelegramBot != nil {
			note("operator.notifications.telegram_bot", "telegram_bot.enabled", strconv.FormatBool(*n.TelegramBot), strconv.FormatBool(cfg.TelegramBot.Enabled))
			cfg.TelegramBot.Enabled = *n.TelegramBot
		}
	}
	return nil
}

// --- YAML key awareness: unknown keys are reported and preserved, never discarded ---

// yamlField resolves the struct field a YAML key maps to.
func yamlField(t reflect.Type, key string) (reflect.StructField, bool) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return reflect.StructField{}, false
	}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if f.PkgPath != "" {
			continue
		}
		parts := strings.Split(f.Tag.Get("yaml"), ",")
		name := parts[0]
		if name == "-" {
			continue
		}
		if name == "" {
			name = strings.ToLower(f.Name)
		}
		if name == key {
			return f, true
		}
	}
	return reflect.StructField{}, false
}

func structOf(t reflect.Type) (reflect.Type, bool) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t, t.Kind() == reflect.Struct
}

// unknownKeyPaths lists the dot-paths of mapping keys a document carries that the configuration
// type does not define, so the operator is told which settings are preserved but not interpreted.
func unknownKeyPaths(doc *yaml.Node) []string {
	var out []string
	var walk func(n *yaml.Node, t reflect.Type, prefix string)
	walk = func(n *yaml.Node, t reflect.Type, prefix string) {
		if n == nil {
			return
		}
		switch n.Kind {
		case yaml.DocumentNode:
			if len(n.Content) > 0 {
				walk(n.Content[0], t, prefix)
			}
		case yaml.MappingNode:
			st, ok := structOf(t)
			if !ok {
				return // free-form map: every key is data
			}
			for i := 0; i+1 < len(n.Content); i += 2 {
				k, v := n.Content[i], n.Content[i+1]
				if k.Kind != yaml.ScalarNode {
					continue
				}
				path := k.Value
				if prefix != "" {
					path = prefix + "." + path
				}
				f, known := yamlField(st, k.Value)
				if !known {
					out = append(out, path)
					continue
				}
				walk(v, f.Type, path)
			}
		}
	}
	walk(doc, reflect.TypeOf(Config{}), "")
	return out
}

// mergeConfigNodes writes every key of next into base while keeping the keys base carries that
// the configuration type does not define (unknown keys and their comments). A key the type
// defines but next omits was cleared by the caller and is dropped. It reports whether base was
// a usable document; otherwise the caller writes next unchanged.
func mergeConfigNodes(base, next *yaml.Node) bool {
	if base == nil || next == nil {
		return false
	}
	b, n := base, next
	if b.Kind == yaml.DocumentNode {
		if len(b.Content) == 0 {
			return false
		}
		b = b.Content[0]
	}
	if n.Kind == yaml.DocumentNode {
		if len(n.Content) == 0 {
			return false
		}
		n = n.Content[0]
	}
	if b.Kind != yaml.MappingNode || n.Kind != yaml.MappingNode {
		return false
	}
	mergeMappings(b, n, reflect.TypeOf(Config{}))
	return true
}

func mergeMappings(base, next *yaml.Node, t reflect.Type) {
	st, ok := structOf(t)
	if !ok || base.Kind != yaml.MappingNode || next.Kind != yaml.MappingNode {
		*base = *next
		return
	}
	present := map[string]bool{}
	for i := 0; i+1 < len(next.Content); i += 2 {
		if next.Content[i].Kind == yaml.ScalarNode {
			present[next.Content[i].Value] = true
		}
	}
	index := map[string]int{}
	kept := make([]*yaml.Node, 0, len(base.Content))
	for i := 0; i+1 < len(base.Content); i += 2 {
		k, v := base.Content[i], base.Content[i+1]
		if k.Kind == yaml.ScalarNode {
			if _, known := yamlField(st, k.Value); known && !present[k.Value] {
				continue // cleared setting
			}
			index[k.Value] = len(kept)
		}
		kept = append(kept, k, v)
	}
	base.Content = kept

	for i := 0; i+1 < len(next.Content); i += 2 {
		k, v := next.Content[i], next.Content[i+1]
		j, found := index[k.Value]
		if !found {
			base.Content = append(base.Content, k, v)
			continue
		}
		oldKey, oldVal := base.Content[j], base.Content[j+1]
		if f, known := yamlField(st, k.Value); known {
			if _, isStruct := structOf(f.Type); isStruct && oldVal.Kind == yaml.MappingNode && v.Kind == yaml.MappingNode {
				mergeMappings(oldVal, v, f.Type)
				continue
			}
		}
		// Keep the comment attached to the existing key; take the new value.
		k.HeadComment, k.LineComment, k.FootComment = oldKey.HeadComment, oldKey.LineComment, oldKey.FootComment
		base.Content[j], base.Content[j+1] = k, v
	}
}
