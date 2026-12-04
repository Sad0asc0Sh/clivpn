// Package config loads /etc/clivpn/config.yaml and provides the
// interactive first-run pairing wizard for panel and node modes.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"clivpn/internal/notify"
	"clivpn/internal/subproxy"
)

// Default paths (overridable via config or XUI_INSIGHT_CONFIG env).
const (
	DefaultConfigPath = "/etc/clivpn/config.yaml"
	DefaultDBPath     = "/var/lib/clivpn/clivpn.db"
	DefaultGeoIPDir   = "/var/lib/clivpn/geoip"
	DefaultListen     = ":8443"
)

type PanelConfig struct {
	XUIURL       string `yaml:"xui_url"`
	APIToken     string `yaml:"api_token,omitempty"`
	Username     string `yaml:"username,omitempty"`
	Password     string `yaml:"password,omitempty"`
	Listen       string `yaml:"listen"`
	LocalCollect bool   `yaml:"local_collect"`
	NodeID       string `yaml:"node_id"` // identity of the master node, default "master"
}

type NodeConfig struct {
	PanelURL  string `yaml:"panel_url"`
	NodeID    string `yaml:"node_id"`
	Token     string `yaml:"token"`
	PinSHA256 string `yaml:"pin_sha256,omitempty"`
	PushSecs  int    `yaml:"push_interval_secs"`
	XUIURL    string `yaml:"xui_url,omitempty"` // optional local 3x-ui for metadata
	APIToken  string `yaml:"api_token,omitempty"`
}

type GeoIPConfig struct {
	ASNPath  string `yaml:"asn_path"`
	CityPath string `yaml:"city_path"`
}

// CollectorConfig controls passive traffic filtering.
type CollectorConfig struct {
	TargetCountries     []string `yaml:"target_countries"`
	IncludeAllCountries bool     `yaml:"include_all_countries,omitempty"`
}

type StorageConfig struct {
	DBPath        string `yaml:"db_path"`
	RetentionDays int    `yaml:"retention_days"`
}

type AnalyzerConfig struct {
	MinSamples  int `yaml:"min_samples"`
	HistoryDays int `yaml:"history_days"`
}

// AIConfig is the opt-in OpenAI-compatible route advisor.
type AIConfig struct {
	Enabled     bool   `yaml:"enabled"`
	APIBaseURL  string `yaml:"api_base_url"` // OpenAI / OpenRouter / Ollama ...
	APIKey      string `yaml:"api_key,omitempty"`
	Model       string `yaml:"model"`
	Language    string `yaml:"language"` // fa | en
	DailyDigest bool   `yaml:"daily_digest"`
	ProxyURL    string `yaml:"proxy_url,omitempty"`
}

// TelegramBotConfig controls the outbound-only interactive Telegram panel.
// Credentials and network settings are reused from Alerts.Telegram.
type TelegramBotConfig struct {
	Enabled      bool    `yaml:"enabled"`
	AdminChatIDs []int64 `yaml:"admin_chat_ids"`
	Language     string  `yaml:"language"` // fa (default) | en
}

// RemediationConfig controls the human-in-the-loop anti-DPI engine.
type RemediationConfig struct {
	AutoApply      bool     `yaml:"auto_apply"` // MUST stay false for safe default
	RealityTargets []string `yaml:"reality_targets"`
	PortCandidates []uint16 `yaml:"port_candidates"`
	MCPGetTool     string   `yaml:"mcp_get_tool"`
	MCPUpdateTool  string   `yaml:"mcp_update_tool"`

	// SnapshotKeyPath is the local snapshot-protection key file. When empty it
	// defaults to "snapshot.key" next to the SQLite database.
	SnapshotKeyPath string `yaml:"snapshot_key_path,omitempty"`
	// LockLeaseSeconds is the per-inbound operation lease duration.
	LockLeaseSeconds int `yaml:"lock_lease_seconds"`
	// LockAcquireTimeoutSeconds bounds how long a writer waits for the lease.
	LockAcquireTimeoutSeconds int `yaml:"lock_acquire_timeout_seconds"`
	// PrepareTTLSeconds bounds the operator confirmation window between
	// preparation and execution.
	PrepareTTLSeconds int `yaml:"prepare_ttl_seconds"`
}

// OptimizerPolicyConfig mirrors the offline AIO evaluation policy.
type OptimizerPolicyConfig struct {
	MinSamples             int     `yaml:"min_samples"`
	MinSuccessRate         float64 `yaml:"min_success_rate"`
	MaxSuccessRegression   float64 `yaml:"max_success_regression"`
	MinMeanGoodputGain     float64 `yaml:"min_mean_goodput_gain"`
	MaxDirectionRegression float64 `yaml:"max_direction_regression"`
	MaxP95RTTRegression    float64 `yaml:"max_p95_rtt_regression"`
	MaxMeasurementAgeHours int     `yaml:"max_measurement_age_hours"`
	MaxPairingSkewHours    int     `yaml:"max_pairing_skew_hours"`
}

// OptimizerRankingConfig is the separately configurable weighted ranking model.
type OptimizerRankingConfig struct {
	Download       float64 `yaml:"download"`
	Upload         float64 `yaml:"upload"`
	Stability      float64 `yaml:"stability"`
	Latency        float64 `yaml:"latency"`
	Retransmission float64 `yaml:"retransmission"`
	Jitter         float64 `yaml:"jitter"`
}

// OptimizerConfig configures the offline AIO evaluation engine.
//
// Milestone 1 ships the evaluation engine in read-only shadow mode only:
// `enabled` and `auto_apply` must remain false, and no code path can apply an
// evaluation result to a production inbound.
type OptimizerConfig struct {
	Enabled   bool                   `yaml:"enabled"`
	Mode      string                 `yaml:"mode"`       // shadow only in v1.4.0
	AutoApply bool                   `yaml:"auto_apply"` // MUST stay false
	Policy    OptimizerPolicyConfig  `yaml:"policy"`
	Ranking   OptimizerRankingConfig `yaml:"ranking"`
}

// UpdateConfig controls the GitHub-release self-updater.
type UpdateConfig struct {
	Repo      string `yaml:"repo"` // owner/repo, default sad0asc0sh/clivpn
	ProxyURL  string `yaml:"proxy_url,omitempty"`
	AutoCheck bool   `yaml:"auto_check"`
}

type Config struct {
	Mode        string            `yaml:"mode"` // "panel" | "node"
	Panel       PanelConfig       `yaml:"panel"`
	Node        NodeConfig        `yaml:"node"`
	NodeLabels  map[string]string `yaml:"node_labels,omitempty"`
	GeoIP       GeoIPConfig       `yaml:"geoip"`
	Collector   CollectorConfig   `yaml:"collector"`
	Storage     StorageConfig     `yaml:"storage"`
	SubProxy    subproxy.Config   `yaml:"sub_proxy"`
	Alerts      notify.Config     `yaml:"alerts"`
	TelegramBot TelegramBotConfig `yaml:"telegram_bot"`
	Analyzer    AnalyzerConfig    `yaml:"analyzer"`
	AI          AIConfig          `yaml:"ai"`
	Remediation RemediationConfig `yaml:"remediation"`
	Optimizer   OptimizerConfig   `yaml:"optimizer"`
	Update      UpdateConfig      `yaml:"update"`
}

// normalizeListenAddr turns a bare numeric port ("7777") into ":7777" so
// users can enter just a port for listen addresses. Anything already
// containing a colon (host:port, :port, [ipv6]:port) is left unchanged.
func normalizeListenAddr(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}
	if strings.Contains(s, ":") {
		return s
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return s
		}
	}
	return ":" + s
}

// Path resolves the config file location: explicit flag > env > default.
func Path(flagVal string) string {
	if flagVal != "" {
		return flagVal
	}
	if p := os.Getenv("XUI_INSIGHT_CONFIG"); p != "" {
		return p
	}
	return DefaultConfigPath
}

func Default() *Config {
	return &Config{
		Mode: "panel",
		Panel: PanelConfig{
			Listen: DefaultListen,
			NodeID: "master",
		},
		Node: NodeConfig{PushSecs: 60},
		GeoIP: GeoIPConfig{
			ASNPath:  filepath.Join(DefaultGeoIPDir, "GeoLite2-ASN.mmdb"),
			CityPath: filepath.Join(DefaultGeoIPDir, "GeoLite2-City.mmdb"),
		},
		Collector: CollectorConfig{
			TargetCountries:     []string{"IR"},
			IncludeAllCountries: false,
		},
		Storage:     StorageConfig{DBPath: DefaultDBPath, RetentionDays: 30},
		Analyzer:    AnalyzerConfig{MinSamples: 10, HistoryDays: 30},
		SubProxy:    subproxy.Config{ListenAddr: ":8080"},
		Alerts:      notify.Config{Language: "fa", CooldownMinutes: 30, ProbeCooldownMinutes: notify.DefaultProbeCooldownMinutes},
		TelegramBot: TelegramBotConfig{Enabled: true, Language: "fa"},
		AI:          AIConfig{Language: "fa", Model: "gpt-4o-mini"},
		Remediation: RemediationConfig{
			AutoApply:                 false,
			RealityTargets:            []string{"www.speedtest.net:443", "www.cloudflare.com:443", "dl.google.com:443"},
			PortCandidates:            []uint16{443, 8443, 2053, 2083, 2087, 2096},
			MCPGetTool:                "get_inbound",
			MCPUpdateTool:             "update_inbound",
			SnapshotKeyPath:           filepath.Join(filepath.Dir(DefaultDBPath), "snapshot.key"),
			LockLeaseSeconds:          300,
			LockAcquireTimeoutSeconds: 10,
			PrepareTTLSeconds:         900,
		},
		Optimizer: OptimizerConfig{
			Enabled:   false,
			Mode:      "shadow",
			AutoApply: false,
			Policy: OptimizerPolicyConfig{
				MinSamples:             30,
				MinSuccessRate:         0.98,
				MaxSuccessRegression:   0.01,
				MinMeanGoodputGain:     0.10,
				MaxDirectionRegression: 0.05,
				MaxP95RTTRegression:    0.15,
				MaxMeasurementAgeHours: 24,
				MaxPairingSkewHours:    6,
			},
			Ranking: OptimizerRankingConfig{
				Download:       0.35,
				Upload:         0.35,
				Stability:      0.15,
				Latency:        0.05,
				Retransmission: 0.05,
				Jitter:         0.05,
			},
		},
		Update: UpdateConfig{Repo: "sad0asc0sh/clivpn", AutoCheck: true},
	}
}

// TelegramAdminIDs returns the explicit bot whitelist plus the Telegram alert
// chat ID. The alert ID is computed rather than persisted so changing chat_id
// cannot accidentally leave a stale administrator behind.
func (c *Config) TelegramAdminIDs() []int64 {
	seen := make(map[int64]bool, len(c.TelegramBot.AdminChatIDs)+1)
	out := make([]int64, 0, len(c.TelegramBot.AdminChatIDs)+1)
	for _, id := range c.TelegramBot.AdminChatIDs {
		if id != 0 && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	if id, err := strconv.ParseInt(strings.TrimSpace(c.Alerts.Telegram.ChatID), 10, 64); err == nil && id != 0 && !seen[id] {
		out = append(out, id)
	}
	return out
}

// TelegramBotEnabled reports whether the panel should start long polling.
func (c *Config) TelegramBotEnabled() bool {
	return c.TelegramBot.Enabled && strings.TrimSpace(c.Alerts.Telegram.BotToken) != ""
}

func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := Default()
	if err := yaml.Unmarshal(b, cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if cfg.Mode != "panel" && cfg.Mode != "node" {
		return nil, fmt.Errorf("invalid mode %q (want panel|node)", cfg.Mode)
	}
	if cfg.Node.PushSecs <= 0 {
		cfg.Node.PushSecs = 60
	}
	if cfg.Storage.RetentionDays <= 0 {
		cfg.Storage.RetentionDays = 30
	}
	if cfg.Analyzer.MinSamples <= 0 {
		cfg.Analyzer.MinSamples = 10
	}
	if cfg.Analyzer.HistoryDays <= 0 {
		cfg.Analyzer.HistoryDays = 30
	}
	if cfg.TelegramBot.Language != "en" {
		cfg.TelegramBot.Language = "fa"
	}
	if cfg.AI.Language == "" {
		cfg.AI.Language = "fa"
	}
	if cfg.Remediation.MCPGetTool == "" {
		cfg.Remediation.MCPGetTool = "get_inbound"
	}
	if cfg.Remediation.MCPUpdateTool == "" {
		cfg.Remediation.MCPUpdateTool = "update_inbound"
	}
	if cfg.Remediation.LockLeaseSeconds <= 0 {
		cfg.Remediation.LockLeaseSeconds = 300
	}
	if cfg.Remediation.LockAcquireTimeoutSeconds <= 0 {
		cfg.Remediation.LockAcquireTimeoutSeconds = 10
	}
	if cfg.Remediation.PrepareTTLSeconds <= 0 {
		cfg.Remediation.PrepareTTLSeconds = 900
	}
	if strings.TrimSpace(cfg.Remediation.SnapshotKeyPath) == "" {
		cfg.Remediation.SnapshotKeyPath = filepath.Join(filepath.Dir(cfg.Storage.DBPath), "snapshot.key")
	}
	// The AIO evaluation engine is read-only in v1.4.0. These values are
	// normalized for forward compatibility but can never enable mutation.
	if cfg.Optimizer.Mode == "" {
		cfg.Optimizer.Mode = "shadow"
	}
	cfg.Optimizer.AutoApply = false
	cfg.Panel.Listen = normalizeListenAddr(cfg.Panel.Listen)
	cfg.SubProxy.ListenAddr = normalizeListenAddr(cfg.SubProxy.ListenAddr)
	if len(cfg.Collector.TargetCountries) > 0 {
		clean := make([]string, 0, len(cfg.Collector.TargetCountries))
		for _, tc := range cfg.Collector.TargetCountries {
			if c := strings.ToUpper(strings.TrimSpace(tc)); c != "" {
				clean = append(clean, c)
			}
		}
		cfg.Collector.TargetCountries = clean
	}
	return cfg, nil
}

func Save(path string, cfg *Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

func Exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// NodeLabel resolves a friendly location label from node_labels (e.g.
// master -> "🇩🇪 آلمان"), falling back to nodeID when absent.
func NodeLabel(labels map[string]string, nodeID string) string {
	if labels != nil {
		if lbl := strings.TrimSpace(labels[nodeID]); lbl != "" {
			return lbl
		}
	}
	return nodeID
}

// NodeInboundLabel formats a node + inbound identifier using node_labels when
// configured (e.g. "🇩🇪 آلمان #44"), or "master/44" when unconfigured.
func NodeInboundLabel(labels map[string]string, nodeID string, inboundID int) string {
	if labels != nil {
		if lbl := strings.TrimSpace(labels[nodeID]); lbl != "" {
			return fmt.Sprintf("%s #%d", lbl, inboundID)
		}
	}
	return fmt.Sprintf("%s/%d", nodeID, inboundID)
}
