// Package config loads /etc/clivpn/config.yaml and provides the
// interactive first-run pairing wizard for panel and node modes.
package config

import (
	"fmt"
	"math"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"clivpn/internal/benchmark"
	"clivpn/internal/notify"
	"clivpn/internal/subproxy"
)

// Default paths (overridable via config or XUI_INSIGHT_CONFIG env).
const (
	DefaultConfigPath     = "/etc/clivpn/config.yaml"
	DefaultDBPath         = "/var/lib/clivpn/clivpn.db"
	DefaultGeoIPDir       = "/var/lib/clivpn/geoip"
	DefaultListen         = ":8443"
	DefaultPinnedLabImage = "alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab"
)

type PanelConfig struct {
	XUIURL                     string `yaml:"xui_url"`
	APIToken                   string `yaml:"api_token,omitempty"`
	Username                   string `yaml:"username,omitempty"`
	Password                   string `yaml:"password,omitempty"`
	Listen                     string `yaml:"listen"`
	LocalCollect               bool   `yaml:"local_collect"`
	NodeID                     string `yaml:"node_id"` // identity of the master node, default "master"
	InboundSyncIntervalSeconds int    `yaml:"inbound_sync_interval_seconds"`
	SyncTimeoutSeconds         int    `yaml:"sync_timeout_seconds"`
	SyncMaxRetries             int    `yaml:"sync_max_retries"`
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
	Interface           string   `yaml:"interface,omitempty"`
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
	APIKeyEnv   string `yaml:"api_key_env,omitempty"`
	APIKeyFile  string `yaml:"api_key_file,omitempty"`
	Model       string `yaml:"model"`
	Language    string `yaml:"language"` // fa | en
	DailyDigest bool   `yaml:"daily_digest"`
	ProxyURL    string `yaml:"proxy_url,omitempty"`
	// MaxRequestsPerDay bounds every advisory provider request per UTC day (default 50).
	MaxRequestsPerDay int `yaml:"max_requests_per_day"`
	// MaxIncidentReportsPerEpisode bounds automatic incident briefs per episode per day (default 3).
	MaxIncidentReportsPerEpisode int `yaml:"max_incident_reports_per_episode"`
	// AutoSupervise enables event-driven structured supervision during automation
	// cycles. It is advisory-only and off by default; enabling it never grants the
	// AI authority to mutate anything.
	AutoSupervise bool `yaml:"auto_supervise,omitempty"`
}

// ResolveAPIKey resolves the AI provider API key using precedence: env > file > inline api_key.
func (c AIConfig) ResolveAPIKey() string {
	if envName := strings.TrimSpace(c.APIKeyEnv); envName != "" {
		if v := strings.TrimSpace(os.Getenv(envName)); v != "" {
			return v
		}
	}
	if filePath := strings.TrimSpace(c.APIKeyFile); filePath != "" {
		if raw, err := os.ReadFile(filePath); err == nil {
			if v := strings.TrimSpace(string(raw)); v != "" {
				return v
			}
		}
	}
	return strings.TrimSpace(c.APIKey)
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
// Milestone 2 extends this with read-only shadow benchmark measurement:
// `enabled` and `auto_apply` remain disabled by default, and `auto_apply` is
// forced false at load time.
type OptimizerConfig struct {
	Enabled   bool                   `yaml:"enabled"`
	Mode      string                 `yaml:"mode"`       // shadow only in v1.5.0
	AutoApply bool                   `yaml:"auto_apply"` // MUST stay false
	Policy    OptimizerPolicyConfig  `yaml:"policy"`
	Ranking   OptimizerRankingConfig `yaml:"ranking"`
	// ObjectiveOverrides explicitly maps an inbound remark/tag to speed or gaming. It is
	// the validated operator override for objective classification; unlisted names are
	// classified by the title marker or reported as unknown, never assumed speed.
	ObjectiveOverrides map[string]string `yaml:"objective_overrides,omitempty"`
}

// BenchmarkSchedulerConfig aliases benchmark.SchedulerConfig for YAML config compatibility.
type BenchmarkSchedulerConfig = benchmark.SchedulerConfig

// BenchmarkEndpointConfig aliases benchmark.EndpointConfig for YAML config compatibility.
type BenchmarkEndpointConfig = benchmark.EndpointConfig

// BenchmarkConfig aliases benchmark.Config for YAML config compatibility.
type BenchmarkConfig = benchmark.Config

// CapabilityConfig controls bounded, read-only protocol capability discovery.
// It is disabled by default and carries zero mutation privileges.
type CapabilityConfig struct {
	Enabled                 bool   `yaml:"enabled"`
	DiscoveryMode           string `yaml:"discovery_mode"` // always forced "read_only"
	XrayBinaryPath          string `yaml:"xray_binary_path,omitempty"`
	XrayExpectedSHA256      string `yaml:"xray_expected_sha256,omitempty"`
	SingBoxBinaryPath       string `yaml:"singbox_binary_path,omitempty"`
	SingBoxExpectedSHA256   string `yaml:"singbox_expected_sha256,omitempty"`
	DiscoveryTimeoutSeconds int    `yaml:"discovery_timeout_seconds"`
	CacheTTLHours           int    `yaml:"cache_ttl_hours"`
}

// LabConfig controls the disabled-by-default isolated laboratory runner.
// mode is always forced to "isolated" and allow_production_access is always false.
type LabConfig struct {
	Enabled               bool   `yaml:"enabled"`
	Mode                  string `yaml:"mode"`                    // always forced "isolated"
	AllowProductionAccess bool   `yaml:"allow_production_access"` // always forced false
	Backend               string `yaml:"backend"`                 // auto | docker | unavailable
	ContainerImage        string `yaml:"container_image,omitempty"`
	ProbeBinaryPath       string `yaml:"probe_binary_path,omitempty"`
	CPULimit              string `yaml:"cpu_limit,omitempty"`
	MemoryLimitMB         int    `yaml:"memory_limit_mb"`
	PIDsLimit             int    `yaml:"pids_limit"`
	MaxQueuedJobs         int    `yaml:"max_queued_jobs"`
	DailyBudgetMB         int    `yaml:"daily_budget_mb"`
	WorkDir               string `yaml:"work_dir,omitempty"`
	TimeoutSeconds        int    `yaml:"timeout_seconds"`
	MaxConcurrentRuns     int    `yaml:"max_concurrent_runs"`
	MaxArtifactMB         int    `yaml:"max_artifact_mb"`
	MaxDownloadMB         int    `yaml:"max_download_mb"`
	MaxUploadMB           int    `yaml:"max_upload_mb"`
	RetentionDays         int    `yaml:"retention_days"`
}

// AutomationConfig controls Milestone 5 incident detection, policy engine,
// and bounded recovery automation. Disabled and defaulted to shadow mode.
type AutomationConfig struct {
	Enabled                    bool   `yaml:"enabled"`
	Mode                       string `yaml:"mode"` // monitor | shadow | approval | controlled_auto
	ControlledAutoAuthorizedBy string `yaml:"controlled_auto_authorized_by,omitempty"`
	// AIAutoRecoveryOptIn is the explicit operator opt-in required before an AI-proposed,
	// deterministically validated low-risk plan may run in controlled_auto. It is forced
	// false unless controlled_auto itself is validly authorized.
	AIAutoRecoveryOptIn          bool     `yaml:"ai_auto_recovery_opt_in"`
	ConfirmWindows               int      `yaml:"confirm_windows"`
	MinIndependentObservations   int      `yaml:"min_independent_observations"`
	MaxEvidenceAgeSeconds        int      `yaml:"max_evidence_age_seconds"`
	RecoveryCheckWindows         int      `yaml:"recovery_check_windows"`
	PlanTTLSeconds               int      `yaml:"plan_ttl_seconds"`
	CooldownSeconds              int      `yaml:"cooldown_seconds"`
	OscillationWindowSeconds     int      `yaml:"oscillation_window_seconds"`
	MaxActionsPerWindow          int      `yaml:"max_actions_per_window"`
	MaxRetriesPerIncident        int      `yaml:"max_retries_per_incident"`
	MaxConcurrentOperations      int      `yaml:"max_concurrent_operations"`
	ProbeIntervalSeconds         int      `yaml:"probe_interval_seconds"`
	ServiceHealthIntervalSeconds int      `yaml:"service_health_interval_seconds"`
	SyncConcurrency              int      `yaml:"sync_concurrency"`
	RetentionDays                int      `yaml:"retention_days"`
	AllowlistedActions           []string `yaml:"allowlisted_actions,omitempty"`
	AllowSubdomainProvisioning   bool     `yaml:"allow_subdomain_provisioning"`
	MaxApprovedAlternates        int      `yaml:"max_approved_alternates"`
	AllowSubscriptionRewrite     bool     `yaml:"allow_subscription_rewrite"` // always forced false
	SnapshotKeyPath              string   `yaml:"snapshot_key_path,omitempty"`
	// AuthorizedServers and AuthorizedServices further narrow automated recovery to resources
	// the operator approved by name. They only ever restrict; an endpoint must still be
	// ownership-verified and authorized on its own. Empty means no extra restriction.
	AuthorizedServers  []string `yaml:"authorized_servers,omitempty"`
	AuthorizedServices []string `yaml:"authorized_services,omitempty"`
}

// DNSManagerConfig controls Milestone 5 zone-restricted DNS recovery.
type DNSManagerConfig struct {
	Enabled                   bool     `yaml:"enabled"`
	Provider                  string   `yaml:"provider"` // "" | "mock" | "cloudflare" (never assumed)
	AllowedZones              []string `yaml:"allowed_zones,omitempty"`
	ManagedRecordOwner        string   `yaml:"managed_record_owner"`
	APIToken                  string   `yaml:"api_token,omitempty" json:"-"`
	APITokenEnv               string   `yaml:"api_token_env,omitempty"`
	APITokenFile              string   `yaml:"api_token_file,omitempty"`
	APIBaseURL                string   `yaml:"api_base_url,omitempty"`
	AllowInsecureLoopback     bool     `yaml:"allow_insecure_loopback,omitempty"`
	DefaultTTL                int      `yaml:"default_ttl"`
	LockLeaseSeconds          int      `yaml:"lock_lease_seconds"`
	LockAcquireTimeoutSeconds int      `yaml:"lock_acquire_timeout_seconds"`
	VerifyTimeoutSeconds      int      `yaml:"verify_timeout_seconds"`
	AuthoritativeResolvers    []string `yaml:"authoritative_resolvers,omitempty"`
	DiscoveryIntervalSeconds  int      `yaml:"discovery_interval_seconds"`
	PreferChangeEvents        bool     `yaml:"prefer_change_events"`
	AllowWildcardPerms        bool     `yaml:"allow_wildcard_perms"` // always forced false
}

// N8NConfig controls authenticated communication with a self-hosted n8n instance.
type N8NConfig struct {
	Enabled                bool              `yaml:"enabled"`
	BaseURL                string            `yaml:"base_url,omitempty"`
	AllowInsecureLoopback  bool              `yaml:"allow_insecure_loopback,omitempty"`
	SigningSecret          string            `yaml:"signing_secret,omitempty" json:"-"`
	SigningSecretEnv       string            `yaml:"signing_secret_env,omitempty"`
	SigningSecretFile      string            `yaml:"signing_secret_file,omitempty"`
	AuthBearerToken        string            `yaml:"auth_bearer_token,omitempty" json:"-"`
	AuthBearerTokenEnv     string            `yaml:"auth_bearer_token_env,omitempty"`
	AllowedWorkflows       []string          `yaml:"allowed_workflows,omitempty"`
	WorkflowPaths          map[string]string `yaml:"workflow_paths,omitempty"`
	CallbackListen         string            `yaml:"callback_listen"`
	CallbackExternalURL    string            `yaml:"callback_external_url,omitempty"`
	CallbackTLSCert        string            `yaml:"callback_tls_cert,omitempty"`
	CallbackTLSKey         string            `yaml:"callback_tls_key,omitempty"`
	CallbackMaxBytes       int               `yaml:"callback_max_bytes"`
	MaxClockSkewSeconds    int               `yaml:"max_clock_skew_seconds"`
	RequestTimeoutSeconds  int               `yaml:"request_timeout_seconds"`
	MaxResponseBytes       int               `yaml:"max_response_bytes"`
	MaxRetries             int               `yaml:"max_retries"`
	OutboxPollSeconds      int               `yaml:"outbox_poll_seconds"`
	RequireSignedCallbacks bool              `yaml:"require_signed_callbacks"` // always forced true

	// Management selects how the bundled workflows are installed and verified:
	//   "" | "none" : dispatch only, nothing is installed or verified
	//   "docker"    : dedicated local instance driven through its own container CLI (zero-touch)
	//   "api"       : external instance verified read-only through a scoped Public API key
	Management string `yaml:"management,omitempty"`
	// ContainerName is the dedicated n8n container used by docker management.
	ContainerName string `yaml:"container_name,omitempty"`
	// TemplateDir holds the bundled workflow templates (default: /etc/clivpn/n8n, then deploy/n8n).
	TemplateDir string `yaml:"template_dir,omitempty"`
	// ServerVersion is the operator-declared version of an external instance. Docker management
	// reads the version from the container and ignores this field.
	ServerVersion string `yaml:"server_version,omitempty"`
	// APIKeyEnv names the environment variable holding a scoped, read-only n8n Public API key.
	APIKeyEnv string `yaml:"api_key_env,omitempty"`
	// MinSupportedVersion is the security-reviewed baseline an instance must meet (default 3.4.4).
	MinSupportedVersion string `yaml:"min_supported_version,omitempty"`
	// Phase 6 reliability, queue backpressure, coalescing, and workflow version enforcement.
	MaxQueueDepth           int    `yaml:"max_queue_depth,omitempty"`
	CoalesceWindowSeconds   int    `yaml:"coalesce_window_seconds,omitempty"`
	ExpectedWorkflowVersion string `yaml:"expected_workflow_version,omitempty"`
	CallbackTimeoutSeconds  int    `yaml:"callback_timeout_seconds,omitempty"`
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
	Benchmark   BenchmarkConfig   `yaml:"benchmark"`
	Capability  CapabilityConfig  `yaml:"capability"`
	Lab         LabConfig         `yaml:"lab"`
	Automation  AutomationConfig  `yaml:"automation"`
	DNSManager  DNSManagerConfig  `yaml:"dns_manager"`
	N8N         N8NConfig         `yaml:"n8n"`
	Update      UpdateConfig      `yaml:"update"`
	// Operator is the simplified settings surface. It is optional: existing configuration
	// files keep working unchanged and their advanced sections stay authoritative wherever
	// the operator surface is left empty.
	Operator OperatorConfig `yaml:"operator,omitempty"`

	// Load-time diagnostics. They are never written to the configuration file.
	Overrides    []SettingOverride `yaml:"-"`
	LoadWarnings []string          `yaml:"-"`
	UnknownKeys  []string          `yaml:"-"`
}

// Operator section default for a fresh installation: observe and recommend, never act alone.
const (
	DefaultOperatorMode           = "shadow"
	DefaultN8NMinSupportedVersion = "3.4.4"
	DefaultN8NContainerName       = "clivpn-n8n"
)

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
			Listen:                     DefaultListen,
			NodeID:                     "master",
			InboundSyncIntervalSeconds: 60,
			SyncTimeoutSeconds:         30,
			SyncMaxRetries:             2,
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
		AI:          AIConfig{Language: "fa", Model: "gpt-4o-mini", MaxRequestsPerDay: 50, MaxIncidentReportsPerEpisode: 3},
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
		Benchmark: BenchmarkConfig{
			Enabled:              false,
			RetentionDays:        30,
			MaxClockSkewSeconds:  120,
			MaxRequestBytes:      262144,
			AgentRateLimitPerMin: 60,
			Scheduler: BenchmarkSchedulerConfig{
				Enabled:                  false,
				MaxConcurrentPerAgent:    1,
				MaxConcurrentPerEndpoint: 2,
				MaxConcurrentGlobal:      4,
				PerAgentDailyMB:          256,
				PerNodeDailyMB:           512,
				GlobalDailyMB:            2048,
				JobTimeoutSeconds:        120,
				MaxRetries:               2,
			},
			Endpoint: BenchmarkEndpointConfig{
				Enabled:         false,
				Listen:          "127.0.0.1:9444",
				MaxConcurrency:  4,
				MaxDownloadMB:   64,
				MaxUploadMB:     64,
				DailyBudgetMB:   2048,
				RateLimitPerMin: 120,
			},
		},
		Capability: CapabilityConfig{
			Enabled:                 false,
			DiscoveryMode:           "read_only",
			DiscoveryTimeoutSeconds: 5,
			CacheTTLHours:           24,
		},
		Lab: LabConfig{
			Enabled:               false,
			Mode:                  "isolated",
			AllowProductionAccess: false,
			Backend:               "auto",
			ContainerImage:        DefaultPinnedLabImage,
			CPULimit:              "0.5",
			MemoryLimitMB:         128,
			PIDsLimit:             64,
			MaxQueuedJobs:         32,
			DailyBudgetMB:         512,
			TimeoutSeconds:        15,
			MaxConcurrentRuns:     2,
			MaxArtifactMB:         4,
			MaxDownloadMB:         1,
			MaxUploadMB:           1,
			RetentionDays:         14,
		},
		Automation: AutomationConfig{
			Enabled:                      false,
			Mode:                         "shadow",
			ConfirmWindows:               2,
			MinIndependentObservations:   2,
			MaxEvidenceAgeSeconds:        900,
			RecoveryCheckWindows:         2,
			PlanTTLSeconds:               900,
			CooldownSeconds:              1800,
			OscillationWindowSeconds:     3600,
			MaxActionsPerWindow:          2,
			MaxRetriesPerIncident:        2,
			MaxConcurrentOperations:      1,
			ProbeIntervalSeconds:         60,
			ServiceHealthIntervalSeconds: 30,
			SyncConcurrency:              2,
			RetentionDays:                30,
			AllowlistedActions:           []string{"failover_dns_endpoint", "restore_dns_endpoint"},
			AllowSubdomainProvisioning:   false,
			MaxApprovedAlternates:        2,
			AllowSubscriptionRewrite:     false,
			SnapshotKeyPath:              filepath.Join(filepath.Dir(DefaultDBPath), "snapshot.key"),
		},
		DNSManager: DNSManagerConfig{
			Enabled:                   false,
			Provider:                  "",
			ManagedRecordOwner:        "clivpn-managed",
			DefaultTTL:                60,
			LockLeaseSeconds:          300,
			LockAcquireTimeoutSeconds: 10,
			VerifyTimeoutSeconds:      15,
			DiscoveryIntervalSeconds:  300,
			PreferChangeEvents:        true,
			AllowWildcardPerms:        false,
		},
		N8N: N8NConfig{
			Enabled:                 false,
			AllowedWorkflows:        []string{"incident_notification", "authorized_dns_recovery", "recovery_verification", "recovery_failure_report"},
			CallbackListen:          "127.0.0.1:9455",
			CallbackMaxBytes:        262144,
			MaxClockSkewSeconds:     120,
			RequestTimeoutSeconds:   15,
			MaxResponseBytes:        262144,
			MaxRetries:              3,
			OutboxPollSeconds:       10,
			RequireSignedCallbacks:  true,
			Management:              "none",
			ContainerName:           DefaultN8NContainerName,
			MinSupportedVersion:     DefaultN8NMinSupportedVersion,
			MaxQueueDepth:           500,
			CoalesceWindowSeconds:   60,
			ExpectedWorkflowVersion: "2.0.0",
			CallbackTimeoutSeconds:  10,
		},
		Update: UpdateConfig{Repo: "sad0asc0sh/clivpn", AutoCheck: true},
		// The operator surface stays empty on purpose: an existing configuration file keeps
		// its advanced sections authoritative wherever the operator surface is not set.
		Operator: OperatorConfig{PerformanceObjective: ObjectiveBalanced},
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

// ValidateAutomationMode validates and normalizes an automation policy mode.
func ValidateAutomationMode(raw string) (string, error) {
	m := strings.ToLower(strings.TrimSpace(raw))
	switch m {
	case "monitor", "shadow", "approval", "controlled_auto":
		return m, nil
	default:
		return "", fmt.Errorf("invalid automation.mode %q (want monitor|shadow|approval|controlled_auto)", raw)
	}
}

// ValidateControlledAutoAuthorizer verifies that controlled_auto_authorized_by
// names a real administrator rather than an empty or placeholder value.
func ValidateControlledAutoAuthorizer(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("controlled_auto_authorized_by is empty")
	}
	if len(trimmed) > 128 {
		return "", fmt.Errorf("controlled_auto_authorized_by exceeds 128 characters")
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("controlled_auto_authorized_by contains control characters")
		}
	}
	switch strings.ToLower(trimmed) {
	case "none", "null", "nil", "false", "true", "disabled", "unset", "unknown",
		"n/a", "na", "todo", "tbd", "changeme", "replace_me", "example", "-",
		"auto", "system", "ai", "bot":
		return "", fmt.Errorf("controlled_auto_authorized_by value %q is ambiguous or a placeholder", trimmed)
	}
	return trimmed, nil
}

// Validate checks a configuration struct against all loading and safety rules without
// mutating the caller's struct or touching disk.
func Validate(cfg *Config) error {
	if cfg == nil {
		return fmt.Errorf("config is nil")
	}
	raw, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	copyCfg := Default()
	if err := yaml.Unmarshal(raw, copyCfg); err != nil {
		return err
	}
	return normalizeAndValidate(copyCfg)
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
	// Settings this version does not recognize are reported, and Save preserves them.
	var doc yaml.Node
	if yaml.Unmarshal(b, &doc) == nil {
		cfg.UnknownKeys = unknownKeyPaths(&doc)
		for _, key := range cfg.UnknownKeys {
			cfg.LoadWarnings = append(cfg.LoadWarnings,
				fmt.Sprintf("setting %q is preserved but not interpreted by this version", key))
		}
	}
	if err := normalizeAndValidate(cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

func normalizeAndValidate(cfg *Config) error {
	if cfg.Mode != "panel" && cfg.Mode != "node" {
		return fmt.Errorf("invalid mode %q (want panel|node)", cfg.Mode)
	}
	// The operator surface maps onto the advanced sections first, so every clamp and safety
	// invariant below applies to the effective values.
	if err := applyOperatorSettings(cfg); err != nil {
		return err
	}
	if cfg.Node.PushSecs <= 0 {
		cfg.Node.PushSecs = 60
	}
	if cfg.Panel.InboundSyncIntervalSeconds <= 0 {
		cfg.Panel.InboundSyncIntervalSeconds = 60
	} else if cfg.Panel.InboundSyncIntervalSeconds < 15 {
		cfg.Panel.InboundSyncIntervalSeconds = 15
	} else if cfg.Panel.InboundSyncIntervalSeconds > 3600 {
		cfg.Panel.InboundSyncIntervalSeconds = 3600
	}
	if cfg.Panel.SyncTimeoutSeconds <= 0 {
		cfg.Panel.SyncTimeoutSeconds = 30
	} else if cfg.Panel.SyncTimeoutSeconds < 5 {
		cfg.Panel.SyncTimeoutSeconds = 5
	} else if cfg.Panel.SyncTimeoutSeconds > 120 {
		cfg.Panel.SyncTimeoutSeconds = 120
	}
	if cfg.Panel.SyncMaxRetries < 0 {
		cfg.Panel.SyncMaxRetries = 0
	} else if cfg.Panel.SyncMaxRetries > 5 {
		cfg.Panel.SyncMaxRetries = 5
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
	// Advisory AI request budgets: bounded by default and by ceiling.
	if cfg.AI.MaxRequestsPerDay <= 0 {
		cfg.AI.MaxRequestsPerDay = 50
	}
	if cfg.AI.MaxRequestsPerDay > 500 {
		cfg.AI.MaxRequestsPerDay = 500
	}
	if cfg.AI.MaxIncidentReportsPerEpisode <= 0 {
		cfg.AI.MaxIncidentReportsPerEpisode = 3
	}
	if cfg.AI.MaxIncidentReportsPerEpisode > 10 {
		cfg.AI.MaxIncidentReportsPerEpisode = 10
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
	// The AIO evaluation engine is read-only; autonomous production mutation is
	// permanently disabled and optimizer.mode is forced to "shadow".
	cfg.Optimizer.Mode = "shadow"
	cfg.Optimizer.AutoApply = false
	// Automatic production inbound parameter mutation stays disabled until independently
	// verified safety and operational prerequisites are satisfied.
	if cfg.Remediation.AutoApply {
		cfg.LoadWarnings = append(cfg.LoadWarnings,
			"remediation.auto_apply=true was forced to false by the safety invariant")
	}
	cfg.Remediation.AutoApply = false
	if cfg.Benchmark.RetentionDays <= 0 {
		cfg.Benchmark.RetentionDays = 30
	}
	if cfg.Benchmark.MaxClockSkewSeconds <= 0 {
		cfg.Benchmark.MaxClockSkewSeconds = 120
	}
	if cfg.Benchmark.MaxRequestBytes <= 0 {
		cfg.Benchmark.MaxRequestBytes = 262144
	}
	if cfg.Benchmark.AgentRateLimitPerMin <= 0 {
		cfg.Benchmark.AgentRateLimitPerMin = 60
	}
	if cfg.Benchmark.Scheduler.MaxConcurrentPerAgent <= 0 {
		cfg.Benchmark.Scheduler.MaxConcurrentPerAgent = 1
	}
	if cfg.Benchmark.Scheduler.MaxConcurrentPerEndpoint <= 0 {
		cfg.Benchmark.Scheduler.MaxConcurrentPerEndpoint = 2
	}
	if cfg.Benchmark.Scheduler.MaxConcurrentGlobal <= 0 {
		cfg.Benchmark.Scheduler.MaxConcurrentGlobal = 4
	}
	if cfg.Benchmark.Scheduler.PerAgentDailyMB <= 0 {
		cfg.Benchmark.Scheduler.PerAgentDailyMB = 256
	}
	if cfg.Benchmark.Scheduler.PerNodeDailyMB <= 0 {
		cfg.Benchmark.Scheduler.PerNodeDailyMB = 512
	}
	if cfg.Benchmark.Scheduler.GlobalDailyMB <= 0 {
		cfg.Benchmark.Scheduler.GlobalDailyMB = 2048
	}
	if cfg.Benchmark.Scheduler.JobTimeoutSeconds <= 0 {
		cfg.Benchmark.Scheduler.JobTimeoutSeconds = 120
	}
	if cfg.Benchmark.Scheduler.MaxRetries < 0 {
		cfg.Benchmark.Scheduler.MaxRetries = 0
	}
	if strings.TrimSpace(cfg.Benchmark.Endpoint.Listen) == "" {
		cfg.Benchmark.Endpoint.Listen = "127.0.0.1:9444"
	}
	cfg.Benchmark.Endpoint.Listen = normalizeListenAddr(cfg.Benchmark.Endpoint.Listen)
	if cfg.Benchmark.Endpoint.MaxConcurrency <= 0 {
		cfg.Benchmark.Endpoint.MaxConcurrency = 4
	}
	if cfg.Benchmark.Endpoint.MaxDownloadMB <= 0 {
		cfg.Benchmark.Endpoint.MaxDownloadMB = 64
	}
	if cfg.Benchmark.Endpoint.MaxUploadMB <= 0 {
		cfg.Benchmark.Endpoint.MaxUploadMB = 64
	}
	if cfg.Benchmark.Endpoint.DailyBudgetMB <= 0 {
		cfg.Benchmark.Endpoint.DailyBudgetMB = 2048
	}
	if cfg.Benchmark.Endpoint.RateLimitPerMin <= 0 {
		cfg.Benchmark.Endpoint.RateLimitPerMin = 120
	}
	// Milestone 3 mandatory safety invariants: read-only capability discovery
	// and strictly isolated laboratory execution without production access.
	cfg.Capability.DiscoveryMode = "read_only"
	if cfg.Capability.DiscoveryTimeoutSeconds <= 0 {
		cfg.Capability.DiscoveryTimeoutSeconds = 5
	}
	if cfg.Capability.DiscoveryTimeoutSeconds > 15 {
		cfg.Capability.DiscoveryTimeoutSeconds = 15
	}
	if cfg.Capability.CacheTTLHours <= 0 {
		cfg.Capability.CacheTTLHours = 24
	}

	cfg.Lab.Mode = "isolated"
	cfg.Lab.AllowProductionAccess = false
	switch strings.ToLower(strings.TrimSpace(cfg.Lab.Backend)) {
	case "", "auto", "docker", "unavailable":
		if strings.TrimSpace(cfg.Lab.Backend) == "" {
			cfg.Lab.Backend = "auto"
		} else {
			cfg.Lab.Backend = strings.ToLower(strings.TrimSpace(cfg.Lab.Backend))
		}
	default:
		// Never accept unsandboxed or unknown host execution backends.
		cfg.Lab.Backend = "unavailable"
	}
	if strings.TrimSpace(cfg.Lab.ContainerImage) == "" {
		cfg.Lab.ContainerImage = DefaultPinnedLabImage
	}
	if !hasValidPinnedSHA256(cfg.Lab.ContainerImage) {
		return fmt.Errorf("lab.container_image %q must be pinned by immutable @sha256 digest", cfg.Lab.ContainerImage)
	}
	if strings.TrimSpace(cfg.Lab.CPULimit) == "" {
		cfg.Lab.CPULimit = "0.5"
	} else {
		cpuVal, err := strconv.ParseFloat(strings.TrimSpace(cfg.Lab.CPULimit), 64)
		if err != nil || math.IsNaN(cpuVal) || math.IsInf(cpuVal, 0) || cpuVal <= 0 {
			return fmt.Errorf("invalid lab.cpu_limit %q", cfg.Lab.CPULimit)
		}
		if cpuVal < 0.1 {
			cfg.Lab.CPULimit = "0.1"
		} else if cpuVal > 2.0 {
			cfg.Lab.CPULimit = "2.0"
		} else {
			cfg.Lab.CPULimit = strconv.FormatFloat(cpuVal, 'f', -1, 64)
		}
	}
	if cfg.Lab.MemoryLimitMB <= 0 {
		cfg.Lab.MemoryLimitMB = 128
	}
	if cfg.Lab.MemoryLimitMB > 512 {
		cfg.Lab.MemoryLimitMB = 512
	}
	if cfg.Lab.PIDsLimit <= 0 {
		cfg.Lab.PIDsLimit = 64
	}
	if cfg.Lab.PIDsLimit > 256 {
		cfg.Lab.PIDsLimit = 256
	}
	if cfg.Lab.MaxQueuedJobs <= 0 {
		cfg.Lab.MaxQueuedJobs = 32
	}
	if cfg.Lab.MaxQueuedJobs > 64 {
		cfg.Lab.MaxQueuedJobs = 64
	}
	if cfg.Lab.DailyBudgetMB <= 0 {
		cfg.Lab.DailyBudgetMB = 512
	}
	if cfg.Lab.DailyBudgetMB > 2048 {
		cfg.Lab.DailyBudgetMB = 2048
	}
	if cfg.Lab.TimeoutSeconds <= 0 {
		cfg.Lab.TimeoutSeconds = 15
	}
	if cfg.Lab.TimeoutSeconds > 120 {
		cfg.Lab.TimeoutSeconds = 120
	}
	if cfg.Lab.MaxConcurrentRuns <= 0 {
		cfg.Lab.MaxConcurrentRuns = 2
	}
	if cfg.Lab.MaxConcurrentRuns > 4 {
		cfg.Lab.MaxConcurrentRuns = 4
	}
	if cfg.Lab.MaxArtifactMB <= 0 {
		cfg.Lab.MaxArtifactMB = 4
	}
	if cfg.Lab.MaxArtifactMB > 32 {
		cfg.Lab.MaxArtifactMB = 32
	}
	if cfg.Lab.MaxDownloadMB <= 0 {
		cfg.Lab.MaxDownloadMB = 1
	}
	if cfg.Lab.MaxDownloadMB > 16 {
		cfg.Lab.MaxDownloadMB = 16
	}
	if cfg.Lab.MaxUploadMB <= 0 {
		cfg.Lab.MaxUploadMB = 1
	}
	if cfg.Lab.MaxUploadMB > 16 {
		cfg.Lab.MaxUploadMB = 16
	}
	if cfg.Lab.RetentionDays <= 0 {
		cfg.Lab.RetentionDays = 14
	}
	if wd := strings.TrimSpace(cfg.Lab.WorkDir); wd != "" {
		if err := validateSafeLabWorkDir(wd, cfg.Storage.DBPath); err != nil {
			return err
		}
		cfg.Lab.WorkDir = filepath.Clean(wd)
	}
	for _, bin := range []struct {
		field, val string
	}{
		{"lab.probe_binary_path", cfg.Lab.ProbeBinaryPath},
		{"capability.xray_binary_path", cfg.Capability.XrayBinaryPath},
		{"capability.singbox_binary_path", cfg.Capability.SingBoxBinaryPath},
	} {
		if strings.TrimSpace(bin.val) != "" {
			if err := validateSafeLabWorkDir(bin.val, cfg.Storage.DBPath); err != nil {
				return fmt.Errorf("%s: %w", bin.field, err)
			}
		}
	}
	cfg.Panel.Listen = normalizeListenAddr(cfg.Panel.Listen)
	cfg.SubProxy.ListenAddr = normalizeListenAddr(cfg.SubProxy.ListenAddr)

	// Milestone 5 safety invariants & bounded automation configuration.
	cfg.Automation.AllowSubscriptionRewrite = false
	cfg.DNSManager.AllowWildcardPerms = false
	cfg.N8N.RequireSignedCallbacks = true

	cfg.Automation.Mode = strings.ToLower(strings.TrimSpace(cfg.Automation.Mode))
	if cfg.Automation.Mode == "" {
		cfg.Automation.Mode = "shadow"
	}
	switch cfg.Automation.Mode {
	case "monitor", "shadow", "approval":
	case "controlled_auto":
		if _, err := ValidateControlledAutoAuthorizer(cfg.Automation.ControlledAutoAuthorizedBy); err != nil {
			return fmt.Errorf("automation.mode=controlled_auto requires valid automation.controlled_auto_authorized_by: %w", err)
		}
	default:
		return fmt.Errorf("invalid automation.mode %q (want monitor|shadow|approval|controlled_auto)", cfg.Automation.Mode)
	}
	if len(cfg.Optimizer.ObjectiveOverrides) > 100 {
		return fmt.Errorf("optimizer.objective_overrides supports at most 100 entries")
	}
	for title, purpose := range cfg.Optimizer.ObjectiveOverrides {
		if len(title) == 0 || len(title) > 128 {
			return fmt.Errorf("optimizer.objective_overrides key must be 1..128 characters")
		}
		switch strings.ToLower(strings.TrimSpace(purpose)) {
		case "speed", "gaming":
			cfg.Optimizer.ObjectiveOverrides[title] = strings.ToLower(strings.TrimSpace(purpose))
		default:
			return fmt.Errorf("optimizer.objective_overrides[%q] must be speed or gaming", title)
		}
	}
	// AI-originated recovery always needs an explicit operator opt-in tied to a valid
	// controlled_auto authorization; anything less is forced off (fail closed).
	if cfg.Automation.AIAutoRecoveryOptIn {
		if cfg.Automation.Mode != "controlled_auto" {
			cfg.Automation.AIAutoRecoveryOptIn = false
		} else if _, err := ValidateControlledAutoAuthorizer(cfg.Automation.ControlledAutoAuthorizedBy); err != nil {
			cfg.Automation.AIAutoRecoveryOptIn = false
		}
	}
	if cfg.Automation.ConfirmWindows <= 0 {
		cfg.Automation.ConfirmWindows = 2
	}
	if cfg.Automation.MinIndependentObservations <= 0 {
		cfg.Automation.MinIndependentObservations = 2
	}
	if cfg.Automation.MaxEvidenceAgeSeconds <= 0 {
		cfg.Automation.MaxEvidenceAgeSeconds = 900
	}
	if cfg.Automation.RecoveryCheckWindows <= 0 {
		cfg.Automation.RecoveryCheckWindows = 2
	}
	if cfg.Automation.PlanTTLSeconds <= 0 {
		cfg.Automation.PlanTTLSeconds = 900
	}
	if cfg.Automation.CooldownSeconds <= 0 {
		cfg.Automation.CooldownSeconds = 1800
	}
	if cfg.Automation.OscillationWindowSeconds <= 0 {
		cfg.Automation.OscillationWindowSeconds = 3600
	}
	if cfg.Automation.MaxActionsPerWindow <= 0 {
		cfg.Automation.MaxActionsPerWindow = 2
	}
	if cfg.Automation.MaxRetriesPerIncident <= 0 {
		cfg.Automation.MaxRetriesPerIncident = 2
	}
	if cfg.Automation.MaxConcurrentOperations <= 0 {
		cfg.Automation.MaxConcurrentOperations = 1
	}
	if cfg.Automation.MaxConcurrentOperations > 4 {
		cfg.Automation.MaxConcurrentOperations = 4
	}
	if cfg.Automation.ProbeIntervalSeconds <= 0 {
		cfg.Automation.ProbeIntervalSeconds = 60
	}
	if cfg.Automation.ServiceHealthIntervalSeconds <= 0 {
		cfg.Automation.ServiceHealthIntervalSeconds = 30
	} else if cfg.Automation.ServiceHealthIntervalSeconds < 10 {
		cfg.Automation.ServiceHealthIntervalSeconds = 10
	} else if cfg.Automation.ServiceHealthIntervalSeconds > 3600 {
		cfg.Automation.ServiceHealthIntervalSeconds = 3600
	}
	if cfg.Automation.SyncConcurrency <= 0 {
		cfg.Automation.SyncConcurrency = 2
	} else if cfg.Automation.SyncConcurrency > 4 {
		cfg.Automation.SyncConcurrency = 4
	}
	if cfg.Automation.RetentionDays <= 0 {
		cfg.Automation.RetentionDays = 30
	}
	if cfg.Automation.MaxApprovedAlternates <= 0 {
		cfg.Automation.MaxApprovedAlternates = 2
	}
	if cfg.Automation.MaxApprovedAlternates > 3 {
		cfg.Automation.MaxApprovedAlternates = 3
	}
	if strings.TrimSpace(cfg.Automation.SnapshotKeyPath) == "" {
		cfg.Automation.SnapshotKeyPath = cfg.Remediation.SnapshotKeyPath
	}

	cfg.DNSManager.Provider = strings.ToLower(strings.TrimSpace(cfg.DNSManager.Provider))
	if strings.TrimSpace(cfg.DNSManager.ManagedRecordOwner) == "" {
		cfg.DNSManager.ManagedRecordOwner = "clivpn-managed"
	}
	if cfg.DNSManager.DefaultTTL <= 0 {
		cfg.DNSManager.DefaultTTL = 60
	} else if cfg.DNSManager.DefaultTTL < 30 {
		cfg.DNSManager.DefaultTTL = 30
	} else if cfg.DNSManager.DefaultTTL > 3600 {
		cfg.DNSManager.DefaultTTL = 3600
	}
	if cfg.DNSManager.LockLeaseSeconds <= 0 {
		cfg.DNSManager.LockLeaseSeconds = 300
	}
	if cfg.DNSManager.LockAcquireTimeoutSeconds <= 0 {
		cfg.DNSManager.LockAcquireTimeoutSeconds = 10
	}
	if cfg.DNSManager.VerifyTimeoutSeconds <= 0 {
		cfg.DNSManager.VerifyTimeoutSeconds = 15
	}
	if cfg.DNSManager.DiscoveryIntervalSeconds <= 0 {
		cfg.DNSManager.DiscoveryIntervalSeconds = 300
	} else if cfg.DNSManager.DiscoveryIntervalSeconds < 60 {
		cfg.DNSManager.DiscoveryIntervalSeconds = 60
	} else if cfg.DNSManager.DiscoveryIntervalSeconds > 86400 {
		cfg.DNSManager.DiscoveryIntervalSeconds = 86400
	}
	for i, z := range cfg.DNSManager.AllowedZones {
		cleanZ := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(z), "."))
		if strings.Contains(cleanZ, "*") {
			return fmt.Errorf("wildcard zone %q forbidden in dns_manager.allowed_zones", z)
		}
		cfg.DNSManager.AllowedZones[i] = cleanZ
	}
	if strings.TrimSpace(cfg.DNSManager.APIBaseURL) != "" {
		if err := validateExternalServiceURL(cfg.DNSManager.APIBaseURL, cfg.DNSManager.AllowInsecureLoopback); err != nil {
			return fmt.Errorf("dns_manager.api_base_url: %w", err)
		}
	}

	if strings.TrimSpace(cfg.N8N.BaseURL) != "" {
		if err := validateExternalServiceURL(cfg.N8N.BaseURL, cfg.N8N.AllowInsecureLoopback); err != nil {
			return fmt.Errorf("n8n.base_url: %w", err)
		}
	}
	if strings.TrimSpace(cfg.N8N.CallbackListen) == "" {
		cfg.N8N.CallbackListen = "127.0.0.1:9455"
	}
	cfg.N8N.CallbackListen = normalizeListenAddr(cfg.N8N.CallbackListen)
	if cfg.N8N.CallbackMaxBytes <= 0 {
		cfg.N8N.CallbackMaxBytes = 262144
	}
	if cfg.N8N.MaxClockSkewSeconds <= 0 {
		cfg.N8N.MaxClockSkewSeconds = 120
	}
	if cfg.N8N.RequestTimeoutSeconds <= 0 {
		cfg.N8N.RequestTimeoutSeconds = 15
	}
	if cfg.N8N.MaxResponseBytes <= 0 {
		cfg.N8N.MaxResponseBytes = 262144
	}
	if cfg.N8N.MaxRetries <= 0 {
		cfg.N8N.MaxRetries = 3
	}
	if cfg.N8N.OutboxPollSeconds <= 0 {
		cfg.N8N.OutboxPollSeconds = 10
	}
	if cfg.N8N.MaxQueueDepth <= 0 {
		cfg.N8N.MaxQueueDepth = 500
	}
	if cfg.N8N.CoalesceWindowSeconds < 0 {
		cfg.N8N.CoalesceWindowSeconds = 0
	}
	if strings.TrimSpace(cfg.N8N.ExpectedWorkflowVersion) == "" {
		cfg.N8N.ExpectedWorkflowVersion = "2.0.0"
	}
	if cfg.N8N.CallbackTimeoutSeconds <= 0 {
		cfg.N8N.CallbackTimeoutSeconds = 10
	}
	// Zero-touch n8n management. Management never widens access: "docker" drives one dedicated
	// local container through its own CLI and "api" is read-only against an external instance.
	cfg.N8N.Management = strings.ToLower(strings.TrimSpace(cfg.N8N.Management))
	switch cfg.N8N.Management {
	case "", "none":
		cfg.N8N.Management = "none"
	case "docker", "api":
	default:
		return fmt.Errorf("invalid n8n.management %q (want none|docker|api)", cfg.N8N.Management)
	}
	if strings.TrimSpace(cfg.N8N.ContainerName) == "" {
		cfg.N8N.ContainerName = DefaultN8NContainerName
	}
	if strings.TrimSpace(cfg.N8N.MinSupportedVersion) == "" {
		cfg.N8N.MinSupportedVersion = DefaultN8NMinSupportedVersion
	}
	if _, err := ParseVersion(cfg.N8N.MinSupportedVersion); err != nil {
		return fmt.Errorf("n8n.min_supported_version: %w", err)
	}
	if strings.TrimSpace(cfg.N8N.ServerVersion) != "" {
		if _, err := ParseVersion(cfg.N8N.ServerVersion); err != nil {
			return fmt.Errorf("n8n.server_version: %w", err)
		}
	}
	switch cfg.N8N.Management {
	case "docker":
		if !cfg.N8N.AllowInsecureLoopback || !isLoopbackBaseURL(cfg.N8N.BaseURL) {
			// The administrative interface of a dedicated instance must stay private.
			return fmt.Errorf("n8n.management=docker requires a loopback n8n.base_url with allow_insecure_loopback=true")
		}
	case "api":
		if strings.TrimSpace(cfg.N8N.ServerVersion) == "" {
			return fmt.Errorf("n8n.management=api requires n8n.server_version (the instance reports no public version endpoint)")
		}
		if strings.TrimSpace(cfg.N8N.APIKeyEnv) == "" {
			return fmt.Errorf("n8n.management=api requires n8n.api_key_env (a scoped read-only Public API key)")
		}
	}
	if len(cfg.Collector.TargetCountries) > 0 {
		clean := make([]string, 0, len(cfg.Collector.TargetCountries))
		for _, tc := range cfg.Collector.TargetCountries {
			if c := strings.ToUpper(strings.TrimSpace(tc)); c != "" {
				clean = append(clean, c)
			}
		}
		cfg.Collector.TargetCountries = clean
	}
	return nil
}

// Save writes the configuration file atomically. Keys of the existing file that this version
// does not define are preserved together with their comments, so a configuration written by a
// newer release never loses an operator setting when this release rewrites the file.
func Save(path string, cfg *Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	var next yaml.Node
	if err := next.Encode(cfg); err != nil {
		return err
	}
	doc := &next
	if raw, err := os.ReadFile(path); err == nil {
		var base yaml.Node
		if yaml.Unmarshal(raw, &base) == nil && mergeConfigNodes(&base, &next) {
			doc = &base
		}
	}
	b, err := yaml.Marshal(doc)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func Exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func validateExternalServiceURL(rawURL string, allowLoopbackHTTP bool) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("invalid url: %w", err)
	}
	if u.User != nil {
		return fmt.Errorf("embedded credentials in url are forbidden")
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return fmt.Errorf("missing host")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if !allowLoopbackHTTP {
			return fmt.Errorf("non-https url %q requires allow_insecure_loopback=true", rawURL)
		}
		if ip := net.ParseIP(host); ip != nil {
			if ip.IsLoopback() {
				return nil
			}
		} else if host == "localhost" {
			return nil
		}
		return fmt.Errorf("allow_insecure_loopback only permits loopback HTTP, got host %q", host)
	default:
		return fmt.Errorf("unsupported url scheme %q (want https)", u.Scheme)
	}
}

func hasValidPinnedSHA256(imageRef string) bool {
	trimmed := strings.TrimSpace(imageRef)
	idx := strings.LastIndex(trimmed, "@sha256:")
	if idx <= 0 {
		return false
	}
	hexPart := strings.ToLower(strings.TrimSpace(trimmed[idx+len("@sha256:"):]))
	if len(hexPart) != 64 {
		return false
	}
	for _, ch := range hexPart {
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
			return false
		}
	}
	return true
}

func validateSafeLabWorkDir(workDir, dbPath string) error {
	clean := filepath.Clean(workDir)
	if strings.Contains(workDir, "..") {
		return fmt.Errorf("unsafe lab path %q", workDir)
	}
	check := func(p string) error {
		norm := strings.ToLower(strings.ReplaceAll(filepath.Clean(p), "\\", "/"))
		if norm == "/" || (len(norm) == 2 && norm[1] == ':') {
			return fmt.Errorf("unsafe lab path %q", workDir)
		}
		forbidden := []string{
			"/etc/clivpn", "/var/lib/clivpn", "/etc/x-ui", "/usr/local/x-ui",
			"/etc/nginx", "/etc/systemd", "/var/lib/x-ui", "/opt/3x-ui",
			"/root/.ssh", "/var/run/docker.sock", "/run/docker.sock",
		}
		for _, prod := range forbidden {
			if norm == prod || strings.HasPrefix(norm, prod+"/") {
				return fmt.Errorf("lab path %q cannot point into production path %q", workDir, prod)
			}
		}
		if dbDir := strings.TrimSpace(filepath.Dir(dbPath)); dbDir != "" && dbDir != "." {
			dbNorm := strings.ToLower(strings.ReplaceAll(filepath.Clean(dbDir), "\\", "/"))
			if norm == dbNorm || strings.HasPrefix(norm, dbNorm+"/") {
				return fmt.Errorf("lab path %q cannot overlap production storage directory %q", workDir, dbDir)
			}
		}
		return nil
	}
	if err := check(clean); err != nil {
		return err
	}
	if resolved, err := filepath.EvalSymlinks(clean); err == nil {
		if err := check(resolved); err != nil {
			return err
		}
	}
	return nil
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
