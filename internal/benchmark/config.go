package benchmark

// SchedulerConfig controls bounded active benchmark scheduling.
// It holds no mutation privileges for production inbounds or remediation APIs.
type SchedulerConfig struct {
	Enabled                  bool `yaml:"enabled"`
	MaxConcurrentPerAgent    int  `yaml:"max_concurrent_per_agent"`
	MaxConcurrentPerEndpoint int  `yaml:"max_concurrent_per_endpoint"`
	MaxConcurrentGlobal      int  `yaml:"max_concurrent_global"`
	PerAgentDailyMB          int  `yaml:"per_agent_daily_mb"`
	PerNodeDailyMB           int  `yaml:"per_node_daily_mb"`
	GlobalDailyMB            int  `yaml:"global_daily_mb"`
	JobTimeoutSeconds        int  `yaml:"job_timeout_seconds"`
	MaxRetries               int  `yaml:"max_retries"`
}

// EndpointConfig configures the optional controlled benchmark endpoint.
type EndpointConfig struct {
	Enabled         bool     `yaml:"enabled"`
	Listen          string   `yaml:"listen"`
	EndpointID      string   `yaml:"endpoint_id,omitempty"`
	TokenHashes     []string `yaml:"token_hashes,omitempty"`
	MaxConcurrency  int      `yaml:"max_concurrency"`
	MaxDownloadMB   int      `yaml:"max_download_mb"`
	MaxUploadMB     int      `yaml:"max_upload_mb"`
	DailyBudgetMB   int      `yaml:"daily_budget_mb"`
	RateLimitPerMin int      `yaml:"rate_limit_per_min"`
}

// Config configures the read-only Milestone 2 measurement foundation.
type Config struct {
	Enabled                bool            `yaml:"enabled"`
	RetentionDays          int             `yaml:"retention_days"`
	MaxClockSkewSeconds    int             `yaml:"max_clock_skew_seconds"`
	MaxRequestBytes        int             `yaml:"max_request_bytes"`
	AgentRateLimitPerMin   int             `yaml:"agent_rate_limit_per_min"`
	CorroborationSecret    string          `yaml:"corroboration_secret,omitempty" json:"-"`
	InboundTraversalSecret string          `yaml:"inbound_traversal_secret,omitempty" json:"-"`
	Scheduler              SchedulerConfig `yaml:"scheduler"`
	Endpoint               EndpointConfig  `yaml:"endpoint"`
}

// DefaultConfig returns the safe disabled-by-default benchmark configuration.
func DefaultConfig() Config {
	return Config{
		Enabled:              false,
		RetentionDays:        30,
		MaxClockSkewSeconds:  120,
		MaxRequestBytes:      262144,
		AgentRateLimitPerMin: 60,
		Scheduler: SchedulerConfig{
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
		Endpoint: EndpointConfig{
			Enabled:         false,
			Listen:          "127.0.0.1:9444",
			MaxConcurrency:  4,
			MaxDownloadMB:   64,
			MaxUploadMB:     64,
			DailyBudgetMB:   2048,
			RateLimitPerMin: 120,
		},
	}
}
