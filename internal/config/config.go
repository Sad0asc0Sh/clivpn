// Package config loads /etc/xui-insight/config.yaml and provides the
// interactive first-run pairing wizard for panel and node modes.
package config

import (
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"

	"xui-insight/internal/notify"
	"xui-insight/internal/subproxy"
)

// Default paths (overridable via config or XUI_INSIGHT_CONFIG env).
const (
	DefaultConfigPath = "/etc/xui-insight/config.yaml"
	DefaultDBPath     = "/var/lib/xui-insight/insight.db"
	DefaultGeoIPDir   = "/var/lib/xui-insight/geoip"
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
	PanelURL   string `yaml:"panel_url"`
	NodeID     string `yaml:"node_id"`
	Token      string `yaml:"token"`
	PinSHA256  string `yaml:"pin_sha256,omitempty"`
	PushSecs   int    `yaml:"push_interval_secs"`
	XUIURL     string `yaml:"xui_url,omitempty"` // optional local 3x-ui for metadata
	APIToken   string `yaml:"api_token,omitempty"`
}

type GeoIPConfig struct {
	ASNPath  string `yaml:"asn_path"`
	CityPath string `yaml:"city_path"`
}

type StorageConfig struct {
	DBPath        string `yaml:"db_path"`
	RetentionDays int    `yaml:"retention_days"`
}

type AnalyzerConfig struct {
	MinSamples  int `yaml:"min_samples"`
	HistoryDays int `yaml:"history_days"`
}

type Config struct {
	Mode     string          `yaml:"mode"` // "panel" | "node"
	Panel    PanelConfig     `yaml:"panel"`
	Node     NodeConfig      `yaml:"node"`
	GeoIP    GeoIPConfig     `yaml:"geoip"`
	Storage  StorageConfig   `yaml:"storage"`
	SubProxy subproxy.Config `yaml:"sub_proxy"`
	Alerts   notify.Config   `yaml:"alerts"`
	Analyzer AnalyzerConfig  `yaml:"analyzer"`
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
		Storage: StorageConfig{DBPath: DefaultDBPath, RetentionDays: 30},
		Analyzer: AnalyzerConfig{MinSamples: 10, HistoryDays: 30},
		SubProxy: subproxy.Config{ListenAddr: ":8080"},
		Alerts:   notify.Config{Language: "fa", CooldownMinutes: 30},
	}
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