// Package lifecycle provides the single shared zero-touch setup, detection,
// convergence, and truthful component-health controller used across the installer,
// CLI, daemon startup reconciliation, AI supervisor, and Telegram views.
package lifecycle

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"clivpn/internal/config"
	"clivpn/internal/orchestration"
	"clivpn/internal/storage"
)

// Truthful component and platform lifecycle states.
const (
	StateConfigured            = "configured"
	StateEnabled               = "enabled"
	StateReachable             = "reachable"
	StateOperational           = "operational"
	StateDegraded              = "degraded"
	StateInsufficientEvidence  = "insufficient_evidence"
	StateAwaitingAuthorization = "awaiting_authorization"
	StateReady                 = "ready"
	StateDisabled              = "disabled"
	StateFailed                = "failed"
)

// DetectionReport captures the pre-flight installation state discovered on disk and in SQLite.
type DetectionReport struct {
	InstallKind          string   `json:"install_kind"` // fresh | existing | upgrade
	Mode                 string   `json:"mode"`         // panel | node
	ConfigPath           string   `json:"config_path"`
	ConfigExists         bool     `json:"config_exists"`
	PreviousVersion      string   `json:"previous_version,omitempty"`
	TargetVersion        string   `json:"target_version"`
	Interrupted          bool     `json:"interrupted"`
	InterruptedStage     string   `json:"interrupted_stage,omitempty"`
	MissingDeps          []string `json:"missing_deps,omitempty"`
	ConfigDrift          []string `json:"config_drift,omitempty"`
	IncompleteComponents []string `json:"incomplete_components,omitempty"`
	PreservedItems       []string `json:"preserved_items,omitempty"`
}

// DetectInstallState inspects filesystem configuration and SQLite state without mutating them.
func DetectInstallState(cfgPath string, cfg *config.Config, st *storage.Store, targetVersion string) DetectionReport {
	rep := DetectionReport{
		InstallKind:   "fresh",
		Mode:          "panel",
		ConfigPath:    cfgPath,
		TargetVersion: targetVersion,
	}
	if _, err := os.Stat(cfgPath); err == nil {
		rep.ConfigExists = true
		rep.InstallKind = "existing"
	}
	if cfg != nil {
		if cfg.Mode == "node" {
			rep.Mode = "node"
		}
		if cfg.Mode == "panel" {
			if cfg.Panel.APIToken != "" || cfg.Panel.Username != "" {
				rep.PreservedItems = append(rep.PreservedItems, "3x-ui credentials")
			}
			if cfg.Alerts.Telegram.BotToken != "" {
				rep.PreservedItems = append(rep.PreservedItems, "telegram credentials")
			}
			if cfg.DNSManager.APIToken != "" || cfg.DNSManager.APITokenEnv != "" || cfg.DNSManager.APITokenFile != "" {
				rep.PreservedItems = append(rep.PreservedItems, "cloudflare credentials")
			}
			if cfg.AI.APIKey != "" || cfg.AI.APIKeyEnv != "" || cfg.AI.APIKeyFile != "" {
				rep.PreservedItems = append(rep.PreservedItems, "ai credentials")
			}
			if len(cfg.NodeLabels) > 0 {
				rep.PreservedItems = append(rep.PreservedItems, "custom node labels")
			}
		} else if cfg.Node.NodeID != "" || cfg.Node.Token != "" {
			rep.PreservedItems = append(rep.PreservedItems, "node identity & bound credential")
		}
	}

	if st != nil {
		if prevVer, err := st.Setting("installed_version"); err == nil && strings.TrimSpace(prevVer) != "" {
			rep.PreviousVersion = strings.TrimSpace(prevVer)
			if targetVersion != "" && rep.PreviousVersion != targetVersion {
				rep.InstallKind = "upgrade"
			}
		} else if rep.ConfigExists {
			// Legacy existing install (e.g. v1.9.3 or earlier) before installed_version was recorded.
			if rawCP, serr := st.Setting("init_last_state"); serr == nil && strings.TrimSpace(rawCP) != "" {
				var cp struct {
					Version   string `json:"version"`
					LastStep  string `json:"last_step"`
					Completed bool   `json:"completed"`
				}
				if json.Unmarshal([]byte(rawCP), &cp) == nil {
					if cp.Version != "" {
						rep.PreviousVersion = cp.Version
						if targetVersion != "" && cp.Version != targetVersion {
							rep.InstallKind = "upgrade"
						}
					}
					if !cp.Completed {
						rep.Interrupted = true
						rep.InterruptedStage = cp.LastStep
					}
				}
			}
		}
		if run, rerr := st.LatestSetupRun(); rerr == nil {
			if run.State == "running" || run.State == StateFailed || run.CompletedAt.IsZero() {
				rep.Interrupted = true
				if run.Version != "" && rep.PreviousVersion == "" {
					rep.PreviousVersion = run.Version
				}
			}
		}
		if cfg != nil && rep.Mode == "panel" {
			if dbMode, err := st.Setting("automation_mode"); err == nil && dbMode != "" && cfg.Automation.Mode != "" && dbMode != cfg.Automation.Mode {
				rep.ConfigDrift = append(rep.ConfigDrift, "automation_mode_yaml_sqlite_mismatch")
			}
			if cfg.N8N.Enabled && strings.TrimSpace(cfg.N8N.TemplateDir) != "" && !orchestration.HasAllBundledTemplates(cfg.N8N.TemplateDir) {
				rep.ConfigDrift = append(rep.ConfigDrift, "missing_n8n_templates")
			}
			if !cfg.Capability.Enabled {
				rep.ConfigDrift = append(rep.ConfigDrift, "capability_discovery_disabled_on_panel")
			}
			if !cfg.Benchmark.Enabled {
				rep.ConfigDrift = append(rep.ConfigDrift, "benchmark_engine_disabled_on_panel")
			}
		}
	}

	if runtime.GOOS == "linux" {
		if _, err := exec.LookPath("systemctl"); err != nil {
			rep.MissingDeps = append(rep.MissingDeps, "systemctl")
		}
	}
	if cfg != nil && rep.Mode == "panel" {
		if strings.TrimSpace(cfg.Panel.XUIURL) == "" {
			rep.IncompleteComponents = append(rep.IncompleteComponents, "3x-ui_url")
		}
		if !fileReadable(cfg.GeoIP.ASNPath) || !fileReadable(cfg.GeoIP.CityPath) {
			rep.IncompleteComponents = append(rep.IncompleteComponents, "geoip_databases")
		}
		if cfg.DNSManager.Enabled && len(cfg.DNSManager.AllowedZones) == 0 {
			rep.IncompleteComponents = append(rep.IncompleteComponents, "cloudflare_zones")
		}
		if cfg.AI.Enabled && strings.TrimSpace(cfg.AI.APIBaseURL) == "" {
			rep.IncompleteComponents = append(rep.IncompleteComponents, "ai_provider_url")
		}
		if cfg.N8N.Enabled && st != nil {
			if wfs, err := st.ListN8NInstalledWorkflows(); err != nil || len(wfs) < 4 {
				rep.IncompleteComponents = append(rep.IncompleteComponents, "n8n_workflows")
			}
		}
	} else if cfg != nil && rep.Mode == "node" {
		if strings.TrimSpace(cfg.Node.PanelURL) == "" || strings.TrimSpace(cfg.Node.NodeID) == "" || strings.TrimSpace(cfg.Node.Token) == "" {
			rep.IncompleteComponents = append(rep.IncompleteComponents, "node_enrollment")
		}
	}
	return rep
}

// ApplyPanelSmartDefaults enables read-only capability discovery, benchmark
// readiness, and AI daily digest defaults on Panel mode while leaving every
// safety invariant intact.
func ApplyPanelSmartDefaults(cfg *config.Config) {
	if cfg == nil || cfg.Mode == "node" {
		return
	}
	cfg.Capability.Enabled = true
	cfg.Capability.DiscoveryMode = "read_only"
	cfg.Benchmark.Enabled = true
	// Respect explicit operator opt-out of daily_digest when set.
	optedOutDigest := cfg.Operator.Notifications != nil &&
		cfg.Operator.Notifications.DailyDigest != nil &&
		!*cfg.Operator.Notifications.DailyDigest
	if !optedOutDigest && cfg.AI.Enabled && strings.TrimSpace(cfg.AI.APIBaseURL) != "" {
		cfg.AI.DailyDigest = true
		if cfg.Operator.Notifications == nil {
			cfg.Operator.Notifications = &config.OperatorNotificationConfig{}
		}
		if cfg.Operator.Notifications.DailyDigest == nil {
			t := true
			cfg.Operator.Notifications.DailyDigest = &t
		}
	}
}

func fileReadable(p string) bool {
	p = strings.TrimSpace(p)
	if p == "" {
		return false
	}
	info, err := os.Stat(p)
	return err == nil && !info.IsDir() && info.Size() > 0
}

// NowUTC returns time.Now().UTC().
func NowUTC() time.Time { return time.Now().UTC() }

// ConfigCachePath returns the directory holding node-config-cache.json.
func ConfigCachePath(cfg *config.Config) string {
	dbPath := ""
	if cfg != nil {
		dbPath = cfg.Storage.DBPath
	}
	if strings.TrimSpace(dbPath) == "" {
		dbPath = config.DefaultDBPath
	}
	return filepath.Join(filepath.Dir(dbPath), "node-config-cache.json")
}
