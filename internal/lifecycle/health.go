package lifecycle

import (
	"fmt"
	"runtime"
	"strings"
	"time"

	"clivpn/internal/benchmark"
	"clivpn/internal/collector"
	"clivpn/internal/config"
	"clivpn/internal/geoip"
	"clivpn/internal/storage"
)

// ComponentHealth captures the truthful status of a single subsystem without
// letting missing optional features mark the platform unavailable.
type ComponentHealth struct {
	Name     string `json:"name"`
	State    string `json:"state"`
	Required bool   `json:"required"`
	Detail   string `json:"detail"`
}

// BenchmarkReadiness summarizes measurement infrastructure readiness while
// strictly separating local lab runs from real Iranian ISP field measurements.
type BenchmarkReadiness struct {
	Enabled            bool     `json:"enabled"`
	SchedulerEnabled   bool     `json:"scheduler_enabled"`
	EndpointCount      int      `json:"endpoint_count"`
	EnabledEndpoints   int      `json:"enabled_endpoints"`
	EnrolledAgents     int      `json:"enrolled_agents"`
	OnlineAgents       int      `json:"online_agents"`
	ReadyForScheduling bool     `json:"ready_for_scheduling"`
	MissingISPs        []string `json:"missing_isps"`
	Prerequisites      []string `json:"prerequisites"`
	EvidenceState      string   `json:"evidence_state"` // insufficient_evidence | ready
	Note               string   `json:"note"`
}

// PlatformHealthSnapshot is the shared truthful view of CLIVPN operational state.
type PlatformHealthSnapshot struct {
	Mode                    string                  `json:"mode"`
	Version                 string                  `json:"version"`
	EvaluatedAt             time.Time               `json:"evaluated_at"`
	OverallState            string                  `json:"overall_state"`
	MonitoringReady         bool                    `json:"monitoring_ready"`
	ApprovalReady           bool                    `json:"approval_ready"`
	FleetCounts             map[string]int          `json:"fleet_counts"`
	BenchmarkReadiness      BenchmarkReadiness      `json:"benchmark_readiness"`
	Components              []ComponentHealth       `json:"components"`
	IncompletePrerequisites []string                `json:"incomplete_prerequisites"`
	LatestSetup             *storage.SetupRunRecord `json:"latest_setup,omitempty"`
}

// EvaluateBenchmarkReadiness checks benchmark endpoints, enrolled ISP field agents,
// quotas, and returns explicit prerequisites without ever fabricating ISP data.
func EvaluateBenchmarkReadiness(cfg *config.Config, st *storage.Store, now time.Time) BenchmarkReadiness {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	br := BenchmarkReadiness{
		MissingISPs:   []string{},
		Prerequisites: []string{},
		EvidenceState: StateInsufficientEvidence,
	}
	if cfg != nil {
		br.Enabled = cfg.Benchmark.Enabled
		br.SchedulerEnabled = cfg.Benchmark.Scheduler.Enabled
	}
	if !br.Enabled {
		br.Prerequisites = append(br.Prerequisites, "enable benchmark engine (clivpn setup --all)")
		br.Note = "benchmark engine disabled"
		return br
	}
	if st == nil {
		br.Prerequisites = append(br.Prerequisites, "open SQLite storage")
		return br
	}

	eps, _ := st.ListBenchmarkEndpoints()
	br.EndpointCount = len(eps)
	for _, ep := range eps {
		if ep.Enabled {
			br.EnabledEndpoints++
		}
	}
	if br.EnabledEndpoints == 0 {
		br.Prerequisites = append(br.Prerequisites, "register at least one operator-owned benchmark endpoint (clivpn benchmark endpoint add)")
	}

	agents, _ := st.ListBenchmarkAgents()
	enrolledByISP := map[string]int{}
	for _, ag := range agents {
		if ag.EnrollmentStatus == "enrolled" && ag.RevokedAt.IsZero() {
			br.EnrolledAgents++
			if !ag.LastHeartbeat.IsZero() && now.Sub(ag.LastHeartbeat) <= 10*time.Minute {
				br.OnlineAgents++
			}
			isp := strings.TrimSpace(ag.ExpectedISP)
			if isp == "" {
				isp = strings.TrimSpace(ag.ObservedISP)
			}
			if isp != "" {
				enrolledByISP[isp]++
			}
		}
	}
	for _, isp := range []string{benchmark.ISPTCI, benchmark.ISPIrancell, benchmark.ISPMCI, benchmark.ISPShatel} {
		if enrolledByISP[isp] == 0 {
			br.MissingISPs = append(br.MissingISPs, isp)
		}
	}
	if br.EnrolledAgents == 0 {
		br.Prerequisites = append(br.Prerequisites, "enroll external field agents in Iranian ISPs (clivpn benchmark agent add)")
	} else if br.OnlineAgents == 0 {
		br.Prerequisites = append(br.Prerequisites, "verify enrolled benchmark agents are running and posting heartbeats")
	}
	if br.EnabledEndpoints > 0 && br.EnrolledAgents > 0 {
		br.ReadyForScheduling = true
	}
	if br.OnlineAgents > 0 && br.EnabledEndpoints > 0 && len(br.MissingISPs) == 0 {
		br.EvidenceState = StateReady
		br.Note = fmt.Sprintf("%d/%d endpoints enabled; %d/%d enrolled agents online across all 4 ISPs",
			br.EnabledEndpoints, br.EndpointCount, br.OnlineAgents, br.EnrolledAgents)
	} else {
		br.Note = fmt.Sprintf("endpoints=%d agents_enrolled=%d online=%d missing_isps=%v",
			br.EnabledEndpoints, br.EnrolledAgents, br.OnlineAgents, br.MissingISPs)
	}
	return br
}

// EvaluatePlatformHealth produces one shared truthful operational health view.
func EvaluatePlatformHealth(cfg *config.Config, st *storage.Store, version string, now time.Time) PlatformHealthSnapshot {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	snap := PlatformHealthSnapshot{
		Mode:        "panel",
		Version:     version,
		EvaluatedAt: now,
		FleetCounts: map[string]int{
			"total": 0, "online": 0, "registered": 0, "stale": 0,
			"incompatible": 0, "action_required": 0, "upgrading": 0, "rollback": 0,
		},
		Components:              []ComponentHealth{},
		IncompletePrerequisites: []string{},
	}
	if cfg != nil && cfg.Mode != "" {
		snap.Mode = cfg.Mode
	}
	addPrereq := func(p string) {
		p = redactDetail(p)
		if p == "" {
			return
		}
		for _, cur := range snap.IncompletePrerequisites {
			if cur == p {
				return
			}
		}
		snap.IncompletePrerequisites = append(snap.IncompletePrerequisites, p)
	}

	// 1. Storage & Config
	if cfg != nil && st != nil {
		snap.Components = append(snap.Components, ComponentHealth{
			Name: "config_storage", State: StateOperational, Required: true,
			Detail: fmt.Sprintf("mode=%s db=%s", snap.Mode, cfg.Storage.DBPath),
		})
	} else {
		snap.Components = append(snap.Components, ComponentHealth{
			Name: "config_storage", State: StateFailed, Required: true, Detail: "configuration or SQLite unavailable",
		})
		snap.OverallState = StateFailed
		return snap
	}

	// 2. GeoIP & Passive Collector
	hasASN, hasCity := false, false
	if res, _ := geoip.NewResolver(cfg.GeoIP.ASNPath, cfg.GeoIP.CityPath); res != nil {
		hasASN, hasCity = res.HasASN(), res.HasCity()
		res.Close()
	}
	geoState := StateDegraded
	if hasASN && hasCity {
		geoState = StateOperational
	} else {
		addPrereq("Run 'clivpn geoip-update' to install ASN + City GeoIP databases")
	}
	snap.Components = append(snap.Components, ComponentHealth{
		Name: "geoip", State: geoState, Required: false,
		Detail: fmt.Sprintf("asn=%v city=%v", hasASN, hasCity),
	})

	bpfOK := runtime.GOOS == "linux" && collector.SelfTest(nil) == nil
	colState := StateDegraded
	if snap.Mode == "panel" && !cfg.Panel.LocalCollect {
		colState = StateEnabled
	} else if bpfOK {
		colState = StateOperational
	}
	snap.Components = append(snap.Components, ComponentHealth{
		Name: "collector", State: colState, Required: false,
		Detail: fmt.Sprintf("os=%s bpf_ok=%v", runtime.GOOS, bpfOK),
	})

	if snap.Mode == "node" {
		nodeState := StateConfigured
		if cfg.Node.PanelURL != "" && cfg.Node.NodeID != "" && cfg.Node.Token != "" {
			nodeState = StateEnabled
		} else {
			addPrereq("Run 'clivpn setup --node' with enrollment credentials")
		}
		snap.Components = append(snap.Components, ComponentHealth{
			Name: "node_agent", State: nodeState, Required: true,
			Detail: fmt.Sprintf("node_id=%s panel=%s", cfg.Node.NodeID, cfg.Node.PanelURL),
		})
		snap.MonitoringReady = bpfOK && nodeState == StateEnabled
		snap.OverallState = StateReady
		if nodeState != StateEnabled {
			snap.OverallState = StateDegraded
		}
		return snap
	}

	// 3. 3x-ui Panel
	xuiState := StateConfigured
	if strings.TrimSpace(cfg.Panel.XUIURL) == "" {
		xuiState = StateDegraded
		addPrereq("Configure panel.xui_url and credentials")
	} else if inbs, err := st.Inbounds(); err == nil && len(inbs) > 0 {
		xuiState = StateOperational
	} else if cfg.Panel.APIToken != "" || cfg.Panel.Username != "" {
		xuiState = StateConfigured
	}
	snap.Components = append(snap.Components, ComponentHealth{
		Name: "xui_panel", State: xuiState, Required: false,
		Detail: fmt.Sprintf("url_configured=%v", strings.TrimSpace(cfg.Panel.XUIURL) != ""),
	})

	// 4. Fleet
	nodes, _ := st.Nodes()
	snap.FleetCounts["total"] = len(nodes)
	for _, n := range nodes {
		stName := n.Status
		if stName == "" {
			hb := storage.ResolveNodeHeartbeat(n, cfg.Panel.NodeID, now, storage.NodeStaleThreshold)
			switch {
			case hb.Stale:
				stName = storage.NodeStatusStale
			case hb.Role == storage.NodeRoleLocalPanel || hb.Role == storage.NodeRoleRemoteAgent:
				stName = storage.NodeStatusOnline
			default:
				stName = storage.NodeStatusRegistered
			}
		}
		snap.FleetCounts[stName]++
	}
	fleetState := StateConfigured
	if snap.FleetCounts["online"] > 0 && snap.FleetCounts["incompatible"] == 0 && snap.FleetCounts["action_required"] == 0 {
		fleetState = StateOperational
	} else if snap.FleetCounts["stale"] > 0 || snap.FleetCounts["incompatible"] > 0 || snap.FleetCounts["action_required"] > 0 || snap.FleetCounts["rollback"] > 0 {
		fleetState = StateDegraded
	}
	snap.Components = append(snap.Components, ComponentHealth{
		Name: "fleet", State: fleetState, Required: false,
		Detail: fmt.Sprintf("total=%d online=%d stale=%d incompatible=%d",
			snap.FleetCounts["total"], snap.FleetCounts["online"], snap.FleetCounts["stale"], snap.FleetCounts["incompatible"]),
	})

	// 5. Telegram Bot (optional)
	tgState := StateDisabled
	if cfg.TelegramBot.Enabled || cfg.Alerts.Telegram.BotToken != "" {
		if cfg.Alerts.Telegram.BotToken != "" && len(cfg.TelegramBot.AdminChatIDs) > 0 {
			tgState = StateEnabled
		} else {
			tgState = StateDegraded
			addPrereq("Set Telegram bot_token and admin_chat_ids")
		}
	}
	snap.Components = append(snap.Components, ComponentHealth{
		Name: "telegram_bot", State: tgState, Required: false,
		Detail: fmt.Sprintf("enabled=%v admins=%d", cfg.TelegramBotEnabled(), len(cfg.TelegramBot.AdminChatIDs)),
	})

	// 6. Cloudflare DNS (optional unless enabled)
	cfState := StateDisabled
	if cfg.DNSManager.Enabled {
		hasTok := cfg.DNSManager.APIToken != "" || cfg.DNSManager.APITokenEnv != "" || cfg.DNSManager.APITokenFile != ""
		if hasTok && len(cfg.DNSManager.AllowedZones) > 0 {
			cfState = StateConfigured
			if eps, err := st.ListServiceEndpoints(); err == nil && len(eps) > 0 {
				cfState = StateOperational
			}
		} else {
			cfState = StateDegraded
			addPrereq("Provide Cloudflare API token and authorized zones")
		}
	}
	snap.Components = append(snap.Components, ComponentHealth{
		Name: "cloudflare_dns", State: cfState, Required: false,
		Detail: fmt.Sprintf("enabled=%v zones=%d", cfg.DNSManager.Enabled, len(cfg.DNSManager.AllowedZones)),
	})

	// 7. AI Supervisor
	aiState := StateDisabled
	if cfg.AI.Enabled && strings.TrimSpace(cfg.AI.APIBaseURL) != "" {
		aiState = StateConfigured
		if rep, err := st.LatestAIReport(""); err == nil && rep.Source == "ai" {
			aiState = StateOperational
		}
	} else if cfg.AI.DailyDigest {
		aiState = StateEnabled
	}
	snap.Components = append(snap.Components, ComponentHealth{
		Name: "ai_supervisor", State: aiState, Required: false,
		Detail: fmt.Sprintf("enabled=%v daily_digest=%v model=%s", cfg.AI.Enabled, cfg.AI.DailyDigest, cfg.AI.Model),
	})

	// 8. n8n Automation
	n8nState := StateDisabled
	if cfg.N8N.Enabled {
		wfs, _ := st.ListN8NInstalledWorkflows()
		published := 0
		for _, w := range wfs {
			if w.Published {
				published++
			}
		}
		if len(wfs) >= 4 && published >= 4 {
			n8nState = StateOperational
		} else {
			n8nState = StateDegraded
			addPrereq("Reconcile bundled n8n workflows via 'clivpn setup --repair'")
		}
	}
	snap.Components = append(snap.Components, ComponentHealth{
		Name: "n8n", State: n8nState, Required: false,
		Detail: fmt.Sprintf("enabled=%v url=%s", cfg.N8N.Enabled, cfg.N8N.BaseURL),
	})

	// 9. Capability Registry
	capState := StateDisabled
	if cfg.Capability.Enabled {
		invs, _ := st.ListCoreInventory()
		avail := 0
		for _, iv := range invs {
			if iv.Available {
				avail++
			}
		}
		if avail > 0 {
			capState = StateOperational
		} else {
			capState = StateEnabled
		}
	}
	snap.Components = append(snap.Components, ComponentHealth{
		Name: "capability_registry", State: capState, Required: false,
		Detail: fmt.Sprintf("enabled=%v mode=%s", cfg.Capability.Enabled, cfg.Capability.DiscoveryMode),
	})

	// 10. Benchmark & Measurement Readiness
	br := EvaluateBenchmarkReadiness(cfg, st, now)
	snap.BenchmarkReadiness = br
	benchState := StateDisabled
	if cfg.Benchmark.Enabled {
		if br.EvidenceState == StateReady {
			benchState = StateOperational
		} else {
			benchState = StateInsufficientEvidence
		}
	}
	snap.Components = append(snap.Components, ComponentHealth{
		Name: "benchmark_measurement", State: benchState, Required: false,
		Detail: br.Note,
	})

	// 11. Isolated Lab
	labState := StateDisabled
	if cfg.Lab.Enabled {
		labState = StateEnabled
	}
	snap.Components = append(snap.Components, ComponentHealth{
		Name: "isolated_lab", State: labState, Required: false,
		Detail: fmt.Sprintf("mode=%s backend=%s", cfg.Lab.Mode, cfg.Lab.Backend),
	})

	if sr, err := st.LatestSetupRun(); err == nil {
		snap.LatestSetup = &sr
	}
	snap.MonitoringReady = xuiState == StateOperational || snap.FleetCounts["online"] > 0 || bpfOK
	snap.ApprovalReady = snap.MonitoringReady && (cfState == StateOperational || cfState == StateConfigured)
	snap.OverallState = StateReady
	for _, ch := range snap.Components {
		if ch.State == StateDegraded || ch.State == StateFailed {
			snap.OverallState = StateDegraded
			break
		}
	}
	return snap
}
