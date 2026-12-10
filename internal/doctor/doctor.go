// Package doctor runs instant pre-flight diagnostics for clivpn.
package doctor

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"clivpn/internal/automation"
	"clivpn/internal/collector"
	"clivpn/internal/config"
	"clivpn/internal/geoip"
	"clivpn/internal/mcp"
	"clivpn/internal/notify"
	"clivpn/internal/orchestration"
	"clivpn/internal/storage"
	"clivpn/internal/tuner"
	"clivpn/internal/xui"
)

// Status is a check outcome.
type Status string

const (
	Pass Status = "pass"
	Warn Status = "warn"
	Fail Status = "fail"
)

// Check is one diagnostic line.
type Check struct {
	Name   string
	Status Status
	Detail string
}

// Run executes all pre-flight checks and returns them in display order.
func Run(ctx context.Context, cfg *config.Config) []Check {
	return RunWithStore(ctx, cfg, nil, "")
}

// RunWithStore executes all pre-flight checks reusing an already-open store when
// available so SQLite is not double-opened on live panel queries.
func RunWithStore(ctx context.Context, cfg *config.Config, store *storage.Store, cfgPath string) []Check {
	var checks []Check
	if cfg == nil {
		return checks
	}
	add := func(name string, st Status, detail string) {
		checks = append(checks, Check{Name: name, Status: st, Detail: detail})
	}

	// 1. OS / kernel / CAP_NET_RAW.
	if runtime.GOOS != "linux" {
		add("OS & Kernel", Warn, fmt.Sprintf("runtime is Linux-only; current OS=%s (collector inactive here)", runtime.GOOS))
		add("CAP_NET_RAW", Warn, "capability check requires Linux")
	} else {
		kernel := "unknown"
		if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
			kernel = strings.TrimSpace(string(b))
		}
		add("OS & Kernel", Pass, "Linux "+kernel)
		cst, cdetail := capCheck()
		add("CAP_NET_RAW", cst, cdetail)
	}

	// Open the store for panel-side checks only if caller did not pass one.
	if store == nil && cfg.Mode == "panel" {
		if s, err := storage.Open(cfg.Storage.DBPath); err == nil {
			store = s
			defer store.Close()
		}
	}

	// 2. BPF filter self-test for assigned ports.
	var ports []uint16
	if store != nil {
		if inbs, err := store.Inbounds(); err == nil {
			for _, i := range inbs {
				ports = append(ports, i.Port)
			}
		}
	}
	if err := collector.SelfTest(ports); err != nil {
		add("BPF Filter Self-Test", Fail, err.Error())
	} else {
		add("BPF Filter Self-Test", Pass, fmt.Sprintf("filter valid for %d assigned ports", len(ports)))
	}

	// 3. GeoIP MMDB presence & validity (verify both ASN and City databases separately).
	r, err := geoip.NewResolver(cfg.GeoIP.ASNPath, cfg.GeoIP.CityPath)
	if err == nil && r != nil {
		defer r.Close()
	}
	switch {
	case err == nil && r != nil && r.HasASN() && r.HasCity():
		add("GeoIP MMDB", Pass, "ASN + City databases readable")
	case err == nil && r != nil && r.HasASN():
		add("GeoIP MMDB", Warn, "ASN database readable, but City MMDB missing — province breakdown limited (run geoip-update)")
	case err == nil && r != nil && r.HasCity():
		add("GeoIP MMDB", Warn, "City database readable, but ASN MMDB missing — ISP attribution limited (run geoip-update)")
	default:
		add("GeoIP MMDB", Warn, "missing/invalid ASN & City MMDB — collector runs in fallback mode (run geoip-update)")
	}

	// 3b. Kernel Tuning (BBR/Upload) — checked on both Master and Remote Nodes.
	krep := tuner.Check()
	switch {
	case !krep.Supported:
		add("Kernel Tuning (BBR/Upload)", Warn, "Linux-only sysctl check skipped")
	case krep.AllOK():
		add("Kernel Tuning (BBR/Upload)", Pass, "BBR + fq + high-BDP Upload/Download buffers active")
	default:
		add("Kernel Tuning (BBR/Upload)", Warn, fmt.Sprintf("%d suboptimal param(s) — run: clivpn tune apply", krep.SuboptimalCount()))
	}

	if cfg.Mode != "panel" {
		add("3x-ui REST API", Warn, "node mode — panel checks skipped")
		return checks
	}

	// 4. 3x-ui REST API connectivity & discovered inbounds/nodes.
	c, err := xui.NewClient(cfg.Panel.XUIURL, cfg.Panel.APIToken, cfg.Panel.Username, cfg.Panel.Password)
	if err != nil {
		add("3x-ui REST API", Fail, err.Error())
	} else if cerr := c.CheckConnectivity(ctx); cerr != nil {
		add("3x-ui REST API", Fail, "connectivity: "+cerr.Error())
	} else if err := c.Login(); err != nil {
		add("3x-ui REST API", Fail, "login/connect: "+err.Error())
	} else {
		inbs, ierr := c.ListInbounds()
		nodes, _ := c.ListNodes()
		if ierr != nil {
			add("3x-ui REST API", Fail, ierr.Error())
		} else {
			direct := 0
			for _, i := range inbs {
				if i.Direct {
					direct++
				}
			}
			add("3x-ui REST API", Pass, fmt.Sprintf("%d inbounds (%d Direct), %d nodes", len(inbs), direct, len(nodes)))
		}
	}

	// 5. MCP endpoint status + tool count.
	mc := mcp.NewClient(cfg.Panel.XUIURL, cfg.Panel.APIToken, nil)
	if _, err := mc.Initialize(ctx); err != nil {
		switch err {
		case mcp.ErrDisabled:
			add("3x-ui MCP", Warn, "disabled (enable in 3x-ui Settings -> Security)")
		case mcp.ErrUnauthorized:
			add("3x-ui MCP", Fail, "unauthorized — token lacks admin scope")
		default:
			add("3x-ui MCP", Fail, err.Error())
		}
	} else {
		tools, terr := mc.ListTools(ctx)
		if terr != nil {
			add("3x-ui MCP", Warn, "enabled, tools/list failed: "+terr.Error())
		} else {
			add("3x-ui MCP", Pass, fmt.Sprintf("enabled, %d tools", len(tools)))
		}
	}

	// 6. SQLite WAL health & size.
	if store == nil {
		add("SQLite DB", Fail, "cannot open "+cfg.Storage.DBPath)
	} else {
		health, herr := store.DBHealth()
		size := int64(0)
		if fi, err := os.Stat(cfg.Storage.DBPath); err == nil {
			size = fi.Size()
		}
		if herr != nil || health != "ok" {
			add("SQLite DB", Fail, fmt.Sprintf("integrity_check=%s err=%v", health, herr))
		} else {
			add("SQLite DB", Pass, fmt.Sprintf("integrity ok, %.1f MB", float64(size)/(1<<20)))
		}
	}

	// 7. Smart Sub Proxy status & upstream reachability.
	if !cfg.SubProxy.Enabled {
		add("Smart Sub Proxy", Warn, "disabled")
	} else {
		up := strings.TrimRight(cfg.SubProxy.UpstreamBaseURL, "/")
		if up == "" {
			add("Smart Sub Proxy", Warn, "enabled but no upstream_sub_base_url configured")
		} else {
			hc := &http.Client{Timeout: 5 * time.Second}
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, up, nil)
			if resp, err := hc.Do(req); err != nil {
				add("Smart Sub Proxy", Warn, "upstream unreachable: "+err.Error())
			} else {
				resp.Body.Close()
				add("Smart Sub Proxy", Pass, fmt.Sprintf("configured %s, upstream HTTP %d", cfg.SubProxy.ListenAddr, resp.StatusCode))
			}
		}
	}

	// 8. Telegram / Bale alert configuration.
	n := notify.New(cfg.Alerts)
	if n.Configured() {
		add("Alert Channels", Pass, fmt.Sprintf("telegram=%v bale=%v lang=%s",
			cfg.Alerts.Telegram.BotToken != "", cfg.Alerts.Bale.BotToken != "", cfg.Alerts.Language))
	} else {
		add("Alert Channels", Warn, "no Telegram/Bale channel configured (run: clivpn init)")
	}

	// 9. Interactive Telegram bot configuration and effective whitelist size.
	if !cfg.TelegramBotEnabled() {
		add("Telegram Bot", Warn, "disabled")
	} else {
		admins := len(cfg.TelegramAdminIDs())
		status := Pass
		if admins == 0 {
			status = Warn
		}
		add("Telegram Bot", status, fmt.Sprintf("configured, %d admin(s)", admins))
	}

	// 10. Remote node heartbeat summary.
	if store != nil {
		nodes, _ := store.Nodes()
		online := 0
		now := time.Now().UTC()
		localNodeID := ""
		if cfg != nil {
			localNodeID = cfg.Panel.NodeID
		}
		for _, nd := range nodes {
			hb := storage.ResolveNodeHeartbeat(nd, localNodeID, now, storage.NodeStaleThreshold)
			if !hb.Stale && (hb.Role == storage.NodeRoleLocalPanel || hb.Role == storage.NodeRoleRemoteAgent) {
				online++
			}
		}
		st := Pass
		if len(nodes) == 0 || online < len(nodes) {
			st = Warn
		}
		add("Node Heartbeats", st, fmt.Sprintf("%d online / %d registered", online, len(nodes)))
	}

	checks = append(checks, controlPlaneChecksWithPath(ctx, cfg, store, cfgPath)...)
	return checks
}

// ControlPlaneChecks evaluates Milestone 5 & 6 invariants, autopilot state, DNS recovery,
// zero-touch n8n integration, and advisory AI budget without mutating any state.
func ControlPlaneChecks(ctx context.Context, cfg *config.Config, store *storage.Store) []Check {
	return controlPlaneChecksWithPath(ctx, cfg, store, "")
}

func controlPlaneChecksWithPath(ctx context.Context, cfg *config.Config, store *storage.Store, cfgPath string) []Check {
	var out []Check
	if cfg == nil {
		return out
	}

	// Safety invariants (static fail-closed guardrails).
	var violations []string
	if cfg.Optimizer.Mode != "shadow" || cfg.Optimizer.AutoApply {
		violations = append(violations, fmt.Sprintf("optimizer=%s/auto_apply=%v", cfg.Optimizer.Mode, cfg.Optimizer.AutoApply))
	}
	if cfg.Remediation.AutoApply {
		violations = append(violations, "remediation.auto_apply=true")
	}
	if cfg.Lab.Mode != "isolated" || cfg.Lab.AllowProductionAccess {
		violations = append(violations, fmt.Sprintf("lab=%s/prod=%v", cfg.Lab.Mode, cfg.Lab.AllowProductionAccess))
	}
	if !cfg.N8N.RequireSignedCallbacks {
		violations = append(violations, "n8n.require_signed_callbacks=false")
	}
	if len(violations) > 0 {
		out = append(out, Check{Name: "Safety Invariants", Status: Fail, Detail: "violation: " + strings.Join(violations, ", ")})
	} else {
		out = append(out, Check{Name: "Safety Invariants", Status: Pass, Detail: "shadow/auto_apply=false/isolated-lab/signed-callbacks verified"})
	}

	var rt *automation.Runtime
	var rep automation.ReadinessReport
	hasRep := false
	if store != nil {
		if built, err := automation.NewRuntime(cfg, store); err == nil {
			rt = built
			if cfgPath != "" {
				rt.SetConfigPath(cfgPath)
			}
			rep = rt.Readiness(ctx)
			hasRep = true
			defer rt.Close()
		}
	}

	// Autopilot control plane + emergency stop + manual protections (via shared Readiness policy).
	if !cfg.Automation.Enabled {
		out = append(out, Check{Name: "Autopilot", Status: Warn, Detail: fmt.Sprintf("disabled (mode=%s, objective=%s)", cfg.Automation.Mode, cfg.Objective())})
	} else if rt != nil && rt.Orchestrator != nil {
		ms := rt.Orchestrator.ModeState()
		if hasRep {
			ms = rep.Mode
		}
		diag := rt.Orchestrator.LastCycleDiagnostic()
		st, err := rt.Orchestrator.Status()
		switch {
		case err != nil:
			out = append(out, Check{Name: "Autopilot", Status: Warn, Detail: "status unreadable: " + err.Error()})
		case st.EmergencyStop:
			out = append(out, Check{Name: "Autopilot", Status: Warn, Detail: fmt.Sprintf("EMERGENCY STOP engaged by %s (%d protected, %d frozen)", st.EmergencyStopBy, st.ProtectedInbounds, len(st.FrozenServices))})
		case st.GlobalPaused:
			out = append(out, Check{Name: "Autopilot", Status: Warn, Detail: fmt.Sprintf("paused (mode=%s, pending=%d, protected=%d)", ms.EffectiveMode, st.PendingPlans, st.ProtectedInbounds)})
		case ms.AuthorizationRevoked || ms.Mismatch:
			out = append(out, Check{Name: "Autopilot", Status: Warn, Detail: fmt.Sprintf("mode=%s (%s)", ms.EffectiveMode, ms.ReasonEN)})
		case diag != nil && diag.Failed > 0:
			out = append(out, Check{Name: "Autopilot", Status: Warn, Detail: fmt.Sprintf("mode=%s (%s)", ms.EffectiveMode, diag.SummaryEN)})
		case hasRep && !rep.ApprovalReady && len(rep.MandatoryMissing) > 0:
			out = append(out, Check{Name: "Autopilot", Status: Warn, Detail: fmt.Sprintf("mode=%s blocked (%s)", ms.EffectiveMode, strings.Join(rep.MandatoryMissing, ", "))})
		default:
			out = append(out, Check{Name: "Autopilot", Status: Pass, Detail: fmt.Sprintf("mode=%s objective=%s pending=%d frozen=%d protected=%d", ms.EffectiveMode, cfg.Objective(), st.PendingPlans, len(st.FrozenServices), st.ProtectedInbounds)})
		}
	} else {
		out = append(out, Check{Name: "Autopilot", Status: Warn, Detail: fmt.Sprintf("enabled (mode=%s) but state store unavailable", cfg.Automation.Mode)})
	}

	// Managed DNS recovery readiness.
	if !cfg.DNSManager.Enabled {
		out = append(out, Check{Name: "Managed DNS", Status: Warn, Detail: "disabled"})
	} else {
		eps := 0
		discoveredCount := 0
		discState := "not_yet_executed"
		if store != nil {
			if list, err := store.ListServiceEndpoints(); err == nil {
				eps = len(list)
			}
			if rt != nil {
				if ds, derr := rt.DNSStatus(ctx, time.Now().UTC()); derr == nil {
					discoveredCount = ds.DiscoveredRecords
					if ds.DiscoveryState != "" {
						discState = ds.DiscoveryState
					}
				}
			}
		}
		dnsPaused := false
		if st, serr := func() (automation.SafetyState, error) {
			if rt != nil && rt.Orchestrator != nil {
				return rt.Orchestrator.Status()
			}
			return automation.SafetyState{}, nil
		}(); serr == nil && st.DNSPaused && !st.EmergencyStop {
			dnsPaused = true
		}
		provider := strings.TrimSpace(cfg.DNSManager.Provider)
		detail := fmt.Sprintf("provider=%s endpoints=%d discovered=%d discovery_state=%s zones=%v", provider, eps, discoveredCount, discState, cfg.DNSManager.AllowedZones)
		switch {
		case provider == "":
			out = append(out, Check{Name: "Managed DNS", Status: Warn, Detail: "provider unconfigured; " + detail})
		case len(cfg.DNSManager.AllowedZones) == 0:
			out = append(out, Check{Name: "Managed DNS", Status: Warn, Detail: "no authorized zones; " + detail})
		case dnsPaused:
			out = append(out, Check{Name: "Managed DNS", Status: Warn, Detail: "paused by operator; " + detail})
		case rt != nil && rt.DNS == nil:
			out = append(out, Check{Name: "Managed DNS", Status: Warn, Detail: "provider credentials missing/invalid; " + detail})
		case eps == 0 && !strings.EqualFold(provider, "mock"):
			out = append(out, Check{Name: "Managed DNS", Status: Warn, Detail: detail + " (no registered endpoints yet; run: clivpn dns discover / register-endpoint)"})
		default:
			out = append(out, Check{Name: "Managed DNS", Status: Pass, Detail: detail})
		}
	}

	// Zero-touch n8n integration (strictly read-only review).
	if !cfg.N8N.Enabled {
		out = append(out, Check{Name: "Zero-Touch n8n", Status: Warn, Detail: "disabled (local deterministic automation unaffected)"})
	} else {
		reports, tplErr := orchestration.ValidateWorkflowTemplates(cfg.N8N.TemplateDir)
		if tplErr != nil {
			out = append(out, Check{Name: "Zero-Touch n8n", Status: Fail, Detail: "bundled workflow validation failed: " + tplErr.Error()})
		} else {
			mgr, _ := orchestration.NewWorkflowManager(cfg.N8N, nil)
			rep := orchestration.RunSetup(ctx, cfg.N8N, store, mgr, orchestration.SetupOptions{})
			detail := fmt.Sprintf("mode=%s base=%s version=%s templates=%d", rep.Mode, rep.BaseURL, rep.Version, len(reports))
			if rep.Mode == "none" {
				out = append(out, Check{Name: "Zero-Touch n8n", Status: Warn, Detail: "enabled with management=none; run 'clivpn n8n setup' for guided integration"})
			} else if rep.OK {
				out = append(out, Check{Name: "Zero-Touch n8n", Status: Pass, Detail: detail})
			} else {
				out = append(out, Check{Name: "Zero-Touch n8n", Status: Warn, Detail: detail + " (action needed: run 'clivpn n8n setup')"})
			}
		}
	}

	// AI supervisor (advisory-only + bounded budget + deterministic offline fallback).
	if !cfg.AI.Enabled || strings.TrimSpace(cfg.AI.APIBaseURL) == "" {
		out = append(out, Check{Name: "AI Supervisor", Status: Warn, Detail: "disabled — deterministic offline fallback active (advisory-only)"})
	} else if rt != nil && rt.Advisor != nil {
		bs := rt.Advisor.BudgetStatus()
		st := Pass
		if bs.MaxRequestsPerDay > 0 && bs.UsedToday >= bs.MaxRequestsPerDay {
			st = Warn
		}
		out = append(out, Check{Name: "AI Supervisor", Status: st, Detail: fmt.Sprintf("model=%s budget=%d/%d per day (advisory-only)", cfg.AI.Model, bs.UsedToday, bs.MaxRequestsPerDay)})
	} else {
		out = append(out, Check{Name: "AI Supervisor", Status: Pass, Detail: fmt.Sprintf("model=%s max_per_day=%d (advisory-only)", cfg.AI.Model, cfg.AI.MaxRequestsPerDay)})
	}

	// Field measurement agents across Iranian target ISPs.
	agentCount := 0
	if store != nil {
		if agents, err := store.ListBenchmarkAgents(); err == nil {
			for _, ag := range agents {
				if ag.EnrollmentStatus == "enrolled" {
					agentCount++
				}
			}
		}
	}
	if agentCount == 0 {
		out = append(out, Check{Name: "Field Agents", Status: Warn, Detail: "0 enrolled agents across TCI/Irancell/MCI/Shatel (external clivpn-bench-agent deployment required)"})
	} else {
		out = append(out, Check{Name: "Field Agents", Status: Pass, Detail: fmt.Sprintf("%d enrolled field agent(s)", agentCount)})
	}

	// Capability & core artifact inventory.
	invCount := 0
	if store != nil {
		if invs, err := store.ListCoreInventory(); err == nil {
			invCount = len(invs)
		}
	}
	if !cfg.Capability.Enabled || invCount == 0 {
		out = append(out, Check{Name: "Capability & Cores", Status: Warn, Detail: fmt.Sprintf("enabled=%v inventory=%d (read_only discovery; run: clivpn capability discover)", cfg.Capability.Enabled, invCount)})
	} else {
		out = append(out, Check{Name: "Capability & Cores", Status: Pass, Detail: fmt.Sprintf("read_only enabled, %d core inventory record(s)", invCount)})
	}

	// Isolated laboratory status.
	profCount, runCount := 0, 0
	if store != nil {
		if profs, err := store.ListLabProfiles(); err == nil {
			profCount = len(profs)
		}
		if runs, err := store.ListLabRuns("", 50); err == nil {
			runCount = len(runs)
		}
	}
	if !cfg.Lab.Enabled {
		out = append(out, Check{Name: "Isolated Lab", Status: Warn, Detail: fmt.Sprintf("disabled (isolated mode, profiles=%d runs=%d)", profCount, runCount)})
	} else {
		out = append(out, Check{Name: "Isolated Lab", Status: Pass, Detail: fmt.Sprintf("isolated mode enabled, %d profile(s), %d run(s)", profCount, runCount)})
	}

	// Config / database mode consistency warnings.
	if hasRep && (rep.Mode.Mismatch || rep.Mode.AuthorizationRevoked) {
		out = append(out, Check{Name: "Config Sync", Status: Warn, Detail: rep.Mode.ReasonEN})
	} else if hasRep {
		out = append(out, Check{Name: "Config Sync", Status: Pass, Detail: fmt.Sprintf("YAML and SQLite automation mode aligned (%s)", rep.Mode.EffectiveMode)})
	}

	return out
}

// capCheck inspects /proc/self/status CapEff for CAP_NET_RAW (bit 13).
func capCheck() (Status, string) {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return Warn, "cannot read /proc/self/status"
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "CapEff:") {
			hex := strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
			v, err := strconv.ParseUint(hex, 16, 64)
			if err != nil {
				return Warn, "cannot parse CapEff"
			}
			if v&(1<<13) != 0 {
				return Pass, "effective capability set includes CAP_NET_RAW"
			}
			return Fail, "CAP_NET_RAW missing — AF_PACKET collector will fail (run as root or set ambient cap)"
		}
	}
	return Warn, "CapEff not found"
}

// DemoChecks is the fixture for `clivpn doctor --demo`.
func DemoChecks() []Check {
	return []Check{
		{"OS & Kernel", Pass, "Linux 6.8.0-31-generic"},
		{"CAP_NET_RAW", Pass, "effective capability set includes CAP_NET_RAW"},
		{"BPF Filter Self-Test", Pass, "filter valid for 3 assigned ports"},
		{"GeoIP MMDB", Pass, "ASN + City databases readable"},
		{"Kernel Tuning (BBR/Upload)", Pass, "BBR + fq + high-BDP Upload/Download buffers active"},
		{"3x-ui REST API", Pass, "3 inbounds (2 Direct), 2 nodes"},
		{"3x-ui MCP", Pass, "enabled, 5 tools"},
		{"SQLite DB", Pass, "integrity ok, 4.2 MB"},
		{"Smart Sub Proxy", Pass, "configured :8080, upstream HTTP 200"},
		{"Alert Channels", Pass, "telegram=true bale=false lang=fa"},
		{"Telegram Bot", Pass, "configured, 1 admin(s)"},
		{"Node Heartbeats", Warn, "1 online / 2 registered"},
		{"Safety Invariants", Pass, "shadow/auto_apply=false/isolated-lab/signed-callbacks verified"},
		{"Autopilot", Pass, "mode=approval objective=balanced pending=0 frozen=0 protected=0"},
		{"Managed DNS", Pass, "provider=cloudflare endpoints=2 zones=[example.com]"},
		{"Zero-Touch n8n", Pass, "mode=docker version=3.4.4 templates=4"},
		{"AI Supervisor", Warn, "disabled — deterministic offline fallback active (advisory-only)"},
		{"Field Agents", Warn, "0 enrolled agents across TCI/Irancell/MCI/Shatel (external clivpn-bench-agent deployment required)"},
		{"Capability & Cores", Pass, "read_only enabled, 2 core inventory record(s)"},
		{"Isolated Lab", Warn, "disabled (isolated mode, profiles=0 runs=0)"},
		{"Config Sync", Pass, "YAML and SQLite automation mode aligned (approval)"},
	}
}
