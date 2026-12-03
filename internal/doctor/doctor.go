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

	"clivpn/internal/collector"
	"clivpn/internal/config"
	"clivpn/internal/geoip"
	"clivpn/internal/mcp"
	"clivpn/internal/notify"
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
	var checks []Check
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

	// Open the store for panel-side checks.
	var store *storage.Store
	if cfg.Mode == "panel" {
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

	// 3. GeoIP MMDB presence & validity.
	r, err := geoip.NewResolver(cfg.GeoIP.ASNPath, cfg.GeoIP.CityPath)
	if err == nil {
		defer r.Close()
	}
	if err == nil && r.HasData() {
		add("GeoIP MMDB", Pass, "ASN + City databases readable")
	} else {
		add("GeoIP MMDB", Warn, "missing/invalid MMDB — collector runs in fallback mode (run geoip-update)")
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
				add("Smart Sub Proxy", Pass, fmt.Sprintf("listening %s, upstream HTTP %d", cfg.SubProxy.ListenAddr, resp.StatusCode))
			}
		}
	}

	// 8. Telegram / Bale alert configuration.
	n := notify.New(cfg.Alerts)
	if n.Configured() {
		add("Alert Channels", Pass, fmt.Sprintf("telegram=%v bale=%v lang=%s",
			cfg.Alerts.Telegram.BotToken != "", cfg.Alerts.Bale.BotToken != "", cfg.Alerts.Language))
	} else {
		add("Alert Channels", Warn, "no Telegram/Bale channel configured (menu option 12)")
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
		add("Telegram Bot", status, fmt.Sprintf("running, %d admin(s)", admins))
	}

	// 10. Remote node heartbeat summary.
	if store != nil {
		nodes, _ := store.Nodes()
		online := 0
		now := time.Now().Unix()
		for _, nd := range nodes {
			if nd.Online && now-nd.LastHeartbeat.Unix() < 180 {
				online++
			}
		}
		st := Pass
		if len(nodes) == 0 {
			st = Warn
		}
		add("Node Heartbeats", st, fmt.Sprintf("%d online / %d registered", online, len(nodes)))
	}
	return checks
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
		{"Smart Sub Proxy", Pass, "listening :8080, upstream HTTP 200"},
		{"Alert Channels", Pass, "telegram=true bale=false lang=fa"},
		{"Node Heartbeats", Warn, "1 online / 2 registered"},
	}
}
