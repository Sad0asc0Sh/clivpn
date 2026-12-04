package tui

import (
	"fmt"
	"strings"
)

// StatusInfo feeds the live status header card.
type StatusInfo struct {
	Version         string
	UpdateAvailable string // newer cached release tag, empty when up to date
	Mode            string // PANEL | NODE
	ServiceActive   bool
	APIOK           bool
	MCP             string // ENABLED | DISABLED | UNAUTHORIZED | ERR
	NodesOnline     int
	NodesTotal      int
	SubProxyOn      bool
}

func onOff(b bool) string {
	if b {
		return Green + "ON" + Reset
	}
	return Red + "OFF" + Reset
}

// RenderHeader draws the live status header card with Unicode box borders.
// Padding is ANSI-aware so colored labels never misalign the borders.
func RenderHeader(info StatusInfo) string {
	if info.Version == "" {
		info.Version = "v1.4.0"
	}
	if info.Mode == "" {
		info.Mode = "PANEL"
	}
	if info.MCP == "" {
		info.MCP = "DISABLED"
	}

	brand := Bold + Cyan + "clivpn " + info.Version + Reset
	if info.UpdateAvailable != "" {
		brand += "  " + Yellow + "[Update Available: " + info.UpdateAvailable + "]" + Reset
	}

	svc := Red + "○ STOPPED" + Reset
	if info.ServiceActive {
		svc = Green + "● ACTIVE" + Reset
	}
	api := Red + "ERR" + Reset
	if info.APIOK {
		api = Green + "OK" + Reset
	}
	mcpCol := Yellow
	if info.MCP == "ENABLED" {
		mcpCol = Green
	} else if info.MCP == "ERR" || info.MCP == "UNAUTHORIZED" {
		mcpCol = Red
	}
	line2 := fmt.Sprintf("Mode: %s%s%s  │  Service: %s  │  3x-ui: %s", Bold, info.Mode, Reset, svc, api)
	line3 := fmt.Sprintf("MCP: %s%s%s  │  Nodes: %s%d/%d online%s  │  Smart Sub Proxy: %s",
		mcpCol, info.MCP, Reset, Bold, info.NodesOnline, info.NodesTotal, Reset, onOff(info.SubProxyOn))

	lines := []string{brand, line2, line3}
	inner := 60
	for _, l := range lines {
		if w := displayWidth(l); w > inner {
			inner = w
		}
	}
	inner += 2 // breathing room

	var b strings.Builder
	b.WriteString(Cyan + "╭" + strings.Repeat("─", inner) + "╮" + Reset + "\n")
	for _, l := range lines {
		b.WriteString(Cyan + "│" + Reset + " " + padRight(l, inner-1) + Cyan + "│" + Reset + "\n")
	}
	b.WriteString(Cyan + "╰" + strings.Repeat("─", inner) + "╯" + Reset + "\n")
	return b.String()
}

// menuBody is the categorized, scannable numbered menu.
const menuBody = `
 [ Telemetry & Direct Speed ]
   1. Live Health Matrix (ISP × Inbound)
   2. Direct Speed / RTT Ranking
   3. Active Probing Watchlist
   4. Alerts History

 [ 3x-ui, Nodes & Smart Sub ]
   5. Pair / Sync with 3x-ui
   6. Connected Nodes Status
   7. Generate Remote Node Join Command
   8. Smart Sub Proxy Status & Dry-Run
   9. Live ISP Direct Rankings

 [ AI, Anti-DPI & Alerts ]
  10. AI Route & Anti-DPI Analysis
  11. Anti-DPI Remediation (Plan / Apply / Rollback)
  12. Configure Telegram / Bale Alerts & Bot

 [ System & Maintenance ]
  13. System Doctor (Pre-Flight Check)
  14. Service Control (Start / Stop / Restart / Logs)
  15. Check & Install Updates
  16. Uninstall
   0. Exit
`

// MenuScreen renders the full dashboard: status header + categorized menu.
func MenuScreen(info StatusInfo) string {
	return RenderHeader(info) + Bold + menuBody + Reset
}

// DemoStatus is the fixture for `clivpn menu --demo`.
func DemoStatus() StatusInfo {
	return StatusInfo{
		Version: "v1.1.0", UpdateAvailable: "v1.2.0", Mode: "PANEL",
		ServiceActive: true, APIOK: true, MCP: "ENABLED",
		NodesOnline: 1, NodesTotal: 2, SubProxyOn: true,
	}
}
