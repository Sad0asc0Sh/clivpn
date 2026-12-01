package tui

import (
	"bufio"
	"fmt"
	"io"
	"strings"
)

// MenuHandlers wires menu entries to actions.
type MenuHandlers struct {
	Matrix       func() string
	Probes       func() string
	Speed        func() string
	Nodes        func() string
	Sync         func() string
	JoinCmd      func() string
	Service      func(action string) string // start|stop|restart|status|logs
	Uninstall    func(confirm string) string
	Alerts       func() string
	SubProxy     func() string
	ConfigAlerts func() string
	Rankings     func() string
	AI           func() string
	Remediate    func(action string) string // plan|apply|rollback|history
	Doctor       func() string
}

// RunMenu runs the x-ui-style numbered interactive menu.
func RunMenu(in io.Reader, out io.Writer, h MenuHandlers) {
	r := bufio.NewReader(in)
	for {
		fmt.Fprint(out, Bold+`
 xui-insight — passive telemetry for 3x-ui
===========================================
 1. Live Health Matrix
 2. Active Probing Alerts
 3. Direct Speed/RTT Ranking
 4. Connected Nodes Status
 5. Pair/Sync with 3x-ui
 6. Generate Node Install Command
 7. Service Start/Stop/Restart/Logs
 8. Uninstall
 9. Alerts History
10. Smart Sub Proxy Status & Dry-Run Test
11. Configure Telegram/Bale Alerts
12. Live ISP Direct Rankings
13. AI Route & Anti-DPI Analysis
14. Anti-DPI Remediation (Plan / Apply / Rollback)
15. System Doctor (Pre-Flight Check)
 0. Exit
===========================================
`+Reset+"Choose an option: ")
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		switch strings.TrimSpace(line) {
		case "1":
			fmt.Fprintln(out, h.Matrix())
		case "2":
			fmt.Fprintln(out, h.Probes())
		case "3":
			fmt.Fprintln(out, h.Speed())
		case "4":
			fmt.Fprintln(out, h.Nodes())
		case "5":
			fmt.Fprintln(out, h.Sync())
		case "6":
			fmt.Fprintln(out, h.JoinCmd())
		case "7":
			fmt.Fprint(out, "Action (start/stop/restart/status/logs): ")
			a, _ := r.ReadString('\n')
			fmt.Fprintln(out, h.Service(strings.TrimSpace(a)))
		case "8":
			fmt.Fprint(out, "Type 'yes' to confirm uninstall: ")
			c, _ := r.ReadString('\n')
			fmt.Fprintln(out, h.Uninstall(strings.TrimSpace(c)))
			if strings.TrimSpace(c) == "yes" {
				return
			}
		case "9":
			fmt.Fprintln(out, h.Alerts())
		case "10":
			fmt.Fprintln(out, h.SubProxy())
		case "11":
			fmt.Fprintln(out, h.ConfigAlerts())
		case "12":
			fmt.Fprintln(out, h.Rankings())
		case "13":
			fmt.Fprintln(out, h.AI())
		case "14":
			fmt.Fprint(out, "Remediate action (plan / apply <#> / rollback <id> / history): ")
			a, _ := r.ReadString('\n')
			fmt.Fprintln(out, h.Remediate(strings.TrimSpace(a)))
		case "15":
			fmt.Fprintln(out, h.Doctor())
		case "0":
			return
		default:
			fmt.Fprintln(out, "Invalid option.")
		}
	}
}