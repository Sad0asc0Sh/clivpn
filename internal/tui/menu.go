package tui

import (
	"bufio"
	"fmt"
	"io"
	"strings"
)

// MenuHandlers wires menu entries to actions.
type MenuHandlers struct {
	Status       func() StatusInfo
	Matrix       func() string
	Speed        func() string
	Probes       func() string
	Alerts       func() string
	Sync         func() string
	Nodes        func() string
	JoinCmd      func() string
	SubProxy     func() string
	Rankings     func() string
	AI           func() string
	Remediate    func(action string) string // plan|apply <#>|rollback <id>|history
	ConfigAlerts func() string
	Doctor       func() string
	Service      func(action string) string // start|stop|restart|status|logs
	Update       func() string
	Uninstall    func(purge bool, confirm string) string
}

// RunMenu runs the flagship categorized interactive dashboard. After each
// report it pauses so output never scrolls away instantly over SSH.
func RunMenu(in io.Reader, out io.Writer, h MenuHandlers) {
	r := bufio.NewReader(in)
	pause := func() {
		fmt.Fprint(out, "\n"+Bold+"Press Enter to return to menu..."+Reset)
		_, _ = r.ReadString('\n')
	}
	show := func(s string) {
		fmt.Fprintln(out, s)
		pause()
	}
	for {
		if h.Status != nil {
			fmt.Fprint(out, MenuScreen(h.Status()))
		} else {
			fmt.Fprint(out, Bold+menuBody+Reset)
		}
		fmt.Fprint(out, "Choose an option: ")
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		switch strings.TrimSpace(line) {
		case "1":
			show(h.Matrix())
		case "2":
			show(h.Speed())
		case "3":
			show(h.Probes())
		case "4":
			show(h.Alerts())
		case "5":
			show(h.Sync())
		case "6":
			show(h.Nodes())
		case "7":
			show(h.JoinCmd())
		case "8":
			show(h.SubProxy())
		case "9":
			show(h.Rankings())
		case "10":
			show(h.AI())
		case "11":
			fmt.Fprint(out, "Remediate action (plan / apply <#> / rollback <id> / history): ")
			a, _ := r.ReadString('\n')
			show(h.Remediate(strings.TrimSpace(a)))
		case "12":
			show(h.ConfigAlerts())
		case "13":
			show(h.Doctor())
		case "14":
			fmt.Fprint(out, "Action (start/stop/restart/status/logs): ")
			a, _ := r.ReadString('\n')
			show(h.Service(strings.TrimSpace(a)))
		case "15":
			show(h.Update())
		case "16":
			fmt.Fprint(out, "Also delete config & database (/etc/clivpn, /var/lib/clivpn)? [y/N]: ")
			p, _ := r.ReadString('\n')
			purge := strings.ToLower(strings.TrimSpace(p)) == "y"
			fmt.Fprint(out, "Type 'yes' to confirm uninstall: ")
			c, _ := r.ReadString('\n')
			fmt.Fprintln(out, h.Uninstall(purge, strings.TrimSpace(c)))
			if strings.TrimSpace(c) == "yes" {
				return
			}
			pause()
		case "0":
			return
		default:
			fmt.Fprintln(out, "Invalid option.")
		}
	}
}
