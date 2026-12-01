package tui

import (
	"fmt"
	"strings"
	"time"

	"xui-insight/internal/doctor"
	"xui-insight/internal/remediate"
	"xui-insight/internal/storage"
)

// RenderDoctor renders pre-flight checks as clean ANSI pass/warn/fail lines.
func RenderDoctor(checks []doctor.Check) string {
	var b strings.Builder
	b.WriteString(Bold + "xui-insight doctor — pre-flight check" + Reset + "\n")
	pass, warn, fail := 0, 0, 0
	for _, c := range checks {
		var col, tag string
		switch c.Status {
		case doctor.Pass:
			col, tag = Green, "[PASS]"
			pass++
		case doctor.Warn:
			col, tag = Yellow, "[WARN]"
			warn++
		default:
			col, tag = Red, "[FAIL]"
			fail++
		}
		fmt.Fprintf(&b, " %s%s%s %-22s %s\n", col, tag, Reset, c.Name, c.Detail)
	}
	fmt.Fprintf(&b, "%sSummary: %d pass, %d warn, %d fail%s\n", Bold, pass, warn, fail, Reset)
	return b.String()
}

// RemediationPlans renders the dry-run plan list.
func RemediationPlans(plans []remediate.Plan) string {
	if len(plans) == 0 {
		return "No remediation needed — no probed (score>=40) or persistently disrupted Direct inbounds.\n"
	}
	t := table{headers: []string{"#", "Node/Inbound", "Action", "Change", "Reason"}}
	for _, p := range plans {
		t.rows = append(t.rows, []string{
			fmt.Sprint(p.Index),
			fmt.Sprintf("%s/%d", p.NodeID, p.InboundID),
			p.Action,
			changeSummary(p.After),
			p.Reason,
		})
		t.colors = append(t.colors, []string{"", "", Yellow, "", ""})
	}
	return Bold + "Anti-DPI Remediation Plan (dry-run — nothing applied)" + Reset + "\n" + t.String() +
		"Apply with: xui-insight remediate apply <#>   (add --yes to skip confirmation)\n"
}

func changeSummary(after map[string]any) string {
	var parts []string
	for k, v := range after {
		parts = append(parts, fmt.Sprintf("%s=%v", k, v))
	}
	return strings.Join(parts, ", ")
}

// RemediationHistory renders the remediation log.
func RemediationHistory(entries []storage.RemediationEntry, now time.Time) string {
	if len(entries) == 0 {
		return "No remediation actions logged yet.\n"
	}
	t := table{headers: []string{"ID", "Time", "Node/Inbound", "Action", "Status", "By"}}
	for _, e := range entries {
		col := Yellow
		switch e.Status {
		case "applied":
			col = Green
		case "failed":
			col = Red
		case "rolled_back":
			col = Cyan
		}
		t.rows = append(t.rows, []string{
			fmt.Sprint(e.ID),
			fmt.Sprintf("%dm ago", int(now.Sub(e.CreatedAt).Minutes())),
			fmt.Sprintf("%s/%d", e.NodeID, e.InboundID),
			e.Action, e.Status, e.AppliedBy,
		})
		t.colors = append(t.colors, []string{"", "", "", "", col, ""})
	}
	return Bold + "Remediation History (remediation_log)" + Reset + "\n" + t.String() +
		"Rollback with: xui-insight remediate rollback <id>\n"
}