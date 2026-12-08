package tui

import (
	"fmt"
	"strings"
	"time"

	"clivpn/internal/doctor"
	"clivpn/internal/remediate"
	"clivpn/internal/storage"
)

// RenderDoctor renders pre-flight checks as clean ANSI pass/warn/fail lines.
func RenderDoctor(checks []doctor.Check) string {
	var b strings.Builder
	b.WriteString(Bold + "clivpn doctor — pre-flight check" + Reset + "\n")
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
		"Apply with: clivpn remediate apply <#>   (add --yes to skip confirmation)\n"
}

func changeSummary(after map[string]any) string {
	var parts []string
	for k, v := range after {
		parts = append(parts, fmt.Sprintf("%s=%v", k, v))
	}
	return strings.Join(parts, ", ")
}

// RemediationHistory renders the legacy remediation log.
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
		"Rollback with: clivpn remediate rollback <id>\n"
}

// RemediationOperations renders the Milestone 1 operation ledger.
func RemediationOperations(ops []storage.Operation, now time.Time) string {
	if len(ops) == 0 {
		return "No remediation operations logged yet.\n"
	}
	t := table{headers: []string{"ID", "Age", "Node/Inbound", "Action", "State", "Stage", "Operation", "Actor"}}
	for _, op := range ops {
		col := Yellow
		switch op.State {
		case remediate.StateApplied:
			col = Green
		case remediate.StateRolledBack:
			col = Cyan
		case remediate.StateAborted:
			col = ""
		case remediate.StateConflictDetected, remediate.StateRollbackFailed,
			remediate.StateManualInterventionNeeded, remediate.StateVerificationFailed:
			col = Red
		case remediate.StateOutcomeUnknown, remediate.StateReconciling:
			col = Red
		}
		actor := op.Actor
		if actor == "" {
			actor = op.AppliedBy
		}
		t.rows = append(t.rows, []string{
			fmt.Sprint(op.ID),
			fmt.Sprintf("%dm", int(now.Sub(op.CreatedAt).Minutes())),
			fmt.Sprintf("%s/%d", op.NodeID, op.InboundID),
			op.Action, op.State, remediate.LifecycleStageOf(op), op.OperationID, actor,
		})
		t.colors = append(t.colors, []string{"", "", "", "", col, "", "", ""})
	}
	return Bold + "Remediation Operations" + Reset + "\n" + t.String() +
		"Inspect:   clivpn remediate inspect <operation-id|log-id>\n" +
		"Preflight: clivpn remediate preflight <#>\n" +
		"Rollback:  clivpn remediate rollback <operation-id|log-id>\n" +
		"Reconcile: clivpn remediate reconcile\n"
}

// RemediationPreflight renders a dependency-aware preflight validation and port resource plan.
func RemediationPreflight(rep remediate.PreflightReport) string {
	title := Bold + "Preflight Impact & Port Resource Check" + Reset
	if !rep.Allowed {
		title = Red + Bold + "Preflight REJECTED [" + rep.RejectionCode + "]" + Reset
	} else if rep.Impact.Disruption.RequiresExplicitApproval {
		title = Yellow + Bold + "Preflight Passed (Explicit Operator Approval Required)" + Reset
	}
	return title + "\n" + rep.Render()
}

// RemediationStatus renders the read-only remediation safety status.
func RemediationStatus(st remediate.Status) string {
	var b strings.Builder
	b.WriteString(Bold + "Remediation safety status" + Reset + "\n")
	paused := "no"
	if st.Pause.Paused {
		paused = "yes"
		if st.Pause.By != "" {
			paused += " (by " + st.Pause.By + ")"
		}
	}
	fmt.Fprintf(&b, "  mutations paused:   %s\n", paused)
	fmt.Fprintf(&b, "  auto_apply:         %v (must stay false in v1.4.0)\n", st.AutoApply)
	fmt.Fprintf(&b, "  health verify:      %v\n", st.HealthCheckArmed)
	fmt.Fprintf(&b, "  active locks:       %d\n", len(st.ActiveLocks))
	fmt.Fprintf(&b, "  unfinished ops:     %d\n", len(st.Unfinished))
	fmt.Fprintf(&b, "  blocking ops:       %d\n", len(st.Blocking))
	fmt.Fprintf(&b, "  snapshot key id:    %s\n", orDash(st.SnapshotKeyID))
	fmt.Fprintf(&b, "  snapshot key path:  %s\n", st.SnapshotKeyPath)
	fmt.Fprintf(&b, "  snapshot schema:    v%d\n", st.SnapshotSchema)
	fmt.Fprintf(&b, "  eligible protocols: %s\n", strings.Join(st.SupportedProtos, ", "))
	if len(st.Blocking) > 0 {
		b.WriteString("\n" + Red + "Blocking operations (manual reconciliation required):" + Reset + "\n")
		for _, op := range st.Blocking {
			fmt.Fprintf(&b, "  %s  %s/%d  %s  %s\n", op.OperationID, op.NodeID, op.InboundID, op.Action, op.State)
		}
		b.WriteString("Clear with: clivpn remediate clear-block <operation-id>\n")
	}
	return b.String()
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}
