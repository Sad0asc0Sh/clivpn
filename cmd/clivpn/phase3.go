package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"clivpn/internal/ai"
	"clivpn/internal/automation"
	"clivpn/internal/config"
	"clivpn/internal/doctor"
	"clivpn/internal/mcp"
	"clivpn/internal/remediate"
	"clivpn/internal/storage"
	"clivpn/internal/tui"
)

func aiAnalyze(out io.Writer, cfgPath string, demo bool) error {
	if demo {
		fmt.Fprintln(out, tui.Bold+"AI Route & Anti-DPI Analysis (demo)"+tui.Reset)
		fmt.Fprintln(out, ai.DemoAnalysis())
		return nil
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	store, err := storage.Open(cfg.Storage.DBPath)
	if err != nil {
		return err
	}
	defer store.Close()
	rt, err := buildAutomationRuntime(cfg, store)
	if err != nil {
		return err
	}
	defer rt.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	res := rt.Advisor.AnalyzeOrFallback(ctx, automation.BuildAIInput(store, time.Hour, cfg.Objective()))
	fmt.Fprintln(out, tui.Bold+"AI Route & Anti-DPI Analysis"+tui.Reset)
	if res.Source != "ai" {
		fmt.Fprintf(out, "(source=%s reason=%s advisory_only=%v can_authorize_mutation=%v)\n",
			res.Source, res.FallbackReason, res.AdvisoryOnly, res.CanAuthorizeMutation)
	}
	fmt.Fprintln(out, res.Text)
	return nil
}

func runDoctor(out io.Writer, cfgPath string, demo bool) error {
	if demo {
		fmt.Fprint(out, tui.RenderDoctor(doctor.DemoChecks()))
		return nil
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	fmt.Fprint(out, tui.RenderDoctor(doctor.Run(ctx, cfg)))
	return nil
}

// runRemediate parses `remediate <sub> [args] [flags]`.
// Flags may appear after positional args, so they are parsed manually.
func runRemediate(out io.Writer, rawArgs []string, cfgPath string) error {
	const remUsage = "usage: remediate <plan|apply <#>|rollback <id>|history|pause|resume|status|reconcile|inspect <id>|clear-block <id>> [--yes] [--demo]\n"
	if hasHelpFlag(rawArgs) {
		_, _ = io.WriteString(out, remUsage)
		return nil
	}
	var positional []string
	yes, demo := false, false
	limit := 20
	for i := 0; i < len(rawArgs); i++ {
		a := rawArgs[i]
		switch {
		case a == "--yes":
			yes = true
		case a == "--demo":
			demo = true
		case a == "--limit" && i+1 < len(rawArgs):
			i++
			limit, _ = strconv.Atoi(rawArgs[i])
		case a == "--config" && i+1 < len(rawArgs):
			i++
			cfgPath = rawArgs[i]
		case strings.HasPrefix(a, "--"):
			// ignore other flags
		default:
			positional = append(positional, a)
		}
	}
	if len(positional) == 0 {
		return fmt.Errorf("usage: remediate <plan|apply <#>|rollback <id>|history|pause|resume|status|reconcile|inspect <id>|clear-block <id>> [--yes] [--demo]")
	}
	sub := positional[0]
	if isHelpArg(sub) {
		_, _ = io.WriteString(out, remUsage)
		return nil
	}

	if demo {
		switch sub {
		case "plan":
			fmt.Fprint(out, tui.RemediationPlans(remediate.DemoPlans()))
		case "history":
			fmt.Fprint(out, tui.RemediationOperations(remediate.DemoOperations(), time.Now()))
		default:
			return fmt.Errorf("--demo supports plan and history only")
		}
		return nil
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	store, err := storage.Open(cfg.Storage.DBPath)
	if err != nil {
		return err
	}
	defer store.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	operator := os.Getenv("USER")
	if operator == "" {
		operator = "operator"
	}

	switch sub {
	case "plan":
		e := remediate.New(store, nil, cfg.Remediation)
		plans, err := e.Plan(ctx)
		if err != nil {
			return err
		}
		fmt.Fprint(out, tui.RemediationPlans(plans))
		return nil

	case "history":
		ops, err := store.Operations(limit)
		if err != nil {
			return err
		}
		fmt.Fprint(out, tui.RemediationOperations(ops, time.Now()))
		return nil

	case "apply":
		if len(positional) < 2 {
			return fmt.Errorf("usage: remediate apply <plan-index> [--yes]")
		}
		idx, err := strconv.Atoi(positional[1])
		if err != nil {
			return fmt.Errorf("invalid plan index %q", positional[1])
		}
		mc := mcp.NewClient(cfg.Panel.XUIURL, cfg.Panel.APIToken, nil)
		e := remediate.New(store, mc, cfg.Remediation)
		plans, err := e.Plan(ctx)
		if err != nil {
			return err
		}
		var plan *remediate.Plan
		for i := range plans {
			if plans[i].Index == idx {
				plan = &plans[i]
				break
			}
		}
		if plan == nil {
			return fmt.Errorf("no plan with index %d (run: remediate plan)", idx)
		}
		// Prepare validates the typed mutation and captures an authoritative
		// snapshot. Any failure here results in zero update_inbound calls.
		op, err := e.Prepare(ctx, *plan, operator)
		if err != nil {
			return fmt.Errorf("prepare failed; no change applied: %w", err)
		}
		fmt.Fprintf(out, "%sPlan #%d: %s on %s/%d%s\n", tui.Bold, plan.Index, plan.Action, plan.NodeID, plan.InboundID, tui.Reset)
		fmt.Fprintln(out, plan.Reason)
		fmt.Fprintf(out, "Operation: %s (remediation_log id=%d, state=%s)\n", op.OperationID, op.ID, op.State)
		if report, rerr := e.Report(op.OperationID); rerr == nil {
			fmt.Fprintln(out, "Before/After diff:")
			fmt.Fprint(out, report.RedactedDiff)
		}
		if !yes && !cfg.Remediation.AutoApply {
			fmt.Fprint(out, "Apply this change via 3x-ui MCP? [y/N]: ")
			line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			if strings.ToLower(strings.TrimSpace(line)) != "y" {
				fmt.Fprintf(out, "Cancelled. Operation %s retained as prepared; no change applied.\n", op.OperationID)
				return nil
			}
		}
		applied, execErr := e.Execute(ctx, op.OperationID, operator)
		if execErr != nil {
			state := "unknown"
			if applied != nil {
				state = applied.State
			}
			return fmt.Errorf("apply did not complete (operation %s, state %s): %w", op.OperationID, state, execErr)
		}
		fmt.Fprintf(out, "Applied and verified. operation=%s state=%s\n", applied.OperationID, applied.State)
		fmt.Fprintf(out, "Rollback: clivpn remediate rollback %d\n", applied.ID)
		fmt.Fprintln(out, "Note: configuration read-back only; it does not prove service health or real VPN quality.")
		return nil

	case "rollback":
		if len(positional) < 2 {
			return fmt.Errorf("usage: remediate rollback <operation-id|log-id>")
		}
		mc := mcp.NewClient(cfg.Panel.XUIURL, cfg.Panel.APIToken, nil)
		e := remediate.New(store, mc, cfg.Remediation)
		op, err := e.Rollback(ctx, positional[1], operator)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "Rolled back operation %s (state=%s, restored_revision=%s).\n",
			op.OperationID, op.State, op.RestoredRevision)
		return nil

	case "pause":
		e := remediate.New(store, nil, cfg.Remediation)
		if err := e.Pause(ctx, operator); err != nil {
			return err
		}
		fmt.Fprintln(out, "⏸ تغییرات خودکار متوقف شد. پایش، گزارش‌دهی، پیش‌نمایش فقط-خواندنی و Rollback ایمن همچنان فعال‌اند.")
		fmt.Fprintln(out, "⏸ Remediation mutations paused. Monitoring, reporting, read-only previews and safe rollback remain available.")
		return nil

	case "resume":
		e := remediate.New(store, nil, cfg.Remediation)
		if err := e.Resume(ctx, operator); err != nil {
			return err
		}
		fmt.Fprintln(out, "▶️ تغییرات مجدداً مجاز شد. بهینه‌سازی خودکار همچنان غیرفعال است (auto_apply=false).")
		fmt.Fprintln(out, "▶️ Mutations allowed again. Autonomous optimization remains disabled (auto_apply=false).")
		return nil

	case "status":
		e := remediate.New(store, nil, cfg.Remediation)
		st, err := e.Status(ctx)
		if err != nil {
			return err
		}
		fmt.Fprint(out, tui.RemediationStatus(st))
		return nil

	case "reconcile":
		mc := mcp.NewClient(cfg.Panel.XUIURL, cfg.Panel.APIToken, nil)
		e := remediate.New(store, mc, cfg.Remediation)
		ops, err := e.Reconcile(ctx)
		if err != nil {
			return err
		}
		if len(ops) == 0 {
			fmt.Fprintln(out, "No unfinished operations required reconciliation.")
			return nil
		}
		for _, op := range ops {
			fmt.Fprintf(out, "%s  %s/%d  %s -> %s", op.OperationID, op.NodeID, op.InboundID, op.Action, op.State)
			if op.ErrorCode != "" {
				fmt.Fprintf(out, "  [%s]", op.ErrorCode)
			}
			fmt.Fprintln(out)
		}
		return nil

	case "inspect":
		if len(positional) < 2 {
			return fmt.Errorf("usage: remediate inspect <operation-id|log-id>")
		}
		e := remediate.New(store, nil, cfg.Remediation)
		report, err := e.Report(positional[1])
		if err != nil {
			return err
		}
		fmt.Fprint(out, report.Render())
		return nil

	case "clear-block":
		if len(positional) < 2 {
			return fmt.Errorf("usage: remediate clear-block <operation-id|log-id>")
		}
		e := remediate.New(store, nil, cfg.Remediation)
		op, err := e.ClearBlock(ctx, positional[1], operator)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "Block cleared for operation %s (state=%s).\n", op.OperationID, op.State)
		return nil

	default:
		return fmt.Errorf("unknown remediate subcommand %q", sub)
	}
}
