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

	"xui-insight/internal/ai"
	"xui-insight/internal/config"
	"xui-insight/internal/daemon"
	"xui-insight/internal/doctor"
	"xui-insight/internal/mcp"
	"xui-insight/internal/remediate"
	"xui-insight/internal/storage"
	"xui-insight/internal/tui"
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
	advisor := ai.New(ai.Config{
		Enabled: cfg.AI.Enabled, APIBaseURL: cfg.AI.APIBaseURL, APIKey: cfg.AI.APIKey,
		Model: cfg.AI.Model, Language: cfg.AI.Language, ProxyURL: cfg.AI.ProxyURL,
	}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	text, err := advisor.Analyze(ctx, daemon.BuildAIInput(store, time.Hour))
	if err != nil {
		return err
	}
	fmt.Fprintln(out, tui.Bold+"AI Route & Anti-DPI Analysis"+tui.Reset)
	fmt.Fprintln(out, text)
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

// runRemediate parses `remediate <plan|apply|rollback|history> [args] [flags]`.
// Flags may appear after positional args, so they are parsed manually.
func runRemediate(out io.Writer, rawArgs []string, cfgPath string) error {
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
		return fmt.Errorf("usage: remediate <plan|apply <#>|rollback <id>|history> [--yes] [--demo]")
	}
	sub := positional[0]

	if demo {
		switch sub {
		case "plan":
			fmt.Fprint(out, tui.RemediationPlans(remediate.DemoPlans()))
		case "history":
			fmt.Fprint(out, tui.RemediationHistory(remediate.DemoHistory(), time.Now()))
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
		entries, err := store.RemediationHistory(limit)
		if err != nil {
			return err
		}
		fmt.Fprint(out, tui.RemediationHistory(entries, time.Now()))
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
		before, after, logID, err := e.Prepare(ctx, *plan, operator)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "%sPlan #%d: %s on %s/%d%s\n", tui.Bold, plan.Index, plan.Action, plan.NodeID, plan.InboundID, tui.Reset)
		fmt.Fprintln(out, plan.Reason)
		fmt.Fprintln(out, "Before/After diff:")
		fmt.Fprint(out, remediate.Diff(before, after))
		fmt.Fprintf(out, "Snapshot saved as remediation_log id=%d (status=pending)\n", logID)
		if !yes && !cfg.Remediation.AutoApply {
			fmt.Fprint(out, "Apply this change via 3x-ui MCP? [y/N]: ")
			line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			if strings.ToLower(strings.TrimSpace(line)) != "y" {
				fmt.Fprintln(out, "Cancelled. Snapshot retained as pending; no change applied.")
				return nil
			}
		}
		if err := e.Execute(ctx, logID, after, operator); err != nil {
			return fmt.Errorf("apply failed (logged id=%d): %w", logID, err)
		}
		fmt.Fprintf(out, "Applied. remediation_log id=%d status=applied. Rollback: xui-insight remediate rollback %d\n", logID, logID)
		return nil

	case "rollback":
		if len(positional) < 2 {
			return fmt.Errorf("usage: remediate rollback <log-id>")
		}
		id, err := strconv.ParseInt(positional[1], 10, 64)
		if err != nil {
			return fmt.Errorf("invalid log id %q", positional[1])
		}
		mc := mcp.NewClient(cfg.Panel.XUIURL, cfg.Panel.APIToken, nil)
		e := remediate.New(store, mc, cfg.Remediation)
		if err := e.Rollback(ctx, id, operator); err != nil {
			return err
		}
		fmt.Fprintf(out, "Rolled back remediation_log id=%d (before-snapshot restored via MCP).\n", id)
		return nil

	default:
		return fmt.Errorf("unknown remediate subcommand %q", sub)
	}
}