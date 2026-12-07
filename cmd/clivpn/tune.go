package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"

	"clivpn/internal/tuner"
)

// runTune implements `clivpn tune <check|apply|rollback> [--yes]` on both
// Master and Remote Nodes without requiring a panel database.
func runTune(out io.Writer, rawArgs []string) error {
	const tuneUsage = "usage: clivpn tune <check|apply|rollback> [--yes]\n"
	if hasHelpFlag(rawArgs) {
		_, _ = io.WriteString(out, tuneUsage)
		return nil
	}
	var positional []string
	yes := false
	for _, a := range rawArgs {
		switch {
		case a == "--yes" || a == "-y":
			yes = true
		case strings.HasPrefix(a, "--"):
			// ignore unknown flags
		default:
			positional = append(positional, a)
		}
	}
	sub := "check"
	if len(positional) > 0 {
		sub = positional[0]
	}
	if isHelpArg(sub) {
		_, _ = io.WriteString(out, tuneUsage)
		return nil
	}

	switch sub {
	case "check":
		rep := tuner.Check()
		fmt.Fprint(out, tuner.RenderCheck(rep))
		return nil

	case "apply":
		preview := tuner.Check()
		if !preview.Supported {
			return tuner.ErrUnsupportedOS
		}
		fmt.Fprint(out, tuner.RenderCheck(preview))
		if preview.AllOK() {
			return nil
		}
		if !yes {
			fmt.Fprintf(out, "\nBack up current values to %s and write %s? [y/N]: ",
				tuner.DefaultBackupPath, tuner.DefaultSysctlPath)
			line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			if strings.ToLower(strings.TrimSpace(line)) != "y" {
				fmt.Fprintln(out, "Cancelled. No sysctl files were modified.")
				return nil
			}
		}
		rep, err := tuner.Apply()
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "\nApplied %s (backup saved to %s):\n\n",
			tuner.DefaultSysctlPath, tuner.DefaultBackupPath)
		fmt.Fprint(out, tuner.RenderCheck(rep))
		return nil

	case "rollback":
		rep, err := tuner.Rollback()
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "Removed %s and restored original kernel sysctl values.\n\n",
			tuner.DefaultSysctlPath)
		fmt.Fprint(out, tuner.RenderCheck(rep))
		return nil

	default:
		return fmt.Errorf("usage: clivpn tune <check|apply [--yes]|rollback>")
	}
}
