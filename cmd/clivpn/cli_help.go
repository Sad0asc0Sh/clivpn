package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
)

func isHelpArg(s string) bool {
	switch strings.TrimSpace(s) {
	case "-h", "--help", "help":
		return true
	default:
		return false
	}
}

func hasHelpFlag(args []string) bool {
	for _, a := range args {
		if a == "--help" || a == "-h" {
			return true
		}
	}
	return false
}

func parseFlagsOrHelp(fs *flag.FlagSet, args []string, out io.Writer, usageText string) (shown bool, err error) {
	if hasHelpFlag(args) {
		_, _ = io.WriteString(out, usageText)
		return true, nil
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = io.WriteString(out, usageText)
			return true, nil
		}
		return false, err
	}
	return false, nil
}

func formatEmptyListMessage(title, hint string) string {
	if strings.TrimSpace(hint) == "" {
		return fmt.Sprintf("%s: no records found.\n", title)
	}
	return fmt.Sprintf("%s: no records found (%s).\n", title, hint)
}

func extractConfigArg(args []string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--config" && i+1 < len(args) {
			return args[i+1]
		}
		if strings.HasPrefix(a, "--config=") {
			return strings.TrimPrefix(a, "--config=")
		}
	}
	return ""
}
