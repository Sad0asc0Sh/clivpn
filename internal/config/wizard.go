package config

import (
	"bufio"
	"fmt"
	"io"
	"strings"
)

// Wizard runs the interactive first-run pairing for panel or node mode.
func Wizard(in io.Reader, out io.Writer) (*Config, error) {
	cfg := Default()
	r := bufio.NewReader(in)
	ask := func(prompt, def string) string {
		if def != "" {
			fmt.Fprintf(out, "%s [%s]: ", prompt, def)
		} else {
			fmt.Fprintf(out, "%s: ", prompt)
		}
		line, _ := r.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			return def
		}
		return line
	}

	fmt.Fprintln(out, "=== clivpn first-run setup ===")
	mode := ask("Mode (panel/node)", "panel")
	for mode != "panel" && mode != "node" {
		mode = ask("Mode must be panel or node", "panel")
	}
	cfg.Mode = mode

	if mode == "panel" {
		cfg.Panel.XUIURL = ask("3x-ui panel URL", "http://127.0.0.1:2053")
		auth := ask("Auth method (token/login)", "token")
		if auth == "login" {
			cfg.Panel.Username = ask("3x-ui username", "admin")
			cfg.Panel.Password = ask("3x-ui password", "")
		} else {
			cfg.Panel.APIToken = ask("3x-ui API token (Bearer)", "")
		}
		cfg.Panel.Listen = normalizeListenAddr(ask("Telemetry listen address (TLS)", DefaultListen))
		cfg.Panel.LocalCollect = ask("Collect locally on this server too? (y/n)", "y") == "y"
	} else {
		cfg.Node.PanelURL = ask("clivpn panel URL (https://host:8443)", "")
		cfg.Node.NodeID = ask("Node ID (assigned by panel)", "")
		cfg.Node.Token = ask("Node token (from panel join command)", "")
		cfg.Node.PinSHA256 = ask("Panel TLS cert SHA-256 pin (optional)", "")
	}
	return cfg, nil
}
