package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"clivpn/internal/config"
	"clivpn/internal/storage"
	"clivpn/internal/tui"
	"clivpn/internal/uninstall"
	"clivpn/internal/updater"
	"clivpn/internal/xui"
)

// gatherStatus builds the live status header card data.
func gatherStatus(cfg *config.Config) tui.StatusInfo {
	info := tui.StatusInfo{
		Version:    version,
		Mode:       strings.ToUpper(cfg.Mode),
		SubProxyOn: cfg.SubProxy.Enabled,
	}
	if c := updater.LoadCache(updater.DefaultCachePath); c.TagName != "" && updater.CompareVersions(version, c.TagName) < 0 {
		info.UpdateAvailable = c.TagName
	}
	info.ServiceActive = exec.Command("systemctl", "is-active", "--quiet", "clivpn").Run() == nil

	if cfg.Mode == "panel" {
		if c, err := xui.NewClient(cfg.Panel.XUIURL, cfg.Panel.APIToken, cfg.Panel.Username, cfg.Panel.Password); err == nil {
			if err := c.Login(); err == nil {
				if _, err := c.ListInbounds(); err == nil {
					info.APIOK = true
				}
			}
			switch c.MCPStatus() {
			case "enabled":
				info.MCP = "ENABLED"
			case "disabled":
				info.MCP = "DISABLED"
			case "unauthorized":
				info.MCP = "UNAUTHORIZED"
			default:
				info.MCP = "ERR"
			}
		}
		if store, err := storage.Open(cfg.Storage.DBPath); err == nil {
			nodes, _ := store.Nodes()
			now := time.Now().UTC()
			for _, n := range nodes {
				info.NodesTotal++
				hb := storage.ResolveNodeHeartbeat(n, cfg.Panel.NodeID, now, storage.NodeStaleThreshold)
				if !hb.Stale && (hb.Role == storage.NodeRoleLocalPanel || hb.Role == storage.NodeRoleRemoteAgent) {
					info.NodesOnline++
				}
			}
			store.Close()
		}
	}
	return info
}

// runUpdate implements `clivpn update`.
func runUpdate(out io.Writer, cfgPath string, check bool, verTag, repo, proxy string, yes bool) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		cfg = config.Default()
	}
	if repo != "" {
		cfg.Update.Repo = repo
	}
	if proxy != "" {
		cfg.Update.ProxyURL = proxy
	}
	u := updater.New(updater.Config{Repo: cfg.Update.Repo, ProxyURL: cfg.Update.ProxyURL, AutoCheck: cfg.Update.AutoCheck},
		updater.Options{PanelMode: cfg.Mode == "panel"})
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	rel, newer, err := u.Check(ctx, version, verTag)
	if err != nil {
		return fmt.Errorf("release check: %w", err)
	}
	fmt.Fprintf(out, "Current version: %s\n", version)
	fmt.Fprintf(out, "Latest release:  %s\n", rel.TagName)
	fmt.Fprintf(out, "Release notes:   %s\n", rel.HTMLURL)
	if check {
		if newer {
			fmt.Fprintln(out, "Status: UPDATE AVAILABLE")
		} else {
			fmt.Fprintln(out, "Status: up to date")
		}
		return nil
	}
	if !newer && verTag == "" {
		fmt.Fprintln(out, "Already up to date — nothing to do.")
		return nil
	}
	if !yes {
		fmt.Fprintf(out, "Install %s now? [y/N]: ", rel.TagName)
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if strings.ToLower(strings.TrimSpace(line)) != "y" {
			fmt.Fprintln(out, "Cancelled.")
			return nil
		}
	}
	if err := u.Apply(ctx, rel); err != nil {
		return err
	}
	_ = updater.SaveCache(updater.DefaultCachePath, updater.Cache{TagName: rel.TagName, HTMLURL: rel.HTMLURL, CheckedAt: time.Now()})
	fmt.Fprintf(out, "%sUpdated: %s -> %s%s\n", tui.Green, version, rel.TagName, tui.Reset)
	fmt.Fprintln(out, "Backup kept at /usr/local/bin/clivpn.bak. Service restarted if it was active.")
	return nil
}

// runUninstall implements `clivpn uninstall`.
func runUninstall(out io.Writer, purge, yes bool) error {
	opts := uninstall.DefaultOptions()
	if !yes {
		fmt.Fprintln(out, "The following will be removed:")
		for _, p := range uninstall.Plan(opts, purge) {
			fmt.Fprintf(out, "  - %s\n", p)
		}
		if !purge {
			fmt.Fprint(out, "Also delete config & database (/etc/clivpn, /var/lib/clivpn)? [y/N]: ")
			line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			purge = strings.ToLower(strings.TrimSpace(line)) == "y"
		}
		fmt.Fprint(out, "Type 'yes' to confirm uninstall: ")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if strings.TrimSpace(line) != "yes" {
			fmt.Fprintln(out, "Uninstall cancelled.")
			return nil
		}
	}
	res, err := uninstall.Run(opts, purge)
	if err != nil {
		return err
	}
	for _, p := range res.Removed {
		fmt.Fprintf(out, "removed: %s\n", p)
	}
	for _, p := range res.Kept {
		fmt.Fprintf(out, "kept (backup): %s\n", p)
	}
	for _, n := range res.Notes {
		fmt.Fprintln(out, n)
	}
	return nil
}
