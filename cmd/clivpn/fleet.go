package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"clivpn/internal/config"
	"clivpn/internal/daemon"
	"clivpn/internal/storage"
	xuisync "clivpn/internal/sync"
)

func fleetUsage() string {
	return `clivpn fleet — centralized Panel <-> Node lifecycle management

Usage:
  clivpn fleet status [--json]
  clivpn fleet list [--json]
  clivpn fleet enroll-token --node-id <id> [--ttl 15m] [--panel-url URL] [--json]
  clivpn fleet revoke --node-id <id>
  clivpn fleet upgrade --node-id <id> --version <vX.Y.Z> [--arch amd64|arm64] [--sha256 HEX]
  clivpn fleet rollback --node-id <id> [--reason TEXT]
`
}

func runFleetCLI(out io.Writer, args []string) error {
	if len(args) == 0 || isHelpArg(args[0]) {
		_, _ = io.WriteString(out, fleetUsage())
		return nil
	}
	sub := args[0]
	rest := args[1:]
	for _, a := range rest {
		if a == "--help" || a == "-h" {
			_, _ = io.WriteString(out, fleetUsage())
			return nil
		}
	}

	fs := flag.NewFlagSet("fleet "+sub, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgFlag := fs.String("config", "", "config path")
	nodeID := fs.String("node-id", "", "node id")
	ttl := fs.Duration("ttl", 15*time.Minute, "enrollment token TTL")
	panelURL := fs.String("panel-url", "", "override external panel URL")
	ver := fs.String("version", "", "target version (e.g. v1.10.0)")
	arch := fs.String("arch", runtime.GOARCH, "target binary arch (amd64|arm64)")
	shaHex := fs.String("sha256", "", "artifact SHA-256 hex digest")
	reason := fs.String("reason", "", "operator reason")
	asJSON := fs.Bool("json", false, "output JSON")

	if shown, err := parseFlagsOrHelp(fs, rest, out, fleetUsage()); err != nil {
		return err
	} else if shown {
		return nil
	}

	cfgPath := config.Path(*cfgFlag)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	store, err := storage.Open(cfg.Storage.DBPath)
	if err != nil {
		return err
	}
	defer store.Close()
	now := time.Now().UTC()
	_, _ = store.SweepStaleNodesWithPolicy(now, cfg.Panel.NodeID, storage.NodeStaleThreshold, xuisync.DefaultMinCompatibleNodeVersion)

	switch sub {
	case "status", "list":
		nodes, err := store.Nodes()
		if err != nil {
			return err
		}
		if nodes == nil {
			nodes = []storage.Node{}
		}
		counts := map[string]int{
			"total":           len(nodes),
			"online":          0,
			"registered":      0,
			"stale":           0,
			"incompatible":    0,
			"action_required": 0,
			"upgrading":       0,
			"rollback":        0,
			"unknown":         0,
			"conflict":        0,
		}
		localNodeID := strings.TrimSpace(cfg.Panel.NodeID)
		resolved := make([]storage.NodeHeartbeat, 0, len(nodes))
		for _, n := range nodes {
			hb := storage.ResolveNodeHeartbeat(n, localNodeID, now, storage.NodeStaleThreshold)
			resolved = append(resolved, hb)
			if n.Status != "" {
				counts[n.Status]++
			}
		}
		// Lifecycle counts come from the shared resolved view, not from a second
		// interpretation of raw timestamps.
		counts["online"], counts["stale"], counts["unknown"], counts["conflict"] = 0, 0, 0, 0
		for _, hb := range resolved {
			switch {
			case hb.Status == storage.NodeStatusActionRequired || hb.Status == storage.NodeStatusRollback || hb.Status == storage.NodeStatusUpgrading:
			case hb.Role == storage.NodeRoleConflict:
				counts["conflict"]++
			case hb.Role == storage.NodeRoleUnknown:
				counts["unknown"]++
			case hb.Stale:
				counts["stale"]++
			default:
				counts["online"]++
			}
		}
		if *asJSON {
			summaries := make([]storage.HeartbeatSummary, 0, len(resolved))
			for _, hb := range resolved {
				summaries = append(summaries, hb.Summary())
			}
			return json.NewEncoder(out).Encode(map[string]any{
				"counts":        counts,
				"local_node_id": localNodeID,
				"nodes":         summaries,
				"inventory":     nodes,
			})
		}
		fmt.Fprintf(out, "Fleet Status: total=%d online=%d stale=%d unknown=%d conflict=%d incompatible=%d action_required=%d upgrading=%d rollback=%d\n",
			counts["total"], counts["online"], counts["stale"], counts["unknown"], counts["conflict"],
			counts["incompatible"], counts["action_required"], counts["upgrading"], counts["rollback"])
		if len(nodes) == 0 {
			fmt.Fprintln(out, "No nodes registered yet. Run 'clivpn sync' or issue an enrollment token with 'clivpn fleet enroll-token --node-id <id>'.")
			return nil
		}
		age := func(at time.Time) string {
			if at.IsZero() || at.Unix() <= 0 {
				return "-"
			}
			return fmt.Sprintf("%ds", int(now.Sub(at).Seconds()))
		}
		for _, hb := range resolved {
			ageStr := "never"
			if hb.AgeSeconds >= 0 {
				ageStr = fmt.Sprintf("%ds", hb.AgeSeconds)
			}
			verStr := hb.AgentVersion
			if verStr == "" {
				verStr = "unknown"
			}
			reason := hb.StatusReason
			if reason == "" {
				reason = hb.Reason
			}
			fmt.Fprintf(out, "  %-16s role=%-13s source=%-19s age=%-8s status=%-15s collector=%-8s agent=%-8s panel=%-8s ver=%-10s %s\n",
				hb.NodeID, hb.Role, hb.HeartbeatSource, ageStr, hb.Status,
				age(hb.LocalCollectorAt), age(hb.AgentHeartbeatAt), age(hb.PanelSeenAt), verStr, reason)
		}
		return nil

	case "enroll-token":
		nid := strings.TrimSpace(*nodeID)
		if nid == "" {
			return fmt.Errorf("--node-id is required")
		}
		if *ttl <= 0 || *ttl > 24*time.Hour {
			return fmt.Errorf("--ttl must be between 1s and 24h")
		}
		rawTok, tokHash, enrID, err := xuisync.GenerateToken(xuisync.EnrollmentTokenPrefix)
		if err != nil {
			return err
		}
		exp := now.Add(*ttl)
		if err := store.CreateNodeEnrollment(storage.NodeEnrollmentRecord{
			ID:        enrID,
			NodeID:    nid,
			TokenHash: tokHash,
			CreatedBy: "cli",
			CreatedAt: now,
			ExpiresAt: exp,
		}); err != nil {
			return err
		}
		_ = store.RecordMaintenanceEvent(storage.MaintenanceEventRecord{
			Timestamp: now, Kind: "fleet_enroll_token", Target: nid, Status: "ok",
			Summary: fmt.Sprintf("issued single-use enrollment token %s (expires %s)", enrID, exp.Format(time.RFC3339)),
		})
		extURL := strings.TrimSpace(*panelURL)
		if extURL == "" {
			extURL = daemon.PanelExternalURL(cfg)
		}
		pin, _ := xuisync.CertFingerprint(filepath.Join(filepath.Dir(cfgPath), "tls.crt"))
		cmd := xuisync.JoinCommand(extURL, nid, rawTok, pin)
		if *asJSON {
			return json.NewEncoder(out).Encode(map[string]any{
				"enrollment_id": enrID,
				"node_id":       nid,
				"expires_at":    exp,
				"enroll_token":  rawTok,
				"pin_sha256":    pin,
				"command":       cmd,
			})
		}
		fmt.Fprintf(out, "Single-use enrollment token created (shown ONCE, stored hashed only):\n")
		fmt.Fprintf(out, "  Node ID:       %s\n  Enrollment ID: %s\n  Expires At:    %s\n\n", nid, enrID, exp.Format(time.RFC3339))
		fmt.Fprintf(out, "Run on target node:\n  %s\n", cmd)
		return nil

	case "revoke":
		nid := strings.TrimSpace(*nodeID)
		if nid == "" {
			return fmt.Errorf("--node-id is required")
		}
		if err := store.RevokeNodeCredentials(nid, now); err != nil {
			return err
		}
		_ = store.RevokeNodeEnrollments(nid, now)
		_ = store.SetNodeLifecycleStatus(nid, storage.NodeStatusActionRequired, "credentials_revoked_by_operator", false)
		_ = store.RecordMaintenanceEvent(storage.MaintenanceEventRecord{
			Timestamp: now, Kind: "fleet_revoke", Target: nid, Status: "ok",
			Summary: "revoked node credentials & active enrollments", Detail: *reason,
		})
		if *asJSON {
			return json.NewEncoder(out).Encode(map[string]any{"node_id": nid, "revoked": true})
		}
		fmt.Fprintf(out, "Revoked credentials and pending enrollments for node %s.\n", nid)
		return nil

	case "upgrade":
		nid := strings.TrimSpace(*nodeID)
		targetVer := strings.TrimSpace(*ver)
		if nid == "" || targetVer == "" {
			return fmt.Errorf("--node-id and --version are required")
		}
		nodeRec, err := store.GetNode(nid)
		if err != nil {
			return fmt.Errorf("unknown node %q: %w", nid, err)
		}
		targetArch := strings.TrimSpace(*arch)
		if targetArch == "" {
			targetArch = nodeRec.Arch
		}
		if targetArch == "" {
			targetArch = "amd64"
		}
		sum := strings.ToLower(strings.TrimSpace(*shaHex))
		if sum == "" {
			binPath := filepath.Join("/var/lib/clivpn/bin", "clivpn-"+targetArch)
			if raw, rerr := os.ReadFile(binPath); rerr == nil && len(raw) > 0 {
				s := sha256.Sum256(raw)
				sum = hex.EncodeToString(s[:])
			}
		}
		if len(sum) != 64 {
			return fmt.Errorf("--sha256 (64-hex) is required when staged binary for %s is not in /var/lib/clivpn/bin", targetArch)
		}
		upID := fmt.Sprintf("up-%s-%d", nid, now.Unix())
		if err := store.CreateNodeUpgrade(storage.NodeUpgradeRecord{
			ID:             upID,
			NodeID:         nid,
			FromVersion:    nodeRec.AgentVersion,
			TargetVersion:  targetVer,
			Arch:           targetArch,
			ArtifactSHA256: sum,
			State:          "queued",
			Detail:         "queued by operator",
			CreatedAt:      now,
			UpdatedAt:      now,
		}); err != nil {
			return err
		}
		_ = store.RecordMaintenanceEvent(storage.MaintenanceEventRecord{
			Timestamp: now, Kind: "fleet_upgrade", Target: nid, Status: "queued",
			Summary: fmt.Sprintf("queued upgrade %s to %s (%s)", upID, targetVer, targetArch),
		})
		if *asJSON {
			return json.NewEncoder(out).Encode(map[string]any{"upgrade_id": upID, "node_id": nid, "target_version": targetVer, "sha256": sum})
		}
		fmt.Fprintf(out, "Queued safe staged upgrade %s for %s -> %s (%s).\n", upID, nid, targetVer, targetArch)
		return nil

	case "rollback":
		nid := strings.TrimSpace(*nodeID)
		if nid == "" {
			return fmt.Errorf("--node-id is required")
		}
		msg := strings.TrimSpace(*reason)
		if msg == "" {
			msg = "rollback requested by operator"
		}
		if up, err := store.LatestNodeUpgrade(nid); err == nil {
			_ = store.UpdateNodeUpgradeState(up.ID, nid, "rollback", msg, now)
		} else {
			_ = store.SetNodeLifecycleStatus(nid, storage.NodeStatusRollback, msg, false)
		}
		_ = store.RecordMaintenanceEvent(storage.MaintenanceEventRecord{
			Timestamp: now, Kind: "fleet_rollback", Target: nid, Status: "rollback", Summary: msg,
		})
		if *asJSON {
			return json.NewEncoder(out).Encode(map[string]any{"node_id": nid, "state": "rollback"})
		}
		fmt.Fprintf(out, "Marked node %s upgrade state as rollback.\n", nid)
		return nil

	default:
		return fmt.Errorf("unknown fleet subcommand %q (want status|list|enroll-token|revoke|upgrade|rollback)", sub)
	}
}
