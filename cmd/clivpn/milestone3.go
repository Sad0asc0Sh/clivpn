package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"clivpn/internal/capability"
	"clivpn/internal/config"
	"clivpn/internal/lab"
	"clivpn/internal/mcp"
	"clivpn/internal/profile"
	"clivpn/internal/storage"
	"clivpn/internal/xui"
)

// panelMetadataAdapter implements capability.PanelMetadataReader strictly read-only.
// It only performs login, ListInbounds (GET), MCP Initialize, and MCP tools/list,
// and never executes tools/call or any inbound mutation endpoint.
type panelMetadataAdapter struct {
	cfg config.PanelConfig
}

func (a panelMetadataAdapter) ReadPanelMetadata(ctx context.Context) (capability.PanelSnapshotMeta, error) {
	meta := capability.PanelSnapshotMeta{
		PanelName:    "3x-ui",
		PanelVersion: "unknown",
		Available:    false,
	}
	if strings.TrimSpace(a.cfg.XUIURL) == "" {
		meta.Detail = "panel.xui_url_unconfigured"
		return meta, nil
	}
	xc, err := xui.NewClient(a.cfg.XUIURL, a.cfg.APIToken, a.cfg.Username, a.cfg.Password)
	if err != nil {
		return meta, err
	}
	if err := xc.Login(); err != nil {
		return meta, err
	}
	inbs, err := xc.ListInbounds()
	if err != nil {
		return meta, err
	}
	meta.Available = true
	for _, inb := range inbs {
		meta.Inbounds = append(meta.Inbounds, capability.PanelInboundMeta{
			NodeID:    a.cfg.NodeID,
			InboundID: inb.ID,
			Protocol:  inb.Protocol,
			Transport: inb.Transport,
			Security:  inb.Security,
		})
	}
	mc := mcp.NewClient(a.cfg.XUIURL, a.cfg.APIToken, nil)
	if initRes, merr := mc.Initialize(ctx); merr == nil {
		if sv, ok := initRes.ServerInfo["version"].(string); ok && strings.TrimSpace(sv) != "" {
			meta.PanelVersion = strings.TrimSpace(sv)
		}
		if tools, terr := mc.ListTools(ctx); terr == nil {
			for _, t := range tools {
				meta.MCPToolNames = append(meta.MCPToolNames, t.Name)
			}
		}
	}
	return meta, nil
}

func buildRegistryFromStore(st *storage.Store, now time.Time) (*capability.Registry, error) {
	reg := capability.DefaultRegistry(now)
	if st == nil {
		return reg, nil
	}
	invs, err := st.ListCoreInventory()
	if err != nil {
		return reg, err
	}
	for _, r := range invs {
		reg.AddInventory(capability.CoreInventory{
			InventoryID:        r.InventoryID,
			ComponentKind:      r.ComponentKind,
			CoreFamily:         capability.NormalizeCore(r.CoreFamily),
			ComponentName:      r.ComponentName,
			Version:            r.Version,
			BinaryPath:         r.BinaryPath,
			BinarySHA256:       r.BinarySHA256,
			DigestVerified:     r.DigestVerified,
			PanelVersion:       r.PanelVersion,
			ClientVersion:      r.ClientVersion,
			ExposedProtocols:   r.ExposedProtocols,
			ExposedTransports:  r.ExposedTransports,
			ExposedMCPTools:    r.ExposedMCPTools,
			EvidenceSource:     capability.EvidenceSource(r.EvidenceSource),
			VerificationMethod: r.VerificationMethod,
			Confidence:         r.Confidence,
			Available:          r.Available,
			UnavailableReason:  r.UnavailableReason,
			DiscoveredAt:       r.DiscoveredAt,
			ExpiresAt:          r.ExpiresAt,
		})
	}
	obs, err := st.ListCapabilityObservations("", 200)
	if err != nil {
		return reg, err
	}
	for _, o := range obs {
		_ = reg.RecordObservation(capability.CapabilityObservation{
			ObservationID:      o.ObservationID,
			CapabilityID:       o.CapabilityID,
			CoreFamily:         capability.NormalizeCore(o.CoreFamily),
			CoreVersion:        o.CoreVersion,
			BinarySHA256:       o.BinarySHA256,
			PanelVersion:       o.PanelVersion,
			ClientVersion:      o.ClientVersion,
			ObservedState:      capability.CapabilityState(o.ObservedState),
			EvidenceSource:     capability.EvidenceSource(o.EvidenceSource),
			VerificationMethod: o.VerificationMethod,
			Confidence:         o.Confidence,
			Detail:             o.Detail,
			ObservedAt:         o.ObservedAt,
			ExpiresAt:          o.ExpiresAt,
		})
	}
	if arts, aerr := st.ListLabRuntimeArtifacts(true); aerr == nil {
		for _, a := range arts {
			_ = reg.RegisterRuntimeArtifact(capability.RuntimeArtifact{
				ArtifactID:     a.ArtifactID,
				Core:           capability.NormalizeCore(a.CoreFamily),
				Version:        a.Version,
				Platform:       a.Platform,
				Arch:           a.Arch,
				ELFMachine:     a.ELFMachine,
				SourceType:     a.SourceType,
				SourceURL:      a.SourceURL,
				ReleaseTag:     a.ReleaseTag,
				BinaryPath:     a.BinaryPath,
				PinnedPath:     a.PinnedPath,
				SHA256:         a.SHA256,
				ExpectedSHA256: a.ExpectedSHA256,
				FileSizeBytes:  a.FileSizeBytes,
				Verified:       a.Verified,
				Revoked:        a.Revoked,
				RevokedReason:  a.RevokedReason,
				RevokedAt:      a.RevokedAt,
				VerifiedAt:     a.VerifiedAt,
				ExpiresAt:      a.ExpiresAt,
				VerifiedBy:     a.VerifiedBy,
			})
		}
	}
	return reg, nil
}

func runAIOCapability(out io.Writer, args []string) error {
	const capUsage = "usage: clivpn capability <status|discover|matrix|mtu> [flags]\n"
	sub := "status"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		rest = args[1:]
	}
	if isHelpArg(sub) {
		_, _ = io.WriteString(out, capUsage)
		return nil
	}
	fs := flag.NewFlagSet("aio capability "+sub, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgFlag := fs.String("config", "", "config path")
	asJSON := fs.Bool("json", false, "json output")
	coreFlag := fs.String("core", "", "filter core family (xray|sing-box)")
	protoFlag := fs.String("protocol", "", "filter protocol")
	transFlag := fs.String("transport", "", "filter transport")
	coreVerFlag := fs.String("core-version", "", "core version for evaluation")
	clientVerFlag := fs.String("client-version", "", "client version for evaluation")
	ipv6Flag := fs.Bool("ipv6", false, "estimate IPv6 outer overhead for MTU display")
	profFlag := fs.String("profile", "", "optional profile id for MTU assessment")
	revFlag := fs.Int("rev", 1, "profile revision for MTU assessment")
	if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(rest, map[string]bool{
		"config": true, "core": true, "protocol": true, "transport": true,
		"core-version": true, "client-version": true, "profile": true, "rev": true,
	}), out, capUsage); err != nil || shown {
		return err
	}
	cfg, st, err := loadAIOConfigAndStore(*cfgFlag)
	if err != nil {
		return err
	}
	defer st.Close()
	now := time.Now().UTC()

	switch sub {
	case "status":
		reg, err := buildRegistryFromStore(st, now)
		if err != nil {
			return err
		}
		rev := reg.BuildRevision(now)
		invs, _ := st.ListCoreInventory()
		if invs == nil {
			invs = []storage.CoreInventoryRecord{}
		}
		defs := reg.ListDefinitions()
		payload := map[string]any{
			"capability_enabled":    cfg.Capability.Enabled,
			"discovery_mode":        cfg.Capability.DiscoveryMode,
			"deployment_authorized": false,
			"registry_revision":     rev,
			"inventories":           invs,
			"definition_count":      len(defs),
		}
		if *asJSON {
			return writeJSONOut(out, payload)
		}
		fmt.Fprintf(out, "Capability Registry (%s) mode=%s enabled=%v rev=%s defs=%d invs=%d deployment_authorized=false\n",
			rev.SchemaVersion, cfg.Capability.DiscoveryMode, cfg.Capability.Enabled, rev.RevisionID, len(defs), len(invs))
		return nil

	case "discover":
		if !cfg.Capability.Enabled {
			return fmt.Errorf("capability discovery is disabled by default (set capability.enabled: true); read_only mode enforced")
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.Capability.DiscoveryTimeoutSeconds)*time.Second)
		defer cancel()
		reg := capability.DefaultRegistry(now)
		var discovered []capability.CoreInventory
		for _, spec := range []capability.BinarySpec{
			{CoreFamily: capability.CoreXray, Path: cfg.Capability.XrayBinaryPath, ExpectedSHA256: cfg.Capability.XrayExpectedSHA256},
			{CoreFamily: capability.CoreSingBox, Path: cfg.Capability.SingBoxBinaryPath, ExpectedSHA256: cfg.Capability.SingBoxExpectedSHA256},
		} {
			var inv capability.CoreInventory
			if strings.TrimSpace(spec.Path) == "" {
				inv = capability.CoreInventory{
					InventoryID:        "core_binary:" + string(spec.CoreFamily),
					ComponentKind:      "core_binary",
					CoreFamily:         spec.CoreFamily,
					ComponentName:      string(spec.CoreFamily),
					EvidenceSource:     capability.SourceLocalBinary,
					VerificationMethod: "unconfigured_path",
					Confidence:         "none",
					Available:          false,
					UnavailableReason:  "binary_path_not_configured",
					DiscoveredAt:       now,
					ExpiresAt:          now.Add(time.Duration(cfg.Capability.CacheTTLHours) * time.Hour),
				}
			} else {
				var derr error
				cacheTTL := time.Duration(cfg.Capability.CacheTTLHours) * time.Hour
				inv, derr = capability.DiscoverBinaryWithTTL(ctx, spec, time.Duration(cfg.Capability.DiscoveryTimeoutSeconds)*time.Second, cacheTTL, now)
				if derr != nil && inv.UnavailableReason == "" {
					inv.UnavailableReason = derr.Error()
				}
			}
			discovered = append(discovered, inv)
			reg.AddInventory(inv)
			_ = st.UpsertCoreInventory(coreInventoryToRecord(inv))
		}
		panelInv, perr := capability.DiscoverPanelWithTTL(ctx, panelMetadataAdapter{cfg: cfg.Panel}, time.Duration(cfg.Capability.CacheTTLHours)*time.Hour, now)
		if perr != nil && panelInv.UnavailableReason == "" {
			panelInv.UnavailableReason = perr.Error()
		}
		discovered = append(discovered, panelInv)
		reg.AddInventory(panelInv)
		_ = st.UpsertCoreInventory(coreInventoryToRecord(panelInv))

		for _, def := range reg.ListDefinitions() {
			defJSON, _ := json.Marshal(def)
			_ = st.UpsertCapabilityDefinition(storage.CapabilityDefinitionRecord{
				CapabilityID:       def.CapabilityID,
				SchemaVersion:      def.SchemaVersion,
				CoreFamily:         string(def.CoreFamily),
				MinCoreVersion:     def.MinCoreVersion,
				MaxCoreVersion:     def.MaxCoreVersion,
				Protocol:           string(def.Protocol),
				Transport:          string(def.Transport),
				SpecState:          string(def.SpecState),
				DeprecatedSince:    def.DeprecatedSince,
				DeprecationNote:    def.DeprecationNote,
				ClientMinVersion:   def.ClientMinVersion,
				PayloadJSON:        string(defJSON),
				EvidenceSource:     string(def.EvidenceSource),
				VerificationMethod: def.VerificationMethod,
				Confidence:         def.Confidence,
				DiscoveredAt:       def.DiscoveredAt,
				ExpiresAt:          def.ExpiresAt,
				DigestSHA256:       def.DigestSHA256,
			})
		}
		rev := reg.BuildRevision(now)
		_ = st.SaveCapabilityRegistryRevision(storage.CapabilityRegistryRevisionRecord{
			RevisionID:       rev.RevisionID,
			SchemaVersion:    rev.SchemaVersion,
			DefinitionCount:  rev.DefinitionCount,
			InventoryCount:   rev.InventoryCount,
			ObservationCount: rev.ObservationCount,
			DigestSHA256:     rev.DigestSHA256,
			GeneratedAt:      rev.GeneratedAt,
		})
		if *asJSON {
			return writeJSONOut(out, map[string]any{
				"discovery_mode":        "read_only",
				"deployment_authorized": false,
				"registry_revision":     rev,
				"discovered":            discovered,
			})
		}
		for _, inv := range discovered {
			fmt.Fprintf(out, "%s kind=%s available=%v version=%q reason=%q\n",
				inv.InventoryID, inv.ComponentKind, inv.Available, inv.Version, inv.UnavailableReason)
		}
		return nil

	case "matrix":
		reg, err := buildRegistryFromStore(st, now)
		if err != nil {
			return err
		}
		results := []capability.EvaluationResult{}
		for _, def := range reg.ListDefinitions() {
			if *coreFlag != "" && def.CoreFamily != capability.NormalizeCore(*coreFlag) {
				continue
			}
			if *protoFlag != "" && def.Protocol != capability.NormalizeProtocol(*protoFlag) {
				continue
			}
			if *transFlag != "" && def.Transport != capability.NormalizeTransport(*transFlag) {
				continue
			}
			coreVer := *coreVerFlag
			if coreVer == "" {
				coreVer = def.MinCoreVersion
			}
			ev := reg.Evaluate(capability.EvaluationQuery{
				CoreFamily:    def.CoreFamily,
				CoreVersion:   coreVer,
				ClientVersion: *clientVerFlag,
				Protocol:      def.Protocol,
				Transport:     def.Transport,
			}, now)
			results = append(results, ev)
		}
		if *asJSON {
			return writeJSONOut(out, map[string]any{
				"deployment_authorized": false,
				"evaluations":           results,
			})
		}
		if len(results) == 0 {
			_, _ = io.WriteString(out, formatEmptyListMessage("Capability matrix entries", "adjust filters or run 'clivpn capability discover'"))
			return nil
		}
		for _, ev := range results {
			fmt.Fprintf(out, "%s effective=%s spec=%s local_core=%s panel=%s client=%s lab_validated=%v\n",
				ev.CapabilityID, ev.EffectiveState, ev.SpecState, ev.LocalCoreSupported, ev.PanelExposed, ev.ClientCompatible, ev.LabValidated)
		}
		return nil

	case "mtu":
		if strings.TrimSpace(*profFlag) != "" {
			rec, err := st.GetLabProfileRevision(*profFlag, *revFlag)
			if err != nil {
				return err
			}
			rev, err := recordToProfileRevision(rec)
			if err != nil {
				return err
			}
			cfgMTU := 0
			if rev.Spec.WireGuardMTU != nil {
				cfgMTU = *rev.Spec.WireGuardMTU
			}
			ass := capability.AssessMTUCompatibility(rev.CoreFamily, rev.Protocol, rev.Transport, cfgMTU, *ipv6Flag, nil)
			if *asJSON {
				return writeJSONOut(out, ass)
			}
			fmt.Fprintf(out, "Profile %s@r%d MTU Assessment: verdict=%s ceiling=%d configured=%d reasons=%v\n",
				rev.ProfileID, rev.Revision, ass.Verdict, ass.RecommendedCeiling, ass.ConfiguredMTU, ass.Reasons)
			return nil
		}
		ctrls := capability.DefaultMTUControls()
		overheads := []capability.OverheadEstimate{
			capability.EstimateEncapsulationOverhead(*ipv6Flag, capability.ProtoVLESS, capability.TransTCP),
			capability.EstimateEncapsulationOverhead(*ipv6Flag, capability.ProtoVLESS, capability.TransXHTTP),
			capability.EstimateEncapsulationOverhead(*ipv6Flag, capability.ProtoHysteria2, capability.TransQUIC),
			capability.EstimateEncapsulationOverhead(*ipv6Flag, capability.ProtoWireGuard, capability.TransQUIC),
		}
		if *asJSON {
			return writeJSONOut(out, map[string]any{
				"universal_inbound_mtu_exists": false,
				"production_mutation_allowed":  false,
				"controls":                     ctrls,
				"encapsulation_overheads":      overheads,
			})
		}
		fmt.Fprintln(out, "MTU Capability Semantics (universal_inbound_mtu_exists=false, production_mutation_allowed=false):")
		for _, c := range ctrls {
			fmt.Fprintf(out, "  %s core=%s proto=%s scope=%s state=%s exists=%v\n",
				c.ControlID, c.CoreFamily, c.Protocol, c.Scope, c.State, c.ExistsInImplementation)
		}
		return nil

	default:
		return fmt.Errorf("unknown capability subcommand %q (want status|discover|matrix|mtu)", sub)
	}
}

func runAIOProfile(out io.Writer, args []string) error {
	const profUsage = "usage: clivpn profile <list|show|examples|create|validate|revoke> [flags]\n"
	sub := "list"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		rest = args[1:]
	}
	if isHelpArg(sub) {
		_, _ = io.WriteString(out, profUsage)
		return nil
	}
	fs := flag.NewFlagSet("aio profile "+sub, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgFlag := fs.String("config", "", "config path")
	asJSON := fs.Bool("json", false, "json output")
	idFlag := fs.String("id", "", "profile id")
	revFlag := fs.Int("rev", 1, "revision number")
	parentRevFlag := fs.Int("parent-rev", 0, "parent revision number")
	labelFlag := fs.String("label", "", "human label")
	coreFlag := fs.String("core", "xray", "core family (xray|sing-box)")
	coreVerFlag := fs.String("core-version", "1.8.24", "target core version")
	clientVerFlag := fs.String("client-version", "1.8.24", "target client version")
	protoFlag := fs.String("protocol", "VLESS", "protocol")
	transFlag := fs.String("transport", "XHTTP", "transport")
	secFlag := fs.String("security", "reality", "security mode")
	portFlag := fs.Int("port", 18443, "isolated lab listen port")
	credRefFlag := fs.String("credential-ref", "lab-secret://lab/default/client", "symbolic lab-secret:// ref")
	sniFlag := fs.String("server-name", "lab.local.test", "lab server_name")
	flowFlag := fs.String("flow", "", "optional TLS/Vision flow")
	wsPathFlag := fs.String("ws-path", "", "WebSocket path")
	grpcSvcFlag := fs.String("grpc-service-name", "", "gRPC service name")
	httpUpPathFlag := fs.String("httpupgrade-path", "", "HTTPUpgrade path")
	xhttpPathFlag := fs.String("xhttp-path", "", "XHTTP path")
	xhttpModeFlag := fs.String("xhttp-mode", "", "XHTTP mode")
	reasonFlag := fs.String("reason", "operator revoked", "revocation reason")
	if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(rest, map[string]bool{
		"config": true, "id": true, "rev": true, "parent-rev": true, "label": true,
		"core": true, "core-version": true, "client-version": true, "protocol": true,
		"transport": true, "security": true, "port": true, "credential-ref": true,
		"server-name": true, "flow": true, "ws-path": true, "grpc-service-name": true,
		"httpupgrade-path": true, "xhttp-path": true, "xhttp-mode": true, "reason": true,
	}), out, profUsage); err != nil || shown {
		return err
	}
	now := time.Now().UTC()

	if sub == "examples" {
		cfg, st, err := loadAIOConfigAndStore(*cfgFlag)
		if err != nil {
			_ = cfg
			// Allow viewing examples even if default config path doesn't exist when --config wasn't specified cleanly
		} else {
			defer st.Close()
		}
		profs, revs := profile.FixtureExamples(now)
		reg := capability.DefaultRegistry(now)
		reports := make([]profile.ValidationReport, 0, len(revs))
		for i := range revs {
			revs[i] = profile.RedactRevision(revs[i])
			reports = append(reports, profile.ValidateRevision(revs[i], reg, now))
		}
		if *asJSON {
			return writeJSONOut(out, map[string]any{
				"production_deployable": false,
				"profiles":              profs,
				"revisions":             revs,
				"validation_reports":    reports,
			})
		}
		for _, r := range reports {
			fmt.Fprintf(out, "%s@r%d valid=%v status=%s runtime_verified=%v deployable=%v\n",
				r.ProfileID, r.Revision, r.Valid, r.TargetStatus, r.RuntimeVerified, r.ProductionDeployable)
		}
		return nil
	}

	_, st, err := loadAIOConfigAndStore(*cfgFlag)
	if err != nil {
		return err
	}
	defer st.Close()

	switch sub {
	case "list":
		profs, err := st.ListLabProfiles()
		if err != nil {
			return err
		}
		if profs == nil {
			profs = []storage.LabProfileRecord{}
		}
		if *asJSON {
			return writeJSONOut(out, map[string]any{
				"production_deployable": false,
				"profiles":              profs,
			})
		}
		if len(profs) == 0 {
			_, _ = io.WriteString(out, formatEmptyListMessage("Laboratory profiles", "run 'clivpn profile examples' to inspect fixtures"))
			return nil
		}
		for _, p := range profs {
			fmt.Fprintf(out, "%s label=%q core=%s proto=%s/%s current_rev=%d status=%s\n",
				p.ProfileID, p.Label, p.CoreFamily, p.Protocol, p.Transport, p.CurrentRevision, p.Status)
		}
		return nil

	case "show":
		if *idFlag == "" {
			return fmt.Errorf("--id is required")
		}
		revs, err := st.ListLabProfileRevisions(*idFlag)
		if err != nil {
			return err
		}
		redacted := make([]profile.ProfileRevision, 0, len(revs))
		for _, rec := range revs {
			if rev, err := recordToProfileRevision(rec); err == nil {
				redacted = append(redacted, profile.RedactRevision(rev))
			}
		}
		if *asJSON {
			return writeJSONOut(out, map[string]any{
				"production_deployable": false,
				"revisions":             redacted,
			})
		}
		if len(redacted) == 0 {
			_, _ = io.WriteString(out, formatEmptyListMessage("Profile revisions", "no revisions found for "+*idFlag))
			return nil
		}
		for _, r := range redacted {
			fmt.Fprintf(out, "%s@r%d status=%s digest=%s core=%s/%s\n",
				r.ProfileID, r.Revision, r.Status, r.ConfigDigest, r.CoreFamily, r.CoreVersion)
		}
		return nil

	case "create":
		if strings.TrimSpace(*idFlag) == "" {
			return fmt.Errorf("--id is required")
		}
		rev := profile.NewImmutableRevision(profile.ProfileRevision{
			ProfileID:      strings.TrimSpace(*idFlag),
			Revision:       *revFlag,
			ParentRevision: *parentRevFlag,
			Label:          strings.TrimSpace(*labelFlag),
			CoreFamily:     capability.NormalizeCore(*coreFlag),
			CoreVersion:    strings.TrimSpace(*coreVerFlag),
			ClientVersion:  strings.TrimSpace(*clientVerFlag),
			Protocol:       capability.NormalizeProtocol(*protoFlag),
			Transport:      capability.NormalizeTransport(*transFlag),
			LabEnvironment: "isolated-local",
			CreatedSource:  "cli",
			SecretRefs:     []profile.SecretRef{{Name: "lab_cred", Ref: strings.TrimSpace(*credRefFlag)}},
			Spec: profile.ConfigSpec{
				Port:            *portFlag,
				Security:        strings.TrimSpace(*secFlag),
				ServerName:      strings.TrimSpace(*sniFlag),
				CredentialRef:   strings.TrimSpace(*credRefFlag),
				Flow:            strings.TrimSpace(*flowFlag),
				WSPath:          strings.TrimSpace(*wsPathFlag),
				GRPCServiceName: strings.TrimSpace(*grpcSvcFlag),
				HTTPUpgradePath: strings.TrimSpace(*httpUpPathFlag),
				XHTTPPath:       strings.TrimSpace(*xhttpPathFlag),
				XHTTPMode:       strings.TrimSpace(*xhttpModeFlag),
			},
		}, now)
		reg, _ := buildRegistryFromStore(st, now)
		rep := profile.ValidateRevision(rev, reg, now)
		if !rep.Valid {
			return fmt.Errorf("profile validation rejected creation: %s", strings.Join(rep.ReasonCodes, ", "))
		}
		payload, _ := json.Marshal(rev)
		if err := st.CreateLabProfileRevision(storage.LabProfileRevisionRecord{
			ProfileID:      rev.ProfileID,
			Revision:       rev.Revision,
			ParentRevision: rev.ParentRevision,
			Label:          rev.Label,
			CoreFamily:     string(rev.CoreFamily),
			CoreVersion:    rev.CoreVersion,
			ClientVersion:  rev.ClientVersion,
			Protocol:       string(rev.Protocol),
			Transport:      string(rev.Transport),
			SchemaVersion:  rev.SchemaVersion,
			ConfigDigest:   rev.ConfigDigest,
			LabEnvironment: rev.LabEnvironment,
			CreatedAt:      rev.CreatedAt,
			CreatedSource:  rev.CreatedSource,
			Status:         string(profile.StatusSchemaValidated),
			PayloadJSON:    string(payload),
		}); err != nil {
			return err
		}
		if *asJSON {
			return writeJSONOut(out, map[string]any{
				"production_deployable": false,
				"revision":              profile.RedactRevision(rev),
				"validation":            rep,
			})
		}
		fmt.Fprintf(out, "created immutable lab profile %s@r%d digest=%s status=%s deployable=false\n",
			rev.ProfileID, rev.Revision, rev.ConfigDigest, profile.StatusSchemaValidated)
		return nil

	case "validate":
		targetID := strings.TrimSpace(*idFlag)
		if targetID == "" && fs.NArg() > 0 {
			targetID = strings.TrimSpace(fs.Arg(0))
		}
		if targetID == "" {
			return fmt.Errorf("--id or positional profile_id is required")
		}
		rec, err := st.GetLabProfileRevision(targetID, *revFlag)
		if err != nil {
			return err
		}
		rev, err := recordToProfileRevision(rec)
		if err != nil {
			return err
		}
		reg, _ := buildRegistryFromStore(st, now)
		rep := profile.ValidateRevision(rev, reg, now)
		nextStatus := string(rep.TargetStatus)
		if !rec.Revoked && nextStatus != "" {
			_ = st.UpdateLabProfileRevisionStatus(rev.ProfileID, rev.Revision, nextStatus, now)
		}
		if *asJSON {
			return writeJSONOut(out, rep)
		}
		fmt.Fprintf(out, "%s@r%d valid=%v target=%s runtime_verified=%v deployable=false reasons=%v\n",
			rep.ProfileID, rep.Revision, rep.Valid, rep.TargetStatus, rep.RuntimeVerified, rep.ReasonCodes)
		return nil

	case "revoke":
		if strings.TrimSpace(*idFlag) == "" {
			return fmt.Errorf("--id is required")
		}
		if err := st.RevokeLabProfile(*idFlag, *reasonFlag, now); err != nil {
			return err
		}
		if *asJSON {
			return writeJSONOut(out, map[string]any{"profile_id": *idFlag, "status": "REVOKED", "reason": *reasonFlag})
		}
		fmt.Fprintf(out, "revoked lab profile %s (%s)\n", *idFlag, *reasonFlag)
		return nil

	default:
		return fmt.Errorf("unknown profile subcommand %q (want list|show|examples|create|validate|revoke)", sub)
	}
}

func runAIOLab(out io.Writer, args []string) error {
	const labUsage = "usage: clivpn lab <status|run|history|runtimes|doctor|inspect|pause|resume|recover|research> [flags]\n"
	sub := "status"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		rest = args[1:]
	}
	if isHelpArg(sub) {
		_, _ = io.WriteString(out, labUsage)
		return nil
	}
	if sub == "runtimes" || sub == "doctor" || sub == "inspect" || sub == "pause" || sub == "resume" || sub == "recover" || sub == "research" {
		return runAIOLabM4(out, sub, rest)
	}
	fs := flag.NewFlagSet("aio lab "+sub, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgFlag := fs.String("config", "", "config path")
	asJSON := fs.Bool("json", false, "json output")
	profFlag := fs.String("profile", "", "laboratory profile id")
	revFlag := fs.Int("rev", 1, "laboratory profile revision")
	runIDFlag := fs.String("run-id", "", "optional lab run id")
	fixtureURLFlag := fs.String("fixture-url", "", "loopback fixture endpoint url")
	fixtureTokenFlag := fs.String("fixture-token", "", "loopback fixture bearer token")
	epFlag := fs.String("endpoint-id", "ep-lab-local", "fixture endpoint id")
	startCheckFlag := fs.Bool("start-check", false, "run isolated core startup check")
	limitFlag := fs.Int("limit", 15, "history limit")
	if shown, err := parseFlagsOrHelp(fs, reorderFlagsAndPositional(rest, map[string]bool{
		"config": true, "profile": true, "rev": true, "run-id": true,
		"fixture-url": true, "fixture-token": true, "endpoint-id": true, "limit": true,
	}), out, labUsage); err != nil || shown {
		return err
	}
	cfg, st, err := loadAIOConfigAndStore(*cfgFlag)
	if err != nil {
		return err
	}
	defer st.Close()
	now := time.Now().UTC()

	switch sub {
	case "status":
		runs, _ := st.ListLabRuns(*profFlag, 10)
		payload := map[string]any{
			"lab_enabled":             cfg.Lab.Enabled,
			"mode":                    cfg.Lab.Mode,
			"allow_production_access": false,
			"operational_eligible":    false,
			"deployment_approved":     false,
			"recent_runs":             runs,
		}
		if *asJSON {
			return writeJSONOut(out, payload)
		}
		fmt.Fprintf(out, "Isolated Laboratory enabled=%v mode=%s allow_production_access=false runs=%d deployment_approved=false\n",
			cfg.Lab.Enabled, cfg.Lab.Mode, len(runs))
		return nil

	case "history":
		runs, err := st.ListLabRuns(*profFlag, *limitFlag)
		if err != nil {
			return err
		}
		if runs == nil {
			runs = []storage.LabRunRecord{}
		}
		if *asJSON {
			return writeJSONOut(out, map[string]any{
				"operational_eligible": false,
				"deployment_approved":  false,
				"runs":                 runs,
			})
		}
		if len(runs) == 0 {
			_, _ = io.WriteString(out, formatEmptyListMessage("Laboratory runs", "use 'clivpn lab run' to execute an isolated validation"))
			return nil
		}
		for _, r := range runs {
			fmt.Fprintf(out, "%s profile=%s@r%d status=%s kind=%s real_runtime=%v synthetic_fixture=%v cleanup=%v deployable=false\n",
				r.LabRunID, r.ProfileID, r.ProfileRevision, r.Status, r.ExecutionKind, r.RealRuntimeValidated, r.SyntheticFixturePassed, r.CleanupVerified)
		}
		return nil

	case "run":
		if !cfg.Lab.Enabled {
			return fmt.Errorf("isolated laboratory is disabled by default (set lab.enabled: true); no production access allowed")
		}
		if strings.TrimSpace(*profFlag) == "" {
			return fmt.Errorf("--profile is required")
		}
		rec, err := st.GetLabProfileRevision(*profFlag, *revFlag)
		if err != nil {
			return err
		}
		rev, err := recordToProfileRevision(rec)
		if err != nil {
			return err
		}
		reg, _ := buildRegistryFromStore(st, now)
		pol := lab.SandboxPolicy{
			Enabled:               cfg.Lab.Enabled,
			Mode:                  cfg.Lab.Mode,
			AllowProductionAccess: false,
			NoHostNetwork:         true,
			NoPrivileged:          true,
			AllowedWorkRoot:       cfg.Lab.WorkDir,
			AllowedDestinations:   []string{"127.0.0.1", "::1", "localhost"},
		}
		lim := lab.Limits{
			Timeout:           time.Duration(cfg.Lab.TimeoutSeconds) * time.Second,
			MaxConcurrentRuns: cfg.Lab.MaxConcurrentRuns,
			MaxArtifactBytes:  int64(cfg.Lab.MaxArtifactMB) << 20,
			MaxDownloadBytes:  int64(cfg.Lab.MaxDownloadMB) << 20,
			MaxUploadBytes:    int64(cfg.Lab.MaxUploadMB) << 20,
			MaxLogLines:       500,
		}
		runner, err := lab.NewRunner(pol, lim, reg)
		if err != nil {
			return err
		}
		runner.WithIsolationBackend(labBackendFromConfig(cfg))
		var binSpec capability.BinarySpec
		switch rev.CoreFamily {
		case capability.CoreXray:
			binSpec = capability.BinarySpec{CoreFamily: capability.CoreXray, Path: cfg.Capability.XrayBinaryPath, ExpectedSHA256: cfg.Capability.XrayExpectedSHA256}
		case capability.CoreSingBox:
			binSpec = capability.BinarySpec{CoreFamily: capability.CoreSingBox, Path: cfg.Capability.SingBoxBinaryPath, ExpectedSHA256: cfg.Capability.SingBoxExpectedSHA256}
		}
		runID := strings.TrimSpace(*runIDFlag)
		if runID == "" {
			runID = fmt.Sprintf("lab-%d", now.UnixNano())
		}
		ctx, cancel := context.WithTimeout(context.Background(), lim.Timeout)
		defer cancel()
		runRes, runErr := runner.Run(ctx, lab.RunRequest{
			LabRunID:          runID,
			ProfileRevision:   rev,
			CoreBinary:        binSpec,
			RunCoreStartCheck: *startCheckFlag,
			RunFixtureTest:    strings.TrimSpace(*fixtureURLFlag) != "",
			TargetURL:         strings.TrimSpace(*fixtureURLFlag),
			EndpointID:        strings.TrimSpace(*epFlag),
			FixtureToken:      strings.TrimSpace(*fixtureTokenFlag),
			ArtifactBaseDir:   cfg.Lab.WorkDir,
			ProductionRoots:   []string{cfg.Storage.DBPath, "/etc/clivpn", "/var/lib/clivpn", "/etc/x-ui"},
			Now:               now,
		})
		resJSON, _ := json.Marshal(runRes)
		stages := make([]storage.LabValidationStageRecord, 0, len(runRes.ValidationStages))
		for _, stg := range runRes.ValidationStages {
			stages = append(stages, storage.LabValidationStageRecord{
				LabRunID:      runRes.LabRunID,
				Stage:         string(stg.Stage),
				Outcome:       string(stg.Outcome),
				ExecutionKind: string(stg.ExecutionKind),
				Details:       stg.Details,
				Error:         stg.Error,
				DurationMs:    stg.DurationMs,
				StartedAt:     stg.StartedAt,
				CompletedAt:   stg.CompletedAt,
			})
		}
		_ = st.SaveLabRun(storage.LabRunRecord{
			LabRunID:               runRes.LabRunID,
			ProfileID:              runRes.ProfileID,
			ProfileRevision:        runRes.ProfileRevision,
			ConfigDigest:           runRes.ConfigDigest,
			Status:                 string(runRes.Status),
			ExecutionKind:          string(runRes.ExecutionKind),
			IsolationBackend:       runRes.IsolationBackend,
			RendererVersion:        runRes.RendererVersion,
			ServerConfigSHA256:     runRes.ServerConfigSHA256,
			ClientConfigSHA256:     runRes.ClientConfigSHA256,
			CoreFamily:             string(runRes.CoreFamily),
			CoreVersion:            runRes.CoreVersion,
			CoreBinarySHA256:       runRes.CoreBinarySHA256,
			RegistryRevision:       runRes.RegistryRevision,
			RealRuntimeValidated:   runRes.RealRuntimeValidated,
			SyntheticFixturePassed: runRes.SyntheticFixturePassed,
			OperationalEligible:    false,
			DeploymentApproved:     false,
			CleanupVerified:        runRes.CleanupVerified,
			FailureCategory:        runRes.FailureCategory,
			FailureReason:          runRes.FailureReason,
			Details:                runRes.Details,
			StartedAt:              runRes.StartedAt,
			CompletedAt:            runRes.CompletedAt,
			PayloadJSON:            string(resJSON),
			Stages:                 stages,
		})
		persistLabM4Details(st, runRes, now)
		if runErr == nil && runRes.RealRuntimeValidated {
			_ = st.UpdateLabProfileRevisionStatus(rev.ProfileID, rev.Revision, string(profile.StatusLabValidated), now)
		}
		if *asJSON {
			if jErr := writeJSONOut(out, runRes); jErr != nil {
				return jErr
			}
			return runErr
		}
		fmt.Fprintf(out, "lab_run=%s status=%s kind=%s real_runtime=%v synthetic_fixture=%v cleanup=%v operational_eligible=false deployment_approved=false\n",
			runRes.LabRunID, runRes.Status, runRes.ExecutionKind, runRes.RealRuntimeValidated, runRes.SyntheticFixturePassed, runRes.CleanupVerified)
		return runErr

	default:
		return fmt.Errorf("unknown lab subcommand %q (want status|run|history|runtimes|doctor|inspect|pause|resume|recover|research)", sub)
	}
}

func coreInventoryToRecord(inv capability.CoreInventory) storage.CoreInventoryRecord {
	return storage.CoreInventoryRecord{
		InventoryID:        inv.InventoryID,
		ComponentKind:      inv.ComponentKind,
		CoreFamily:         string(inv.CoreFamily),
		ComponentName:      inv.ComponentName,
		Version:            inv.Version,
		BinaryPath:         inv.BinaryPath,
		BinarySHA256:       inv.BinarySHA256,
		DigestVerified:     inv.DigestVerified,
		PanelVersion:       inv.PanelVersion,
		ClientVersion:      inv.ClientVersion,
		ExposedProtocols:   inv.ExposedProtocols,
		ExposedTransports:  inv.ExposedTransports,
		ExposedMCPTools:    inv.ExposedMCPTools,
		EvidenceSource:     string(inv.EvidenceSource),
		VerificationMethod: inv.VerificationMethod,
		Confidence:         inv.Confidence,
		Available:          inv.Available,
		UnavailableReason:  inv.UnavailableReason,
		DiscoveredAt:       inv.DiscoveredAt,
		ExpiresAt:          inv.ExpiresAt,
	}
}

func recordToProfileRevision(rec storage.LabProfileRevisionRecord) (profile.ProfileRevision, error) {
	var rev profile.ProfileRevision
	if err := json.Unmarshal([]byte(rec.PayloadJSON), &rev); err != nil {
		return profile.ProfileRevision{}, err
	}
	rev.Status = profile.Status(rec.Status)
	rev.Revoked = rec.Revoked
	rev.RevokedReason = rec.RevokedReason
	return rev, nil
}
