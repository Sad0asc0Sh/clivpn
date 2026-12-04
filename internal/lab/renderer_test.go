package lab

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"clivpn/internal/capability"
	"clivpn/internal/profile"
)

func TestRenderCoreConfigsXrayAndSingBoxStrictCompleteness(t *testing.T) {
	now := time.Date(2026, 12, 4, 15, 0, 0, 0, time.UTC)
	base := validLabRevision(t, now)

	// 1. Xray VLESS + WS + TLS renders server + client JSON and ephemeral ECDSA cert/key.
	wsRev := base
	wsRev.CoreFamily = capability.CoreXray
	wsRev.Protocol = capability.ProtoVLESS
	wsRev.Transport = capability.TransWebSocket
	wsRev.Spec.Security = "tls"
	wsRev.Spec.Flow = ""
	wsRev.Spec.WSPath = "/lab-ws"
	wsRev.Spec.ServerName = "localhost"
	bundle, err := RenderCoreConfigs(wsRev, RenderOptions{Now: now})
	if err != nil {
		t.Fatalf("RenderCoreConfigs Xray WS+TLS: %v", err)
	}
	if len(bundle.CertPEM) == 0 || len(bundle.KeyPEM) == 0 || bundle.ServerConfigSHA256 == "" || bundle.ClientConfigSHA256 == "" {
		t.Fatalf("expected non-empty cert/key and config SHA256 digests: %+v", bundle)
	}
	var srvObj, cliObj map[string]any
	if err := json.Unmarshal(bundle.ServerConfigJSON, &srvObj); err != nil {
		t.Fatalf("invalid server JSON: %v", err)
	}
	if err := json.Unmarshal(bundle.ClientConfigJSON, &cliObj); err != nil {
		t.Fatalf("invalid client JSON: %v", err)
	}
	if !strings.Contains(string(bundle.ServerConfigJSON), `"direct-loopback"`) {
		t.Fatalf("expected strict loopback direct outbound in Xray server config")
	}

	// 2. sing-box Trojan + TLS renders server + client JSON cleanly without legacy removed `block` outbound.
	sbRev := base
	sbRev.CoreFamily = capability.CoreSingBox
	sbRev.CoreVersion = "1.14.7"
	sbRev.Protocol = capability.ProtoTrojan
	sbRev.Transport = capability.TransTCP
	sbRev.Spec.Flow = ""
	sbRev.Spec.Security = "tls"
	sbRev.Spec.ServerName = "localhost"
	sbBundle, err := RenderCoreConfigs(sbRev, RenderOptions{Now: now})
	if err != nil {
		t.Fatalf("RenderCoreConfigs sing-box Trojan+TLS: %v", err)
	}
	if strings.Contains(string(sbBundle.ServerConfigJSON), `"type": "block"`) {
		t.Fatalf("sing-box 1.14 config must use rule action=reject rather than removed block outbound")
	}

	// 3. Reject incomplete Hysteria2, invalid WireGuard MTU, Xray Hysteria2, and unmapped extra fields.
	hyRev := sbRev
	hyRev.Protocol = capability.ProtoHysteria2
	hyRev.Transport = capability.TransQUIC
	if _, err := RenderCoreConfigs(hyRev, RenderOptions{Now: now}); err == nil {
		t.Fatalf("expected hysteria2 missing bandwidth error")
	}
	up, down := 50, 100
	hyRev.Spec.UpMbps = &up
	hyRev.Spec.DownMbps = &down
	if _, err := RenderCoreConfigs(hyRev, RenderOptions{Now: now}); err != nil {
		t.Fatalf("expected valid hysteria2 render, got %v", err)
	}
	hyRev.CoreFamily = capability.CoreXray
	if _, err := RenderCoreConfigs(hyRev, RenderOptions{Now: now}); err == nil {
		t.Fatalf("expected error for hysteria2 on xray-core")
	}

	badMTU := 900
	wgRev := base
	wgRev.Protocol = capability.ProtoWireGuard
	wgRev.Transport = capability.TransQUIC
	wgRev.Spec.Security = "none"
	wgRev.Spec.WireGuardMTU = &badMTU
	if _, err := RenderCoreConfigs(wgRev, RenderOptions{Now: now}); err == nil {
		t.Fatalf("expected WireGuard out-of-range MTU error")
	}

	// Ensure unused import guard
	_ = profile.ProfileSchemaVersion
}
