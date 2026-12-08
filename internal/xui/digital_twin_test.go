package xui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestListInboundsNormalizedDigitalTwinMetadataReadOnly(t *testing.T) {
	var writes atomic.Int64
	const secretUUID = "11111111-2222-3333-4444-555555555555"
	const secretPrivKey = "PRIVATE-KEY-REALITY-SECRET-XYZ"
	const secretPassword = "super-secret-trojan-password"

	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "3x-ui", Value: "ok", Path: "/"})
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
	})
	mux.HandleFunc("/panel/api/inbounds/list", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writes.Add(1)
			http.Error(w, "writes forbidden", http.StatusMethodNotAllowed)
			return
		}
		payload := map[string]any{
			"success": true,
			"obj": []map[string]any{
				// 1. Object-form settings/streamSettings/sniffing + TLS cert + externalProxy with distinct advertised port.
				{
					"id":       1,
					"port":     2053,
					"listen":   "0.0.0.0",
					"protocol": "vless",
					"remark":   "Master Speed Edge",
					"tag":      "inbound-2053",
					"enable":   true,
					"up":       123456,
					"down":     654321,
					"total":    1073741824,
					"settings": map[string]any{
						"clients": []map[string]any{
							{"id": secretUUID, "enable": true},
							{"id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "enable": false},
						},
					},
					"streamSettings": map[string]any{
						"network":  "ws",
						"security": "tls",
						"externalProxy": []map[string]any{
							{"dest": "speed1.dgkkala.ir", "port": 8443},
							{"dest": "speed2.dgkkala1.ir", "port": 443},
						},
						"tlsSettings": map[string]any{
							"serverName": "cert-internal.dgkkala.ir",
							"alpn":       []string{"h2", "http/1.1"},
							"certificates": []map[string]any{
								{"domainName": "cert-alt.dgkkala.ir", "certificateFile": "/etc/ssl/crt.pem", "key": secretPrivKey},
							},
						},
						"wsSettings": map[string]any{
							"path":    "/ws-edge",
							"headers": map[string]any{"Host": "ws-host.dgkkala.ir"},
						},
					},
					"sniffing": map[string]any{"enabled": true},
				},
				// 2. Stringified JSON + Reality decoy target separate from public hostname + xhttp mode + trojan/password check.
				{
					"id":             2,
					"port":           8444,
					"listen":         "::",
					"protocol":       "vless",
					"remark":         "G1 Gaming Reality",
					"tag":            "inbound-8444",
					"enable":         true,
					"settings":       `{"clients":[{"id":"bbbbbbbb-1111-2222-3333-444444444444","password":"` + secretPassword + `","enable":true}]}`,
					"streamSettings": `{"network":"xhttp","security":"reality","realitySettings":{"target":"www.cloudflare.com:443","dest":"www.cloudflare.com:443","serverNames":["www.cloudflare.com","updates.cloudflare.com"],"privateKey":"` + secretPrivKey + `","shortIds":["abcd1234"]},"xhttpSettings":{"path":"/xh","mode":"packet-up","host":"xhttp.dgkkala.ir"}}`,
					"externalProxy":  `[{"dest":"game1.dgkkala.ir","port":443}]`,
					"sniffing":       `{"enabled":true}`,
				},
				// 3. Malformed streamSettings on one inbound should NOT discard sibling inbounds.
				{
					"id":             3,
					"port":           9001,
					"protocol":       "vmess",
					"remark":         "Broken Metadata Inbound",
					"enable":         false,
					"streamSettings": `"{not-valid-json`,
					"settings":       `{broken`,
				},
				// 4. Minimal inbound missing traffic counters & streamSettings.
				{
					"id":       4,
					"port":     9002,
					"protocol": "trojan",
					"remark":   "Minimal Disabled",
					"enable":   false,
				},
			},
		}
		_ = json.NewEncoder(w).Encode(payload)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c, err := NewClient(srv.URL, "", "admin", "pw")
	if err != nil {
		t.Fatalf("New client: %v", err)
	}
	if pid := c.PanelIdentity(); pid == "" || strings.Contains(pid, "pw") || strings.Contains(pid, "admin") {
		t.Fatalf("unexpected PanelIdentity %q", pid)
	}
	inbounds, err := c.ListInbounds()
	if err != nil {
		t.Fatalf("GetInbounds failed: %v", err)
	}
	if len(inbounds) != 4 {
		t.Fatalf("expected 4 inbounds (including partial/malformed), got %d", len(inbounds))
	}
	if writes.Load() != 0 {
		t.Fatalf("expected zero panel write requests, got %d", writes.Load())
	}

	// Verify Inbound 1 fields and strict separation between PublicHostnames, CertSNI, and TransportHost.
	i1 := inbounds[0]
	if i1.Port != 2053 || i1.AdvertisedPort != 8443 || len(i1.ExternalEndpoints) != 2 {
		t.Fatalf("inbound 1 port/endpoints mismatch: %+v", i1)
	}
	if !i1.ClientCountKnown || i1.ClientCount != 2 || i1.ActiveClientCount != 1 {
		t.Fatalf("inbound 1 client counts unexpected: %+v", i1)
	}
	if !i1.TrafficCountersKnown || i1.UpBytes != 123456 || i1.DownBytes != 654321 {
		t.Fatalf("inbound 1 traffic counters unexpected: %+v", i1)
	}
	if i1.CertSNI != "cert-internal.dgkkala.ir" || !i1.HasCertFile {
		t.Fatalf("inbound 1 cert metadata unexpected: sni=%q hasFile=%v", i1.CertSNI, i1.HasCertFile)
	}
	if i1.TransportHost != "ws-host.dgkkala.ir" || i1.TransportPath != "/ws-edge" {
		t.Fatalf("inbound 1 ws transport metadata unexpected: host=%q path=%q", i1.TransportHost, i1.TransportPath)
	}
	for _, h := range i1.PublicHostnames {
		if h == "cert-internal.dgkkala.ir" || h == "ws-host.dgkkala.ir" {
			t.Fatalf("cert or transport host leaked into PublicHostnames: %v", i1.PublicHostnames)
		}
	}

	// Verify Inbound 2 stringified JSON + Reality decoy NOT confused with public hostname.
	i2 := inbounds[1]
	if i2.Transport != "xhttp" || i2.TransportMode != "packet-up" || i2.TransportHost != "xhttp.dgkkala.ir" || i2.Security != "reality" {
		t.Fatalf("inbound 2 stringified stream metadata mismatch: %+v", i2)
	}
	if i2.AdvertisedPort != 443 || i2.Port != 8444 {
		t.Fatalf("inbound 2 advertised vs listener port mismatch: adv=%d port=%d", i2.AdvertisedPort, i2.Port)
	}
	if i2.RealityTarget != "www.cloudflare.com:443" || len(i2.RealityServerNames) != 2 {
		t.Fatalf("inbound 2 reality decoy mismatch: target=%q snames=%v", i2.RealityTarget, i2.RealityServerNames)
	}
	for _, h := range i2.PublicHostnames {
		if strings.Contains(h, "cloudflare.com") {
			t.Fatalf("reality decoy target must not become public hostname: %v", i2.PublicHostnames)
		}
	}

	// Verify Inbound 3 & 4 partial/malformed isolation.
	i3 := inbounds[2]
	if !i3.MetadataIncomplete || len(i3.ParseWarnings) < 2 {
		t.Fatalf("expected MetadataIncomplete + warnings on malformed inbound, got %+v", i3)
	}
	i4 := inbounds[3]
	if i4.TrafficCountersKnown || i4.ClientCountKnown || !i4.MetadataIncomplete {
		t.Fatalf("expected missing counters/stream flagged cleanly on inbound 4, got %+v", i4)
	}

	// Ensure normalized Inbound structs contain zero raw credential secrets when serialized.
	rawOut, _ := json.Marshal(inbounds)
	sOut := string(rawOut)
	for _, secret := range []string{secretUUID, secretPrivKey, secretPassword} {
		if strings.Contains(sOut, secret) {
			t.Fatalf("secret %q leaked into normalized Inbound struct JSON!", secret)
		}
	}
}
