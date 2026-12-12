package xui

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func inboundObj() []map[string]any {
	return []map[string]any{
		{"id": 1, "port": 443, "protocol": "vless", "tag": "direct-reality", "remark": "", "enable": true,
			"streamSettings": `{"network":"tcp","security":"reality"}`},
		{"id": 2, "port": 8443, "protocol": "vless", "tag": "direct-ws", "remark": "", "enable": true,
			"streamSettings": `{"network":"ws","security":"tls"}`},
		{"id": 3, "port": 2087, "protocol": "trojan", "tag": "relay-hop", "remark": "", "enable": true,
			"streamSettings": `{"network":"grpc","security":"tls"}`},
		{"id": 4, "port": 9999, "protocol": "vmess", "tag": "disabled", "remark": "", "enable": false,
			"streamSettings": `{"network":"tcp","security":"none"}`},
	}
}

// mockPanel builds a v3.12-style panel. slim=false omits the /slim endpoint
// (404) to exercise the fallback path.
func mockPanel(t *testing.T, requireToken string, slim bool) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	authOK := func(r *http.Request) bool {
		if requireToken != "" {
			return r.Header.Get("Authorization") == "Bearer "+requireToken
		}
		c, err := r.Cookie("3x-ui")
		return err == nil && c.Value == "session"
	}
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("username") != "admin" || r.FormValue("password") != "secret" {
			json.NewEncoder(w).Encode(map[string]any{"success": false, "msg": "bad credentials"})
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "3x-ui", Value: "session"})
		json.NewEncoder(w).Encode(map[string]any{"success": true})
	})
	listHandler := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if !authOK(r) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"success": true, "obj": inboundObj()})
	}
	if slim {
		mux.HandleFunc("/panel/api/inbounds/list/slim", listHandler)
	}
	mux.HandleFunc("/panel/api/inbounds/list", listHandler)
	nodesHandler := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if !authOK(r) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"success": true, "obj": []map[string]any{
			{"id": 2, "name": "node-2", "address": "203.0.113.10:2053", "online": true},
		}})
	}
	mux.HandleFunc("/panel/api/nodes/list", nodesHandler)
	mux.HandleFunc("/panel/api/nodes", nodesHandler)
	mux.HandleFunc("/panel/api/mcp", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26"}}`))
	})
	return httptest.NewServer(mux)
}

func TestExcludeFromSubIsParsedOnlyWhenActuallyPresent(t *testing.T) {
	mux := http.NewServeMux()
	handler := func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"success": true, "obj": []map[string]any{
			{"id": 1, "port": 1001, "protocol": "vless", "remark": "a", "enable": true, "exclude_from_sub": 1,
				"streamSettings": map[string]any{"network": "tcp", "security": "none"}},
			{"id": 2, "port": 1002, "protocol": "vless", "remark": "b", "enable": true, "excludeFromSub": true,
				"streamSettings": map[string]any{"network": "tcp", "security": "none"}},
			{"id": 3, "port": 1003, "protocol": "vless", "remark": "c", "enable": true,
				"streamSettings": map[string]any{"network": "tcp", "security": "none"}},
			{"id": 4, "port": 1004, "protocol": "vless", "remark": "d", "enable": true, "exclude_from_sub": "false",
				"streamSettings": map[string]any{"network": "tcp", "security": "none"}},
			{"id": 5, "port": 1005, "protocol": "vless", "remark": "e", "enable": true,
				"settings":       map[string]any{"exclude_from_sub": true, "clients": []any{}},
				"streamSettings": map[string]any{"network": "tcp", "security": "none"}},
		}})
	}
	mux.HandleFunc("/panel/api/inbounds/list/slim", handler)
	mux.HandleFunc("/panel/api/inbounds/list", handler)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c, _ := NewClient(srv.URL, "tok", "", "")
	inbs, err := c.ListInbounds()
	if err != nil {
		t.Fatal(err)
	}
	if len(inbs) != 5 {
		t.Fatalf("got %d inbounds", len(inbs))
	}
	if !inbs[0].ExcludeFromSubKnown || !inbs[0].ExcludeFromSub {
		t.Fatalf("numeric 1 must be known true: %+v", inbs[0])
	}
	if !inbs[1].ExcludeFromSubKnown || !inbs[1].ExcludeFromSub {
		t.Fatalf("camelCase true must be known true: %+v", inbs[1])
	}
	if inbs[2].ExcludeFromSubKnown {
		t.Fatalf("absent field must stay unknown, never guessed false: %+v", inbs[2])
	}
	if !inbs[3].ExcludeFromSubKnown || inbs[3].ExcludeFromSub {
		t.Fatalf("string false must be known false: %+v", inbs[3])
	}
	if !inbs[4].ExcludeFromSubKnown || !inbs[4].ExcludeFromSub {
		t.Fatalf("settings fallback must be known true: %+v", inbs[4])
	}
}

func TestSlimEndpointPreferred(t *testing.T) {
	var hitSlim, hitFull bool
	mux := http.NewServeMux()
	mux.HandleFunc("/panel/api/inbounds/list/slim", func(w http.ResponseWriter, r *http.Request) {
		hitSlim = true
		if r.Method != http.MethodGet {
			t.Errorf("slim must be GET, got %s", r.Method)
		}
		json.NewEncoder(w).Encode(map[string]any{"success": true, "obj": inboundObj()})
	})
	mux.HandleFunc("/panel/api/inbounds/list", func(w http.ResponseWriter, r *http.Request) {
		hitFull = true
		json.NewEncoder(w).Encode(map[string]any{"success": true, "obj": inboundObj()})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c, _ := NewClient(srv.URL, "tok", "", "")
	inbs, err := c.ListInbounds()
	if err != nil || len(inbs) != 4 {
		t.Fatalf("inbounds: %v %v", inbs, err)
	}
	if !hitSlim || hitFull {
		t.Fatalf("slim=%v full=%v: slim must be preferred", hitSlim, hitFull)
	}
}

func TestSlim404FallsBackToFullList(t *testing.T) {
	srv := mockPanel(t, "tok123", false) // no /slim route -> 404
	defer srv.Close()
	c, _ := NewClient(srv.URL, "tok123", "", "")
	inbs, err := c.ListInbounds()
	if err != nil {
		t.Fatal(err)
	}
	if len(inbs) != 4 {
		t.Fatalf("fallback must return full list, got %d", len(inbs))
	}
	if inbs[0].Transport != "tcp" || inbs[0].Security != "reality" || !inbs[0].Direct {
		t.Fatalf("inbound 1 wrong: %+v", inbs[0])
	}
	if inbs[1].Transport != "ws" || inbs[1].Security != "tls" {
		t.Fatalf("inbound 2 wrong: %+v", inbs[1])
	}
	if inbs[2].Direct || inbs[3].Direct {
		t.Fatal("relay/disabled inbounds must not be Direct")
	}
}

func TestCustomBasepathPreserved(t *testing.T) {
	var gotPath string
	mux := http.NewServeMux()
	mux.HandleFunc("/mysecretpath/panel/api/inbounds/list/slim", func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		json.NewEncoder(w).Encode(map[string]any{"success": true, "obj": inboundObj()})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c, _ := NewClient(srv.URL+"/mysecretpath/", "tok", "", "")
	if _, err := c.ListInbounds(); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/mysecretpath/panel/api/inbounds/list/slim" {
		t.Fatalf("basepath lost: %s", gotPath)
	}
}

func TestSessionLogin(t *testing.T) {
	srv := mockPanel(t, "", true)
	defer srv.Close()
	c, _ := NewClient(srv.URL, "", "admin", "secret")
	if err := c.Login(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ListInbounds(); err != nil {
		t.Fatalf("session auth failed: %v", err)
	}
	bad, _ := NewClient(srv.URL, "", "admin", "wrong")
	if err := bad.Login(); err == nil {
		t.Fatal("bad credentials must fail")
	}
}

func TestNodesGETAndFallbacks(t *testing.T) {
	srv := mockPanel(t, "tok123", true)
	defer srv.Close()
	c, _ := NewClient(srv.URL, "tok123", "", "")
	nodes, err := c.ListNodes()
	if err != nil || len(nodes) != 1 || nodes[0].ID != "2" || !nodes[0].Online {
		t.Fatalf("nodes wrong: %+v %v", nodes, err)
	}

	// Only legacy /panel/api/nodes exists.
	mux := http.NewServeMux()
	mux.HandleFunc("/panel/api/nodes", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"success": true, "obj": []map[string]any{{"id": 5, "name": "n5"}}})
	})
	srv2 := httptest.NewServer(mux)
	defer srv2.Close()
	c2, _ := NewClient(srv2.URL, "tok", "", "")
	nodes2, err := c2.ListNodes()
	if err != nil || len(nodes2) != 1 || nodes2[0].ID != "5" {
		t.Fatalf("legacy nodes fallback failed: %+v %v", nodes2, err)
	}

	// Neither exists -> empty slice.
	srv3 := httptest.NewServer(http.NewServeMux())
	defer srv3.Close()
	c3, _ := NewClient(srv3.URL, "tok", "", "")
	nodes3, err := c3.ListNodes()
	if err != nil || len(nodes3) != 0 {
		t.Fatalf("single-node panel must yield empty list: %+v %v", nodes3, err)
	}
}

func TestMCPInitializeRequestAndStatuses(t *testing.T) {
	var gotMethod, gotAuth, gotCT, gotAccept, gotBody string
	mux := http.NewServeMux()
	mux.HandleFunc("/panel/api/mcp", func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotAuth = r.Header.Get("Authorization")
		gotCT = r.Header.Get("Content-Type")
		gotAccept = r.Header.Get("Accept")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","capabilities":{}}}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c, _ := NewClient(srv.URL, "tok123", "", "")
	if st := c.MCPStatus(); st != "enabled" {
		t.Fatalf("status = %s, want enabled", st)
	}
	if gotMethod != "POST" || gotAuth != "Bearer tok123" || gotCT != "application/json" || gotAccept != "application/json, text/event-stream" {
		t.Fatalf("bad MCP request: %s %s %s %s", gotMethod, gotAuth, gotCT, gotAccept)
	}
	var rpc map[string]any
	if err := json.Unmarshal([]byte(gotBody), &rpc); err != nil {
		t.Fatalf("body not JSON-RPC: %s", gotBody)
	}
	if rpc["method"] != "initialize" || rpc["jsonrpc"] != "2.0" {
		t.Fatalf("bad initialize body: %s", gotBody)
	}
	if !strings.Contains(gotBody, `"protocolVersion":"2025-03-26"`) || !strings.Contains(gotBody, `"name":"clivpn"`) {
		t.Fatalf("missing initialize params: %s", gotBody)
	}
	if !c.MCPHealth() {
		t.Fatal("MCPHealth must be true when enabled")
	}
}

func TestMCPDisabledAndUnauthorized(t *testing.T) {
	for _, tc := range []struct {
		code int
		want string
	}{
		{http.StatusNotFound, "disabled"},
		{http.StatusUnauthorized, "unauthorized"},
		{http.StatusForbidden, "unauthorized"},
		{http.StatusInternalServerError, "error"},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.code)
		}))
		c, _ := NewClient(srv.URL, "tok", "", "")
		if got := c.MCPStatus(); got != tc.want {
			t.Errorf("HTTP %d: status = %s, want %s", tc.code, got, tc.want)
		}
		srv.Close()
	}
}

func TestMCPSSEAccepted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Write([]byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n"))
	}))
	defer srv.Close()
	c, _ := NewClient(srv.URL, "tok", "", "")
	if st := c.MCPStatus(); st != "enabled" {
		t.Fatalf("SSE response must count as enabled, got %s", st)
	}
}

// TestStreamSettingsObjectForm covers live 3x-ui v3.12.0 /slim, which returns
// streamSettings as a nested JSON object (not a stringified string).
func TestStreamSettingsObjectForm(t *testing.T) {
	obj := []map[string]any{
		{"id": 1, "port": 443, "protocol": "vless", "tag": "direct-reality", "enable": true,
			"streamSettings": map[string]any{"network": "tcp", "security": "reality"}},
		{"id": 2, "port": 8443, "protocol": "vless", "tag": "direct-ws", "enable": true,
			"streamSettings": map[string]any{"network": "ws", "security": "tls"}},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"success": true, "obj": obj})
	}))
	defer srv.Close()
	c, _ := NewClient(srv.URL, "tok", "", "")
	inbs, err := c.ListInbounds()
	if err != nil || len(inbs) != 2 {
		t.Fatalf("object form: %v %v", inbs, err)
	}
	if inbs[0].Transport != "tcp" || inbs[0].Security != "reality" {
		t.Errorf("inbound 1 object form wrong: %+v", inbs[0])
	}
	if inbs[1].Transport != "ws" || inbs[1].Security != "tls" {
		t.Errorf("inbound 2 object form wrong: %+v", inbs[1])
	}
}

// TestStreamSettingsStringForm covers the older /list stringified JSON form.
func TestStreamSettingsStringForm(t *testing.T) {
	obj := []map[string]any{
		{"id": 1, "port": 443, "protocol": "vless", "tag": "d", "enable": true,
			"streamSettings": `{"network":"grpc","security":"tls"}`},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"success": true, "obj": obj})
	}))
	defer srv.Close()
	c, _ := NewClient(srv.URL, "tok", "", "")
	inbs, err := c.ListInbounds()
	if err != nil || len(inbs) != 1 {
		t.Fatalf("string form: %v %v", inbs, err)
	}
	if inbs[0].Transport != "grpc" || inbs[0].Security != "tls" {
		t.Errorf("string form wrong: %+v", inbs[0])
	}
}

func TestParseStreamSettingsBothForms(t *testing.T) {
	cases := []struct {
		name              string
		raw               string
		network, security string
	}{
		{"object", `{"network":"ws","security":"tls"}`, "ws", "tls"},
		{"string", `"{\"network\":\"tcp\",\"security\":\"reality\"}"`, "tcp", "reality"},
		{"empty", ``, "", ""},
		{"null", `null`, "", ""},
		{"empty string", `""`, "", ""},
		{"garbage", `12345`, "", ""},
		{"partial object", `{"network":"xhttp"}`, "xhttp", ""},
	}
	for _, c := range cases {
		n, s := parseStreamSettings(json.RawMessage(c.raw))
		if n != c.network || s != c.security {
			t.Errorf("%s: got (%q,%q) want (%q,%q)", c.name, n, s, c.network, c.security)
		}
	}
}

func TestSlimMetadataGapUpgradesToFullList(t *testing.T) {
	mux := http.NewServeMux()
	slimHits, fullHits := 0, 0
	mux.HandleFunc("/panel/api/inbounds/list/slim", func(w http.ResponseWriter, _ *http.Request) {
		slimHits++
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "obj": []map[string]any{
			{"id": 1, "port": 2053, "protocol": "vless", "remark": "edge", "enable": true},
		}})
	})
	mux.HandleFunc("/panel/api/inbounds/list", func(w http.ResponseWriter, _ *http.Request) {
		fullHits++
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "obj": []map[string]any{
			{"id": 1, "port": 2053, "protocol": "vless", "remark": "edge", "enable": true,
				"streamSettings": map[string]any{
					"network": "ws", "security": "tls",
					"externalProxy": []map[string]any{{"dest": "edge.example.com", "port": 8443}},
					"tlsSettings":   map[string]any{"serverName": "cert.example.com"},
				}},
		}})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c, _ := NewClient(srv.URL, "tok", "", "")
	inbs, err := c.ListInbounds()
	if err != nil || len(inbs) != 1 {
		t.Fatalf("inbounds: %+v err=%v", inbs, err)
	}
	if slimHits != 1 || fullHits != 1 {
		t.Fatalf("expected one slim and one full request, got slim=%d full=%d", slimHits, fullHits)
	}
	if inbs[0].AdvertisedPort != 8443 || len(inbs[0].PublicHostnames) != 1 || inbs[0].PublicHostnames[0] != "edge.example.com" {
		t.Fatalf("slim metadata was not upgraded from the full list: %+v", inbs[0])
	}
	if inbs[0].CertSNI != "cert.example.com" || inbs[0].MetadataIncomplete {
		t.Fatalf("certificate metadata must be complete: %+v", inbs[0])
	}
}

func TestPanelNodeAssociationMetadataParsed(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/panel/api/inbounds/list/slim", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "obj": []map[string]any{
			{"id": 1, "port": 443, "protocol": "vless", "nodeId": 2, "streamSettings": map[string]any{"network": "tcp", "security": "reality"}},
			{"id": 2, "port": 443, "protocol": "vless", "node": map[string]any{"id": "node-3"}, "streamSettings": map[string]any{"network": "tcp", "security": "reality"}},
			{"id": 3, "port": 443, "protocol": "vless", "streamSettings": map[string]any{"network": "tcp", "security": "reality"}},
			{"id": 4, "port": 443, "protocol": "vless", "nodeId": nil, "streamSettings": map[string]any{"network": "tcp", "security": "reality"}},
		}})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c, _ := NewClient(srv.URL, "tok", "", "")
	inbs, err := c.ListInbounds()
	if err != nil || len(inbs) != 4 {
		t.Fatalf("inbounds: %+v err=%v", inbs, err)
	}
	if inbs[0].PanelNodeID != "2" || inbs[1].PanelNodeID != "node-3" || inbs[2].PanelNodeID != "" {
		t.Fatalf("unexpected node metadata: %q %q %q", inbs[0].PanelNodeID, inbs[1].PanelNodeID, inbs[2].PanelNodeID)
	}
	if inbs[0].NodeAssociation != NodeAssociationValue || inbs[1].NodeAssociation != NodeAssociationValue {
		t.Fatalf("expected explicit node values: %+v", inbs)
	}
	if inbs[2].NodeAssociation != NodeAssociationMissing {
		t.Fatalf("absent metadata must be reported as missing: %+v", inbs[2])
	}
	if inbs[3].NodeAssociation != NodeAssociationNull {
		t.Fatalf("explicit null must be distinct from missing: %+v", inbs[3])
	}
}

func TestMalformedNodeListIsAnErrorNotEmptyInventory(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`this is not json`))
	}))
	defer srv.Close()
	c, _ := NewClient(srv.URL, "tok", "", "")
	if _, err := c.ListNodes(); err == nil {
		t.Fatal("a malformed node list must not look like a single-node panel")
	}
}
