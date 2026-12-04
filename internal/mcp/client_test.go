package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// mockMCP simulates a 3x-ui MCP endpoint with configurable response mode.
type mockMCP struct {
	mode      string // "json" | "sse"
	session   string
	gotSess   string
	gotAuth   string
	gotAccept string
	lastBody  map[string]any
	status    int
}

func (m *mockMCP) handler(w http.ResponseWriter, r *http.Request) {
	m.gotAuth = r.Header.Get("Authorization")
	m.gotAccept = r.Header.Get("Accept")
	m.gotSess = r.Header.Get("Mcp-Session-Id")
	body, _ := io.ReadAll(r.Body)
	var req map[string]any
	_ = json.Unmarshal(body, &req)
	m.lastBody = req
	if m.status != 0 {
		w.WriteHeader(m.status)
		return
	}
	method, _ := req["method"].(string)
	if method == "notifications/initialized" {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if m.session != "" {
		w.Header().Set("Mcp-Session-Id", m.session)
	}
	var result string
	switch method {
	case "initialize":
		result = `{"protocolVersion":"2025-03-26","serverInfo":{"name":"3x-ui","version":"3.12.0"},"capabilities":{"tools":{}}}`
	case "tools/list":
		result = `{"tools":[{"name":"get_inbound","description":"Get inbound"},{"name":"update_inbound","description":"Update inbound"}]}`
	case "tools/call":
		result = `{"content":[{"type":"text","text":"{\"id\":1,\"port\":443}"}],"isError":false}`
	default:
		result = `{}`
	}
	id := req["id"]
	idJSON, _ := json.Marshal(id)
	rpc := `{"jsonrpc":"2.0","id":` + string(idJSON) + `,"result":` + result + `}`
	if m.mode == "sse" {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, "event: message\ndata: "+rpc+"\n\n")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	io.WriteString(w, rpc)
}

func TestMCPInitializeJSON(t *testing.T) {
	m := &mockMCP{mode: "json", session: "sess-abc"}
	srv := httptest.NewServer(http.HandlerFunc(m.handler))
	defer srv.Close()
	c := NewClient(srv.URL, "tok-123", srv.Client())
	res, err := c.Initialize(context.Background())
	if err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	if res.ProtocolVersion != "2025-03-26" {
		t.Errorf("protocolVersion = %q", res.ProtocolVersion)
	}
	if m.gotAuth != "Bearer tok-123" {
		t.Errorf("auth header = %q", m.gotAuth)
	}
	if !strings.Contains(m.gotAccept, "application/json") || !strings.Contains(m.gotAccept, "text/event-stream") {
		t.Errorf("accept header = %q", m.gotAccept)
	}
	if c.SessionID() != "sess-abc" {
		t.Errorf("session not persisted: %q", c.SessionID())
	}
}

func TestMCPSessionPersistence(t *testing.T) {
	m := &mockMCP{mode: "json", session: "sess-xyz"}
	srv := httptest.NewServer(http.HandlerFunc(m.handler))
	defer srv.Close()
	c := NewClient(srv.URL, "tok", srv.Client())
	if _, err := c.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ListTools(context.Background()); err != nil {
		t.Fatal(err)
	}
	if m.gotSess != "sess-xyz" {
		t.Errorf("second request did not carry session id: %q", m.gotSess)
	}
}

func TestMCPListToolsSSE(t *testing.T) {
	m := &mockMCP{mode: "sse"}
	srv := httptest.NewServer(http.HandlerFunc(m.handler))
	defer srv.Close()
	c := NewClient(srv.URL, "tok", srv.Client())
	if _, err := c.Initialize(context.Background()); err != nil {
		t.Fatalf("Initialize over SSE: %v", err)
	}
	tools, err := c.ListTools(context.Background())
	if err != nil {
		t.Fatalf("ListTools over SSE: %v", err)
	}
	if len(tools) != 2 || tools[0].Name != "get_inbound" {
		t.Errorf("tools = %+v", tools)
	}
}

func TestMCPCallTool(t *testing.T) {
	m := &mockMCP{mode: "json"}
	srv := httptest.NewServer(http.HandlerFunc(m.handler))
	defer srv.Close()
	c := NewClient(srv.URL, "tok", srv.Client())
	res, err := c.CallTool(context.Background(), "get_inbound", map[string]any{"id": 1})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if !strings.Contains(res.Text(), `"port":443`) {
		t.Errorf("result text = %q", res.Text())
	}
	params, _ := m.lastBody["params"].(map[string]any)
	if params["name"] != "get_inbound" {
		t.Errorf("tool name not sent: %+v", params)
	}
}

func TestMCPDisabledAndUnauthorized(t *testing.T) {
	for _, tc := range []struct {
		status int
		want   error
	}{
		{http.StatusNotFound, ErrDisabled},
		{http.StatusUnauthorized, ErrUnauthorized},
		{http.StatusForbidden, ErrUnauthorized},
	} {
		m := &mockMCP{status: tc.status}
		srv := httptest.NewServer(http.HandlerFunc(m.handler))
		c := NewClient(srv.URL, "tok", srv.Client())
		_, err := c.Initialize(context.Background())
		if !errors.Is(err, tc.want) {
			t.Errorf("status %d: err = %v, want %v", tc.status, err, tc.want)
		}
		srv.Close()
	}
}

func TestMCPToolError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		if req["method"] == "notifications/initialized" {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"boom"}],"isError":true}}`)
	}))
	defer srv.Close()
	c := NewClient(srv.URL, "tok", srv.Client())
	_, err := c.CallTool(context.Background(), "update_inbound", nil)
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Errorf("expected tool error containing boom, got %v", err)
	}
}
