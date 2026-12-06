// Package xui is a read-only client for the MHSanaei/3x-ui REST API
// (v3.12.0+). It never mutates panel state.
package xui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"time"
)

// Inbound is the normalized view of one 3x-ui inbound.
type Inbound struct {
	ID        int    `json:"id"`
	Port      uint16 `json:"port"`
	Protocol  string `json:"protocol"`  // vless/vmess/trojan/shadowsocks/wireguard/hysteria2
	Transport string `json:"transport"` // tcp/ws/httpupgrade/xhttp/grpc/quic
	Security  string `json:"security"`  // tls/reality/none
	Tag       string `json:"tag"`
	Remark    string `json:"remark"`
	Enable    bool   `json:"enable"`
	Direct    bool   `json:"direct"`
}

// Node is one connected 3x-ui node (multi-node panels).
type Node struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Addr   string `json:"address"`
	Online bool   `json:"online"`
}

type Client struct {
	baseURL string
	token   string
	user    string
	pass    string
	hc      *http.Client
}

func NewClient(baseURL, apiToken, username, password string) (*Client, error) {
	if _, err := url.Parse(baseURL); err != nil {
		return nil, fmt.Errorf("invalid panel URL: %w", err)
	}
	jar, _ := cookiejar.New(nil)
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		token:   apiToken,
		user:    username,
		pass:    password,
		hc:      &http.Client{Timeout: 15 * time.Second, Jar: jar},
	}, nil
}

// Login authenticates via session login when no API token is configured.
func (c *Client) Login() error {
	if c.token != "" {
		return nil
	}
	form := url.Values{"username": {c.user}, "password": {c.pass}}
	resp, err := c.hc.PostForm(c.baseURL+"/login", form)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var r struct {
		Success bool   `json:"success"`
		Msg     string `json:"msg"`
	}
	if err := json.Unmarshal(body, &r); err != nil || !r.Success {
		return fmt.Errorf("3x-ui login failed: %s", strings.TrimSpace(string(body)))
	}
	return nil
}

func (c *Client) do(method, path string) ([]byte, error) {
	req, err := http.NewRequest(method, c.baseURL+path, nil)
	if err != nil {
		return nil, err
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s %s: HTTP %d", method, path, resp.StatusCode)
	}
	return body, nil
}

type apiEnvelope struct {
	Success bool            `json:"success"`
	Msg     string          `json:"msg"`
	Obj     json.RawMessage `json:"obj"`
}

// ListInbounds fetches all inbounds and normalizes transport/security.
// v3.12.0+: GET /panel/api/inbounds/list/slim first (no huge client lists),
// falling back to GET /panel/api/inbounds/list when /slim is unavailable.
func (c *Client) ListInbounds() ([]Inbound, error) {
	body, err := c.do("GET", "/panel/api/inbounds/list/slim")
	if err != nil && strings.Contains(err.Error(), "HTTP 404") {
		body, err = c.do("GET", "/panel/api/inbounds/list")
	}
	if err != nil {
		return nil, err
	}
	var env apiEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, fmt.Errorf("inbounds decode: %w", err)
	}
	if !env.Success {
		return nil, fmt.Errorf("inbounds api: %s", env.Msg)
	}
	var raw []struct {
		ID             int             `json:"id"`
		Port           uint16          `json:"port"`
		Protocol       string          `json:"protocol"`
		StreamSettings json.RawMessage `json:"streamSettings"`
		Tag            string          `json:"tag"`
		Remark         string          `json:"remark"`
		Enable         bool            `json:"enable"`
	}
	if err := json.Unmarshal(env.Obj, &raw); err != nil {
		return nil, fmt.Errorf("inbounds obj: %w", err)
	}
	out := make([]Inbound, 0, len(raw))
	for _, r := range raw {
		i := Inbound{
			ID: r.ID, Port: r.Port, Protocol: strings.ToLower(r.Protocol),
			Tag: r.Tag, Remark: r.Remark, Enable: r.Enable,
			Transport: "tcp", Security: "none",
		}
		network, security := parseStreamSettings(r.StreamSettings)
		if network != "" {
			i.Transport = strings.ToLower(network)
		}
		if security != "" {
			i.Security = strings.ToLower(security)
		}
		i.Direct = isDirect(i)
		out = append(out, i)
	}
	return out, nil
}

// parseStreamSettings handles both forms returned by 3x-ui:
//   - v3.12.0 /slim: a JSON object {"network":"...","security":"..."}
//   - older /list:   a stringified JSON string "{\"network\":...}"
//
// It returns empty strings when absent or unparseable.
func parseStreamSettings(raw json.RawMessage) (network, security string) {
	raw = json.RawMessage(strings.TrimSpace(string(raw)))
	if len(raw) == 0 || string(raw) == "null" {
		return "", ""
	}
	var ss struct {
		Network  string `json:"network"`
		Security string `json:"security"`
	}
	switch raw[0] {
	case '"':
		var s string
		if json.Unmarshal(raw, &s) != nil {
			return "", ""
		}
		if json.Unmarshal([]byte(s), &ss) != nil {
			return "", ""
		}
	case '{':
		if json.Unmarshal(raw, &ss) != nil {
			return "", ""
		}
	default:
		return "", ""
	}
	return ss.Network, ss.Security
}

// isDirect tags an inbound as a Direct connection endpoint. Phase 1
// heuristic: enabled inbounds are Direct unless their tag/remark marks them
// as relay/chained/proxy hops.
func isDirect(i Inbound) bool {
	label := strings.ToLower(i.Tag + " " + i.Remark)
	for _, marker := range []string{"relay", "chain", "bridge", "proxy-hop"} {
		if strings.Contains(label, marker) {
			return false
		}
	}
	return i.Enable
}

// ListNodes fetches connected 3x-ui nodes via GET /panel/api/nodes/list,
// falling back to GET /panel/api/nodes. Panels without a nodes API
// (single-node installs) return an empty list, not an error.
func (c *Client) ListNodes() ([]Node, error) {
	body, err := c.do("GET", "/panel/api/nodes/list")
	if err != nil && (strings.Contains(err.Error(), "HTTP 404") || strings.Contains(err.Error(), "HTTP 405")) {
		body, err = c.do("GET", "/panel/api/nodes")
	}
	if err != nil {
		if strings.Contains(err.Error(), "HTTP 404") || strings.Contains(err.Error(), "HTTP 405") {
			return nil, nil
		}
		return nil, err
	}
	var env apiEnvelope
	if err := json.Unmarshal(body, &env); err != nil || !env.Success {
		return nil, nil
	}
	var raw []struct {
		ID      json.Number `json:"id"`
		Name    string      `json:"name"`
		Address string      `json:"address"`
		Online  bool        `json:"online"`
	}
	if err := json.Unmarshal(env.Obj, &raw); err != nil {
		return nil, nil
	}
	out := make([]Node, 0, len(raw))
	for _, r := range raw {
		out = append(out, Node{ID: r.ID.String(), Name: r.Name, Addr: r.Address, Online: r.Online})
	}
	return out, nil
}

// MCPStatus checks /panel/api/mcp with a proper MCP Streamable HTTP
// JSON-RPC initialize request (Phase 3 readiness).
//   - enabled:      HTTP 200 with a valid JSON-RPC / SSE response
//   - disabled:     HTTP 404 (MCP is off by default in Settings -> Security)
//   - unauthorized: HTTP 401/403 (token lacks admin scope)
//   - error:        anything else
func (c *Client) MCPStatus() string {
	payload := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"clivpn","version":"0.2.0"}}}`
	req, err := http.NewRequest("POST", c.baseURL+"/panel/api/mcp", strings.NewReader(payload))
	if err != nil {
		return "error"
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := c.hc.Do(req)
	if err != nil {
		return "error"
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	switch resp.StatusCode {
	case http.StatusOK:
		var rpc struct {
			JSONRPC string          `json:"jsonrpc"`
			Result  json.RawMessage `json:"result"`
		}
		if json.Unmarshal(body, &rpc) == nil && rpc.JSONRPC == "2.0" && len(rpc.Result) > 0 {
			return "enabled"
		}
		s := strings.TrimSpace(string(body))
		if strings.HasPrefix(s, "event:") || strings.HasPrefix(s, "data:") {
			return "enabled" // SSE stream response
		}
		return "error"
	case http.StatusNotFound:
		return "disabled"
	case http.StatusUnauthorized, http.StatusForbidden:
		return "unauthorized"
	default:
		return "error"
	}
}

// MCPHealth reports whether the MCP endpoint is enabled.
func (c *Client) MCPHealth() bool {
	return c.MCPStatus() == "enabled"
}

// CheckConnectivity performs a bounded, strictly read-only check against the
// 3x-ui REST API without mutating panel state or exposing credentials in errors.
func (c *Client) CheckConnectivity(ctx context.Context) error {
	if c == nil || strings.TrimSpace(c.baseURL) == "" {
		return fmt.Errorf("3x-ui panel URL is empty")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
	}
	jar, _ := cookiejar.New(nil)
	var tr http.RoundTripper
	if c.hc != nil {
		tr = c.hc.Transport
	}
	hc := &http.Client{Timeout: 3 * time.Second, Transport: tr, Jar: jar}
	if c.token == "" {
		if strings.TrimSpace(c.user) == "" || strings.TrimSpace(c.pass) == "" {
			return fmt.Errorf("3x-ui credentials are not configured")
		}
		form := url.Values{"username": {c.user}, "password": {c.pass}}.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/login", strings.NewReader(form))
		if err != nil {
			return fmt.Errorf("3x-ui login request invalid")
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := hc.Do(req)
		if err != nil {
			return fmt.Errorf("3x-ui login unreachable: %w", unwrapURLErr(err))
		}
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if rerr != nil {
			return fmt.Errorf("3x-ui login response read failed: %w", rerr)
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("3x-ui login HTTP %d", resp.StatusCode)
		}
		var r struct {
			Success bool `json:"success"`
		}
		if err := json.Unmarshal(body, &r); err != nil || !r.Success {
			return fmt.Errorf("3x-ui login rejected")
		}
	}
	doCheck := func(path string) (int, []byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
		if err != nil {
			return 0, nil, fmt.Errorf("3x-ui request invalid")
		}
		if c.token != "" {
			req.Header.Set("Authorization", "Bearer "+c.token)
		}
		resp, err := hc.Do(req)
		if err != nil {
			return 0, nil, fmt.Errorf("3x-ui unreachable: %w", unwrapURLErr(err))
		}
		defer resp.Body.Close()
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		if rerr != nil {
			return resp.StatusCode, nil, fmt.Errorf("3x-ui response read failed: %w", rerr)
		}
		return resp.StatusCode, body, nil
	}
	status, body, err := doCheck("/panel/api/inbounds/list/slim")
	if err == nil && status == http.StatusNotFound {
		status, body, err = doCheck("/panel/api/inbounds/list")
	}
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("3x-ui HTTP %d", status)
	}
	var env apiEnvelope
	if err := json.Unmarshal(body, &env); err != nil || !env.Success {
		return fmt.Errorf("3x-ui API response invalid or unauthorized")
	}
	return nil
}

func unwrapURLErr(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return ue.Err
	}
	return err
}
