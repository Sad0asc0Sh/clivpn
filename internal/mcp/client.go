// Package mcp is a minimal MCP Streamable HTTP client for 3x-ui's built-in
// endpoint POST <base_url>/panel/api/mcp. It speaks JSON-RPC 2.0, accepts both
// application/json and text/event-stream (SSE) responses, and persists the
// Mcp-Session-Id header when the server returns one.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Sentinel errors for endpoint availability.
var (
	ErrDisabled     = errors.New("mcp endpoint disabled (HTTP 404)")
	ErrUnauthorized = errors.New("mcp endpoint unauthorized (HTTP 401/403)")
)

// Tool is one advertised MCP tool.
type Tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
}

// ContentBlock is one piece of a tool result.
type ContentBlock struct {
	Type string `json:"type"`
	Text string `json:"text,omitempty"`
}

// ToolResult is the parsed result of tools/call.
type ToolResult struct {
	Content           []ContentBlock `json:"content"`
	IsError           bool           `json:"isError,omitempty"`
	StructuredContent map[string]any `json:"structuredContent,omitempty"`
}

// Text concatenates all text content blocks.
func (r *ToolResult) Text() string {
	var b strings.Builder
	for _, c := range r.Content {
		if c.Type == "text" {
			b.WriteString(c.Text)
		}
	}
	return b.String()
}

// InitializeResult is the server handshake reply.
type InitializeResult struct {
	ProtocolVersion string         `json:"protocolVersion"`
	ServerInfo      map[string]any `json:"serverInfo,omitempty"`
	Capabilities    map[string]any `json:"capabilities,omitempty"`
}

// Client talks to a single MCP endpoint.
type Client struct {
	baseURL   string
	token     string
	hc        *http.Client
	mu        sync.Mutex
	sessionID string
	nextID    int
}

// NewClient builds a client. baseURL is the panel root (the /panel/api/mcp
// suffix is appended). A nil httpClient uses a 20s-timeout default.
func NewClient(baseURL, token string, httpClient *http.Client) *Client {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 20 * time.Second}
	}
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/") + "/panel/api/mcp",
		token:   token,
		hc:      httpClient,
		nextID:  1,
	}
}

// SessionID returns the persisted Mcp-Session-Id (empty until assigned).
func (c *Client) SessionID() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sessionID
}

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id,omitempty"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *rpcError       `json:"error"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// call posts one JSON-RPC request and returns the raw result object.
func (c *Client) call(ctx context.Context, method string, params any, notify bool) (json.RawMessage, error) {
	c.mu.Lock()
	id := c.nextID
	c.nextID++
	session := c.sessionID
	c.mu.Unlock()

	req := rpcRequest{JSONRPC: "2.0", Method: method, Params: params}
	if !notify {
		req.ID = id
	}
	body, _ := json.Marshal(req)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if c.token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.token)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json, text/event-stream")
	if session != "" {
		httpReq.Header.Set("Mcp-Session-Id", session)
	}
	resp, err := c.hc.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		c.mu.Lock()
		c.sessionID = sid
		c.mu.Unlock()
	}

	switch resp.StatusCode {
	case http.StatusOK, http.StatusAccepted:
	case http.StatusNotFound:
		return nil, ErrDisabled
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, ErrUnauthorized
	default:
		return nil, fmt.Errorf("mcp %s: HTTP %d", method, resp.StatusCode)
	}
	if notify {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return nil, nil
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	rpc, err := parseRPC(raw, resp.Header.Get("Content-Type"))
	if err != nil {
		return nil, err
	}
	if rpc.Error != nil {
		return nil, fmt.Errorf("mcp %s: rpc error %d: %s", method, rpc.Error.Code, rpc.Error.Message)
	}
	return rpc.Result, nil
}

// parseRPC accepts a plain JSON-RPC body or an SSE stream (data: lines) and
// returns the first JSON-RPC response carrying a result or error.
func parseRPC(raw []byte, contentType string) (*rpcResponse, error) {
	trimmed := bytes.TrimSpace(raw)
	if strings.Contains(contentType, "text/event-stream") || bytes.HasPrefix(trimmed, []byte("event:")) || bytes.HasPrefix(trimmed, []byte("data:")) {
		sc := bufio.NewScanner(bytes.NewReader(raw))
		sc.Buffer(make([]byte, 0, 64<<10), 8<<20)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if !strings.HasPrefix(line, "data:") {
				continue
			}
			data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			if data == "" || data == "[DONE]" {
				continue
			}
			var rpc rpcResponse
			if json.Unmarshal([]byte(data), &rpc) == nil && (len(rpc.Result) > 0 || rpc.Error != nil) {
				return &rpc, nil
			}
		}
		return nil, fmt.Errorf("mcp: no JSON-RPC response in SSE stream")
	}
	var rpc rpcResponse
	if err := json.Unmarshal(trimmed, &rpc); err != nil {
		return nil, fmt.Errorf("mcp: decode response: %w", err)
	}
	return &rpc, nil
}

// Initialize performs the MCP handshake and sends the initialized notification.
func (c *Client) Initialize(ctx context.Context) (*InitializeResult, error) {
	params := map[string]any{
		"protocolVersion": "2025-03-26",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "xui-insight", "version": "1.0.0"},
	}
	raw, err := c.call(ctx, "initialize", params, false)
	if err != nil {
		return nil, err
	}
	var res InitializeResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, fmt.Errorf("mcp initialize decode: %w", err)
	}
	// Best-effort initialized notification (spec requirement); ignore errors.
	_, _ = c.call(ctx, "notifications/initialized", map[string]any{}, true)
	return &res, nil
}

// ListTools returns the tools advertised by the server.
func (c *Client) ListTools(ctx context.Context) ([]Tool, error) {
	raw, err := c.call(ctx, "tools/list", map[string]any{}, false)
	if err != nil {
		return nil, err
	}
	var res struct {
		Tools []Tool `json:"tools"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, fmt.Errorf("mcp tools/list decode: %w", err)
	}
	return res.Tools, nil
}

// CallTool executes a named tool with the given arguments.
func (c *Client) CallTool(ctx context.Context, name string, args map[string]any) (*ToolResult, error) {
	if args == nil {
		args = map[string]any{}
	}
	raw, err := c.call(ctx, "tools/call", map[string]any{"name": name, "arguments": args}, false)
	if err != nil {
		return nil, err
	}
	var res ToolResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, fmt.Errorf("mcp tools/call decode: %w", err)
	}
	if res.IsError {
		return &res, fmt.Errorf("mcp tool %s reported error: %s", name, res.Text())
	}
	return &res, nil
}