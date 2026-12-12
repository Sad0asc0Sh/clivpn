// Package xui is a read-only client for the MHSanaei/3x-ui REST API
// (v3.12.0+). It never mutates panel state and never retains client credentials,
// UUIDs, private keys, or raw unredacted configuration blobs.
package xui

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ExternalProxyEndpoint captures an explicitly advertised public host and port configured in 3x-ui externalProxy.
type ExternalProxyEndpoint struct {
	Dest string `json:"dest,omitempty"`
	Port uint16 `json:"port,omitempty"`
}

// Inbound is the sanitized, normalized view of one 3x-ui inbound.
// Public connection hostnames, certificate names, transport metadata, and external decoy
// destinations (e.g. Reality target/dest) are kept in strictly separate fields.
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
	// ExcludeFromSub is the panel's subscription-exclusion flag. Known is false when
	// the upstream response did not carry the field at all; it is never guessed.
	ExcludeFromSub      bool `json:"exclude_from_sub,omitempty"`
	ExcludeFromSubKnown bool `json:"exclude_from_sub_known,omitempty"`

	PanelID string `json:"panel_id,omitempty"`
	// PanelNodeID is the authoritative node association reported by the panel, if any.
	// Empty means the panel did not report one; it is never inferred from labels.
	PanelNodeID string `json:"panel_node_id,omitempty"`
	// NodeAssociation records what the upstream metadata actually contained:
	// missing (field absent), null (explicitly empty), or value.
	NodeAssociation      string                  `json:"node_association,omitempty"`
	Listen               string                  `json:"listen,omitempty"`
	AdvertisedPort       uint16                  `json:"advertised_port,omitempty"`
	ExternalEndpoints    []ExternalProxyEndpoint `json:"external_endpoints,omitempty"`
	PublicHostnames      []string                `json:"public_hostnames,omitempty"`
	CertSNI              string                  `json:"cert_sni,omitempty"`
	CertNames            []string                `json:"cert_names,omitempty"`
	CertALPN             []string                `json:"cert_alpn,omitempty"`
	HasCertFile          bool                    `json:"has_cert_file,omitempty"`
	RealityServerNames   []string                `json:"reality_server_names,omitempty"`
	RealityTarget        string                  `json:"reality_target,omitempty"`
	TransportHost        string                  `json:"transport_host,omitempty"`
	TransportPath        string                  `json:"transport_path,omitempty"`
	TransportMode        string                  `json:"transport_mode,omitempty"`
	ServiceName          string                  `json:"service_name,omitempty"`
	SniffingEnabled      bool                    `json:"sniffing_enabled,omitempty"`
	ClientCount          int                     `json:"client_count,omitempty"`
	ActiveClientCount    int                     `json:"active_client_count,omitempty"`
	ClientCountKnown     bool                    `json:"client_count_known,omitempty"`
	UpBytes              int64                   `json:"up_bytes,omitempty"`
	DownBytes            int64                   `json:"down_bytes,omitempty"`
	TotalBytesLimit      int64                   `json:"total_bytes_limit,omitempty"`
	ExpiryTimeUnix       int64                   `json:"expiry_time_unix,omitempty"`
	TrafficCountersKnown bool                    `json:"traffic_counters_known,omitempty"`
	MetadataIncomplete   bool                    `json:"metadata_incomplete,omitempty"`
	ParseWarnings        []string                `json:"parse_warnings,omitempty"`
}

// Node is one connected 3x-ui node (multi-node panels).
type Node struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Addr   string `json:"address"`
	Online bool   `json:"online"`
}

// PanelChangeEvent describes an optional upstream change notification event from 3x-ui.
type PanelChangeEvent struct {
	InboundID  int       `json:"inbound_id"`
	Action     string    `json:"action"`
	OccurredAt time.Time `json:"occurred_at,omitempty"`
}

// PanelChangeFeed describes whether the upstream panel supports a read-only change-event stream.
type PanelChangeFeed struct {
	Supported  bool               `json:"supported"`
	HasChanges bool               `json:"has_changes"`
	Cursor     string             `json:"cursor,omitempty"`
	Events     []PanelChangeEvent `json:"events,omitempty"`
	Reason     string             `json:"reason,omitempty"`
}

type Client struct {
	baseURL        string
	token          string
	user           string
	pass           string
	hc             *http.Client
	maxRetries     int
	baseRetryDelay time.Duration
	maxRetryDelay  time.Duration
}

func NewClient(baseURL, apiToken, username, password string) (*Client, error) {
	if _, err := url.Parse(baseURL); err != nil {
		return nil, fmt.Errorf("invalid panel URL: %w", err)
	}
	jar, _ := cookiejar.New(nil)
	return &Client{
		baseURL:        strings.TrimRight(baseURL, "/"),
		token:          apiToken,
		user:           username,
		pass:           password,
		hc:             &http.Client{Timeout: 15 * time.Second, Jar: jar},
		maxRetries:     2,
		baseRetryDelay: 200 * time.Millisecond,
		maxRetryDelay:  3 * time.Second,
	}, nil
}

// SetRetryPolicy configures bounded timeout, retry attempts, and exponential backoff limits for read-only calls.
func (c *Client) SetRetryPolicy(timeout time.Duration, maxRetries int, baseDelay, maxDelay time.Duration) {
	if c == nil {
		return
	}
	if timeout > 0 && c.hc != nil {
		c.hc.Timeout = timeout
	}
	if maxRetries >= 0 {
		if maxRetries > 5 {
			maxRetries = 5
		}
		c.maxRetries = maxRetries
	}
	if baseDelay > 0 {
		c.baseRetryDelay = baseDelay
	}
	if maxDelay > 0 {
		c.maxRetryDelay = maxDelay
	}
}

// PanelIdentity returns a stable, redacted identifier derived from the normalized panel endpoint
// (scheme, host, and path, without credentials or raw URL secret path exposure).
func (c *Client) PanelIdentity() string {
	if c == nil || strings.TrimSpace(c.baseURL) == "" {
		return "panel-default"
	}
	u, err := url.Parse(strings.TrimSpace(c.baseURL))
	if err != nil {
		sum := sha256.Sum256([]byte(strings.TrimSpace(c.baseURL)))
		return "panel-" + hex.EncodeToString(sum[:6])
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	canon := strings.ToLower(strings.TrimRight(u.String(), "/"))
	sum := sha256.Sum256([]byte(canon))
	return "panel-" + hex.EncodeToString(sum[:6])
}

// Login authenticates via session login when no API token is configured.
func (c *Client) Login() error {
	return c.LoginContext(context.Background())
}

// LoginContext authenticates via session login respecting ctx timeouts and cancellations.
func (c *Client) LoginContext(ctx context.Context) error {
	if c.token != "" {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	form := url.Values{"username": {c.user}, "password": {c.pass}}.Encode()
	var lastErr error
	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		if ctx.Err() != nil {
			if lastErr != nil {
				return lastErr
			}
			return ctx.Err()
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/login", strings.NewReader(form))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := c.hc.Do(req)
		if err != nil {
			lastErr = unwrapURLErr(err)
			if attempt >= c.maxRetries || !isRetryableXUIErr(err) {
				return lastErr
			}
			if serr := sleepXUIWithJitter(ctx, attempt, c.baseRetryDelay, c.maxRetryDelay); serr != nil {
				return lastErr
			}
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
			lastErr = fmt.Errorf("3x-ui login HTTP %d", resp.StatusCode)
			if attempt >= c.maxRetries {
				return lastErr
			}
			if serr := sleepXUIWithJitter(ctx, attempt, c.baseRetryDelay, c.maxRetryDelay); serr != nil {
				return lastErr
			}
			continue
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("3x-ui login HTTP %d", resp.StatusCode)
		}
		var r struct {
			Success bool   `json:"success"`
			Msg     string `json:"msg"`
		}
		if err := json.Unmarshal(body, &r); err != nil || !r.Success {
			return fmt.Errorf("3x-ui login failed: %s", strings.TrimSpace(string(body)))
		}
		return nil
	}
	return lastErr
}

func (c *Client) do(method, path string) ([]byte, error) {
	return c.doContext(context.Background(), method, path)
}

func (c *Client) doContext(ctx context.Context, method, path string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var lastErr error
	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		if ctx.Err() != nil {
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, ctx.Err()
		}
		req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, nil)
		if err != nil {
			return nil, err
		}
		if c.token != "" {
			req.Header.Set("Authorization", "Bearer "+c.token)
		}
		resp, err := c.hc.Do(req)
		if err != nil {
			lastErr = unwrapURLErr(err)
			if attempt >= c.maxRetries || !isRetryableXUIErr(err) {
				return nil, lastErr
			}
			if serr := sleepXUIWithJitter(ctx, attempt, c.baseRetryDelay, c.maxRetryDelay); serr != nil {
				return nil, lastErr
			}
			continue
		}
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		resp.Body.Close()
		if rerr != nil {
			lastErr = rerr
			if attempt >= c.maxRetries {
				return nil, lastErr
			}
			if serr := sleepXUIWithJitter(ctx, attempt, c.baseRetryDelay, c.maxRetryDelay); serr != nil {
				return nil, lastErr
			}
			continue
		}
		if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
			lastErr = fmt.Errorf("%s %s: HTTP %d", method, path, resp.StatusCode)
			if attempt >= c.maxRetries {
				return nil, lastErr
			}
			if serr := sleepXUIWithJitter(ctx, attempt, c.baseRetryDelay, c.maxRetryDelay); serr != nil {
				return nil, lastErr
			}
			continue
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("%s %s: HTTP %d", method, path, resp.StatusCode)
		}
		return body, nil
	}
	return nil, lastErr
}

type apiEnvelope struct {
	Success bool            `json:"success"`
	Msg     string          `json:"msg"`
	Obj     json.RawMessage `json:"obj"`
}

// ListInbounds fetches all inbounds and normalizes listener, transport, TLS/Reality,
// explicit public endpoint metadata, and aggregate counters without retaining secrets.
// v3.12.0+: GET /panel/api/inbounds/list/slim first, falling back to GET /panel/api/inbounds/list.
func (c *Client) ListInbounds() ([]Inbound, error) {
	return c.ListInboundsContext(context.Background())
}

// ListInboundsContext runs ListInbounds respecting ctx timeouts and cancellations.
func (c *Client) ListInboundsContext(ctx context.Context) ([]Inbound, error) {
	body, err := c.doContext(ctx, "GET", "/panel/api/inbounds/list/slim")
	usedSlim := err == nil
	if err != nil && (strings.Contains(err.Error(), "HTTP 404") || strings.Contains(err.Error(), "HTTP 405")) {
		body, err = c.doContext(ctx, "GET", "/panel/api/inbounds/list")
	}
	if err != nil {
		return nil, err
	}
	out, err := c.parseInboundsBody(body)
	if err != nil {
		return nil, err
	}
	// The slim response may omit streamSettings/externalProxy. When metadata is
	// incomplete, upgrade to the full read-only list; if that is unavailable, keep the
	// observation but mark it incomplete instead of pretending the fields are empty.
	if usedSlim && needsFullInboundMetadata(out) {
		fullBody, ferr := c.doContext(ctx, "GET", "/panel/api/inbounds/list")
		if ferr == nil {
			if full, perr := c.parseInboundsBody(fullBody); perr == nil && len(full) >= len(out) {
				return full, nil
			}
		}
		for idx := range out {
			out[idx].MetadataIncomplete = true
			out[idx].ParseWarnings = append(out[idx].ParseWarnings, "full_metadata_unavailable")
		}
	}
	return out, nil
}

// needsFullInboundMetadata reports whether the observed list is missing metadata that
// only the full endpoint can provide. A legitimately absent externalProxy does not by
// itself imply missing metadata, but an empty stream settings object does.
func needsFullInboundMetadata(in []Inbound) bool {
	if len(in) == 0 {
		return false
	}
	for _, i := range in {
		if i.MetadataIncomplete {
			return true
		}
	}
	return false
}

func (c *Client) parseInboundsBody(body []byte) ([]Inbound, error) {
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
		Listen         string          `json:"listen"`
		Protocol       string          `json:"protocol"`
		Settings       json.RawMessage `json:"settings"`
		StreamSettings json.RawMessage `json:"streamSettings"`
		Sniffing       json.RawMessage `json:"sniffing"`
		ExternalProxy  json.RawMessage `json:"externalProxy"`
		NodeID         json.RawMessage `json:"nodeId"`
		NodeIDAlt      json.RawMessage `json:"node_id"`
		NodeRef        json.RawMessage `json:"node"`
		Tag            string          `json:"tag"`
		Remark         string          `json:"remark"`
		Enable         bool            `json:"enable"`
		ExcludeFromSub json.RawMessage `json:"exclude_from_sub"`
		ExcludeAlt     json.RawMessage `json:"excludeFromSub"`
		Up             *int64          `json:"up"`
		Down           *int64          `json:"down"`
		Total          *int64          `json:"total"`
		ExpiryTime     *int64          `json:"expiryTime"`
	}
	if err := json.Unmarshal(env.Obj, &raw); err != nil {
		return nil, fmt.Errorf("inbounds obj: %w", err)
	}
	panelID := c.PanelIdentity()
	out := make([]Inbound, 0, len(raw))
	for _, r := range raw {
		i := Inbound{
			ID:        r.ID,
			Port:      r.Port,
			Listen:    strings.TrimSpace(r.Listen),
			Protocol:  strings.ToLower(strings.TrimSpace(r.Protocol)),
			Tag:       strings.TrimSpace(r.Tag),
			Remark:    strings.TrimSpace(r.Remark),
			Enable:    r.Enable,
			Transport: "tcp",
			Security:  "none",
			PanelID:   panelID,
		}
		if r.Up != nil || r.Down != nil || r.Total != nil || r.ExpiryTime != nil {
			i.TrafficCountersKnown = true
			if r.Up != nil {
				i.UpBytes = *r.Up
			}
			if r.Down != nil {
				i.DownBytes = *r.Down
			}
			if r.Total != nil {
				i.TotalBytesLimit = *r.Total
			}
			if r.ExpiryTime != nil {
				i.ExpiryTimeUnix = *r.ExpiryTime
			}
		}

		parseStreamMetadata(r.StreamSettings, &i)
		parseSettingsMetadata(r.Settings, &i)
		parseSniffingMetadata(r.Sniffing, &i)
		if raw, ok := firstRawValue(r.ExcludeFromSub, r.ExcludeAlt); ok && !i.ExcludeFromSubKnown {
			if v, ok := parseRawBool(raw); ok {
				i.ExcludeFromSub = v
				i.ExcludeFromSubKnown = true
			}
		}
		if len(bytes.TrimSpace(r.ExternalProxy)) > 0 {
			mergeExternalProxies(r.ExternalProxy, &i)
		}
		nodeRaw, nodePresent := firstRawNodeRef(r.NodeID, r.NodeIDAlt, r.NodeRef)
		i.NodeAssociation, i.PanelNodeID = classifyNodeRef(nodeRaw, nodePresent)

		i.PublicHostnames = dedupeSortedLowerHosts(i.PublicHostnames)
		i.CertNames = dedupeSortedLowerHosts(i.CertNames)
		i.RealityServerNames = dedupeSortedLowerHosts(i.RealityServerNames)
		i.CertALPN = dedupeSortedStrings(i.CertALPN)
		i.Direct = isDirect(i)
		out = append(out, i)
	}
	return out, nil
}

// parseStreamSettings handles both object-form and stringified JSON returned by 3x-ui.
func parseStreamSettings(raw json.RawMessage) (network, security string) {
	obj, err := parseFlexJSONObject(raw)
	if err != nil || len(obj) == 0 {
		return "", ""
	}
	return stringField(obj, "network"), stringField(obj, "security")
}

func parseFlexJSONObject(raw json.RawMessage) (map[string]any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return nil, fmt.Errorf("invalid stringified json: %w", err)
		}
		s = strings.TrimSpace(s)
		if s == "" || s == "null" {
			return nil, nil
		}
		trimmed = []byte(s)
	}
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, fmt.Errorf("expected json object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, err
	}
	return obj, nil
}

func parseFlexJSONArray(raw json.RawMessage) ([]any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return nil, err
		}
		s = strings.TrimSpace(s)
		if s == "" || s == "null" {
			return nil, nil
		}
		trimmed = []byte(s)
	}
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, fmt.Errorf("expected json array")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var arr []any
	if err := dec.Decode(&arr); err != nil {
		return nil, err
	}
	return arr, nil
}

func parseStreamMetadata(raw json.RawMessage, dst *Inbound) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte(`""`)) {
		dst.MetadataIncomplete = true
		dst.ParseWarnings = append(dst.ParseWarnings, "streamSettings empty or missing")
		return
	}
	obj, err := parseFlexJSONObject(raw)
	if err != nil {
		dst.MetadataIncomplete = true
		dst.ParseWarnings = append(dst.ParseWarnings, fmt.Sprintf("malformed streamSettings: %v", err))
		return
	}
	if len(obj) == 0 {
		dst.MetadataIncomplete = true
		dst.ParseWarnings = append(dst.ParseWarnings, "streamSettings object empty")
		return
	}
	if netw := strings.ToLower(stringField(obj, "network")); netw != "" {
		dst.Transport = netw
	}
	if sec := strings.ToLower(stringField(obj, "security")); sec != "" {
		dst.Security = sec
	}

	// Explicit externalProxy endpoints define public connection hostnames and optional advertised ports.
	if epRaw, ok := obj["externalProxy"]; ok && epRaw != nil {
		if epArr, ok := epRaw.([]any); ok {
			applyExternalProxySlice(epArr, dst)
		}
	}

	// Certificate metadata (distinct from public connection hostnames).
	if tlsObj := mapField(obj, "tlsSettings"); len(tlsObj) > 0 {
		if sni := normalizeHostname(stringField(tlsObj, "serverName")); sni != "" {
			dst.CertSNI = sni
			dst.CertNames = append(dst.CertNames, sni)
		}
		if subTLS := mapField(tlsObj, "settings"); len(subTLS) > 0 {
			if sni := normalizeHostname(stringField(subTLS, "serverName")); sni != "" && dst.CertSNI == "" {
				dst.CertSNI = sni
			}
			if sni := normalizeHostname(stringField(subTLS, "serverName")); sni != "" {
				dst.CertNames = append(dst.CertNames, sni)
			}
		}
		for _, a := range stringSliceField(tlsObj, "alpn") {
			dst.CertALPN = append(dst.CertALPN, a)
		}
		if certs, ok := tlsObj["certificates"].([]any); ok {
			for _, item := range certs {
				if cm, ok := item.(map[string]any); ok {
					if stringField(cm, "certificateFile") != "" || stringField(cm, "certificate") != "" {
						dst.HasCertFile = true
					}
					if oneSNI := normalizeHostname(stringField(cm, "serverName")); oneSNI != "" {
						dst.CertNames = append(dst.CertNames, oneSNI)
					}
				}
			}
		}
	}

	// Reality decoy/target destination & serverNames MUST stay isolated from public hostnames.
	if realObj := mapField(obj, "realitySettings"); len(realObj) > 0 {
		if targ := stringField(realObj, "target"); targ != "" {
			dst.RealityTarget = targ
		} else if dest := stringField(realObj, "dest"); dest != "" {
			dst.RealityTarget = dest
		}
		for _, sn := range stringSliceField(realObj, "serverNames") {
			if clean := normalizeHostname(sn); clean != "" {
				dst.RealityServerNames = append(dst.RealityServerNames, clean)
				dst.CertNames = append(dst.CertNames, clean)
			}
		}
	}

	// Transport metadata (Host headers, paths, gRPC service names) distinct from certificates/public endpoints.
	for _, key := range []string{"wsSettings", "httpupgradeSettings"} {
		if ws := mapField(obj, key); len(ws) > 0 {
			if p := stringField(ws, "path"); p != "" {
				dst.TransportPath = p
			}
			if h := normalizeHostname(stringField(ws, "host")); h != "" {
				dst.TransportHost = h
			}
			if hdrs := mapField(ws, "headers"); len(hdrs) > 0 {
				if h := normalizeHostname(caseInsensitiveField(hdrs, "host")); h != "" && dst.TransportHost == "" {
					dst.TransportHost = h
				}
			}
		}
	}
	for _, key := range []string{"xhttpSettings", "splithttpSettings"} {
		if xh := mapField(obj, key); len(xh) > 0 {
			if p := stringField(xh, "path"); p != "" {
				dst.TransportPath = p
			}
			if h := normalizeHostname(stringField(xh, "host")); h != "" {
				dst.TransportHost = h
			}
			if m := strings.ToLower(stringField(xh, "mode")); m != "" {
				dst.TransportMode = m
			}
		}
	}
	if grpc := mapField(obj, "grpcSettings"); len(grpc) > 0 {
		if sn := stringField(grpc, "serviceName"); sn != "" {
			dst.ServiceName = sn
		}
		if auth := normalizeHostname(stringField(grpc, "authority")); auth != "" && dst.TransportHost == "" {
			dst.TransportHost = auth
		}
	}
	if httpObj := mapField(obj, "httpSettings"); len(httpObj) > 0 {
		if p := stringField(httpObj, "path"); p != "" && dst.TransportPath == "" {
			dst.TransportPath = p
		}
		if hosts := stringSliceField(httpObj, "host"); len(hosts) > 0 && dst.TransportHost == "" {
			if h := normalizeHostname(hosts[0]); h != "" {
				dst.TransportHost = h
			}
		}
	}
}

func mergeExternalProxies(raw json.RawMessage, dst *Inbound) {
	arr, err := parseFlexJSONArray(raw)
	if err != nil {
		dst.ParseWarnings = append(dst.ParseWarnings, fmt.Sprintf("malformed externalProxy: %v", err))
		return
	}
	applyExternalProxySlice(arr, dst)
}

func applyExternalProxySlice(arr []any, dst *Inbound) {
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		dest := normalizeHostname(stringField(m, "dest"))
		port := uint16Field(m, "port")
		if dest == "" && port == 0 {
			continue
		}
		dst.ExternalEndpoints = append(dst.ExternalEndpoints, ExternalProxyEndpoint{
			Dest: dest,
			Port: port,
		})
		if dest != "" && isDNSNameOrHost(dest) {
			dst.PublicHostnames = append(dst.PublicHostnames, dest)
		}
		if dst.AdvertisedPort == 0 && port > 0 {
			dst.AdvertisedPort = port
		}
	}
}

func parseSettingsMetadata(raw json.RawMessage, dst *Inbound) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte(`""`)) {
		return
	}
	obj, err := parseFlexJSONObject(raw)
	if err != nil {
		dst.MetadataIncomplete = true
		dst.ParseWarnings = append(dst.ParseWarnings, fmt.Sprintf("malformed settings: %v", err))
		return
	}
	if obj == nil {
		return
	}
	// Never extract client UUIDs, passwords, emails, or private secrets — count aggregate records only.
	if clients, ok := obj["clients"].([]any); ok {
		dst.ClientCountKnown = true
		dst.ClientCount = len(clients)
		active := 0
		for _, c := range clients {
			cm, ok := c.(map[string]any)
			if !ok {
				continue
			}
			if en, exists := cm["enable"]; !exists {
				active++
			} else if b, ok := en.(bool); ok && b {
				active++
			}
		}
		dst.ActiveClientCount = active
	}
	if !dst.ExcludeFromSubKnown {
		for _, key := range []string{"exclude_from_sub", "excludeFromSub"} {
			if v, ok := obj[key]; ok {
				if b, ok := v.(bool); ok {
					dst.ExcludeFromSub = b
					dst.ExcludeFromSubKnown = true
					break
				}
			}
		}
	}
}

func firstRawValue(raws ...json.RawMessage) (json.RawMessage, bool) {
	for _, raw := range raws {
		if t := bytes.TrimSpace(raw); len(t) > 0 && !bytes.Equal(t, []byte("null")) {
			return raw, true
		}
	}
	return nil, false
}

// parseRawBool accepts the JSON shapes panels use for boolean columns (bool,
// 0/1 number, and "true"/"1" strings) without ever treating absence as false.
func parseRawBool(raw json.RawMessage) (bool, bool) {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || bytes.Equal(t, []byte("null")) {
		return false, false
	}
	var v any
	dec := json.NewDecoder(bytes.NewReader(t))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return false, false
	}
	switch x := v.(type) {
	case bool:
		return x, true
	case json.Number:
		n, err := x.Int64()
		return err == nil && n != 0, err == nil
	case float64:
		return x != 0, true
	case string:
		switch strings.ToLower(strings.TrimSpace(x)) {
		case "1", "true", "yes", "on":
			return true, true
		case "0", "false", "no", "off":
			return false, true
		}
	}
	return false, false
}

func parseSniffingMetadata(raw json.RawMessage, dst *Inbound) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte(`""`)) {
		return
	}
	obj, err := parseFlexJSONObject(raw)
	if err != nil {
		dst.ParseWarnings = append(dst.ParseWarnings, fmt.Sprintf("malformed sniffing: %v", err))
		return
	}
	if obj == nil {
		return
	}
	if b, ok := obj["enabled"].(bool); ok {
		dst.SniffingEnabled = b
	}
}

func mapField(obj map[string]any, key string) map[string]any {
	v, ok := obj[key]
	if !ok || v == nil {
		return nil
	}
	m, _ := v.(map[string]any)
	return m
}

func stringField(obj map[string]any, key string) string {
	v, ok := obj[key]
	if !ok || v == nil {
		return ""
	}
	s, _ := v.(string)
	return strings.TrimSpace(s)
}

func caseInsensitiveField(obj map[string]any, want string) string {
	for k, v := range obj {
		if strings.EqualFold(k, want) {
			s, _ := v.(string)
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func stringSliceField(obj map[string]any, key string) []string {
	v, ok := obj[key]
	if !ok || v == nil {
		return nil
	}
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, it := range arr {
		if s, ok := it.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

func uint16Field(obj map[string]any, key string) uint16 {
	v, ok := obj[key]
	if !ok || v == nil {
		return 0
	}
	switch n := v.(type) {
	case json.Number:
		i, err := n.Int64()
		if err == nil && i > 0 && i <= 65535 {
			return uint16(i)
		}
	case float64:
		if n > 0 && n <= 65535 {
			return uint16(n)
		}
	case string:
		if i, err := strconv.Atoi(strings.TrimSpace(n)); err == nil && i > 0 && i <= 65535 {
			return uint16(i)
		}
	}
	return 0
}

func normalizeHostname(s string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
}

func isDNSNameOrHost(s string) bool {
	if s == "" || s == "0.0.0.0" || s == "::" || s == "localhost" {
		return false
	}
	return true
}

func dedupeSortedLowerHosts(xs []string) []string {
	if len(xs) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(xs))
	out := make([]string, 0, len(xs))
	for _, s := range xs {
		clean := normalizeHostname(s)
		if clean == "" || seen[clean] {
			continue
		}
		seen[clean] = true
		out = append(out, clean)
	}
	sort.Strings(out)
	return out
}

// Node association metadata states.
const (
	NodeAssociationMissing = "missing"
	NodeAssociationNull    = "null"
	NodeAssociationValue   = "value"
)

func firstRawNodeRef(vals ...json.RawMessage) (json.RawMessage, bool) {
	for _, v := range vals {
		if len(bytes.TrimSpace(v)) > 0 {
			return v, true
		}
	}
	return nil, false
}

// classifyNodeRef distinguishes an absent field from an explicit null/empty node and a
// concrete node identifier.
func classifyNodeRef(raw json.RawMessage, present bool) (association, id string) {
	if !present {
		return NodeAssociationMissing, ""
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return NodeAssociationNull, ""
	}
	id = rawScalarString(raw)
	if id == "" {
		return NodeAssociationNull, ""
	}
	return NodeAssociationValue, id
}

func firstNonEmptyString(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// rawScalarString normalizes a JSON scalar or object reference to a node identifier.
func rawScalarString(raw json.RawMessage) string {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || bytes.Equal(t, []byte("null")) {
		return ""
	}
	switch t[0] {
	case '"':
		var s string
		if json.Unmarshal(t, &s) == nil {
			return strings.TrimSpace(s)
		}
	case '{':
		var obj map[string]any
		if json.Unmarshal(t, &obj) == nil {
			for _, k := range []string{"id", "nodeId", "node_id", "name"} {
				if v, ok := obj[k]; ok {
					return strings.TrimSpace(fmt.Sprint(v))
				}
			}
		}
	}
	return strings.TrimSpace(string(t))
}

func dedupeSortedStrings(xs []string) []string {
	if len(xs) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(xs))
	out := make([]string, 0, len(xs))
	for _, s := range xs {
		clean := strings.TrimSpace(s)
		if clean == "" || seen[clean] {
			continue
		}
		seen[clean] = true
		out = append(out, clean)
	}
	sort.Strings(out)
	return out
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
	return c.ListNodesContext(context.Background())
}

// ListNodesContext runs ListNodes respecting ctx timeouts and cancellations.
func (c *Client) ListNodesContext(ctx context.Context) ([]Node, error) {
	body, err := c.doContext(ctx, "GET", "/panel/api/nodes/list")
	if err != nil && (strings.Contains(err.Error(), "HTTP 404") || strings.Contains(err.Error(), "HTTP 405")) {
		body, err = c.doContext(ctx, "GET", "/panel/api/nodes")
	}
	if err != nil {
		if strings.Contains(err.Error(), "HTTP 404") || strings.Contains(err.Error(), "HTTP 405") {
			return nil, nil
		}
		return nil, err
	}
	var env apiEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, fmt.Errorf("nodes decode: %w", err)
	}
	if !env.Success {
		return nil, fmt.Errorf("nodes api: %s", env.Msg)
	}
	var raw []struct {
		ID      json.RawMessage `json:"id"`
		Name    string          `json:"name"`
		Address string          `json:"address"`
		Online  bool            `json:"online"`
	}
	if err := json.Unmarshal(env.Obj, &raw); err != nil {
		return nil, fmt.Errorf("nodes obj: %w", err)
	}
	out := make([]Node, 0, len(raw))
	for _, r := range raw {
		nid := strings.TrimSpace(string(r.ID))
		if len(nid) >= 2 && nid[0] == '"' {
			var s string
			if json.Unmarshal(r.ID, &s) == nil {
				nid = strings.TrimSpace(s)
			}
		}
		out = append(out, Node{ID: nid, Name: r.Name, Addr: r.Address, Online: r.Online})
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

// CheckChangeEventsContext probes an optional read-only panel change feed endpoint.
// Standard 3x-ui versions return HTTP 404/405, causing Supported=false so the sync engine
// uses polling fallback cleanly.
func (c *Client) CheckChangeEventsContext(ctx context.Context, since time.Time, cursor string) (PanelChangeFeed, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	q := url.Values{}
	if !since.IsZero() {
		q.Set("since", strconv.FormatInt(since.UTC().Unix(), 10))
	}
	if strings.TrimSpace(cursor) != "" {
		q.Set("cursor", strings.TrimSpace(cursor))
	}
	path := "/panel/api/inbounds/events"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	body, err := c.doContext(ctx, http.MethodGet, path)
	if err != nil {
		msg := err.Error()
		if strings.Contains(msg, "HTTP 404") || strings.Contains(msg, "HTTP 405") || strings.Contains(msg, "HTTP 501") {
			return PanelChangeFeed{Supported: false, Reason: "panel change feed unavailable; polling fallback active"}, nil
		}
		return PanelChangeFeed{}, err
	}
	var env struct {
		Success bool `json:"success"`
		Obj     struct {
			Cursor     string             `json:"cursor"`
			HasChanges bool               `json:"has_changes"`
			Events     []PanelChangeEvent `json:"events"`
		} `json:"obj"`
	}
	if err := json.Unmarshal(body, &env); err != nil || !env.Success {
		return PanelChangeFeed{Supported: false, Reason: "panel change feed unrecognized; polling fallback active"}, nil
	}
	return PanelChangeFeed{
		Supported:  true,
		HasChanges: env.Obj.HasChanges || len(env.Obj.Events) > 0,
		Cursor:     env.Obj.Cursor,
		Events:     env.Obj.Events,
	}, nil
}

func isRetryableXUIErr(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) {
		return true
	}
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

func sleepXUIWithJitter(ctx context.Context, attempt int, baseDelay, maxDelay time.Duration) error {
	if baseDelay <= 0 {
		baseDelay = 200 * time.Millisecond
	}
	if maxDelay <= 0 {
		maxDelay = 3 * time.Second
	}
	wait := baseDelay << attempt
	if wait > maxDelay {
		wait = maxDelay
	}
	if capJ := wait / 4; capJ > 0 {
		var buf [8]byte
		if _, err := rand.Read(buf[:]); err == nil {
			n := binary.LittleEndian.Uint64(buf[:])
			wait += time.Duration(n % uint64(capJ+1))
		}
	}
	if wait > maxDelay {
		wait = maxDelay
	}
	if dl, ok := ctx.Deadline(); ok {
		rem := time.Until(dl)
		if rem <= 0 {
			return context.DeadlineExceeded
		}
		if wait > rem {
			wait = rem
		}
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func unwrapURLErr(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return ue.Err
	}
	return err
}
