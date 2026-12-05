package dnsmanager

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	defaultCloudflareBaseURL = "https://api.cloudflare.com/client/v4"
	cfMaxResponseBytes       = 256 << 10
	ownerCommentPrefix       = "clivpn-owner="
)

// CloudflareConfig configures the optional scoped Cloudflare DNS v4 adapter.
type CloudflareConfig struct {
	BaseURL               string
	APIToken              string
	APITokenEnv           string
	APITokenFile          string
	AllowedZones          []string
	OwnerTag              string
	AllowInsecureLoopback bool
	Timeout               time.Duration
	HTTPClient            *http.Client
}

// CloudflareProvider implements Provider against Cloudflare API v4 using
// zone-scoped credentials, explicit zone allowlists, owner comments, and zero DELETE endpoints.
type CloudflareProvider struct {
	baseURL      string
	token        string
	ownerTag     string
	allowedZones map[string]bool
	hc           *http.Client

	mu      sync.Mutex
	zoneIDs map[string]string
}

// NewCloudflareProvider constructs an authenticated, zone-allowlisted Cloudflare adapter.
func NewCloudflareProvider(cfg CloudflareConfig) (*CloudflareProvider, error) {
	tok, err := resolveSecret(cfg.APIToken, cfg.APITokenEnv, cfg.APITokenFile)
	if err != nil {
		return nil, fmt.Errorf("cloudflare token: %w", err)
	}
	if tok == "" {
		return nil, errors.New("cloudflare scoped api token is required (never hardcoded)")
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = defaultCloudflareBaseURL
	}
	if err := validateProviderURL(base, cfg.AllowInsecureLoopback); err != nil {
		return nil, err
	}
	az := make(map[string]bool, len(cfg.AllowedZones))
	for _, z := range cfg.AllowedZones {
		clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(z), "."))
		if clean == "" || strings.Contains(clean, "*") {
			return nil, fmt.Errorf("invalid allowed zone %q", z)
		}
		az[clean] = true
	}
	if len(az) == 0 {
		return nil, errors.New("at least one explicit allowed zone is required for CloudflareProvider")
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{
			Timeout: timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	owner := strings.TrimSpace(cfg.OwnerTag)
	if owner == "" {
		owner = "clivpn-managed"
	}
	return &CloudflareProvider{
		baseURL:      base,
		token:        tok,
		ownerTag:     owner,
		allowedZones: az,
		hc:           hc,
		zoneIDs:      make(map[string]string),
	}, nil
}

func (c *CloudflareProvider) Name() string { return "cloudflare" }

func (c *CloudflareProvider) redactError(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if c.token != "" {
		msg = strings.ReplaceAll(msg, c.token, "[redacted-dns-token]")
	}
	return errors.New(msg)
}

func (c *CloudflareProvider) ValidateZoneAuthorization(ctx context.Context, zone string) error {
	clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	if clean == "" || !c.allowedZones[clean] {
		return fmt.Errorf("%w: %q", ErrZoneUnauthorized, zone)
	}
	_, err := c.resolveZoneID(ctx, clean)
	return err
}

func (c *CloudflareProvider) resolveZoneID(ctx context.Context, cleanZone string) (string, error) {
	c.mu.Lock()
	if zid, ok := c.zoneIDs[cleanZone]; ok {
		c.mu.Unlock()
		return zid, nil
	}
	c.mu.Unlock()

	var resp struct {
		Success bool `json:"success"`
		Errors  []struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
		Result []struct {
			ID     string `json:"id"`
			Name   string `json:"name"`
			Status string `json:"status"`
		} `json:"result"`
	}
	q := c.baseURL + "/zones?name=" + url.QueryEscape(cleanZone)
	if err := c.doJSON(ctx, http.MethodGet, q, nil, &resp); err != nil {
		return "", err
	}
	if !resp.Success {
		return "", fmt.Errorf("cloudflare zone lookup failed: %v", resp.Errors)
	}
	for _, z := range resp.Result {
		if strings.EqualFold(z.Name, cleanZone) && strings.TrimSpace(z.ID) != "" {
			c.mu.Lock()
			c.zoneIDs[cleanZone] = z.ID
			c.mu.Unlock()
			return z.ID, nil
		}
	}
	return "", fmt.Errorf("%w: zone %q not accessible to scoped credential", ErrZoneUnauthorized, cleanZone)
}

type cfDNSRecordPayload struct {
	ID         string `json:"id,omitempty"`
	ZoneName   string `json:"zone_name,omitempty"`
	Name       string `json:"name"`
	Type       string `json:"type"`
	Content    string `json:"content"`
	TTL        int    `json:"ttl"`
	Proxied    bool   `json:"proxied"`
	Comment    string `json:"comment,omitempty"`
	ModifiedOn string `json:"modified_on,omitempty"`
}

func extractOwnerTag(comment string) string {
	trimmed := strings.TrimSpace(comment)
	if strings.HasPrefix(trimmed, ownerCommentPrefix) {
		rest := strings.TrimPrefix(trimmed, ownerCommentPrefix)
		if idx := strings.IndexAny(rest, " \t;|"); idx >= 0 {
			return strings.TrimSpace(rest[:idx])
		}
		return strings.TrimSpace(rest)
	}
	return trimmed
}

func (c *CloudflareProvider) GetRecord(ctx context.Context, zone, name, recordType string) (DNSRecord, error) {
	cleanZone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	if !c.allowedZones[cleanZone] {
		return DNSRecord{}, fmt.Errorf("%w: %q", ErrZoneUnauthorized, zone)
	}
	zid, err := c.resolveZoneID(ctx, cleanZone)
	if err != nil {
		return DNSRecord{}, err
	}
	cleanName := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	rtype := strings.ToUpper(strings.TrimSpace(recordType))
	u := fmt.Sprintf("%s/zones/%s/dns_records?name=%s&type=%s", c.baseURL, url.PathEscape(zid), url.QueryEscape(cleanName), url.QueryEscape(rtype))

	var resp struct {
		Success bool                 `json:"success"`
		Errors  []map[string]any     `json:"errors"`
		Result  []cfDNSRecordPayload `json:"result"`
	}
	if err := c.doJSON(ctx, http.MethodGet, u, nil, &resp); err != nil {
		return DNSRecord{}, err
	}
	if !resp.Success {
		return DNSRecord{}, fmt.Errorf("cloudflare get record failed: %v", resp.Errors)
	}
	var matches []cfDNSRecordPayload
	for _, r := range resp.Result {
		if strings.EqualFold(strings.TrimSuffix(r.Name, "."), cleanName) && strings.EqualFold(r.Type, rtype) {
			matches = append(matches, r)
		}
	}
	if len(matches) == 0 {
		return DNSRecord{}, fmt.Errorf("dns record %s (%s) not found in zone %s", cleanName, rtype, cleanZone)
	}
	if len(matches) > 1 {
		return DNSRecord{}, fmt.Errorf("ambiguous multiple dns records (%d) for %s (%s)", len(matches), cleanName, rtype)
	}
	r := matches[0]
	return DNSRecord{
		ID:         r.ID,
		Zone:       cleanZone,
		Name:       cleanName,
		Type:       strings.ToUpper(r.Type),
		Content:    strings.TrimSpace(r.Content),
		TTL:        r.TTL,
		Proxied:    r.Proxied,
		OwnerTag:   extractOwnerTag(r.Comment),
		Comment:    r.Comment,
		ModifiedOn: r.ModifiedOn,
	}, nil
}

func (c *CloudflareProvider) CreateRecord(ctx context.Context, rec DNSRecord) (DNSRecord, error) {
	cleanZone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rec.Zone), "."))
	if !c.allowedZones[cleanZone] {
		return DNSRecord{}, fmt.Errorf("%w: %q", ErrZoneUnauthorized, rec.Zone)
	}
	zid, err := c.resolveZoneID(ctx, cleanZone)
	if err != nil {
		return DNSRecord{}, err
	}
	owner := firstNonEmpty(rec.OwnerTag, c.ownerTag)
	body := cfDNSRecordPayload{
		Name:    strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rec.Name), ".")),
		Type:    strings.ToUpper(strings.TrimSpace(rec.Type)),
		Content: strings.TrimSpace(rec.Content),
		TTL:     rec.TTL,
		Proxied: rec.Proxied,
		Comment: ownerCommentPrefix + owner,
	}
	var resp struct {
		Success bool               `json:"success"`
		Errors  []map[string]any   `json:"errors"`
		Result  cfDNSRecordPayload `json:"result"`
	}
	u := fmt.Sprintf("%s/zones/%s/dns_records", c.baseURL, url.PathEscape(zid))
	if err := c.doJSON(ctx, http.MethodPost, u, body, &resp); err != nil {
		return DNSRecord{}, err
	}
	if !resp.Success {
		return DNSRecord{}, fmt.Errorf("cloudflare create record failed: %v", resp.Errors)
	}
	return DNSRecord{
		ID:         resp.Result.ID,
		Zone:       cleanZone,
		Name:       strings.ToLower(strings.TrimSuffix(resp.Result.Name, ".")),
		Type:       strings.ToUpper(resp.Result.Type),
		Content:    strings.TrimSpace(resp.Result.Content),
		TTL:        resp.Result.TTL,
		Proxied:    resp.Result.Proxied,
		OwnerTag:   extractOwnerTag(resp.Result.Comment),
		Comment:    resp.Result.Comment,
		ModifiedOn: resp.Result.ModifiedOn,
	}, nil
}

func (c *CloudflareProvider) UpdateRecord(ctx context.Context, rec DNSRecord) (DNSRecord, error) {
	return c.putRecord(ctx, rec)
}

func (c *CloudflareProvider) RestoreRecord(ctx context.Context, before DNSRecord) (DNSRecord, error) {
	return c.putRecord(ctx, before)
}

func (c *CloudflareProvider) putRecord(ctx context.Context, rec DNSRecord) (DNSRecord, error) {
	cleanZone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rec.Zone), "."))
	if !c.allowedZones[cleanZone] {
		return DNSRecord{}, fmt.Errorf("%w: %q", ErrZoneUnauthorized, rec.Zone)
	}
	if strings.TrimSpace(rec.ID) == "" {
		return DNSRecord{}, errors.New("record id is required for scoped cloudflare update")
	}
	zid, err := c.resolveZoneID(ctx, cleanZone)
	if err != nil {
		return DNSRecord{}, err
	}
	owner := firstNonEmpty(rec.OwnerTag, c.ownerTag)
	comment := rec.Comment
	if strings.TrimSpace(comment) == "" {
		comment = ownerCommentPrefix + owner
	}
	body := cfDNSRecordPayload{
		Name:    strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rec.Name), ".")),
		Type:    strings.ToUpper(strings.TrimSpace(rec.Type)),
		Content: strings.TrimSpace(rec.Content),
		TTL:     rec.TTL,
		Proxied: rec.Proxied,
		Comment: comment,
	}
	var resp struct {
		Success bool               `json:"success"`
		Errors  []map[string]any   `json:"errors"`
		Result  cfDNSRecordPayload `json:"result"`
	}
	u := fmt.Sprintf("%s/zones/%s/dns_records/%s", c.baseURL, url.PathEscape(zid), url.PathEscape(rec.ID))
	if err := c.doJSON(ctx, http.MethodPut, u, body, &resp); err != nil {
		return DNSRecord{}, err
	}
	if !resp.Success {
		return DNSRecord{}, fmt.Errorf("cloudflare update record failed: %v", resp.Errors)
	}
	return DNSRecord{
		ID:         resp.Result.ID,
		Zone:       cleanZone,
		Name:       strings.ToLower(strings.TrimSuffix(resp.Result.Name, ".")),
		Type:       strings.ToUpper(resp.Result.Type),
		Content:    strings.TrimSpace(resp.Result.Content),
		TTL:        resp.Result.TTL,
		Proxied:    resp.Result.Proxied,
		OwnerTag:   extractOwnerTag(resp.Result.Comment),
		Comment:    resp.Result.Comment,
		ModifiedOn: resp.Result.ModifiedOn,
	}, nil
}

func (c *CloudflareProvider) doJSON(ctx context.Context, method, rawURL string, reqBody, out any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, bodyReader)
	if err != nil {
		return c.redactError(err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.hc.Do(req)
	if err != nil {
		return c.redactError(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, cfMaxResponseBytes+1))
	if err != nil {
		return c.redactError(err)
	}
	if len(raw) > cfMaxResponseBytes {
		return errors.New("cloudflare api response exceeded 256 KiB bound")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return c.redactError(fmt.Errorf("cloudflare api HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw))))
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return c.redactError(fmt.Errorf("decode cloudflare json: %w", err))
		}
	}
	return nil
}

func resolveSecret(direct, envName, filePath string) (string, error) {
	if s := strings.TrimSpace(direct); s != "" {
		return s, nil
	}
	if e := strings.TrimSpace(envName); e != "" {
		if v := strings.TrimSpace(os.Getenv(e)); v != "" {
			return v, nil
		}
	}
	if fp := strings.TrimSpace(filePath); fp != "" {
		b, err := os.ReadFile(fp)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	}
	return "", nil
}

func validateProviderURL(rawURL string, allowLoopbackHTTP bool) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("invalid dns provider url: %w", err)
	}
	if u.User != nil {
		return errors.New("embedded credentials in dns provider url forbidden")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if !allowLoopbackHTTP {
			return fmt.Errorf("non-https dns provider url %q requires allow_insecure_loopback", rawURL)
		}
		h := strings.ToLower(u.Hostname())
		if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
			return nil
		}
		if h == "localhost" {
			return nil
		}
		return fmt.Errorf("allow_insecure_loopback permits loopback only, got %q", h)
	default:
		return fmt.Errorf("unsupported dns provider url scheme %q", u.Scheme)
	}
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return strings.TrimSpace(a)
	}
	return strings.TrimSpace(b)
}
