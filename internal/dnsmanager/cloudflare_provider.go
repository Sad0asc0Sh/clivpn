package dnsmanager

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultCloudflareBaseURL = "https://api.cloudflare.com/client/v4"
	cfMaxResponseBytes       = 256 << 10
	cfMaxListResponseBytes   = 4 << 20
	cfDefaultPageSize        = 100
	cfMaxPageSize            = 5000
	cfMaxListPages           = 1000
	cfDefaultMaxRetries      = 3
	cfDefaultBaseRetryDelay  = 250 * time.Millisecond
	cfDefaultMaxRetryDelay   = 5 * time.Second
	cfDefaultMaxRetryAfter   = 15 * time.Second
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

	PageSize       int
	MaxRetries     int
	BaseRetryDelay time.Duration
	MaxRetryDelay  time.Duration
	MaxRetryAfter  time.Duration
	EnableJitter   *bool
	Now            func() time.Time
	Sleep          func(context.Context, time.Duration) error
}

// CloudflareProvider implements Provider against Cloudflare API v4 using
// zone-scoped credentials, explicit zone allowlists, owner comments, and zero DELETE endpoints.
type CloudflareProvider struct {
	baseURL        string
	token          string
	ownerTag       string
	allowedZones   map[string]bool
	hc             *http.Client
	pageSize       int
	maxRetries     int
	baseRetryDelay time.Duration
	maxRetryDelay  time.Duration
	maxRetryAfter  time.Duration
	jitter         bool
	now            func() time.Time
	sleep          func(context.Context, time.Duration) error

	mu      sync.Mutex
	zoneIDs map[string]string
}

// NewCloudflareProvider constructs an authenticated, zone-allowlisted Cloudflare adapter.
func NewCloudflareProvider(cfg CloudflareConfig) (*CloudflareProvider, error) {
	tok, err := resolveSecret(cfg.APIToken, cfg.APITokenEnv, cfg.APITokenFile)
	if err != nil {
		return nil, fmt.Errorf("%w: cloudflare token: %v", ErrProviderAuthFailed, err)
	}
	if tok == "" {
		return nil, fmt.Errorf("%w: cloudflare scoped api token is required (never hardcoded)", ErrProviderAuthFailed)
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
	pageSize := cfg.PageSize
	if pageSize <= 0 {
		pageSize = cfDefaultPageSize
	}
	if pageSize > cfMaxPageSize {
		pageSize = cfMaxPageSize
	}
	maxRetries := cfg.MaxRetries
	if maxRetries == 0 {
		maxRetries = cfDefaultMaxRetries
	} else if maxRetries < 0 {
		maxRetries = 0
	}
	baseDelay := cfg.BaseRetryDelay
	if baseDelay <= 0 {
		baseDelay = cfDefaultBaseRetryDelay
	}
	maxDelay := cfg.MaxRetryDelay
	if maxDelay <= 0 {
		maxDelay = cfDefaultMaxRetryDelay
	}
	maxRetryAfter := cfg.MaxRetryAfter
	if maxRetryAfter <= 0 {
		maxRetryAfter = cfDefaultMaxRetryAfter
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	sleepFn := cfg.Sleep
	enableJitter := cfg.Sleep == nil
	if sleepFn == nil {
		sleepFn = defaultContextSleep
	}
	if cfg.EnableJitter != nil {
		enableJitter = *cfg.EnableJitter
	}

	return &CloudflareProvider{
		baseURL:        base,
		token:          tok,
		ownerTag:       owner,
		allowedZones:   az,
		hc:             hc,
		pageSize:       pageSize,
		maxRetries:     maxRetries,
		baseRetryDelay: baseDelay,
		maxRetryDelay:  maxDelay,
		maxRetryAfter:  maxRetryAfter,
		jitter:         enableJitter,
		now:            nowFn,
		sleep:          sleepFn,
		zoneIDs:        make(map[string]string),
	}, nil
}

func defaultContextSleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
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
	var sentinel error
	for _, target := range []error{ErrProviderAuthFailed, ErrRateLimited, ErrProviderUnavailable, ErrZoneUnauthorized, ErrPartialDiscovery} {
		if errors.Is(err, target) {
			sentinel = target
			break
		}
	}
	if sentinel != nil {
		return fmt.Errorf("%w: %s", sentinel, msg)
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
	if err := c.doGETWithRetry(ctx, q, cfMaxResponseBytes, &resp); err != nil {
		return "", err
	}
	if !resp.Success {
		return "", fmt.Errorf("%w: cloudflare zone lookup failed: %v", ErrProviderUnavailable, resp.Errors)
	}
	for _, z := range resp.Result {
		if strings.EqualFold(strings.TrimSuffix(z.Name, "."), cleanZone) && strings.TrimSpace(z.ID) != "" {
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
	ZoneID     string `json:"zone_id,omitempty"`
	ZoneName   string `json:"zone_name,omitempty"`
	Name       string `json:"name"`
	Type       string `json:"type"`
	Content    string `json:"content"`
	TTL        int    `json:"ttl"`
	Proxied    bool   `json:"proxied"`
	Comment    string `json:"comment,omitempty"`
	ModifiedOn string `json:"modified_on,omitempty"`
}

type cfResultInfo struct {
	Page       int `json:"page"`
	PerPage    int `json:"per_page"`
	Count      int `json:"count"`
	TotalCount int `json:"total_count"`
	TotalPages int `json:"total_pages"`
}

// extractOwnerTag extracts the explicit clivpn-owner value from a Cloudflare record comment.
// Unprefixed freeform comments do NOT establish CLIVPN ownership.
func extractOwnerTag(comment string) string {
	trimmed := strings.TrimSpace(comment)
	if trimmed == "" {
		return ""
	}
	for _, part := range strings.FieldsFunc(trimmed, func(r rune) bool {
		return r == ';' || r == '|'
	}) {
		seg := strings.TrimSpace(part)
		if strings.HasPrefix(strings.ToLower(seg), ownerCommentPrefix) {
			rest := strings.TrimSpace(seg[len(ownerCommentPrefix):])
			if fields := strings.Fields(rest); len(fields) > 0 {
				return fields[0]
			}
			return ""
		}
	}
	if idx := strings.Index(strings.ToLower(trimmed), ownerCommentPrefix); idx >= 0 {
		rest := strings.TrimSpace(trimmed[idx+len(ownerCommentPrefix):])
		if fields := strings.Fields(rest); len(fields) > 0 {
			return strings.TrimRight(fields[0], ";|")
		}
	}
	return ""
}

func recordBelongsToZone(cleanZone, expectedZoneID string, r cfDNSRecordPayload) (string, error) {
	if zName := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.ZoneName), ".")); zName != "" && zName != cleanZone {
		return "", fmt.Errorf("%w: record %q reports out-of-scope zone_name %q (expected %q)", ErrZoneUnauthorized, r.Name, r.ZoneName, cleanZone)
	}
	if zID := strings.TrimSpace(r.ZoneID); zID != "" && expectedZoneID != "" && zID != expectedZoneID {
		return "", fmt.Errorf("%w: record %q reports mismatched zone_id %q (expected %q)", ErrZoneUnauthorized, r.Name, r.ZoneID, expectedZoneID)
	}
	cleanName := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Name), "."))
	if cleanName == "" || (cleanName != cleanZone && !strings.HasSuffix(cleanName, "."+cleanZone)) {
		return "", fmt.Errorf("%w: record FQDN %q falls outside authorized zone %q", ErrZoneUnauthorized, r.Name, cleanZone)
	}
	return cleanName, nil
}

func (c *CloudflareProvider) ListRecords(ctx context.Context, zone string) ([]DNSRecord, error) {
	res, err := c.ListZoneRecords(ctx, zone)
	if err != nil {
		return nil, err
	}
	return res.Records, nil
}

// ListZoneRecords performs read-only paginated enumeration of all DNS records within an allowed zone,
// respecting rate limits/Retry-After, deduplicating by provider ID, and rejecting out-of-scope records.
func (c *CloudflareProvider) ListZoneRecords(ctx context.Context, zone string) (ZoneDiscoveryResult, error) {
	cleanZone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	out := ZoneDiscoveryResult{
		Provider:     c.Name(),
		Zone:         cleanZone,
		DiscoveredAt: c.now().UTC(),
	}
	if cleanZone == "" || !c.allowedZones[cleanZone] {
		return out, fmt.Errorf("%w: %q", ErrZoneUnauthorized, zone)
	}
	zid, err := c.resolveZoneID(ctx, cleanZone)
	if err != nil {
		return out, err
	}
	out.ZoneID = zid

	dedup := make([]DNSRecord, 0)
	seenIdx := make(map[string]int)
	totalPages := 0
	totalCount := 0

	for page := 1; page <= cfMaxListPages; page++ {
		u := fmt.Sprintf("%s/zones/%s/dns_records?page=%d&per_page=%d",
			c.baseURL, url.PathEscape(zid), page, c.pageSize)
		var resp struct {
			Success    bool                 `json:"success"`
			Errors     []map[string]any     `json:"errors"`
			Result     []cfDNSRecordPayload `json:"result"`
			ResultInfo *cfResultInfo        `json:"result_info,omitempty"`
		}
		if err := c.doGETWithRetry(ctx, u, cfMaxListResponseBytes, &resp); err != nil {
			out.Records = dedup
			out.DeduplicatedCount = len(dedup)
			out.Partial = out.PagesFetched > 0 || errors.Is(err, ErrPartialDiscovery)
			if out.Partial && !errors.Is(err, ErrPartialDiscovery) {
				return out, fmt.Errorf("%w: %v", ErrPartialDiscovery, err)
			}
			return out, err
		}
		if !resp.Success {
			out.Records = dedup
			out.DeduplicatedCount = len(dedup)
			out.Partial = out.PagesFetched > 0
			return out, fmt.Errorf("%w: cloudflare list records page %d failed: %v", ErrPartialDiscovery, page, resp.Errors)
		}
		out.PagesFetched++

		if resp.ResultInfo != nil {
			if resp.ResultInfo.Page > 0 && resp.ResultInfo.Page != page {
				out.Partial = true
				return out, fmt.Errorf("%w: requested page %d, got page %d", ErrPartialDiscovery, page, resp.ResultInfo.Page)
			}
			if resp.ResultInfo.Count > 0 && resp.ResultInfo.Count != len(resp.Result) {
				out.Partial = true
				return out, fmt.Errorf("%w: page %d reported count=%d but returned %d records", ErrPartialDiscovery, page, resp.ResultInfo.Count, len(resp.Result))
			}
			if resp.ResultInfo.TotalCount > 0 {
				totalCount = resp.ResultInfo.TotalCount
				out.TotalCountExpected = totalCount
			}
			if resp.ResultInfo.TotalPages > 0 {
				totalPages = resp.ResultInfo.TotalPages
				out.TotalPagesExpected = totalPages
			} else if totalCount > 0 {
				perPage := c.pageSize
				if resp.ResultInfo.PerPage > 0 {
					perPage = resp.ResultInfo.PerPage
				}
				totalPages = (totalCount + perPage - 1) / perPage
				out.TotalPagesExpected = totalPages
			}
		}

		for _, r := range resp.Result {
			out.RawCount++
			recID := strings.TrimSpace(r.ID)
			if recID == "" {
				out.Partial = true
				return out, fmt.Errorf("%w: cloudflare record %q missing stable provider id", ErrPartialDiscovery, r.Name)
			}
			cleanName, zerr := recordBelongsToZone(cleanZone, zid, r)
			if zerr != nil {
				out.Partial = true
				return out, zerr
			}
			recType := strings.ToUpper(strings.TrimSpace(r.Type))
			if recType == "" {
				out.Partial = true
				return out, fmt.Errorf("%w: cloudflare record %q missing type", ErrPartialDiscovery, r.ID)
			}
			rec := DNSRecord{
				ID:         recID,
				Zone:       cleanZone,
				ZoneID:     firstNonEmpty(r.ZoneID, zid),
				Name:       cleanName,
				Type:       recType,
				Content:    strings.TrimSpace(r.Content),
				TTL:        r.TTL,
				Proxied:    r.Proxied,
				OwnerTag:   extractOwnerTag(r.Comment),
				Comment:    r.Comment,
				ModifiedOn: strings.TrimSpace(r.ModifiedOn),
			}
			if idx, dup := seenIdx[recID]; dup {
				dedup[idx] = rec
				out.DuplicatesRemoved++
			} else {
				seenIdx[recID] = len(dedup)
				dedup = append(dedup, rec)
			}
		}

		if totalPages > 0 {
			if page < totalPages && len(resp.Result) == 0 {
				out.Records = dedup
				out.DeduplicatedCount = len(dedup)
				out.Partial = true
				return out, fmt.Errorf("%w: empty page %d before expected total_pages=%d", ErrPartialDiscovery, page, totalPages)
			}
			if page >= totalPages {
				if totalCount > 0 && out.RawCount < totalCount {
					out.Records = dedup
					out.DeduplicatedCount = len(dedup)
					out.Partial = true
					return out, fmt.Errorf("%w: fetched raw_count=%d below expected total_count=%d", ErrPartialDiscovery, out.RawCount, totalCount)
				}
				out.Complete = true
				out.Records = dedup
				out.DeduplicatedCount = len(dedup)
				return out, nil
			}
			continue
		}

		// Server omitted result_info pagination totals: fewer results than per_page terminates cleanly.
		if len(resp.Result) < c.pageSize {
			out.Complete = true
			out.Records = dedup
			out.DeduplicatedCount = len(dedup)
			return out, nil
		}
	}

	out.Records = dedup
	out.DeduplicatedCount = len(dedup)
	out.Partial = true
	return out, fmt.Errorf("%w: exceeded max page bound (%d)", ErrPartialDiscovery, cfMaxListPages)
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
	if err := c.doGETWithRetry(ctx, u, cfMaxResponseBytes, &resp); err != nil {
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
		ZoneID:     firstNonEmpty(r.ZoneID, zid),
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
		ZoneID:     firstNonEmpty(resp.Result.ZoneID, zid),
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
		ZoneID:     firstNonEmpty(resp.Result.ZoneID, zid),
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
	return c.doJSONOnce(ctx, method, rawURL, reqBody, out, cfMaxResponseBytes)
}

func (c *CloudflareProvider) doGETWithRetry(ctx context.Context, rawURL string, maxBytes int64, out any) error {
	var lastErr error
	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		if ctx.Err() != nil {
			if lastErr != nil {
				return c.redactError(lastErr)
			}
			return ctx.Err()
		}
		retryAfter, retryable, err := c.doGETOnce(ctx, rawURL, maxBytes, out)
		if err == nil {
			return nil
		}
		lastErr = err
		if !retryable || attempt >= c.maxRetries || ctx.Err() != nil {
			return c.redactError(err)
		}
		if retryAfter > c.maxRetryAfter {
			return c.redactError(fmt.Errorf("%w: retry-after %s exceeds bounded limit %s", ErrRateLimited, retryAfter, c.maxRetryAfter))
		}
		backoff := c.baseRetryDelay << attempt
		if backoff > c.maxRetryDelay {
			backoff = c.maxRetryDelay
		}
		if c.jitter {
			backoff = addPositiveJitter(backoff, c.maxRetryDelay)
		}
		wait := backoff
		if retryAfter > wait {
			wait = retryAfter
		}
		if dl, hasDL := ctx.Deadline(); hasDL {
			rem := dl.Sub(c.now())
			if rem <= 0 {
				return c.redactError(err)
			}
			if wait > rem {
				return c.redactError(fmt.Errorf("%w: backoff %s exceeds context deadline (%v)", err, wait, rem))
			}
		}
		if serr := c.sleep(ctx, wait); serr != nil {
			return c.redactError(serr)
		}
	}
	return c.redactError(lastErr)
}

func (c *CloudflareProvider) doGETOnce(ctx context.Context, rawURL string, maxBytes int64, out any) (retryAfter time.Duration, retryable bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, false, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.hc.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return 0, false, fmt.Errorf("%w: %v", ErrProviderUnavailable, err)
		}
		return 0, isRetryableNetError(err), fmt.Errorf("%w: %v", ErrProviderUnavailable, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return 0, ctx.Err() == nil, fmt.Errorf("%w: read body: %v", ErrProviderUnavailable, err)
	}
	if int64(len(raw)) > maxBytes {
		return 0, false, fmt.Errorf("cloudflare api response exceeded %d byte bound", maxBytes)
	}

	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return 0, false, fmt.Errorf("%w: cloudflare api HTTP %d: %s", ErrProviderAuthFailed, resp.StatusCode, strings.TrimSpace(string(raw)))
	case resp.StatusCode == http.StatusTooManyRequests:
		ra, raOK := parseRetryAfter(resp.Header.Get("Retry-After"), c.now())
		if !raOK {
			ra = 0
		}
		return ra, true, fmt.Errorf("%w: cloudflare api HTTP 429: %s", ErrRateLimited, strings.TrimSpace(string(raw)))
	case resp.StatusCode == http.StatusInternalServerError || resp.StatusCode == http.StatusBadGateway ||
		resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == http.StatusGatewayTimeout:
		ra, _ := parseRetryAfter(resp.Header.Get("Retry-After"), c.now())
		return ra, true, fmt.Errorf("%w: cloudflare api HTTP %d: %s", ErrProviderUnavailable, resp.StatusCode, strings.TrimSpace(string(raw)))
	case resp.StatusCode < 200 || resp.StatusCode >= 300:
		return 0, false, fmt.Errorf("cloudflare api HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}

	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return 0, false, fmt.Errorf("%w: decode cloudflare json: %v", ErrPartialDiscovery, err)
		}
	}
	return 0, false, nil
}

func (c *CloudflareProvider) doJSONOnce(ctx context.Context, method, rawURL string, reqBody, out any, maxBytes int64) error {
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
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return c.redactError(err)
	}
	if int64(len(raw)) > maxBytes {
		return errors.New("cloudflare api response exceeded 256 KiB bound")
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return c.redactError(fmt.Errorf("%w: cloudflare api HTTP %d: %s", ErrProviderAuthFailed, resp.StatusCode, strings.TrimSpace(string(raw))))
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

func parseRetryAfter(val string, now time.Time) (time.Duration, bool) {
	v := strings.TrimSpace(val)
	if v == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(v); err == nil {
		if secs <= 0 {
			return 0, true
		}
		return time.Duration(secs) * time.Second, true
	}
	if when, err := http.ParseTime(v); err == nil {
		d := when.Sub(now)
		if d <= 0 {
			return 0, true
		}
		return d, true
	}
	return 0, false
}

func isRetryableNetError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) {
		return true
	}
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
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

// SupportsChangeEvents reports whether CloudflareProvider can read a change stream
// for zone-scoped tokens. Zone-scoped DNS tokens do not receive push streams or account
// audit logs by default, so this returns false and triggers clean polling fallback.
func (c *CloudflareProvider) SupportsChangeEvents() bool { return false }

// ListChangeEvents reports that zone-scoped Cloudflare DNS tokens lack a push change feed,
// allowing the synchronization coordinator to fall back deterministically to full zone polling.
func (c *CloudflareProvider) ListChangeEvents(ctx context.Context, zone string, _ time.Time, _ string) (DNSChangeFeedResult, error) {
	if err := c.ValidateZoneAuthorization(ctx, zone); err != nil {
		return DNSChangeFeedResult{}, err
	}
	return DNSChangeFeedResult{
		Supported: false,
		Reason:    "cloudflare zone-scoped tokens use polling fallback",
		FetchedAt: c.now().UTC(),
	}, nil
}

func addPositiveJitter(backoff, maxDelay time.Duration) time.Duration {
	if backoff <= 0 {
		return backoff
	}
	capJitter := backoff / 4
	if capJitter <= 0 {
		return backoff
	}
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return backoff
	}
	n := binary.LittleEndian.Uint64(buf[:])
	out := backoff + time.Duration(n%uint64(capJitter+1))
	if maxDelay > 0 && out > maxDelay {
		return maxDelay
	}
	return out
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return strings.TrimSpace(a)
	}
	return strings.TrimSpace(b)
}
