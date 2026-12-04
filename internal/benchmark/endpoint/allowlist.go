// Package endpoint implements an operator-controlled, authenticated HTTP/HTTPS
// benchmark service with strict allowlists, bounded concurrency, rate limits,
// rolling daily traffic budgets, zero disk storage, and no open-proxy or
// arbitrary-redirect capabilities.
package endpoint

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// Closed set of supported benchmark endpoint subpaths.
const (
	PathHealth   = "/bench/v1/health"
	PathRTT      = "/bench/v1/rtt"
	PathDownload = "/bench/v1/download"
	PathUpload   = "/bench/v1/upload"
)

// AllowlistEntry configures one explicitly permitted benchmark endpoint.
type AllowlistEntry struct {
	EndpointID       string `json:"endpoint_id" yaml:"endpoint_id"`
	BaseURL          string `json:"base_url" yaml:"base_url"`
	Purpose          string `json:"purpose" yaml:"purpose"`
	Region           string `json:"region,omitempty" yaml:"region,omitempty"`
	MaxDownloadBytes int64  `json:"max_download_bytes,omitempty" yaml:"max_download_bytes,omitempty"`
	MaxUploadBytes   int64  `json:"max_upload_bytes,omitempty" yaml:"max_upload_bytes,omitempty"`
}

// Allowlist restricts benchmark traffic strictly to operator-configured
// endpoint IDs and subpaths.
type Allowlist struct {
	entries map[string]allowlistItem
}

type allowlistItem struct {
	entry   AllowlistEntry
	baseURL *url.URL
}

func isForbiddenHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return true
	}
	if h == "metadata.google.internal" || strings.HasSuffix(h, ".internal") && strings.Contains(h, "metadata") {
		return true
	}
	ip := net.ParseIP(h)
	if ip == nil {
		return false
	}
	if ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return true
	}
	// AWS/GCP metadata address 169.254.169.254 and EC2 IPv6 metadata fd00:ec2::254.
	if ip.Equal(net.ParseIP("169.254.169.254")) || ip.Equal(net.ParseIP("fd00:ec2::254")) {
		return true
	}
	return false
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// ValidateBaseURL checks that a benchmark endpoint base URL uses HTTPS (or HTTP
// strictly for loopback when allowLoopbackHTTP is true), carries no credentials,
// no query/fragment, no non-root path, and does not target metadata/link-local IPs.
func ValidateBaseURL(rawURL string, allowLoopbackHTTP bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("invalid base_url %q: %w", rawURL, err)
	}
	if u.User != nil {
		return nil, fmt.Errorf("endpoint base_url must not contain userinfo")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("endpoint base_url must not contain query or fragment")
	}
	if u.Path != "" && u.Path != "/" {
		return nil, fmt.Errorf("endpoint base_url must not specify a non-root path %q", u.Path)
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("endpoint base_url missing host")
	}
	if isForbiddenHost(host) {
		return nil, fmt.Errorf("endpoint host %q is forbidden", host)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
	case "http":
		if !allowLoopbackHTTP || !isLoopbackHost(host) {
			return nil, fmt.Errorf("http scheme is allowed only for explicit loopback testing")
		}
	default:
		return nil, fmt.Errorf("unsupported endpoint scheme %q (must be https)", u.Scheme)
	}
	u.Scheme = scheme
	u.Path = ""
	u.RawPath = ""
	return u, nil
}

// NewAllowlist constructs a validated benchmark destination allowlist.
func NewAllowlist(entries []AllowlistEntry, allowLoopbackHTTP bool) (*Allowlist, error) {
	out := &Allowlist{entries: make(map[string]allowlistItem, len(entries))}
	for _, e := range entries {
		id := strings.TrimSpace(e.EndpointID)
		if id == "" {
			return nil, fmt.Errorf("allowlist entry missing endpoint_id")
		}
		if _, exists := out.entries[id]; exists {
			return nil, fmt.Errorf("duplicate allowlist endpoint_id %q", id)
		}
		u, err := ValidateBaseURL(e.BaseURL, allowLoopbackHTTP)
		if err != nil {
			return nil, fmt.Errorf("endpoint %q: %w", id, err)
		}
		e.EndpointID = id
		e.BaseURL = u.String()
		out.entries[id] = allowlistItem{entry: e, baseURL: u}
	}
	return out, nil
}

// Resolve resolves an allowlisted endpoint_id and predefined benchmark subpath.
// Arbitrary destination URLs, path traversal, and unknown endpoints are rejected.
func (a *Allowlist) Resolve(endpointID, subPath string) (*url.URL, AllowlistEntry, error) {
	if a == nil {
		return nil, AllowlistEntry{}, fmt.Errorf("benchmark allowlist is not configured")
	}
	item, ok := a.entries[strings.TrimSpace(endpointID)]
	if !ok {
		return nil, AllowlistEntry{}, fmt.Errorf("endpoint_id %q is not in allowlist", endpointID)
	}
	switch subPath {
	case PathHealth, PathRTT, PathDownload, PathUpload:
	default:
		return nil, AllowlistEntry{}, fmt.Errorf("forbidden benchmark path %q", subPath)
	}
	resolved := *item.baseURL
	resolved.Path = subPath
	resolved.RawQuery = ""
	resolved.Fragment = ""
	return &resolved, item.entry, nil
}

// Entries returns a snapshot of configured allowlist entries.
func (a *Allowlist) Entries() []AllowlistEntry {
	if a == nil {
		return nil
	}
	out := make([]AllowlistEntry, 0, len(a.entries))
	for _, it := range a.entries {
		out = append(out, it.entry)
	}
	return out
}

// ErrRedirectForbidden is returned whenever a benchmark HTTP endpoint attempts
// an HTTP redirect.
var ErrRedirectForbidden = errors.New("benchmark HTTP redirects are forbidden")

// NoRedirectClient wraps hc (or creates a default client) so redirects always
// fail closed rather than chasing arbitrary external targets.
func NoRedirectClient(hc *http.Client) *http.Client {
	if hc == nil {
		return &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return ErrRedirectForbidden
			},
		}
	}
	clone := *hc
	clone.CheckRedirect = func(*http.Request, []*http.Request) error {
		return ErrRedirectForbidden
	}
	return &clone
}
