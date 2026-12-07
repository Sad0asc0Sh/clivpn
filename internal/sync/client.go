package sync

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"
)

const (
	maxNodeRespBytes     = 4 << 20   // 4 MiB JSON responses
	maxArtifactDownBytes = 256 << 20 // 256 MiB binary downloads
)

func sha256Sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// NodeClient is the remote-node agent HTTP client: enroll, pull config,
// send HMAC-signed health reports, download verified upgrades, push telemetry.
type NodeClient struct {
	base         string
	token        string
	agentVersion string
	arch         string
	osInfo       string
	hc           *http.Client
}

func NewNodeClient(panelURL, token, pinSHA256 string) *NodeClient {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if strings.TrimSpace(pinSHA256) != "" {
		// Self-signed panel cert: authentication is via normalized SHA-256 pin(s).
		tlsCfg.InsecureSkipVerify = true
		tlsCfg.VerifyPeerCertificate = PinVerify(pinSHA256)
	}
	return &NodeClient{
		base:   strings.TrimRight(panelURL, "/"),
		token:  token,
		arch:   runtime.GOARCH,
		osInfo: runtime.GOOS + "/" + runtime.GOARCH,
		hc:     &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsCfg}},
	}
}

// SetMetadata attaches running agent identity metadata to requests.
func (c *NodeClient) SetMetadata(version, arch, osInfo string) {
	if strings.TrimSpace(version) != "" {
		c.agentVersion = strings.TrimSpace(version)
	}
	if strings.TrimSpace(arch) != "" {
		c.arch = strings.TrimSpace(arch)
	}
	if strings.TrimSpace(osInfo) != "" {
		c.osInfo = strings.TrimSpace(osInfo)
	}
}

// SetToken replaces the bearer token (e.g. after exchanging an enrollment token).
func (c *NodeClient) SetToken(token string) {
	c.token = strings.TrimSpace(token)
}

func (c *NodeClient) applyHeaders(req *http.Request, includeAuth bool) {
	if includeAuth && c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if c.agentVersion != "" {
		req.Header.Set("X-CLIVPN-Agent-Version", c.agentVersion)
	}
	if c.arch != "" {
		req.Header.Set("X-CLIVPN-Arch", c.arch)
	}
	if c.osInfo != "" {
		req.Header.Set("X-CLIVPN-OS", c.osInfo)
	}
}

// EnrollCtx exchanges a single-use enrollment token for a bound node credential.
func (c *NodeClient) EnrollCtx(ctx context.Context, er EnrollmentRequest) (*EnrollmentResponse, error) {
	body, err := json.Marshal(er)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/api/v1/nodes/enroll", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	c.applyHeaders(req, false)
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxNodeRespBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("enroll: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out EnrollmentResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	if out.NodeToken != "" {
		c.token = out.NodeToken
	}
	return &out, nil
}

func (c *NodeClient) FetchConfig() (*ConfigResp, error) {
	return c.FetchConfigCtx(context.Background())
}

func (c *NodeClient) FetchConfigCtx(ctx context.Context) (*ConfigResp, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/api/v1/nodes/config", nil)
	if err != nil {
		return nil, err
	}
	c.applyHeaders(req, true)
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("config: HTTP %d", resp.StatusCode)
	}
	var out ConfigResp
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxNodeRespBytes)).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *NodeClient) Push(p IngestPayload) error {
	return c.PushCtx(context.Background(), p)
}

func (c *NodeClient) PushCtx(ctx context.Context, p IngestPayload) error {
	if p.AgentVersion == "" {
		p.AgentVersion = c.agentVersion
	}
	if p.Arch == "" {
		p.Arch = c.arch
	}
	if p.OSInfo == "" {
		p.OSInfo = c.osInfo
	}
	body, err := json.Marshal(p)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/api/v1/nodes/ingest", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	c.applyHeaders(req, true)
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("ingest: HTTP %d", resp.StatusCode)
	}
	return nil
}

// ReportHealthCtx sends a Bearer + HMAC-SHA256 signed health/upgrade status report.
func (c *NodeClient) ReportHealthCtx(ctx context.Context, rep NodeHealthReport) error {
	if rep.AgentVersion == "" {
		rep.AgentVersion = c.agentVersion
	}
	if rep.Arch == "" {
		rep.Arch = c.arch
	}
	if rep.OSInfo == "" {
		rep.OSInfo = c.osInfo
	}
	now := time.Now().UTC()
	if rep.Timestamp <= 0 {
		rep.Timestamp = now.Unix()
	}
	body, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	nb := make([]byte, 16)
	_, _ = rand.Read(nb)
	nonce := hex.EncodeToString(nb)
	const path = "/api/v1/nodes/health"
	sig := SignNodeRequest(HashToken(c.token), http.MethodPost, path, rep.Timestamp, nonce, body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CLIVPN-Timestamp", fmt.Sprintf("%d", rep.Timestamp))
	req.Header.Set("X-CLIVPN-Nonce", nonce)
	req.Header.Set("X-CLIVPN-Signature", sig)
	c.applyHeaders(req, true)
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health: HTTP %d", resp.StatusCode)
	}
	return nil
}

// DownloadVerifiedBinaryCtx streams an authenticated upgrade artifact into a
// temp file inside destDir and verifies its SHA-256 against expectedSHA256.
func (c *NodeClient) DownloadVerifiedBinaryCtx(ctx context.Context, artifactPath, destDir, expectedSHA256 string) (string, error) {
	expectedSHA256 = strings.ToLower(strings.TrimSpace(expectedSHA256))
	if len(expectedSHA256) != 64 {
		return "", fmt.Errorf("invalid expected artifact sha256 %q", expectedSHA256)
	}
	urlStr := artifactPath
	if !strings.HasPrefix(urlStr, "http://") && !strings.HasPrefix(urlStr, "https://") {
		if !strings.HasPrefix(urlStr, "/") {
			urlStr = "/" + urlStr
		}
		urlStr = c.base + urlStr
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
	if err != nil {
		return "", err
	}
	c.applyHeaders(req, true)
	resp, err := c.hc.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download artifact: HTTP %d", resp.StatusCode)
	}
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(destDir, ".clivpn-node-upgrade-*")
	if err != nil {
		return "", err
	}
	tmpPath := f.Name()
	cleanup := func(e error) (string, error) {
		f.Close()
		_ = os.Remove(tmpPath)
		return "", e
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxArtifactDownBytes)); err != nil {
		return cleanup(err)
	}
	actual := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(actual), []byte(expectedSHA256)) != 1 {
		return cleanup(fmt.Errorf("artifact checksum mismatch: expected %s got %s", expectedSHA256, actual))
	}
	if err := f.Chmod(0o755); err != nil {
		return cleanup(err)
	}
	if err := f.Sync(); err != nil {
		return cleanup(err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	return tmpPath, nil
}
