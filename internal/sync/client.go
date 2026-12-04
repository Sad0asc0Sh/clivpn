package sync

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

func sha256Sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// NodeClient is the stateless agent side: pull config, push batches.
type NodeClient struct {
	base  string
	token string
	hc    *http.Client
}

func NewNodeClient(panelURL, token, pinSHA256 string) *NodeClient {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if pinSHA256 != "" {
		// Self-signed panel cert: authentication is via the SHA-256 pin.
		tlsCfg.InsecureSkipVerify = true
		tlsCfg.VerifyPeerCertificate = PinVerify(pinSHA256)
	}
	return &NodeClient{
		base:  strings.TrimRight(panelURL, "/"),
		token: token,
		hc:    &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsCfg}},
	}
}

func (c *NodeClient) FetchConfig() (*ConfigResp, error) {
	req, _ := http.NewRequest("GET", c.base+"/api/v1/nodes/config", nil)
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("config: HTTP %d", resp.StatusCode)
	}
	var out ConfigResp
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *NodeClient) Push(p IngestPayload) error {
	body, err := json.Marshal(p)
	if err != nil {
		return err
	}
	req, _ := http.NewRequest("POST", c.base+"/api/v1/nodes/ingest", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("ingest: HTTP %d", resp.StatusCode)
	}
	return nil
}
