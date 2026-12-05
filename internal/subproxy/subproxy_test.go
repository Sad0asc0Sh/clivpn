package subproxy

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"clivpn/internal/geoip"
	"clivpn/internal/storage"
	"gopkg.in/yaml.v3"
)

func portMatcher(scores map[uint16]float64) MatchFunc {
	return func(host string, port uint16, remark string) (float64, bool) {
		s, ok := scores[port]
		return s, ok
	}
}

const rawList = "STATUS=Traffic: 12.4GB / 100GB\n" +
	"vless://uuid-1@203.0.113.10:443?type=tcp&security=reality#direct-reality\n" +
	"vless://uuid-2@203.0.113.10:8443?type=ws&security=tls#direct-ws\n" +
	"trojan://pass@203.0.113.20:443#relay-hop\n" +
	"vless://uuid-3@198.51.100.5:2087#unknown-link"

func TestRawURIReorder(t *testing.T) {
	out := string(Reorder([]byte(rawList), portMatcher(map[uint16]float64{8443: 90, 443: 50})))
	lines := strings.Split(out, "\n")
	if len(lines) != 5 {
		t.Fatalf("links must never be deleted: %d lines", len(lines))
	}
	if !strings.HasPrefix(lines[0], "STATUS=") {
		t.Fatalf("info pseudo-node must stay pinned at top: %q", lines[0])
	}
	if !strings.Contains(lines[1], ":8443") || !strings.Contains(lines[2], ":443") {
		t.Fatalf("matched links must sort by score desc:\n%s", out)
	}
	// Unmatched links keep original relative order at the end.
	if !strings.Contains(lines[3], "relay-hop") || !strings.Contains(lines[4], "unknown-link") {
		t.Fatalf("unmatched order broken:\n%s", out)
	}
	for _, orig := range strings.Split(rawList, "\n") {
		if !strings.Contains(out, orig) {
			t.Fatalf("link lost: %s", orig)
		}
	}
}

func TestBase64Reorder(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte(rawList))
	out := Reorder([]byte(encoded), portMatcher(map[uint16]float64{8443: 90, 443: 50}))
	decoded, err := base64.StdEncoding.DecodeString(string(out))
	if err != nil {
		t.Fatalf("output must stay base64: %v", err)
	}
	lines := strings.Split(string(decoded), "\n")
	if len(lines) != 5 || !strings.HasPrefix(lines[0], "STATUS=") || !strings.Contains(lines[1], ":8443") {
		t.Fatalf("base64 reorder wrong:\n%s", decoded)
	}
}

func TestVmessAndSSMatching(t *testing.T) {
	vmessJSON, _ := json.Marshal(map[string]any{"add": "203.0.113.10", "port": "8443", "ps": "direct-ws"})
	vmessURI := "vmess://" + base64.StdEncoding.EncodeToString(vmessJSON)
	ssUserinfo := base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:secretpass"))
	ssURI := "ss://" + ssUserinfo + "@203.0.113.10:443#direct-reality"
	body := vmessURI + "\n" + ssURI
	out := string(Reorder([]byte(body), portMatcher(map[uint16]float64{8443: 90, 443: 50})))
	lines := strings.Split(out, "\n")
	if !strings.HasPrefix(lines[0], "vmess://") {
		t.Fatalf("vmess (8443, score 90) must come first:\n%s", out)
	}
	if len(lines) != 2 {
		t.Fatal("links lost")
	}
}

func TestRemarkMatching(t *testing.T) {
	m := func(host string, port uint16, remark string) (float64, bool) {
		if remark == "direct-ws" {
			return 95, true
		}
		return 0, false
	}
	out := string(Reorder([]byte(rawList), m))
	lines := strings.Split(out, "\n")
	if !strings.Contains(lines[1], "direct-ws") {
		t.Fatalf("remark match must reorder:\n%s", out)
	}
}

const clashYAML = `mixed-port: 7890
proxies:
  - name: A-reality
    type: vless
    server: 203.0.113.10
    port: 443
  - name: B-ws
    type: vless
    server: 203.0.113.10
    port: 8443
  - name: C-unknown
    type: trojan
    server: 198.51.100.5
    port: 2087
proxy-groups:
  - name: AUTO
    type: select
    proxies:
      - A-reality
      - B-ws
      - C-unknown
rules:
  - MATCH,AUTO
`

func TestClashReorder(t *testing.T) {
	out, ok := reorderClash([]byte(clashYAML), portMatcher(map[uint16]float64{8443: 90, 443: 50}))
	if !ok {
		t.Fatal("clash reorder failed")
	}
	s := string(out)
	iB := strings.Index(s, "name: B-ws")
	iA := strings.Index(s, "name: A-reality")
	iC := strings.Index(s, "name: C-unknown")
	if !(iB < iA && iA < iC) {
		t.Fatalf("proxies must reorder B,A,C:\n%s", s)
	}
	// Group names reordered too.
	gi := strings.Index(s, "proxy-groups:")
	groupSection := s[gi:]
	gB := strings.Index(groupSection, "- B-ws")
	gA := strings.Index(groupSection, "- A-reality")
	if gB < 0 || gA < 0 || gB > gA {
		t.Fatalf("proxy-groups names must reorder:\n%s", groupSection)
	}
	if !strings.Contains(s, "MATCH,AUTO") || !strings.Contains(s, "mixed-port: 7890") {
		t.Fatalf("rules/structure must be preserved:\n%s", s)
	}
}

func TestUnknownFormatPassthrough(t *testing.T) {
	body := []byte(`{"custom":"json","links":["a","b"]}`)
	out := Reorder(body, portMatcher(map[uint16]float64{443: 90}))
	if string(out) != string(body) {
		t.Fatal("unsupported formats must pass through verbatim")
	}
}

// --- handler-level tests ---

func testStore(t *testing.T) *storage.Store {
	t.Helper()
	s, err := storage.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestHandlerPassthroughWithoutRankings(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/sub/abc123" {
			t.Errorf("upstream path lost: %s", r.URL.Path)
		}
		if r.Header.Get("User-Agent") != "v2rayN/6.0" {
			t.Errorf("User-Agent not forwarded")
		}
		w.Header().Set("Subscription-Userinfo", "upload=0; download=100; total=1000")
		w.Header().Set("Profile-Update-Interval", "60")
		w.Write([]byte(rawList))
	}))
	defer upstream.Close()

	store := testStore(t)
	resolver, _ := geoip.NewResolver("", "")
	cfg := Config{Enabled: true, UpstreamBaseURL: upstream.URL}
	p, err := New(cfg, resolver, store)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(p.Handler())
	defer srv.Close()

	req, _ := http.NewRequest("GET", srv.URL+"/sub/abc123?flag=1", nil)
	req.Header.Set("User-Agent", "v2rayN/6.0")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 4096)
	n, _ := resp.Body.Read(buf)
	if string(buf[:n]) != rawList {
		t.Fatalf("no rankings must pass through untouched:\n%s", buf[:n])
	}
	if resp.Header.Get("Subscription-Userinfo") == "" || resp.Header.Get("Profile-Update-Interval") != "60" {
		t.Fatal("upstream headers not preserved")
	}
}

func TestHandlerReordersWithLiveRankings(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(rawList))
	}))
	defer upstream.Close()

	store := testStore(t)
	now := time.Now()
	// Fallback resolver yields ASN 0 / Province "unknown".
	if err := store.UpsertRankings([]storage.Ranking{
		{ASN: 0, Province: "unknown", NodeID: "master", InboundID: 2, Score: 90, UpdatedAt: now, ExpiresAt: now.Add(6 * time.Hour)},
		{ASN: 0, Province: "unknown", NodeID: "master", InboundID: 1, Score: 50, UpdatedAt: now, ExpiresAt: now.Add(6 * time.Hour)},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertInbounds([]storage.Inbound{
		{ID: 1, NodeID: "master", Port: 443, Tag: "direct-reality", Direct: true},
		{ID: 2, NodeID: "master", Port: 8443, Tag: "direct-ws", Direct: true},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertNode(storage.Node{ID: "master", Name: "master", Addr: "203.0.113.10:2053", Online: true, LastHeartbeat: now}); err != nil {
		t.Fatal(err)
	}
	resolver, _ := geoip.NewResolver("", "")
	p, _ := New(Config{Enabled: true, UpstreamBaseURL: upstream.URL}, resolver, store)
	srv := httptest.NewServer(p.Handler())
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/sub/abc")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 4096)
	n, _ := resp.Body.Read(buf)
	lines := strings.Split(string(buf[:n]), "\n")
	if len(lines) != 5 || !strings.Contains(lines[1], ":8443") {
		t.Fatalf("handler must reorder by live rankings:\n%s", buf[:n])
	}
}

func TestHandlerExpiredRankingsPassthrough(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(rawList))
	}))
	defer upstream.Close()
	store := testStore(t)
	past := time.Now().Add(-7 * time.Hour)
	_ = store.UpsertRankings([]storage.Ranking{
		{ASN: 0, Province: "unknown", NodeID: "master", InboundID: 2, Score: 90, UpdatedAt: past, ExpiresAt: past.Add(6 * time.Hour)},
	})
	resolver, _ := geoip.NewResolver("", "")
	p, _ := New(Config{Enabled: true, UpstreamBaseURL: upstream.URL}, resolver, store)
	srv := httptest.NewServer(p.Handler())
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/sub/abc")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 4096)
	n, _ := resp.Body.Read(buf)
	if string(buf[:n]) != rawList {
		t.Fatal("expired rankings must pass through untouched")
	}
}

func TestTrustedProxyCIDRParsing(t *testing.T) {
	resolver, _ := geoip.NewResolver("", "")
	store := testStore(t)
	p, err := New(Config{TrustedProxyCIDRs: []string{"127.0.0.0/8", "10.0.0.0/8"}}, resolver, store)
	if err != nil {
		t.Fatal(err)
	}
	if !p.trusted([]byte{127, 0, 0, 1}) {
		t.Fatal("loopback must be trusted")
	}
	if p.trusted([]byte{203, 0, 113, 77}) {
		t.Fatal("public IP must not be trusted")
	}
	if _, err := New(Config{TrustedProxyCIDRs: []string{"bad-cidr"}}, resolver, store); err == nil {
		t.Fatal("invalid CIDR must fail")
	}
}

func TestSubProxyPreservesIdentityCredentialsAndSpeedGamingAcrossDNSFailover(t *testing.T) {
	// Simulates authorized DNS failover keeping the stable public service hostname (edge.example.com)
	// while the backing DNS A-record switches from failed IP to approved backup IP.
	// Existing subscription URLs, user UUIDs/passwords, and Speed/Gaming YAML profiles must remain intact.
	clashSub := `proxies:
  - name: "de-edge-speed"
    type: vless
    server: edge.example.com
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
  - name: "us-west-gaming"
    type: vless
    server: game.example.com
    port: 8443
    uuid: 22222222-2222-2222-2222-222222222222
proxy-groups:
  - name: "⚡ Speed"
    type: url-test
    proxies:
      - de-edge-speed
  - name: "🎮 Gaming"
    type: select
    proxies:
      - us-west-gaming
rules:
  - MATCH,⚡ Speed
`
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/sub/user-token-m5" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(clashSub))
	}))
	defer upstream.Close()

	store := testStore(t)
	now := time.Now().Add(-time.Minute)
	_ = store.UpsertNode(storage.Node{ID: "edge", Name: "edge", Addr: "edge.example.com:2053", Online: true, LastHeartbeat: now})
	_ = store.UpsertNode(storage.Node{ID: "game", Name: "game", Addr: "game.example.com:2053", Online: true, LastHeartbeat: now})
	_ = store.UpsertInbounds([]storage.Inbound{
		{ID: 1, NodeID: "edge", Tag: "de-edge-speed", Port: 443, Protocol: "vless", Direct: true},
		{ID: 2, NodeID: "game", Tag: "us-west-gaming", Port: 8443, Protocol: "vless", Direct: true},
	})
	_ = store.UpsertRankings([]storage.Ranking{
		{ASN: 0, Province: "unknown", NodeID: "edge", InboundID: 1, Score: 92, UpdatedAt: now, ExpiresAt: time.Now().Add(time.Hour)},
		{ASN: 0, Province: "unknown", NodeID: "game", InboundID: 2, Score: 85, UpdatedAt: now, ExpiresAt: time.Now().Add(time.Hour)},
	})

	resolver, _ := geoip.NewResolver("", "")
	p, err := New(Config{Enabled: true, UpstreamBaseURL: upstream.URL}, resolver, store)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(p.Handler())
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/sub/user-token-m5")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 8192)
	n, _ := resp.Body.Read(buf)
	got := string(buf[:n])

	for _, want := range []string{
		"server: edge.example.com",
		"11111111-1111-1111-1111-111111111111",
		"22222222-2222-2222-2222-222222222222",
		"de-edge-speed",
		"us-west-gaming",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("subscription response missing %q after DNS failover compatibility check:\n%s", want, got)
		}
	}
	var parsed struct {
		ProxyGroups []struct {
			Name string `yaml:"name"`
		} `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal([]byte(got), &parsed); err != nil {
		t.Fatalf("yaml decode failed: %v", err)
	}
	var names []string
	for _, g := range parsed.ProxyGroups {
		names = append(names, g.Name)
	}
	joined := strings.Join(names, ",")
	if !strings.Contains(joined, "⚡ Speed") || !strings.Contains(joined, "🎮 Gaming") {
		t.Fatalf("expected Speed & Gaming proxy groups preserved, got %v", names)
	}
}
