package subproxy

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"xui-insight/internal/geoip"
	"xui-insight/internal/storage"
)

// Config mirrors the sub_proxy section of config.yaml.
type Config struct {
	Enabled           bool     `yaml:"enabled"`
	ListenAddr        string   `yaml:"listen_addr"`
	UpstreamBaseURL   string   `yaml:"upstream_sub_base_url"`
	TrustedProxyCIDRs []string `yaml:"trusted_proxy_cidrs"`
	TLSCert           string   `yaml:"tls_cert"`
	TLSKey            string   `yaml:"tls_key"`
}

// Proxy is the optional ISP-aware subscription endpoint in panel mode.
type Proxy struct {
	cfg      Config
	resolver *geoip.Resolver
	store    *storage.Store
	cidrs    []*net.IPNet
	hc       *http.Client
}

func New(cfg Config, resolver *geoip.Resolver, store *storage.Store) (*Proxy, error) {
	p := &Proxy{cfg: cfg, resolver: resolver, store: store, hc: &http.Client{Timeout: 20 * time.Second}}
	for _, c := range cfg.TrustedProxyCIDRs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			return nil, fmt.Errorf("trusted_proxy_cidrs: %w", err)
		}
		p.cidrs = append(p.cidrs, n)
	}
	return p, nil
}

// callerPrefix resolves the caller IP (honoring trusted reverse proxies),
// masks it in RAM and returns the geo info. The raw IP is never stored.
func (p *Proxy) callerPrefix(r *http.Request) geoip.Info {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	if ip != nil && p.trusted(ip) {
		if cf := r.Header.Get("CF-Connecting-IP"); cf != "" {
			if parsed := net.ParseIP(strings.TrimSpace(cf)); parsed != nil {
				ip = parsed
			}
		} else if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			first := strings.TrimSpace(strings.SplitN(xff, ",", 2)[0])
			if parsed := net.ParseIP(first); parsed != nil {
				ip = parsed
			}
		}
	}
	if ip == nil {
		return geoip.Unknown
	}
	prefix := geoip.MaskString(ip) // raw IP discarded here
	return p.resolver.Resolve(prefix)
}

func (p *Proxy) trusted(ip net.IP) bool {
	for _, n := range p.cidrs {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// BuildMatcher joins live rankings with discovered inbounds/nodes into a
// host:port/remark matcher. Exported for the subtest dry-run CLI.
func BuildMatcher(rankings []storage.Ranking, inbounds []storage.Inbound, nodes []storage.Node) MatchFunc {
	type target struct {
		host  string
		port  uint16
		tag   string
		score float64
	}
	nodeHost := map[string]string{}
	for _, n := range nodes {
		h := n.Addr
		if hh, _, err := net.SplitHostPort(h); err == nil {
			h = hh
		}
		nodeHost[n.ID] = h
	}
	inboundByID := map[string]storage.Inbound{}
	for _, i := range inbounds {
		inboundByID[fmt.Sprintf("%s|%d", i.NodeID, i.ID)] = i
	}
	var targets []target
	for _, r := range rankings {
		i, ok := inboundByID[fmt.Sprintf("%s|%d", r.NodeID, r.InboundID)]
		if !ok {
			continue
		}
		targets = append(targets, target{host: nodeHost[r.NodeID], port: i.Port, tag: i.Tag, score: r.Score})
	}
	return func(host string, port uint16, remark string) (float64, bool) {
		for _, t := range targets {
			if port == t.port && t.host != "" && strings.EqualFold(host, t.host) {
				return t.score, true
			}
			if remark != "" && t.tag != "" && strings.EqualFold(remark, t.tag) {
				return t.score, true
			}
		}
		return 0, false
	}
}

// RankingsFor looks up non-expired rankings with province->ASN fallback.
func (p *Proxy) RankingsFor(asn uint, province string, now time.Time) []storage.Ranking {
	rs, _ := p.store.Rankings(asn, province, now)
	if len(rs) == 0 && province != "" {
		rs, _ = p.store.Rankings(asn, "", now)
	}
	return rs
}

func (p *Proxy) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		info := p.callerPrefix(r)

		upstream := strings.TrimRight(p.cfg.UpstreamBaseURL, "/") + r.URL.Path
		if r.URL.RawQuery != "" {
			upstream += "?" + r.URL.RawQuery
		}
		req, err := http.NewRequestWithContext(r.Context(), "GET", upstream, nil)
		if err != nil {
			http.Error(w, "bad upstream", http.StatusBadGateway)
			return
		}
		if ua := r.Header.Get("User-Agent"); ua != "" {
			req.Header.Set("User-Agent", ua)
		}
		resp, err := p.hc.Do(req)
		if err != nil {
			http.Error(w, "upstream unreachable", http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		if err != nil {
			http.Error(w, "upstream read error", http.StatusBadGateway)
			return
		}
		for _, h := range []string{"Subscription-Userinfo", "Profile-Update-Interval", "Content-Disposition", "Content-Type"} {
			if v := resp.Header.Get(h); v != "" {
				w.Header().Set(h, v)
			}
		}
		if resp.StatusCode != http.StatusOK {
			w.WriteHeader(resp.StatusCode)
			w.Write(body)
			return
		}

		rankings := p.RankingsFor(info.ASN, info.Province, time.Now())
		if len(rankings) == 0 {
			w.Write(body) // no valid ranking: untouched passthrough
			return
		}
		inbs, _ := p.store.Inbounds()
		nodes, _ := p.store.Nodes()
		out := Reorder(body, BuildMatcher(rankings, inbs, nodes))
		w.Write(out)
	})
}