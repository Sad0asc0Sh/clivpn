// Package subproxy implements the ISP-aware Smart Subscription Proxy:
// it reorders (never deletes) subscription links by live Direct-quality
// rankings for the caller's (ASN, Province).
package subproxy

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// MatchFunc resolves a link's host:port (or remark) to a Direct quality score.
type MatchFunc func(host string, port uint16, remark string) (score float64, ok bool)

var uriSchemes = []string{"vless://", "vmess://", "trojan://", "ss://", "hy2://", "hysteria2://", "wireguard://"}

type link struct {
	line   string
	isURI  bool
	host   string
	port   uint16
	remark string
}

func parseLink(line string) link {
	l := link{line: line}
	trimmed := strings.TrimSpace(line)
	lower := strings.ToLower(trimmed)
	matched := false
	for _, s := range uriSchemes {
		if strings.HasPrefix(lower, s) {
			matched = true
			break
		}
	}
	if !matched {
		return l
	}
	l.isURI = true
	rest := trimmed[strings.Index(trimmed, "://")+3:]

	// Fragment = remark.
	if i := strings.Index(rest, "#"); i >= 0 {
		l.remark, _ = url.QueryUnescape(rest[i+1:])
		rest = rest[:i]
	}

	if strings.HasPrefix(lower, "vmess://") {
		if b, err := decodeBase64Any(rest); err == nil {
			var v struct {
				Add  string      `json:"add"`
				Port interface{} `json:"port"`
				PS   string      `json:"ps"`
			}
			if json.Unmarshal(b, &v) == nil {
				l.host = v.Add
				switch p := v.Port.(type) {
				case float64:
					l.port = uint16(p)
				case string:
					n, _ := strconv.Atoi(p)
					l.port = uint16(n)
				}
				if l.remark == "" {
					l.remark = v.PS
				}
				return l
			}
		}
		return l
	}

	if strings.HasPrefix(lower, "ss://") {
		// SIP002: userinfo@host:port  — or legacy base64(method:pass@host:port).
		if i := strings.LastIndex(rest, "@"); i >= 0 {
			rest = rest[i+1:]
		} else if b, err := decodeBase64Any(rest); err == nil {
			s := string(b)
			if i := strings.LastIndex(s, "@"); i >= 0 {
				rest = s[i+1:]
			}
		}
	} else if i := strings.LastIndex(rest, "@"); i >= 0 {
		rest = rest[i+1:]
	}

	// Strip query params.
	if i := strings.Index(rest, "?"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.Index(rest, "/"); i >= 0 {
		rest = rest[:i]
	}
	host, portStr, err := net.SplitHostPort(rest)
	if err != nil {
		l.host = rest
		return l
	}
	p, _ := strconv.Atoi(portStr)
	l.host, l.port = host, uint16(p)
	return l
}

func decodeBase64Any(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, base64.CorruptInputError(0)
}

// Reorder detects the subscription format and reorders links by score.
// Supported: raw URI lists, Base64-encoded URI lists, Clash/Mihomo YAML.
// Anything else passes through verbatim. No link is ever deleted.
func Reorder(body []byte, match MatchFunc) []byte {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return body
	}
	// Clash / Mihomo YAML.
	if strings.Contains(trimmed, "proxies:") {
		if out, ok := reorderClash([]byte(trimmed), match); ok {
			return out
		}
	}
	// Base64-encoded URI list.
	if decoded, err := decodeBase64Any(trimmed); err == nil && looksLikeURIList(string(decoded)) {
		out := reorderURIList(string(decoded), match)
		return []byte(base64.StdEncoding.EncodeToString([]byte(out)))
	}
	// Raw URI list.
	if looksLikeURIList(trimmed) {
		return []byte(reorderURIList(trimmed, match))
	}
	// Unsupported format: verbatim passthrough.
	return body
}

func looksLikeURIList(s string) bool {
	for _, line := range strings.Split(s, "\n") {
		lower := strings.ToLower(strings.TrimSpace(line))
		for _, sch := range uriSchemes {
			if strings.HasPrefix(lower, sch) {
				return true
			}
		}
	}
	return false
}

func reorderURIList(body string, match MatchFunc) string {
	type scored struct {
		line  string
		score float64
		idx   int
	}
	var info, matched, unmatched []string
	var ms []scored
	for i, line := range strings.Split(body, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		l := parseLink(line)
		if !l.isURI {
			info = append(info, line) // subscription-info pseudo-nodes stay pinned on top
			continue
		}
		if s, ok := match(l.host, l.port, l.remark); ok {
			ms = append(ms, scored{line: line, score: s, idx: i})
		} else {
			unmatched = append(unmatched, line)
		}
	}
	sort.SliceStable(ms, func(i, j int) bool { return ms[i].score > ms[j].score })
	for _, m := range ms {
		matched = append(matched, m.line)
	}
	out := append(info, matched...)
	out = append(out, unmatched...)
	return strings.Join(out, "\n")
}

// reorderClash reorders proxies: and the proxy name lists inside
// proxy-groups:, preserving all other YAML structure and rules.
func reorderClash(body []byte, match MatchFunc) ([]byte, bool) {
	var root yaml.Node
	if err := yaml.Unmarshal(body, &root); err != nil || len(root.Content) == 0 {
		return nil, false
	}
	doc := root.Content[0]
	if doc.Kind != yaml.MappingNode {
		return nil, false
	}
	proxies := mappingValue(doc, "proxies")
	if proxies == nil || proxies.Kind != yaml.SequenceNode {
		return nil, false
	}

	nameScore := map[string]float64{}
	type pentry struct {
		node  *yaml.Node
		score float64
		ok    bool
		idx   int
	}
	entries := make([]pentry, 0, len(proxies.Content))
	for i, p := range proxies.Content {
		if p.Kind != yaml.MappingNode {
			entries = append(entries, pentry{node: p, idx: i})
			continue
		}
		name := scalarValue(mappingValue(p, "name"))
		server := scalarValue(mappingValue(p, "server"))
		portN, _ := strconv.Atoi(scalarValue(mappingValue(p, "port")))
		s, ok := match(server, uint16(portN), name)
		if ok {
			nameScore[name] = s
		}
		entries = append(entries, pentry{node: p, score: s, ok: ok, idx: i})
	}
	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].ok != entries[j].ok {
			return entries[i].ok
		}
		if entries[i].ok && entries[j].ok {
			return entries[i].score > entries[j].score
		}
		return entries[i].idx < entries[j].idx
	})
	proxies.Content = make([]*yaml.Node, len(entries))
	for i, e := range entries {
		proxies.Content[i] = e.node
	}

	// Reorder names inside proxy-groups.
	if groups := mappingValue(doc, "proxy-groups"); groups != nil && groups.Kind == yaml.SequenceNode {
		for _, g := range groups.Content {
			if g.Kind != yaml.MappingNode {
				continue
			}
			pl := mappingValue(g, "proxies")
			if pl == nil || pl.Kind != yaml.SequenceNode {
				continue
			}
			type nentry struct {
				node  *yaml.Node
				score float64
				ok    bool
				idx   int
			}
			ns := make([]nentry, 0, len(pl.Content))
			for i, n := range pl.Content {
				s, ok := nameScore[n.Value]
				ns = append(ns, nentry{node: n, score: s, ok: ok, idx: i})
			}
			sort.SliceStable(ns, func(i, j int) bool {
				if ns[i].ok != ns[j].ok {
					return ns[i].ok
				}
				if ns[i].ok && ns[j].ok {
					return ns[i].score > ns[j].score
				}
				return ns[i].idx < ns[j].idx
			})
			pl.Content = make([]*yaml.Node, len(ns))
			for i, e := range ns {
				pl.Content[i] = e.node
			}
		}
	}

	out, err := yaml.Marshal(&root)
	if err != nil {
		return nil, false
	}
	return out, true
}

func mappingValue(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func scalarValue(n *yaml.Node) string {
	if n == nil {
		return ""
	}
	return n.Value
}
