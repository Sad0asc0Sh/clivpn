// Package geoip resolves masked IP prefixes to (ASN, ISP, Country, Province)
// using local GeoLite2 MMDB files. It degrades gracefully when the MMDB files
// are absent and caches results in an LRU keyed strictly by masked prefixes.
package geoip

import (
	"container/list"
	"net"
	"sync"

	"github.com/oschwald/maxminddb-golang"
)

// Info is the anonymized geo result. It contains no IP address of any kind.
type Info struct {
	ASN      uint   `json:"asn"`
	ISP      string `json:"isp"`
	Country  string `json:"country"`
	Province string `json:"province"`
}

// Unknown is returned when no MMDB data is available.
var Unknown = Info{ASN: 0, ISP: "unknown", Country: "??", Province: "unknown"}

const cacheCap = 4096

type cacheEntry struct {
	key string
	val Info
}

// Resolver reads GeoLite2-ASN and GeoLite2-City MMDB files.
type Resolver struct {
	mu      sync.Mutex
	asnDB   *maxminddb.Reader
	cityDB  *maxminddb.Reader
	ll      *list.List
	entries map[string]*list.Element
}

// NewResolver opens the MMDB files at the given paths. Missing files are not
// an error: the resolver then returns Unknown for every lookup (fallback mode).
func NewResolver(asnPath, cityPath string) (*Resolver, error) {
	r := &Resolver{ll: list.New(), entries: make(map[string]*list.Element)}
	if asnPath != "" {
		if db, err := maxminddb.Open(asnPath); err == nil {
			r.asnDB = db
		}
	}
	if cityPath != "" {
		if db, err := maxminddb.Open(cityPath); err == nil {
			r.cityDB = db
		}
	}
	return r, nil
}

// HasData reports whether at least one MMDB file was loaded.
func (r *Resolver) HasData() bool {
	return r != nil && (r.asnDB != nil || r.cityDB != nil)
}

// HasASN reports whether the ASN MMDB database is loaded.
func (r *Resolver) HasASN() bool {
	return r != nil && r.asnDB != nil
}

// HasCity reports whether the City MMDB database is loaded.
func (r *Resolver) HasCity() bool {
	return r != nil && r.cityDB != nil
}

// Close releases the MMDB readers.
func (r *Resolver) Close() {
	if r.asnDB != nil {
		_ = r.asnDB.Close()
	}
	if r.cityDB != nil {
		_ = r.cityDB.Close()
	}
}

// Resolve looks up a masked prefix string ("203.0.113.0" / "2001:db8:abcd::").
// The prefix is re-masked defensively before use.
func (r *Resolver) Resolve(prefix string) Info {
	ip := net.ParseIP(prefix)
	if ip == nil {
		return Unknown
	}
	key := MaskString(ip)
	if key == "" {
		return Unknown
	}

	r.mu.Lock()
	if el, ok := r.entries[key]; ok {
		r.ll.MoveToFront(el)
		v := el.Value.(*cacheEntry).val
		r.mu.Unlock()
		return v
	}
	r.mu.Unlock()

	info := r.lookup(net.ParseIP(key))

	r.mu.Lock()
	defer r.mu.Unlock()
	if el, ok := r.entries[key]; ok {
		r.ll.MoveToFront(el)
		return el.Value.(*cacheEntry).val
	}
	el := r.ll.PushFront(&cacheEntry{key: key, val: info})
	r.entries[key] = el
	if r.ll.Len() > cacheCap {
		oldest := r.ll.Back()
		if oldest != nil {
			r.ll.Remove(oldest)
			delete(r.entries, oldest.Value.(*cacheEntry).key)
		}
	}
	if r.asnDB != nil || r.cityDB != nil {
		if info.ASN != 0 || info.ISP != "unknown" || info.Country != "??" {
			return NormalizeInfo(info)
		}
	}
	return info
}

func (r *Resolver) lookup(masked net.IP) Info {
	info := Unknown
	if r.asnDB != nil {
		var rec struct {
			ASN uint   `maxminddb:"autonomous_system_number"`
			Org string `maxminddb:"autonomous_system_organization"`
		}
		if err := r.asnDB.Lookup(masked, &rec); err == nil && (rec.ASN != 0 || rec.Org != "") {
			info.ASN = rec.ASN
			if rec.Org != "" {
				info.ISP = rec.Org
			}
		}
	}
	if r.cityDB != nil {
		var rec struct {
			Country struct {
				ISO string `maxminddb:"iso_code"`
			} `maxminddb:"country"`
			Subdivisions []struct {
				Names map[string]string `maxminddb:"names"`
			} `maxminddb:"subdivisions"`
		}
		if err := r.cityDB.Lookup(masked, &rec); err == nil {
			if rec.Country.ISO != "" {
				info.Country = rec.Country.ISO
			}
			if len(rec.Subdivisions) > 0 {
				if n := rec.Subdivisions[0].Names["en"]; n != "" {
					info.Province = n
				}
			}
		}
	}
	if r.asnDB != nil || r.cityDB != nil {
		if info.ASN != 0 || info.ISP != "unknown" || info.Country != "??" {
			return NormalizeInfo(info)
		}
	}
	return info
}
