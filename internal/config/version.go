package config

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Version is a parsed semantic version.
type Version struct {
	Major, Minor, Patch int
	Pre                 string
}

var versionRe = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$`)

// ParseVersion parses a strict semantic version; an optional leading "v" is tolerated.
func ParseVersion(raw string) (Version, error) {
	m := versionRe.FindStringSubmatch(strings.TrimSpace(raw))
	if m == nil {
		return Version{}, fmt.Errorf("invalid version %q (want major.minor.patch)", raw)
	}
	num := func(s string) int {
		n, _ := strconv.Atoi(s)
		return n
	}
	return Version{Major: num(m[1]), Minor: num(m[2]), Patch: num(m[3]), Pre: m[4]}, nil
}

func (v Version) String() string {
	s := fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
	if v.Pre != "" {
		return s + "-" + v.Pre
	}
	return s
}

// AtLeast reports whether v is not older than min. A pre-release sorts below the same release.
func (v Version) AtLeast(min Version) bool {
	for _, c := range [][2]int{{v.Major, min.Major}, {v.Minor, min.Minor}, {v.Patch, min.Patch}} {
		if c[0] != c[1] {
			return c[0] > c[1]
		}
	}
	switch {
	case v.Pre != "" && min.Pre == "":
		return false
	default:
		return true
	}
}

// isLoopbackBaseURL reports whether a base URL points at the local machine only.
func isLoopbackBaseURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
