package geoip

import (
	"encoding/json"
	"net"
	"strings"
	"testing"
)

func TestMaskIPv4(t *testing.T) {
	raw := net.ParseIP("203.0.113.77")
	m := MaskIP(raw)
	if m.String() != "203.0.113.0" {
		t.Fatalf("got %s, want 203.0.113.0", m)
	}
	if raw.String() != "203.0.113.77" {
		t.Fatal("MaskIP must not mutate the input")
	}
	if MaskString(raw) != "203.0.113.0" {
		t.Fatal("MaskString mismatch")
	}
}

func TestMaskIPv6(t *testing.T) {
	raw := net.ParseIP("2001:db8:abcd:1234:5678:9abc:def0:1111")
	m := MaskIP(raw)
	if m.String() != "2001:db8:abcd::" {
		t.Fatalf("got %s, want 2001:db8:abcd::", m)
	}
	for i := 6; i < 16; i++ {
		if m[i] != 0 {
			t.Fatalf("byte %d not masked", i)
		}
	}
}

func TestMaskIPv4MappedIPv6(t *testing.T) {
	raw := net.ParseIP("::ffff:198.51.100.9")
	if MaskString(raw) != "198.51.100.0" {
		t.Fatalf("got %s", MaskString(raw))
	}
}

func TestResolverFallback(t *testing.T) {
	r, err := NewResolver("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if r.HasData() {
		t.Fatal("expected fallback mode")
	}
	got := r.Resolve("203.0.113.0")
	if got != Unknown {
		t.Fatalf("got %+v, want Unknown", got)
	}
	// Invalid input must not panic.
	if r.Resolve("not-an-ip") != Unknown {
		t.Fatal("invalid prefix should return Unknown")
	}
}

func TestInfoNeverContainsRawIP(t *testing.T) {
	info := Info{ASN: 197207, ISP: "MCI", Country: "IR", Province: "Tehran"}
	b, _ := json.Marshal(info)
	if strings.Contains(string(b), "203.0.113") || strings.Contains(string(b), "77") {
		t.Fatalf("geo info leaks address material: %s", b)
	}
}
