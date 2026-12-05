package dnsmanager

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestCloudflareProviderScopedAllowlistOwnershipAndNoDeletes(t *testing.T) {
	var mu sync.Mutex
	methodCounts := map[string]int{}
	recContent := "203.0.113.10"
	recComment := "clivpn-owner=clivpn-managed"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methodCounts[r.Method]++
		mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer cf-secret-token-xyz" {
			http.Error(w, `{"success":false}`, http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  []map[string]any{{"id": "zone-123", "name": "example.com", "status": "active"}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/zones/zone-123/dns_records":
			mu.Lock()
			c, cm := recContent, recComment
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result": []map[string]any{{
					"id": "rec-999", "zone_name": "example.com", "name": "edge.example.com",
					"type": "A", "content": c, "ttl": 60, "proxied": false, "comment": cm,
				}},
			})
		case r.Method == http.MethodPut && r.URL.Path == "/zones/zone-123/dns_records/rec-999":
			var body cfDNSRecordPayload
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			recContent = body.Content
			recComment = body.Comment
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result": map[string]any{
					"id": "rec-999", "zone_name": "example.com", "name": body.Name,
					"type": body.Type, "content": body.Content, "ttl": body.TTL, "proxied": body.Proxied, "comment": body.Comment,
				},
			})
		default:
			http.Error(w, "unexpected route", http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// Reject remote HTTP without AllowInsecureLoopback and reject wildcards.
	if _, err := NewCloudflareProvider(CloudflareConfig{
		BaseURL: "http://api.cloudflare.com/client/v4", APIToken: "tok", AllowedZones: []string{"example.com"},
	}); err == nil {
		t.Fatal("expected non-https remote URL to be rejected")
	}
	if _, err := NewCloudflareProvider(CloudflareConfig{
		BaseURL: srv.URL, APIToken: "tok", AllowedZones: []string{"*.example.com"}, AllowInsecureLoopback: true,
	}); err == nil {
		t.Fatal("expected wildcard allowed zone to be rejected")
	}

	cf, err := NewCloudflareProvider(CloudflareConfig{
		BaseURL:               srv.URL,
		APIToken:              "cf-secret-token-xyz",
		AllowedZones:          []string{"example.com"},
		OwnerTag:              "clivpn-managed",
		AllowInsecureLoopback: true,
	})
	if err != nil {
		t.Fatalf("NewCloudflareProvider: %v", err)
	}

	ctx := context.Background()
	if err := cf.ValidateZoneAuthorization(ctx, "evil.com"); !errors.Is(err, ErrZoneUnauthorized) {
		t.Fatalf("expected ErrZoneUnauthorized for evil.com, got %v", err)
	}
	if err := cf.ValidateZoneAuthorization(ctx, "example.com"); err != nil {
		t.Fatalf("ValidateZoneAuthorization(example.com): %v", err)
	}
	got, err := cf.GetRecord(ctx, "example.com", "edge.example.com", "A")
	if err != nil || got.Content != "203.0.113.10" || got.OwnerTag != "clivpn-managed" {
		t.Fatalf("GetRecord failed: got=%+v err=%v", got, err)
	}
	updated := got
	updated.Content = "203.0.113.20"
	if _, err := cf.UpdateRecord(ctx, updated); err != nil {
		t.Fatalf("UpdateRecord: %v", err)
	}
	after, err := cf.GetRecord(ctx, "example.com", "edge.example.com", "A")
	if err != nil || after.Content != "203.0.113.20" {
		t.Fatalf("expected updated content, got %+v err=%v", after, err)
	}
	if _, err := cf.RestoreRecord(ctx, got); err != nil {
		t.Fatalf("RestoreRecord: %v", err)
	}
	if methodCounts[http.MethodDelete] != 0 {
		t.Fatalf("CloudflareProvider must NEVER issue DELETE requests")
	}

	// Token must be redacted from error strings on failed HTTP calls.
	badCF, _ := NewCloudflareProvider(CloudflareConfig{
		BaseURL: srv.URL, APIToken: "cf-secret-token-xyz-bad", AllowedZones: []string{"example.com"}, AllowInsecureLoopback: true,
	})
	if _, err := badCF.GetRecord(ctx, "example.com", "edge.example.com", "A"); err == nil || strings.Contains(err.Error(), "cf-secret-token-xyz-bad") {
		t.Fatalf("expected redacted token error, got %v", err)
	}
}
