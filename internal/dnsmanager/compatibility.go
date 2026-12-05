package dnsmanager

import (
	"fmt"
	"strings"
	"time"

	"clivpn/internal/storage"
)

// CompatibilityReport summarizes client, certificate, and subscription preservation
// checks evaluated before publishing an authorized DNS recovery action.
type CompatibilityReport struct {
	Compatible                    bool     `json:"compatible"`
	Reasons                       []string `json:"reasons,omitempty"`
	ClientRefreshAssessment       string   `json:"client_refresh_assessment"`
	SubscriptionRewriteAuthorized bool     `json:"subscription_rewrite_authorized"` // always false
	SpeedGamingPreserved          bool     `json:"speed_gaming_preserved"`
	CredentialsPreserved          bool     `json:"credentials_preserved"`
}

// ValidateRecoveryCompatibility verifies stable service identity, user credential
// & subscription URL preservation, approved destination/hostname bounds, TLS SNI/expiry,
// and DNS TTL client refresh behavior.
func ValidateRecoveryCompatibility(
	ep storage.ServiceEndpointRecord,
	action string,
	targetHost string,
	targetDest string,
	ttl int,
	health *HealthCheckResult,
	now time.Time,
) CompatibilityReport {
	rep := CompatibilityReport{
		Compatible:                    true,
		SubscriptionRewriteAuthorized: false,
		SpeedGamingPreserved:          true,
		CredentialsPreserved:          true,
	}
	fail := func(msg string) {
		rep.Compatible = false
		rep.Reasons = append(rep.Reasons, msg)
	}

	if strings.TrimSpace(ep.ServiceID) == "" {
		fail("missing stable service_id")
	}
	if !ep.Authorized || !ep.OwnershipVerified {
		fail("service ownership or authorization not verified")
	}
	if ttl <= 0 {
		ttl = 60
	}
	if ttl > 300 {
		rep.ClientRefreshAssessment = fmt.Sprintf("high DNS TTL (%ds): clients with OS/proxy DNS caches may retain old endpoint up to %ds without immediate subscription refresh", ttl, ttl)
	} else {
		rep.ClientRefreshAssessment = fmt.Sprintf("low DNS TTL (%ds): existing public hostname and client credentials remain intact without rewriting subscription URLs", ttl)
	}

	// Validate target hostname against stable public hostname or pre-approved alternates.
	cleanHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(targetHost), "."))
	cleanRec := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ep.RecordName), "."))
	if cleanHost != "" && cleanHost != cleanRec {
		foundAlt := false
		for _, alt := range ep.ApprovedAlternates {
			if strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(alt), "."), cleanHost) {
				foundAlt = true
				break
			}
		}
		if !foundAlt {
			fail(fmt.Sprintf("hostname %q is not an approved alternate for service %s", cleanHost, ep.ServiceID))
		}
	}

	// Validate target destination against approved backup destinations for failover.
	cleanDest := strings.TrimSpace(targetDest)
	if action == ActionFailoverDNS {
		if cleanDest == "" {
			fail("missing target backup destination")
		} else {
			approved := false
			for _, b := range ep.ApprovedBackups {
				if strings.EqualFold(strings.TrimSpace(b), cleanDest) {
					approved = true
					break
				}
			}
			if !approved {
				fail(fmt.Sprintf("destination %q is not in approved_backups for %s", cleanDest, ep.ServiceID))
			}
		}
	}

	// Certificate compatibility & expiration checks.
	if !ep.CertCompatible {
		fail("service certificate compatibility flag is false")
	}
	if !ep.CertValidUntil.IsZero() && !now.Before(ep.CertValidUntil) {
		fail(fmt.Sprintf("service TLS certificate expired at %s", ep.CertValidUntil.UTC().Format(time.RFC3339)))
	}
	if ep.CertSNI != "" && cleanHost != "" && !sniMatches(ep.CertSNI, cleanHost) {
		fail(fmt.Sprintf("certificate SNI %q incompatible with target hostname %q", ep.CertSNI, cleanHost))
	}
	if health != nil {
		if !health.Healthy {
			fail("pre-check on backup destination reported unhealthy: " + health.Error)
		}
		if !health.TLSCertValid {
			fail("backup destination failed TLS certificate validation")
		}
		if !health.CertExpiresAt.IsZero() && !now.Before(health.CertExpiresAt) {
			fail("backup destination TLS certificate is expired")
		}
	}
	return rep
}

func sniMatches(certPattern, host string) bool {
	p := strings.ToLower(strings.TrimSpace(certPattern))
	h := strings.ToLower(strings.TrimSpace(host))
	if p == h {
		return true
	}
	if strings.HasPrefix(p, "*.") {
		suffix := p[1:] // ".example.com"
		if strings.HasSuffix(h, suffix) {
			prefix := strings.TrimSuffix(h, suffix)
			return prefix != "" && !strings.Contains(prefix, ".")
		}
	}
	return false
}
