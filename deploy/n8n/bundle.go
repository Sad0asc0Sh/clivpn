// Package n8n bundles the reviewed n8n release artifacts: the importable workflow templates,
// the hardened compose file for a dedicated instance, and the environment template. They are
// embedded so the zero-touch installer never depends on the working directory.
package n8n

import (
	"embed"
	"fmt"
	"sort"
)

//go:embed incident-notification.json authorized-dns-recovery.json recovery-verification.json recovery-failure-report.json docker-compose.yml .env.example
var bundle embed.FS

// Version is the security-reviewed n8n release this milestone was validated against.
const Version = "3.4.4"

// WorkflowVersion is the reviewed Phase 6 modular event-routing contract version carried by bundled templates.
const WorkflowVersion = "2.0.0"

// Image is the immutable, digest-pinned image of the reviewed release.
const Image = "docker.n8n.io/n8nio/n8n:" + Version + "@sha256:239af82b5092901ccf086942e1312a535faf6e329053ba653dad310eba119d19"

// templateFiles lists the bundled workflow templates in canonical order.
var templateFiles = []string{
	"incident-notification.json",
	"authorized-dns-recovery.json",
	"recovery-verification.json",
	"recovery-failure-report.json",
}

// TemplateFiles returns the bundled workflow template names in canonical order.
func TemplateFiles() []string {
	return append([]string(nil), templateFiles...)
}

// Template returns one bundled workflow template by file name.
func Template(file string) ([]byte, error) {
	for _, f := range templateFiles {
		if f == file {
			return bundle.ReadFile(file)
		}
	}
	return nil, fmt.Errorf("unknown bundled n8n template %q", file)
}

// Templates returns every bundled workflow template keyed by file name.
func Templates() (map[string][]byte, error) {
	out := make(map[string][]byte, len(templateFiles))
	for _, f := range templateFiles {
		raw, err := bundle.ReadFile(f)
		if err != nil {
			return nil, err
		}
		out[f] = raw
	}
	return out, nil
}

// Compose returns the hardened compose definition of a dedicated instance.
func Compose() ([]byte, error) { return bundle.ReadFile("docker-compose.yml") }

// EnvExample returns the commented environment template for the dedicated instance.
func EnvExample() ([]byte, error) { return bundle.ReadFile(".env.example") }

// Files lists every embedded artifact name in stable order.
func Files() []string {
	names := append([]string(nil), templateFiles...)
	names = append(names, "docker-compose.yml", ".env.example")
	sort.Strings(names)
	return names
}
