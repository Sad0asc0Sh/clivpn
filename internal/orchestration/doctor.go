package orchestration

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	bundle "clivpn/deploy/n8n"
)

// remoteIDRe is the only shape accepted for a remote workflow identifier. It is used to build
// container file names and CLI arguments, so it is deliberately strict.
var remoteIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

func templateFiles() []string { return bundle.TemplateFiles() }

var forbiddenNodeTypes = map[string]bool{
	"n8n-nodes-base.executecommand":   true,
	"n8n-nodes-base.ssh":              true,
	"n8n-nodes-base.ftp":              true,
	"n8n-nodes-base.localfiletrigger": true,
	"n8n-nodes-base.readwritefile":    true,
	"n8n-nodes-base.readbinaryfile":   true,
	"n8n-nodes-base.writebinaryfile":  true,
	"n8n-nodes-base.graphql":          true,
}

var hardcodedSecretScan = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(cloudflare|api_?token|signing_?secret|password|bearer)\s*[:=]\s*["'][A-Za-z0-9\-._~+/=]{16,}["']`),
	regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`),
	regexp.MustCompile(`\bsk-[A-Za-z0-9]{20,}\b`),
}

type WorkflowTemplateReport struct {
	File            string   `json:"file"`
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	WorkflowVersion string   `json:"workflow_version,omitempty"`
	Active          bool     `json:"active"`
	NodeCount       int      `json:"node_count"`
	WebhookPath     string   `json:"webhook_path,omitempty"`
	Issues          []string `json:"issues,omitempty"`
	Valid           bool     `json:"valid"`
}

// WorkflowTemplate is one importable bundled workflow with its canonical behaviour checksum.
type WorkflowTemplate struct {
	File            string
	ID              string
	Name            string
	WorkflowVersion string
	// WebhookPath is the production URL path n8n serves the workflow under.
	WebhookPath string
	Raw         []byte
	Checksum    string
}

// readTemplate loads one template from dir, or from the embedded bundle when dir is empty.
func readTemplate(dir, file string) ([]byte, error) {
	if strings.TrimSpace(dir) == "" {
		return bundle.Template(file)
	}
	return os.ReadFile(filepath.Join(dir, file))
}

// ValidateWorkflowTemplates audits the importable n8n workflow templates (bundled when dir is
// empty) for schema, deterministic identity, default-disabled posture, forbidden dangerous
// nodes, and zero hardcoded secrets.
func ValidateWorkflowTemplates(dir string) ([]WorkflowTemplateReport, error) {
	var reports []WorkflowTemplateReport
	var firstErr error
	paths := map[string]string{}
	for _, fn := range templateFiles() {
		rep := WorkflowTemplateReport{File: fn, Valid: true}
		raw, err := readTemplate(dir, fn)
		if err != nil {
			rep.Valid = false
			rep.Issues = append(rep.Issues, err.Error())
			reports = append(reports, rep)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		var doc struct {
			ID   string `json:"id"`
			Name string `json:"name"`
			//nolint:revive // intentional: mirrors the n8n template field name.
			Active   bool `json:"active"`
			Settings struct {
				ExecutionOrder string `json:"executionOrder"`
			} `json:"settings"`
			Nodes []struct {
				ID          string         `json:"id"`
				Name        string         `json:"name"`
				Type        string         `json:"type"`
				TypeVersion float64        `json:"typeVersion"`
				WebhookID   string         `json:"webhookId"`
				Parameters  map[string]any `json:"parameters"`
			} `json:"nodes"`
			Connections map[string]any `json:"connections"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			rep.Valid = false
			rep.Issues = append(rep.Issues, "invalid JSON: "+err.Error())
			reports = append(reports, rep)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		rep.ID, rep.Name, rep.Active, rep.NodeCount = doc.ID, doc.Name, doc.Active, len(doc.Nodes)
		rep.WorkflowVersion = WorkflowTagVersion(raw)
		if !remoteIDRe.MatchString(strings.TrimSpace(doc.ID)) {
			rep.Issues = append(rep.Issues, "template id must be a deterministic identifier matching ^[A-Za-z0-9_-]{1,64}$ (imports upsert by id)")
		}
		if strings.TrimSpace(doc.Name) == "" {
			rep.Issues = append(rep.Issues, "missing workflow name")
		}
		if doc.Active {
			rep.Issues = append(rep.Issues, "template must set active=false by default")
		}
		if len(doc.Nodes) == 0 {
			rep.Issues = append(rep.Issues, "workflow must define at least one node")
		}
		if len(doc.Connections) == 0 {
			rep.Issues = append(rep.Issues, "workflow must define node connections")
		}
		hasWebhook := false
		for _, n := range doc.Nodes {
			lt := strings.ToLower(strings.TrimSpace(n.Type))
			if forbiddenNodeTypes[lt] {
				rep.Issues = append(rep.Issues, fmt.Sprintf("forbidden node type %q", n.Type))
			}
			if lt == "n8n-nodes-base.webhook" {
				hasWebhook = true
				if strings.TrimSpace(n.WebhookID) == "" {
					// Verified against n8n 3.4.4: a webhook node without webhookId imports and
					// publishes cleanly but the production webhook is never registered.
					rep.Issues = append(rep.Issues, "webhook node must declare webhookId (n8n 3.x never registers the webhook otherwise)")
				}
				if p, ok := n.Parameters["path"].(string); ok {
					rep.WebhookPath = p
				}
			}
		}
		if !hasWebhook {
			rep.Issues = append(rep.Issues, "workflow missing webhook trigger node")
		}
		if p := rep.WebhookPath; p != "" {
			if other, taken := paths[p]; taken {
				rep.Issues = append(rep.Issues, fmt.Sprintf("webhook path %q is already served by %s", p, other))
			} else {
				paths[p] = fn
			}
		}
		rawStr := string(raw)
		if !strings.Contains(rawStr, "CLIVPN_N8N_SIGNING_SECRET") {
			rep.Issues = append(rep.Issues, "workflow must reference $env.CLIVPN_N8N_SIGNING_SECRET")
		}
		for _, rx := range hardcodedSecretScan {
			if rx.MatchString(rawStr) {
				rep.Issues = append(rep.Issues, "potential hardcoded credential detected")
				break
			}
		}
		if len(rep.Issues) > 0 {
			rep.Valid = false
			if firstErr == nil {
				firstErr = fmt.Errorf("workflow %s invalid: %s", fn, strings.Join(rep.Issues, "; "))
			}
		}
		reports = append(reports, rep)
	}
	return reports, firstErr
}

// LoadWorkflowTemplates validates and loads every importable template (bundled when dir is empty).
func LoadWorkflowTemplates(dir string) ([]WorkflowTemplate, error) {
	reports, err := ValidateWorkflowTemplates(dir)
	if err != nil {
		return nil, err
	}
	out := make([]WorkflowTemplate, 0, len(reports))
	for _, rep := range reports {
		raw, err := readTemplate(dir, rep.File)
		if err != nil {
			return nil, err
		}
		sum, err := DefinitionChecksum(raw)
		if err != nil {
			return nil, err
		}
		// n8n serves a webhook node under /webhook/<path>; probes need the full URL path.
		webhookPath := rep.WebhookPath
		if webhookPath != "" && !strings.HasPrefix(webhookPath, "/webhook/") {
			webhookPath = "/webhook/" + strings.Trim(webhookPath, "/")
		}
		out = append(out, WorkflowTemplate{
			File: rep.File, ID: rep.ID, Name: rep.Name, WorkflowVersion: rep.WorkflowVersion, WebhookPath: webhookPath,
			Raw: raw, Checksum: sum,
		})
	}
	return out, nil
}

// DefinitionChecksum fingerprints the parts of a workflow definition that define its behaviour.
// n8n rewrites bookkeeping fields on export (timestamps, tag ids, version counters, publish
// flags), so only name, tags, nodes, connections, settings and pinData are hashed, in a
// key-order independent form. Both a bare template and an exported document are accepted.
func DefinitionChecksum(raw []byte) (string, error) {
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return "", fmt.Errorf("invalid workflow definition: %w", err)
	}
	if data, ok := doc["data"]; ok {
		if inner, ok := data.(map[string]any); ok {
			doc = inner
		}
	}
	core := map[string]any{}
	for _, k := range []string{"name", "nodes", "connections", "settings", "pinData"} {
		if v, ok := doc[k]; ok {
			core[k] = v
		}
	}
	if tags, ok := doc["tags"].([]any); ok {
		var names []string
		for _, t := range tags {
			switch tv := t.(type) {
			case string:
				names = append(names, tv)
			case map[string]any:
				if n, ok := tv["name"].(string); ok {
					names = append(names, n)
				}
			}
		}
		sort.Strings(names)
		core["tags"] = names
	}
	b, err := json.Marshal(core)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// FirstExportedWorkflow returns the single workflow of an `n8n export:workflow --id` document.
func FirstExportedWorkflow(raw []byte) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if idx := bytes.IndexByte(trimmed, '['); idx >= 0 {
		var docs []json.RawMessage
		if err := json.Unmarshal(trimmed[idx:], &docs); err != nil {
			return nil, fmt.Errorf("invalid n8n export: %w", err)
		}
		if len(docs) == 0 {
			return nil, ErrWorkflowNotFound
		}
		return docs[0], nil
	}
	if idx := bytes.IndexByte(trimmed, '{'); idx >= 0 {
		return trimmed[idx:], nil
	}
	return nil, ErrWorkflowNotFound
}

// HasCLIVPNTag reports whether a workflow definition carries a clivpn-v* provenance tag.
func HasCLIVPNTag(raw []byte) bool {
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return false
	}
	if data, ok := doc["data"].(map[string]any); ok {
		doc = data
	}
	tags, _ := doc["tags"].([]any)
	for _, t := range tags {
		var name string
		switch tv := t.(type) {
		case string:
			name = tv
		case map[string]any:
			name, _ = tv["name"].(string)
		}
		if strings.HasPrefix(name, "clivpn-v") {
			return true
		}
	}
	return false
}

// WorkflowTagVersion extracts the workflow semantic version from a clivpn-wf-v* tag if declared.
func WorkflowTagVersion(raw []byte) string {
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return ""
	}
	if data, ok := doc["data"].(map[string]any); ok {
		doc = data
	}
	tags, _ := doc["tags"].([]any)
	for _, t := range tags {
		var name string
		switch tv := t.(type) {
		case string:
			name = tv
		case map[string]any:
			name, _ = tv["name"].(string)
		}
		if strings.HasPrefix(name, "clivpn-wf-v") {
			return strings.TrimPrefix(name, "clivpn-wf-v")
		}
	}
	return ""
}

// WithWorkflowID rewrites the top-level id of a template definition (legacy in-place upgrades).
func WithWorkflowID(raw []byte, id string) (json.RawMessage, error) {
	if err := ValidateRemoteWorkflowID(id); err != nil {
		return nil, err
	}
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("invalid workflow definition: %w", err)
	}
	doc["id"] = id
	out, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	return out, nil
}

var errNoWorkflowName = errors.New("workflow definition has no name")

// WorkflowName returns the name declared by a workflow definition.
func WorkflowName(raw []byte) (string, error) {
	var doc struct {
		Name string `json:"name"`
		Data *struct {
			Name string `json:"name"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "", fmt.Errorf("invalid workflow definition: %w", err)
	}
	if doc.Data != nil && strings.TrimSpace(doc.Data.Name) != "" {
		return strings.TrimSpace(doc.Data.Name), nil
	}
	if strings.TrimSpace(doc.Name) == "" {
		return "", errNoWorkflowName
	}
	return strings.TrimSpace(doc.Name), nil
}

// TemplateInstallResult summarizes installing embedded n8n workflow templates to disk.
type TemplateInstallResult struct {
	Dir     string   `json:"dir"`
	Written []string `json:"written,omitempty"`
	Updated []string `json:"updated,omitempty"`
	Current []string `json:"current,omitempty"`
	Kept    []string `json:"kept,omitempty"`
}

// HasAllBundledTemplates reports whether dir exists and holds all bundled workflow JSON files.
func HasAllBundledTemplates(dir string) bool {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return false
	}
	for _, fn := range templateFiles() {
		st, err := os.Stat(filepath.Join(trimmed, fn))
		if err != nil || st.IsDir() {
			return false
		}
	}
	return true
}

// InstallBundledTemplates writes the embedded n8n workflow templates (and .env.example) to dir
// and validates the resulting templates on disk. Operator-modified files are preserved unless
// overwrite is true.
func InstallBundledTemplates(dir string, overwrite bool) (TemplateInstallResult, error) {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return TemplateInstallResult{}, errors.New("n8n template target directory is required")
	}
	res := TemplateInstallResult{Dir: trimmed}
	if err := os.MkdirAll(trimmed, 0o755); err != nil {
		return res, fmt.Errorf("create n8n template directory %s: %w", trimmed, err)
	}

	type templateEntry struct {
		name string
		data []byte
	}
	var entries []templateEntry
	for _, fn := range templateFiles() {
		raw, err := bundle.Template(fn)
		if err != nil {
			return res, fmt.Errorf("load embedded template %s: %w", fn, err)
		}
		entries = append(entries, templateEntry{name: fn, data: raw})
	}
	if envRaw, err := bundle.EnvExample(); err == nil {
		entries = append(entries, templateEntry{name: ".env.example", data: envRaw})
	}

	norm := func(b []byte) []byte { return bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")) }
	for _, ent := range entries {
		dst := filepath.Join(trimmed, ent.name)
		existing, readErr := os.ReadFile(dst)
		switch {
		case errors.Is(readErr, os.ErrNotExist):
			if err := os.WriteFile(dst, ent.data, 0o644); err != nil {
				return res, fmt.Errorf("write n8n template %s: %w", dst, err)
			}
			res.Written = append(res.Written, ent.name)
		case readErr != nil:
			return res, fmt.Errorf("read existing n8n template %s: %w", dst, readErr)
		case bytes.Equal(norm(existing), norm(ent.data)):
			res.Current = append(res.Current, ent.name)
		case !overwrite:
			res.Kept = append(res.Kept, ent.name)
		default:
			if err := os.WriteFile(dst, ent.data, 0o644); err != nil {
				return res, fmt.Errorf("update n8n template %s: %w", dst, err)
			}
			res.Updated = append(res.Updated, ent.name)
		}
	}

	if _, err := ValidateWorkflowTemplates(trimmed); err != nil {
		return res, fmt.Errorf("validate installed n8n templates in %s: %w", trimmed, err)
	}
	return res, nil
}
