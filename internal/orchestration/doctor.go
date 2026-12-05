package orchestration

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var expectedWorkflowFiles = []string{
	"incident-notification.json",
	"authorized-dns-recovery.json",
	"recovery-verification.json",
	"recovery-failure-report.json",
}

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
	File        string   `json:"file"`
	Name        string   `json:"name"`
	Active      bool     `json:"active"`
	NodeCount   int      `json:"node_count"`
	WebhookPath string   `json:"webhook_path,omitempty"`
	Issues      []string `json:"issues,omitempty"`
	Valid       bool     `json:"valid"`
}

// ValidateWorkflowTemplates audits importable deploy/n8n/*.json templates for schema,
// default-disabled posture, forbidden dangerous nodes, and zero hardcoded secrets.
func ValidateWorkflowTemplates(dir string) ([]WorkflowTemplateReport, error) {
	if strings.TrimSpace(dir) == "" {
		dir = filepath.Join("deploy", "n8n")
	}
	var reports []WorkflowTemplateReport
	var firstErr error
	for _, fn := range expectedWorkflowFiles {
		full := filepath.Join(dir, fn)
		rep := WorkflowTemplateReport{File: fn, Valid: true}
		raw, err := os.ReadFile(full)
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
			Name     string `json:"name"`
			Active   bool   `json:"active"`
			Settings struct {
				ExecutionOrder string `json:"executionOrder"`
			} `json:"settings"`
			Nodes []struct {
				ID          string         `json:"id"`
				Name        string         `json:"name"`
				Type        string         `json:"type"`
				TypeVersion float64        `json:"typeVersion"`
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
		rep.Name = doc.Name
		rep.Active = doc.Active
		rep.NodeCount = len(doc.Nodes)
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
				if p, ok := n.Parameters["path"].(string); ok {
					rep.WebhookPath = p
				}
			}
		}
		if !hasWebhook {
			rep.Issues = append(rep.Issues, "workflow missing webhook trigger node")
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
