package reporter

import (
	"fmt"
	"html/template"
	"os"
	"strings"
	"time"

	"github.com/filastudio/laravel-vigil-scanner/internal/models"
)

const htmlTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Laravel Vigil — Security Report</title>
  <style>
    :root {
      --critical: #dc2626; --high: #ea580c; --medium: #d97706;
      --low: #2563eb; --info: #6b7280;
      --bg: #0f172a; --surface: #1e293b; --border: #334155;
      --text: #e2e8f0; --text-muted: #94a3b8;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { font-family: 'Inter', system-ui, sans-serif; background: var(--bg); color: var(--text); line-height: 1.6; }
    .container { max-width: 1100px; margin: 0 auto; padding: 2rem 1.5rem; }
    header { border-bottom: 1px solid var(--border); padding-bottom: 1.5rem; margin-bottom: 2rem; }
    header h1 { font-size: 1.75rem; font-weight: 700; color: #f8fafc; }
    header h1 span { color: #f97316; }
    .meta { color: var(--text-muted); font-size: 0.875rem; margin-top: 0.5rem; }
    .summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 1rem; margin-bottom: 2rem; }
    .summary-card { background: var(--surface); border: 1px solid var(--border); border-radius: 0.75rem; padding: 1.25rem; text-align: center; }
    .summary-card .count { font-size: 2.5rem; font-weight: 800; line-height: 1; }
    .summary-card .label { font-size: 0.75rem; font-weight: 600; letter-spacing: 0.1em; margin-top: 0.5rem; color: var(--text-muted); }
    .critical .count { color: var(--critical); }
    .high .count { color: var(--high); }
    .medium .count { color: var(--medium); }
    .low .count { color: var(--low); }
    .info .count { color: var(--info); }
    .total .count { color: #f8fafc; }
    .section-title { font-size: 1.125rem; font-weight: 600; margin-bottom: 1rem; padding-bottom: 0.5rem; border-bottom: 1px solid var(--border); }
    .finding { background: var(--surface); border: 1px solid var(--border); border-radius: 0.75rem; padding: 1.25rem; margin-bottom: 1rem; border-left: 4px solid var(--border); }
    .finding.critical { border-left-color: var(--critical); }
    .finding.high { border-left-color: var(--high); }
    .finding.medium { border-left-color: var(--medium); }
    .finding.low { border-left-color: var(--low); }
    .finding.info { border-left-color: var(--info); }
    .finding-header { display: flex; align-items: flex-start; gap: 0.75rem; margin-bottom: 0.75rem; }
    .badge { font-size: 0.7rem; font-weight: 700; letter-spacing: 0.08em; padding: 0.2rem 0.6rem; border-radius: 9999px; white-space: nowrap; flex-shrink: 0; margin-top: 0.2rem; }
    .badge.critical { background: #7f1d1d; color: #fca5a5; }
    .badge.high { background: #7c2d12; color: #fdba74; }
    .badge.medium { background: #78350f; color: #fcd34d; }
    .badge.low { background: #1e3a8a; color: #93c5fd; }
    .badge.info { background: #374151; color: #d1d5db; }
    .finding-title { font-size: 1rem; font-weight: 600; color: #f8fafc; }
    .finding-meta { font-size: 0.8rem; color: var(--text-muted); margin-bottom: 0.5rem; }
    .finding-meta code { background: #0f172a; padding: 0.1rem 0.4rem; border-radius: 0.25rem; font-family: monospace; }
    .finding-desc { font-size: 0.875rem; color: var(--text-muted); margin-bottom: 0.75rem; }
    .finding-fix { background: #0f2a1a; border: 1px solid #166534; border-radius: 0.5rem; padding: 0.75rem 1rem; font-size: 0.875rem; }
    .finding-fix strong { color: #4ade80; }
    .empty { text-align: center; padding: 3rem; color: var(--text-muted); }
    .empty .icon { font-size: 3rem; margin-bottom: 1rem; }
    footer { text-align: center; color: var(--text-muted); font-size: 0.8rem; margin-top: 3rem; padding-top: 1.5rem; border-top: 1px solid var(--border); }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>Laravel <span>Vigil</span> — Security Report</h1>
      <div class="meta">
        <strong>Project:</strong> {{.ProjectPath}} &nbsp;|&nbsp;
        <strong>Scanned:</strong> {{.ScannedAt}} &nbsp;|&nbsp;
        <strong>Total findings:</strong> {{.Summary.Total}}
      </div>
    </header>

    <div class="summary-grid">
      <div class="summary-card critical"><div class="count">{{.Summary.Critical}}</div><div class="label">CRITICAL</div></div>
      <div class="summary-card high"><div class="count">{{.Summary.High}}</div><div class="label">HIGH</div></div>
      <div class="summary-card medium"><div class="count">{{.Summary.Medium}}</div><div class="label">MEDIUM</div></div>
      <div class="summary-card low"><div class="count">{{.Summary.Low}}</div><div class="label">LOW</div></div>
      <div class="summary-card info"><div class="count">{{.Summary.Info}}</div><div class="label">INFO</div></div>
      <div class="summary-card total"><div class="count">{{.Summary.Total}}</div><div class="label">TOTAL</div></div>
    </div>

    {{if eq .Summary.Total 0}}
    <div class="empty">
      <div class="icon">✅</div>
      <p>No security issues found!</p>
    </div>
    {{else}}
    <div class="section-title">Findings</div>
    {{range .Findings}}
    <div class="finding {{.SeverityClass}}">
      <div class="finding-header">
        <span class="badge {{.SeverityClass}}">{{.SeverityUpper}}</span>
        <div class="finding-title">{{.Title}}</div>
      </div>
      <div class="finding-meta">
        <code>{{.RuleID}}</code> &nbsp;·&nbsp; {{.Scanner}}
        {{if .File}} &nbsp;·&nbsp; <code>{{.FileLocation}}</code>{{end}}
      </div>
      <div class="finding-desc">{{.Description}}</div>
      {{if .Remediation}}
      <div class="finding-fix"><strong>Fix:</strong> {{.Remediation}}</div>
      {{end}}
    </div>
    {{end}}
    {{end}}

    <footer>Generated by <strong>Laravel Vigil</strong> · <a href="https://github.com/filastudio/laravel-vigil-scanner" style="color:#f97316">github.com/filastudio/laravel-vigil-scanner</a></footer>
  </div>
</body>
</html>`

type htmlFinding struct {
	Title         string
	SeverityClass string
	SeverityUpper string
	RuleID        string
	Scanner       string
	File          string
	FileLocation  string
	Description   string
	Remediation   string
}

type htmlData struct {
	ProjectPath string
	ScannedAt   string
	Summary     models.Summary
	Findings    []htmlFinding
}

func (r *Reporter) writeHTML(result *models.ScanResult) error {
	var findings []htmlFinding
	for _, f := range result.Findings {
		loc := f.File
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		findings = append(findings, htmlFinding{
			Title:         f.Title,
			SeverityClass: strings.ToLower(string(f.Severity)),
			SeverityUpper: strings.ToUpper(string(f.Severity)),
			RuleID:        f.RuleID,
			Scanner:       f.Scanner,
			File:          f.File,
			FileLocation:  loc,
			Description:   f.Description,
			Remediation:   f.Remediation,
		})
	}

	data := htmlData{
		ProjectPath: result.ProjectPath,
		ScannedAt:   result.ScannedAt.Format(time.RFC1123),
		Summary:     result.Summary,
		Findings:    findings,
	}

	tmpl, err := template.New("report").Parse(htmlTemplate)
	if err != nil {
		return fmt.Errorf("parsing HTML template: %w", err)
	}

	outPath := r.outputPath("vigil-report.html")
	f, err := os.Create(outPath)
	if err != nil {
		return err
	}
	defer f.Close()

	if err := tmpl.Execute(f, data); err != nil {
		return fmt.Errorf("rendering HTML template: %w", err)
	}

	fmt.Printf("  [info] HTML report written to: %s\n", outPath)
	return nil
}
