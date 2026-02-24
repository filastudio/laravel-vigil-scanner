package reporter

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/filastudio/laravel-vigil-scanner/internal/models"
)

// Reporter handles output of scan results.
type Reporter struct {
	outputDir string
}

// New creates a new Reporter.
func New(outputDir string) *Reporter {
	return &Reporter{outputDir: outputDir}
}

// Report generates output in the specified formats.
func (r *Reporter) Report(result *models.ScanResult, formats []string) error {
	for _, format := range formats {
		switch strings.ToLower(format) {
		case "console", "":
			r.printConsole(result)
		case "json":
			if err := r.writeJSON(result); err != nil {
				fmt.Fprintf(os.Stderr, "  [warn] Failed to write JSON report: %v\n", err)
			}
		case "sarif":
			if err := r.writeSARIF(result); err != nil {
				fmt.Fprintf(os.Stderr, "  [warn] Failed to write SARIF report: %v\n", err)
			}
		case "markdown", "md":
			if err := r.writeMarkdown(result); err != nil {
				fmt.Fprintf(os.Stderr, "  [warn] Failed to write Markdown report: %v\n", err)
			}
		case "html":
			if err := r.writeHTML(result); err != nil {
				fmt.Fprintf(os.Stderr, "  [warn] Failed to write HTML report: %v\n", err)
			}
		}
	}
	return nil
}

// ============================================================
// Console Reporter
// ============================================================

var (
	styleCritical = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#FF0000"))
	styleHigh     = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#FF6600"))
	styleMedium   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#FFAA00"))
	styleLow      = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#00AAFF"))
	styleInfo     = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#888888"))
	styleBold     = lipgloss.NewStyle().Bold(true)
	styleGreen    = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#00CC00"))
	styleDim      = lipgloss.NewStyle().Foreground(lipgloss.Color("#666666"))
)

func (r *Reporter) printConsole(result *models.ScanResult) {
	fmt.Println()
	fmt.Println(styleBold.Render("  Laravel Vigil — Security Scan Results"))
	fmt.Println(styleDim.Render(fmt.Sprintf("  Project: %s", result.ProjectPath)))
	fmt.Println(styleDim.Render(fmt.Sprintf("  Scanned: %s", result.ScannedAt.Format(time.RFC1123))))
	fmt.Println()

	if len(result.Findings) == 0 {
		fmt.Println(styleGreen.Render("  ✓ No security issues found!"))
		fmt.Println()
		return
	}

	// Group findings by severity
	groups := map[models.Severity][]models.Finding{
		models.SeverityCritical: {},
		models.SeverityHigh:     {},
		models.SeverityMedium:   {},
		models.SeverityLow:      {},
		models.SeverityInfo:     {},
	}
	severityOrder := []models.Severity{
		models.SeverityCritical,
		models.SeverityHigh,
		models.SeverityMedium,
		models.SeverityLow,
		models.SeverityInfo,
	}
	for _, f := range result.Findings {
		groups[f.Severity] = append(groups[f.Severity], f)
	}

	for _, sev := range severityOrder {
		findings := groups[sev]
		if len(findings) == 0 {
			continue
		}

		sevStyle := severityStyle(sev)
		fmt.Println(sevStyle.Render(fmt.Sprintf("  ── %s (%d) ──────────────────────────────", strings.ToUpper(string(sev)), len(findings))))
		fmt.Println()

		for _, f := range findings {
			fmt.Printf("  %s  %s\n", sevStyle.Render(fmt.Sprintf("[%s]", strings.ToUpper(string(f.Severity)))), styleBold.Render(f.Title))
			if f.RuleID != "" {
				fmt.Printf("  %s\n", styleDim.Render(fmt.Sprintf("Rule: %s | Scanner: %s", f.RuleID, f.Scanner)))
			}
			if f.File != "" {
				loc := f.File
				if f.Line > 0 {
					loc = fmt.Sprintf("%s:%d", f.File, f.Line)
				}
				fmt.Printf("  %s %s\n", styleDim.Render("File:"), loc)
			}
			fmt.Printf("  %s\n", f.Description)
			if f.Remediation != "" {
				fmt.Printf("  %s %s\n", styleDim.Render("Fix:"), f.Remediation)
			}
			fmt.Println()
		}
	}

	// Summary table
	fmt.Println(styleBold.Render("  ── Summary ─────────────────────────────────────────"))
	fmt.Println()
	printSummaryRow := func(label lipgloss.Style, name string, count int) {
		fmt.Printf("  %-20s %d\n", label.Render(name), count)
	}
	printSummaryRow(styleCritical, "CRITICAL", result.Summary.Critical)
	printSummaryRow(styleHigh, "HIGH", result.Summary.High)
	printSummaryRow(styleMedium, "MEDIUM", result.Summary.Medium)
	printSummaryRow(styleLow, "LOW", result.Summary.Low)
	printSummaryRow(styleInfo, "INFO", result.Summary.Info)
	fmt.Printf("  %-20s %d\n", styleBold.Render("TOTAL"), result.Summary.Total)
	fmt.Println()
}

func severityStyle(s models.Severity) lipgloss.Style {
	switch s {
	case models.SeverityCritical:
		return styleCritical
	case models.SeverityHigh:
		return styleHigh
	case models.SeverityMedium:
		return styleMedium
	case models.SeverityLow:
		return styleLow
	default:
		return styleInfo
	}
}

// ============================================================
// JSON Reporter
// ============================================================

func (r *Reporter) writeJSON(result *models.ScanResult) error {
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}

	outPath := r.outputPath("vigil-report.json")
	if err := os.WriteFile(outPath, data, 0644); err != nil {
		return err
	}
	fmt.Printf("  [info] JSON report written to: %s\n", outPath)
	return nil
}

// ============================================================
// SARIF Reporter
// ============================================================

type sarifReport struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name            string      `json:"name"`
	Version         string      `json:"version"`
	InformationURI  string      `json:"informationUri"`
	Rules           []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string                 `json:"id"`
	Name             string                 `json:"name"`
	ShortDescription map[string]string      `json:"shortDescription"`
	Properties       map[string]interface{} `json:"properties"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   map[string]string `json:"message"`
	Locations []sarifLocation `json:"locations,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

func (r *Reporter) writeSARIF(result *models.ScanResult) error {
	// Build rules list
	rulesSeen := make(map[string]bool)
	var sarifRules []sarifRule
	for _, f := range result.Findings {
		if !rulesSeen[f.RuleID] && f.RuleID != "" {
			rulesSeen[f.RuleID] = true
			sarifRules = append(sarifRules, sarifRule{
				ID:   f.RuleID,
				Name: f.Title,
				ShortDescription: map[string]string{
					"text": f.Description,
				},
				Properties: map[string]interface{}{
					"security-severity": severityToSARIFScore(f.Severity),
				},
			})
		}
	}

	// Build results
	var sarifResults []sarifResult
	for _, f := range result.Findings {
		sr := sarifResult{
			RuleID: f.RuleID,
			Level:  severityToSARIFLevel(f.Severity),
			Message: map[string]string{
				"text": f.Description,
			},
		}
		if f.File != "" {
			loc := sarifLocation{
				PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{URI: f.File},
				},
			}
			if f.Line > 0 {
				loc.PhysicalLocation.Region = &sarifRegion{StartLine: f.Line}
			}
			sr.Locations = []sarifLocation{loc}
		}
		sarifResults = append(sarifResults, sr)
	}

	report := sarifReport{
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "Laravel Vigil",
						Version:        "1.0.0",
						InformationURI: "https://github.com/filastudio/laravel-vigil-scanner",
						Rules:          sarifRules,
					},
				},
				Results: sarifResults,
			},
		},
	}

	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}

	outPath := r.outputPath("vigil-report.sarif")
	if err := os.WriteFile(outPath, data, 0644); err != nil {
		return err
	}
	fmt.Printf("  [info] SARIF report written to: %s\n", outPath)
	return nil
}

func severityToSARIFLevel(s models.Severity) string {
	switch s {
	case models.SeverityCritical, models.SeverityHigh:
		return "error"
	case models.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

func severityToSARIFScore(s models.Severity) string {
	switch s {
	case models.SeverityCritical:
		return "9.5"
	case models.SeverityHigh:
		return "7.5"
	case models.SeverityMedium:
		return "5.0"
	case models.SeverityLow:
		return "2.5"
	default:
		return "0.0"
	}
}

// ============================================================
// Markdown Reporter
// ============================================================

func (r *Reporter) writeMarkdown(result *models.ScanResult) error {
	var sb strings.Builder

	sb.WriteString("# Laravel Vigil Security Scan Report\n\n")
	sb.WriteString(fmt.Sprintf("**Project:** `%s`  \n", result.ProjectPath))
	sb.WriteString(fmt.Sprintf("**Scanned:** %s  \n\n", result.ScannedAt.Format(time.RFC1123)))

	sb.WriteString("## Summary\n\n")
	sb.WriteString("| Severity | Count |\n")
	sb.WriteString("|----------|-------|\n")
	sb.WriteString(fmt.Sprintf("| 🔴 Critical | %d |\n", result.Summary.Critical))
	sb.WriteString(fmt.Sprintf("| 🟠 High | %d |\n", result.Summary.High))
	sb.WriteString(fmt.Sprintf("| 🟡 Medium | %d |\n", result.Summary.Medium))
	sb.WriteString(fmt.Sprintf("| 🔵 Low | %d |\n", result.Summary.Low))
	sb.WriteString(fmt.Sprintf("| ⚪ Info | %d |\n", result.Summary.Info))
	sb.WriteString(fmt.Sprintf("| **Total** | **%d** |\n\n", result.Summary.Total))

	if len(result.Findings) == 0 {
		sb.WriteString("## ✅ No security issues found!\n")
	} else {
		sb.WriteString("## Findings\n\n")
		for i, f := range result.Findings {
			sb.WriteString(fmt.Sprintf("### %d. %s\n\n", i+1, f.Title))
			sb.WriteString(fmt.Sprintf("- **Severity:** %s\n", strings.ToUpper(string(f.Severity))))
			sb.WriteString(fmt.Sprintf("- **Category:** %s\n", f.Category))
			sb.WriteString(fmt.Sprintf("- **Rule:** `%s`\n", f.RuleID))
			if f.File != "" {
				loc := f.File
				if f.Line > 0 {
					loc = fmt.Sprintf("%s:%d", f.File, f.Line)
				}
				sb.WriteString(fmt.Sprintf("- **File:** `%s`\n", loc))
			}
			sb.WriteString(fmt.Sprintf("\n%s\n\n", f.Description))
			if f.Remediation != "" {
				sb.WriteString(fmt.Sprintf("**Remediation:** %s\n\n", f.Remediation))
			}
			sb.WriteString("---\n\n")
		}
	}

	outPath := r.outputPath("vigil-report.md")
	if err := os.WriteFile(outPath, []byte(sb.String()), 0644); err != nil {
		return err
	}
	fmt.Printf("  [info] Markdown report written to: %s\n", outPath)
	return nil
}

func (r *Reporter) outputPath(filename string) string {
	if r.outputDir == "" {
		return filename
	}
	if err := os.MkdirAll(r.outputDir, 0755); err != nil {
		return filename
	}
	return filepath.Join(r.outputDir, filename)
}
