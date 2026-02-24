package models

import "time"

// Severity represents the severity level of a security finding.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// SeverityOrder maps severity to a numeric value for comparison.
var SeverityOrder = map[Severity]int{
	SeverityInfo:     0,
	SeverityLow:      1,
	SeverityMedium:   2,
	SeverityHigh:     3,
	SeverityCritical: 4,
}

// Finding represents a single security issue found during a scan.
type Finding struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Severity    Severity `json:"severity"`
	Category    string   `json:"category"`
	File        string   `json:"file,omitempty"`
	Line        int      `json:"line,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
	Scanner     string   `json:"scanner"`
	RuleID      string   `json:"rule_id,omitempty"`
}

// ComposerPackage represents a single package from composer.json/composer.lock.
type ComposerPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// ComposerLock represents the structure of composer.lock.
type ComposerLock struct {
	Packages    []ComposerPackage `json:"packages"`
	PackagesDev []ComposerPackage `json:"packages-dev"`
}

// ComposerJSON represents the structure of composer.json.
type ComposerJSON struct {
	Name        string            `json:"name"`
	Description string            `json:"description"`
	Require     map[string]string `json:"require"`
	RequireDev  map[string]string `json:"require-dev"`
}

// ProjectContext holds all resolved information about the Laravel project.
type ProjectContext struct {
	ProjectPath    string
	LaravelVersion string
	PHPVersion     string
	Packages       []ComposerPackage
	DevPackages    []ComposerPackage
	EnvVars        map[string]string
	ConfigFiles    map[string]string // filename -> content
	HasEnvFile     bool
	HasComposerLock bool
	ScannedAt      time.Time
}

// ScanResult holds the complete result of a scan.
type ScanResult struct {
	ProjectPath string    `json:"project_path"`
	ScannedAt   time.Time `json:"scanned_at"`
	Findings    []Finding `json:"findings"`
	Summary     Summary   `json:"summary"`
}

// Summary provides a high-level overview of scan results.
type Summary struct {
	Total    int `json:"total"`
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
}

// BuildSummary calculates summary statistics from a list of findings.
func BuildSummary(findings []Finding) Summary {
	s := Summary{Total: len(findings)}
	for _, f := range findings {
		switch f.Severity {
		case SeverityCritical:
			s.Critical++
		case SeverityHigh:
			s.High++
		case SeverityMedium:
			s.Medium++
		case SeverityLow:
			s.Low++
		case SeverityInfo:
			s.Info++
		}
	}
	return s
}
