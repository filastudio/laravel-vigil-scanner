package scanner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/filastudio/laravel-vigil-scanner/internal/models"
)

// DependencyScanner checks composer.lock for known vulnerabilities via OSV.dev.
type DependencyScanner struct {
	httpClient *http.Client
}

func NewDependencyScanner() *DependencyScanner {
	return &DependencyScanner{
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

func (s *DependencyScanner) Name() string {
	return "dependency-scanner"
}

// OSV API structures
type osvQuery struct {
	Queries []osvPackageQuery `json:"queries"`
}

type osvPackageQuery struct {
	Package osvPackage `json:"package"`
	Version string     `json:"version"`
}

type osvPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type osvBatchResponse struct {
	Results []osvResult `json:"results"`
}

type osvResult struct {
	Vulns []osvVuln `json:"vulns"`
}

type osvVuln struct {
	ID       string         `json:"id"`
	Summary  string         `json:"summary"`
	Severity []osvSeverity  `json:"severity"`
	Aliases  []string       `json:"aliases"`
	Details  string         `json:"details"`
}

type osvSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

func (s *DependencyScanner) Scan(ctx *models.ProjectContext) ([]models.Finding, error) {
	if !ctx.HasComposerLock {
		return []models.Finding{{
			ID:          "DEP-000",
			Title:       "Missing composer.lock",
			Description: "composer.lock file not found. Cannot check dependencies for known vulnerabilities. It is strongly recommended to commit composer.lock to version control.",
			Severity:    models.SeverityMedium,
			Category:    "Dependencies",
			Remediation: "Run `composer install` to generate composer.lock and commit it to your repository.",
			Scanner:     s.Name(),
			RuleID:      "DEP-000",
		}}, nil
	}

	allPackages := append(ctx.Packages, ctx.DevPackages...)
	if len(allPackages) == 0 {
		return nil, nil
	}

	// Build OSV batch query
	query := osvQuery{}
	for _, pkg := range allPackages {
		// Clean version string (remove ^ ~ >= etc.)
		version := cleanVersion(pkg.Version)
		query.Queries = append(query.Queries, osvPackageQuery{
			Package: osvPackage{
				Name:      pkg.Name,
				Ecosystem: "Packagist",
			},
			Version: version,
		})
	}

	queryJSON, err := json.Marshal(query)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal OSV query: %w", err)
	}

	resp, err := s.httpClient.Post(
		"https://api.osv.dev/v1/querybatch",
		"application/json",
		bytes.NewReader(queryJSON),
	)
	if err != nil {
		return []models.Finding{{
			ID:          "DEP-ERR",
			Title:       "Could not check dependencies for vulnerabilities",
			Description: "Failed to connect to OSV.dev vulnerability database: " + err.Error(),
			Severity:    models.SeverityInfo,
			Category:    "Dependencies",
			Remediation: "Check your internet connection and try again.",
			Scanner:     s.Name(),
		}}, nil
	}
	defer resp.Body.Close()

	var batchResp osvBatchResponse
	if err := json.NewDecoder(resp.Body).Decode(&batchResp); err != nil {
		return nil, fmt.Errorf("failed to decode OSV response: %w", err)
	}

	var findings []models.Finding
	for i, result := range batchResp.Results {
		if i >= len(allPackages) {
			break
		}
		pkg := allPackages[i]

		for _, vuln := range result.Vulns {
			severity := osvSeverityToVigilSeverity(vuln.Severity)

			// Get CVE aliases
			var cveIDs []string
			for _, alias := range vuln.Aliases {
				if strings.HasPrefix(alias, "CVE-") {
					cveIDs = append(cveIDs, alias)
				}
			}

			title := vuln.Summary
			if title == "" {
				title = "Vulnerability in " + pkg.Name
			}

			description := fmt.Sprintf("Package %s@%s has a known vulnerability: %s", pkg.Name, pkg.Version, vuln.ID)
			if len(cveIDs) > 0 {
				description += " (CVEs: " + strings.Join(cveIDs, ", ") + ")"
			}
			if vuln.Details != "" {
				description += "\n\n" + vuln.Details
			}

			findings = append(findings, models.Finding{
				ID:          "DEP-" + vuln.ID,
				Title:       title,
				Description: description,
				Severity:    severity,
				Category:    "Dependencies",
				File:        "composer.lock",
				Remediation: fmt.Sprintf("Update %s to a version that fixes this vulnerability. Check https://osv.dev/vulnerability/%s for details.", pkg.Name, vuln.ID),
				Scanner:     s.Name(),
				RuleID:      vuln.ID,
			})
		}
	}

	return findings, nil
}

// cleanVersion removes version constraints from a version string.
func cleanVersion(version string) string {
	version = strings.TrimPrefix(version, "v")
	version = strings.TrimLeft(version, "^~>=<!")
	// Handle "1.0.0 || 2.0.0" style
	if idx := strings.Index(version, " "); idx > 0 {
		version = version[:idx]
	}
	return version
}

// osvSeverityToVigilSeverity converts an OSV severity to a Vigil severity.
func osvSeverityToVigilSeverity(severities []osvSeverity) models.Severity {
	for _, s := range severities {
		if s.Type == "CVSS_V3" || s.Type == "CVSS_V2" {
			// Parse CVSS score
			score := 0.0
			fmt.Sscanf(s.Score, "%f", &score)
			switch {
			case score >= 9.0:
				return models.SeverityCritical
			case score >= 7.0:
				return models.SeverityHigh
			case score >= 4.0:
				return models.SeverityMedium
			case score > 0:
				return models.SeverityLow
			}
		}
	}
	return models.SeverityMedium
}
