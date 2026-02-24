package cmd

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/filastudio/laravel-vigil-scanner/internal/baseline"
	"github.com/filastudio/laravel-vigil-scanner/internal/eventbus"
	"github.com/filastudio/laravel-vigil-scanner/internal/models"
	"github.com/filastudio/laravel-vigil-scanner/internal/orchestrator"
	"github.com/filastudio/laravel-vigil-scanner/internal/reporter"
)

var (
	flagOutput         string
	flagOutputDir      string
	flagMinSeverity    string
	flagFailOn         string
	flagRulesDir       string
	flagDisable        string
	flagBaseline       string
	flagUpdateBaseline bool
	flagBranch         string
)

var scanCmd = &cobra.Command{
	Use:   "scan [path]",
	Short: "Scan a Laravel project for security issues",
	Long: `Scan a Laravel project directory for security misconfigurations,
vulnerabilities, exposed secrets, and insecure coding patterns.

Examples:
  vigil scan .
  vigil scan /path/to/laravel-project
  vigil scan . --output json,sarif
  vigil scan . --fail-on high
  vigil scan . --min-severity medium`,
	Args: cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		projectPath := "."
		if len(args) > 0 {
			projectPath = args[0]
		}

		// Detect git URL
		isGit := strings.HasPrefix(projectPath, "https://") ||
			strings.HasPrefix(projectPath, "http://") ||
			strings.HasPrefix(projectPath, "git@")

		// Parse output formats
		formats := []string{"console"}
		if flagOutput != "" {
			formats = strings.Split(flagOutput, ",")
			// Always include console unless explicitly only json/sarif/md
			hasConsole := false
			for _, f := range formats {
				if strings.ToLower(f) == "console" {
					hasConsole = true
					break
				}
			}
			if !hasConsole {
				formats = append([]string{"console"}, formats...)
			}
		}

		// Parse disabled scanners
		var disabledScanners []string
		if flagDisable != "" {
			disabledScanners = strings.Split(flagDisable, ",")
		}

		// Build event bus
		bus := eventbus.New()

		// Build orchestrator options
		opts := orchestrator.Options{
			ProjectPath:      projectPath,
			RulesDir:         flagRulesDir,
			MinSeverity:      models.Severity(flagMinSeverity),
			DisabledScanners: disabledScanners,
			OutputFormats:    formats,
			OutputDir:        flagOutputDir,
			IsGitURL:         isGit,
			GitBranch:        flagBranch,
		}

		// Run scan
		fmt.Fprintf(os.Stderr, "\n  Laravel Vigil — Scanning %s\n\n", projectPath)
		orch := orchestrator.New(opts, bus)
		result, err := orch.Run()
		if err != nil {
			return fmt.Errorf("scan failed: %w", err)
		}

		// Handle baseline suppression
		if flagUpdateBaseline {
			bp := flagBaseline
			if bp == "" {
				bp = baseline.DefaultBaselineFile
			}
			var bl *baseline.Baseline
			if _, err := os.Stat(bp); err == nil {
				bl, _ = baseline.Load(bp)
			}
			if bl == nil {
				bl = baseline.New()
			}
			added := 0
			for _, f := range result.Findings {
				if !bl.IsSuppressed(f) {
					bl.Add(f, "")
					added++
				}
			}
			_ = bl.Save(bp)
			fmt.Fprintf(os.Stderr, "  [baseline] %d finding(s) added to %s\n", added, bp)
		}

		// Apply baseline filter
		if flagBaseline != "" && !flagUpdateBaseline {
			bl, err := baseline.Load(flagBaseline)
			if err != nil {
				fmt.Fprintf(os.Stderr, "  [warn] Could not load baseline: %v\n", err)
			} else {
				active, suppressed := baseline.Filter(result.Findings, bl)
				result.Findings = active
				result.Summary = models.BuildSummary(active)
				if suppressed > 0 {
					fmt.Fprintf(os.Stderr, "  [baseline] %d finding(s) suppressed by baseline\n", suppressed)
				}
			}
		}

		// Report results
		rep := reporter.New(flagOutputDir)
		if err := rep.Report(result, formats); err != nil {
			fmt.Fprintf(os.Stderr, "  [warn] Reporting failed: %v\n", err)
		}

		// Handle --fail-on exit code
		if flagFailOn != "" {
			failSeverity := models.Severity(flagFailOn)
			failOrder := models.SeverityOrder[failSeverity]
			for _, f := range result.Findings {
				if models.SeverityOrder[f.Severity] >= failOrder {
					fmt.Fprintf(os.Stderr, "\n  [fail] Findings at or above '%s' severity were found. Exiting with code 1.\n\n", flagFailOn)
					os.Exit(1)
				}
			}
		}

		return nil
	},
}

func init() {
	scanCmd.Flags().StringVarP(&flagOutput, "output", "o", "", "Output formats (comma-separated): console,json,sarif,markdown")
	scanCmd.Flags().StringVar(&flagOutputDir, "output-dir", ".", "Directory to write report files")
	scanCmd.Flags().StringVar(&flagMinSeverity, "min-severity", "info", "Minimum severity to report: info,low,medium,high,critical")
	scanCmd.Flags().StringVar(&flagFailOn, "fail-on", "", "Exit with code 1 if findings at this severity or above exist")
	scanCmd.Flags().StringVar(&flagRulesDir, "rules-dir", "", "Path to custom YAML rules directory")
	scanCmd.Flags().StringVar(&flagDisable, "disable", "", "Comma-separated list of scanners to disable")
	scanCmd.Flags().StringVar(&flagBaseline, "baseline", "", "Path to baseline file to suppress known findings")
	scanCmd.Flags().BoolVar(&flagUpdateBaseline, "update-baseline", false, "Add all current findings to the baseline")
	scanCmd.Flags().StringVar(&flagBranch, "branch", "", "Git branch to scan (only for remote repositories)")
}
