package cmd

import (
	"fmt"
	"os"

	"github.com/filastudio/laravel-vigil-scanner/internal/baseline"
	"github.com/filastudio/laravel-vigil-scanner/internal/eventbus"
	"github.com/filastudio/laravel-vigil-scanner/internal/models"
	"github.com/filastudio/laravel-vigil-scanner/internal/orchestrator"
	"github.com/spf13/cobra"
)

var baselineCmd = &cobra.Command{
	Use:   "baseline",
	Short: "Manage the scan baseline (suppress known findings)",
	Long: `The baseline allows you to acknowledge known findings so they are not
reported in future scans. This is useful for accepting risks or suppressing
false positives.`,
}

var baselineUpdateCmd = &cobra.Command{
	Use:   "update [path]",
	Short: "Run a scan and add all findings to the baseline",
	Long: `Scan the project and add all current findings to the baseline file.
Future scans will suppress these findings.

Examples:
  vigil baseline update .
  vigil baseline update . --baseline .vigil-baseline.json`,
	Args: cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		projectPath := "."
		if len(args) > 0 {
			projectPath = args[0]
		}

		baselinePath, _ := cmd.Flags().GetString("baseline")
		if baselinePath == "" {
			baselinePath = baseline.DefaultBaselineFile
		}

		fmt.Fprintf(os.Stderr, "\n  Laravel Vigil — Updating baseline: %s\n\n", baselinePath)

		bus := eventbus.New()
		opts := orchestrator.Options{
			ProjectPath: projectPath,
		}
		orch := orchestrator.New(opts, bus)
		result, err := orch.Run()
		if err != nil {
			return fmt.Errorf("scan failed: %w", err)
		}

		// Load existing or create new baseline
		var b *baseline.Baseline
		if _, err := os.Stat(baselinePath); err == nil {
			b, err = baseline.Load(baselinePath)
			if err != nil {
				return fmt.Errorf("loading baseline: %w", err)
			}
		} else {
			b = baseline.New()
		}

		added := 0
		for _, f := range result.Findings {
			if !b.IsSuppressed(f) {
				b.Add(f, "")
				added++
			}
		}

		if err := b.Save(baselinePath); err != nil {
			return fmt.Errorf("saving baseline: %w", err)
		}

		fmt.Printf("\n  Baseline updated: %d new finding(s) added to %s\n", added, baselinePath)
		fmt.Printf("  Total suppressed: %d finding(s)\n\n", len(b.Entries))
		return nil
	},
}

var baselineShowCmd = &cobra.Command{
	Use:   "show",
	Short: "Show all suppressed findings in the baseline",
	RunE: func(cmd *cobra.Command, args []string) error {
		baselinePath, _ := cmd.Flags().GetString("baseline")
		if baselinePath == "" {
			baselinePath = baseline.DefaultBaselineFile
		}

		b, err := baseline.Load(baselinePath)
		if err != nil {
			return fmt.Errorf("loading baseline: %w", err)
		}

		if len(b.Entries) == 0 {
			fmt.Println("  No suppressed findings in baseline.")
			return nil
		}

		fmt.Printf("\n  Baseline: %s (%d entries)\n\n", baselinePath, len(b.Entries))
		for i, e := range b.Entries {
			sev := models.Severity(e.Severity)
			sevStyle := severityStyleByName(sev)
			fmt.Printf("  %d. %s  %s\n", i+1, sevStyle, e.Title)
			if e.File != "" {
				fmt.Printf("     File: %s", e.File)
				if e.Line > 0 {
					fmt.Printf(":%d", e.Line)
				}
				fmt.Println()
			}
			fmt.Printf("     Rule: %s | Added: %s\n", e.ID, e.AddedAt)
			if e.Comment != "" {
				fmt.Printf("     Comment: %s\n", e.Comment)
			}
			fmt.Println()
		}
		return nil
	},
}

func severityStyleByName(s models.Severity) string {
	switch s {
	case models.SeverityCritical:
		return "[CRITICAL]"
	case models.SeverityHigh:
		return "[HIGH]"
	case models.SeverityMedium:
		return "[MEDIUM]"
	case models.SeverityLow:
		return "[LOW]"
	default:
		return "[INFO]"
	}
}

func init() {
	baselineUpdateCmd.Flags().String("baseline", "", "Path to baseline file (default: .vigil-baseline.json)")
	baselineShowCmd.Flags().String("baseline", "", "Path to baseline file (default: .vigil-baseline.json)")

	baselineCmd.AddCommand(baselineUpdateCmd)
	baselineCmd.AddCommand(baselineShowCmd)
	rootCmd.AddCommand(baselineCmd)
}
