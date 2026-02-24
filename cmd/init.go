package cmd

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
)

var initCmd = &cobra.Command{
	Use:   "init [path]",
	Short: "Initialize Laravel Vigil configuration in a project",
	Long: `Initialize Laravel Vigil in your Laravel project.

This command creates:
  .vigil/config.yaml       — scan configuration (ignored scanners, severity thresholds)
  .vigil/rules/custom.yaml — example custom rules file

These files should be committed to version control.

Examples:
  vigil init
  vigil init /path/to/laravel-project`,
	Args: cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		projectPath := "."
		if len(args) > 0 {
			projectPath = args[0]
		}

		vigilDir := filepath.Join(projectPath, ".vigil")
		rulesDir := filepath.Join(vigilDir, "rules")

		// Create directories
		if err := os.MkdirAll(rulesDir, 0755); err != nil {
			return fmt.Errorf("creating .vigil directory: %w", err)
		}

		// Write config.yaml
		configPath := filepath.Join(vigilDir, "config.yaml")
		if _, err := os.Stat(configPath); os.IsNotExist(err) {
			if err := os.WriteFile(configPath, []byte(defaultConfig), 0644); err != nil {
				return fmt.Errorf("writing config: %w", err)
			}
			fmt.Printf("  [created] %s\n", configPath)
		} else {
			fmt.Printf("  [exists]  %s (skipped)\n", configPath)
		}

		// Write custom rules example
		rulesPath := filepath.Join(rulesDir, "custom.yaml")
		if _, err := os.Stat(rulesPath); os.IsNotExist(err) {
			if err := os.WriteFile(rulesPath, []byte(defaultCustomRules), 0644); err != nil {
				return fmt.Errorf("writing custom rules: %w", err)
			}
			fmt.Printf("  [created] %s\n", rulesPath)
		} else {
			fmt.Printf("  [exists]  %s (skipped)\n", rulesPath)
		}

		// Write .gitignore entry suggestion
		fmt.Println()
		fmt.Println("  Laravel Vigil initialized successfully!")
		fmt.Println()
		fmt.Println("  Next steps:")
		fmt.Println("    1. Review .vigil/config.yaml and adjust settings")
		fmt.Println("    2. Add custom rules in .vigil/rules/custom.yaml")
		fmt.Println("    3. Run: vigil scan . --rules-dir .vigil/rules")
		fmt.Println("    4. Commit .vigil/ to version control")
		fmt.Println()
		fmt.Println("  To suppress known findings, run:")
		fmt.Println("    vigil scan . --update-baseline")
		fmt.Println()

		return nil
	},
}

func init() {
	rootCmd.AddCommand(initCmd)
}

const defaultConfig = `# Laravel Vigil Configuration
# https://github.com/filastudio/laravel-vigil-scanner

scan:
  # Minimum severity to report: info, low, medium, high, critical
  min_severity: info

  # Scanners to disable (comment out to enable all)
  # disabled_scanners:
  #   - dependency-scanner

  # Output formats: console, json, sarif, markdown, html
  output_formats:
    - console

  # Exit with code 1 if findings at this severity or above are found
  # fail_on: high

# Baseline file for suppressing known findings
# baseline: .vigil-baseline.json
`

const defaultCustomRules = `# Custom Laravel Vigil Rules
# Add your project-specific security rules here.
# https://github.com/filastudio/laravel-vigil-scanner

rules:
  - id: CUSTOM-001
    title: "Example: Hardcoded admin credentials"
    description: "Hardcoded admin credentials were found in the source code."
    severity: "critical"
    category: "Secrets"
    enabled: false   # Set to true to activate
    patterns:
      - type: "contains"
        target: "php-files"
        pattern: "admin:password"
    remediation: "Remove hardcoded credentials and use environment variables."

  - id: CUSTOM-002
    title: "Example: Usage of deprecated helper"
    description: "The deprecated helper function is used."
    severity: "low"
    category: "Best Practice"
    enabled: false
    patterns:
      - type: "contains"
        target: "php-files"
        pattern: "old_helper("
    remediation: "Replace with the new_helper() function."
`
