package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var rootCmd = &cobra.Command{
	Use:   "vigil",
	Short: "Laravel Vigil — Security scanner for Laravel applications",
	Long: `Laravel Vigil is a static security analysis tool for Laravel applications.
It scans your project for misconfigurations, vulnerabilities, exposed secrets,
and insecure coding patterns.`,
}

// Execute runs the root command.
func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func init() {
	rootCmd.AddCommand(scanCmd)
	rootCmd.AddCommand(versionCmd)
}
