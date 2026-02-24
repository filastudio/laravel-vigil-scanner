package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
)

// Version information — set via ldflags at build time.
var (
	Version   = "1.0.0"
	BuildDate = "unknown"
	Commit    = "unknown"
)

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print the version of Laravel Vigil",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Printf("Laravel Vigil v%s (commit: %s, built: %s)\n", Version, Commit, BuildDate)
	},
}
