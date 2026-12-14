package cmd

import (
	"fmt"

	"github.com/fmotalleb/go-tools/log"
	"github.com/spf13/cobra"

	"github.com/fmotalleb/edged/config"
)

var validateCmd = &cobra.Command{
	Use:   "validate",
	Short: "Validate configuration file syntax and structure, then exit",
	RunE: func(cmd *cobra.Command, _ []string) error {
		// The config reader logs individual file errors while merging a glob.
		ctx, err := log.WithNewEnvLogger(cmd.Context())
		if err != nil {
			return fmt.Errorf("initialize config logger: %w", err)
		}
		if _, err := config.Load(ctx, configPath); err != nil {
			return fmt.Errorf("configuration validation failed: %w", err)
		}
		fmt.Printf("Configuration file '%s' is valid!\n", configPath)
		return nil
	},
}
