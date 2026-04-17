package main

import (
	"github.com/spf13/cobra"

	"guardrail/internal/cli/toolscheck"
	"guardrail/internal/cli/toolsinstall"
)

var toolsCmd = &cobra.Command{
	Use:   "tools",
	Short: "Tool dependency utilities",
}

var toolsCheckCmd = &cobra.Command{
	Use:   "check",
	Short: "Check availability of required external tools",
	RunE: func(cmd *cobra.Command, args []string) error {
		format, _ := cmd.Flags().GetString("format")
		result := toolscheck.Check(cmd.Context())
		if format == "json" {
			return toolscheck.FormatJSON(cmd.OutOrStdout(), result)
		}
		toolscheck.FormatText(cmd.OutOrStdout(), result)
		return nil
	},
}

var toolsInstallCmd = &cobra.Command{
	Use:   "install",
	Short: "Install missing required external tools",
	RunE: func(cmd *cobra.Command, args []string) error {
		dryRun, _ := cmd.Flags().GetBool("dry-run")
		return toolsinstall.Run(cmd.Context(), toolsinstall.Options{DryRun: dryRun}, cmd.OutOrStdout(), cmd.ErrOrStderr())
	},
}

func init() {
	toolsCheckCmd.Flags().String("format", "text", "Output format: text|json")
	toolsInstallCmd.Flags().Bool("dry-run", false, "Show install command without executing it")
	toolsCmd.AddCommand(toolsCheckCmd)
	toolsCmd.AddCommand(toolsInstallCmd)
	rootCmd.AddCommand(toolsCmd)
}
