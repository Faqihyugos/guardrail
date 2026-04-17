package main

import (
	"time"

	"github.com/spf13/cobra"

	"guardrail/internal/cli/doctor"
)

var doctorCmd = &cobra.Command{
	Use:   "doctor",
	Short: "Run security checks and report findings",
	RunE: func(cmd *cobra.Command, args []string) error {
		path, _ := cmd.Flags().GetString("path")
		format, _ := cmd.Flags().GetString("format")
		failOn, _ := cmd.Flags().GetString("fail-on")
		timeoutSec, _ := cmd.Flags().GetInt("timeout")
		noVuln, _ := cmd.Flags().GetBool("no-vuln")
		noSecrets, _ := cmd.Flags().GetBool("no-secrets")
		noHost, _ := cmd.Flags().GetBool("no-host")
		quiet, _ := cmd.Flags().GetBool("quiet")

		opts := doctor.Options{
			TargetPath: path,
			Format:     format,
			FailOn:     failOn,
			Timeout:    time.Duration(timeoutSec) * time.Second,
			NoVuln:     noVuln,
			NoSecrets:  noSecrets,
			NoHost:     noHost,
			Quiet:      quiet,
		}

		code := doctor.Run(cmd.Context(), opts, cmd.OutOrStdout(), cmd.ErrOrStderr())
		// Store exit code for main to use
		lastExitCode = code
		return nil
	},
}

func init() {
	doctorCmd.Flags().String("path", ".", "Target path to scan")
	doctorCmd.Flags().String("format", "text", "Output format: text|json")
	doctorCmd.Flags().String("fail-on", "critical", "Fail threshold: critical|high|medium|low|info")
	doctorCmd.Flags().Int("timeout", 120, "Per-adapter timeout in seconds")
	doctorCmd.Flags().Bool("no-vuln", false, "Skip vulnerability scan")
	doctorCmd.Flags().Bool("no-secrets", false, "Skip secret scan")
	doctorCmd.Flags().Bool("no-host", false, "Skip host checks")
	doctorCmd.Flags().Bool("quiet", false, "Quiet mode: summary line only")

	rootCmd.AddCommand(doctorCmd)
}
