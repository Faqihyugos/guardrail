package main

import (
	"fmt"

	"github.com/spf13/cobra"
)

// lastExitCode is set by commands that need non-zero exit codes
// (e.g. doctor threshold breach = 1, non-authoritative = 2, invalid usage = 3).
var lastExitCode int

var rootCmd = &cobra.Command{
	Use:           "guardrail",
	Short:         "Guardrail CLI — single-command server security posture triage",
	SilenceErrors: true,
	SilenceUsage:  true,
}

func Execute() int {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(rootCmd.ErrOrStderr(), err)
		return 1
	}
	return lastExitCode
}
