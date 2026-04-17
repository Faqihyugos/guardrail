// Package doctor implements the `guardrail doctor` command logic.
package doctor

import (
	"context"
	"fmt"
	"io"
	"time"

	jsonformatter "guardrail/internal/formatter/json"
	textformatter "guardrail/internal/formatter/text"
	"guardrail/internal/model"
	"guardrail/internal/orchestrator"
	"guardrail/internal/policy"
	"guardrail/internal/report"
)

// Exit code constants — spec contract.
const (
	ExitOK               = 0 // pass
	ExitThresholdBreach  = 1 // findings at or above --fail-on threshold
	ExitNonAuthoritative = 2 // partial execution; report may be incomplete
	ExitInvalidUsage     = 3 // invalid flags / usage error
)

// Options holds all flags for the doctor command.
type Options struct {
	TargetPath string
	Format     string // "text" | "json"
	Timeout    time.Duration
	NoVuln     bool
	NoSecrets  bool
	NoHost     bool
	FailOn     string // default "critical"
	Quiet      bool

	// Adapter overrides for testing (nil = use real binaries)
	TrivyAdapter    orchestrator.CheckAdapter
	GitleaksAdapter orchestrator.CheckAdapter
	HostAdapter     orchestrator.HostCheckAdapter
}

// Run executes the doctor flow and returns an exit code.
// stdout receives the formatted report; stderr receives diagnostic messages.
func Run(ctx context.Context, opts Options, stdout, stderr io.Writer) int {
	failOn := opts.FailOn
	if failOn == "" {
		failOn = "critical"
	}

	// Validate --fail-on early so we can return exit 3 before doing any work.
	if _, err := policy.EvaluateFailThreshold(nil, failOn); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitInvalidUsage
	}

	orchOpts := orchestrator.Options{
		TargetPath:      opts.TargetPath,
		Timeout:         opts.Timeout,
		NoVuln:          opts.NoVuln,
		NoSecrets:       opts.NoSecrets,
		NoHost:          opts.NoHost,
		TrivyAdapter:    opts.TrivyAdapter,
		GitleaksAdapter: opts.GitleaksAdapter,
		HostAdapter:     opts.HostAdapter,
	}

	orch := orchestrator.New(orchOpts)
	start := time.Now()
	results, startedAt := orch.Run(ctx)
	totalDuration := time.Since(start)

	rep := report.Aggregate(results, opts.TargetPath, startedAt, totalDuration)

	// Emit report to stdout
	var formatErr error
	switch opts.Format {
	case "json":
		formatErr = jsonformatter.Format(stdout, rep)
	default:
		textformatter.Format(stdout, rep, opts.Quiet)
	}
	if formatErr != nil {
		fmt.Fprintf(stderr, "error formatting report: %v\n", formatErr)
		return ExitNonAuthoritative
	}

	// Non-authoritative (any adapter failed/partial) → exit 2
	if rep.Decision == model.DecisionNonAuthoritative {
		return ExitNonAuthoritative
	}

	// Threshold evaluation → exit 1 on breach
	allFindings := collectFindings(rep)
	breach, err := policy.EvaluateFailThreshold(allFindings, failOn)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitInvalidUsage
	}
	if breach {
		return ExitThresholdBreach
	}
	return ExitOK
}

func collectFindings(rep model.Report) []model.Finding {
	var all []model.Finding
	for _, r := range rep.Results {
		all = append(all, r.Findings...)
	}
	return all
}
