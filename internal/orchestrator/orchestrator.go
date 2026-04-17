// Package orchestrator coordinates all check adapters and assembles a Report.
package orchestrator

import (
	"context"
	"time"

	"guardrail/internal/adapters/gitleaks"
	"guardrail/internal/adapters/host"
	"guardrail/internal/adapters/trivy"
	"guardrail/internal/model"
	"guardrail/internal/runtime"
)

// Options controls which checks run and global timeout.
type Options struct {
	TargetPath string
	Timeout    time.Duration // per-adapter timeout (0 = adapter default)

	NoVuln    bool
	NoSecrets bool
	NoHost    bool

	// Adapter overrides (nil = use defaults with real binaries)
	TrivyAdapter    CheckAdapter
	GitleaksAdapter CheckAdapter
	HostAdapter     HostCheckAdapter
}

// CheckAdapter is the interface for path-based adapters (trivy, gitleaks).
type CheckAdapter interface {
	Check(ctx context.Context, targetPath string) model.CheckResult
}

// HostCheckAdapter is the interface for the host adapter (no path arg).
type HostCheckAdapter interface {
	Check(ctx context.Context) model.CheckResult
}

// Orchestrator runs all enabled checks and returns the collected results.
type Orchestrator struct {
	opts Options
}

func New(opts Options) *Orchestrator {
	return &Orchestrator{opts: opts}
}

// Run executes all enabled checks sequentially and returns results.
// A failed or skipped adapter never aborts the remaining checks.
func (o *Orchestrator) Run(ctx context.Context) ([]model.CheckResult, time.Time) {
	startedAt := time.Now()
	var results []model.CheckResult

	if !o.opts.NoVuln {
		adapter := o.trivyAdapter()
		result := adapter.Check(ctx, o.opts.TargetPath)
		results = append(results, result)
	}

	if !o.opts.NoSecrets {
		adapter := o.gitleaksAdapter()
		result := adapter.Check(ctx, o.opts.TargetPath)
		results = append(results, result)
	}

	if !o.opts.NoHost {
		adapter := o.hostAdapter()
		result := adapter.Check(ctx)
		results = append(results, result)
	}

	return results, startedAt
}

func (o *Orchestrator) trivyAdapter() CheckAdapter {
	if o.opts.TrivyAdapter != nil {
		return o.opts.TrivyAdapter
	}
	return trivy.NewAdapter(runtime.NewCommandRunner(), "", o.opts.Timeout)
}

func (o *Orchestrator) gitleaksAdapter() CheckAdapter {
	if o.opts.GitleaksAdapter != nil {
		return o.opts.GitleaksAdapter
	}
	return gitleaks.NewAdapter(runtime.NewCommandRunner(), "", o.opts.Timeout)
}

func (o *Orchestrator) hostAdapter() HostCheckAdapter {
	if o.opts.HostAdapter != nil {
		return o.opts.HostAdapter
	}
	return host.NewAdapter(runtime.NewCommandRunner(), host.Config{
		Timeout: o.opts.Timeout,
	})
}
