package doctor

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"guardrail/internal/model"
	"guardrail/internal/orchestrator"
)

// ── stub adapters ─────────────────────────────────────────────────────────────

type stubPath struct{ result model.CheckResult }

func (s *stubPath) Check(_ context.Context, _ string) model.CheckResult { return s.result }

type stubHost struct{ result model.CheckResult }

func (s *stubHost) Check(_ context.Context) model.CheckResult { return s.result }

func okResult(adapter string, findings ...model.Finding) model.CheckResult {
	return model.CheckResult{Adapter: adapter, Status: model.CheckStatusOK, Findings: findings}
}

func failedResult(adapter string) model.CheckResult {
	return model.CheckResult{Adapter: adapter, Status: model.CheckStatusFailed, Findings: []model.Finding{}, Error: "simulated"}
}

func highFinding(id string) model.Finding {
	return model.Finding{
		ID: id, Source: model.SourceTrivy, Category: model.CategoryVulnerability,
		Severity: model.SeverityHigh, Title: id,
	}
}

func criticalFinding(id string) model.Finding {
	return model.Finding{
		ID: id, Source: model.SourceTrivy, Category: model.CategoryVulnerability,
		Severity: model.SeverityCritical, Title: id,
	}
}

func baseOpts(trivyResult, gitleaksResult model.CheckResult, hostResult model.CheckResult) Options {
	return Options{
		TargetPath:      ".",
		Format:          "text",
		FailOn:          "critical",
		TrivyAdapter:    &stubPath{result: trivyResult},
		GitleaksAdapter: &stubPath{result: gitleaksResult},
		HostAdapter:     &stubHost{result: hostResult},
	}
}

// ── TestDoctorCommandFlags ────────────────────────────────────────────────────

func TestDoctorCommandFlags(t *testing.T) {
	t.Run("--no-vuln skips trivy", func(t *testing.T) {
		called := false
		spy := &spyAdapter{onCheck: func() { called = true }}
		opts := Options{
			TargetPath:      ".",
			NoVuln:          true,
			TrivyAdapter:    spy,
			GitleaksAdapter: &stubPath{result: okResult("gitleaks")},
			HostAdapter:     &stubHost{result: okResult("host")},
		}
		var out strings.Builder
		Run(context.Background(), opts, &out, &strings.Builder{})
		if called {
			t.Fatal("trivy adapter must not be called with --no-vuln")
		}
	})

	t.Run("--format json produces valid JSON", func(t *testing.T) {
		opts := baseOpts(okResult("trivy"), okResult("gitleaks"), okResult("host"))
		opts.Format = "json"
		var out strings.Builder
		code := Run(context.Background(), opts, &out, &strings.Builder{})
		if code != ExitOK {
			t.Fatalf("expected exit 0, got %d", code)
		}
		var decoded map[string]any
		if err := json.Unmarshal([]byte(out.String()), &decoded); err != nil {
			t.Fatalf("output is not valid JSON: %v\n%s", err, out.String())
		}
		if decoded["schema_version"] != "v1" {
			t.Fatalf("schema_version: got %v want v1", decoded["schema_version"])
		}
	})

	t.Run("--quiet produces single-line output", func(t *testing.T) {
		opts := baseOpts(okResult("trivy"), okResult("gitleaks"), okResult("host"))
		opts.Quiet = true
		var out strings.Builder
		Run(context.Background(), opts, &out, &strings.Builder{})
		lines := strings.Split(strings.TrimSpace(out.String()), "\n")
		if len(lines) != 1 {
			t.Fatalf("quiet mode must produce 1 line, got %d", len(lines))
		}
	})
}

// ── TestDoctorExitCodePolicy ──────────────────────────────────────────────────

func TestDoctorExitCodePolicy(t *testing.T) {
	t.Run("exit 0 when no findings above threshold", func(t *testing.T) {
		opts := baseOpts(okResult("trivy"), okResult("gitleaks"), okResult("host"))
		opts.FailOn = "critical"
		code := Run(context.Background(), opts, &strings.Builder{}, &strings.Builder{})
		if code != ExitOK {
			t.Fatalf("expected exit 0, got %d", code)
		}
	})

	t.Run("exit 1 when critical finding and fail-on=critical", func(t *testing.T) {
		opts := baseOpts(
			okResult("trivy", criticalFinding("CVE-CRIT")),
			okResult("gitleaks"),
			okResult("host"),
		)
		opts.FailOn = "critical"
		code := Run(context.Background(), opts, &strings.Builder{}, &strings.Builder{})
		if code != ExitThresholdBreach {
			t.Fatalf("expected exit 1, got %d", code)
		}
	})

	t.Run("exit 1 when high finding and fail-on=high", func(t *testing.T) {
		opts := baseOpts(
			okResult("trivy", highFinding("CVE-HIGH")),
			okResult("gitleaks"),
			okResult("host"),
		)
		opts.FailOn = "high"
		code := Run(context.Background(), opts, &strings.Builder{}, &strings.Builder{})
		if code != ExitThresholdBreach {
			t.Fatalf("expected exit 1, got %d", code)
		}
	})

	t.Run("exit 0 when high finding but fail-on=critical", func(t *testing.T) {
		opts := baseOpts(
			okResult("trivy", highFinding("CVE-HIGH")),
			okResult("gitleaks"),
			okResult("host"),
		)
		opts.FailOn = "critical"
		code := Run(context.Background(), opts, &strings.Builder{}, &strings.Builder{})
		if code != ExitOK {
			t.Fatalf("expected exit 0, got %d", code)
		}
	})

	t.Run("exit 2 when adapter fails (non-authoritative)", func(t *testing.T) {
		opts := baseOpts(
			failedResult("trivy"),
			okResult("gitleaks"),
			okResult("host"),
		)
		code := Run(context.Background(), opts, &strings.Builder{}, &strings.Builder{})
		if code != ExitNonAuthoritative {
			t.Fatalf("expected exit 2, got %d", code)
		}
	})

	t.Run("exit 3 for invalid --fail-on value", func(t *testing.T) {
		opts := baseOpts(okResult("trivy"), okResult("gitleaks"), okResult("host"))
		opts.FailOn = "invalid-level"
		var errBuf strings.Builder
		code := Run(context.Background(), opts, &strings.Builder{}, &errBuf)
		if code != ExitInvalidUsage {
			t.Fatalf("expected exit 3, got %d", code)
		}
		if errBuf.String() == "" {
			t.Fatal("expected error message on stderr for invalid --fail-on")
		}
	})
}

// ── spy adapter ───────────────────────────────────────────────────────────────

type spyAdapter struct {
	onCheck func()
}

func (s *spyAdapter) Check(_ context.Context, _ string) model.CheckResult {
	if s.onCheck != nil {
		s.onCheck()
	}
	return model.CheckResult{
		Adapter:  "trivy",
		Status:   model.CheckStatusOK,
		Findings: []model.Finding{},
	}
}

// ensure spyAdapter satisfies orchestrator.CheckAdapter
var _ orchestrator.CheckAdapter = (*spyAdapter)(nil)
