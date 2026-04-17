package orchestrator

import (
	"context"
	"testing"
	"time"

	"guardrail/internal/model"
)

// ── stub adapters ─────────────────────────────────────────────────────────────

type stubPathAdapter struct {
	result model.CheckResult
}

func (s *stubPathAdapter) Check(_ context.Context, _ string) model.CheckResult {
	return s.result
}

type stubHostAdapter struct {
	result model.CheckResult
}

func (s *stubHostAdapter) Check(_ context.Context) model.CheckResult {
	return s.result
}

func okResult(adapter string, findings ...model.Finding) model.CheckResult {
	return model.CheckResult{
		Adapter:    adapter,
		Status:     model.CheckStatusOK,
		Findings:   findings,
		DurationMS: 10,
	}
}

func failedResult(adapter string) model.CheckResult {
	return model.CheckResult{
		Adapter:  adapter,
		Status:   model.CheckStatusFailed,
		Findings: []model.Finding{},
		Error:    "simulated failure",
	}
}

// ── TestOrchestratorFlow ──────────────────────────────────────────────────────

func TestOrchestratorFlow(t *testing.T) {
	trivyResult := okResult("trivy", model.Finding{
		ID: "CVE-1", Source: model.SourceTrivy, Category: model.CategoryVulnerability,
		Severity: model.SeverityHigh, Title: "vuln",
	})
	gitleaksResult := okResult("gitleaks", model.Finding{
		ID: "secret-1", Source: model.SourceGitleaks, Category: model.CategorySecret,
		Severity: model.SeverityHigh, Title: "secret",
	})
	hostResult := okResult("host")

	orch := New(Options{
		TargetPath:      ".",
		TrivyAdapter:    &stubPathAdapter{result: trivyResult},
		GitleaksAdapter: &stubPathAdapter{result: gitleaksResult},
		HostAdapter:     &stubHostAdapter{result: hostResult},
	})

	results, startedAt := orch.Run(context.Background())

	if startedAt.IsZero() {
		t.Fatal("startedAt must not be zero")
	}
	if len(results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(results))
	}

	adapters := map[string]bool{}
	for _, r := range results {
		adapters[r.Adapter] = true
	}
	for _, name := range []string{"trivy", "gitleaks", "host"} {
		if !adapters[name] {
			t.Fatalf("missing result for adapter %q", name)
		}
	}
}

// ── TestPartialFailureStillReports ───────────────────────────────────────────

func TestPartialFailureStillReports(t *testing.T) {
	orch := New(Options{
		TargetPath:      ".",
		TrivyAdapter:    &stubPathAdapter{result: failedResult("trivy")},
		GitleaksAdapter: &stubPathAdapter{result: okResult("gitleaks")},
		HostAdapter:     &stubHostAdapter{result: okResult("host")},
	})

	results, _ := orch.Run(context.Background())

	if len(results) != 3 {
		t.Fatalf("expected 3 results even with one failure, got %d", len(results))
	}

	var trivyResult *model.CheckResult
	for i := range results {
		if results[i].Adapter == "trivy" {
			trivyResult = &results[i]
		}
	}
	if trivyResult == nil {
		t.Fatal("trivy result missing from partial failure run")
	}
	if trivyResult.Status != model.CheckStatusFailed {
		t.Fatalf("trivy status: got %q want %q", trivyResult.Status, model.CheckStatusFailed)
	}
	if trivyResult.Error == "" {
		t.Fatal("trivy error must be non-empty on failure")
	}
}

// ── TestOrchestratorNoVuln ────────────────────────────────────────────────────

func TestOrchestratorNoVuln(t *testing.T) {
	orch := New(Options{
		TargetPath:      ".",
		NoVuln:          true,
		GitleaksAdapter: &stubPathAdapter{result: okResult("gitleaks")},
		HostAdapter:     &stubHostAdapter{result: okResult("host")},
	})

	results, _ := orch.Run(context.Background())

	if len(results) != 2 {
		t.Fatalf("expected 2 results with --no-vuln, got %d", len(results))
	}
	for _, r := range results {
		if r.Adapter == "trivy" {
			t.Fatal("trivy should not run when --no-vuln is set")
		}
	}
}

// ── TestOrchestratorNoSecrets ─────────────────────────────────────────────────

func TestOrchestratorNoSecrets(t *testing.T) {
	orch := New(Options{
		TargetPath:   ".",
		NoSecrets:    true,
		TrivyAdapter: &stubPathAdapter{result: okResult("trivy")},
		HostAdapter:  &stubHostAdapter{result: okResult("host")},
	})

	results, _ := orch.Run(context.Background())

	if len(results) != 2 {
		t.Fatalf("expected 2 results with --no-secrets, got %d", len(results))
	}
	for _, r := range results {
		if r.Adapter == "gitleaks" {
			t.Fatal("gitleaks should not run when --no-secrets is set")
		}
	}
}

// ── TestOrchestratorNoHost ────────────────────────────────────────────────────

func TestOrchestratorNoHost(t *testing.T) {
	orch := New(Options{
		TargetPath:      ".",
		NoHost:          true,
		TrivyAdapter:    &stubPathAdapter{result: okResult("trivy")},
		GitleaksAdapter: &stubPathAdapter{result: okResult("gitleaks")},
	})

	results, _ := orch.Run(context.Background())

	if len(results) != 2 {
		t.Fatalf("expected 2 results with --no-host, got %d", len(results))
	}
	for _, r := range results {
		if r.Adapter == "host" {
			t.Fatal("host should not run when --no-host is set")
		}
	}
}

// ── TestOrchestratorStartedAt ─────────────────────────────────────────────────

func TestOrchestratorStartedAt(t *testing.T) {
	before := time.Now()
	orch := New(Options{
		TargetPath:      ".",
		TrivyAdapter:    &stubPathAdapter{result: okResult("trivy")},
		GitleaksAdapter: &stubPathAdapter{result: okResult("gitleaks")},
		HostAdapter:     &stubHostAdapter{result: okResult("host")},
	})
	_, startedAt := orch.Run(context.Background())
	after := time.Now()

	if startedAt.Before(before) || startedAt.After(after) {
		t.Fatalf("startedAt %v not in expected range [%v, %v]", startedAt, before, after)
	}
}
