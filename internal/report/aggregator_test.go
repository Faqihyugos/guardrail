package report

import (
	"testing"
	"time"

	"guardrail/internal/model"
)

func finding(id string, sev model.Severity) model.Finding {
	return model.Finding{
		ID:       id,
		Source:   model.SourceTrivy,
		Category: model.CategoryVulnerability,
		Severity: sev,
		Title:    id,
	}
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

// ── TestReportAggregation ─────────────────────────────────────────────────────

func TestReportAggregation(t *testing.T) {
	results := []model.CheckResult{
		okResult("trivy",
			finding("CVE-1", model.SeverityHigh),
			finding("CVE-2", model.SeverityMedium),
		),
		okResult("gitleaks",
			finding("secret-1", model.SeverityHigh),
		),
		okResult("host"),
	}

	start := time.Now()
	report := Aggregate(results, "/srv/app", start, 500*time.Millisecond)

	if report.SchemaVersion != "v1" {
		t.Fatalf("schema_version: got %q want %q", report.SchemaVersion, "v1")
	}
	if report.Run.TargetPath != "/srv/app" {
		t.Fatalf("target_path: got %q want %q", report.Run.TargetPath, "/srv/app")
	}
	if report.Run.TotalDurationMS != 500 {
		t.Fatalf("total_duration_ms: got %d want 500", report.Run.TotalDurationMS)
	}
	if report.Run.StartedAt == "" {
		t.Fatal("started_at must not be empty")
	}
	if report.Decision != model.DecisionAuthoritative {
		t.Fatalf("decision: got %q want %q", report.Decision, model.DecisionAuthoritative)
	}
	if report.Summary.High != 2 {
		t.Fatalf("summary.high: got %d want 2", report.Summary.High)
	}
	if report.Summary.Medium != 1 {
		t.Fatalf("summary.medium: got %d want 1", report.Summary.Medium)
	}
	if report.Summary.Total != 3 {
		t.Fatalf("summary.total: got %d want 3", report.Summary.Total)
	}
	// score: 2*high(7) + 1*medium(4) = 18
	if report.RiskScore != 18 {
		t.Fatalf("risk_score: got %d want 18", report.RiskScore)
	}
	if report.RiskLevel != model.RiskLevelMedium {
		t.Fatalf("risk_level: got %q want %q", report.RiskLevel, model.RiskLevelMedium)
	}
	if len(report.TopFindings) != 3 {
		t.Fatalf("top_findings count: got %d want 3", len(report.TopFindings))
	}
}

// ── TestTopFindingsDeterministicOrder ────────────────────────────────────────

func TestTopFindingsDeterministicOrder(t *testing.T) {
	findings := []model.Finding{
		finding("B-low", model.SeverityLow),
		finding("A-critical", model.SeverityCritical),
		finding("C-high", model.SeverityHigh),
		finding("D-high", model.SeverityHigh),
		finding("E-medium", model.SeverityMedium),
	}

	// Run twice to confirm determinism
	top1 := selectTopFindings(findings)
	top2 := selectTopFindings(findings)

	if len(top1) != len(top2) {
		t.Fatalf("non-deterministic length: %d vs %d", len(top1), len(top2))
	}
	for i := range top1 {
		if top1[i].ID != top2[i].ID {
			t.Fatalf("non-deterministic order at index %d: %q vs %q", i, top1[i].ID, top2[i].ID)
		}
	}

	// Critical must be first
	if top1[0].ID != "A-critical" {
		t.Fatalf("first finding must be critical, got %q", top1[0].ID)
	}
	// High findings come next, sorted by ID
	if top1[1].ID != "C-high" {
		t.Fatalf("second finding must be C-high, got %q", top1[1].ID)
	}
	if top1[2].ID != "D-high" {
		t.Fatalf("third finding must be D-high, got %q", top1[2].ID)
	}
}

// ── TestAggregationWithEmptyFindings ─────────────────────────────────────────

func TestAggregationWithEmptyFindings(t *testing.T) {
	results := []model.CheckResult{
		okResult("trivy"),
		okResult("gitleaks"),
		okResult("host"),
	}

	report := Aggregate(results, ".", time.Now(), 100*time.Millisecond)

	if report.Summary.Total != 0 {
		t.Fatalf("expected total=0, got %d", report.Summary.Total)
	}
	if report.RiskScore != 0 {
		t.Fatalf("expected risk_score=0, got %d", report.RiskScore)
	}
	if report.RiskLevel != model.RiskLevelLow {
		t.Fatalf("expected risk_level=low, got %q", report.RiskLevel)
	}
	if len(report.TopFindings) != 0 {
		t.Fatalf("expected empty top_findings, got %d", len(report.TopFindings))
	}
	if report.Decision != model.DecisionAuthoritative {
		t.Fatalf("expected authoritative decision, got %q", report.Decision)
	}
}

// ── TestAggregationNonAuthoritativeOnFailure ──────────────────────────────────

func TestAggregationNonAuthoritativeOnFailure(t *testing.T) {
	results := []model.CheckResult{
		failedResult("trivy"),
		okResult("gitleaks"),
		okResult("host"),
	}

	report := Aggregate(results, ".", time.Now(), 100*time.Millisecond)

	if report.Decision != model.DecisionNonAuthoritative {
		t.Fatalf("expected non-authoritative decision, got %q", report.Decision)
	}
}

// ── TestTopFindingsCappedAtMax ────────────────────────────────────────────────

func TestTopFindingsCappedAtMax(t *testing.T) {
	findings := make([]model.Finding, 20)
	for i := range findings {
		findings[i] = finding(string(rune('A'+i)), model.SeverityHigh)
	}

	top := selectTopFindings(findings)
	if len(top) != maxTopFindings {
		t.Fatalf("top_findings must be capped at %d, got %d", maxTopFindings, len(top))
	}
}
