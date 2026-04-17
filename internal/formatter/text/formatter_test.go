package text

import (
	"strings"
	"testing"
	"time"

	"guardrail/internal/model"
	"guardrail/internal/report"
)

func sampleReport(decision model.Decision) model.Report {
	results := []model.CheckResult{
		{
			Adapter:    "trivy",
			Status:     model.CheckStatusOK,
			Findings:   []model.Finding{finding("CVE-1", model.SeverityHigh)},
			DurationMS: 200,
		},
		{
			Adapter:    "gitleaks",
			Status:     model.CheckStatusFailed,
			Findings:   []model.Finding{},
			Error:      "binary not found",
			DurationMS: 5,
		},
		{
			Adapter:    "host",
			Status:     model.CheckStatusOK,
			Findings:   []model.Finding{},
			DurationMS: 50,
		},
	}
	return report.Aggregate(results, "/srv/app", time.Now(), 300*time.Millisecond)
}

func finding(id string, sev model.Severity) model.Finding {
	return model.Finding{
		ID:             id,
		Source:         model.SourceTrivy,
		Category:       model.CategoryVulnerability,
		Severity:       sev,
		Title:          "Test finding " + id,
		Evidence:       "pkg@1.0.0",
		Recommendation: "upgrade to 2.0.0",
	}
}

// ── TestTextFormatterOutput ───────────────────────────────────────────────────

func TestTextFormatterOutput(t *testing.T) {
	r := sampleReport(model.DecisionNonAuthoritative)
	var buf strings.Builder
	Format(&buf, r, false)
	out := buf.String()

	sections := []string{
		"Guardrail Security Report",
		"Checks",
		"Severity Summary",
		"Risk Assessment",
		"Total duration",
	}
	for _, section := range sections {
		if !strings.Contains(out, section) {
			t.Fatalf("expected section %q in output:\n%s", section, out)
		}
	}

	// Check statuses present
	if !strings.Contains(out, "OK") {
		t.Fatal("expected OK status in output")
	}
	if !strings.Contains(out, "FAILED") {
		t.Fatal("expected FAILED status in output")
	}

	// Target path present
	if !strings.Contains(out, "/srv/app") {
		t.Fatal("expected target path in output")
	}

	// Finding title present
	if !strings.Contains(out, "Test finding CVE-1") {
		t.Fatal("expected finding title in output")
	}
}

// ── TestQuietModeOutput ───────────────────────────────────────────────────────

func TestQuietModeOutput(t *testing.T) {
	r := sampleReport(model.DecisionNonAuthoritative)
	var buf strings.Builder
	Format(&buf, r, true)
	out := buf.String()

	// Quiet mode: single line with key=value pairs
	if strings.Contains(out, "Guardrail Security Report") {
		t.Fatal("quiet mode must not include full report header")
	}
	if !strings.Contains(out, "risk=") {
		t.Fatal("quiet mode must include risk= field")
	}
	if !strings.Contains(out, "score=") {
		t.Fatal("quiet mode must include score= field")
	}
	if !strings.Contains(out, "total=") {
		t.Fatal("quiet mode must include total= field")
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 1 {
		t.Fatalf("quiet mode must produce exactly 1 line, got %d", len(lines))
	}
}

// ── TestTextFormatterFailedCheckMessage ───────────────────────────────────────

func TestTextFormatterFailedCheckMessage(t *testing.T) {
	results := []model.CheckResult{
		{
			Adapter:    "trivy",
			Status:     model.CheckStatusFailed,
			Findings:   []model.Finding{},
			Error:      "binary not found",
			DurationMS: 1,
		},
		{
			Adapter:       "gitleaks",
			Status:        model.CheckStatusSkipped,
			Findings:      []model.Finding{},
			SkippedReason: "disabled by flag",
			DurationMS:    0,
		},
	}
	r := report.Aggregate(results, ".", time.Now(), 10*time.Millisecond)

	var buf strings.Builder

	// Must not panic
	defer func() {
		if rec := recover(); rec != nil {
			t.Fatalf("Format panicked: %v", rec)
		}
	}()

	Format(&buf, r, false)
	out := buf.String()

	if !strings.Contains(out, "FAILED") {
		t.Fatal("expected FAILED label in output")
	}
	if !strings.Contains(out, "SKIPPED") {
		t.Fatal("expected SKIPPED label in output")
	}
	if !strings.Contains(out, "binary not found") {
		t.Fatal("expected error message in output")
	}
}
