package gitleaks

import (
	"context"
	"encoding/json"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"guardrail/internal/model"
	gruntime "guardrail/internal/runtime"
	"guardrail/internal/testutil"
)

// ── helpers ──────────────────────────────────────────────────────────────────

func fixturesRoot(t *testing.T) string {
	t.Helper()
	_, currentFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot determine caller path")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(currentFile), "..", "..", "..", "testdata", "fixtures"))
}

// ── TestGitleaksAdapter ───────────────────────────────────────────────────────

func TestGitleaksAdapter(t *testing.T) {
	t.Run("missing binary returns deterministic failure", func(t *testing.T) {
		adapter := NewAdapter(gruntime.NewCommandRunner(), "guardrail-gitleaks-missing-binary", 100*time.Millisecond)

		result := adapter.Check(context.Background(), ".")

		if result.Adapter != adapterName {
			t.Fatalf("adapter mismatch: got %q want %q", result.Adapter, adapterName)
		}
		if result.Status != model.CheckStatusFailed {
			t.Fatalf("status mismatch: got %q want %q", result.Status, model.CheckStatusFailed)
		}
		if result.Error != failureBinaryNotFound {
			t.Fatalf("error mismatch: got %q want %q", result.Error, failureBinaryNotFound)
		}
		if len(result.Findings) != 0 {
			t.Fatalf("expected no findings, got %d", len(result.Findings))
		}
		if result.DurationMS < 0 {
			t.Fatalf("duration must be >= 0, got %d", result.DurationMS)
		}
	})
}

// ── TestGitleaksAdapterParsesFindings ────────────────────────────────────────

func TestGitleaksAdapterParsesFindings(t *testing.T) {
	root := fixturesRoot(t)
	h, err := testutil.NewFakeBinaryHarness(root, "high")
	if err != nil {
		t.Fatalf("create harness: %v", err)
	}
	defer func() {
		if closeErr := h.Close(); closeErr != nil {
			t.Fatalf("close harness: %v", closeErr)
		}
	}()

	gitleaksPath, err := h.BinaryPath("gitleaks")
	if err != nil {
		t.Fatalf("binary path: %v", err)
	}

	adapter := NewAdapter(gruntime.NewCommandRunner(), gitleaksPath, 10*time.Second)
	result := adapter.Check(context.Background(), ".")

	if result.Status != model.CheckStatusOK {
		t.Fatalf("status mismatch: got %q want %q (error=%q)", result.Status, model.CheckStatusOK, result.Error)
	}
	if result.Error != "" {
		t.Fatalf("expected empty error on success, got %q", result.Error)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("findings count mismatch: got %d want 1", len(result.Findings))
	}

	f := result.Findings[0]

	if f.Source != model.SourceGitleaks {
		t.Fatalf("source mismatch: got %q want %q", f.Source, model.SourceGitleaks)
	}
	if f.Category != model.CategorySecret {
		t.Fatalf("category mismatch: got %q want %q", f.Category, model.CategorySecret)
	}
	if f.ID != "generic-api-key" {
		t.Fatalf("id mismatch: got %q want %q", f.ID, "generic-api-key")
	}
	if f.Severity != model.SeverityHigh {
		t.Fatalf("severity mismatch: got %q want %q", f.Severity, model.SeverityHigh)
	}
	if strings.TrimSpace(f.Title) == "" {
		t.Fatal("title must not be empty")
	}
	if strings.TrimSpace(f.Evidence) == "" {
		t.Fatal("evidence must not be empty")
	}
	if strings.TrimSpace(f.Recommendation) == "" {
		t.Fatal("recommendation must not be empty")
	}
	if f.Metadata["rule_id"] != "generic-api-key" {
		t.Fatalf("metadata rule_id mismatch: got %q want %q", f.Metadata["rule_id"], "generic-api-key")
	}
	if f.Metadata["file"] != "app.env" {
		t.Fatalf("metadata file mismatch: got %q want %q", f.Metadata["file"], "app.env")
	}
}

// ── TestGitleaksAdapterTimeout ───────────────────────────────────────────────

func TestGitleaksAdapterTimeout(t *testing.T) {
	root := fixturesRoot(t)
	h, err := testutil.NewFakeBinaryHarness(root, "partial-failure")
	if err != nil {
		t.Fatalf("create harness: %v", err)
	}
	defer func() {
		if closeErr := h.Close(); closeErr != nil {
			t.Fatalf("close harness: %v", closeErr)
		}
	}()

	timeoutPath, err := h.BinaryPath("gitleaks-timeout")
	if err != nil {
		t.Fatalf("binary path: %v", err)
	}

	adapter := NewAdapter(gruntime.NewCommandRunner(), timeoutPath, 25*time.Millisecond)
	result := adapter.Check(context.Background(), ".")

	if result.Status != model.CheckStatusFailed {
		t.Fatalf("status mismatch: got %q want %q", result.Status, model.CheckStatusFailed)
	}
	if result.Error != failureTimeout {
		t.Fatalf("error mismatch: got %q want %q", result.Error, failureTimeout)
	}
	if len(result.Findings) != 0 {
		t.Fatalf("expected no findings on timeout, got %d", len(result.Findings))
	}
	if result.DurationMS < 0 {
		t.Fatalf("duration must be >= 0, got %d", result.DurationMS)
	}
}

// ── TestSecretRedactionPolicy ────────────────────────────────────────────────

func TestSecretRedactionPolicy(t *testing.T) {
	t.Run("already masked secret passes through", func(t *testing.T) {
		got := redactSecret("ghp_****")
		if got != "ghp_****" {
			t.Fatalf("expected masked value to pass through, got %q", got)
		}
	})

	t.Run("unmasked secret is replaced with placeholder", func(t *testing.T) {
		got := redactSecret("ghp_realtoken123")
		if got != redactedPlaceholder {
			t.Fatalf("expected %q, got %q", redactedPlaceholder, got)
		}
	})

	t.Run("AKIA masked secret passes through", func(t *testing.T) {
		got := redactSecret("AKIA****")
		if got != "AKIA****" {
			t.Fatalf("expected masked value to pass through, got %q", got)
		}
	})
}

// ── TestNoRawSecretLeakage ───────────────────────────────────────────────────

func TestNoRawSecretLeakage(t *testing.T) {
	// Simulate a fixture where gitleaks returns an unmasked secret value.
	rawOutput := `[{"RuleID":"github-pat","Description":"GitHub PAT","File":"deploy.sh","Secret":"ghp_realtoken123abc"}]`

	findings, err := parseGitleaks(rawOutput)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}

	// Serialize the finding to JSON (simulates what a formatter would emit).
	serialized, err := json.Marshal(findings[0])
	if err != nil {
		t.Fatalf("marshal error: %v", err)
	}

	output := string(serialized)

	// The raw token must NOT appear anywhere in the serialized output.
	if strings.Contains(output, "ghp_realtoken123abc") {
		t.Fatalf("raw secret leaked into serialized output: %s", output)
	}

	// The redacted placeholder must be present instead.
	if !strings.Contains(output, redactedPlaceholder) {
		t.Fatalf("expected redacted placeholder %q in output, got: %s", redactedPlaceholder, output)
	}
}

// ── TestGitleaksAdapterCleanScan ─────────────────────────────────────────────

func TestGitleaksAdapterCleanScan(t *testing.T) {
	root := fixturesRoot(t)
	h, err := testutil.NewFakeBinaryHarness(root, "clean")
	if err != nil {
		t.Fatalf("create harness: %v", err)
	}
	defer func() {
		if closeErr := h.Close(); closeErr != nil {
			t.Fatalf("close harness: %v", closeErr)
		}
	}()

	gitleaksPath, err := h.BinaryPath("gitleaks")
	if err != nil {
		t.Fatalf("binary path: %v", err)
	}

	adapter := NewAdapter(gruntime.NewCommandRunner(), gitleaksPath, 10*time.Second)
	result := adapter.Check(context.Background(), ".")

	if result.Status != model.CheckStatusOK {
		t.Fatalf("status mismatch: got %q want %q (error=%q)", result.Status, model.CheckStatusOK, result.Error)
	}
	if len(result.Findings) != 0 {
		t.Fatalf("expected no findings for clean scan, got %d", len(result.Findings))
	}
}

// ── TestGitleaksAdapterCriticalScan ──────────────────────────────────────────

func TestGitleaksAdapterCriticalScan(t *testing.T) {
	root := fixturesRoot(t)
	h, err := testutil.NewFakeBinaryHarness(root, "critical")
	if err != nil {
		t.Fatalf("create harness: %v", err)
	}
	defer func() {
		if closeErr := h.Close(); closeErr != nil {
			t.Fatalf("close harness: %v", closeErr)
		}
	}()

	gitleaksPath, err := h.BinaryPath("gitleaks")
	if err != nil {
		t.Fatalf("binary path: %v", err)
	}

	adapter := NewAdapter(gruntime.NewCommandRunner(), gitleaksPath, 10*time.Second)
	result := adapter.Check(context.Background(), ".")

	if result.Status != model.CheckStatusOK {
		t.Fatalf("status mismatch: got %q want %q (error=%q)", result.Status, model.CheckStatusOK, result.Error)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(result.Findings))
	}

	f := result.Findings[0]
	if f.ID != "github-pat" {
		t.Fatalf("id mismatch: got %q want %q", f.ID, "github-pat")
	}
	// Default severity for gitleaks with no Severity field is high.
	if f.Severity != model.SeverityHigh {
		t.Fatalf("severity mismatch: got %q want %q", f.Severity, model.SeverityHigh)
	}
	// Evidence must contain the masked secret, not a raw value.
	if strings.Contains(f.Evidence, "ghp_real") {
		t.Fatalf("raw secret leaked into evidence: %q", f.Evidence)
	}
}

func TestIsReportPathWritableError(t *testing.T) {
	t.Run("matches gitleaks writability stderr", func(t *testing.T) {
		if !isReportPathWritableError("8:09AM FTL Report path is not writable") {
			t.Fatal("expected writable-error detection to match")
		}
	})

	t.Run("ignores unrelated stderr", func(t *testing.T) {
		if isReportPathWritableError("some random error") {
			t.Fatal("expected writable-error detection to be false")
		}
	})
}
