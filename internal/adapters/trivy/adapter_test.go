package trivy

import (
	"context"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"guardrail/internal/model"
	gruntime "guardrail/internal/runtime"
	"guardrail/internal/testutil"
)

func TestTrivyAdapter(t *testing.T) {
	t.Run("missing binary returns deterministic failure", func(t *testing.T) {
		adapter := NewAdapter(gruntime.NewCommandRunner(), "guardrail-trivy-missing-binary", 100*time.Millisecond)

		result := adapter.Check(context.Background(), ".")
		if result.Adapter != "trivy" {
			t.Fatalf("adapter mismatch: got %q want %q", result.Adapter, "trivy")
		}
		if result.Status != model.CheckStatusFailed {
			t.Fatalf("status mismatch: got %q want %q", result.Status, model.CheckStatusFailed)
		}
		if result.Error != "binary not found" {
			t.Fatalf("error mismatch: got %q want %q", result.Error, "binary not found")
		}
		if len(result.Findings) != 0 {
			t.Fatalf("expected no findings, got %d", len(result.Findings))
		}
		if result.DurationMS < 0 {
			t.Fatalf("duration must be >= 0, got %d", result.DurationMS)
		}
	})
}

func TestTrivyAdapterParsesFindings(t *testing.T) {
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

	trivyPath, err := h.BinaryPath("trivy")
	if err != nil {
		t.Fatalf("binary path: %v", err)
	}

	adapter := NewAdapter(gruntime.NewCommandRunner(), trivyPath, 10*time.Second)
	result := adapter.Check(context.Background(), ".")

	if result.Status != model.CheckStatusOK {
		t.Fatalf("status mismatch: got %q want %q (error=%q)", result.Status, model.CheckStatusOK, result.Error)
	}
	if result.Error != "" {
		t.Fatalf("expected empty error on success, got %q", result.Error)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("findings mismatch: got %d want %d", len(result.Findings), 1)
	}

	f := result.Findings[0]
	if f.Source != model.SourceTrivy {
		t.Fatalf("source mismatch: got %q want %q", f.Source, model.SourceTrivy)
	}
	if f.Category != model.CategoryVulnerability {
		t.Fatalf("category mismatch: got %q want %q", f.Category, model.CategoryVulnerability)
	}
	if f.ID != "CVE-2026-1000" {
		t.Fatalf("id mismatch: got %q want %q", f.ID, "CVE-2026-1000")
	}
	if f.Severity != model.SeverityHigh {
		t.Fatalf("severity mismatch: got %q want %q", f.Severity, model.SeverityHigh)
	}
	if strings.TrimSpace(f.Title) == "" {
		t.Fatal("title must not be empty")
	}
	if !strings.Contains(f.Evidence, "openssl@1.0.2") {
		t.Fatalf("evidence must include package and version, got %q", f.Evidence)
	}
	if !strings.Contains(f.Evidence, "target=go.mod") {
		t.Fatalf("evidence must include target when present, got %q", f.Evidence)
	}
	if !strings.Contains(f.Recommendation, "3.0.0") {
		t.Fatalf("recommendation must include fixed version, got %q", f.Recommendation)
	}
	if f.Metadata["raw_severity"] != "HIGH" {
		t.Fatalf("metadata raw_severity mismatch: got %q want %q", f.Metadata["raw_severity"], "HIGH")
	}
	if f.Metadata["vulnerability_id"] != "CVE-2026-1000" {
		t.Fatalf("metadata vulnerability_id mismatch: got %q want %q", f.Metadata["vulnerability_id"], "CVE-2026-1000")
	}
	if f.Metadata["package"] != "openssl" {
		t.Fatalf("metadata package mismatch: got %q want %q", f.Metadata["package"], "openssl")
	}
	if f.Metadata["installed_version"] != "1.0.2" {
		t.Fatalf("metadata installed_version mismatch: got %q want %q", f.Metadata["installed_version"], "1.0.2")
	}
	if f.Metadata["target"] != "go.mod" {
		t.Fatalf("metadata target mismatch: got %q want %q", f.Metadata["target"], "go.mod")
	}
}

func TestTrivyAdapterTimeout(t *testing.T) {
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

	timeoutPath, err := h.BinaryPath("trivy-timeout")
	if err != nil {
		t.Fatalf("binary path: %v", err)
	}

	adapter := NewAdapter(gruntime.NewCommandRunner(), timeoutPath, 25*time.Millisecond)
	result := adapter.Check(context.Background(), ".")

	if result.Status != model.CheckStatusFailed {
		t.Fatalf("status mismatch: got %q want %q", result.Status, model.CheckStatusFailed)
	}
	if result.Error != "timeout" {
		t.Fatalf("error mismatch: got %q want %q", result.Error, "timeout")
	}
	if len(result.Findings) != 0 {
		t.Fatalf("expected no findings on timeout, got %d", len(result.Findings))
	}
	if result.DurationMS < 0 {
		t.Fatalf("duration must be >= 0, got %d", result.DurationMS)
	}
}

func fixturesRoot(t *testing.T) string {
	t.Helper()
	_, currentFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot determine caller path")
	}

	return filepath.Clean(filepath.Join(filepath.Dir(currentFile), "..", "..", "..", "testdata", "fixtures"))
}
