package json

import (
	gojson "encoding/json"
	"strings"
	"testing"
	"time"

	"guardrail/internal/model"
	"guardrail/internal/report"
)

func sampleReport() model.Report {
	results := []model.CheckResult{
		{
			Adapter:  "trivy",
			Status:   model.CheckStatusOK,
			Findings: []model.Finding{},
		},
	}
	return report.Aggregate(results, ".", time.Now(), 100*time.Millisecond)
}

// ── TestJSONFormatterSchema ───────────────────────────────────────────────────

func TestJSONFormatterSchema(t *testing.T) {
	r := sampleReport()
	var buf strings.Builder

	if err := Format(&buf, r); err != nil {
		t.Fatalf("Format error: %v", err)
	}

	out := buf.String()

	// Must be valid JSON
	var decoded map[string]any
	if err := gojson.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, out)
	}

	// Mandatory keys
	mandatory := []string{"schema_version", "run", "decision", "results", "summary", "risk_score", "risk_level", "top_findings"}
	for _, key := range mandatory {
		if _, ok := decoded[key]; !ok {
			t.Fatalf("mandatory key %q missing from JSON output", key)
		}
	}

	// schema_version must be "v1"
	if decoded["schema_version"] != "v1" {
		t.Fatalf("schema_version: got %v want %q", decoded["schema_version"], "v1")
	}

	// run sub-keys
	run, ok := decoded["run"].(map[string]any)
	if !ok {
		t.Fatal("run must be an object")
	}
	for _, key := range []string{"target_path", "started_at", "total_duration_ms"} {
		if _, ok := run[key]; !ok {
			t.Fatalf("run.%s missing", key)
		}
	}
}

// ── TestJSONFormatterDeterministic ────────────────────────────────────────────

func TestJSONFormatterDeterministic(t *testing.T) {
	r := sampleReport()

	var buf1, buf2 strings.Builder
	if err := Format(&buf1, r); err != nil {
		t.Fatalf("first Format error: %v", err)
	}
	if err := Format(&buf2, r); err != nil {
		t.Fatalf("second Format error: %v", err)
	}

	if buf1.String() != buf2.String() {
		t.Fatal("JSON output is not deterministic across two calls")
	}
}

// ── TestJSONFormatterNoStdoutNoise ────────────────────────────────────────────

func TestJSONFormatterNoStdoutNoise(t *testing.T) {
	r := sampleReport()
	var buf strings.Builder

	if err := Format(&buf, r); err != nil {
		t.Fatalf("Format error: %v", err)
	}

	out := strings.TrimSpace(buf.String())

	// Output must start with '{' — no leading text/log noise
	if !strings.HasPrefix(out, "{") {
		t.Fatalf("JSON output must start with '{', got: %q", out[:min(len(out), 40)])
	}

	// Output must end with '}' — no trailing text
	if !strings.HasSuffix(out, "}") {
		t.Fatalf("JSON output must end with '}', got suffix: %q", out[max(0, len(out)-40):])
	}

	// Must be parseable as a single JSON object
	var obj map[string]any
	if err := gojson.Unmarshal([]byte(out), &obj); err != nil {
		t.Fatalf("output is not a valid JSON object: %v", err)
	}
}

// ── TestMarshalReport ─────────────────────────────────────────────────────────

func TestMarshalReport(t *testing.T) {
	r := sampleReport()
	data, err := MarshalReport(r)
	if err != nil {
		t.Fatalf("MarshalReport error: %v", err)
	}

	var decoded model.Report
	if err := gojson.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("unmarshal error: %v", err)
	}

	if decoded.SchemaVersion != r.SchemaVersion {
		t.Fatalf("schema_version round-trip: got %q want %q", decoded.SchemaVersion, r.SchemaVersion)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
