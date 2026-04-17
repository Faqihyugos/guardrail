package toolscheck

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// ── TestToolsCheckCommand ─────────────────────────────────────────────────────

func TestToolsCheckCommand(t *testing.T) {
	result := Check(context.Background())

	if len(result.Tools) == 0 {
		t.Fatal("expected at least one tool in result")
	}

	names := map[string]bool{}
	for _, tool := range result.Tools {
		names[tool.Name] = true
		if tool.Status != "installed" && tool.Status != "not_found" {
			t.Fatalf("tool %q has unexpected status %q", tool.Name, tool.Status)
		}
	}

	for _, required := range RequiredTools() {
		if !names[required] {
			t.Fatalf("expected tool %q in result", required)
		}
	}
}

// ── TestToolsCheckMissingBinary ───────────────────────────────────────────────

func TestToolsCheckMissingBinary(t *testing.T) {
	// probe a binary that definitely doesn't exist
	tool := probe(context.Background(), "guardrail-definitely-missing-binary-xyz")

	if tool.Status != "not_found" {
		t.Fatalf("expected not_found, got %q", tool.Status)
	}
	if tool.Path != "" {
		t.Fatalf("expected empty path for missing binary, got %q", tool.Path)
	}
}

// ── TestToolsCheckTextFormat ──────────────────────────────────────────────────

func TestToolsCheckTextFormat(t *testing.T) {
	result := Check(context.Background())
	var buf strings.Builder
	FormatText(&buf, result)
	out := buf.String()

	if !strings.Contains(out, "TOOL") {
		t.Fatal("text output must contain TOOL header")
	}
	if !strings.Contains(out, "HOST OS:") {
		t.Fatal("text output must contain HOST OS line")
	}
	if !strings.Contains(out, "STATUS") {
		t.Fatal("text output must contain STATUS header")
	}
	for _, name := range RequiredTools() {
		if !strings.Contains(out, name) {
			t.Fatalf("text output must contain tool name %q", name)
		}
	}
}

// ── TestToolsCheckJSONFormat ──────────────────────────────────────────────────

func TestToolsCheckJSONFormat(t *testing.T) {
	result := Check(context.Background())
	var buf strings.Builder
	if err := FormatJSON(&buf, result); err != nil {
		t.Fatalf("FormatJSON error: %v", err)
	}

	var decoded Result
	if err := json.Unmarshal([]byte(buf.String()), &decoded); err != nil {
		t.Fatalf("JSON output is not valid: %v", err)
	}
	if len(decoded.Tools) != len(result.Tools) {
		t.Fatalf("tool count mismatch: got %d want %d", len(decoded.Tools), len(result.Tools))
	}
	if strings.TrimSpace(decoded.HostOS) == "" {
		t.Fatal("expected host_os in JSON output")
	}
}
