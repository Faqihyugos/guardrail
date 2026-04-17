package model

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestModelJSONContracts(t *testing.T) {
	report := Report{
		SchemaVersion: "v1",
		Run: Run{
			TargetPath:      ".",
			StartedAt:       "2026-04-16T12:00:00Z",
			TotalDurationMS: 1200,
		},
		Decision: DecisionAuthoritative,
		Results: []CheckResult{
			{
				Adapter: "trivy",
				Status:  CheckStatusOK,
				Findings: []Finding{
					{
						ID:             "F-1",
						Source:         SourceTrivy,
						Category:       CategoryVulnerability,
						Severity:       SeverityHigh,
						Title:          "CVE-2026-0001",
						Description:    "example vulnerability",
						Evidence:       "openssl@1.0.2",
						Recommendation: "upgrade to openssl@3.x",
						Metadata: map[string]string{
							"package": "openssl",
						},
					},
				},
				DurationMS:    500,
				Error:         "",
				SkippedReason: "",
			},
		},
		Summary: Summary{
			Critical: 0,
			High:     1,
			Medium:   0,
			Low:      0,
			Info:     0,
			Total:    1,
		},
		RiskScore:   7,
		RiskLevel:   RiskLevelHigh,
		TopFindings: nil,
	}

	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}

	var decoded Report
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}

	if decoded.SchemaVersion != report.SchemaVersion {
		t.Fatalf("schema_version mismatch: got %q want %q", decoded.SchemaVersion, report.SchemaVersion)
	}
	if decoded.RiskScore != report.RiskScore {
		t.Fatalf("risk_score mismatch: got %d want %d", decoded.RiskScore, report.RiskScore)
	}
	if decoded.Summary != report.Summary {
		t.Fatalf("summary mismatch: got %#v want %#v", decoded.Summary, report.Summary)
	}

	reencoded, err := json.Marshal(decoded)
	if err != nil {
		t.Fatalf("re-marshal report: %v", err)
	}

	if string(encoded) != string(reencoded) {
		t.Fatalf("round-trip mismatch:\nfirst:  %s\nsecond: %s", encoded, reencoded)
	}
}

func TestInvalidSeverityRejected(t *testing.T) {
	input := []byte(`{"id":"F-1","source":"trivy","category":"vulnerability","severity":"urgent","title":"bad","description":"bad","evidence":"bad","recommendation":"bad","metadata":{}}`)

	var finding Finding
	err := json.Unmarshal(input, &finding)
	if err == nil {
		t.Fatal("expected error for invalid severity, got nil")
	}
	if !errors.Is(err, ErrInvalidSeverity) {
		t.Fatalf("expected ErrInvalidSeverity, got %v", err)
	}

	const want = `invalid severity: "urgent"`
	if err.Error() != want {
		t.Fatalf("deterministic error mismatch: got %q want %q", err.Error(), want)
	}
}
