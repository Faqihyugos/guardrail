package policy

import (
	"errors"
	"testing"

	"guardrail/internal/model"
)

func TestRiskScoringRules(t *testing.T) {
	t.Run("severity mappings", func(t *testing.T) {
		if got := MapTrivySeverity("CRITICAL"); got != model.SeverityCritical {
			t.Fatalf("MapTrivySeverity(CRITICAL): got %q want %q", got, model.SeverityCritical)
		}
		if got := MapTrivySeverity("UNKNOWN"); got != model.SeverityInfo {
			t.Fatalf("MapTrivySeverity(UNKNOWN): got %q want %q", got, model.SeverityInfo)
		}
		if got := MapGitleaksSeverity(""); got != model.SeverityHigh {
			t.Fatalf("MapGitleaksSeverity default: got %q want %q", got, model.SeverityHigh)
		}
		if got := MapHostCheckSeverity(HostCheckSSHRootLogin); got != model.SeverityHigh {
			t.Fatalf("MapHostCheckSeverity(ssh_root_login): got %q want %q", got, model.SeverityHigh)
		}
		if got := MapHostCheckSeverity(HostCheckFirewallUnavailable); got != model.SeverityInfo {
			t.Fatalf("MapHostCheckSeverity(firewall_unavailable): got %q want %q", got, model.SeverityInfo)
		}
	})

	t.Run("score and level deterministic regardless of ordering", func(t *testing.T) {
		firstOrder := []model.Finding{
			{Severity: model.SeverityHigh},
			{Severity: model.SeverityMedium},
			{Severity: model.SeverityLow},
		}
		secondOrder := []model.Finding{
			{Severity: model.SeverityLow},
			{Severity: model.SeverityHigh},
			{Severity: model.SeverityMedium},
		}

		const wantScore = 13
		if got := ComputeRiskScore(firstOrder); got != wantScore {
			t.Fatalf("ComputeRiskScore(firstOrder): got %d want %d", got, wantScore)
		}
		if got := ComputeRiskScore(secondOrder); got != wantScore {
			t.Fatalf("ComputeRiskScore(secondOrder): got %d want %d", got, wantScore)
		}

		if got := ComputeRiskLevel(firstOrder); got != model.RiskLevelMedium {
			t.Fatalf("ComputeRiskLevel(firstOrder): got %q want %q", got, model.RiskLevelMedium)
		}
		if got := ComputeRiskLevel(secondOrder); got != model.RiskLevelMedium {
			t.Fatalf("ComputeRiskLevel(secondOrder): got %q want %q", got, model.RiskLevelMedium)
		}
	})

	t.Run("high risk by score or critical finding", func(t *testing.T) {
		highByScore := []model.Finding{
			{Severity: model.SeverityHigh},
			{Severity: model.SeverityHigh},
			{Severity: model.SeverityHigh},
		}
		if got := ComputeRiskLevel(highByScore); got != model.RiskLevelHigh {
			t.Fatalf("ComputeRiskLevel(highByScore): got %q want %q", got, model.RiskLevelHigh)
		}

		highByCritical := []model.Finding{{Severity: model.SeverityCritical}}
		if got := ComputeRiskLevel(highByCritical); got != model.RiskLevelHigh {
			t.Fatalf("ComputeRiskLevel(highByCritical): got %q want %q", got, model.RiskLevelHigh)
		}

		low := []model.Finding{{Severity: model.SeverityLow}}
		if got := ComputeRiskLevel(low); got != model.RiskLevelLow {
			t.Fatalf("ComputeRiskLevel(low): got %q want %q", got, model.RiskLevelLow)
		}
	})
}

func TestFailThresholdEvaluation(t *testing.T) {
	findings := []model.Finding{
		{Severity: model.SeverityMedium},
		{Severity: model.SeverityLow},
	}

	tests := []struct {
		name      string
		threshold string
		wantFail  bool
	}{
		{name: "critical threshold does not fail", threshold: "critical", wantFail: false},
		{name: "high threshold does not fail", threshold: "high", wantFail: false},
		{name: "medium threshold fails", threshold: "medium", wantFail: true},
		{name: "low threshold fails", threshold: "low", wantFail: true},
		{name: "info threshold fails", threshold: "info", wantFail: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := EvaluateFailThreshold(findings, tc.threshold)
			if err != nil {
				t.Fatalf("EvaluateFailThreshold error: %v", err)
			}
			if got != tc.wantFail {
				t.Fatalf("EvaluateFailThreshold(%q): got %t want %t", tc.threshold, got, tc.wantFail)
			}
		})
	}

	reordered := []model.Finding{
		{Severity: model.SeverityLow},
		{Severity: model.SeverityMedium},
	}
	first, err := EvaluateFailThreshold(findings, "medium")
	if err != nil {
		t.Fatalf("EvaluateFailThreshold(first) error: %v", err)
	}
	second, err := EvaluateFailThreshold(reordered, "medium")
	if err != nil {
		t.Fatalf("EvaluateFailThreshold(second) error: %v", err)
	}
	if first != second {
		t.Fatalf("ordering changed threshold decision: first=%t second=%t", first, second)
	}
}

func TestInvalidFailOnRejected(t *testing.T) {
	_, err := EvaluateFailThreshold(nil, "urgent")
	if err == nil {
		t.Fatal("expected invalid threshold error, got nil")
	}
	if !errors.Is(err, ErrInvalidFailOnThreshold) {
		t.Fatalf("expected ErrInvalidFailOnThreshold, got %v", err)
	}

	const want = `invalid --fail-on threshold: "urgent" (allowed: critical|high|medium|low|info)`
	if err.Error() != want {
		t.Fatalf("deterministic error mismatch: got %q want %q", err.Error(), want)
	}
}
