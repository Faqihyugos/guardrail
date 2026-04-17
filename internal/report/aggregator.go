// Package report assembles a final Report from orchestrator results.
package report

import (
	"sort"
	"time"

	"guardrail/internal/model"
	"guardrail/internal/policy"
)

const schemaVersion = "v1"

// maxTopFindings is the maximum number of findings in top_findings.
const maxTopFindings = 10

// Aggregate builds a complete Report from check results.
func Aggregate(results []model.CheckResult, targetPath string, startedAt time.Time, totalDuration time.Duration) model.Report {
	allFindings := collectFindings(results)
	summary := buildSummary(allFindings)
	riskScore := policy.ComputeRiskScore(allFindings)
	riskLevel := computeRiskLevel(riskScore, allFindings)
	topFindings := selectTopFindings(allFindings)
	decision := computeDecision(results)

	return model.Report{
		SchemaVersion: schemaVersion,
		Run: model.Run{
			TargetPath:      targetPath,
			StartedAt:       startedAt.UTC().Format(time.RFC3339),
			TotalDurationMS: totalDuration.Milliseconds(),
		},
		Decision:    decision,
		Results:     results,
		Summary:     summary,
		RiskScore:   riskScore,
		RiskLevel:   riskLevel,
		TopFindings: topFindings,
	}
}

// collectFindings gathers all findings from all check results.
func collectFindings(results []model.CheckResult) []model.Finding {
	var all []model.Finding
	for _, r := range results {
		all = append(all, r.Findings...)
	}
	return all
}

// buildSummary counts findings per severity.
func buildSummary(findings []model.Finding) model.Summary {
	s := model.Summary{}
	for _, f := range findings {
		switch f.Severity {
		case model.SeverityCritical:
			s.Critical++
		case model.SeverityHigh:
			s.High++
		case model.SeverityMedium:
			s.Medium++
		case model.SeverityLow:
			s.Low++
		case model.SeverityInfo:
			s.Info++
		}
		s.Total++
	}
	return s
}

// computeRiskLevel maps score + critical presence to a RiskLevel.
func computeRiskLevel(score int, findings []model.Finding) model.RiskLevel {
	hasCritical := false
	for _, f := range findings {
		if f.Severity == model.SeverityCritical {
			hasCritical = true
			break
		}
	}
	if score > 20 || hasCritical {
		return model.RiskLevelHigh
	}
	if score > 8 {
		return model.RiskLevelMedium
	}
	return model.RiskLevelLow
}

// severityRank returns a numeric rank for sorting (higher = more severe).
var severityRank = map[model.Severity]int{
	model.SeverityCritical: 5,
	model.SeverityHigh:     4,
	model.SeverityMedium:   3,
	model.SeverityLow:      2,
	model.SeverityInfo:     1,
}

// selectTopFindings returns up to maxTopFindings sorted deterministically:
// critical first, then high, then by ID for stable ordering within same severity.
func selectTopFindings(findings []model.Finding) []model.Finding {
	if len(findings) == 0 {
		return []model.Finding{}
	}

	sorted := make([]model.Finding, len(findings))
	copy(sorted, findings)

	sort.SliceStable(sorted, func(i, j int) bool {
		ri := severityRank[sorted[i].Severity]
		rj := severityRank[sorted[j].Severity]
		if ri != rj {
			return ri > rj // higher severity first
		}
		// Stable secondary sort by ID for determinism
		return sorted[i].ID < sorted[j].ID
	})

	if len(sorted) > maxTopFindings {
		sorted = sorted[:maxTopFindings]
	}
	return sorted
}

// computeDecision returns non-authoritative if any adapter failed/partial.
func computeDecision(results []model.CheckResult) model.Decision {
	for _, r := range results {
		if r.Status == model.CheckStatusFailed || r.Status == model.CheckStatusPartial {
			return model.DecisionNonAuthoritative
		}
	}
	return model.DecisionAuthoritative
}
