package policy

import (
	"errors"
	"fmt"
	"strings"

	"guardrail/internal/model"
)

const (
	HostCheckSSHRootLogin        = "ssh_root_login"
	HostCheckDockerRoot          = "docker_root"
	HostCheckPublicListener      = "public_listener"
	HostCheckFirewallDisabled    = "firewall_disabled"
	HostCheckFirewallUnavailable = "firewall_unavailable"
)

var (
	ErrInvalidFailOnThreshold = errors.New("invalid --fail-on threshold")
)

var severityWeight = map[model.Severity]int{
	model.SeverityCritical: 10,
	model.SeverityHigh:     7,
	model.SeverityMedium:   4,
	model.SeverityLow:      2,
	model.SeverityInfo:     1,
}

var severityOrder = map[model.Severity]int{
	model.SeverityInfo:     1,
	model.SeverityLow:      2,
	model.SeverityMedium:   3,
	model.SeverityHigh:     4,
	model.SeverityCritical: 5,
}

func MapTrivySeverity(raw string) model.Severity {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "CRITICAL":
		return model.SeverityCritical
	case "HIGH":
		return model.SeverityHigh
	case "MEDIUM":
		return model.SeverityMedium
	case "LOW":
		return model.SeverityLow
	default:
		return model.SeverityInfo
	}
}

func MapGitleaksSeverity(raw string) model.Severity {
	if strings.TrimSpace(raw) == "" {
		return model.SeverityHigh
	}
	return MapTrivySeverity(raw)
}

func MapHostCheckSeverity(check string) model.Severity {
	switch strings.TrimSpace(check) {
	case HostCheckSSHRootLogin, HostCheckDockerRoot:
		return model.SeverityHigh
	case HostCheckPublicListener, HostCheckFirewallDisabled:
		return model.SeverityMedium
	case HostCheckFirewallUnavailable:
		return model.SeverityInfo
	default:
		return model.SeverityInfo
	}
}

func SeverityWeight(severity model.Severity) int {
	weight, ok := severityWeight[severity]
	if !ok {
		return severityWeight[model.SeverityInfo]
	}
	return weight
}

func ComputeRiskScore(findings []model.Finding) int {
	score := 0
	for _, finding := range findings {
		score += SeverityWeight(finding.Severity)
	}
	return score
}

func ComputeRiskLevel(findings []model.Finding) model.RiskLevel {
	score := ComputeRiskScore(findings)
	hasCritical := false
	for _, finding := range findings {
		if finding.Severity == model.SeverityCritical {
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

func EvaluateFailThreshold(findings []model.Finding, threshold string) (bool, error) {
	normalized, err := normalizeThreshold(threshold)
	if err != nil {
		return false, err
	}

	thresholdRank := severityRank(normalized)
	for _, finding := range findings {
		if severityRank(finding.Severity) >= thresholdRank {
			return true, nil
		}
	}
	return false, nil
}

func normalizeThreshold(raw string) (model.Severity, error) {
	threshold := model.Severity(strings.ToLower(strings.TrimSpace(raw)))
	if err := threshold.Validate(); err != nil {
		return "", fmt.Errorf("%w: %q (allowed: critical|high|medium|low|info)", ErrInvalidFailOnThreshold, raw)
	}
	return threshold, nil
}

func severityRank(severity model.Severity) int {
	rank, ok := severityOrder[severity]
	if !ok {
		return severityOrder[model.SeverityInfo]
	}
	return rank
}
