package model

import (
	"encoding/json"
	"errors"
	"fmt"
)

var (
	ErrInvalidSeverity    = errors.New("invalid severity")
	ErrInvalidCheckStatus = errors.New("invalid check status")
	ErrInvalidSource      = errors.New("invalid source")
	ErrInvalidCategory    = errors.New("invalid category")
	ErrInvalidRiskLevel   = errors.New("invalid risk level")
	ErrInvalidDecision    = errors.New("invalid decision")
)

type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

func (s Severity) IsValid() bool {
	switch s {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo:
		return true
	default:
		return false
	}
}

func (s Severity) Validate() error {
	if !s.IsValid() {
		return fmt.Errorf("%w: %q", ErrInvalidSeverity, s)
	}
	return nil
}

func (s Severity) MarshalJSON() ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(string(s))
}

func (s *Severity) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	parsed := Severity(raw)
	if err := parsed.Validate(); err != nil {
		return err
	}
	*s = parsed
	return nil
}

type CheckStatus string

const (
	CheckStatusOK      CheckStatus = "ok"
	CheckStatusFailed  CheckStatus = "failed"
	CheckStatusSkipped CheckStatus = "skipped"
	CheckStatusPartial CheckStatus = "partial"
)

func (s CheckStatus) IsValid() bool {
	switch s {
	case CheckStatusOK, CheckStatusFailed, CheckStatusSkipped, CheckStatusPartial:
		return true
	default:
		return false
	}
}

func (s CheckStatus) Validate() error {
	if !s.IsValid() {
		return fmt.Errorf("%w: %q", ErrInvalidCheckStatus, s)
	}
	return nil
}

func (s CheckStatus) MarshalJSON() ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(string(s))
}

func (s *CheckStatus) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	parsed := CheckStatus(raw)
	if err := parsed.Validate(); err != nil {
		return err
	}
	*s = parsed
	return nil
}

type Source string

const (
	SourceTrivy    Source = "trivy"
	SourceGitleaks Source = "gitleaks"
	SourceHost     Source = "host"
)

func (s Source) IsValid() bool {
	switch s {
	case SourceTrivy, SourceGitleaks, SourceHost:
		return true
	default:
		return false
	}
}

func (s Source) Validate() error {
	if !s.IsValid() {
		return fmt.Errorf("%w: %q", ErrInvalidSource, s)
	}
	return nil
}

func (s Source) MarshalJSON() ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(string(s))
}

func (s *Source) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	parsed := Source(raw)
	if err := parsed.Validate(); err != nil {
		return err
	}
	*s = parsed
	return nil
}

type Category string

const (
	CategoryVulnerability Category = "vulnerability"
	CategorySecret        Category = "secret"
	CategoryHost          Category = "host"
)

func (c Category) IsValid() bool {
	switch c {
	case CategoryVulnerability, CategorySecret, CategoryHost:
		return true
	default:
		return false
	}
}

func (c Category) Validate() error {
	if !c.IsValid() {
		return fmt.Errorf("%w: %q", ErrInvalidCategory, c)
	}
	return nil
}

func (c Category) MarshalJSON() ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(string(c))
}

func (c *Category) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	parsed := Category(raw)
	if err := parsed.Validate(); err != nil {
		return err
	}
	*c = parsed
	return nil
}

type RiskLevel string

const (
	RiskLevelCritical RiskLevel = "critical"
	RiskLevelHigh     RiskLevel = "high"
	RiskLevelMedium   RiskLevel = "medium"
	RiskLevelLow      RiskLevel = "low"
)

func (r RiskLevel) IsValid() bool {
	switch r {
	case RiskLevelCritical, RiskLevelHigh, RiskLevelMedium, RiskLevelLow:
		return true
	default:
		return false
	}
}

func (r RiskLevel) Validate() error {
	if !r.IsValid() {
		return fmt.Errorf("%w: %q", ErrInvalidRiskLevel, r)
	}
	return nil
}

func (r RiskLevel) MarshalJSON() ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(string(r))
}

func (r *RiskLevel) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	parsed := RiskLevel(raw)
	if err := parsed.Validate(); err != nil {
		return err
	}
	*r = parsed
	return nil
}

type Decision string

const (
	DecisionAuthoritative    Decision = "authoritative"
	DecisionNonAuthoritative Decision = "non-authoritative"
)

func (d Decision) IsValid() bool {
	switch d {
	case DecisionAuthoritative, DecisionNonAuthoritative:
		return true
	default:
		return false
	}
}

func (d Decision) Validate() error {
	if !d.IsValid() {
		return fmt.Errorf("%w: %q", ErrInvalidDecision, d)
	}
	return nil
}

func (d Decision) MarshalJSON() ([]byte, error) {
	if err := d.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(string(d))
}

func (d *Decision) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	parsed := Decision(raw)
	if err := parsed.Validate(); err != nil {
		return err
	}
	*d = parsed
	return nil
}

type Finding struct {
	ID             string            `json:"id"`
	Source         Source            `json:"source"`
	Category       Category          `json:"category"`
	Severity       Severity          `json:"severity"`
	Title          string            `json:"title"`
	Description    string            `json:"description"`
	Evidence       string            `json:"evidence"`
	Recommendation string            `json:"recommendation"`
	Metadata       map[string]string `json:"metadata"`
}

type CheckResult struct {
	Adapter       string      `json:"adapter"`
	Status        CheckStatus `json:"status"`
	Findings      []Finding   `json:"findings"`
	DurationMS    int64       `json:"duration_ms"`
	Error         string      `json:"error"`
	SkippedReason string      `json:"skipped_reason"`
}

type Run struct {
	TargetPath      string `json:"target_path"`
	StartedAt       string `json:"started_at"`
	TotalDurationMS int64  `json:"total_duration_ms"`
}

type Summary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
	Total    int `json:"total"`
}

type Report struct {
	SchemaVersion string        `json:"schema_version"`
	Run           Run           `json:"run"`
	Decision      Decision      `json:"decision"`
	Results       []CheckResult `json:"results"`
	Summary       Summary       `json:"summary"`
	RiskScore     int           `json:"risk_score"`
	RiskLevel     RiskLevel     `json:"risk_level"`
	TopFindings   []Finding     `json:"top_findings"`
}
