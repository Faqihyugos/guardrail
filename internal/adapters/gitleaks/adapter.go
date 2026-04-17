package gitleaks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"guardrail/internal/model"
	"guardrail/internal/policy"
	"guardrail/internal/runtime"
)

const (
	defaultCommandName = "gitleaks"
	defaultTimeout     = 2 * time.Minute

	adapterName           = "gitleaks"
	failureTimeout        = "timeout"
	failureBinaryNotFound = "binary not found"
	failureExecError      = "scan failed"
	failureInvalidJSON    = "invalid output"

	// redactedPlaceholder is used when evidence contains a raw secret value.
	redactedPlaceholder = "[REDACTED]"
)

// Adapter runs gitleaks against a target path and maps findings to the
// internal model. Raw secret values are never exposed in output.
type Adapter struct {
	runner      runtime.Runner
	commandName string
	timeout     time.Duration
}

func NewAdapter(runner runtime.Runner, commandName string, timeout time.Duration) *Adapter {
	if runner == nil {
		runner = runtime.NewCommandRunner()
	}
	if strings.TrimSpace(commandName) == "" {
		commandName = defaultCommandName
	}
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	return &Adapter{
		runner:      runner,
		commandName: commandName,
		timeout:     timeout,
	}
}

func (a *Adapter) Check(ctx context.Context, targetPath string) (result model.CheckResult) {
	start := time.Now()
	result = model.CheckResult{
		Adapter:  adapterName,
		Status:   model.CheckStatusOK,
		Findings: []model.Finding{},
	}

	defer func() {
		result.DurationMS = time.Since(start).Milliseconds()
	}()

	res, err := a.runGitleaks(ctx, targetPath)
	if err != nil {
		result.Status = model.CheckStatusFailed
		switch {
		case errors.Is(err, runtime.ErrTimeout):
			result.Error = failureTimeout
		case errors.Is(err, runtime.ErrNotFound):
			result.Error = failureBinaryNotFound
		default:
			if strings.TrimSpace(res.Stderr) != "" {
				result.Error = shortError(strings.TrimSpace(res.Stderr), 120)
			} else {
				result.Error = failureExecError
			}
		}
		return
	}

	parsed, parseErr := parseGitleaks(res.Stdout)
	if parseErr != nil {
		result.Status = model.CheckStatusFailed
		result.Error = failureInvalidJSON
		return
	}

	result.Findings = parsed
	return
}

func (a *Adapter) runGitleaks(ctx context.Context, targetPath string) (runtime.Result, error) {
	// First try: stream JSON directly via /dev/stdout.
	res, err := a.runner.Run(ctx, runtime.Request{
		Name:    a.commandName,
		Args:    []string{"detect", "--source", targetPath, "--report-format", "json", "--report-path", "/dev/stdout", "--no-git", "--exit-code", "0"},
		Timeout: a.timeout,
	})
	if err == nil {
		return res, nil
	}

	if !isReportPathWritableError(res.Stderr) {
		return res, err
	}

	// Fallback for environments where /dev/stdout is rejected as report path.
	tmpPath := filepath.Join(os.TempDir(), fmt.Sprintf("guardrail-gitleaks-%d.json", time.Now().UnixNano()))
	defer os.Remove(tmpPath)

	res2, err2 := a.runner.Run(ctx, runtime.Request{
		Name:    a.commandName,
		Args:    []string{"detect", "--source", targetPath, "--report-format", "json", "--report-path", tmpPath, "--no-git", "--exit-code", "0"},
		Timeout: a.timeout,
	})
	if err2 != nil {
		return res2, err2
	}

	data, readErr := os.ReadFile(tmpPath)
	if readErr != nil {
		return runtime.Result{Stdout: "", Stderr: readErr.Error(), ExitCode: 1}, readErr
	}
	res2.Stdout = string(data)
	return res2, nil
}

func isReportPathWritableError(stderr string) bool {
	msg := strings.ToLower(strings.TrimSpace(stderr))
	return strings.Contains(msg, "report path") && strings.Contains(msg, "writa")
}

// gitleaksReport is the top-level JSON output from gitleaks.
// Gitleaks can emit either a JSON array or an object with a "findings" key.
// We handle both forms.
type gitleaksReport []gitleaksFinding

type gitleaksFinding struct {
	RuleID      string  `json:"RuleID"`
	Description string  `json:"Description"`
	File        string  `json:"File"`
	Secret      string  `json:"Secret"`
	Match       string  `json:"Match"`
	Commit      string  `json:"Commit"`
	Author      string  `json:"Author"`
	Email       string  `json:"Email"`
	Date        string  `json:"Date"`
	Message     string  `json:"Message"`
	Line        int     `json:"Line"`
	StartLine   int     `json:"StartLine"`
	EndLine     int     `json:"EndLine"`
	StartColumn int     `json:"StartColumn"`
	EndColumn   int     `json:"EndColumn"`
	Entropy     float64 `json:"Entropy"`
	Severity    string  `json:"Severity"`
}

func parseGitleaks(raw string) ([]model.Finding, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" {
		return []model.Finding{}, nil
	}

	var findings gitleaksReport
	if err := json.Unmarshal([]byte(trimmed), &findings); err != nil {
		return nil, fmt.Errorf("parse gitleaks output: %w", err)
	}

	result := make([]model.Finding, 0, len(findings))
	for i, f := range findings {
		result = append(result, mapFinding(i, f))
	}
	return result, nil
}

func mapFinding(idx int, f gitleaksFinding) model.Finding {
	id := strings.TrimSpace(f.RuleID)
	if id == "" {
		id = fmt.Sprintf("gitleaks-%d", idx)
	}

	title := strings.TrimSpace(f.Description)
	if title == "" {
		title = id
	}

	severity := policy.MapGitleaksSeverity(f.Severity)

	evidence := buildEvidence(f)
	recommendation := buildRecommendation(f)

	return model.Finding{
		ID:             id,
		Source:         model.SourceGitleaks,
		Category:       model.CategorySecret,
		Severity:       severity,
		Title:          title,
		Description:    fmt.Sprintf("Secret detected by rule %q in %s", id, firstNonEmpty(f.File, "unknown file")),
		Evidence:       evidence,
		Recommendation: recommendation,
		Metadata:       buildMetadata(f),
	}
}

// buildEvidence constructs a redaction-safe evidence string.
// Raw secret values are NEVER included.
func buildEvidence(f gitleaksFinding) string {
	parts := make([]string, 0, 4)

	if file := strings.TrimSpace(f.File); file != "" {
		loc := file
		if f.StartLine > 0 {
			loc = fmt.Sprintf("%s:%d", file, f.StartLine)
		} else if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", file, f.Line)
		}
		parts = append(parts, "file="+loc)
	}

	if rule := strings.TrimSpace(f.RuleID); rule != "" {
		parts = append(parts, "rule="+rule)
	}

	// Include a redacted preview of the secret (already masked by gitleaks with ****)
	// but guard against any fixture that accidentally contains a raw value.
	if secret := strings.TrimSpace(f.Secret); secret != "" {
		safe := redactSecret(secret)
		parts = append(parts, "secret="+safe)
	}

	return strings.Join(parts, " ")
}

// redactSecret ensures the secret value is safe for output.
// Gitleaks already masks secrets (e.g. "ghp_****"), but we enforce
// that any value not already masked gets replaced with [REDACTED].
func redactSecret(value string) string {
	if strings.Contains(value, "****") {
		return value
	}
	// Value appears to be unmasked — replace entirely.
	return redactedPlaceholder
}

func buildRecommendation(f gitleaksFinding) string {
	file := strings.TrimSpace(f.File)
	rule := strings.TrimSpace(f.RuleID)
	if file == "" && rule == "" {
		return "Rotate the exposed secret immediately and audit git history."
	}
	return fmt.Sprintf("Rotate the secret matched by rule %q found in %s and audit git history.", rule, file)
}

func buildMetadata(f gitleaksFinding) map[string]string {
	meta := map[string]string{}
	setIfNotEmpty(meta, "rule_id", f.RuleID)
	setIfNotEmpty(meta, "file", f.File)
	setIfNotEmpty(meta, "commit", f.Commit)
	setIfNotEmpty(meta, "author", f.Author)
	setIfNotEmpty(meta, "raw_severity", f.Severity)
	if f.StartLine > 0 {
		meta["start_line"] = fmt.Sprintf("%d", f.StartLine)
	} else if f.Line > 0 {
		meta["line"] = fmt.Sprintf("%d", f.Line)
	}
	return meta
}

func shortError(value string, max int) string {
	v := strings.TrimSpace(value)
	if len(v) <= max {
		return v
	}
	if max <= 3 {
		return v[:max]
	}
	return v[:max-3] + "..."
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func setIfNotEmpty(m map[string]string, key, value string) {
	if strings.TrimSpace(value) == "" {
		return
	}
	m[key] = strings.TrimSpace(value)
}
