package trivy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"guardrail/internal/model"
	"guardrail/internal/policy"
	"guardrail/internal/runtime"
)

const (
	defaultCommandName = "trivy"
	defaultTimeout     = 2 * time.Minute

	adapterName           = "trivy"
	failureTimeout        = "timeout"
	failureBinaryNotFound = "binary not found"
	failureExecError      = "scan failed"
	failureInvalidJSON    = "invalid output"
)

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

	res, err := a.runner.Run(ctx, runtime.Request{
		Name:    a.commandName,
		Args:    []string{"fs", "--format", "json", "--quiet", "--scanners", "vuln", targetPath},
		Timeout: a.timeout,
	})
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

	parsed, parseErr := parseTrivyFS(res.Stdout)
	if parseErr != nil {
		result.Status = model.CheckStatusFailed
		result.Error = failureInvalidJSON
		return
	}

	result.Findings = parsed
	return
}

type trivyFSReport struct {
	Results []trivyResult `json:"Results"`
}

type trivyResult struct {
	Target          string               `json:"Target"`
	Class           string               `json:"Class"`
	Type            string               `json:"Type"`
	Vulnerabilities []trivyVulnerability `json:"Vulnerabilities"`
}

type trivyVulnerability struct {
	VulnerabilityID   string `json:"VulnerabilityID"`
	PkgName           string `json:"PkgName"`
	InstalledVersion  string `json:"InstalledVersion"`
	FixedVersion      string `json:"FixedVersion"`
	Severity          string `json:"Severity"`
	Title             string `json:"Title"`
	Description       string `json:"Description"`
	PrimaryURL        string `json:"PrimaryURL"`
	DataSourceName    string `json:"DataSource"`
	DataSourceID      string `json:"DataSourceID"`
	PublishedDate     string `json:"PublishedDate"`
	LastModifiedDate  string `json:"LastModifiedDate"`
	SeveritySource    string `json:"SeveritySource"`
	CweIDs            []any  `json:"CweIDs"`
	References        []any  `json:"References"`
	VendorSeverityRaw any    `json:"VendorSeverity"`
}

func parseTrivyFS(raw string) ([]model.Finding, error) {
	var report trivyFSReport
	if err := json.Unmarshal([]byte(raw), &report); err != nil {
		return nil, err
	}

	findings := make([]model.Finding, 0)
	for _, res := range report.Results {
		for _, vuln := range res.Vulnerabilities {
			finding := model.Finding{
				ID:             vuln.VulnerabilityID,
				Source:         model.SourceTrivy,
				Category:       model.CategoryVulnerability,
				Severity:       policy.MapTrivySeverity(vuln.Severity),
				Title:          firstNonEmpty(vuln.Title, vuln.VulnerabilityID),
				Description:    vuln.Description,
				Evidence:       buildEvidence(res.Target, res.Class, vuln.PkgName, vuln.InstalledVersion),
				Recommendation: buildRecommendation(vuln.PkgName, vuln.FixedVersion),
				Metadata:       buildMetadata(res, vuln),
			}
			findings = append(findings, finding)
		}
	}

	return findings, nil
}

func buildEvidence(target, class, pkgName, installedVersion string) string {
	parts := make([]string, 0, 3)
	if strings.TrimSpace(pkgName) != "" {
		pkg := strings.TrimSpace(pkgName)
		if strings.TrimSpace(installedVersion) != "" {
			pkg = fmt.Sprintf("%s@%s", pkg, strings.TrimSpace(installedVersion))
		}
		parts = append(parts, pkg)
	}
	if strings.TrimSpace(target) != "" {
		parts = append(parts, "target="+strings.TrimSpace(target))
	}
	if strings.TrimSpace(class) != "" {
		parts = append(parts, "class="+strings.TrimSpace(class))
	}
	return strings.Join(parts, " ")
}

func buildRecommendation(pkgName, fixedVersion string) string {
	if strings.TrimSpace(fixedVersion) == "" {
		return ""
	}
	if strings.TrimSpace(pkgName) == "" {
		return "fixed version: " + strings.TrimSpace(fixedVersion)
	}
	return fmt.Sprintf("upgrade %s to %s", strings.TrimSpace(pkgName), strings.TrimSpace(fixedVersion))
}

func buildMetadata(res trivyResult, vuln trivyVulnerability) map[string]string {
	metadata := map[string]string{
		"raw_severity": strings.TrimSpace(vuln.Severity),
	}
	setIfNotEmpty(metadata, "vulnerability_id", vuln.VulnerabilityID)
	setIfNotEmpty(metadata, "package", vuln.PkgName)
	setIfNotEmpty(metadata, "installed_version", vuln.InstalledVersion)
	setIfNotEmpty(metadata, "fixed_version", vuln.FixedVersion)
	setIfNotEmpty(metadata, "target", res.Target)
	setIfNotEmpty(metadata, "class", res.Class)
	setIfNotEmpty(metadata, "type", res.Type)
	return metadata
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

func setIfNotEmpty(metadata map[string]string, key, value string) {
	if strings.TrimSpace(value) == "" {
		return
	}
	metadata[key] = strings.TrimSpace(value)
}
