// Package host implements the host-posture check adapter.
// It runs four lightweight checks: open port exposure (ss), firewall status
// (ufw), docker root-user containers, and SSH root-login config.
package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	gosruntime "runtime"
	"strings"
	"time"

	"guardrail/internal/model"
	"guardrail/internal/policy"
	"guardrail/internal/runtime"
)

const (
	adapterName    = "host"
	defaultTimeout = 30 * time.Second
)

var hostGOOS = gosruntime.GOOS

// Config holds optional overrides for command names (useful in tests).
type Config struct {
	SSCommand     string
	UFWCommand    string
	DockerCommand string
	SSHConfigPath string
	Timeout       time.Duration
	// ReadFile overrides os.ReadFile for SSH config reading (used in tests).
	ReadFile func(path string) ([]byte, error)
}

func defaultConfig() Config {
	return Config{
		SSCommand:     "ss",
		UFWCommand:    "ufw",
		DockerCommand: "docker",
		SSHConfigPath: "/etc/ssh/sshd_config",
		Timeout:       defaultTimeout,
	}
}

// Adapter runs host-posture checks.
type Adapter struct {
	runner runtime.Runner
	cfg    Config
}

func NewAdapter(runner runtime.Runner, cfg Config) *Adapter {
	if runner == nil {
		runner = runtime.NewCommandRunner()
	}
	if strings.TrimSpace(cfg.SSCommand) == "" {
		cfg.SSCommand = defaultConfig().SSCommand
	}
	if strings.TrimSpace(cfg.UFWCommand) == "" {
		cfg.UFWCommand = defaultConfig().UFWCommand
	}
	if strings.TrimSpace(cfg.DockerCommand) == "" {
		cfg.DockerCommand = defaultConfig().DockerCommand
	}
	if strings.TrimSpace(cfg.SSHConfigPath) == "" {
		cfg.SSHConfigPath = defaultConfig().SSHConfigPath
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultTimeout
	}
	if cfg.ReadFile == nil {
		cfg.ReadFile = os.ReadFile
	}
	return &Adapter{runner: runner, cfg: cfg}
}

// Check runs all four host checks and returns a consolidated CheckResult.
func (a *Adapter) Check(ctx context.Context) (result model.CheckResult) {
	start := time.Now()
	result = model.CheckResult{
		Adapter:  adapterName,
		Status:   model.CheckStatusOK,
		Findings: []model.Finding{},
	}
	defer func() {
		result.DurationMS = time.Since(start).Milliseconds()
	}()

	var findings []model.Finding
	anyFailed := false

	// 1. Open port exposure via ss
	ssFindings, ssErr := a.checkPorts(ctx)
	if ssErr != nil {
		if errors.Is(ssErr, runtime.ErrNotFound) && hostGOOS == "darwin" {
			// macOS does not provide `ss` by default; report as informational instead of partial failure.
			ssFindings = append(ssFindings, portCheckUnavailableFinding("ss not available on macOS"))
		} else {
			anyFailed = true
			result.Error = appendError(result.Error, "ss: "+ssErr.Error())
		}
	}
	findings = append(findings, ssFindings...)

	// 2. Firewall status via ufw
	ufwFindings, ufwErr := a.checkFirewall(ctx)
	if ufwErr != nil {
		// ufw not found is non-fatal — treated as info finding
		if !errors.Is(ufwErr, runtime.ErrNotFound) {
			anyFailed = true
			result.Error = appendError(result.Error, "ufw: "+ufwErr.Error())
		}
	}
	findings = append(findings, ufwFindings...)

	// 3. Docker root-user containers
	dockerFindings, dockerErr := a.checkDocker(ctx)
	if dockerErr != nil {
		if !errors.Is(dockerErr, runtime.ErrNotFound) {
			anyFailed = true
			result.Error = appendError(result.Error, "docker: "+dockerErr.Error())
		}
	}
	findings = append(findings, dockerFindings...)

	// 4. SSH root login
	sshFindings, sshErr := a.checkSSH(ctx)
	if sshErr != nil {
		// SSH config unreadable is non-fatal
		if !errors.Is(sshErr, errSSHConfigUnreadable) {
			anyFailed = true
			result.Error = appendError(result.Error, "ssh: "+sshErr.Error())
		}
	}
	findings = append(findings, sshFindings...)

	result.Findings = findings
	if anyFailed {
		result.Status = model.CheckStatusPartial
	}
	return
}

// ── ss: open port exposure ────────────────────────────────────────────────────

func (a *Adapter) checkPorts(ctx context.Context) ([]model.Finding, error) {
	res, err := a.runner.Run(ctx, runtime.Request{
		Name:    a.cfg.SSCommand,
		Args:    []string{"-tuln"},
		Timeout: a.cfg.Timeout,
	})
	if err != nil {
		return nil, err
	}
	return parseSSOutput(res.Stdout), nil
}

// parseSSOutput detects listeners bound to 0.0.0.0 or :: (public).
func parseSSOutput(output string) []model.Finding {
	var findings []model.Finding
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		// Header line
		if len(fields) < 5 || fields[0] == "Netid" {
			continue
		}
		// State must be LISTEN
		if !strings.EqualFold(fields[1], "LISTEN") {
			continue
		}
		localAddr := fields[4]
		if !isPublicListener(localAddr) {
			continue
		}
		port := portFromAddr(localAddr)
		id := fmt.Sprintf("public-listener-%s", port)
		findings = append(findings, model.Finding{
			ID:             id,
			Source:         model.SourceHost,
			Category:       model.CategoryHost,
			Severity:       policy.MapHostCheckSeverity(policy.HostCheckPublicListener),
			Title:          fmt.Sprintf("Public listener on port %s", port),
			Description:    fmt.Sprintf("A service is listening on %s which is accessible from all interfaces.", localAddr),
			Evidence:       "addr=" + localAddr,
			Recommendation: fmt.Sprintf("Restrict port %s to localhost or a specific interface unless public access is required.", port),
			Metadata: map[string]string{
				"check":      policy.HostCheckPublicListener,
				"local_addr": localAddr,
				"port":       port,
			},
		})
	}
	return findings
}

func isPublicListener(addr string) bool {
	// addr format: 0.0.0.0:PORT or [::]:PORT or *:PORT
	lower := strings.ToLower(addr)
	return strings.HasPrefix(lower, "0.0.0.0:") ||
		strings.HasPrefix(lower, "[::]:") ||
		strings.HasPrefix(lower, "*:")
}

func portFromAddr(addr string) string {
	if idx := strings.LastIndex(addr, ":"); idx >= 0 {
		return addr[idx+1:]
	}
	return addr
}

func portCheckUnavailableFinding(reason string) model.Finding {
	return model.Finding{
		ID:             "port-check-unavailable",
		Source:         model.SourceHost,
		Category:       model.CategoryHost,
		Severity:       model.SeverityInfo,
		Title:          "Port exposure check unavailable",
		Description:    "Port exposure check could not run on this host.",
		Evidence:       reason,
		Recommendation: "Install a compatible socket inspection tool or run Guardrail on Linux for full host checks.",
		Metadata:       map[string]string{"check": policy.HostCheckPublicListener},
	}
}

// ── ufw: firewall status ──────────────────────────────────────────────────────

func (a *Adapter) checkFirewall(ctx context.Context) ([]model.Finding, error) {
	res, err := a.runner.Run(ctx, runtime.Request{
		Name:    a.cfg.UFWCommand,
		Args:    []string{"status"},
		Timeout: a.cfg.Timeout,
	})
	if err != nil {
		if errors.Is(err, runtime.ErrNotFound) {
			// ufw not installed — emit info finding, not an error
			return []model.Finding{firewallUnavailableFinding()}, runtime.ErrNotFound
		}
		return nil, err
	}
	return parseUFWOutput(res.Stdout), nil
}

func parseUFWOutput(output string) []model.Finding {
	lower := strings.ToLower(output)
	if strings.Contains(lower, "status: active") {
		return nil
	}
	// inactive or unknown
	return []model.Finding{firewallInactiveFinding()}
}

func firewallInactiveFinding() model.Finding {
	return model.Finding{
		ID:             "firewall-inactive",
		Source:         model.SourceHost,
		Category:       model.CategoryHost,
		Severity:       policy.MapHostCheckSeverity(policy.HostCheckFirewallDisabled),
		Title:          "Firewall is inactive",
		Description:    "ufw reports the firewall is not active, leaving the host without host-based packet filtering.",
		Evidence:       "ufw status: inactive",
		Recommendation: "Enable ufw with `ufw enable` and configure appropriate rules.",
		Metadata:       map[string]string{"check": policy.HostCheckFirewallDisabled},
	}
}

func firewallUnavailableFinding() model.Finding {
	return model.Finding{
		ID:             "firewall-unavailable",
		Source:         model.SourceHost,
		Category:       model.CategoryHost,
		Severity:       policy.MapHostCheckSeverity(policy.HostCheckFirewallUnavailable),
		Title:          "Firewall tool not available",
		Description:    "ufw is not installed; firewall status cannot be determined.",
		Evidence:       "ufw: not found",
		Recommendation: "Install ufw or verify an alternative firewall is configured.",
		Metadata:       map[string]string{"check": policy.HostCheckFirewallUnavailable},
	}
}

// ── docker: root-user containers ──────────────────────────────────────────────

func (a *Adapter) checkDocker(ctx context.Context) ([]model.Finding, error) {
	res, err := a.runner.Run(ctx, runtime.Request{
		Name:    a.cfg.DockerCommand,
		Args:    []string{"ps", "--no-trunc"},
		Timeout: a.cfg.Timeout,
	})
	if err != nil {
		if errors.Is(err, runtime.ErrNotFound) {
			return nil, runtime.ErrNotFound
		}
		return nil, err
	}
	return parseDockerPS(res.Stdout), nil
}

// parseDockerPS parses the default `docker ps` tabular output.
// Any running container is flagged as a potential root-user advisory.
func parseDockerPS(output string) []model.Finding {
	var findings []model.Finding
	lines := strings.Split(output, "\n")
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// Skip header line
		if i == 0 && strings.HasPrefix(strings.ToUpper(line), "CONTAINER") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		containerID := fields[0]
		// Last field is the container name in default docker ps output
		name := fields[len(fields)-1]
		// Second field is the image
		image := ""
		if len(fields) >= 2 {
			image = fields[1]
		}
		findings = append(findings, model.Finding{
			ID:             fmt.Sprintf("docker-root-%s", containerID),
			Source:         model.SourceHost,
			Category:       model.CategoryHost,
			Severity:       policy.MapHostCheckSeverity(policy.HostCheckDockerRoot),
			Title:          fmt.Sprintf("Container %q may be running as root", name),
			Description:    "Running containers as root increases the blast radius of a container escape.",
			Evidence:       fmt.Sprintf("container=%s image=%s", containerID, image),
			Recommendation: "Add a non-root USER directive to the Dockerfile or use --user flag.",
			Metadata: map[string]string{
				"check":        policy.HostCheckDockerRoot,
				"container_id": containerID,
				"name":         name,
				"image":        image,
			},
		})
	}
	return findings
}

// ── SSH: root login ───────────────────────────────────────────────────────────

var errSSHConfigUnreadable = errors.New("ssh config unreadable")

func (a *Adapter) checkSSH(_ context.Context) ([]model.Finding, error) {
	data, err := a.cfg.ReadFile(a.cfg.SSHConfigPath)
	if err != nil {
		return nil, errSSHConfigUnreadable
	}
	return parseSSHConfig(string(data)), nil
}

func parseSSHConfig(content string) []model.Finding {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if strings.EqualFold(fields[0], "PermitRootLogin") {
			val := strings.ToLower(fields[1])
			if val == "yes" || val == "without-password" || val == "prohibit-password" {
				return []model.Finding{sshRootLoginFinding(fields[1])}
			}
		}
	}
	return nil
}

func sshRootLoginFinding(value string) model.Finding {
	return model.Finding{
		ID:             "ssh-root-login",
		Source:         model.SourceHost,
		Category:       model.CategoryHost,
		Severity:       policy.MapHostCheckSeverity(policy.HostCheckSSHRootLogin),
		Title:          "SSH root login is permitted",
		Description:    fmt.Sprintf("sshd_config has PermitRootLogin set to %q which allows direct root access.", value),
		Evidence:       "PermitRootLogin " + value,
		Recommendation: "Set PermitRootLogin to 'no' in /etc/ssh/sshd_config and reload sshd.",
		Metadata: map[string]string{
			"check": policy.HostCheckSSHRootLogin,
			"value": value,
		},
	}
}

// ── helpers ───────────────────────────────────────────────────────────────────

func appendError(existing, next string) string {
	if existing == "" {
		return next
	}
	return existing + "; " + next
}
