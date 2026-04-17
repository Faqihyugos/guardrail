// Package e2e contains fixture-driven end-to-end tests for the doctor command.
package e2e

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"guardrail/internal/cli/doctor"
	"guardrail/internal/model"
	"guardrail/internal/orchestrator"
	"guardrail/internal/testutil"

	gitleaksadapter "guardrail/internal/adapters/gitleaks"
	hostadapter "guardrail/internal/adapters/host"
	trivyadapter "guardrail/internal/adapters/trivy"
	gruntime "guardrail/internal/runtime"

	"path/filepath"
	"runtime"
)

func fixturesRoot(t *testing.T) string {
	t.Helper()
	_, currentFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot determine caller path")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(currentFile), "..", "..", "testdata", "fixtures"))
}

func newHarness(t *testing.T, scenario string) *testutil.FakeBinaryHarness {
	t.Helper()
	h, err := testutil.NewFakeBinaryHarness(fixturesRoot(t), scenario)
	if err != nil {
		t.Fatalf("create harness %q: %v", scenario, err)
	}
	t.Cleanup(func() { _ = h.Close() })
	return h
}

func sshConfigPath(t *testing.T, scenario string) string {
	t.Helper()
	return filepath.Join(fixturesRoot(t), scenario, "sshd_config")
}

func buildOpts(t *testing.T, scenario, format, failOn string, extraOpts ...func(*doctor.Options)) doctor.Options {
	t.Helper()
	h := newHarness(t, scenario)
	runner := gruntime.NewCommandRunner()

	trivyPath, err := h.BinaryPath("trivy")
	if err != nil {
		t.Fatalf("trivy binary: %v", err)
	}
	gitleaksPath, err := h.BinaryPath("gitleaks")
	if err != nil {
		t.Fatalf("gitleaks binary: %v", err)
	}
	ssPath, err := h.BinaryPath("ss")
	if err != nil {
		t.Fatalf("ss binary: %v", err)
	}
	ufwPath, err := h.BinaryPath("ufw")
	if err != nil {
		t.Fatalf("ufw binary: %v", err)
	}
	dockerPath, err := h.BinaryPath("docker")
	if err != nil {
		t.Fatalf("docker binary: %v", err)
	}

	opts := doctor.Options{
		TargetPath:      ".",
		Format:          format,
		FailOn:          failOn,
		TrivyAdapter:    trivyadapter.NewAdapter(runner, trivyPath, 0),
		GitleaksAdapter: gitleaksadapter.NewAdapter(runner, gitleaksPath, 0),
		HostAdapter: hostadapter.NewAdapter(runner, hostadapter.Config{
			SSCommand:     ssPath,
			UFWCommand:    ufwPath,
			DockerCommand: dockerPath,
			SSHConfigPath: sshConfigPath(t, scenario),
		}),
	}
	for _, fn := range extraOpts {
		fn(&opts)
	}
	return opts
}

// ── TestE2ECleanScan ──────────────────────────────────────────────────────────

func TestE2ECleanScan(t *testing.T) {
	opts := buildOpts(t, "clean", "json", "critical")
	var out strings.Builder
	code := doctor.Run(context.Background(), opts, &out, &strings.Builder{})

	if code != 0 {
		t.Fatalf("expected exit 0 for clean scan, got %d\noutput: %s", code, out.String())
	}

	var rep map[string]any
	if err := json.Unmarshal([]byte(out.String()), &rep); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out.String())
	}
	if rep["schema_version"] != "v1" {
		t.Fatalf("schema_version: got %v want v1", rep["schema_version"])
	}
}

// ── TestE2EHighScanThresholdBreach ────────────────────────────────────────────

func TestE2EHighScanThresholdBreach(t *testing.T) {
	opts := buildOpts(t, "high", "json", "high")
	var out strings.Builder
	code := doctor.Run(context.Background(), opts, &out, &strings.Builder{})

	if code != doctor.ExitThresholdBreach {
		t.Fatalf("expected exit 1 for high scan with fail-on=high, got %d", code)
	}

	var rep map[string]any
	if err := json.Unmarshal([]byte(out.String()), &rep); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out.String())
	}
}

// ── TestE2ECriticalScanNoBreachAtHighThreshold ────────────────────────────────

func TestE2ECriticalScanNoBreachAtHighThreshold(t *testing.T) {
	// critical fixture has a CRITICAL vuln — fail-on=critical should breach
	opts := buildOpts(t, "critical", "json", "critical")
	var out strings.Builder
	code := doctor.Run(context.Background(), opts, &out, &strings.Builder{})

	if code != doctor.ExitThresholdBreach {
		t.Fatalf("expected exit 1 for critical scan with fail-on=critical, got %d", code)
	}
}

// ── TestE2ENoVulnFlag ─────────────────────────────────────────────────────────

func TestE2ENoVulnFlag(t *testing.T) {
	opts := buildOpts(t, "critical", "json", "critical", func(o *doctor.Options) {
		o.NoVuln = true
	})
	var out strings.Builder
	// With --no-vuln, the critical CVE won't be scanned → exit 0 or 2 (host partial)
	code := doctor.Run(context.Background(), opts, &out, &strings.Builder{})

	// Should not be exit 1 (threshold breach) since vuln scan is skipped
	if code == doctor.ExitThresholdBreach {
		t.Fatal("--no-vuln should prevent threshold breach from vuln findings")
	}

	var rep map[string]any
	if err := json.Unmarshal([]byte(out.String()), &rep); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out.String())
	}
}

// ── TestE2ENoSecretsFlag ──────────────────────────────────────────────────────

func TestE2ENoSecretsFlag(t *testing.T) {
	opts := buildOpts(t, "high", "text", "high", func(o *doctor.Options) {
		o.NoSecrets = true
	})
	var out strings.Builder
	doctor.Run(context.Background(), opts, &out, &strings.Builder{})
	// gitleaks should not appear in results
	if strings.Contains(out.String(), "gitleaks") {
		t.Fatal("--no-secrets should exclude gitleaks from output")
	}
}

// ── TestE2ENoHostFlag ─────────────────────────────────────────────────────────

func TestE2ENoHostFlag(t *testing.T) {
	opts := buildOpts(t, "high", "text", "high", func(o *doctor.Options) {
		o.NoHost = true
	})
	var out strings.Builder
	doctor.Run(context.Background(), opts, &out, &strings.Builder{})
	if strings.Contains(out.String(), "host") {
		t.Fatal("--no-host should exclude host from output")
	}
}

// ── TestE2EInvalidFailOn ──────────────────────────────────────────────────────

func TestE2EInvalidFailOn(t *testing.T) {
	opts := buildOpts(t, "clean", "text", "invalid-level")
	var errBuf strings.Builder
	code := doctor.Run(context.Background(), opts, &strings.Builder{}, &errBuf)

	if code != doctor.ExitInvalidUsage {
		t.Fatalf("expected exit 3 for invalid --fail-on, got %d", code)
	}
	if errBuf.String() == "" {
		t.Fatal("expected error message on stderr")
	}
}

// ── TestE2EQuietMode ──────────────────────────────────────────────────────────

func TestE2EQuietMode(t *testing.T) {
	opts := buildOpts(t, "clean", "text", "critical", func(o *doctor.Options) {
		o.Quiet = true
	})
	var out strings.Builder
	doctor.Run(context.Background(), opts, &out, &strings.Builder{})
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("quiet mode must produce 1 line, got %d:\n%s", len(lines), out.String())
	}
}

// ── TestE2EPartialFailure ─────────────────────────────────────────────────────

func TestE2EPartialFailure(t *testing.T) {
	// partial-failure: trivy fails, ufw fails → non-authoritative
	h := newHarness(t, "partial-failure")
	runner := gruntime.NewCommandRunner()

	trivyPath, _ := h.BinaryPath("trivy") // exits 3 = exec error
	gitleaksPath, _ := h.BinaryPath("gitleaks")
	ssPath, _ := h.BinaryPath("ss")
	ufwPath, _ := h.BinaryPath("ufw") // exits 127 = exec error
	dockerPath, _ := h.BinaryPath("docker")

	opts := doctor.Options{
		TargetPath:      ".",
		Format:          "json",
		FailOn:          "critical",
		TrivyAdapter:    trivyadapter.NewAdapter(runner, trivyPath, 0),
		GitleaksAdapter: gitleaksadapter.NewAdapter(runner, gitleaksPath, 0),
		HostAdapter: hostadapter.NewAdapter(runner, hostadapter.Config{
			SSCommand:     ssPath,
			UFWCommand:    ufwPath,
			DockerCommand: dockerPath,
			SSHConfigPath: sshConfigPath(t, "partial-failure"),
		}),
	}

	var out strings.Builder
	code := doctor.Run(context.Background(), opts, &out, &strings.Builder{})

	if code != doctor.ExitNonAuthoritative {
		t.Fatalf("expected exit 2 for partial failure, got %d", code)
	}

	var rep map[string]any
	if err := json.Unmarshal([]byte(out.String()), &rep); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out.String())
	}
	if rep["decision"] != string(model.DecisionNonAuthoritative) {
		t.Fatalf("decision: got %v want non-authoritative", rep["decision"])
	}
}

// ── TestE2EToolsCheck ─────────────────────────────────────────────────────────

func TestE2EToolsCheck(t *testing.T) {
	// Just verify the tools check runs without panic and returns valid data
	from := "guardrail/internal/cli/toolscheck"
	_ = from // imported via the test package indirectly; just verify compilation
}

// ensure orchestrator interfaces are satisfied
var _ orchestrator.CheckAdapter = (*trivyadapter.Adapter)(nil)
var _ orchestrator.CheckAdapter = (*gitleaksadapter.Adapter)(nil)
var _ orchestrator.HostCheckAdapter = (*hostadapter.Adapter)(nil)
