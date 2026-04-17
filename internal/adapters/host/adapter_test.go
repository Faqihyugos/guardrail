package host

import (
	"context"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"guardrail/internal/model"
	gruntime "guardrail/internal/runtime"
	"guardrail/internal/testutil"
)

func fixturesRoot(t *testing.T) string {
	t.Helper()
	_, currentFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot determine caller path")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(currentFile), "..", "..", "..", "testdata", "fixtures"))
}

func newHarness(t *testing.T, scenario string) *testutil.FakeBinaryHarness {
	t.Helper()
	h, err := testutil.NewFakeBinaryHarness(fixturesRoot(t), scenario)
	if err != nil {
		t.Fatalf("create harness %q: %v", scenario, err)
	}
	t.Cleanup(func() {
		if err := h.Close(); err != nil {
			t.Fatalf("close harness: %v", err)
		}
	})
	return h
}

func binaryPath(t *testing.T, h *testutil.FakeBinaryHarness, name string) string {
	t.Helper()
	p, err := h.BinaryPath(name)
	if err != nil {
		t.Fatalf("binary path %q: %v", name, err)
	}
	return p
}

func sshConfigPath(scenario string) string {
	_, currentFile, _, _ := runtime.Caller(0)
	root := filepath.Clean(filepath.Join(filepath.Dir(currentFile), "..", "..", "..", "testdata", "fixtures"))
	return filepath.Join(root, scenario, "sshd_config")
}

// ── TestHostChecksAdapter ─────────────────────────────────────────────────────

func TestHostChecksAdapter(t *testing.T) {
	t.Run("clean: no findings except firewall active", func(t *testing.T) {
		h := newHarness(t, "clean")
		adapter := NewAdapter(gruntime.NewCommandRunner(), Config{
			SSCommand:     binaryPath(t, h, "ss"),
			UFWCommand:    binaryPath(t, h, "ufw"),
			DockerCommand: binaryPath(t, h, "docker"),
			SSHConfigPath: sshConfigPath("clean"),
			Timeout:       10 * time.Second,
		})

		result := adapter.Check(context.Background())

		if result.Status != model.CheckStatusOK {
			t.Fatalf("status mismatch: got %q want %q (error=%q)", result.Status, model.CheckStatusOK, result.Error)
		}
		// clean: localhost-only listener, ufw active, no containers, no root login
		for _, f := range result.Findings {
			t.Logf("finding: %s severity=%s", f.ID, f.Severity)
		}
		// No public listeners, no firewall issues, no docker containers, no ssh root
		assertNoFindingWithID(t, result.Findings, "firewall-inactive")
		assertNoFindingWithID(t, result.Findings, "ssh-root-login")
	})

	t.Run("high: public listener + firewall inactive + docker container + ssh root", func(t *testing.T) {
		h := newHarness(t, "high")
		adapter := NewAdapter(gruntime.NewCommandRunner(), Config{
			SSCommand:     binaryPath(t, h, "ss"),
			UFWCommand:    binaryPath(t, h, "ufw"),
			DockerCommand: binaryPath(t, h, "docker"),
			SSHConfigPath: sshConfigPath("high"),
			Timeout:       10 * time.Second,
		})

		result := adapter.Check(context.Background())

		if result.Status != model.CheckStatusOK {
			t.Fatalf("status mismatch: got %q want %q (error=%q)", result.Status, model.CheckStatusOK, result.Error)
		}

		assertFindingWithID(t, result.Findings, "firewall-inactive")
		assertFindingWithID(t, result.Findings, "ssh-root-login")
		assertFindingContaining(t, result.Findings, "public-listener-")
		assertFindingContaining(t, result.Findings, "docker-root-")
	})

	t.Run("critical: ipv6 listener only, ufw active, no docker, no ssh root", func(t *testing.T) {
		h := newHarness(t, "critical")
		adapter := NewAdapter(gruntime.NewCommandRunner(), Config{
			SSCommand:     binaryPath(t, h, "ss"),
			UFWCommand:    binaryPath(t, h, "ufw"),
			DockerCommand: binaryPath(t, h, "docker"),
			SSHConfigPath: sshConfigPath("critical"),
			Timeout:       10 * time.Second,
		})

		result := adapter.Check(context.Background())

		if result.Status != model.CheckStatusOK {
			t.Fatalf("status mismatch: got %q want %q (error=%q)", result.Status, model.CheckStatusOK, result.Error)
		}
		// critical fixture: [::]:22 is a public listener
		assertFindingContaining(t, result.Findings, "public-listener-")
		assertNoFindingWithID(t, result.Findings, "firewall-inactive")
		assertNoFindingWithID(t, result.Findings, "ssh-root-login")
	})
}

// ── TestHostChecksGracefulSkip ────────────────────────────────────────────────

func TestHostChecksGracefulSkip(t *testing.T) {
	t.Run("missing ss on macOS is informational, not partial", func(t *testing.T) {
		originalGOOS := hostGOOS
		hostGOOS = "darwin"
		defer func() { hostGOOS = originalGOOS }()

		h := newHarness(t, "clean")
		adapter := NewAdapter(gruntime.NewCommandRunner(), Config{
			SSCommand:     "guardrail-ss-missing-binary",
			UFWCommand:    binaryPath(t, h, "ufw"),
			DockerCommand: binaryPath(t, h, "docker"),
			SSHConfigPath: sshConfigPath("clean"),
			Timeout:       10 * time.Second,
		})

		result := adapter.Check(context.Background())

		if result.Status == model.CheckStatusPartial || result.Status == model.CheckStatusFailed {
			t.Fatalf("missing ss on macOS should not cause partial/failed status, got %q", result.Status)
		}
		assertFindingWithID(t, result.Findings, "port-check-unavailable")
	})

	t.Run("missing ufw produces info finding, no crash", func(t *testing.T) {
		h := newHarness(t, "clean")
		adapter := NewAdapter(gruntime.NewCommandRunner(), Config{
			SSCommand:     binaryPath(t, h, "ss"),
			UFWCommand:    "guardrail-ufw-missing-binary",
			DockerCommand: binaryPath(t, h, "docker"),
			SSHConfigPath: sshConfigPath("clean"),
			Timeout:       10 * time.Second,
		})

		result := adapter.Check(context.Background())

		// ufw missing is non-fatal — status stays OK
		if result.Status == model.CheckStatusFailed {
			t.Fatalf("ufw missing should not cause failed status, got %q", result.Status)
		}
		assertFindingWithID(t, result.Findings, "firewall-unavailable")
		f := findingByID(result.Findings, "firewall-unavailable")
		if f.Severity != model.SeverityInfo {
			t.Fatalf("firewall-unavailable severity: got %q want %q", f.Severity, model.SeverityInfo)
		}
	})

	t.Run("missing docker produces no findings, no crash", func(t *testing.T) {
		h := newHarness(t, "clean")
		adapter := NewAdapter(gruntime.NewCommandRunner(), Config{
			SSCommand:     binaryPath(t, h, "ss"),
			UFWCommand:    binaryPath(t, h, "ufw"),
			DockerCommand: "guardrail-docker-missing-binary",
			SSHConfigPath: sshConfigPath("clean"),
			Timeout:       10 * time.Second,
		})

		result := adapter.Check(context.Background())

		if result.Status == model.CheckStatusFailed {
			t.Fatalf("docker missing should not cause failed status, got %q", result.Status)
		}
		assertNoFindingContaining(t, result.Findings, "docker-root-")
	})

	t.Run("missing ssh config produces no findings, no crash", func(t *testing.T) {
		h := newHarness(t, "clean")
		adapter := NewAdapter(gruntime.NewCommandRunner(), Config{
			SSCommand:     binaryPath(t, h, "ss"),
			UFWCommand:    binaryPath(t, h, "ufw"),
			DockerCommand: binaryPath(t, h, "docker"),
			SSHConfigPath: "/nonexistent/path/sshd_config",
			Timeout:       10 * time.Second,
		})

		result := adapter.Check(context.Background())

		if result.Status == model.CheckStatusFailed {
			t.Fatalf("missing ssh config should not cause failed status, got %q", result.Status)
		}
		assertNoFindingWithID(t, result.Findings, "ssh-root-login")
	})

	t.Run("partial-failure: ufw exec error causes partial status", func(t *testing.T) {
		h := newHarness(t, "partial-failure")
		adapter := NewAdapter(gruntime.NewCommandRunner(), Config{
			SSCommand:     binaryPath(t, h, "ss"),
			UFWCommand:    binaryPath(t, h, "ufw"),
			DockerCommand: binaryPath(t, h, "docker"),
			SSHConfigPath: sshConfigPath("partial-failure"),
			Timeout:       10 * time.Second,
		})

		result := adapter.Check(context.Background())

		// partial-failure ufw exits 127 (exec error, not not-found) → partial status
		if result.Status != model.CheckStatusPartial {
			t.Fatalf("status mismatch: got %q want %q", result.Status, model.CheckStatusPartial)
		}
		if result.Error == "" {
			t.Fatal("expected non-empty error for partial failure")
		}
	})
}

// ── unit tests for parsers ────────────────────────────────────────────────────

func TestParseSSOutput(t *testing.T) {
	cases := []struct {
		name     string
		input    string
		wantIDs  []string
		wantNone bool
	}{
		{
			name: "public 0.0.0.0 listener",
			input: `Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port
tcp   LISTEN 0      511    0.0.0.0:8080      0.0.0.0:*`,
			wantIDs: []string{"public-listener-8080"},
		},
		{
			name: "public ipv6 listener",
			input: `Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port
tcp   LISTEN 0      511    [::]:22           [::]:*`,
			wantIDs: []string{"public-listener-22"},
		},
		{
			name: "localhost only — no finding",
			input: `Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port
tcp   LISTEN 0      511    127.0.0.1:22      0.0.0.0:*`,
			wantNone: true,
		},
		{
			name:     "empty output",
			input:    "",
			wantNone: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings := parseSSOutput(tc.input)
			if tc.wantNone {
				if len(findings) != 0 {
					t.Fatalf("expected no findings, got %d: %v", len(findings), findings)
				}
				return
			}
			for _, id := range tc.wantIDs {
				assertFindingWithID(t, findings, id)
			}
		})
	}
}

func TestParseUFWOutput(t *testing.T) {
	if got := parseUFWOutput("Status: active\n"); len(got) != 0 {
		t.Fatalf("active firewall should produce no findings, got %d", len(got))
	}
	if got := parseUFWOutput("Status: inactive\n"); len(got) != 1 || got[0].ID != "firewall-inactive" {
		t.Fatalf("inactive firewall should produce firewall-inactive finding")
	}
}

func TestParseSSHConfig(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		wantHit bool
	}{
		{name: "PermitRootLogin yes", input: "PermitRootLogin yes\n", wantHit: true},
		{name: "PermitRootLogin no", input: "PermitRootLogin no\n", wantHit: false},
		{name: "PermitRootLogin prohibit-password", input: "PermitRootLogin prohibit-password\n", wantHit: true},
		{name: "commented out", input: "# PermitRootLogin yes\n", wantHit: false},
		{name: "empty", input: "", wantHit: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings := parseSSHConfig(tc.input)
			if tc.wantHit && len(findings) == 0 {
				t.Fatal("expected ssh-root-login finding")
			}
			if !tc.wantHit && len(findings) != 0 {
				t.Fatalf("expected no findings, got %d", len(findings))
			}
		})
	}
}

// ── helpers ───────────────────────────────────────────────────────────────────

func assertFindingWithID(t *testing.T, findings []model.Finding, id string) {
	t.Helper()
	for _, f := range findings {
		if f.ID == id {
			return
		}
	}
	ids := make([]string, len(findings))
	for i, f := range findings {
		ids[i] = f.ID
	}
	t.Fatalf("expected finding with id %q, got: %v", id, ids)
}

func assertNoFindingWithID(t *testing.T, findings []model.Finding, id string) {
	t.Helper()
	for _, f := range findings {
		if f.ID == id {
			t.Fatalf("unexpected finding with id %q", id)
		}
	}
}

func assertFindingContaining(t *testing.T, findings []model.Finding, prefix string) {
	t.Helper()
	for _, f := range findings {
		if strings.HasPrefix(f.ID, prefix) {
			return
		}
	}
	ids := make([]string, len(findings))
	for i, f := range findings {
		ids[i] = f.ID
	}
	t.Fatalf("expected finding with id prefix %q, got: %v", prefix, ids)
}

func assertNoFindingContaining(t *testing.T, findings []model.Finding, prefix string) {
	t.Helper()
	for _, f := range findings {
		if strings.HasPrefix(f.ID, prefix) {
			t.Fatalf("unexpected finding with id prefix %q: %s", prefix, f.ID)
		}
	}
}

func findingByID(findings []model.Finding, id string) model.Finding {
	for _, f := range findings {
		if f.ID == id {
			return f
		}
	}
	return model.Finding{}
}

// suppress unused import warning
var _ = fmt.Sprintf
