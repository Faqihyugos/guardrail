package testutil

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	gruntime "guardrail/internal/runtime"
)

func TestFixtureHarness(t *testing.T) {
	root := fixturesRoot(t)
	runner := gruntime.NewCommandRunner()

	t.Run("clean scenario scripts are executable and deterministic", func(t *testing.T) {
		h, err := NewFakeBinaryHarness(root, "clean")
		if err != nil {
			t.Fatalf("create harness: %v", err)
		}
		defer func() {
			if err := h.Close(); err != nil {
				t.Fatalf("close harness: %v", err)
			}
		}()

		trivyPath, err := h.BinaryPath("trivy")
		if err != nil {
			t.Fatalf("binary path: %v", err)
		}

		res, err := runner.Run(context.Background(), gruntime.Request{Name: trivyPath})
		if err != nil {
			t.Fatalf("run trivy fixture: %v", err)
		}
		if res.ExitCode != 0 {
			t.Fatalf("expected exit code 0, got %d", res.ExitCode)
		}

		var payload struct {
			Results []any `json:"Results"`
		}
		if err := json.Unmarshal([]byte(res.Stdout), &payload); err != nil {
			t.Fatalf("parse trivy output: %v", err)
		}
		if len(payload.Results) != 0 {
			t.Fatalf("expected empty results, got %d", len(payload.Results))
		}
	})

	t.Run("high and critical scenarios expose expected severities", func(t *testing.T) {
		cases := []struct {
			scenario         string
			expectedSeverity string
		}{
			{scenario: "high", expectedSeverity: "HIGH"},
			{scenario: "critical", expectedSeverity: "CRITICAL"},
		}

		for _, tc := range cases {
			tc := tc
			t.Run(tc.scenario, func(t *testing.T) {
				h, err := NewFakeBinaryHarness(root, tc.scenario)
				if err != nil {
					t.Fatalf("create harness: %v", err)
				}
				defer func() {
					if err := h.Close(); err != nil {
						t.Fatalf("close harness: %v", err)
					}
				}()

				trivyPath, err := h.BinaryPath("trivy")
				if err != nil {
					t.Fatalf("binary path: %v", err)
				}

				res, err := runner.Run(context.Background(), gruntime.Request{Name: trivyPath})
				if err != nil {
					t.Fatalf("run trivy fixture: %v", err)
				}
				var payload struct {
					Results []struct {
						Vulnerabilities []struct {
							Severity string `json:"Severity"`
						} `json:"Vulnerabilities"`
					} `json:"Results"`
				}
				if err := json.Unmarshal([]byte(res.Stdout), &payload); err != nil {
					t.Fatalf("parse trivy output: %v", err)
				}
				if len(payload.Results) == 0 || len(payload.Results[0].Vulnerabilities) == 0 {
					t.Fatalf("expected vulnerabilities in scenario %q", tc.scenario)
				}
				if payload.Results[0].Vulnerabilities[0].Severity != tc.expectedSeverity {
					t.Fatalf("severity mismatch: got %q want %q", payload.Results[0].Vulnerabilities[0].Severity, tc.expectedSeverity)
				}
			})
		}
	})

	t.Run("partial-failure can simulate non-zero exit and timeout", func(t *testing.T) {
		h, err := NewFakeBinaryHarness(root, "partial-failure")
		if err != nil {
			t.Fatalf("create harness: %v", err)
		}
		defer func() {
			if err := h.Close(); err != nil {
				t.Fatalf("close harness: %v", err)
			}
		}()

		failedPath, err := h.BinaryPath("trivy")
		if err != nil {
			t.Fatalf("binary path: %v", err)
		}

		_, err = runner.Run(context.Background(), gruntime.Request{Name: failedPath})
		if err == nil {
			t.Fatal("expected exec error for partial-failure trivy fixture")
		}
		if !errors.Is(err, gruntime.ErrExecError) {
			t.Fatalf("expected ErrExecError, got %v", err)
		}

		timeoutPath, err := h.BinaryPath("trivy-timeout")
		if err != nil {
			t.Fatalf("binary path: %v", err)
		}

		_, err = runner.Run(context.Background(), gruntime.Request{
			Name:    timeoutPath,
			Timeout: 25 * time.Millisecond,
		})
		if err == nil {
			t.Fatal("expected timeout error for trivy-timeout fixture")
		}
		if !errors.Is(err, gruntime.ErrTimeout) {
			t.Fatalf("expected ErrTimeout, got %v", err)
		}
	})
}

func TestMalformedFixtureHandling(t *testing.T) {
	root := fixturesRoot(t)
	malformed := filepath.Join(root, "malformed", "trivy.json")

	defer func() {
		if recovered := recover(); recovered != nil {
			t.Fatalf("malformed fixture must not panic, got panic: %v", recovered)
		}
	}()

	type trivyFixture struct {
		Results []any `json:"Results"`
	}

	_, err := ParseJSONFixture[trivyFixture](malformed)
	if err == nil {
		t.Fatal("expected parser error for malformed fixture, got nil")
	}
	if !strings.Contains(err.Error(), "parse fixture") {
		t.Fatalf("expected parse fixture error, got %v", err)
	}
	if !strings.Contains(err.Error(), "malformed") {
		t.Fatalf("expected malformed fixture path in error, got %v", err)
	}
}

func fixturesRoot(t *testing.T) string {
	t.Helper()
	_, currentFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot determine caller path")
	}

	return filepath.Clean(filepath.Join(filepath.Dir(currentFile), "..", "..", "testdata", "fixtures"))
}
