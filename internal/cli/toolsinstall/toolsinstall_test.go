package toolsinstall

import (
	"context"
	"errors"
	"strings"
	"testing"

	"guardrail/internal/runtime"
)

type fakeRunner struct {
	lastReq runtime.Request
	err     error
}

func (f *fakeRunner) Run(_ context.Context, req runtime.Request) (runtime.Result, error) {
	f.lastReq = req
	if f.err != nil {
		return runtime.Result{}, f.err
	}
	return runtime.Result{}, nil
}

func lookPathFromSet(installed map[string]bool) func(file string) (string, error) {
	return func(file string) (string, error) {
		if installed[file] {
			return "/usr/local/bin/" + file, nil
		}
		return "", errors.New("not found")
	}
}

func TestRunUnsupportedOS(t *testing.T) {
	var out strings.Builder
	var errOut strings.Builder
	err := Run(context.Background(), Options{OS: "linux"}, &out, &errOut)
	if err == nil {
		t.Fatal("expected unsupported OS error")
	}
	if !strings.Contains(errOut.String(), "supported on macOS only") {
		t.Fatalf("stderr must mention unsupported OS, got: %q", errOut.String())
	}
	if !strings.Contains(out.String(), "detected host OS: linux") {
		t.Fatalf("stdout must include detected host OS, got: %q", out.String())
	}
}

func TestRunBrewMissing(t *testing.T) {
	var out strings.Builder
	var errOut strings.Builder
	err := Run(context.Background(), Options{
		OS:       "darwin",
		LookPath: lookPathFromSet(map[string]bool{}),
	}, &out, &errOut)
	if err == nil {
		t.Fatal("expected brew missing error")
	}
	if !strings.Contains(errOut.String(), "Homebrew not found") {
		t.Fatalf("stderr must mention Homebrew, got: %q", errOut.String())
	}
}

func TestRunDryRunInstallMissing(t *testing.T) {
	var out strings.Builder
	var errOut strings.Builder
	err := Run(context.Background(), Options{
		OS:     "darwin",
		DryRun: true,
		LookPath: lookPathFromSet(map[string]bool{
			"brew":     true,
			"docker":   true,
			"gitleaks": false,
			"trivy":    false,
		}),
	}, &out, &errOut)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	stdout := out.String()
	if !strings.Contains(stdout, "dry-run: brew install") {
		t.Fatalf("expected dry-run command output, got: %q", stdout)
	}
	if !strings.Contains(stdout, "missing means the binary was not found in PATH") {
		t.Fatalf("expected missing-tools explanation, got: %q", stdout)
	}
	if strings.TrimSpace(errOut.String()) != "" {
		t.Fatalf("expected empty stderr, got: %q", errOut.String())
	}
}

func TestRunAllInstalled(t *testing.T) {
	var out strings.Builder
	var errOut strings.Builder
	err := Run(context.Background(), Options{
		OS: "darwin",
		LookPath: lookPathFromSet(map[string]bool{
			"brew":     true,
			"docker":   true,
			"gitleaks": true,
			"trivy":    true,
		}),
	}, &out, &errOut)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(out.String(), "already installed") {
		t.Fatalf("expected already installed message, got: %q", out.String())
	}
	if strings.TrimSpace(errOut.String()) != "" {
		t.Fatalf("expected empty stderr, got: %q", errOut.String())
	}
}

func TestRunExecutesBrewInstall(t *testing.T) {
	var out strings.Builder
	var errOut strings.Builder
	runner := &fakeRunner{}
	err := Run(context.Background(), Options{
		OS: "darwin",
		LookPath: lookPathFromSet(map[string]bool{
			"brew":     true,
			"docker":   true,
			"gitleaks": false,
			"trivy":    false,
		}),
		Runner: runner,
	}, &out, &errOut)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if runner.lastReq.Name != "brew" {
		t.Fatalf("expected brew command, got %q", runner.lastReq.Name)
	}
	if len(runner.lastReq.Args) < 2 || runner.lastReq.Args[0] != "install" {
		t.Fatalf("unexpected brew args: %#v", runner.lastReq.Args)
	}
}

func TestRunInstallFailure(t *testing.T) {
	var out strings.Builder
	var errOut strings.Builder
	runner := &fakeRunner{err: errors.New("brew install failed")}
	err := Run(context.Background(), Options{
		OS: "darwin",
		LookPath: lookPathFromSet(map[string]bool{
			"brew":     true,
			"docker":   true,
			"gitleaks": false,
			"trivy":    false,
		}),
		Runner: runner,
	}, &out, &errOut)
	if err == nil {
		t.Fatal("expected install error")
	}
	if !strings.Contains(errOut.String(), "failed to install tools") {
		t.Fatalf("stderr should include install failure message, got: %q", errOut.String())
	}
}
