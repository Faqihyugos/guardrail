package runtime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestCommandRunner(t *testing.T) {
	runner := NewCommandRunner()

	t.Run("not found returns typed error", func(t *testing.T) {
		_, err := runner.Run(context.Background(), Request{
			Name: "guardrail-command-that-does-not-exist",
		})
		if err == nil {
			t.Fatal("expected not_found error, got nil")
		}
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("expected ErrNotFound, got %v", err)
		}

		var runErr *Error
		if !errors.As(err, &runErr) {
			t.Fatalf("expected runtime.Error type, got %T", err)
		}
		if runErr.Type != ErrorTypeNotFound {
			t.Fatalf("error type mismatch: got %q want %q", runErr.Type, ErrorTypeNotFound)
		}
	})

	t.Run("non zero exit returns exec_error and details", func(t *testing.T) {
		result, err := runner.Run(context.Background(), helperRequest("fail", "7", "fatal problem"))
		if err == nil {
			t.Fatal("expected exec_error, got nil")
		}
		if !errors.Is(err, ErrExecError) {
			t.Fatalf("expected ErrExecError, got %v", err)
		}

		var runErr *Error
		if !errors.As(err, &runErr) {
			t.Fatalf("expected runtime.Error type, got %T", err)
		}
		if runErr.ExitCode != 7 {
			t.Fatalf("exit code mismatch: got %d want %d", runErr.ExitCode, 7)
		}
		if strings.TrimSpace(runErr.Stderr) != "fatal problem" {
			t.Fatalf("stderr mismatch: got %q want %q", strings.TrimSpace(runErr.Stderr), "fatal problem")
		}
		if result.ExitCode != 7 {
			t.Fatalf("result exit code mismatch: got %d want %d", result.ExitCode, 7)
		}
	})
}

func TestCommandRunnerExecSuccess(t *testing.T) {
	runner := NewCommandRunner()

	result, err := runner.Run(context.Background(), helperRequest("success", "ok-stdout", "ok-stderr"))
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}

	if result.ExitCode != 0 {
		t.Fatalf("exit code mismatch: got %d want %d", result.ExitCode, 0)
	}
	if strings.TrimSpace(result.Stdout) != "ok-stdout" {
		t.Fatalf("stdout mismatch: got %q want %q", strings.TrimSpace(result.Stdout), "ok-stdout")
	}
	if strings.TrimSpace(result.Stderr) != "ok-stderr" {
		t.Fatalf("stderr mismatch: got %q want %q", strings.TrimSpace(result.Stderr), "ok-stderr")
	}
}

func TestCommandRunnerTimeout(t *testing.T) {
	runner := NewCommandRunner()

	start := time.Now()
	result, err := runner.Run(context.Background(), helperRequestWithTimeout(50*time.Millisecond, "sleep", "500ms"))
	if err == nil {
		t.Fatal("expected timeout error, got nil")
	}
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("expected ErrTimeout, got %v", err)
	}

	var runErr *Error
	if !errors.As(err, &runErr) {
		t.Fatalf("expected runtime.Error type, got %T", err)
	}
	if runErr.Type != ErrorTypeTimeout {
		t.Fatalf("error type mismatch: got %q want %q", runErr.Type, ErrorTypeTimeout)
	}

	elapsed := time.Since(start)
	if elapsed > 2*time.Second {
		t.Fatalf("process was not terminated promptly, elapsed=%v", elapsed)
	}
	if result.ExitCode == 0 {
		t.Fatalf("expected non-zero exit code for timeout, got %d", result.ExitCode)
	}
}

func TestCommandRunnerContextCancellation(t *testing.T) {
	runner := NewCommandRunner()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	result, err := runner.Run(ctx, helperRequest("sleep", "500ms"))
	if err == nil {
		t.Fatal("expected context cancellation error, got nil")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if errors.Is(err, ErrExecError) {
		t.Fatalf("context cancellation must not be classified as exec_error: %v", err)
	}
	_ = result
}

func helperRequest(action string, args ...string) Request {
	cmdArgs := []string{"-test.run=TestCommandRunnerHelperProcess", "--", action}
	cmdArgs = append(cmdArgs, args...)

	return Request{
		Name: os.Args[0],
		Args: cmdArgs,
	}
}

func helperRequestWithTimeout(timeout time.Duration, action string, args ...string) Request {
	req := helperRequest(action, args...)
	req.Timeout = timeout
	return req
}

func TestCommandRunnerHelperProcess(t *testing.T) {
	idx := indexOf(os.Args, "--")
	if idx == -1 {
		return
	}

	if idx+1 >= len(os.Args) {
		fmt.Fprint(os.Stderr, "missing helper args")
		os.Exit(2)
	}

	action := os.Args[idx+1]
	params := os.Args[idx+2:]

	switch action {
	case "success":
		if len(params) >= 1 {
			fmt.Fprint(os.Stdout, params[0])
		}
		if len(params) >= 2 {
			fmt.Fprint(os.Stderr, params[1])
		}
		os.Exit(0)
	case "fail":
		exitCode := 1
		if len(params) >= 1 {
			_, _ = fmt.Sscanf(params[0], "%d", &exitCode)
		}
		if len(params) >= 2 {
			fmt.Fprint(os.Stderr, params[1])
		}
		os.Exit(exitCode)
	case "sleep":
		d := 2 * time.Second
		if len(params) >= 1 {
			parsed, err := time.ParseDuration(params[0])
			if err != nil {
				fmt.Fprint(os.Stderr, err.Error())
				os.Exit(2)
			}
			d = parsed
		}
		time.Sleep(d)
		fmt.Fprint(os.Stdout, "slept")
		os.Exit(0)
	default:
		fmt.Fprintf(os.Stderr, "unknown helper action: %s", action)
		os.Exit(2)
	}
}

func indexOf(items []string, target string) int {
	for i, item := range items {
		if item == target {
			return i
		}
	}
	return -1
}
