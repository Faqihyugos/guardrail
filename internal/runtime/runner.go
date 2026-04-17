package runtime

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

var (
	ErrTimeout   = errors.New("timeout")
	ErrNotFound  = errors.New("not_found")
	ErrExecError = errors.New("exec_error")
)

type ErrorType string

const (
	ErrorTypeTimeout  ErrorType = "timeout"
	ErrorTypeNotFound ErrorType = "not_found"
	ErrorTypeExec     ErrorType = "exec_error"
)

type Error struct {
	Type     ErrorType
	Command  string
	ExitCode int
	Stderr   string
	Err      error
}

func (e *Error) Error() string {
	switch e.Type {
	case ErrorTypeTimeout:
		return fmt.Sprintf("timeout: %q", e.Command)
	case ErrorTypeNotFound:
		return fmt.Sprintf("not_found: %q", e.Command)
	case ErrorTypeExec:
		return fmt.Sprintf("exec_error: %q exited with code %d: %s", e.Command, e.ExitCode, strings.TrimSpace(e.Stderr))
	default:
		if e.Err != nil {
			return e.Err.Error()
		}
		return "runtime error"
	}
}

func (e *Error) Unwrap() error {
	return e.Err
}

func (e *Error) Is(target error) bool {
	switch target {
	case ErrTimeout:
		return e.Type == ErrorTypeTimeout
	case ErrNotFound:
		return e.Type == ErrorTypeNotFound
	case ErrExecError:
		return e.Type == ErrorTypeExec
	default:
		return false
	}
}

type Request struct {
	Name    string
	Args    []string
	Timeout time.Duration
}

type Result struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

type Runner interface {
	Run(ctx context.Context, req Request) (Result, error)
}

type CommandRunner struct{}

func NewCommandRunner() *CommandRunner {
	return &CommandRunner{}
}

func (r *CommandRunner) Run(ctx context.Context, req Request) (Result, error) {
	if strings.TrimSpace(req.Name) == "" {
		return Result{}, fmt.Errorf("command name must not be empty")
	}

	runCtx := ctx
	var cancel context.CancelFunc
	if req.Timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, req.Timeout)
		defer cancel()
	}

	cmd := exec.CommandContext(runCtx, req.Name, req.Args...)
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()

	result := Result{
		Stdout: stdout.String(),
		Stderr: stderr.String(),
	}

	if err == nil {
		result.ExitCode = 0
		return result, nil
	}

	if errors.Is(err, exec.ErrNotFound) {
		return result, &Error{
			Type:    ErrorTypeNotFound,
			Command: req.Name,
			Err:     err,
		}
	}

	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		result.ExitCode = exitErr.ExitCode()

		if errors.Is(runCtx.Err(), context.Canceled) && errors.Is(ctx.Err(), context.Canceled) {
			return result, context.Canceled
		}

		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return result, &Error{
				Type:     ErrorTypeTimeout,
				Command:  req.Name,
				ExitCode: result.ExitCode,
				Stderr:   result.Stderr,
				Err:      runCtx.Err(),
			}
		}

		if errors.Is(runCtx.Err(), context.Canceled) && !errors.Is(ctx.Err(), context.Canceled) {
			return result, &Error{
				Type:     ErrorTypeTimeout,
				Command:  req.Name,
				ExitCode: result.ExitCode,
				Stderr:   result.Stderr,
				Err:      context.DeadlineExceeded,
			}
		}

		return result, &Error{
			Type:     ErrorTypeExec,
			Command:  req.Name,
			ExitCode: result.ExitCode,
			Stderr:   result.Stderr,
			Err:      err,
		}
	}

	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		return result, &Error{
			Type:    ErrorTypeTimeout,
			Command: req.Name,
			Err:     runCtx.Err(),
		}
	}

	if errors.Is(runCtx.Err(), context.Canceled) {
		return result, runCtx.Err()
	}

	return result, err
}
