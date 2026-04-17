package toolsinstall

// Package toolsinstall implements the `guardrail tools install` command logic.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	gosruntime "runtime"
	"sort"
	"strings"

	"guardrail/internal/cli/toolscheck"
	guardruntime "guardrail/internal/runtime"
)

var errUnsupportedOS = errors.New("tools install is currently supported on macOS only")

func formatHostOS(goos string) string {
	switch goos {
	case "darwin":
		return "macos (darwin)"
	case "windows":
		return "windows"
	case "linux":
		return "linux"
	default:
		return goos
	}
}

// Options holds flags and test overrides for tools install.
type Options struct {
	DryRun bool

	// Optional test overrides.
	OS       string
	LookPath func(file string) (string, error)
	Runner   guardruntime.Runner
}

// Run installs missing required tools for the current OS.
func Run(ctx context.Context, opts Options, stdout, stderr io.Writer) error {
	osName := strings.TrimSpace(opts.OS)
	if osName == "" {
		osName = gosruntime.GOOS
	}
	fmt.Fprintf(stdout, "detected host OS: %s\n", formatHostOS(osName))
	if osName != "darwin" {
		fmt.Fprintf(stderr, "error: %v\n", errUnsupportedOS)
		fmt.Fprintln(stderr, "tip: install required tools manually and re-run `guardrail tools check`")
		return errUnsupportedOS
	}

	lookPath := opts.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	if _, err := lookPath("brew"); err != nil {
		fmt.Fprintln(stderr, "error: Homebrew not found in PATH")
		fmt.Fprintln(stderr, "install Homebrew first: https://brew.sh")
		return errors.New("brew not found")
	}

	required := toolscheck.RequiredTools()
	missing := make([]string, 0, len(required))
	for _, tool := range required {
		if _, err := lookPath(tool); err != nil {
			missing = append(missing, tool)
		}
	}
	if len(missing) == 0 {
		fmt.Fprintln(stdout, "all required tools are already installed")
		return nil
	}

	sort.Strings(missing)
	cmdArgs := append([]string{"install"}, missing...)
	cmdLine := "brew " + strings.Join(cmdArgs, " ")
	if opts.DryRun {
		fmt.Fprintln(stdout, "missing means the binary was not found in PATH")
		fmt.Fprintf(stdout, "dry-run: %s\n", cmdLine)
		return nil
	}

	runner := opts.Runner
	if runner == nil {
		runner = guardruntime.NewCommandRunner()
	}

	fmt.Fprintln(stdout, "missing means the binary was not found in PATH")
	fmt.Fprintf(stdout, "installing missing tools: %s\n", strings.Join(missing, ", "))
	_, err := runner.Run(ctx, guardruntime.Request{Name: "brew", Args: cmdArgs})
	if err != nil {
		fmt.Fprintf(stderr, "error: failed to install tools with %q: %v\n", cmdLine, err)
		return err
	}
	fmt.Fprintln(stdout, "tools installation completed")
	return nil
}
