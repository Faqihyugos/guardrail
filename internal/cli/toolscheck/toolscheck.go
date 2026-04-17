// Package toolscheck implements the `guardrail tools check` command logic.
package toolscheck

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"runtime"
	"strings"
)

// Tool represents a single external dependency.
type Tool struct {
	Name     string `json:"name"`
	Status   string `json:"status"` // "installed" | "not_found"
	Path     string `json:"path,omitempty"`
	Required bool   `json:"required"`
}

// Result is the output of the tools check command.
type Result struct {
	HostOS string `json:"host_os"`
	Tools  []Tool `json:"tools"`
}

var commonRequiredTools = []string{"trivy", "gitleaks", "docker"}

// RequiredTools returns the required external tools for the current OS.
func RequiredTools() []string {
	switch runtime.GOOS {
	case "linux":
		return append([]string{}, append(commonRequiredTools, "ss", "ufw")...)
	default:
		return append([]string{}, commonRequiredTools...)
	}
}

// Check probes each required tool and returns a Result.
func Check(ctx context.Context) Result {
	requiredTools := RequiredTools()
	tools := make([]Tool, 0, len(requiredTools))
	for _, name := range requiredTools {
		tools = append(tools, probe(ctx, name))
	}
	return Result{HostOS: formatHostOS(runtime.GOOS), Tools: tools}
}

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

func probe(_ context.Context, name string) Tool {
	path, err := exec.LookPath(name)
	if err != nil {
		return Tool{Name: name, Status: "not_found", Required: true}
	}
	return Tool{Name: name, Status: "installed", Path: path, Required: true}
}

// FormatText writes a human-readable tools check table to w.
func FormatText(w io.Writer, result Result) {
	fmt.Fprintf(w, "HOST OS: %s\n", result.HostOS)
	fmt.Fprintf(w, "%-12s  %-12s  %s\n", "TOOL", "STATUS", "PATH")
	fmt.Fprintf(w, "%s\n", strings.Repeat("─", 50))
	for _, t := range result.Tools {
		path := t.Path
		if path == "" {
			path = "-"
		}
		fmt.Fprintf(w, "%-12s  %-12s  %s\n", t.Name, t.Status, path)
	}
}

// FormatJSON writes a JSON tools check result to w.
func FormatJSON(w io.Writer, result Result) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(result)
}
