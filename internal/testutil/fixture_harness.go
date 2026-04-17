package testutil

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type CommandFixture struct {
	OutputFile string `json:"output_file"`
	Stderr     string `json:"stderr"`
	ExitCode   int    `json:"exit_code"`
	SleepMS    int    `json:"sleep_ms"`
}

type HarnessFixture struct {
	Commands map[string]CommandFixture `json:"commands"`
}

type FakeBinaryHarness struct {
	fixturesRoot string
	scenario     string
	scenarioDir  string
	binDir       string
}

func NewFakeBinaryHarness(fixturesRoot, scenario string) (*FakeBinaryHarness, error) {
	scenarioDir := filepath.Join(fixturesRoot, scenario)
	configPath := filepath.Join(scenarioDir, "harness.json")

	fixture, err := ParseJSONFixture[HarnessFixture](configPath)
	if err != nil {
		return nil, err
	}
	if len(fixture.Commands) == 0 {
		return nil, fmt.Errorf("invalid fixture %q: commands must not be empty", configPath)
	}

	binDir, err := os.MkdirTemp("", "guardrail-fake-bin-*")
	if err != nil {
		return nil, fmt.Errorf("create fake binary dir: %w", err)
	}

	h := &FakeBinaryHarness{
		fixturesRoot: fixturesRoot,
		scenario:     scenario,
		scenarioDir:  scenarioDir,
		binDir:       binDir,
	}

	if err := h.writeBinaries(fixture); err != nil {
		_ = os.RemoveAll(binDir)
		return nil, err
	}

	return h, nil
}

func (h *FakeBinaryHarness) Close() error {
	if h == nil || h.binDir == "" {
		return nil
	}
	return os.RemoveAll(h.binDir)
}

func (h *FakeBinaryHarness) BinDir() string {
	return h.binDir
}

func (h *FakeBinaryHarness) Scenario() string {
	return h.scenario
}

func (h *FakeBinaryHarness) BinaryPath(name string) (string, error) {
	if strings.TrimSpace(name) == "" {
		return "", fmt.Errorf("binary name must not be empty")
	}
	binaryPath := filepath.Join(h.binDir, name)
	if _, err := os.Stat(binaryPath); err != nil {
		return "", fmt.Errorf("binary %q not found in scenario %q: %w", name, h.scenario, err)
	}
	return binaryPath, nil
}

func (h *FakeBinaryHarness) PathEnv(basePath string) string {
	if strings.TrimSpace(basePath) == "" {
		return h.binDir
	}
	return h.binDir + string(os.PathListSeparator) + basePath
}

func ParseJSONFixture[T any](path string) (T, error) {
	var zero T

	content, err := os.ReadFile(path)
	if err != nil {
		return zero, fmt.Errorf("read fixture %q: %w", path, err)
	}

	var value T
	if err := json.Unmarshal(content, &value); err != nil {
		return zero, fmt.Errorf("parse fixture %q: %w", path, err)
	}

	return value, nil
}

func (h *FakeBinaryHarness) writeBinaries(fixture HarnessFixture) error {
	for command, def := range fixture.Commands {
		if strings.TrimSpace(command) == "" {
			return fmt.Errorf("invalid fixture for scenario %q: command name must not be empty", h.scenario)
		}
		if def.ExitCode < 0 {
			return fmt.Errorf("invalid fixture for scenario %q command %q: exit_code must be >= 0", h.scenario, command)
		}
		if def.SleepMS < 0 {
			return fmt.Errorf("invalid fixture for scenario %q command %q: sleep_ms must be >= 0", h.scenario, command)
		}

		outputPath := ""
		if strings.TrimSpace(def.OutputFile) != "" {
			outputPath = filepath.Join(h.scenarioDir, def.OutputFile)
			stat, err := os.Stat(outputPath)
			if err != nil {
				return fmt.Errorf("invalid fixture for scenario %q command %q: output_file %q: %w", h.scenario, command, def.OutputFile, err)
			}
			if stat.IsDir() {
				return fmt.Errorf("invalid fixture for scenario %q command %q: output_file %q must be a file", h.scenario, command, def.OutputFile)
			}
		}

		scriptPath := filepath.Join(h.binDir, command)
		script := buildScript(outputPath, def.Stderr, def.ExitCode, def.SleepMS)
		if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
			return fmt.Errorf("write fake binary for %q: %w", command, err)
		}
	}

	return nil
}

func buildScript(outputPath, stderr string, exitCode, sleepMS int) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	b.WriteString("set -eu\n")

	if sleepMS > 0 {
		seconds := strconv.FormatFloat(float64(sleepMS)/1000, 'f', 3, 64)
		b.WriteString("sleep ")
		b.WriteString(seconds)
		b.WriteString("\n")
	}

	if outputPath != "" {
		b.WriteString("cat ")
		b.WriteString(shellQuote(outputPath))
		b.WriteString("\n")
	}

	if stderr != "" {
		b.WriteString("printf %s\\n ")
		b.WriteString(shellQuote(stderr))
		b.WriteString(" >&2\n")
	}

	b.WriteString("exit ")
	b.WriteString(strconv.Itoa(exitCode))
	b.WriteString("\n")

	return b.String()
}

func shellQuote(value string) string {
	if value == "" {
		return "''"
	}
	return "'" + strings.ReplaceAll(value, "'", `'"'"'`) + "'"
}
