# Guardrail

Single-command server security posture triage. Runs Trivy, Gitleaks, and lightweight host checks, normalises findings, and emits a prioritised risk report with automation-safe exit codes.

## Build

```sh
go build -o ./bin/guardrail ./cmd/guardrail
```

## Commands

### version

```sh
./bin/guardrail version
```

### tools check

```sh
./bin/guardrail tools check
./bin/guardrail tools check --format json
```

### tools install

```sh
# Install missing required tools (macOS/Homebrew)
./bin/guardrail tools install

# Preview install command without executing
./bin/guardrail tools install --dry-run
```

### doctor

```sh
# Text report (default)
./bin/guardrail doctor --path .

# JSON report
./bin/guardrail doctor --path . --format json

# Custom fail threshold
./bin/guardrail doctor --path . --fail-on high

# Skip individual checks
./bin/guardrail doctor --no-vuln --no-secrets --no-host

# Quiet summary line
./bin/guardrail doctor --quiet

# Full flag reference
./bin/guardrail doctor --path . --format json --fail-on critical --timeout 120 --quiet
```

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Pass — no findings at or above threshold |
| 1 | Threshold breach — findings found at or above `--fail-on` level |
| 2 | Non-authoritative — one or more adapters failed; report may be incomplete |
| 3 | Invalid usage — bad flag value |

## Run Tests

```sh
go test ./... -count=1
go test ./... -race -count=1
```
