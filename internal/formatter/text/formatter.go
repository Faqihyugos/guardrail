// Package text provides a human-readable report formatter.
package text

import (
	"fmt"
	"io"
	"strings"

	"guardrail/internal/model"
)

// Format writes a human-readable report to w.
// If quiet is true, only the summary line and risk level are written.
func Format(w io.Writer, report model.Report, quiet bool) {
	if quiet {
		writeQuiet(w, report)
		return
	}
	writeFull(w, report)
}

func writeFull(w io.Writer, r model.Report) {
	// Header
	fmt.Fprintf(w, "═══════════════════════════════════════════════════════\n")
	fmt.Fprintf(w, "  Guardrail Security Report\n")
	fmt.Fprintf(w, "  Target : %s\n", r.Run.TargetPath)
	fmt.Fprintf(w, "  Started: %s\n", r.Run.StartedAt)
	fmt.Fprintf(w, "  Schema : %s\n", r.SchemaVersion)
	fmt.Fprintf(w, "═══════════════════════════════════════════════════════\n\n")

	// Check statuses
	fmt.Fprintf(w, "Checks\n")
	fmt.Fprintf(w, "──────\n")
	for _, result := range r.Results {
		status := statusLabel(result.Status)
		line := fmt.Sprintf("  [%s] %-12s  %d finding(s)  %dms",
			status, result.Adapter, len(result.Findings), result.DurationMS)
		if result.Error != "" {
			line += "  error: " + result.Error
		}
		if result.SkippedReason != "" {
			line += "  reason: " + result.SkippedReason
		}
		fmt.Fprintln(w, line)
	}
	fmt.Fprintln(w)

	// Severity summary
	fmt.Fprintf(w, "Severity Summary\n")
	fmt.Fprintf(w, "────────────────\n")
	fmt.Fprintf(w, "  Critical : %d\n", r.Summary.Critical)
	fmt.Fprintf(w, "  High     : %d\n", r.Summary.High)
	fmt.Fprintf(w, "  Medium   : %d\n", r.Summary.Medium)
	fmt.Fprintf(w, "  Low      : %d\n", r.Summary.Low)
	fmt.Fprintf(w, "  Info     : %d\n", r.Summary.Info)
	fmt.Fprintf(w, "  Total    : %d\n", r.Summary.Total)
	fmt.Fprintln(w)

	// Top findings
	if len(r.TopFindings) > 0 {
		fmt.Fprintf(w, "Top Findings\n")
		fmt.Fprintf(w, "────────────\n")
		for i, f := range r.TopFindings {
			fmt.Fprintf(w, "  %d. [%s] %s\n", i+1, strings.ToUpper(string(f.Severity)), f.Title)
			if f.Evidence != "" {
				fmt.Fprintf(w, "     Evidence      : %s\n", f.Evidence)
			}
			if f.Recommendation != "" {
				fmt.Fprintf(w, "     Recommendation: %s\n", f.Recommendation)
			}
		}
		fmt.Fprintln(w)
	}

	// Risk score
	fmt.Fprintf(w, "Risk Assessment\n")
	fmt.Fprintf(w, "───────────────\n")
	fmt.Fprintf(w, "  Score     : %d\n", r.RiskScore)
	fmt.Fprintf(w, "  Level     : %s\n", strings.ToUpper(string(r.RiskLevel)))
	fmt.Fprintf(w, "  Decision  : %s\n", r.Decision)
	fmt.Fprintln(w)

	// Footer
	fmt.Fprintf(w, "Total duration: %dms\n", r.Run.TotalDurationMS)
}

func writeQuiet(w io.Writer, r model.Report) {
	fmt.Fprintf(w, "risk=%s score=%d critical=%d high=%d medium=%d low=%d total=%d decision=%s\n",
		r.RiskLevel, r.RiskScore,
		r.Summary.Critical, r.Summary.High, r.Summary.Medium, r.Summary.Low,
		r.Summary.Total, r.Decision)
}

func statusLabel(s model.CheckStatus) string {
	switch s {
	case model.CheckStatusOK:
		return "OK     "
	case model.CheckStatusFailed:
		return "FAILED "
	case model.CheckStatusSkipped:
		return "SKIPPED"
	case model.CheckStatusPartial:
		return "PARTIAL"
	default:
		return "UNKNOWN"
	}
}
