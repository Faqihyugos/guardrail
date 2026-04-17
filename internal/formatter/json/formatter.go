// Package json provides a stable machine-readable JSON report formatter.
// All output goes to the provided writer; logs/errors must go to stderr.
package json

import (
	gojson "encoding/json"
	"io"

	"guardrail/internal/model"
)

// Format serializes the report as JSON to w.
// No extra text is written to w — callers must direct logs to stderr.
func Format(w io.Writer, report model.Report) error {
	enc := gojson.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

// MarshalReport returns the report as a JSON byte slice.
func MarshalReport(report model.Report) ([]byte, error) {
	return gojson.MarshalIndent(report, "", "  ")
}
