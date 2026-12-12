package remediate

import (
	"bytes"
	"testing"

	"github.com/sv222/kshield/internal/report"
	"github.com/sv222/kshield/internal/scan"
)

func TestRunKeepsSkippedChecks(t *testing.T) {
	p := writeInput(t, helmVLLMYAML)
	r, err := scan.Manifest(scan.Options{Inputs: []string{p}, Namespace: "ai-inference", ProfileID: "dora", Deterministic: true, SkipChecks: []string{"KS-RT-001", "KS-RT-002", "KS-RT-003"}})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := report.WriteJSON(&buf, r); err != nil {
		t.Fatal(err)
	}
	b, err := Run(Options{ScanJSON: buf.Bytes()})
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range remediation(t, b).Items {
		switch it.Check {
		case "KS-RT-001", "KS-RT-002", "KS-RT-003":
			t.Errorf("%s was skipped in the scan but is in the bundle", it.Check)
		}
	}
}
