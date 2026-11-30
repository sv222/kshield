package remediate

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/sv222/kshield/internal/report"
	"github.com/sv222/kshield/internal/scan"
	"github.com/sv222/kshield/internal/waivers"
)

func waivedScanJSON(t *testing.T) ([]byte, int) {
	t.Helper()
	r, err := scan.Manifest(scan.Options{Inputs: []string{toxicInput}, Namespace: "ai-inference", ProfileID: "dora", Deterministic: true})
	if err != nil {
		t.Fatal(err)
	}
	set, err := waivers.Parse("w.yaml", []byte(`version: 1
waivers:
  - check: KS-WL-001
    reason: root containers are accepted for the migration period
    owner: ops
    created: 2026-11-01
    expires: 2026-12-01
`))
	if err != nil {
		t.Fatal(err)
	}
	waivers.Apply(set, r, time.Date(2026, 11, 15, 0, 0, 0, 0, time.UTC))
	waived := 0
	for _, c := range r.Checks {
		for _, f := range c.Findings {
			if f.Waiver != nil {
				waived++
			}
		}
	}
	if waived == 0 {
		t.Fatal("no finding was waived, the scenario is broken")
	}
	var buf bytes.Buffer
	if err := report.WriteJSON(&buf, r); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), waived
}

type waivedDoc struct {
	WaivedSkipped int `json:"waivedSkipped"`
	Items         []struct {
		Check   string `json:"check"`
		Verdict string `json:"verdict"`
	} `json:"items"`
}

func TestWaivedFindingsSkipped(t *testing.T) {
	t.Chdir("../..")
	data, waived := waivedScanJSON(t)
	b, err := Run(Options{ScanJSON: data})
	if err != nil {
		t.Fatal(err)
	}
	var doc waivedDoc
	if err := json.Unmarshal(b.Files[FileRemediation], &doc); err != nil {
		t.Fatal(err)
	}
	if doc.WaivedSkipped != waived {
		t.Fatalf("waivedSkipped %d, want %d", doc.WaivedSkipped, waived)
	}
	for _, it := range doc.Items {
		if it.Check == "KS-WL-001" {
			t.Errorf("remediation items still hold KS-WL-001: %+v", it)
		}
	}
	if !strings.Contains(string(b.Files[FileManual]), "Waived findings: ") {
		t.Errorf("MANUAL.md misses the waived note:\n%s", b.Files[FileManual])
	}
	b2, err := Run(Options{ScanJSON: data, IncludeWaived: true})
	if err != nil {
		t.Fatal(err)
	}
	var doc2 waivedDoc
	if err := json.Unmarshal(b2.Files[FileRemediation], &doc2); err != nil {
		t.Fatal(err)
	}
	if doc2.WaivedSkipped != 0 {
		t.Fatalf("waivedSkipped %d with --include-waived, want 0", doc2.WaivedSkipped)
	}
	if len(doc2.Items)-len(doc.Items) != waived {
		t.Fatalf("items %d with waivers and %d without, diff %d, want %d", len(doc2.Items), len(doc.Items), len(doc2.Items)-len(doc.Items), waived)
	}
	ks := 0
	for _, it := range doc2.Items {
		if it.Check == "KS-WL-001" {
			ks++
		}
	}
	if ks == 0 {
		t.Error("no KS-WL-001 items with --include-waived")
	}
}
