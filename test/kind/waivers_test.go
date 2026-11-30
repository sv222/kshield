//go:build kind

package kind

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/sv222/kshield/internal/report"
)

func TestKindToxicWaivers(t *testing.T) {
	ns := tempNamespace(t, nil)
	applyToxic(t, ns)
	wf := filepath.Join("testdata", "kind-waivers.yaml")
	res := runScan(t, kubeconfig(t), "-n", ns, "--format", "json", "--deterministic", "--waivers", wf)
	wantExit(t, res, 1)
	r := decodeReport(t, res)
	if r.Waivers == nil {
		t.Fatal("report has no waivers info")
	}
	if r.Waivers.Applied == 0 {
		t.Fatalf("no waiver applied: %+v", r.Waivers)
	}
	if len(r.Waivers.Unused) != 1 || r.Waivers.Unused[0] != 2 || r.Waivers.Entries[r.Waivers.Unused[0]].Check != "KS-WL-012" {
		t.Errorf("unused %v, want only the KS-WL-012 entry (not applicable in a cluster scan)", r.Waivers.Unused)
	}
	if len(r.Waivers.Expired) != 0 {
		t.Errorf("expired %v, want none", r.Waivers.Expired)
	}
	if r.Waivers.Applied != 2 {
		t.Errorf("applied %d, want 2", r.Waivers.Applied)
	}
	qdrantWaived, shmWaived := false, false
	for _, c := range r.Checks {
		switch c.ID {
		case "KS-WL-001":
			for _, f := range c.Findings {
				if f.Object.Name != "qdrant" {
					if f.Waiver != nil {
						t.Errorf("waiver reached %s", f.Object)
					}
					continue
				}
				if f.Verdict != report.VerdictWaived || f.Waiver == nil {
					t.Fatalf("qdrant finding %+v", f)
				}
				if f.Waiver.Ticket != "SEC-42" || f.Waiver.OriginalStatus != report.VerdictFail || f.Waiver.Owner != "platform-team" {
					t.Errorf("waiver mark %+v", f.Waiver)
				}
				qdrantWaived = true
			}
		case "KS-WL-005":
			if c.Verdict != report.VerdictWaived {
				t.Fatalf("KS-WL-005 verdict %q, want WAIVED", c.Verdict)
			}
			if r.Summary.Waived == 0 {
				t.Error("summary holds no waived count")
			}
			shmWaived = true
		}
	}
	if !qdrantWaived || !shmWaived {
		t.Fatalf("qdrant waived %v, shm waived %v", qdrantWaived, shmWaived)
	}
	never := runScan(t, kubeconfig(t), "-n", ns, "--format", "json", "--deterministic", "--waivers", wf, "--fail-on", "never")
	wantExit(t, never, 0)
	strict := runScan(t, kubeconfig(t), "-n", ns, "--format", "text", "--deterministic", "--waivers", wf, "--strict-waivers")
	if strict.Code != 2 || !strings.Contains(strict.Stderr, "unused waivers") {
		t.Fatalf("strict scan: exit %d stderr %q", strict.Code, strict.Stderr)
	}
}
