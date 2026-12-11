package waivers

import (
	"slices"
	"testing"
	"time"

	"github.com/sv222/kshield/internal/load"
	"github.com/sv222/kshield/internal/report"
)

func testReport() *report.Report {
	finding := func(verdict string) report.Finding {
		return report.Finding{
			Object:  load.ObjectRef{Kind: "Deployment", Namespace: "ai-inference", Name: "vllm"},
			Path:    "spec.template",
			Message: "container may run as root",
			Verdict: verdict,
		}
	}
	qdrant := report.Finding{
		Object:    load.ObjectRef{Kind: "Deployment", Namespace: "ai-inference", Name: "qdrant"},
		Container: "qdrant",
		Path:      "spec.template",
		Message:   "container may run as root",
		Verdict:   report.VerdictFail,
	}
	return &report.Report{
		SchemaVersion: report.SchemaVersion,
		Checks: []report.CheckResult{
			{
				ID:      "KS-WL-001",
				Display: "DORA-CH2-001",
				Verdict: report.VerdictFail,
				Findings: []report.Finding{
					finding(report.VerdictFail),
					qdrant,
					finding(report.VerdictUnknown),
				},
			},
			{
				ID:      "KS-WL-005",
				Display: "DORA-CH2-003",
				Verdict: report.VerdictWarn,
				Findings: []report.Finding{
					{
						Object:  load.ObjectRef{Kind: "Deployment", Namespace: "ai-inference", Name: "vllm"},
						Path:    "spec.template",
						Message: "volume mounts hostPath /dev/shm",
						Verdict: report.VerdictWarn,
					},
				},
			},
			{ID: "KS-WL-004", Display: "DORA-CH2-004", Verdict: report.VerdictPass, Findings: []report.Finding{}},
			{ID: "KS-PRE-001", Display: "DORA-CH2-036", Verdict: report.VerdictNA, Findings: []report.Finding{}},
		},
		Errors: []string{},
	}
}

func applyData(waivers ...string) string {
	data := "version: 1\nwaivers:\n"
	for _, w := range waivers {
		data += w
	}
	return data
}

const appliedEntry = `  - check: KS-WL-001
    namespace: ai-inference
    kind: Deployment
    name: qdrant
    container: qdrant
    reason: accepted risk, the image build is scheduled
    owner: platform-team
    created: 2026-11-01
    expires: 2026-12-01
`

const broadEntry = `  - check: KS-WL-005
    reason: the shared memory volume is reviewed and accepted
    owner: platform-team
    created: 2026-11-01
    expires: 2026-12-01
`

const expiredEntry = `  - check: KS-WL-001
    namespace: ai-inference
    kind: Deployment
    name: vllm
    reason: expired acceptance, kept for the audit trail
    owner: platform-team
    created: 2025-01-01
    expires: 2025-06-01
`

const unusedEntry = `  - check: KS-WL-009
    kind: Pod
    reason: never matches anything in the report
    owner: platform-team
    created: 2026-11-01
    expires: 2026-12-01
`

const expiredUnusedEntry = `  - check: KS-WL-009
    kind: Pod
    reason: expired long ago and never matches the report
    owner: platform-team
    created: 2025-01-01
    expires: 2025-02-01
`

func TestApplyWaivesMatchingFindings(t *testing.T) {
	set := testSet(t, applyData(appliedEntry, broadEntry))
	r := testReport()
	out := Apply(set, r, time.Date(2026, 11, 15, 10, 0, 0, 0, time.UTC))
	if out.Applied != 2 {
		t.Fatalf("applied %d, want 2", out.Applied)
	}
	c := &r.Checks[0]
	vllm := &c.Findings[0]
	if vllm.Verdict != report.VerdictFail || vllm.Waiver != nil {
		t.Fatalf("vllm finding %+v", vllm)
	}
	qdrant := &c.Findings[1]
	if qdrant.Verdict != report.VerdictWaived {
		t.Fatalf("qdrant verdict %q", qdrant.Verdict)
	}
	mark := qdrant.Waiver
	if mark == nil {
		t.Fatal("qdrant finding has no waiver mark")
	}
	if mark.Index != 0 || mark.Owner != "platform-team" || mark.Expires != "2026-12-01" ||
		mark.Ticket != "" || mark.OriginalStatus != report.VerdictFail {
		t.Errorf("waiver mark %+v", mark)
	}
	if c.Findings[2].Verdict != report.VerdictUnknown || c.Findings[2].Waiver != nil {
		t.Errorf("unknown finding %+v", c.Findings[2])
	}
	if c.Verdict != report.VerdictFail {
		t.Errorf("check verdict %q, want FAIL (a not waived FAIL finding is left)", c.Verdict)
	}
	if r.Checks[1].Verdict != report.VerdictWaived {
		t.Errorf("KS-WL-005 verdict %q, want WAIVED", r.Checks[1].Verdict)
	}
	if r.Summary.Fail != 1 || r.Summary.Waived != 1 || r.Summary.Pass != 1 || r.Summary.NA != 1 {
		t.Errorf("summary %+v", r.Summary)
	}
	if r.Waivers == nil {
		t.Fatal("report has no waivers info")
	}
	if r.Waivers.Applied != 2 || r.Waivers.File != "w.yaml" {
		t.Errorf("waivers info %+v", r.Waivers)
	}
	if len(r.Waivers.Broad) != 1 || r.Waivers.Broad[0] != 1 {
		t.Errorf("broad %v", r.Waivers.Broad)
	}
	if len(r.Waivers.Expired) != 0 || len(r.Waivers.Unused) != 0 {
		t.Errorf("expired %v unused %v", r.Waivers.Expired, r.Waivers.Unused)
	}
}

func TestApplyNeverWaivesPassInfoUnknown(t *testing.T) {
	data := applyData(`  - check: KS-WL-004
    reason: pass checks are never waived by design
    owner: platform-team
    created: 2026-11-01
    expires: 2026-12-01
`, `  - check: KS-PRE-001
    reason: not applicable checks are never waived by design
    owner: platform-team
    created: 2026-11-01
    expires: 2026-12-01
`)
	set := testSet(t, data)
	r := testReport()
	out := Apply(set, r, time.Date(2026, 11, 15, 10, 0, 0, 0, time.UTC))
	if out.Applied != 0 {
		t.Fatalf("applied %d, want 0", out.Applied)
	}
	for _, c := range r.Checks {
		for _, f := range c.Findings {
			if f.Waiver != nil {
				t.Errorf("finding %+v got a waiver", f)
			}
		}
	}
	if len(out.Unused) != 2 {
		t.Errorf("unused %v, want both entries", out.Unused)
	}
}

func TestApplyExpiredWaiverKeepsFinding(t *testing.T) {
	tests := []struct {
		name        string
		data        string
		wantExpired []int
		wantUnused  []int
	}{
		{
			name:        "expired and matching",
			data:        applyData(expiredEntry, unusedEntry),
			wantExpired: []int{0},
			wantUnused:  []int{1},
		},
		{
			name:        "expired and matching nothing is listed as expired, not unused",
			data:        applyData(expiredEntry, expiredUnusedEntry),
			wantExpired: []int{0, 1},
			wantUnused:  nil,
		},
		{
			name:        "valid and matching nothing",
			data:        applyData(unusedEntry),
			wantExpired: nil,
			wantUnused:  []int{0},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			set := testSet(t, tc.data)
			r := testReport()
			out := Apply(set, r, time.Date(2026, 11, 15, 10, 0, 0, 0, time.UTC))
			if out.Applied != 0 {
				t.Fatalf("applied %d, want 0", out.Applied)
			}
			if got := r.Checks[0].Findings[0].Verdict; got != report.VerdictFail {
				t.Fatalf("vllm verdict %q, want FAIL", got)
			}
			if !slices.Equal(out.Expired, tc.wantExpired) {
				t.Errorf("expired %v, want %v", out.Expired, tc.wantExpired)
			}
			if !slices.Equal(out.Unused, tc.wantUnused) {
				t.Errorf("unused %v, want %v", out.Unused, tc.wantUnused)
			}
			if !slices.Equal(r.Waivers.Expired, tc.wantExpired) || !slices.Equal(r.Waivers.Unused, tc.wantUnused) {
				t.Errorf("waivers info %+v", r.Waivers)
			}
			if r.Summary.Fail != 1 || r.Summary.Warn != 1 || r.Summary.Waived != 0 {
				t.Errorf("summary %+v, want the original verdicts kept", r.Summary)
			}
		})
	}
}

func TestApplyExpiryOnTheDayIsStillValid(t *testing.T) {
	set := testSet(t, applyData(expiredEntry))
	r := testReport()
	out := Apply(set, r, time.Date(2025, 6, 1, 23, 0, 0, 0, time.UTC))
	if out.Applied != 1 {
		t.Fatalf("applied %d, want 1 (the expires day itself still applies)", out.Applied)
	}
}

func TestNowIgnoresEnvironment(t *testing.T) {
	t.Setenv("KSHIELD_NOW", "2027-03-05")
	if d := time.Since(Now()); d < -time.Minute || d > time.Minute {
		t.Fatalf("Now is %v away from the system clock", d)
	}
}

func TestClockOverride(t *testing.T) {
	old := Clock
	t.Cleanup(func() { Clock = old })
	Clock = func() time.Time { return time.Date(2027, 3, 5, 12, 0, 0, 0, time.UTC) }
	if got := Now().UTC().Format(DateLayout); got != "2027-03-05" {
		t.Fatalf("now %s", got)
	}
}

func TestDaysLeft(t *testing.T) {
	now := time.Date(2026, 11, 15, 10, 0, 0, 0, time.UTC)
	days, err := DaysLeft("2026-12-01", now)
	if err != nil {
		t.Fatalf("days left: %v", err)
	}
	if days != 16 {
		t.Fatalf("days %d, want 16", days)
	}
	days, _ = DaysLeft("2026-11-15", now)
	if days != 0 {
		t.Fatalf("days %d, want 0", days)
	}
	days, _ = DaysLeft("2026-11-01", now)
	if days != -14 {
		t.Fatalf("days %d, want -14", days)
	}
	if _, err := DaysLeft("bad", now); err == nil {
		t.Fatal("DaysLeft succeeded with a bad date")
	}
}

const renewedEntry = `  - check: KS-WL-001
    namespace: ai-inference
    kind: Deployment
    name: vllm
    reason: renewed acceptance after the last review
    owner: platform-team
    created: 2026-11-01
    expires: 2026-12-01
`

func TestApplyRenewedWaiverWinsOverExpiredOne(t *testing.T) {
	for _, tc := range []struct {
		name        string
		data        string
		wantIndex   int
		wantExpired []int
	}{
		{name: "expired entry listed first", data: applyData(expiredEntry, renewedEntry), wantIndex: 1, wantExpired: []int{0}},
		{name: "renewed entry listed first", data: applyData(renewedEntry, expiredEntry), wantIndex: 0, wantExpired: []int{1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := testReport()
			out := Apply(testSet(t, tc.data), r, time.Date(2026, 11, 15, 10, 0, 0, 0, time.UTC))
			f := r.Checks[0].Findings[0]
			if f.Waiver == nil || f.Waiver.Index != tc.wantIndex {
				t.Fatalf("finding %+v, want waived by entry %d", f, tc.wantIndex)
			}
			if out.Applied != 1 || !slices.Equal(out.Expired, tc.wantExpired) || len(out.Unused) != 0 {
				t.Errorf("applied %d expired %v unused %v", out.Applied, out.Expired, out.Unused)
			}
		})
	}
}
