package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sv222/kshield/internal/report"
)

const waiverYAML = `version: 1
waivers:
  - check: KS-WL-001
    reason: root containers are accepted for the migration period
    owner: ops
    created: 2026-11-01
    expires: 2026-12-01
  - check: KS-PRE-001
    kind: Pod
    reason: this waiver never matches anything in the report
    owner: ops
    created: 2026-11-01
    expires: 2026-12-01
`

func decodeScanReport(t *testing.T, out string) *report.Report {
	t.Helper()
	var r report.Report
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("scan output is not a JSON report: %v", err)
	}
	return &r
}

func TestScanManifestWaiversFlag(t *testing.T) {
	t.Setenv("KSHIELD_NOW", "2026-11-15")
	path := writeManifest(t, "vllm.yaml", rootVLLMDeployment)
	wf := writeManifest(t, "w.yaml", waiverYAML)
	code, out, errs := run(t, "", "scan", "manifest", "-f", path, "--deterministic", "--format", "json", "--waivers", wf)
	if code != ExitFindings {
		t.Fatalf("exit %d; stderr: %s", code, errs)
	}
	if errs != "" {
		t.Fatalf("unexpected stderr: %s", errs)
	}
	r := decodeScanReport(t, out)
	if r.Waivers == nil {
		t.Fatal("report has no waivers info")
	}
	if r.Waivers.Applied == 0 || r.Waivers.File != wf {
		t.Errorf("waivers info %+v", r.Waivers)
	}
	if len(r.Waivers.Unused) != 1 {
		t.Errorf("unused %v, want the KS-PRE-001 entry", r.Waivers.Unused)
	}
	if r.Summary.Waived == 0 {
		t.Errorf("summary %+v", r.Summary)
	}
	waived := 0
	for _, c := range r.Checks {
		if c.ID == "KS-WL-001" && c.Verdict == report.VerdictWaived {
			waived++
		}
		for _, f := range c.Findings {
			if f.Waiver == nil {
				continue
			}
			waived++
			if f.Waiver.Owner != "ops" || f.Waiver.OriginalStatus != report.VerdictFail {
				t.Errorf("waiver mark %+v", f.Waiver)
			}
			if f.Verdict != report.VerdictWaived {
				t.Errorf("verdict %q of a waived finding", f.Verdict)
			}
		}
	}
	if waived == 0 {
		t.Fatal("no finding was waived")
	}
	code, out, _ = run(t, "", "scan", "manifest", "-f", path, "--deterministic", "--format", "text", "--waivers", wf, "--fail-on", "never")
	if code != ExitOK {
		t.Fatalf("text scan exit %d", code)
	}
	for _, want := range []string{"[WAIVED]", "(waived by ops until 2026-12-01)", "Unused waivers: entry 1 KS-PRE-001", " WAIVED\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("text output misses %q", want)
		}
	}
}

func TestScanWaiversAutoDiscovery(t *testing.T) {
	t.Setenv("KSHIELD_NOW", "2026-11-15")
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile(filepath.Join(dir, ".kshield-waivers.yaml"), []byte(waiverYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	path := writeManifest(t, "vllm.yaml", rootVLLMDeployment)
	code, out, errs := run(t, "", "scan", "manifest", "-f", path, "--deterministic", "--format", "json")
	if code != ExitFindings {
		t.Fatalf("exit %d; stderr: %s", code, errs)
	}
	if !strings.Contains(errs, "using waivers file .kshield-waivers.yaml") {
		t.Fatalf("stderr %q does not name the discovered file", errs)
	}
	r := decodeScanReport(t, out)
	if r.Waivers == nil || r.Waivers.Applied == 0 {
		t.Fatalf("waivers info %+v", r.Waivers)
	}
	code, _, errs = run(t, "", "scan", "manifest", "-f", path, "--deterministic", "--format", "json", "--no-waivers")
	if code != ExitFindings {
		t.Fatalf("exit %d", code)
	}
	if strings.Contains(errs, "using waivers file") {
		t.Fatalf("stderr %q names a file with --no-waivers", errs)
	}
}

func TestScanWaiversFlagErrors(t *testing.T) {
	path := writeManifest(t, "vllm.yaml", rootVLLMDeployment)
	wf := writeManifest(t, "w.yaml", waiverYAML)
	if code, _, errs := run(t, "", "scan", "manifest", "-f", path, "--waivers", wf, "--no-waivers"); code != ExitUsage || !strings.Contains(errs, "cannot be used together") {
		t.Fatalf("conflicting flags: code %d stderr %q", code, errs)
	}
	if code, _, errs := run(t, "", "scan", "manifest", "-f", path, "--fail-on-new"); code != ExitUsage || !strings.Contains(errs, "--fail-on-new needs --baseline") {
		t.Fatalf("fail-on-new without baseline: code %d stderr %q", code, errs)
	}
	bad := writeManifest(t, "bad.yaml", `version: 1
waivers:
  - check: KS-WL-001
    reason: too short
    owner: ops
    created: 2026-11-01
    expires: 2026-12-01
`)
	if code, _, errs := run(t, "", "scan", "manifest", "-f", path, "--waivers", bad); code != ExitUsage || !strings.Contains(errs, "entry 0") {
		t.Fatalf("invalid waivers file: code %d stderr %q", code, errs)
	}
	missing := filepath.Join(t.TempDir(), "gone.yaml")
	if code, _, errs := run(t, "", "scan", "manifest", "-f", path, "--waivers", missing); code != ExitUsage || errs == "" {
		t.Fatalf("missing waivers file: code %d stderr %q", code, errs)
	}
	t.Setenv("KSHIELD_NOW", "not-a-date")
	if code, _, errs := run(t, "", "scan", "manifest", "-f", path, "--waivers", wf); code != ExitUsage || !strings.Contains(errs, "KSHIELD_NOW") {
		t.Fatalf("bad KSHIELD_NOW: code %d stderr %q", code, errs)
	}
}

func TestScanStrictWaivers(t *testing.T) {
	t.Setenv("KSHIELD_NOW", "2026-11-15")
	path := writeManifest(t, "vllm.yaml", rootVLLMDeployment)
	wf := writeManifest(t, "w.yaml", waiverYAML)
	if code, _, errs := run(t, "", "scan", "manifest", "-f", path, "--waivers", wf, "--strict-waivers", "--fail-on", "never"); code != ExitUsage || !strings.Contains(errs, "--strict-waivers") {
		t.Fatalf("strict with an unused waiver: code %d stderr %q", code, errs)
	}
	strict := writeManifest(t, "strict.yaml", `version: 1
waivers:
  - check: KS-WL-001
    reason: root containers are accepted for the migration period
    owner: ops
    created: 2026-11-01
    expires: 2026-12-01
`)
	if code, _, errs := run(t, "", "scan", "manifest", "-f", path, "--waivers", strict, "--strict-waivers", "--fail-on", "never"); code != ExitOK || errs != "" {
		t.Fatalf("strict with a used waiver: code %d stderr %q", code, errs)
	}
}

func TestScanBaseline(t *testing.T) {
	root := writeManifest(t, "root.yaml", rootVLLMDeployment)
	clean := writeManifest(t, "clean.yaml", cleanVLLM)
	baseline := filepath.Join(t.TempDir(), "baseline.json")
	code, _, errs := run(t, "", "scan", "manifest", "-f", root, "--deterministic", "--format", "json", "--out", baseline)
	if code != ExitFindings || errs != "" {
		t.Fatalf("baseline scan: exit %d stderr %q", code, errs)
	}
	code, out, errs := run(t, "", "scan", "manifest", "-f", root, "--deterministic", "--format", "json", "--baseline", baseline, "--fail-on-new")
	if code != ExitOK {
		t.Fatalf("fail-on-new with everything unchanged: exit %d; stderr %s", code, errs)
	}
	r := decodeScanReport(t, out)
	if r.Baseline == nil || r.Baseline.New != 0 || r.Baseline.Unchanged == 0 {
		t.Fatalf("baseline info %+v", r.Baseline)
	}
	code, _, _ = run(t, "", "scan", "manifest", "-f", root, "--deterministic", "--format", "json", "--baseline", baseline)
	if code != ExitFindings {
		t.Fatalf("without --fail-on-new the exit code follows the findings: %d", code)
	}
	code, out, _ = run(t, "", "scan", "manifest", "-f", clean, "--deterministic", "--format", "json", "--baseline", baseline, "--fail-on-new")
	if code != ExitOK {
		t.Fatalf("clean scan against a failing baseline: exit %d", code)
	}
	r = decodeScanReport(t, out)
	absentKS := false
	for _, a := range r.Baseline.Absent {
		if a.Check == "KS-WL-001" {
			absentKS = true
		}
	}
	if !absentKS || len(r.Baseline.Absent) == 0 {
		t.Fatalf("baseline info %+v", r.Baseline)
	}
	other := writeManifest(t, "other.json", `{"schemaVersion":"kshield.report/v0.9","profile":{"id":"dora"}}`)
	if code, _, errs := run(t, "", "scan", "manifest", "-f", root, "--baseline", other); code != ExitUsage || !strings.Contains(errs, "schemaVersion") {
		t.Fatalf("bad schema: code %d stderr %q", code, errs)
	}
	nis2Baseline := filepath.Join(t.TempDir(), "nis2.json")
	code, _, errs = run(t, "", "scan", "manifest", "-f", root, "--deterministic", "--format", "json", "--out", nis2Baseline, "--profile", "nis2")
	if code != ExitFindings {
		t.Fatalf("nis2 baseline scan: exit %d stderr %s", code, errs)
	}
	if code, _, errs := run(t, "", "scan", "manifest", "-f", root, "--baseline", nis2Baseline); code != ExitUsage || !strings.Contains(errs, "profile nis2") {
		t.Fatalf("profile mismatch: code %d stderr %q", code, errs)
	}
}

func TestWaiversCheckCommand(t *testing.T) {
	t.Setenv("KSHIELD_NOW", "2026-12-01")
	wf := writeManifest(t, "w.yaml", waiverYAML)
	code, out, errs := run(t, "", "waivers", "check", wf)
	if code != ExitOK || errs != "" {
		t.Fatalf("exit %d stderr %q", code, errs)
	}
	for _, want := range []string{"2 entries", "entry 0: check KS-WL-001", "broad", "owner=ops", "0 days left", "entry 1: check KS-PRE-001"} {
		if !strings.Contains(out, want) {
			t.Errorf("output misses %q:\n%s", want, out)
		}
	}
	expired := writeManifest(t, "expired.yaml", `version: 1
waivers:
  - check: KS-WL-001
    reason: expired acceptance, kept for the audit trail
    owner: ops
    created: 2025-01-01
    expires: 2025-06-01
`)
	code, out, _ = run(t, "", "waivers", "check", expired)
	if code != ExitOK {
		t.Fatalf("expired entries are still a valid file: exit %d", code)
	}
	if !strings.Contains(out, "expired") {
		t.Errorf("output misses the expired note:\n%s", out)
	}
	if code, _, errs := run(t, "", "waivers", "check"); code != ExitUsage || errs == "" {
		t.Fatalf("missing file: code %d stderr %q", code, errs)
	}
	if code, _, _ := run(t, "", "waivers"); code != ExitUsage {
		t.Fatalf("bare waivers: code %d", code)
	}
	if code, _, _ := run(t, "", "waivers", "frobnicate"); code != ExitUsage {
		t.Fatalf("unknown subcommand: code %d", code)
	}
}

func TestFutureCreatedWaiverIsInputError(t *testing.T) {
	t.Setenv("KSHIELD_NOW", "2026-11-30")
	path := writeManifest(t, "vllm.yaml", rootVLLMDeployment)
	wf := writeManifest(t, "future.yaml", `version: 1
waivers:
  - check: KS-WL-001
    reason: accepted risk, reviewed by the team
    owner: ops
    created: 2035-01-01
    expires: 2035-12-31
`)
	for _, args := range [][]string{
		{"waivers", "check", wf},
		{"scan", "manifest", "-f", path, "--waivers", wf},
	} {
		if code, _, errs := run(t, "", args...); code != ExitUsage || !strings.Contains(errs, "is in the future") {
			t.Errorf("%v: code %d stderr %q", args, code, errs)
		}
	}
}

func TestSARIFOmitsAbsentFindings(t *testing.T) {
	root := writeManifest(t, "root.yaml", rootVLLMDeployment)
	clean := writeManifest(t, "clean.yaml", cleanVLLM)
	baseline := filepath.Join(t.TempDir(), "baseline.json")
	if code, _, errs := run(t, "", "scan", "manifest", "-f", root, "--deterministic", "--format", "json", "--out", baseline); code != ExitFindings {
		t.Fatalf("baseline scan: exit %d stderr %q", code, errs)
	}
	_, out, errs := run(t, "", "scan", "manifest", "-f", clean, "--deterministic", "--format", "sarif", "--baseline", baseline)
	var log struct {
		Runs []struct {
			Results []struct {
				BaselineState string `json:"baselineState"`
				Locations     []struct {
					PhysicalLocation *struct{} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(out), &log); err != nil {
		t.Fatalf("sarif: %v; stderr %q", err, errs)
	}
	for i, res := range log.Runs[0].Results {
		if res.BaselineState == "absent" {
			t.Errorf("result %d is absent: a fixed finding must not be uploaded as a result", i)
		}
		if len(res.Locations) == 0 || res.Locations[0].PhysicalLocation == nil {
			t.Errorf("result %d has no physicalLocation", i)
		}
	}
}
