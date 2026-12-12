package test

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sv222/kshield/internal/cli"
	"github.com/sv222/kshield/internal/pdftext"
	"github.com/sv222/kshield/internal/report"
	"github.com/sv222/kshield/internal/waivers"
)

var update = flag.Bool("update", false, "rewrite the golden files")

const toxicInput = "test/corpus/baseline/toxic/input.yaml"

func TestToxicGolden(t *testing.T) {
	t.Chdir("..")
	for _, tc := range []struct{ format, golden string }{
		{"text", "test/golden/toxic.txt"},
		{"json", "test/golden/toxic.json"},
	} {
		t.Run(tc.format, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			args := []string{"scan", "manifest", "-f", toxicInput, "-n", "ai-inference", "--deterministic", "--format", tc.format}
			code := cli.Run(args, nil, &stdout, &stderr)
			if code != cli.ExitFindings {
				t.Fatalf("exit code %d, want %d; stderr: %s", code, cli.ExitFindings, stderr.String())
			}
			if stderr.Len() > 0 {
				t.Fatalf("unexpected stderr: %s", stderr.String())
			}
			if *update {
				if err := os.MkdirAll(filepath.Dir(tc.golden), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(tc.golden, stdout.Bytes(), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(tc.golden)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(stdout.Bytes(), want) {
				line, w, g := firstDiff(want, stdout.Bytes())
				t.Errorf("%s output differs from %s at line %d (run with -update and review the diff)\nwant: %q\ngot:  %q", tc.format, tc.golden, line, w, g)
			}
		})
	}
}

func TestToxicNis2Golden(t *testing.T) {
	t.Chdir("..")
	for _, tc := range []struct{ format, golden string }{
		{"text", "test/golden/toxic-nis2.txt"},
		{"json", "test/golden/toxic-nis2.json"},
		{"html", "test/golden/toxic-nis2.html"},
		{"sarif", "test/golden/toxic-nis2.sarif"},
	} {
		t.Run(tc.format, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			args := []string{"scan", "manifest", "-f", toxicInput, "-n", "ai-inference", "--deterministic", "--format", tc.format, "--profile", "nis2"}
			code := cli.Run(args, nil, &stdout, &stderr)
			if code != cli.ExitFindings {
				t.Fatalf("exit code %d, want %d; stderr: %s", code, cli.ExitFindings, stderr.String())
			}
			if stderr.Len() > 0 {
				t.Fatalf("unexpected stderr: %s", stderr.String())
			}
			if *update {
				if err := os.MkdirAll(filepath.Dir(tc.golden), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(tc.golden, stdout.Bytes(), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(tc.golden)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(stdout.Bytes(), want) {
				line, w, g := firstDiff(want, stdout.Bytes())
				t.Errorf("%s output differs from %s at line %d (run with -update and review the diff)\nwant: %q\ngot:  %q", tc.format, tc.golden, line, w, g)
			}
		})
	}
}

func TestProfileNamesDoNotLeak(t *testing.T) {
	t.Chdir("..")
	for _, tc := range []struct{ profile, absent, present string }{
		{profile: "nis2", absent: "DORA", present: "NIS2-K8S-001"},
		{profile: "dora", absent: "NIS2", present: "DORA-CH2-001"},
	} {
		t.Run(tc.profile, func(t *testing.T) {
			for _, format := range []string{"text", "json", "html", "sarif"} {
				var stdout, stderr bytes.Buffer
				args := []string{"scan", "manifest", "-f", toxicInput, "-n", "ai-inference", "--deterministic", "--format", format, "--profile", tc.profile, "--fail-on", "never"}
				code := cli.Run(args, nil, &stdout, &stderr)
				if code != cli.ExitOK || stderr.Len() > 0 {
					t.Fatalf("%s: exit %d stderr %s", format, code, stderr.String())
				}
				if !strings.Contains(stdout.String(), tc.present) {
					t.Errorf("%s: output misses %s", format, tc.present)
				}
				if strings.Contains(stdout.String(), tc.absent) {
					t.Errorf("%s: output of a %s scan contains %s", format, tc.profile, tc.absent)
				}
			}
			pdf := filepath.Join(t.TempDir(), "report.pdf")
			var stdout, stderr bytes.Buffer
			args := []string{"scan", "manifest", "-f", toxicInput, "-n", "ai-inference", "--deterministic", "--format", "pdf", "--profile", tc.profile, "--fail-on", "never", "--out", pdf}
			if code := cli.Run(args, nil, &stdout, &stderr); code != cli.ExitOK || stderr.Len() > 0 {
				t.Fatalf("pdf: exit %d stderr %s", code, stderr.String())
			}
			raw, err := os.ReadFile(pdf)
			if err != nil {
				t.Fatal(err)
			}
			pages, err := pdftext.Extract(raw)
			if err != nil {
				t.Fatal(err)
			}
			text := strings.Join(pages, "\n")
			if !strings.Contains(text, tc.present) {
				t.Errorf("pdf: text misses %s", tc.present)
			}
			if strings.Contains(text, tc.absent) {
				t.Errorf("pdf: text of a %s scan contains %s", tc.profile, tc.absent)
			}
		})
	}
}

func firstDiff(want, got []byte) (int, string, string) {
	wl := strings.Split(string(want), "\n")
	gl := strings.Split(string(got), "\n")
	for i := range max(len(wl), len(gl)) {
		w, g := lineAt(wl, i), lineAt(gl, i)
		if w != g {
			return i + 1, w, g
		}
	}
	return 0, "", ""
}

func lineAt(lines []string, i int) string {
	if i < len(lines) {
		return lines[i]
	}
	return "<EOF>"
}

const waiversFile = "examples/waivers/.kshield-waivers.yaml"

func TestToxicWaivedGolden(t *testing.T) {
	fixNow(t, "2026-12-01")
	t.Chdir("..")
	for _, tc := range []struct{ format, profile, golden string }{
		{"text", "dora", "test/golden/toxic-waived.txt"},
		{"json", "dora", "test/golden/toxic-waived.json"},
		{"text", "nis2", "test/golden/toxic-nis2-waived.txt"},
		{"json", "nis2", "test/golden/toxic-nis2-waived.json"},
		{"html", "nis2", "test/golden/toxic-nis2-waived.html"},
		{"sarif", "nis2", "test/golden/toxic-nis2-waived.sarif"},
	} {
		t.Run(tc.profile+"/"+tc.format, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			args := []string{"scan", "manifest", "-f", toxicInput, "-n", "ai-inference", "--deterministic", "--format", tc.format, "--profile", tc.profile, "--waivers", waiversFile}
			code := cli.Run(args, nil, &stdout, &stderr)
			if code != cli.ExitFindings {
				t.Fatalf("exit code %d, want %d; stderr: %s", code, cli.ExitFindings, stderr.String())
			}
			if stderr.Len() > 0 {
				t.Fatalf("unexpected stderr: %s", stderr.String())
			}
			if *update {
				if err := os.MkdirAll(filepath.Dir(tc.golden), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(tc.golden, stdout.Bytes(), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(tc.golden)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(stdout.Bytes(), want) {
				line, w, g := firstDiff(want, stdout.Bytes())
				t.Errorf("%s output differs from %s at line %d (run with -update and review the diff)\nwant: %q\ngot:  %q", tc.format, tc.golden, line, w, g)
			}
		})
	}
}

func TestToxicWaivedPDF(t *testing.T) {
	fixNow(t, "2026-12-01")
	t.Chdir("..")
	pdf := filepath.Join(t.TempDir(), "waived.pdf")
	var stdout, stderr bytes.Buffer
	args := []string{"scan", "manifest", "-f", toxicInput, "-n", "ai-inference", "--deterministic", "--format", "pdf", "--out", pdf, "--waivers", waiversFile}
	if code := cli.Run(args, nil, &stdout, &stderr); code != cli.ExitFindings {
		t.Fatalf("exit code %d; stderr: %s", code, stderr.String())
	}
	raw, err := os.ReadFile(pdf)
	if err != nil {
		t.Fatal(err)
	}
	pages, err := pdftext.Extract(raw)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(pages, "\n")
	for _, want := range []string{"WAIVED", "Waivers", "platform-team until 2027-06-01", "broad"} {
		if !strings.Contains(text, want) {
			t.Errorf("pdf text misses %q", want)
		}
	}
}

func TestToxicWaivedSARIF(t *testing.T) {
	fixNow(t, "2026-12-01")
	t.Chdir("..")
	var stdout, stderr bytes.Buffer
	args := []string{"scan", "manifest", "-f", toxicInput, "-n", "ai-inference", "--deterministic", "--format", "sarif", "--waivers", waiversFile}
	if code := cli.Run(args, nil, &stdout, &stderr); code != cli.ExitFindings {
		t.Fatalf("exit code %d; stderr: %s", code, stderr.String())
	}
	var log struct {
		Runs []struct {
			Results []struct {
				RuleID       string `json:"ruleId"`
				Level        string `json:"level"`
				Suppressions []struct {
					Kind          string `json:"kind"`
					Status        string `json:"status"`
					Justification string `json:"justification"`
				} `json:"suppressions"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	suppressed := 0
	for _, r := range log.Runs[0].Results {
		if len(r.Suppressions) == 0 {
			continue
		}
		suppressed++
		s := r.Suppressions[0]
		if s.Kind != "external" || s.Status != "accepted" || s.Justification == "" {
			t.Errorf("suppression of %s: %+v", r.RuleID, s)
		}
		if r.Level != "error" && r.Level != "warning" {
			t.Errorf("suppressed result of %s has level %q", r.RuleID, r.Level)
		}
	}
	if suppressed != 4 {
		t.Errorf("suppressed results %d, want 4", suppressed)
	}
}

func TestToxicBaselineGolden(t *testing.T) {
	t.Chdir("..")
	dir := t.TempDir()
	baselinePath := filepath.Join(dir, "baseline.json")
	var stdout, stderr bytes.Buffer
	args := []string{"scan", "manifest", "-f", toxicInput, "-n", "ai-inference", "--deterministic", "--format", "json", "--out", baselinePath}
	if code := cli.Run(args, nil, &stdout, &stderr); code != cli.ExitFindings {
		t.Fatalf("baseline scan exit code %d; stderr: %s", code, stderr.String())
	}
	raw, err := os.ReadFile(toxicInput)
	if err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(string(raw),
		"image: qdrant/qdrant:v1.19.2\n",
		"image: qdrant/qdrant:v1.19.2\n          securityContext:\n            runAsNonRoot: true\n            runAsUser: 1000\n", 1)
	if changed == string(raw) {
		t.Fatal("the input change did not apply")
	}
	for _, tc := range []struct{ format, golden string }{
		{"text", "test/golden/toxic-baseline.txt"},
		{"sarif", "test/golden/toxic-baseline.sarif"},
	} {
		t.Run(tc.format, func(t *testing.T) {
			var out, errs bytes.Buffer
			args := []string{"scan", "manifest", "-f", "-", "-n", "ai-inference", "--deterministic", "--format", tc.format, "--baseline", baselinePath}
			code := cli.Run(args, strings.NewReader(changed), &out, &errs)
			if code != cli.ExitFindings {
				t.Fatalf("exit code %d, want %d; stderr: %s", code, cli.ExitFindings, errs.String())
			}
			if errs.Len() > 0 {
				t.Fatalf("unexpected stderr: %s", errs.String())
			}
			if *update {
				if err := os.WriteFile(tc.golden, out.Bytes(), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(tc.golden)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(out.Bytes(), want) {
				line, w, g := firstDiff(want, out.Bytes())
				t.Errorf("%s output differs from %s at line %d (run with -update and review the diff)\nwant: %q\ngot:  %q", tc.format, tc.golden, line, w, g)
			}
		})
	}
	t.Run("json", func(t *testing.T) {
		var out, errs bytes.Buffer
		args := []string{"scan", "manifest", "-f", "-", "-n", "ai-inference", "--deterministic", "--format", "json", "--baseline", baselinePath}
		code := cli.Run(args, strings.NewReader(changed), &out, &errs)
		if code != cli.ExitFindings {
			t.Fatalf("exit code %d; stderr: %s", code, errs.String())
		}
		var r report.Report
		if err := json.Unmarshal(out.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		if r.Baseline == nil {
			t.Fatal("report has no baseline info")
		}
		if r.Baseline.New != 0 {
			t.Errorf("new %d, want 0", r.Baseline.New)
		}
		if r.Baseline.Unchanged == 0 {
			t.Errorf("unchanged %d, want more than 0", r.Baseline.Unchanged)
		}
		absent := 0
		for _, a := range r.Baseline.Absent {
			if a.Check == "KS-WL-001" {
				absent++
			}
		}
		if absent == 0 {
			t.Errorf("no absent KS-WL-001 finding in %v", r.Baseline.Absent)
		}
		for _, c := range r.Checks {
			for _, f := range c.Findings {
				if f.Waiver != nil {
					t.Errorf("finding %+v has a waiver without a waivers file", f)
				}
				if f.Baseline == "" {
					t.Errorf("finding %+v has no baseline state", f)
				}
			}
		}
	})
	t.Run("fail-on-new", func(t *testing.T) {
		var out, errs bytes.Buffer
		args := []string{"scan", "manifest", "-f", "-", "-n", "ai-inference", "--deterministic", "--format", "json", "--baseline", baselinePath, "--fail-on-new"}
		code := cli.Run(args, strings.NewReader(changed), &out, &errs)
		if code != cli.ExitOK {
			t.Fatalf("exit code %d, want 0 when no finding is new; stderr: %s", code, errs.String())
		}
		var r report.Report
		if err := json.Unmarshal(out.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		if r.Summary.Fail == 0 {
			t.Fatal("the changed input has no FAIL findings, the test scenario is broken")
		}
	})
}

func fixNow(t *testing.T, date string) {
	t.Helper()
	day, err := time.Parse(waivers.DateLayout, date)
	if err != nil {
		t.Fatal(err)
	}
	old := waivers.Clock
	t.Cleanup(func() { waivers.Clock = old })
	waivers.Clock = func() time.Time { return day }
}
