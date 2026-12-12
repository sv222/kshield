package test

import (
	"bytes"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/sv222/kshield/internal/cli"
)

type readmeBlock struct {
	lang string
	body string
}

func readmeBlocks(t *testing.T) []readmeBlock {
	t.Helper()
	data, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	var blocks []readmeBlock
	var cur *readmeBlock
	for _, line := range strings.Split(string(data), "\n") {
		switch {
		case cur == nil && strings.HasPrefix(line, "```"):
			cur = &readmeBlock{lang: strings.TrimPrefix(line, "```")}
		case cur != nil && line == "```":
			blocks = append(blocks, *cur)
			cur = nil
		case cur != nil:
			cur.body += line + "\n"
		}
	}
	return blocks
}

func runCLI(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := cli.Run(args, strings.NewReader(""), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func summaryLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		if strings.HasPrefix(line, "Summary: ") {
			return line
		}
	}
	return ""
}

func TestReadmeQuickstartMatches(t *testing.T) {
	t.Chdir("..")
	blocks := readmeBlocks(t)
	checked := 0
	for i, b := range blocks {
		cmd := strings.TrimSpace(b.body)
		if b.lang != "bash" || !strings.HasPrefix(cmd, "kshield scan manifest -f test/corpus/baseline/") || i+1 >= len(blocks) || blocks[i+1].lang != "text" {
			continue
		}
		wantSummary := summaryLine(blocks[i+1].body)
		if wantSummary == "" {
			t.Fatalf("README block after %q has no Summary line", cmd)
		}
		code, stdout, stderr := runCLI(strings.Fields(cmd)[1:]...)
		if got := summaryLine(stdout); got != wantSummary {
			t.Errorf("%s\nsummary %q, README says %q\nstderr: %s", cmd, got, wantSummary, stderr)
		}
		wantCode := 0
		if !strings.HasPrefix(wantSummary, "Summary: 0 FAIL") {
			wantCode = 1
		}
		if code != wantCode {
			t.Errorf("%s: exit %d, want %d", cmd, code, wantCode)
		}
		checked++
	}
	if checked != 2 {
		t.Fatalf("checked %d README quickstart commands, want 2", checked)
	}
}

func TestReadmeNis2QuickstartRuns(t *testing.T) {
	t.Chdir("..")
	code, stdout, stderr := runCLI("scan", "manifest", "-f", toxicInput, "--profile", "nis2")
	if code != cli.ExitFindings || !strings.Contains(stdout, "profile nis2 v1") || !strings.Contains(stdout, "NIS2-K8S-001") {
		t.Fatalf("exit %d\nstderr: %s\nstdout: %.400s", code, stderr, stdout)
	}
}

var readmeFlag = regexp.MustCompile(`(^|\s)(--[a-z][a-z0-9-]*)`)

func TestReadmeFlagsExist(t *testing.T) {
	t.Chdir("..")
	usage := map[string]string{}
	for _, sub := range [][]string{{"scan", "manifest"}, {"scan", "cluster"}, {"remediate"}} {
		_, stdout, stderr := runCLI(append(append([]string{}, sub...), "-h")...)
		usage[strings.Join(sub, " ")] = stdout + stderr
	}
	_, evOut, evErr := runCLI("evidence", "-h")
	usage["evidence"] = evOut + evErr
	seen := 0
	for _, b := range readmeBlocks(t) {
		if b.lang != "bash" {
			continue
		}
		for _, line := range strings.Split(b.body, "\n") {
			line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "- run: "))
			if !strings.HasPrefix(line, "kshield ") {
				continue
			}
			fields := strings.Fields(line)
			key := ""
			switch {
			case len(fields) > 2 && fields[1] == "scan":
				key = "scan " + fields[2]
			case len(fields) > 1 && (fields[1] == "remediate" || fields[1] == "evidence"):
				key = fields[1]
			default:
				continue
			}
			text, ok := usage[key]
			if !ok {
				continue
			}
			for _, m := range readmeFlag.FindAllStringSubmatch(line, -1) {
				seen++
				if !strings.Contains(text, m[2]) {
					t.Errorf("README command %q uses %s, which the usage of %q does not list", line, m[2], key)
				}
			}
		}
	}
	if seen < 20 {
		t.Fatalf("only %d README flags checked, the README parser found too few commands", seen)
	}
}

func TestReadmeInstallPinMatchesChangelog(t *testing.T) {
	t.Chdir("..")
	changelog, err := os.ReadFile("CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^## \[(\d+\.\d+\.\d+)\]`).FindSubmatch(changelog)
	if m == nil {
		t.Fatal("CHANGELOG.md has no released version")
	}
	want := string(m[1])
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	pins := regexp.MustCompile(`cmd/kshield@v(\d+\.\d+\.\d+)`).FindAllSubmatch(readme, -1)
	if len(pins) < 3 {
		t.Fatalf("README has %d go install pins, want at least 3", len(pins))
	}
	for _, p := range pins {
		if string(p[1]) != want {
			t.Errorf("README pins kshield v%s, the latest CHANGELOG release is %s", p[1], want)
		}
	}
	for _, p := range regexp.MustCompile(`(?m)^kshield (\d+\.\d+\.\d+) \|`).FindAllSubmatch(readme, -1) {
		if string(p[1]) != want {
			t.Errorf("README sample output says kshield %s, the latest CHANGELOG release is %s", p[1], want)
		}
	}
}
