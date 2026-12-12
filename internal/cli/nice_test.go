package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSubcommandHelp(t *testing.T) {
	for _, cmd := range []string{"evidence", "waivers", "checks", "profiles"} {
		for _, flag := range []string{"-h", "--help"} {
			code, out, errs := run(t, "", cmd, flag)
			if code != ExitOK || errs != "" || !strings.Contains(out, "usage") {
				t.Errorf("%s %s: code=%d stdout=%q stderr=%q", cmd, flag, code, out, errs)
			}
		}
	}
}

func TestOutCreatesMissingDir(t *testing.T) {
	path := writeManifest(t, "in.yaml", cleanVLLM)
	dest := filepath.Join(t.TempDir(), "reports", "x", "report.json")
	code, _, errs := run(t, "", "scan", "manifest", "-f", path, "--format", "json", "--out", dest)
	if code != ExitOK || errs != "" {
		t.Fatalf("code=%d stderr=%q", code, errs)
	}
	if _, err := os.Stat(dest); err != nil {
		t.Fatal(err)
	}
}

func TestEvidenceCreatesMissingParent(t *testing.T) {
	path := writeManifest(t, "in.yaml", cleanVLLM)
	dest := filepath.Join(t.TempDir(), "a", "b", "pack")
	code, _, errs := run(t, "", "scan", "manifest", "-f", path, "--evidence", dest)
	if code != ExitOK || errs != "" {
		t.Fatalf("code=%d stderr=%q", code, errs)
	}
	if _, err := os.Stat(filepath.Join(dest, "manifest.json")); err != nil {
		t.Fatal(err)
	}
}

func TestKeygenCreatesMissingDir(t *testing.T) {
	prefix := filepath.Join(t.TempDir(), "keys", "sub", "sign")
	code, _, errs := run(t, "", "evidence", "keygen", "--out", prefix)
	if code != ExitOK || errs != "" {
		t.Fatalf("code=%d stderr=%q", code, errs)
	}
	for _, ext := range []string{".key", ".pub"} {
		if _, err := os.Stat(prefix + ext); err != nil {
			t.Fatal(err)
		}
	}
}
