package evidence

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWaiversInPack(t *testing.T) {
	key := testKey(1)
	data := []byte("version: 1\nwaivers:\n  - check: KS-WL-001\n    reason: accepted risk, reviewed by the team\n    owner: ops\n    created: 2026-11-01\n    expires: 2026-12-01\n")
	dir := filepath.Join(t.TempDir(), "pack")
	if err := Build(dir, toxicReport(t), Options{Key: key, WaiversName: WaiversFile, WaiversData: data}); err != nil {
		t.Fatal(err)
	}
	m, _ := readManifest(t, dir)
	found := false
	for _, f := range m.Files {
		if f.Path == WaiversFile {
			found = true
		}
	}
	if !found {
		t.Fatalf("manifest does not list %s: %+v", WaiversFile, m.Files)
	}
	got, err := os.ReadFile(filepath.Join(dir, WaiversFile))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(data) {
		t.Fatalf("pack copy of the waivers file differs:\n%s", got)
	}
	res, err := Verify(dir, pubOf(key))
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK() || res.Signature != SignatureValid {
		t.Fatalf("verify of a fresh pack: %+v", res)
	}
	if err := os.WriteFile(filepath.Join(dir, WaiversFile), []byte("version: 1\nwaivers: []\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err = Verify(dir, pubOf(key))
	if err != nil {
		t.Fatal(err)
	}
	if res.OK() {
		t.Fatal("verify passed after the waivers file was changed")
	}
	changed := false
	for _, name := range res.Changed {
		if name == WaiversFile {
			changed = true
		}
	}
	if !changed {
		t.Fatalf("changed list %v misses %s", res.Changed, WaiversFile)
	}
	if res.Signature != SignatureValid {
		t.Errorf("signature %s, the manifest itself is untouched", res.Signature)
	}
}
