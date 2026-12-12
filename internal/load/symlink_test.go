package load

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadSymlinkedDir(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	cm := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: demo\n"
	if err := os.WriteFile(filepath.Join(real, "cm.yaml"), []byte(cm), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlink: %v", err)
	}
	objs, err := Read([]string{link}, Options{DefaultNamespace: "default"})
	if err != nil {
		t.Fatal(err)
	}
	if len(objs) != 1 || objs[0].Ref.Name != "demo" {
		t.Fatalf("objects: %v", refStrings(objs))
	}
}
