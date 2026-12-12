package remediate

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sv222/kshield/internal/load"
)

func loadRef(apiVersion, kind, ns, name string) load.ObjectRef {
	return load.ObjectRef{APIVersion: apiVersion, Kind: kind, Namespace: ns, Name: name}
}

func evilDeployment(name string) string {
	return fmt.Sprintf(`apiVersion: apps/v1
kind: Deployment
metadata:
  name: %q
  namespace: ai-inference
spec:
  selector:
    matchLabels:
      app: vllm
  template:
    metadata:
      labels:
        app: vllm
    spec:
      containers:
      - name: vllm
        image: vllm/vllm-openai:v0.31.0
        args: ["serve", "/models/m", "--port", "8000"]
        volumeMounts:
        - name: shm
          mountPath: /dev/shm
      volumes:
      - name: shm
        hostPath:
          path: /dev/shm
`, name)
}

func TestPatchFileNameStaysInPatchDir(t *testing.T) {
	names := []string{
		"x/../../../../tmp/y",
		"../../etc/passwd",
		"/etc/cron.d/evil",
		`..\..\evil`,
		"a\x00b",
		strings.Repeat("a", 300),
		strings.Repeat("a/", 200),
		"..",
		".",
		"",
		"C:\\Windows\\win.ini",
	}
	for _, n := range names {
		ref := loadRef("apps/v1", "Deployment", "ns", n)
		got := patchFileName(ref)
		if !strings.HasPrefix(got, Dir6902+"/") {
			t.Errorf("%q: %q is outside %s", n, got, Dir6902)
		}
		base := strings.TrimPrefix(got, Dir6902+"/")
		if strings.ContainsAny(base, "/\\\x00") || base == "." || base == ".." || len(base) > 200 {
			t.Errorf("%q: unsafe file name %q", n, base)
		}
		if !filepath.IsLocal(filepath.FromSlash(got)) {
			t.Errorf("%q: %q is not local", n, got)
		}
	}
}

func TestPatchFileNameStaysUnique(t *testing.T) {
	a := patchFileName(loadRef("apps/v1", "Deployment", "ns", "a/b"))
	b := patchFileName(loadRef("apps/v1", "Deployment", "ns", "a_b"))
	c := patchFileName(loadRef("apps/v1", "Deployment", "ns", "a?b"))
	if a == b || a == c || b == c {
		t.Errorf("names collide: %q %q %q", a, b, c)
	}
	if got, want := patchFileName(loadRef("apps/v1", "Deployment", "ns", "vllm")), Dir6902+"/apps_Deployment_ns_vllm.yaml"; got != want {
		t.Errorf("plain name = %q, want %q", got, want)
	}
}

func TestRemediateEvilNameWritesInsideOut(t *testing.T) {
	cases := []string{
		"x/../../../../../../../../tmp/ks-pwn-marker",
		"/tmp/ks-pwn-abs",
		"a\x00b",
		strings.Repeat("n", 400),
	}
	for i, n := range cases {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			p := writeInput(t, evilDeployment(n))
			b, err := Run(Options{ScanJSON: scanJSON(t, "ai-inference", p), Inputs: []string{p}, Namespace: "ai-inference"})
			if err != nil {
				t.Fatal(err)
			}
			var patch bool
			for name := range b.Files {
				if strings.HasPrefix(name, Dir6902+"/") {
					patch = true
				}
				if !filepath.IsLocal(filepath.FromSlash(name)) || path.Clean(name) != name {
					t.Errorf("unsafe bundle file %q", name)
				}
			}
			if !patch {
				t.Fatalf("no 6902 patch in %v", fileNames(b))
			}
			root := t.TempDir()
			out := filepath.Join(root, "out")
			if err := Write(out, b); err != nil {
				t.Fatal(err)
			}
			entries, err := os.ReadDir(root)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 1 || entries[0].Name() != "out" {
				t.Errorf("Write left extra entries in %s: %v", root, entries)
			}
		})
	}
}

func TestWriteRefusesEscapingNames(t *testing.T) {
	for _, name := range []string{"../escape.yaml", "a/../../escape.yaml", "/abs.yaml", "a\x00b.yaml", `..\escape.yaml`} {
		root := t.TempDir()
		out := filepath.Join(root, "sub", "out")
		if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
			t.Fatal(err)
		}
		err := Write(out, &Bundle{Files: map[string][]byte{name: []byte("x")}})
		if err == nil {
			t.Errorf("%q: Write must fail", name)
		}
		var found []string
		_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				found = append(found, p)
			}
			return nil
		})
		if len(found) != 0 {
			t.Errorf("%q: files written: %v", name, found)
		}
	}
}

func TestRemediateGenerateNameObject(t *testing.T) {
	in := strings.Replace(evilDeployment("placeholder"), `name: "placeholder"`, `generateName: vllm-`, 1)
	p := writeInput(t, in)
	b, err := Run(Options{ScanJSON: scanJSON(t, "ai-inference", p), Inputs: []string{p}, Namespace: "ai-inference"})
	if err != nil {
		t.Fatal(err)
	}
	for name := range b.Files {
		if strings.HasPrefix(name, Dir6902+"/") {
			t.Errorf("patch %s for an object without a name", name)
		}
	}
	buildBundle(t, b)
	for _, it := range remediation(t, b).Items {
		if it.Action == ActionPatch {
			t.Errorf("%s: patch action for an object without a name", it.Check)
		}
	}
}
