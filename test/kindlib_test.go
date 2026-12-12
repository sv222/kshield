package test

import (
	"os/exec"
	"strings"
	"testing"
)

func TestKindTestIgnoresForeignContainers(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not found")
	}
	cases := []struct {
		name          string
		before, after string
		want          string
	}{
		{"foreign gone", "gblr-busy\nkshield-a-control-plane", "kshield-a-control-plane", ""},
		{"own gone", "gblr-busy\nkshield-a-control-plane", "gblr-busy", "kshield-a-control-plane"},
		{"nothing gone", "x\nkshield-a", "x\nkshield-a", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(bash, "-c", `. scripts/kind-lib.sh; lost_own_containers "$1" "$2"`, "bash", tc.before, tc.after)
			cmd.Dir = ".."
			out, err := cmd.Output()
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.TrimSpace(string(out)); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}
