package waivers

import (
	"strings"
	"testing"
)

func testSet(t *testing.T, data string) *Set {
	t.Helper()
	set, err := Parse("w.yaml", []byte(data))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return set
}

const matchEntries = `version: 1
waivers:
  - check: KS-WL-001
    namespace: "ai-*"
    kind: Deployment
    name: "qdrant*"
    reason: glob match, reviewed by the team
    owner: ops
    created: 2026-11-01
    expires: 2026-12-01
  - check: KS-WL-001
    namespace: "prod-*"
    kind: Deployment
    name: web
    reason: second glob match, reviewed by the team
    owner: ops
    created: 2026-11-01
    expires: 2026-12-01
  - check: DORA-CH2-001
    reason: display id match, reviewed by the team
    owner: ops
    created: 2026-11-01
    expires: 2026-12-01
  - check: KS-WL-002
    container: "sidecar*"
    reason: container match, reviewed by the team
    owner: ops
    created: 2026-11-01
    expires: 2026-12-01
  - check: KS-WL-003
    kind: Pod
    reason: never matches a deployment, reviewed by the team
    owner: ops
    created: 2026-11-01
    expires: 2026-12-01
`

func TestMatch(t *testing.T) {
	tests := []struct {
		name    string
		checkID string
		display string
		target  Target
		want    int
	}{
		{
			name:    "globs",
			checkID: "KS-WL-001",
			display: "DORA-CH2-001",
			target:  Target{Namespace: "ai-team", Kind: "Deployment", Name: "qdrant-2"},
			want:    0,
		},
		{
			name:    "glob namespace mismatch",
			checkID: "KS-WL-001",
			display: "DORA-CH2-099",
			target:  Target{Namespace: "kube-system", Kind: "Deployment", Name: "qdrant"},
			want:    -1,
		},
		{
			name:    "second entry",
			checkID: "KS-WL-001",
			display: "DORA-CH2-001",
			target:  Target{Namespace: "prod-2", Kind: "Deployment", Name: "web"},
			want:    1,
		},
		{
			name:    "name glob mismatch",
			checkID: "KS-WL-001",
			display: "DORA-CH2-099",
			target:  Target{Namespace: "ai-team", Kind: "Deployment", Name: "vllm"},
			want:    -1,
		},
		{
			name:    "display id broad entry wins over the check id kind entry",
			checkID: "KS-WL-003",
			display: "DORA-CH2-001",
			target:  Target{Namespace: "ai", Kind: "Deployment", Name: "vllm"},
			want:    2,
		},
		{
			name:    "kind mismatch",
			checkID: "KS-WL-003",
			display: "DORA-CH2-003",
			target:  Target{Namespace: "ai", Kind: "Deployment", Name: "x"},
			want:    -1,
		},
		{
			name:    "container glob",
			checkID: "KS-WL-002",
			display: "DORA-CH2-002",
			target:  Target{Namespace: "ai", Kind: "Deployment", Name: "x", Container: "sidecar-proxy"},
			want:    3,
		},
		{
			name:    "container mismatch",
			checkID: "KS-WL-002",
			display: "DORA-CH2-002",
			target:  Target{Namespace: "ai", Kind: "Deployment", Name: "x", Container: "main"},
			want:    -1,
		},
		{
			name:    "empty container of the finding against a set container",
			checkID: "KS-WL-002",
			display: "DORA-CH2-002",
			target:  Target{Namespace: "ai", Kind: "Deployment", Name: "x"},
			want:    -1,
		},
		{
			name:    "unknown check",
			checkID: "KS-AI-001",
			display: "DORA-CH2-010",
			target:  Target{Namespace: "ai", Kind: "Deployment", Name: "x"},
			want:    -1,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			set := testSet(t, matchEntries)
			idx, ok := Match(set, tc.checkID, tc.display, tc.target)
			if !ok && tc.want != -1 {
				t.Fatalf("no match, want entry %d", tc.want)
			}
			if ok && idx != tc.want {
				t.Fatalf("match entry %d, want %d", idx, tc.want)
			}
		})
	}
}

func TestBroad(t *testing.T) {
	tests := []struct {
		waiver Waiver
		want   bool
	}{
		{Waiver{Check: "KS-WL-001"}, true},
		{Waiver{Check: "KS-WL-001", Container: "x"}, true},
		{Waiver{Check: "KS-WL-001", Ticket: "SEC-1"}, true},
		{Waiver{Check: "KS-WL-001", Namespace: "*"}, false},
		{Waiver{Check: "KS-WL-001", Kind: "Deployment"}, false},
		{Waiver{Check: "KS-WL-001", Name: "x"}, false},
	}
	for _, tc := range tests {
		if got := tc.waiver.Broad(); got != tc.want {
			t.Errorf("%+v broad %v, want %v", tc.waiver, got, tc.want)
		}
	}
}

func TestBadGlobIsInputError(t *testing.T) {
	data := `version: 1
waivers:
  - check: KS-WL-001
    namespace: "[a-"
    reason: accepted risk, reviewed by the team
    owner: ops
    created: 2026-11-01
    expires: 2026-12-01
`
	_, err := Parse("w.yaml", []byte(data))
	if err == nil {
		t.Fatal("parse succeeded, want error")
	}
	if !strings.Contains(err.Error(), `namespace "[a-" is not a valid glob`) {
		t.Fatalf("error %q", err.Error())
	}
}
