package waivers

import (
	"strings"
	"testing"
)

func validEntry(extra string) string {
	return `
  - check: KS-WL-001
    namespace: ai-inference
    kind: Deployment
    name: qdrant
    container: qdrant
    reason: accepted risk, the image build is scheduled
    owner: platform-team
    created: 2026-11-01
    expires: 2027-04-01
    ticket: SEC-42
` + extra
}

func TestParseValid(t *testing.T) {
	data := `version: 1
waivers:` + validEntry("")
	set, err := Parse("w.yaml", []byte(data))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if set.Path != "w.yaml" {
		t.Errorf("path %q", set.Path)
	}
	if set.SHA256 == "" || len(set.SHA256) != 64 {
		t.Errorf("sha256 %q", set.SHA256)
	}
	if len(set.Waivers) != 1 {
		t.Fatalf("entries %d", len(set.Waivers))
	}
	w := set.Waivers[0]
	if w.Check != "KS-WL-001" || w.Namespace != "ai-inference" || w.Kind != "Deployment" || w.Name != "qdrant" ||
		w.Container != "qdrant" || w.Owner != "platform-team" || w.Created != "2026-11-01" ||
		w.Expires != "2027-04-01" || w.Ticket != "SEC-42" {
		t.Errorf("entry %+v", w)
	}
	if w.Reason != "accepted risk, the image build is scheduled" {
		t.Errorf("reason %q", w.Reason)
	}
}

func TestParseMinimal(t *testing.T) {
	data := `version: 1
waivers:
  - check: KS-WL-001
    reason: accepted risk, reviewed by the team
    owner: ops
    created: 2026-11-01
    expires: 2026-12-01
`
	set, err := Parse("w.yaml", []byte(data))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !set.Waivers[0].Broad() {
		t.Error("entry without namespace, kind and name is not broad")
	}
}

func TestParseEmptyList(t *testing.T) {
	data := "version: 1\nwaivers: []\n"
	set, err := Parse("w.yaml", []byte(data))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(set.Waivers) != 0 {
		t.Fatalf("entries %d", len(set.Waivers))
	}
}

func TestParseErrors(t *testing.T) {
	tests := []struct {
		name string
		data string
		want string
	}{
		{
			name: "unknown top level field",
			data: "version: 1\nwaivers: []\nextra: true\n",
			want: `json: unknown field "extra"`,
		},
		{
			name: "bad version",
			data: "version: 2\nwaivers: []\n",
			want: "waivers w.yaml: version 2, want 1",
		},
		{
			name: "missing version",
			data: "waivers: []\n",
			want: "waivers w.yaml: version 0, want 1",
		},
		{
			name: "unknown entry field",
			data: `version: 1
waivers:
  - check: KS-WL-001
    reason: accepted risk, reviewed by the team
    owner: ops
    created: 2026-11-01
    expires: 2026-12-01
    scope: all
`,
			want: `waivers w.yaml: entry 0: unknown field "scope"`,
		},
		{
			name: "missing check",
			data: `version: 1
waivers:
  - reason: accepted risk, reviewed by the team
    owner: ops
    created: 2026-11-01
    expires: 2026-12-01
`,
			want: "waivers w.yaml: entry 0: check is required",
		},
		{
			name: "short reason",
			data: `version: 1
waivers:
  - check: KS-WL-001
    reason: accepted
    owner: ops
    created: 2026-11-01
    expires: 2026-12-01
`,
			want: "waivers w.yaml: entry 0: reason must be at least 10 characters",
		},
		{
			name: "missing reason",
			data: `version: 1
waivers:
  - check: KS-WL-001
    owner: ops
    created: 2026-11-01
    expires: 2026-12-01
`,
			want: "waivers w.yaml: entry 0: reason must be at least 10 characters",
		},
		{
			name: "missing owner",
			data: `version: 1
waivers:
  - check: KS-WL-001
    reason: accepted risk, reviewed by the team
    created: 2026-11-01
    expires: 2026-12-01
`,
			want: "waivers w.yaml: entry 0: owner is required",
		},
		{
			name: "missing created",
			data: `version: 1
waivers:
  - check: KS-WL-001
    reason: accepted risk, reviewed by the team
    owner: ops
    expires: 2026-12-01
`,
			want: "waivers w.yaml: entry 0: created is required",
		},
		{
			name: "missing expires",
			data: `version: 1
waivers:
  - check: KS-WL-001
    reason: accepted risk, reviewed by the team
    owner: ops
    created: 2026-11-01
`,
			want: "waivers w.yaml: entry 0: expires is required",
		},
		{
			name: "bad created",
			data: `version: 1
waivers:
  - check: KS-WL-001
    reason: accepted risk, reviewed by the team
    owner: ops
    created: 2026-11-1
    expires: 2026-12-01
`,
			want: `waivers w.yaml: entry 0: created "2026-11-1" is not a 2006-01-02 date`,
		},
		{
			name: "bad expires",
			data: `version: 1
waivers:
  - check: KS-WL-001
    reason: accepted risk, reviewed by the team
    owner: ops
    created: 2026-11-01
    expires: tomorrow
`,
			want: `waivers w.yaml: entry 0: expires "tomorrow" is not a 2006-01-02 date`,
		},
		{
			name: "expires over 365 days",
			data: `version: 1
waivers:
  - check: KS-WL-001
    reason: accepted risk, reviewed by the team
    owner: ops
    created: 2026-11-01
    expires: 2027-11-03
`,
			want: "waivers w.yaml: entry 0: expires 2027-11-03 is more than 365 days after created 2026-11-01",
		},
		{
			name: "expires at 365 days is valid",
			data: `version: 1
waivers:
  - check: KS-WL-001
    reason: accepted risk, reviewed by the team
    owner: ops
    created: 2026-11-01
    expires: 2027-11-01
`,
			want: "",
		},
		{
			name: "number field",
			data: `version: 1
waivers:
  - check: 42
    reason: accepted risk, reviewed by the team
    owner: ops
    created: 2026-11-01
    expires: 2026-12-01
`,
			want: `waivers w.yaml: entry 0: field "check" must be a string`,
		},
		{
			name: "second entry",
			data: `version: 1
waivers:
  - check: KS-WL-001
    reason: accepted risk, reviewed by the team
    owner: ops
    created: 2026-11-01
    expires: 2026-12-01
  - check: KS-WL-002
    reason: accepted risk, reviewed by the team
    owner: ops
    created: 2026-11-01
    expires: 2026-99-01
`,
			want: `waivers w.yaml: entry 1: expires "2026-99-01" is not a 2006-01-02 date`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse("w.yaml", []byte(tc.data))
			if tc.want == "" {
				if err != nil {
					t.Fatalf("parse: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("parse succeeded, want error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q, want it to hold %q", err.Error(), tc.want)
			}
		})
	}
}
