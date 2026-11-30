package report

import (
	_ "embed"
	"fmt"
	"html/template"
	"io"
	"slices"
	"strings"

	"github.com/sv222/kshield/internal/htmlcheck"
	"github.com/sv222/kshield/internal/regtext"
)

//go:embed html.tmpl
var htmlSource string

var htmlTemplate = template.Must(template.New("html").Parse(htmlSource))

type htmlPage struct {
	Title      string
	Disclaimer string
	CSP        template.HTML
	R          *Report
	Inputs     []string
	Digests    []htmlDigest
	Namespace  string
	Cluster    *htmlCluster
	HasUnknown bool
	HasWaived  bool
	Note       string
	Checks     []htmlCheck
	Details    []htmlCheck
	Waivers    []htmlWaiver
	Baseline   string
}

type htmlWaiver struct {
	Entry   int
	Check   string
	Status  string
	Owner   string
	Expires string
	Ticket  string
	Reason  string
}

type htmlCluster struct {
	Context    string
	Server     string
	Namespaces string
	NodeProbe  string
}

type htmlDigest struct {
	Path   string
	SHA256 string
}

type htmlCheck struct {
	ID       string
	Display  string
	Title    string
	Severity string
	Verdict  string
	Class    string
	FixLabel string
	Anchor   string
	Refs     []htmlRef
	Findings []htmlFinding
}

type htmlRef struct {
	Label string
	Short string
	CELEX string
	URL   string
	Text  string
}

type htmlFinding struct {
	Verdict   string
	Class     string
	Object    string
	Group     string
	Container string
	Path      string
	Message   string
	Source    string
	Waiver    string
}

func WriteHTML(w io.Writer, r *Report) error {
	page, err := buildHTMLPage(r)
	if err != nil {
		return err
	}
	var b strings.Builder
	if err := htmlTemplate.Execute(&b, page); err != nil {
		return err
	}
	_, err = io.WriteString(w, b.String())
	return err
}

func buildHTMLPage(r *Report) (*htmlPage, error) {
	r = forDisplay(r)
	p := &htmlPage{
		Title:      r.Profile.Title,
		Disclaimer: Disclaimer,
		CSP:        template.HTML(htmlcheck.CSPMeta),
		R:          r,
		Namespace:  r.Scan.Namespace,
	}
	if p.Title == "" {
		p.Title = r.Profile.ID
	}
	if p.Namespace == "" {
		p.Namespace = "(not set)"
	}
	if noAIWorkloads(r) {
		p.Note = noAIWorkloadsNote
	}
	if c := r.Scan.Cluster; c != nil {
		p.Cluster = &htmlCluster{Context: c.Context, Server: c.Server, Namespaces: namespacesLabel(c), NodeProbe: nodeProbeLabel(c)}
	}
	p.HasUnknown = r.Summary.Unknown > 0
	p.HasWaived = r.Summary.Waived > 0
	if b := r.Baseline; b != nil {
		p.Baseline = fmt.Sprintf("%d new, %d unchanged, %d absent", b.New, b.Unchanged, len(b.Absent))
	}
	if w := r.Waivers; w != nil {
		for i, e := range w.Entries {
			status := "applied"
			switch {
			case slices.Contains(w.Expired, i):
				status = "expired"
			case slices.Contains(w.Unused, i):
				status = "unused"
			}
			if e.Broad {
				status += ", broad"
			}
			p.Waivers = append(p.Waivers, htmlWaiver{Entry: i, Check: e.Check, Status: status, Owner: e.Owner, Expires: e.Expires, Ticket: e.Ticket, Reason: e.Reason})
		}
	}
	for _, in := range r.Scan.Inputs {
		p.Inputs = append(p.Inputs, inputLabel(in))
	}
	for _, d := range r.Scan.InputDigests {
		p.Digests = append(p.Digests, htmlDigest{Path: inputLabel(d.Path), SHA256: d.SHA256})
	}
	for _, c := range r.Checks {
		hc := htmlCheck{
			ID:       c.ID,
			Display:  c.Display,
			Title:    c.Title,
			Severity: c.Severity,
			Verdict:  c.Verdict,
			Class:    verdictClass(c.Verdict),
			FixLabel: fixLabel(c),
			Anchor:   strings.ToLower(c.ID),
		}
		if c.Verdict == VerdictUnknown {
			p.HasUnknown = true
		}
		if len(c.Findings) > 0 {
			for _, ref := range c.Refs {
				ex, src, ok := regtext.Lookup(ref.ID)
				if !ok {
					return nil, fmt.Errorf("report: check %s: unknown ref %q", c.ID, ref.ID)
				}
				hc.Refs = append(hc.Refs, htmlRef{Label: ref.Label, Short: src.Short, CELEX: src.CELEX, URL: src.URL, Text: ex.Text})
			}
			for _, f := range c.Findings {
				hc.Findings = append(hc.Findings, htmlFindingOf(f))
				if f.Verdict == VerdictUnknown {
					p.HasUnknown = true
				}
			}
			p.Details = append(p.Details, hc)
		}
		p.Checks = append(p.Checks, hc)
	}
	return p, nil
}

func htmlFindingOf(f Finding) htmlFinding {
	hf := htmlFinding{
		Verdict:   f.Verdict,
		Class:     verdictClass(f.Verdict),
		Object:    f.Object.String(),
		Group:     f.Group,
		Container: f.Container,
		Path:      f.Path,
		Message:   f.Message,
	}
	if f.Source != nil {
		hf.Source = fmt.Sprintf("%s:%d", inputLabel(f.Source.File), f.Source.Line)
	}
	if f.Waiver != nil {
		hf.Waiver = fmt.Sprintf("%s until %s: %s", f.Waiver.Owner, f.Waiver.Expires, f.Waiver.Reason)
	}
	return hf
}

func inputLabel(path string) string {
	if path == "-" {
		return "- (stdin)"
	}
	return path
}

func verdictClass(v string) string {
	switch v {
	case VerdictFail:
		return "v-fail"
	case VerdictWarn:
		return "v-warn"
	case VerdictPass:
		return "v-pass"
	case VerdictInfo:
		return "v-info"
	case VerdictNA:
		return "v-na"
	case VerdictUnknown:
		return "v-unknown"
	case VerdictWaived:
		return "v-waived"
	}
	return "v-other"
}
