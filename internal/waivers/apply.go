package waivers

import (
	"fmt"
	"os"
	"time"

	"github.com/sv222/kshield/internal/report"
)

func Now() (time.Time, error) {
	if v := os.Getenv("KSHIELD_NOW"); v != "" {
		t, err := time.Parse(DateLayout, v)
		if err != nil {
			return time.Time{}, fmt.Errorf("KSHIELD_NOW %q is not a %s date", v, DateLayout)
		}
		return t, nil
	}
	return time.Now(), nil
}

func DateUTC(t time.Time) time.Time {
	u := t.UTC()
	return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
}

func DaysLeft(expires string, now time.Time) (int, error) {
	exp, err := time.Parse(DateLayout, expires)
	if err != nil {
		return 0, fmt.Errorf("expires %q is not a %s date", expires, DateLayout)
	}
	return int(DateUTC(exp).Sub(DateUTC(now)).Hours() / 24), nil
}

func (w Waiver) expired(now time.Time) bool {
	exp, err := time.Parse(DateLayout, w.Expires)
	return err != nil || DateUTC(now).After(DateUTC(exp))
}

type Outcome struct {
	Applied int
	Expired []int
	Unused  []int
	Broad   []int
}

func Apply(set *Set, r *report.Report, now time.Time) Outcome {
	var out Outcome
	matched := make([]bool, len(set.Waivers))
	expired := make([]bool, len(set.Waivers))
	for i := range set.Waivers {
		expired[i] = set.Waivers[i].expired(now)
	}
	for ci := range r.Checks {
		c := &r.Checks[ci]
		for fi := range c.Findings {
			f := &c.Findings[fi]
			if f.Verdict != report.VerdictFail && f.Verdict != report.VerdictWarn {
				continue
			}
			idx, ok := Match(set, c.ID, c.Display, Target{
				Namespace: f.Object.Namespace,
				Kind:      f.Object.Kind,
				Name:      f.Object.Name,
				Container: f.Container,
			})
			if !ok {
				continue
			}
			matched[idx] = true
			if expired[idx] {
				continue
			}
			w := set.Waivers[idx]
			original := f.Verdict
			f.Verdict = report.VerdictWaived
			f.Waiver = &report.WaiverMark{
				Index:          idx,
				Reason:         w.Reason,
				Owner:          w.Owner,
				Expires:        w.Expires,
				Ticket:         w.Ticket,
				OriginalStatus: original,
			}
			out.Applied++
		}
		c.Verdict = checkVerdict(c)
	}
	r.Summary = summarize(r.Checks, r.Summary.Incomplete)
	for i := range set.Waivers {
		if set.Waivers[i].Broad() {
			out.Broad = append(out.Broad, i)
		}
		switch {
		case expired[i]:
			out.Expired = append(out.Expired, i)
		case !matched[i]:
			out.Unused = append(out.Unused, i)
		}
	}
	entries := make([]report.WaiverEntry, len(set.Waivers))
	for i, w := range set.Waivers {
		entries[i] = report.WaiverEntry{Check: w.Check, Owner: w.Owner, Expires: w.Expires, Ticket: w.Ticket, Reason: w.Reason, Broad: w.Broad()}
	}
	r.Waivers = &report.WaiversInfo{
		File:    set.Path,
		SHA256:  set.SHA256,
		Applied: out.Applied,
		Expired: out.Expired,
		Unused:  out.Unused,
		Broad:   out.Broad,
		Entries: entries,
	}
	return out
}

func checkVerdict(c *report.CheckResult) string {
	if len(c.Findings) == 0 {
		return c.Verdict
	}
	worst := report.VerdictPass
	any := false
	for _, f := range c.Findings {
		if f.Waiver != nil {
			continue
		}
		any = true
		if rank(f.Verdict) > rank(worst) {
			worst = f.Verdict
		}
	}
	if !any {
		return report.VerdictWaived
	}
	return worst
}

func rank(verdict string) int {
	switch verdict {
	case report.VerdictFail:
		return 4
	case report.VerdictUnknown:
		return 3
	case report.VerdictWarn:
		return 2
	case report.VerdictInfo, report.VerdictWaived:
		return 1
	}
	return 0
}

func summarize(cs []report.CheckResult, incomplete bool) report.Summary {
	var s report.Summary
	for _, c := range cs {
		switch c.Verdict {
		case report.VerdictFail:
			s.Fail++
		case report.VerdictWarn:
			s.Warn++
		case report.VerdictInfo:
			s.Info++
		case report.VerdictPass:
			s.Pass++
		case report.VerdictNA:
			s.NA++
		case report.VerdictUnknown:
			s.Unknown++
		case report.VerdictWaived:
			s.Waived++
		}
	}
	s.Incomplete = incomplete
	return s
}
