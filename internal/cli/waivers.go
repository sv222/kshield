package cli

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"

	"github.com/sv222/kshield/internal/report"
	"github.com/sv222/kshield/internal/waivers"
)

const waiversUsage = `usage: kshield waivers check <file>

check exit codes: 0 valid, 2 invalid.
`

func runWaivers(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		write(stderr, "kshield: waivers: missing subcommand (check)\n\n"+waiversUsage)
		return ExitUsage
	}
	switch args[0] {
	case "check":
		return waiversCheck(args[1:], stdout, stderr)
	}
	write(stderr, fmt.Sprintf("kshield: waivers: unknown subcommand %q\n\n%s", args[0], waiversUsage))
	return ExitUsage
}

func waiversCheck(args []string, stdout, stderr io.Writer) int {
	switch {
	case len(args) == 0:
		return usageError(stderr, "waivers check needs a waivers file")
	case len(args) > 1:
		return usageError(stderr, "unexpected argument %q", args[1])
	}
	set, err := waivers.Load(args[0])
	if err != nil {
		return usageError(stderr, "%v", err)
	}
	now, err := waivers.Now()
	if err != nil {
		return usageError(stderr, "%v", err)
	}
	if err := set.CheckCreated(now); err != nil {
		return usageError(stderr, "%v", err)
	}
	_, _ = fmt.Fprintf(stdout, "waivers %s: version %d, %d entries\n", args[0], waivers.Version, len(set.Waivers))
	for i, w := range set.Waivers {
		scope := "broad"
		if !w.Broad() {
			scope = fmt.Sprintf("namespace=%s kind=%s name=%s container=%s", orStar(w.Namespace), orStar(w.Kind), orStar(w.Name), orStar(w.Container))
		}
		days, err := waivers.DaysLeft(w.Expires, now)
		left := "expired"
		if err == nil && days >= 0 {
			left = fmt.Sprintf("%d days left", days)
		}
		ticket := ""
		if w.Ticket != "" {
			ticket = " ticket=" + w.Ticket
		}
		_, _ = fmt.Fprintf(stdout, "entry %d: check %s %s owner=%s created=%s expires=%s (%s)%s\n", i, w.Check, scope, w.Owner, w.Created, w.Expires, left, ticket)
	}
	return ExitOK
}

func orStar(s string) string {
	if s == "" {
		return "*"
	}
	return s
}

type waiverScanFlags struct {
	file      string
	none      bool
	strict    bool
	baseline  string
	failOnNew bool
}

func addWaiverFlags(fs *flag.FlagSet, f *waiverScanFlags) {
	fs.StringVar(&f.file, "waivers", "", "waivers file (default: "+waivers.DefaultFile+" in the current directory when it exists)")
	fs.BoolVar(&f.none, "no-waivers", false, "do not read "+waivers.DefaultFile+" from the current directory")
	fs.BoolVar(&f.strict, "strict-waivers", false, "expired or unused waivers are an input error")
	fs.StringVar(&f.baseline, "baseline", "", "scan.json of an earlier scan to mark findings as new or unchanged")
	fs.BoolVar(&f.failOnNew, "fail-on-new", false, "with --baseline, count only new findings for the exit code")
}

func (f *waiverScanFlags) validate() error {
	switch {
	case f.none && f.file != "":
		return errors.New("--waivers and --no-waivers cannot be used together")
	case f.failOnNew && f.baseline == "":
		return errors.New("--fail-on-new needs --baseline")
	}
	return nil
}

type waiverLoad struct {
	data []byte
}

func (f *waiverScanFlags) apply(r *report.Report, stderr io.Writer) (*waiverLoad, int) {
	if f.none {
		return nil, ExitOK
	}
	path, data := f.file, []byte(nil)
	var err error
	if path == "" {
		path = waivers.DefaultFile
		data, err = os.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ExitOK
		}
		if err != nil {
			return nil, usageError(stderr, "%v", err)
		}
		write(stderr, "kshield: using waivers file "+path+"\n")
	} else {
		data, err = os.ReadFile(path)
		if err != nil {
			return nil, usageError(stderr, "%v", err)
		}
	}
	set, err := waivers.Parse(path, data)
	if err != nil {
		return nil, usageError(stderr, "%v", err)
	}
	now, err := waivers.Now()
	if err != nil {
		return nil, usageError(stderr, "%v", err)
	}
	if err := set.CheckCreated(now); err != nil {
		return nil, usageError(stderr, "%v", err)
	}
	waivers.Apply(set, r, now)
	if f.strict && (len(r.Waivers.Expired) > 0 || len(r.Waivers.Unused) > 0) {
		return nil, usageError(stderr, "--strict-waivers: expired waivers %v, unused waivers %v in %s", r.Waivers.Expired, r.Waivers.Unused, path)
	}
	return &waiverLoad{data: data}, ExitOK
}

func applyBaseline(r *report.Report, path string, stderr io.Writer) int {
	data, err := os.ReadFile(path)
	if err != nil {
		return usageError(stderr, "%v", err)
	}
	var base report.Report
	if err := json.Unmarshal(data, &base); err != nil {
		return usageError(stderr, "baseline %s: %v", path, err)
	}
	if base.SchemaVersion != report.SchemaVersion {
		return usageError(stderr, "baseline %s: schemaVersion %q, want %s", path, base.SchemaVersion, report.SchemaVersion)
	}
	if base.Profile.ID != r.Profile.ID {
		return usageError(stderr, "baseline %s: profile %s, want %s", path, base.Profile.ID, r.Profile.ID)
	}
	baseKeys := map[string]bool{}
	for _, c := range base.Checks {
		for _, f := range c.Findings {
			baseKeys[report.Fingerprint(c.ID, f)] = true
		}
	}
	var newCount, unchanged int
	for i := range r.Checks {
		c := &r.Checks[i]
		for j := range c.Findings {
			f := &c.Findings[j]
			if baseKeys[report.Fingerprint(c.ID, *f)] {
				f.Baseline = report.BaselineUnchanged
				unchanged++
				continue
			}
			f.Baseline = report.BaselineNew
			newCount++
		}
	}
	current := map[string]bool{}
	for _, c := range r.Checks {
		for _, f := range c.Findings {
			current[report.Fingerprint(c.ID, f)] = true
		}
	}
	seen := map[string]bool{}
	var absent []report.AbsentFinding
	for _, c := range base.Checks {
		for _, f := range c.Findings {
			key := report.Fingerprint(c.ID, f)
			if current[key] || seen[key] {
				continue
			}
			seen[key] = true
			absent = append(absent, report.AbsentFinding{
				Check:     c.ID,
				Display:   c.Display,
				Object:    f.Object,
				Group:     f.Group,
				Container: f.Container,
				Path:      f.Path,
				Message:   f.Message,
				Verdict:   f.Verdict,
			})
		}
	}
	slices.SortFunc(absent, func(a, b report.AbsentFinding) int {
		return cmp.Or(
			cmp.Compare(a.Check, b.Check),
			cmp.Compare(absentRef(a), absentRef(b)),
			cmp.Compare(a.Group, b.Group),
			cmp.Compare(a.Path, b.Path),
			cmp.Compare(a.Container, b.Container),
		)
	})
	r.Baseline = &report.BaselineInfo{
		File:      path,
		SHA256:    fileSHA256(data),
		New:       newCount,
		Unchanged: unchanged,
		Absent:    absent,
	}
	return ExitOK
}

func absentRef(a report.AbsentFinding) string {
	return a.Object.String()
}

func fileSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
