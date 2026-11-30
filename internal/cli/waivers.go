package cli

import (
	"fmt"
	"io"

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
