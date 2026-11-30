package waivers

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"strings"
	"time"
	"unicode/utf8"

	"sigs.k8s.io/yaml"

	"github.com/sv222/kshield/internal/check"
	"github.com/sv222/kshield/internal/profile"
)

const (
	Version     = 1
	DefaultFile = ".kshield-waivers.yaml"

	DateLayout = "2006-01-02"

	reasonMinRunes  = 10
	maxValidityDays = 365
)

var knownFields = map[string]bool{
	"check":     true,
	"namespace": true,
	"kind":      true,
	"name":      true,
	"container": true,
	"reason":    true,
	"owner":     true,
	"expires":   true,
	"created":   true,
	"ticket":    true,
}

type Waiver struct {
	Check     string
	Namespace string
	Kind      string
	Name      string
	Container string
	Reason    string
	Owner     string
	Expires   string
	Created   string
	Ticket    string
}

func (w Waiver) Broad() bool {
	return w.Namespace == "" && w.Kind == "" && w.Name == ""
}

type Set struct {
	Path    string
	SHA256  string
	Waivers []Waiver
}

type rawFile struct {
	Version int              `yaml:"version"`
	Waivers []map[string]any `yaml:"waivers"`
}

func Load(path string) (*Set, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("waivers %s: %w", path, err)
	}
	return Parse(path, data)
}

func Parse(path string, data []byte) (*Set, error) {
	var raw rawFile
	if err := yaml.UnmarshalStrict(data, &raw); err != nil {
		return nil, fmt.Errorf("waivers %s: %w", path, err)
	}
	if raw.Version != Version {
		return nil, fmt.Errorf("waivers %s: version %d, want %d", path, raw.Version, Version)
	}
	sum := sha256.Sum256(data)
	set := &Set{Path: path, SHA256: hex.EncodeToString(sum[:]), Waivers: make([]Waiver, 0, len(raw.Waivers))}
	for i, m := range raw.Waivers {
		w, err := parseEntry(m)
		if err != nil {
			return nil, fmt.Errorf("waivers %s: entry %d: %w", path, i, err)
		}
		set.Waivers = append(set.Waivers, w)
	}
	return set, nil
}

func parseEntry(m map[string]any) (Waiver, error) {
	var w Waiver
	var errs []error
	for k, v := range m {
		if !knownFields[k] {
			errs = append(errs, fmt.Errorf("unknown field %q", k))
			continue
		}
		s, ok := v.(string)
		if !ok {
			errs = append(errs, fmt.Errorf("field %q must be a string", k))
			continue
		}
		switch k {
		case "check":
			w.Check = s
		case "namespace":
			w.Namespace = s
		case "kind":
			w.Kind = s
		case "name":
			w.Name = s
		case "container":
			w.Container = s
		case "reason":
			w.Reason = s
		case "owner":
			w.Owner = s
		case "expires":
			w.Expires = s
		case "created":
			w.Created = s
		case "ticket":
			w.Ticket = s
		}
	}
	if len(errs) > 0 {
		return Waiver{}, errors.Join(errs...)
	}
	for _, p := range []struct{ field, value string }{
		{"namespace", w.Namespace},
		{"kind", w.Kind},
		{"name", w.Name},
		{"container", w.Container},
	} {
		if p.value == "" {
			continue
		}
		if _, err := path.Match(p.value, ""); err != nil {
			errs = append(errs, fmt.Errorf("%s %q is not a valid glob", p.field, p.value))
		}
	}
	if w.Check == "" {
		errs = append(errs, errors.New("check is required"))
	} else if !knownCheck(w.Check) {
		errs = append(errs, fmt.Errorf("unknown check %q", w.Check))
	}
	if utf8.RuneCountInString(strings.TrimSpace(w.Reason)) < reasonMinRunes {
		errs = append(errs, fmt.Errorf("reason must be at least %d characters", reasonMinRunes))
	}
	if strings.TrimSpace(w.Owner) == "" {
		errs = append(errs, errors.New("owner is required"))
	}
	created, createdErr := parseDate("created", w.Created)
	if createdErr != nil {
		errs = append(errs, createdErr)
	}
	expires, expiresErr := parseDate("expires", w.Expires)
	if expiresErr != nil {
		errs = append(errs, expiresErr)
	}
	if createdErr == nil && expiresErr == nil && expires.Before(created) {
		errs = append(errs, fmt.Errorf("expires %s is before created %s", w.Expires, w.Created))
	}
	if createdErr == nil && expiresErr == nil && expires.After(created.AddDate(0, 0, maxValidityDays)) {
		errs = append(errs, fmt.Errorf("expires %s is more than %d days after created %s", w.Expires, maxValidityDays, w.Created))
	}
	return w, errors.Join(errs...)
}

func parseDate(field, value string) (time.Time, error) {
	if value == "" {
		return time.Time{}, fmt.Errorf("%s is required", field)
	}
	t, err := time.Parse(DateLayout, value)
	if err != nil {
		return time.Time{}, fmt.Errorf("%s %q is not a %s date", field, value, DateLayout)
	}
	return t, nil
}

func knownCheck(id string) bool {
	if _, ok := check.ByID(id); ok {
		return true
	}
	for _, name := range profile.IDs() {
		p, err := profile.Load(name)
		if err != nil {
			continue
		}
		for _, e := range p.Checks {
			if e.Display == id {
				return true
			}
		}
	}
	return false
}

func (s *Set) CheckCreated(now time.Time) error {
	latest := DateUTC(now).AddDate(0, 0, 1)
	var errs []error
	for i, w := range s.Waivers {
		created, err := time.Parse(DateLayout, w.Created)
		if err == nil && created.After(latest) {
			errs = append(errs, fmt.Errorf("waivers %s: entry %d: created %s is in the future", s.Path, i, w.Created))
		}
	}
	return errors.Join(errs...)
}
