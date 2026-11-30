package waivers

import "path"

type Target struct {
	Namespace string
	Kind      string
	Name      string
	Container string
}

func matchGlob(pattern, value string) bool {
	if pattern == "" {
		return true
	}
	ok, err := path.Match(pattern, value)
	return err == nil && ok
}

func (w Waiver) matches(t Target) bool {
	return matchGlob(w.Namespace, t.Namespace) &&
		matchGlob(w.Kind, t.Kind) &&
		matchGlob(w.Name, t.Name) &&
		matchGlob(w.Container, t.Container)
}

func (w Waiver) matchesCheck(checkID, displayID string) bool {
	return w.Check == checkID || w.Check == displayID
}

func Match(set *Set, checkID, displayID string, t Target) (int, bool) {
	return matchSkipping(set, nil, checkID, displayID, t)
}

func matchSkipping(set *Set, skip []bool, checkID, displayID string, t Target) (int, bool) {
	for i := range set.Waivers {
		w := &set.Waivers[i]
		if (skip == nil || !skip[i]) && w.matchesCheck(checkID, displayID) && w.matches(t) {
			return i, true
		}
	}
	return -1, false
}
