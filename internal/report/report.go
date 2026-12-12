package report

import (
	"encoding/json"

	"github.com/sv222/kshield/internal/load"
)

const (
	SchemaVersion = "kshield.report/v1"
	ModeManifest  = "manifest"
	ModeCluster   = "cluster"
)

const Disclaimer = "This report supports evidence for the requirements it cites. It is not an audit and does not state compliance with any regulation."

const (
	VerdictPass    = "PASS"
	VerdictFail    = "FAIL"
	VerdictWarn    = "WARN"
	VerdictInfo    = "INFO"
	VerdictNA      = "N/A"
	VerdictUnknown = "UNKNOWN"
	VerdictWaived  = "WAIVED"
)

const (
	BaselineNew       = "new"
	BaselineUnchanged = "unchanged"
	BaselineAbsent    = "absent"
)

type Tool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type ProfileInfo struct {
	ID      string `json:"id"`
	Version int    `json:"version"`
	Title   string `json:"title"`
	SHA256  string `json:"sha256"`
}

type ScanInfo struct {
	Mode             string        `json:"mode"`
	Inputs           []string      `json:"inputs"`
	InputDigests     []load.Digest `json:"inputDigests"`
	Namespace        string        `json:"namespace"`
	StartedAt        string        `json:"startedAt"`
	Objects          int           `json:"objects"`
	AIWorkloads      int           `json:"aiWorkloads"`
	WorkloadSelector string        `json:"workloadSelector,omitempty"`
	SkippedChecks    []string      `json:"skippedChecks,omitempty"`
	Cluster          *ClusterInfo  `json:"cluster,omitempty"`
}

type ClusterInfo struct {
	Context        string   `json:"context"`
	Server         string   `json:"server"`
	Namespaces     []string `json:"namespaces"`
	NodeProbe      bool     `json:"nodeProbe"`
	ProbeNamespace string   `json:"probeNamespace,omitempty"`
}

type Summary struct {
	Pass       int  `json:"pass"`
	Fail       int  `json:"fail"`
	Warn       int  `json:"warn"`
	Info       int  `json:"info"`
	NA         int  `json:"na"`
	Unknown    int  `json:"unknown,omitempty"`
	Waived     int  `json:"waived,omitempty"`
	Incomplete bool `json:"incomplete"`
}

type WaiverMark struct {
	Index          int    `json:"index"`
	Reason         string `json:"reason"`
	Owner          string `json:"owner"`
	Expires        string `json:"expires"`
	Ticket         string `json:"ticket,omitempty"`
	OriginalStatus string `json:"original_status"`
}

type WaiverEntry struct {
	Check   string
	Owner   string
	Expires string
	Ticket  string
	Reason  string
	Broad   bool
}

type WaiversInfo struct {
	File    string        `json:"file"`
	SHA256  string        `json:"sha256"`
	Applied int           `json:"applied"`
	Expired []int         `json:"expired"`
	Unused  []int         `json:"unused"`
	Broad   []int         `json:"broad"`
	Entries []WaiverEntry `json:"-"`
}

type AbsentFinding struct {
	Check     string
	Display   string
	Object    load.ObjectRef
	Group     string
	Container string
	Path      string
	Message   string
	Verdict   string
}

type absentJSON struct {
	Check     string     `json:"check"`
	Display   string     `json:"display"`
	Object    objectJSON `json:"object"`
	Group     string     `json:"group,omitempty"`
	Container string     `json:"container,omitempty"`
	Path      string     `json:"path"`
	Message   string     `json:"message"`
	Verdict   string     `json:"verdict"`
}

func (a AbsentFinding) MarshalJSON() ([]byte, error) {
	return json.Marshal(absentJSON{
		Check:     a.Check,
		Display:   a.Display,
		Object:    objectJSON{APIVersion: a.Object.APIVersion, Kind: a.Object.Kind, Namespace: a.Object.Namespace, Name: a.Object.Name},
		Group:     a.Group,
		Container: a.Container,
		Path:      a.Path,
		Message:   a.Message,
		Verdict:   a.Verdict,
	})
}

func (a *AbsentFinding) UnmarshalJSON(b []byte) error {
	var w absentJSON
	if err := json.Unmarshal(b, &w); err != nil {
		return err
	}
	*a = AbsentFinding{
		Check:     w.Check,
		Display:   w.Display,
		Object:    w.Object.ref(),
		Group:     w.Group,
		Container: w.Container,
		Path:      w.Path,
		Message:   w.Message,
		Verdict:   w.Verdict,
	}
	return nil
}

type BaselineInfo struct {
	File      string          `json:"file"`
	SHA256    string          `json:"sha256"`
	New       int             `json:"new"`
	Unchanged int             `json:"unchanged"`
	Absent    []AbsentFinding `json:"absent"`
}

type Ref struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Source string `json:"source"`
	URL    string `json:"url"`
}

type Source struct {
	File string `json:"file"`
	Line int    `json:"line"`
}

type Finding struct {
	Object    load.ObjectRef
	Source    *Source
	Group     string
	Container string
	Path      string
	Message   string
	Verdict   string
	Waiver    *WaiverMark
	Baseline  string
}

type CheckResult struct {
	ID       string    `json:"id"`
	Display  string    `json:"display"`
	Title    string    `json:"title"`
	Verdict  string    `json:"verdict"`
	Severity string    `json:"severity"`
	Fix      string    `json:"fix"`
	Skipped  bool      `json:"skipped,omitempty"`
	Refs     []Ref     `json:"refs"`
	Findings []Finding `json:"findings"`
}

type Report struct {
	SchemaVersion string        `json:"schemaVersion"`
	Tool          Tool          `json:"tool"`
	Profile       ProfileInfo   `json:"profile"`
	Scan          ScanInfo      `json:"scan"`
	Summary       Summary       `json:"summary"`
	Checks        []CheckResult `json:"checks"`
	Errors        []string      `json:"errors"`
	Waivers       *WaiversInfo  `json:"waivers,omitempty"`
	Baseline      *BaselineInfo `json:"baseline,omitempty"`
}
