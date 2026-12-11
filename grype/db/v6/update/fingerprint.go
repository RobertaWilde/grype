package update

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// MatchRef is a single canonical match result independent of the output
// presenter. Two databases producing the same set of MatchRef values for a
// fixed probe catalog have equivalent matching behavior for that catalog.
type MatchRef struct {
	Ecosystem     string `json:"ecosystem,omitempty"`
	Package       string `json:"package"`
	Version       string `json:"version,omitempty"`
	Vulnerability string `json:"vulnerability"`
	Provider      string `json:"provider,omitempty"`
	Matcher       string `json:"matcher,omitempty"`
}

func (m MatchRef) canonicalKey() string {
	return strings.Join([]string{m.Ecosystem, m.Package, m.Version, m.Vulnerability, m.Provider, m.Matcher}, "\x00")
}

// MatchSnapshot is the deterministic set of match results for a fixed probe
// catalog against one database.
type MatchSnapshot struct {
	Probe   string     `json:"probe"`
	Matches []MatchRef `json:"matches"`
}

// NewMatchSnapshot canonicalizes raw match refs into a sorted, de-duplicated
// snapshot.
func NewMatchSnapshot(probe string, matches []MatchRef) MatchSnapshot {
	seen := make(map[string]struct{}, len(matches))
	out := make([]MatchRef, 0, len(matches))
	for _, m := range matches {
		key := m.canonicalKey()
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, m)
	}
	slices.SortFunc(out, func(a, b MatchRef) int {
		return strings.Compare(a.canonicalKey(), b.canonicalKey())
	})
	return MatchSnapshot{Probe: probe, Matches: out}
}

// Fingerprint returns a stable SHA-256 digest of the canonical snapshot.
func (s MatchSnapshot) Fingerprint() string {
	canonical := struct {
		Probe   string     `json:"probe"`
		Matches []MatchRef `json:"matches"`
	}{Probe: s.Probe, Matches: s.Matches}
	data, err := json.Marshal(canonical)
	if err != nil {
		panic(fmt.Sprintf("failed to marshal match snapshot: %v", err))
	}
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Count returns the number of canonical matches.
func (s MatchSnapshot) Count() int {
	return len(s.Matches)
}

// ConsistencyReport describes the difference between a before and after match
// snapshot.
type ConsistencyReport struct {
	Probe             string     `json:"probe"`
	BeforeFingerprint string     `json:"beforeFingerprint,omitempty"`
	AfterFingerprint  string     `json:"afterFingerprint,omitempty"`
	BeforeCount       int        `json:"beforeCount"`
	AfterCount        int        `json:"afterCount"`
	Equivalent        bool       `json:"equivalent"`
	Added             []MatchRef `json:"added,omitempty"`
	Removed           []MatchRef `json:"removed,omitempty"`
	ResultLoss        bool       `json:"resultLoss"`
}

// CompareSnapshots diffs two canonical snapshots in before -> after order.
func CompareSnapshots(before, after MatchSnapshot) ConsistencyReport {
	beforeKeys := make(map[string]MatchRef, len(before.Matches))
	afterKeys := make(map[string]MatchRef, len(after.Matches))
	for _, m := range before.Matches {
		beforeKeys[m.canonicalKey()] = m
	}
	for _, m := range after.Matches {
		afterKeys[m.canonicalKey()] = m
	}

	report := ConsistencyReport{
		Probe:             before.Probe,
		BeforeFingerprint: before.Fingerprint(),
		AfterFingerprint:  after.Fingerprint(),
		BeforeCount:       before.Count(),
		AfterCount:        after.Count(),
	}

	for key, m := range afterKeys {
		if _, ok := beforeKeys[key]; !ok {
			report.Added = append(report.Added, m)
		}
	}
	for key, m := range beforeKeys {
		if _, ok := afterKeys[key]; !ok {
			report.Removed = append(report.Removed, m)
		}
	}
	slices.SortFunc(report.Added, func(a, b MatchRef) int { return strings.Compare(a.canonicalKey(), b.canonicalKey()) })
	slices.SortFunc(report.Removed, func(a, b MatchRef) int { return strings.Compare(a.canonicalKey(), b.canonicalKey()) })

	report.Equivalent = len(report.Added) == 0 && len(report.Removed) == 0
	report.ResultLoss = len(report.Removed) > 0 && len(report.Added) == 0 && report.AfterCount < report.BeforeCount
	return report
}

// String renders a concise human-readable summary for logs and CLI output.
func (r ConsistencyReport) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "match consistency for probe %q: before=%d after=%d added=%d removed=%d equivalent=%v",
		r.Probe, r.BeforeCount, r.AfterCount, len(r.Added), len(r.Removed), r.Equivalent)
	if r.ResultLoss {
		b.WriteString(" WARNING: match results were lost without additions (possible schema or data incompatibility)")
	}
	return b.String()
}
