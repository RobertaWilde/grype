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
// presenter. Two databases that produce the same set of MatchRef values for a
// fixed probe catalog have equivalent matching behavior for that catalog.
type MatchRef struct {
	// Ecosystem is the package ecosystem/matcher family (e.g. "apk", "python", "cpe").
	Ecosystem string `json:"ecosystem,omitempty"`
	// Package is the matched package name (or CPE product).
	Package string `json:"package"`
	// Version is the probed package version.
	Version string `json:"version,omitempty"`
	// Vulnerability is the vulnerability identifier (e.g. "CVE-2024-1234").
	Vulnerability string `json:"vulnerability"`
	// Provider is the vulnerability provider/source (e.g. "nvd", "alpine").
	Provider string `json:"provider,omitempty"`
	// Matcher is the matcher that produced the match.
	Matcher string `json:"matcher,omitempty"`
}

// canonicalKey returns the stable identity of a match for dedup/comparison.
func (m MatchRef) canonicalKey() string {
	return strings.Join([]string{m.Ecosystem, m.Package, m.Version, m.Vulnerability, m.Provider, m.Matcher}, "\x00")
}

// MatchSnapshot is the deterministic set of match results for a fixed probe
// catalog against one database.
type MatchSnapshot struct {
	// Probe identifies the probe catalog used to produce the snapshot.
	Probe string `json:"probe"`
	// Matches is sorted and de-duplicated by canonical identity.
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

// Fingerprint returns a stable SHA-256 hex digest of the canonical snapshot.
// Two snapshots with identical match sets (regardless of map iteration order)
// produce the same fingerprint.
func (s MatchSnapshot) Fingerprint() string {
	canonical := struct {
		Probe   string     `json:"probe"`
		Matches []MatchRef `json:"matches"`
	}{Probe: s.Probe, Matches: s.Matches}
	data, err := json.Marshal(canonical)
	if err != nil {
		// all fields are plain strings/slices, marshaling cannot fail
		panic(fmt.Sprintf("failed to marshal match snapshot: %v", err))
	}
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Count returns the number of canonical matches.
func (s MatchSnapshot) Count() int {
	return len(s.Matches)
}

// ConsistencyReport describes the difference between a before-update and an
// after-update match snapshot (or between an incremental result and a full
// rebuild).
type ConsistencyReport struct {
	Probe             string `json:"probe"`
	BeforeFingerprint string `json:"beforeFingerprint,omitempty"`
	AfterFingerprint  string `json:"afterFingerprint,omitempty"`
	BeforeCount       int    `json:"beforeCount"`
	AfterCount        int    `json:"afterCount"`
	// Equivalent is true when the two snapshots contain exactly the same matches.
	Equivalent bool `json:"equivalent"`
	// Added are matches present only in the after snapshot.
	Added []MatchRef `json:"added,omitempty"`
	// Removed are matches present only in the before snapshot.
	Removed []MatchRef `json:"removed,omitempty"`
	// ResultLoss is true when the after snapshot lost matches without any
	// corresponding additions (the signature of a schema-driven silent drop).
	ResultLoss bool `json:"resultLoss"`
}

// CompareSnapshots diffs two canonical snapshots. The direction is always
// before -> after (or reference/full -> candidate/incremental depending on the
// caller's argument order).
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
	// A pure loss of previously observed matches is the failure mode the
	// consistency guard exists to surface (schema incompatibility causing
	// fewer results). Changes that add as well as remove are normal data
	// updates and are reported but not classified as result loss.
	report.ResultLoss = len(report.Removed) > 0 && len(report.Added) == 0 && report.AfterCount < report.BeforeCount

	return report
}

// String renders a concise human-readable summary for logs and CLI output.
func (r ConsistencyReport) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "match consistency for probe %q: before=%d after=%d added=%d removed=%d equivalent=%v",
		r.Probe, r.BeforeCount, r.AfterCount, len(r.Added), len(r.Removed), r.Equivalent)
	if r.ResultLoss {
		b.WriteString(" WARNING: match results were lost without additions (possible schema incompatibility)")
	}
	return b.String()
}
