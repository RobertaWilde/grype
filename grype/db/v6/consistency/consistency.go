// Package consistency computes deterministic fingerprints of vulnerability
// match results for a fixed probe catalog against a database directory. It is
// the bridge between the low-level `update` comparison types and Grype's real
// matcher pipeline, and is used by the `grype db update` safety check and by
// acceptance tests that compare an incrementally updated database with a full
// rebuild.
package consistency

import (
	"context"
	"fmt"
	"slices"

	"github.com/anchore/grype/grype/db/v6/update"
	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/matcher"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/internal/log"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

// DefaultProbeName labels the built-in probe catalog used by update checks.
const DefaultProbeName = "grype-default-probe-v1"

// DefaultProbeCatalog returns a small, stable set of packages spanning the
// ecosystems most affected by schema evolution. The catalog is intentionally
// tiny: its job is a fast before/after regression signal during an update, not
// a full scan. Callers (and tests) may supply a catalog tailored to the data
// under test via FingerprintDB.
func DefaultProbeCatalog() []pkg.Package {
	return []pkg.Package{
		{
			ID:      pkg.ID("probe-apk-asdf"),
			Name:    "asdf",
			Version: "1.0.0",
			Type:    syftPkg.ApkPkg,
		},
		{
			ID:      pkg.ID("probe-python-requests"),
			Name:    "requests",
			Version: "2.0.0",
			Type:    syftPkg.PythonPkg,
		},
		{
			ID:      pkg.ID("probe-golang-stdlib"),
			Name:    "stdlib",
			Version: "1.20.0",
			Type:    syftPkg.GoModulePkg,
		},
		{
			ID:      pkg.ID("probe-npm-lodash"),
			Name:    "lodash",
			Version: "4.17.0",
			Type:    syftPkg.NpmPkg,
		},
		{
			ID:      pkg.ID("probe-rpm-bash"),
			Name:    "bash",
			Version: "4.4.20",
			Type:    syftPkg.RpmPkg,
		},
	}
}

// FingerprintDB runs the default matchers over catalog against the database in
// dbDir and returns a canonical match snapshot. The database is opened
// read-only and closed before returning.
func FingerprintDB(ctx context.Context, dbDir, probeName string, catalog []pkg.Package) (update.MatchSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return update.MatchSnapshot{}, err
	}
	reader, err := openReader(dbDir)
	if err != nil {
		return update.MatchSnapshot{}, err
	}
	defer closeReader(reader)

	provider := newProvider(reader)
	matchers := matcher.NewDefaultMatchers(matcher.Config{})

	refs := make([]update.MatchRef, 0)
	for _, p := range catalog {
		if err := ctx.Err(); err != nil {
			return update.MatchSnapshot{}, err
		}
		for _, m := range matchers {
			if !slices.Contains(m.PackageTypes(), p.Type) {
				continue
			}
			matches, _, err := m.Match(provider, p)
			if err != nil {
				// A single matcher failing on the probe must not abort the whole
				// check; log and continue so the remaining vectors still report.
				log.WithFields("matcher", m.Type(), "package", p.Name, "error", err).Warn("consistency probe matcher failed")
				continue
			}
			for _, got := range matches {
				refs = append(refs, toRef(got, m.Type().String()))
			}
		}
	}

	return update.NewMatchSnapshot(probeName, refs), nil
}

// VerifyEquivalence fingerprints two database directories with the same probe
// catalog and compares the resulting match sets. Use it to assert that an
// incrementally updated database produces exactly the same matches as a full
// rebuild of the same data.
func VerifyEquivalence(ctx context.Context, dirA, dirB, probeName string, catalog []pkg.Package) (update.ConsistencyReport, error) {
	snapA, err := FingerprintDB(ctx, dirA, probeName, catalog)
	if err != nil {
		return update.ConsistencyReport{}, fmt.Errorf("unable to fingerprint database %s: %w", dirA, err)
	}
	snapB, err := FingerprintDB(ctx, dirB, probeName, catalog)
	if err != nil {
		return update.ConsistencyReport{}, fmt.Errorf("unable to fingerprint database %s: %w", dirB, err)
	}
	return update.CompareSnapshots(snapA, snapB), nil
}

// VerifyBeforeAfter compares the active (before) and candidate (after)
// database directories using the built-in probe catalog. It is the hook wired
// into `grype db update`.
func VerifyBeforeAfter(ctx context.Context, currentDBDir, candidateDBDir string) (update.ConsistencyReport, error) {
	return VerifyEquivalence(ctx, currentDBDir, candidateDBDir, DefaultProbeName, DefaultProbeCatalog())
}

func toRef(m match.Match, matcherType string) update.MatchRef {
	return update.MatchRef{
		Ecosystem:     string(m.Package.Type),
		Package:       m.Package.Name,
		Version:       m.Package.Version,
		Vulnerability: m.Vulnerability.ID,
		Provider:      m.Vulnerability.Namespace,
		Matcher:       matcherType,
	}
}
