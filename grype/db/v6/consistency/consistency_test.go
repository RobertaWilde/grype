package consistency

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	v6 "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/update"
	"github.com/anchore/grype/grype/pkg"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

func buildPythonFixtureDB(t *testing.T, dir string, vulnIDs ...string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(dir, 0o755))

	writer, err := v6.NewWriter(v6.Config{DBDirPath: dir})
	require.NoError(t, err)

	built := time.Now().UTC().Truncate(time.Second)
	provider := &v6.Provider{
		ID:           "python-test",
		Version:      "1",
		DateCaptured: &built,
		Processor:    "python-test-processor",
		InputDigest:  "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	}

	for _, id := range vulnIDs {
		vuln := &v6.VulnerabilityHandle{
			Name:       id,
			ProviderID: provider.ID,
			Provider:   provider,
			BlobValue:  &v6.VulnerabilityBlob{ID: id, Description: id + " description"},
		}
		require.NoError(t, writer.AddVulnerabilities(vuln))

		pkgModel := &v6.Package{Ecosystem: "python", Name: "requests"}
		affected := &v6.AffectedPackageHandle{
			Vulnerability: vuln,
			Package:       pkgModel,
			BlobValue: &v6.PackageBlob{
				Ranges: []v6.Range{{Version: v6.Version{Type: "python", Constraint: "<2.0.0"}}},
			},
		}
		require.NoError(t, writer.AddAffectedPackages(affected))
	}

	require.NoError(t, writer.SetDBMetadata())
	require.NoError(t, writer.Close())
}

func pythonProbeCatalog() []pkg.Package {
	return []pkg.Package{{
		ID:      pkg.ID("probe-requests"),
		Name:    "requests",
		Version: "1.0.0",
		Type:    syftPkg.PythonPkg,
	}}
}

func TestFingerprintDB_MatchesFixtureVulnerability(t *testing.T) {
	dir := t.TempDir()
	buildPythonFixtureDB(t, dir, "CVE-2024-9999")

	snap, err := FingerprintDB(context.Background(), dir, "python-probe", pythonProbeCatalog())
	require.NoError(t, err)
	require.Len(t, snap.Matches, 1, "expected the python matcher to match requests 1.0.0")
	assert.Equal(t, "CVE-2024-9999", snap.Matches[0].Vulnerability)
	assert.Equal(t, "requests", snap.Matches[0].Package)
	assert.NotEmpty(t, snap.Fingerprint())
}

func TestVerifyEquivalence_IndependentRebuildsAreEquivalent(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()
	buildPythonFixtureDB(t, dirA, "CVE-2024-9999")
	buildPythonFixtureDB(t, dirB, "CVE-2024-9999")

	report, err := VerifyEquivalence(context.Background(), dirA, dirB, "python-probe", pythonProbeCatalog())
	require.NoError(t, err)
	assert.True(t, report.Equivalent, report.String())
	assert.Equal(t, 1, report.BeforeCount)
	assert.Equal(t, 1, report.AfterCount)
}

func TestVerifyEquivalence_DetectsAddedVulnerability(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()
	buildPythonFixtureDB(t, dirA, "CVE-2024-9999")
	buildPythonFixtureDB(t, dirB, "CVE-2024-9999", "CVE-2024-10000")

	report, err := VerifyEquivalence(context.Background(), dirA, dirB, "python-probe", pythonProbeCatalog())
	require.NoError(t, err)
	assert.False(t, report.Equivalent)
	assert.Len(t, report.Added, 1)
	assert.Equal(t, "CVE-2024-10000", report.Added[0].Vulnerability)
}

// TestIncrementalDeltaFingerprintEqualsFullRebuild is the core acceptance
// guarantee: applying a generated delta to the base database produces a match
// fingerprint identical to the independently built full target database.
func TestIncrementalDeltaFingerprintEqualsFullRebuild(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	baseDir := filepath.Join(root, "base")
	targetDir := filepath.Join(root, "target")
	deltaDir := filepath.Join(root, "delta")

	buildPythonFixtureDB(t, baseDir, "CVE-2024-9999")
	buildPythonFixtureDB(t, targetDir, "CVE-2024-9999", "CVE-2024-10000")

	_, err := update.BuildDeltaDirectory(ctx, update.DeltaBuildOptions{
		BaseDBDir:   baseDir,
		TargetDBDir: targetDir,
		OutDir:      deltaDir,
	})
	require.NoError(t, err)

	applied, err := update.ApplyDelta(ctx, update.ApplyOptions{
		CurrentDBDir: baseDir,
		DeltaDir:     deltaDir,
		StagingRoot:  filepath.Join(root, "staging"),
	})
	require.NoError(t, err)

	report, err := VerifyEquivalence(ctx, applied.StagedDBDir, targetDir, "python-probe", pythonProbeCatalog())
	require.NoError(t, err)
	assert.True(t, report.Equivalent, "incremental result must match full rebuild: %s", report.String())
	assert.Equal(t, 2, report.AfterCount)
}
