package update

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	v6 "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/internal/schemaver"
)

type fixtureVuln struct {
	ID      string
	PkgName string
}

// buildFixtureDB creates a real Grype v6 database directory containing one
// provider and one affected-package handle per fixture vulnerability. The
// metadata schema version is overridden to the requested value after writing.
func buildFixtureDB(t *testing.T, dir string, version schemaver.SchemaVer, vulns []fixtureVuln) {
	t.Helper()
	require.NoError(t, os.MkdirAll(dir, 0o755))

	writer, err := v6.NewWriter(v6.Config{DBDirPath: dir})
	require.NoError(t, err)

	built := time.Now().UTC().Truncate(time.Second)
	provider := &v6.Provider{
		ID:           "test-provider",
		Version:      "1",
		DateCaptured: &built,
		Processor:    "test-processor",
		InputDigest:  "sha256:0000000000000000000000000000000000000000000000000000000000000000",
	}

	for _, fv := range vulns {
		vuln := &v6.VulnerabilityHandle{
			Name:       fv.ID,
			ProviderID: provider.ID,
			Provider:   provider,
			BlobValue: &v6.VulnerabilityBlob{
				ID:          fv.ID,
				Description: fv.ID + " description",
			},
		}
		require.NoError(t, writer.AddVulnerabilities(vuln))

		pkg := &v6.Package{Ecosystem: "python", Name: fv.PkgName}
		affected := &v6.AffectedPackageHandle{
			Vulnerability: vuln,
			Package:       pkg,
			BlobValue: &v6.PackageBlob{
				Ranges: []v6.Range{{Version: v6.Version{Type: "python", Constraint: "<2.0.0"}}},
			},
		}
		require.NoError(t, writer.AddAffectedPackages(affected))
	}

	require.NoError(t, writer.SetDBMetadata())
	require.NoError(t, writer.Close())

	dbFile := filepath.Join(dir, v6.VulnerabilityDBFileName)
	db, err := v6.NewLowLevelDB(dbFile, false, true, false)
	require.NoError(t, err)
	require.NoError(t, db.Exec(
		`UPDATE db_metadata SET build_timestamp = ?, model = ?, revision = ?, addition = ?`,
		built, version.Model, version.Revision, version.Addition,
	).Error)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	require.NoError(t, sqlDB.Close())
}

func vulnerabilityNames(t *testing.T, dbDir string) []string {
	t.Helper()
	db, err := v6.NewLowLevelDB(filepath.Join(dbDir, v6.VulnerabilityDBFileName), false, false, false)
	require.NoError(t, err)
	defer closeGormDB(db)

	var names []string
	require.NoError(t, db.Raw(`SELECT name FROM vulnerability_handles ORDER BY name`).Scan(&names).Error)
	return names
}

func TestBuildAndApplyDelta_RoundTripMatchesTarget(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	baseDir := filepath.Join(root, "base")
	targetDir := filepath.Join(root, "target")
	deltaDir := filepath.Join(root, "delta")
	stagingRoot := filepath.Join(root, "staging")

	baseVersion := schemaver.New(6, 1, 10)
	targetVersion := schemaver.New(6, 1, 11)

	buildFixtureDB(t, baseDir, baseVersion, []fixtureVuln{{ID: "CVE-2024-0001", PkgName: "example-pkg"}})
	buildFixtureDB(t, targetDir, targetVersion, []fixtureVuln{
		{ID: "CVE-2024-0001", PkgName: "example-pkg"},
		{ID: "CVE-2024-0002", PkgName: "other-pkg"},
	})

	manifest, err := BuildDeltaDirectory(ctx, DeltaBuildOptions{
		BaseDBDir:   baseDir,
		TargetDBDir: targetDir,
		OutDir:      deltaDir,
	})
	require.NoError(t, err)
	assert.Equal(t, DeltaFormat, manifest.Schema)
	assert.Equal(t, baseVersion, manifest.Base)
	assert.Equal(t, targetVersion, manifest.Target)
	assert.FileExists(t, filepath.Join(deltaDir, DeltaScriptFileName))
	assert.FileExists(t, filepath.Join(deltaDir, DeltaManifestFileName))

	script, err := os.ReadFile(filepath.Join(deltaDir, DeltaScriptFileName))
	require.NoError(t, err)
	assert.Contains(t, string(script), "CVE-2024-0002")

	result, err := ApplyDelta(ctx, ApplyOptions{
		CurrentDBDir: baseDir,
		DeltaDir:     deltaDir,
		StagingRoot:  stagingRoot,
	})
	require.NoError(t, err)
	require.NotEmpty(t, result.StagedDBDir)
	assert.Greater(t, result.Statements, 0)

	assert.Equal(t, []string{"CVE-2024-0001", "CVE-2024-0002"}, vulnerabilityNames(t, result.StagedDBDir))
	assert.Equal(t, []string{"CVE-2024-0001", "CVE-2024-0002"}, vulnerabilityNames(t, targetDir))

	desc, err := v6.ReadDescription(filepath.Join(result.StagedDBDir, v6.VulnerabilityDBFileName))
	require.NoError(t, err)
	assert.Equal(t, targetVersion, desc.SchemaVersion)

	// the active base database must be untouched by the staging apply
	assert.Equal(t, []string{"CVE-2024-0001"}, vulnerabilityNames(t, baseDir))
}

func TestApplyDelta_RejectsBaseVersionMismatch(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	baseDir := filepath.Join(root, "base")
	targetDir := filepath.Join(root, "target")
	deltaDir := filepath.Join(root, "delta")

	buildFixtureDB(t, baseDir, schemaver.New(6, 1, 10), []fixtureVuln{{ID: "CVE-2024-0001", PkgName: "example-pkg"}})
	buildFixtureDB(t, targetDir, schemaver.New(6, 1, 11), []fixtureVuln{{ID: "CVE-2024-0001", PkgName: "example-pkg"}})
	_, err := BuildDeltaDirectory(ctx, DeltaBuildOptions{BaseDBDir: baseDir, TargetDBDir: targetDir, OutDir: deltaDir})
	require.NoError(t, err)

	_, err = ApplyDelta(ctx, ApplyOptions{
		CurrentDBDir: targetDir,
		DeltaDir:     deltaDir,
		StagingRoot:  filepath.Join(root, "staging"),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not match active database schema")
}

func TestReadDeltaManifest_RejectsBadPayload(t *testing.T) {
	dir := t.TempDir()
	_, err := ReadDeltaManifest(dir)
	require.Error(t, err)

	require.NoError(t, os.WriteFile(filepath.Join(dir, DeltaManifestFileName),
		[]byte(`{"schema":"nope","kind":"sql","base":"6.1.10","target":"7.0.0"}`), 0o644))
	_, err = ReadDeltaManifest(dir)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported delta manifest schema")
}
