package update

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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
			BlobValue:  &v6.VulnerabilityBlob{ID: fv.ID, Description: fv.ID + " description"},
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

func TestBuildAndApplyDelta_RoundTripMatchesTarget(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	baseDir := filepath.Join(root, "base")
	targetDir := filepath.Join(root, "target")
	deltaDir := filepath.Join(root, "delta")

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
	assert.Equal(t, baseVersion, manifest.Base)
	assert.Equal(t, targetVersion, manifest.Target)

	result, err := ApplyDelta(ctx, ApplyOptions{
		CurrentDBDir: baseDir,
		DeltaDir:     deltaDir,
		StagingRoot:  filepath.Join(root, "staging"),
	})
	require.NoError(t, err)
	assert.Greater(t, result.Statements, 0)

	desc, err := v6.ReadDescription(filepath.Join(result.StagedDBDir, v6.VulnerabilityDBFileName))
	require.NoError(t, err)
	assert.Equal(t, targetVersion, desc.SchemaVersion)
}

func TestApplyDelta_RejectsBaseVersionMismatch(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	baseDir := filepath.Join(root, "base")
	targetDir := filepath.Join(root, "target")
	deltaDir := filepath.Join(root, "delta")

	buildFixtureDB(t, baseDir, schemaver.New(6, 1, 10), []fixtureVuln{{ID: "CVE-2024-0001", PkgName: "pkg"}})
	buildFixtureDB(t, targetDir, schemaver.New(6, 1, 11), []fixtureVuln{{ID: "CVE-2024-0001", PkgName: "pkg"}})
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

func TestApplyDelta_RejectsResultThatDoesNotMatchFullTarget(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	baseDir := filepath.Join(root, "base")
	targetDir := filepath.Join(root, "target")
	deltaDir := filepath.Join(root, "delta")

	buildFixtureDB(t, baseDir, schemaver.New(6, 1, 10), []fixtureVuln{{ID: "CVE-2024-0001", PkgName: "pkg"}})
	buildFixtureDB(t, targetDir, schemaver.New(6, 1, 11), []fixtureVuln{
		{ID: "CVE-2024-0001", PkgName: "pkg"},
		{ID: "CVE-2024-0002", PkgName: "pkg"},
	})
	manifest, err := BuildDeltaDirectory(ctx, DeltaBuildOptions{BaseDBDir: baseDir, TargetDBDir: targetDir, OutDir: deltaDir})
	require.NoError(t, err)
	manifest.TargetFingerprint = "sha256:deadbeef"
	require.NoError(t, WriteDeltaManifest(deltaDir, *manifest))

	_, err = ApplyDelta(ctx, ApplyOptions{
		CurrentDBDir: baseDir,
		DeltaDir:     deltaDir,
		StagingRoot:  filepath.Join(root, "staging"),
	})
	require.ErrorContains(t, err, "does not match the full target database")
}

func TestIncrementalPayloadStaysWithinOverheadBudget(t *testing.T) {
	root := t.TempDir()
	baseDir := filepath.Join(root, "base")
	targetDir := filepath.Join(root, "target")
	deltaDir := filepath.Join(root, "delta")

	baseVulns := make([]fixtureVuln, 0, 40)
	targetVulns := make([]fixtureVuln, 0, 60)
	for i := 0; i < 60; i++ {
		v := fixtureVuln{ID: fmt.Sprintf("CVE-2024-%04d", i), PkgName: "pkg"}
		targetVulns = append(targetVulns, v)
		if i < 40 {
			baseVulns = append(baseVulns, v)
		}
	}
	buildFixtureDB(t, baseDir, schemaver.New(6, 1, 10), baseVulns)
	buildFixtureDB(t, targetDir, schemaver.New(6, 1, 11), targetVulns)

	_, err := BuildDeltaDirectory(t.Context(), DeltaBuildOptions{
		BaseDBDir:   baseDir,
		TargetDBDir: targetDir,
		OutDir:      deltaDir,
	})
	require.NoError(t, err)

	baseInfo, err := os.Stat(filepath.Join(baseDir, v6.VulnerabilityDBFileName))
	require.NoError(t, err)
	scriptInfo, err := os.Stat(filepath.Join(deltaDir, DeltaScriptFileName))
	require.NoError(t, err)
	manifestInfo, err := os.Stat(filepath.Join(deltaDir, DeltaManifestFileName))
	require.NoError(t, err)

	overhead := 1 + float64(scriptInfo.Size()+manifestInfo.Size())/float64(baseInfo.Size())
	assert.LessOrEqual(t, overhead, MaxUpdateOverheadRatio)
}

func TestApplyDelta_RejectsOverBudgetPayload(t *testing.T) {
	root := t.TempDir()
	baseDir := filepath.Join(root, "base")
	deltaDir := filepath.Join(root, "delta")
	buildFixtureDB(t, baseDir, schemaver.New(6, 1, 11), []fixtureVuln{{ID: "CVE-2024-0001", PkgName: "pkg"}})

	baseInfo, err := os.Stat(filepath.Join(baseDir, v6.VulnerabilityDBFileName))
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(deltaDir, 0o755))
	script := strings.Repeat("-- oversized delta\n", int(baseInfo.Size()/8))
	require.NoError(t, os.WriteFile(filepath.Join(deltaDir, DeltaScriptFileName), []byte(script), 0o600))
	require.NoError(t, WriteDeltaManifest(deltaDir, DeltaManifest{
		Schema: DeltaFormat,
		Kind:   DeltaKindSQL,
		Base:   schemaver.New(6, 1, 11),
		Target: schemaver.New(6, 1, 11),
	}))

	_, err = ApplyDelta(t.Context(), ApplyOptions{
		CurrentDBDir: baseDir,
		DeltaDir:     deltaDir,
		StagingRoot:  filepath.Join(root, "staging"),
	})
	require.ErrorContains(t, err, "baseline update budget")
}
