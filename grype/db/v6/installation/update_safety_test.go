package installation

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/wagoodman/go-progress"

	"github.com/anchore/clio"
	db "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/consistency"
	"github.com/anchore/grype/grype/db/v6/distribution"
	dbupdate "github.com/anchore/grype/grype/db/v6/update"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/internal/schemaver"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

type fileUpdateClient struct {
	mu          sync.Mutex
	sourceDir   string
	downloads   int
	downloadErr error
}

func (c *fileUpdateClient) IsUpdateAvailable(_ *db.Description) (*distribution.Archive, error) {
	return &distribution.Archive{}, nil
}

func (c *fileUpdateClient) ResolveArchiveURL(_ distribution.Archive) (string, error) {
	return "file:///synthetic-db", nil
}

func (c *fileUpdateClient) Download(_, dest string, _ *progress.Manual) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.downloads++
	if c.downloadErr != nil {
		return "", c.downloadErr
	}

	tmp, err := os.MkdirTemp(dest, "grype-db-download")
	if err != nil {
		return "", err
	}
	entries, err := os.ReadDir(c.sourceDir)
	if err != nil {
		return "", err
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(c.sourceDir, entry.Name()))
		if err != nil {
			return "", err
		}
		if err := os.WriteFile(filepath.Join(tmp, entry.Name()), data, 0o600); err != nil {
			return "", err
		}
	}
	return tmp, nil
}

func (c *fileUpdateClient) Latest() (*distribution.LatestDocument, error) {
	return &distribution.LatestDocument{}, nil
}

func (c *fileUpdateClient) setSource(dir string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sourceDir = dir
}

func buildSafetyDB(t *testing.T, dir string, vulnIDs ...string) {
	buildSafetyDBVersion(t, dir, schemaver.New(db.ModelVersion, db.Revision, db.Addition), vulnIDs...)
}

func buildSafetyDBVersion(t *testing.T, dir string, version schemaver.SchemaVer, vulnIDs ...string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(dir, 0o755))

	writer, err := db.NewWriter(db.Config{DBDirPath: dir})
	require.NoError(t, err)
	built := time.Now().UTC().Truncate(time.Second)
	provider := &db.Provider{
		ID:           "safety-provider",
		Version:      "1",
		DateCaptured: &built,
		Processor:    "safety-processor",
		InputDigest:  "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
	}
	for _, id := range vulnIDs {
		vuln := &db.VulnerabilityHandle{
			Name:       id,
			ProviderID: provider.ID,
			Provider:   provider,
			BlobValue:  &db.VulnerabilityBlob{ID: id, Description: id},
		}
		require.NoError(t, writer.AddVulnerabilities(vuln))
		affected := &db.AffectedPackageHandle{
			Vulnerability: vuln,
			Package:       &db.Package{Ecosystem: "python", Name: "requests"},
			BlobValue: &db.PackageBlob{
				Ranges: []db.Range{{Version: db.Version{Type: "python", Constraint: "<2.0.0"}}},
			},
		}
		require.NoError(t, writer.AddAffectedPackages(affected))
	}
	require.NoError(t, writer.SetDBMetadata())
	require.NoError(t, writer.Close())

	dbFile := filepath.Join(dir, db.VulnerabilityDBFileName)
	raw, err := db.NewLowLevelDB(dbFile, false, true, false)
	require.NoError(t, err)
	require.NoError(t, raw.Exec(
		`UPDATE db_metadata SET build_timestamp = ?, model = ?, revision = ?, addition = ?`,
		built, version.Model, version.Revision, version.Addition,
	).Error)
	sqlDB, err := raw.DB()
	require.NoError(t, err)
	require.NoError(t, sqlDB.Close())
}

func safetyProbe() []pkg.Package {
	return []pkg.Package{{
		ID:      pkg.ID("safety-probe"),
		Name:    "requests",
		Version: "1.0.0",
		Type:    syftPkg.PythonPkg,
	}}
}

func safetyFingerprint(t *testing.T, dir string) []string {
	t.Helper()
	snap, err := consistency.FingerprintDB(t.Context(), dir, "safety", safetyProbe())
	require.NoError(t, err)
	out := make([]string, 0, len(snap.Matches))
	for _, m := range snap.Matches {
		out = append(out, m.Vulnerability)
	}
	return out
}

func installSafetyVerifier(t *testing.T, c *curator) {
	t.Helper()
	c.config.ConsistencyVerifier = func(currentDBDir, candidateDBDir string) (*dbupdate.ConsistencyReport, error) {
		report, err := consistency.VerifyEquivalence(t.Context(), currentDBDir, candidateDBDir, "safety", safetyProbe())
		if err != nil {
			return nil, err
		}
		return &report, nil
	}
}

func newSafetyCurator(t *testing.T, root string, client distribution.Client) curator {
	t.Helper()
	ci, err := NewCurator(Config{
		DBRootDir:               root,
		ValidateAge:             false,
		ValidateChecksum:        false,
		UpdateCheckMaxFrequency: 0,
		IncrementalEnabled:      true,
		StrictConsistency:       true,
		LockTimeout:             5 * time.Second,
	}, client)
	require.NoError(t, err)
	return ci.(curator)
}

func TestUpdateAndRollback_MatchResultsFollowActualDatabase(t *testing.T) {
	root := t.TempDir()
	day1 := filepath.Join(root, "build-day1")
	day2 := filepath.Join(root, "build-day2")
	buildSafetyDB(t, day1, "CVE-2024-0001")
	buildSafetyDB(t, day2, "CVE-2024-0001", "CVE-2024-0002")

	client := &fileUpdateClient{sourceDir: day1}
	c := newSafetyCurator(t, filepath.Join(root, "cache"), client)
	installSafetyVerifier(t, &c)

	updated, err := c.Update()
	require.NoError(t, err)
	require.True(t, updated)
	assert.Equal(t, []string{"CVE-2024-0001"}, safetyFingerprint(t, c.config.DBDirectoryPath()))

	client.setSource(day2)
	updated, err = c.Update()
	require.NoError(t, err)
	require.True(t, updated)
	assert.Equal(t, []string{"CVE-2024-0001", "CVE-2024-0002"}, safetyFingerprint(t, c.config.DBDirectoryPath()))
	assert.Equal(t, []string{"CVE-2024-0001"}, safetyFingerprint(t, c.backupDirectoryPath()))

	require.NoError(t, c.Rollback())
	assert.Equal(t, []string{"CVE-2024-0001"}, safetyFingerprint(t, c.config.DBDirectoryPath()))
	assert.Equal(t, []string{"CVE-2024-0001", "CVE-2024-0002"}, safetyFingerprint(t, c.backupDirectoryPath()))

	require.NoError(t, c.Rollback())
	assert.Equal(t, []string{"CVE-2024-0001", "CVE-2024-0002"}, safetyFingerprint(t, c.config.DBDirectoryPath()))
	assert.Equal(t, []string{"CVE-2024-0001"}, safetyFingerprint(t, c.backupDirectoryPath()))
}

func TestIncrementalUpdateAndRollback(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join(root, "build-base")
	target := filepath.Join(root, "build-target")
	deltaDir := filepath.Join(root, "delta")
	buildSafetyDBVersion(t, base, schemaver.New(db.ModelVersion, db.Revision, db.Addition-1), "CVE-2024-0001")
	buildSafetyDBVersion(t, target, schemaver.New(db.ModelVersion, db.Revision, db.Addition),
		"CVE-2024-0001", "CVE-2024-0002")
	_, err := dbupdate.BuildDeltaDirectory(t.Context(), dbupdate.DeltaBuildOptions{
		BaseDBDir:   base,
		TargetDBDir: target,
		OutDir:      deltaDir,
	})
	require.NoError(t, err)

	client := &fileUpdateClient{sourceDir: base}
	c := newSafetyCurator(t, filepath.Join(root, "cache"), client)
	installSafetyVerifier(t, &c)
	_, err = c.Update()
	require.NoError(t, err)
	assert.Equal(t, []string{"CVE-2024-0001"}, safetyFingerprint(t, c.config.DBDirectoryPath()))

	client.setSource(deltaDir)
	updated, err := c.Update()
	require.NoError(t, err)
	require.True(t, updated)
	assert.Equal(t, []string{"CVE-2024-0001", "CVE-2024-0002"}, safetyFingerprint(t, c.config.DBDirectoryPath()))

	require.NoError(t, c.Rollback())
	assert.Equal(t, []string{"CVE-2024-0001"}, safetyFingerprint(t, c.config.DBDirectoryPath()))
}

func TestConsistencyGate_RejectsPureMatchLoss(t *testing.T) {
	root := t.TempDir()
	day1 := filepath.Join(root, "build-day1")
	day2 := filepath.Join(root, "build-day2")
	bad := filepath.Join(root, "build-bad")
	buildSafetyDB(t, day1, "CVE-2024-0001")
	buildSafetyDB(t, day2, "CVE-2024-0001", "CVE-2024-0002")
	buildSafetyDB(t, bad)

	client := &fileUpdateClient{sourceDir: day1}
	c := newSafetyCurator(t, filepath.Join(root, "cache"), client)
	installSafetyVerifier(t, &c)
	_, err := c.Update()
	require.NoError(t, err)
	client.setSource(day2)
	_, err = c.Update()
	require.NoError(t, err)

	client.setSource(bad)
	_, err = c.Update()
	require.ErrorContains(t, err, "match consistency regression rejected the update")
	assert.Equal(t, []string{"CVE-2024-0001", "CVE-2024-0002"}, safetyFingerprint(t, c.config.DBDirectoryPath()))
	assert.Equal(t, []string{"CVE-2024-0001"}, safetyFingerprint(t, c.backupDirectoryPath()))
}

type failRenameFS struct {
	afero.Fs
	failFrom string
	failTo   string
}

func (f failRenameFS) Rename(oldname, newname string) error {
	if oldname == f.failFrom && newname == f.failTo {
		return errors.New("injected rename failure")
	}
	return f.Fs.Rename(oldname, newname)
}

func TestReplaceDB_FailureRestoresPreviousDatabase(t *testing.T) {
	root := t.TempDir()
	cfg := Config{DBRootDir: root}
	active := cfg.DBDirectoryPath()
	backup := active + ".previous"
	candidate := filepath.Join(root, "candidate")

	require.NoError(t, os.MkdirAll(active, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(active, "state"), []byte("old"), 0o600))
	require.NoError(t, os.MkdirAll(candidate, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(candidate, "state"), []byte("new"), 0o600))

	c := curator{
		fs: failRenameFS{
			Fs:       afero.NewOsFs(),
			failFrom: candidate,
			failTo:   active,
		},
		config: cfg,
	}
	err := c.replaceDB(candidate)
	require.ErrorContains(t, err, "injected rename failure")

	data, err := os.ReadFile(filepath.Join(active, "state"))
	require.NoError(t, err)
	assert.Equal(t, "old", string(data))
	_, err = os.Stat(backup)
	assert.True(t, os.IsNotExist(err))
	_, err = os.Stat(journalPath(cfg))
	assert.True(t, os.IsNotExist(err))
}

func TestRollback_InvalidBackupDoesNotTouchActiveDatabase(t *testing.T) {
	root := t.TempDir()
	day1 := filepath.Join(root, "build-day1")
	day2 := filepath.Join(root, "build-day2")
	buildSafetyDB(t, day1, "CVE-2024-0001")
	buildSafetyDB(t, day2, "CVE-2024-0001", "CVE-2024-0002")

	client := &fileUpdateClient{sourceDir: day1}
	c := newSafetyCurator(t, filepath.Join(root, "cache"), client)
	_, err := c.Update()
	require.NoError(t, err)
	client.setSource(day2)
	_, err = c.Update()
	require.NoError(t, err)

	require.NoError(t, os.WriteFile(filepath.Join(c.backupDirectoryPath(), db.VulnerabilityDBFileName), []byte("not a database"), 0o600))
	err = c.Rollback()
	require.Error(t, err)
	assert.Equal(t, []string{"CVE-2024-0001", "CVE-2024-0002"}, safetyFingerprint(t, c.config.DBDirectoryPath()))
}

func TestInterruptedSwapIsRecoveredBeforeFailedDownload(t *testing.T) {
	root := t.TempDir()
	cfg := Config{DBRootDir: filepath.Join(root, "cache"), LockTimeout: 5 * time.Second}
	require.NoError(t, os.MkdirAll(cfg.DBDirectoryPath(), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(cfg.DBDirectoryPath(), "state"), []byte("old"), 0o600))

	c := curator{fs: afero.NewOsFs(), config: cfg}
	require.NoError(t, c.fs.Rename(c.config.DBDirectoryPath(), c.backupDirectoryPath()))
	require.NoError(t, c.writeSwapJournal(swapJournal{
		Active:    c.config.DBDirectoryPath(),
		Candidate: filepath.Join(root, "missing-candidate"),
		Backup:    c.backupDirectoryPath(),
	}))

	client := &fileUpdateClient{sourceDir: root, downloadErr: errors.New("network unavailable")}
	c.client = client
	_, err := c.Update()
	require.ErrorContains(t, err, "network unavailable")

	data, err := os.ReadFile(filepath.Join(c.config.DBDirectoryPath(), "state"))
	require.NoError(t, err)
	assert.Equal(t, "old", string(data))
}

func TestConcurrentUpdates_AreSerializedAndConsistent(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "build")
	buildSafetyDB(t, source, "CVE-2024-0001", "CVE-2024-0002")

	client := &fileUpdateClient{sourceDir: source}
	c := newSafetyCurator(t, filepath.Join(root, "cache"), client)
	installSafetyVerifier(t, &c)

	const workers = 8
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := c.Update()
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}

	assert.Equal(t, []string{"CVE-2024-0001", "CVE-2024-0002"}, safetyFingerprint(t, c.config.DBDirectoryPath()))
	assert.Equal(t, []string{"CVE-2024-0001", "CVE-2024-0002"}, safetyFingerprint(t, c.backupDirectoryPath()))
	_, err := os.Stat(filepath.Join(c.config.DBRootDir, updateLockDirName))
	assert.True(t, os.IsNotExist(err), "update lock must be released")

	entries, err := os.ReadDir(c.config.DBRootDir)
	require.NoError(t, err)
	for _, entry := range entries {
		assert.NotContains(t, entry.Name(), "grype-db-download", "temporary downloads must be cleaned up")
	}
}

func TestThirtyConsecutiveUpdates_NoMatchDriftOrArtifactGrowth(t *testing.T) {
	root := t.TempDir()
	client := &fileUpdateClient{}
	c := newSafetyCurator(t, filepath.Join(root, "cache"), client)
	installSafetyVerifier(t, &c)

	vulns := make([]string, 0, 30)
	for day := 1; day <= 30; day++ {
		vuln := fmt.Sprintf("CVE-2024-%04d", 1000+day)
		vulns = append(vulns, vuln)
		source := filepath.Join(root, fmt.Sprintf("build-day-%02d", day))
		buildSafetyDB(t, source, vulns...)
		client.setSource(source)

		updated, err := c.Update()
		require.NoError(t, err, "day %d", day)
		require.True(t, updated, "day %d", day)

		report, err := consistency.VerifyEquivalence(t.Context(), c.config.DBDirectoryPath(), source, "safety", safetyProbe())
		require.NoError(t, err, "day %d", day)
		require.True(t, report.Equivalent, "day %d: %s", day, report.String())
		assert.Len(t, safetyFingerprint(t, c.config.DBDirectoryPath()), day, "day %d", day)
	}

	assert.Equal(t, vulns, safetyFingerprint(t, c.config.DBDirectoryPath()))
	assert.Equal(t, vulns[:len(vulns)-1], safetyFingerprint(t, c.backupDirectoryPath()))

	entries, err := os.ReadDir(c.config.DBRootDir)
	require.NoError(t, err)
	for _, entry := range entries {
		assert.NotContains(t, entry.Name(), "grype-delta-apply", "delta staging must be cleaned up")
		assert.NotContains(t, entry.Name(), "grype-db-download", "download staging must be cleaned up")
		assert.NotContains(t, entry.Name(), ".swap.json", "swap journals must be removed")
		assert.NotEqual(t, updateLockDirName, entry.Name(), "update lock must be released")
	}
}

func TestSchemaCompatibilityDefaults(t *testing.T) {
	cfg := DefaultConfig(clio.Identification{Name: "test"})
	assert.True(t, cfg.IncrementalEnabled)
	assert.True(t, cfg.StrictConsistency)
	assert.Equal(t, schemaver.New(db.ModelVersion, db.Revision, db.Addition).Model, db.ModelVersion)
}
