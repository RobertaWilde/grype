package update_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mholt/archives"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/clio"
	v6 "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/consistency"
	"github.com/anchore/grype/grype/db/v6/distribution"
	"github.com/anchore/grype/grype/db/v6/installation"
	"github.com/anchore/grype/grype/db/v6/update"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/internal/schemaver"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

// acceptanceFixtureVuln is one vulnerability record in the synthetic dataset.
type acceptanceFixtureVuln struct {
	ID      string
	PkgName string
}

// buildAcceptanceDB writes a real Grype v6 database directory with the given
// python-ecosystem vulnerabilities and an explicit schema version/build time.
func buildAcceptanceDB(t *testing.T, dir string, version schemaver.SchemaVer, built time.Time, vulns []acceptanceFixtureVuln) {
	t.Helper()
	require.NoError(t, os.MkdirAll(dir, 0o755))

	writer, err := v6.NewWriter(v6.Config{DBDirPath: dir})
	require.NoError(t, err)

	provider := &v6.Provider{
		ID:           "acceptance-python",
		Version:      "1",
		DateCaptured: &built,
		Processor:    "acceptance-python-processor",
		InputDigest:  "sha256:" + strings.Repeat("ab", 32),
	}

	for _, fv := range vulns {
		vuln := &v6.VulnerabilityHandle{
			Name:       fv.ID,
			ProviderID: provider.ID,
			Provider:   provider,
			BlobValue:  &v6.VulnerabilityBlob{ID: fv.ID, Description: fv.ID + " advisory"},
		}
		require.NoError(t, writer.AddVulnerabilities(vuln))

		pkgModel := &v6.Package{Ecosystem: "python", Name: fv.PkgName}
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

	dbFile := filepath.Join(dir, v6.VulnerabilityDBFileName)
	db, err := v6.NewLowLevelDB(dbFile, false, true, false)
	require.NoError(t, err)
	require.NoError(t, db.Exec(
		`UPDATE db_metadata SET build_timestamp = ?, model = ?, revision = ?, addition = ?`,
		built.UTC(), version.Model, version.Revision, version.Addition,
	).Error)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	require.NoError(t, sqlDB.Close())
}

// packTarZst packs the given disk-path -> archive-name mapping into a tar.zst.
func packTarZst(t *testing.T, files map[string]string) []byte {
	t.Helper()
	fileInfos, err := archives.FilesFromDisk(context.Background(), nil, files)
	require.NoError(t, err)
	var buf bytes.Buffer
	format := archives.CompressedArchive{Compression: archives.Zstd{}, Archival: archives.Tar{}}
	require.NoError(t, format.Archive(context.Background(), &buf, fileInfos))
	return buf.Bytes()
}

type acceptanceServer struct {
	mu       sync.Mutex
	latest   []byte
	archives map[string][]byte
}

func (s *acceptanceServer) handler(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	switch r.URL.Path {
	case "/latest.json":
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(s.latest)
		return
	default:
		name := strings.TrimPrefix(r.URL.Path, "/")
		if data, ok := s.archives[name]; ok {
			w.Header().Set("Content-Type", "application/zstd")
			_, _ = w.Write(data)
			return
		}
		http.NotFound(w, r)
	}
}

func (s *acceptanceServer) setPhase(latest []byte, archives map[string][]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.latest = latest
	s.archives = archives
}

func acceptanceProbeCatalog() []pkg.Package {
	return []pkg.Package{{
		ID:      pkg.ID("acceptance-probe-requests"),
		Name:    "requests",
		Version: "1.0.0",
		Type:    syftPkg.PythonPkg,
	}}
}

// TestAcceptance_ThreeUpdatesSchemaGateAndIncrementalEquivalence encodes the
// acceptance contract:
//  1. first update installs a full compatible database;
//  2. second update is a compatible incremental delta whose match results are
//     identical to an independently built full rebuild;
//  3. third update advertises an incompatible schema and must be rejected with
//     a schema error, leaving the previously working database byte-for-byte
//     intact.
func TestAcceptance_ThreeUpdatesSchemaGateAndIncrementalEquivalence(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	serverRoot := filepath.Join(root, "server")
	require.NoError(t, os.MkdirAll(serverRoot, 0o755))

	t1 := time.Now().UTC().Add(-3 * time.Hour).Truncate(time.Second)
	t2 := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
	t3 := time.Now().UTC().Add(-1 * time.Hour).Truncate(time.Second)

	v1Version := schemaver.New(6, 1, 10)
	v2Version := schemaver.New(6, 1, 11) // additive-only bump: compatible
	v3Version := schemaver.New(7, 0, 0)  // breaking model bump: incompatible

	// --- dataset states -----------------------------------------------------
	v1Dir := filepath.Join(root, "build-v1")
	v2Dir := filepath.Join(root, "build-v2-full")
	v3Dir := filepath.Join(root, "build-v3-incompatible")
	buildAcceptanceDB(t, v1Dir, v1Version, t1, []acceptanceFixtureVuln{{ID: "CVE-2024-1001", PkgName: "requests"}})
	buildAcceptanceDB(t, v2Dir, v2Version, t2, []acceptanceFixtureVuln{
		{ID: "CVE-2024-1001", PkgName: "requests"},
		{ID: "CVE-2024-2002", PkgName: "requests"},
	})
	buildAcceptanceDB(t, v3Dir, v3Version, t3, []acceptanceFixtureVuln{{ID: "CVE-2024-3003", PkgName: "requests"}})

	// --- phase 1: full archive for v1 --------------------------------------
	v1ArchivePath := filepath.Join(serverRoot, "v1.tar.zst")
	v1Archive := packTarZst(t, map[string]string{
		filepath.Join(v1Dir, v6.VulnerabilityDBFileName): v6.VulnerabilityDBFileName,
	})
	require.NoError(t, os.WriteFile(v1ArchivePath, v1Archive, 0o644))
	v1Checksum, err := update.FileSHA256(v1ArchivePath)
	require.NoError(t, err)
	v1Latest, err := encodeLatest("v1.tar.zst", v1Checksum, v1Version, t1)
	require.NoError(t, err)

	// --- phase 2: incremental delta v1 -> v2 -------------------------------
	deltaDir := filepath.Join(root, "delta-v2")
	_, err = update.BuildDeltaDirectory(ctx, update.DeltaBuildOptions{
		BaseDBDir:   v1Dir,
		TargetDBDir: v2Dir,
		OutDir:      deltaDir,
	})
	require.NoError(t, err)
	deltaArchivePath := filepath.Join(serverRoot, "delta-v2.tar.zst")
	deltaArchive := packTarZst(t, map[string]string{
		filepath.Join(deltaDir, update.DeltaManifestFileName): update.DeltaManifestFileName,
		filepath.Join(deltaDir, update.DeltaScriptFileName):   update.DeltaScriptFileName,
	})
	require.NoError(t, os.WriteFile(deltaArchivePath, deltaArchive, 0o644))
	deltaChecksum, err := update.FileSHA256(deltaArchivePath)
	require.NoError(t, err)
	v2Latest, err := encodeLatest("delta-v2.tar.zst", deltaChecksum, v2Version, t2)
	require.NoError(t, err)

	// --- phase 3: incompatible full archive v7 -----------------------------
	v3ArchivePath := filepath.Join(serverRoot, "v3.tar.zst")
	v3Archive := packTarZst(t, map[string]string{
		filepath.Join(v3Dir, v6.VulnerabilityDBFileName): v6.VulnerabilityDBFileName,
	})
	require.NoError(t, os.WriteFile(v3ArchivePath, v3Archive, 0o644))
	v3Checksum, err := update.FileSHA256(v3ArchivePath)
	require.NoError(t, err)
	v3Latest, err := encodeLatest("v3.tar.zst", v3Checksum, v3Version, t3)
	require.NoError(t, err)

	// --- server + curator ---------------------------------------------------
	srv := &acceptanceServer{archives: map[string][]byte{}}
	ts := httptest.NewServer(http.HandlerFunc(srv.handler))
	defer ts.Close()

	client, err := distribution.NewClient(distribution.Config{
		ID:                 clio.Identification{Name: "grype-acceptance", Version: "test"},
		LatestURL:          ts.URL + "/latest.json",
		RequireUpdateCheck: true,
		CheckTimeout:       30 * time.Second,
		UpdateTimeout:      60 * time.Second,
	})
	require.NoError(t, err)

	dbRoot := filepath.Join(root, "grype-db")
	curator, err := installation.NewCurator(installation.Config{
		DBRootDir:               dbRoot,
		ValidateAge:             false,
		ValidateChecksum:        false,
		UpdateCheckMaxFrequency: 0,
		IncrementalEnabled:      true,
	}, client)
	require.NoError(t, err)

	installedDBFile := filepath.Join(dbRoot, "6", v6.VulnerabilityDBFileName)

	// update #1: fresh full install
	srv.setPhase(v1Latest, map[string][]byte{"v1.tar.zst": v1Archive})
	updated, err := curator.Update()
	require.NoError(t, err, "update #1 (full v1) should succeed")
	assert.True(t, updated)
	require.FileExists(t, installedDBFile)
	desc1, err := v6.ReadDescription(installedDBFile)
	require.NoError(t, err)
	assert.Equal(t, v1Version, desc1.SchemaVersion)
	snap1, err := consistency.FingerprintDB(ctx, filepath.Dir(installedDBFile), "acceptance", acceptanceProbeCatalog())
	require.NoError(t, err)
	assert.Equal(t, 1, snap1.Count(), "v1 should match only CVE-2024-1001")

	// update #2: compatible incremental delta
	srv.setPhase(v2Latest, map[string][]byte{"delta-v2.tar.zst": deltaArchive})
	updated, err = curator.Update()
	require.NoError(t, err, "update #2 (compatible delta v2) should succeed")
	assert.True(t, updated)
	desc2, err := v6.ReadDescription(installedDBFile)
	require.NoError(t, err)
	assert.Equal(t, v2Version, desc2.SchemaVersion)

	// the incrementally updated database must match the full rebuild exactly
	equiv, err := consistency.VerifyEquivalence(ctx, filepath.Dir(installedDBFile), v2Dir, "acceptance", acceptanceProbeCatalog())
	require.NoError(t, err)
	assert.True(t, equiv.Equivalent, "incremental update results must equal full rebuild: %s", equiv.String())
	assert.Equal(t, 2, equiv.BeforeCount)
	assert.Equal(t, 2, equiv.AfterCount)

	// capture the working DB state before the incompatible update
	beforeV3, err := os.ReadFile(installedDBFile)
	require.NoError(t, err)
	beforeV3Sum := sha256Hex(beforeV3)

	// update #3: incompatible schema must be rejected and preserve v2
	srv.setPhase(v3Latest, map[string][]byte{"v3.tar.zst": v3Archive})
	updated, err = curator.Update()
	require.Error(t, err, "update #3 (incompatible v7 schema) must be rejected")
	assert.False(t, updated)
	assert.True(t, errors.Is(err, update.ErrIncompatibleSchema), "expected ErrIncompatibleSchema, got: %v", err)
	assert.Contains(t, err.Error(), "schema model mismatch")

	afterV3, err := os.ReadFile(installedDBFile)
	require.NoError(t, err)
	assert.Equal(t, beforeV3Sum, sha256Hex(afterV3), "rejected update must not modify the active database")

	descAfter, err := v6.ReadDescription(installedDBFile)
	require.NoError(t, err)
	assert.Equal(t, v2Version, descAfter.SchemaVersion, "active DB must remain on the compatible v2 schema")

	// the preserved v2 DB still yields the full-rebuild match set
	equivAfter, err := consistency.VerifyEquivalence(ctx, filepath.Dir(installedDBFile), v2Dir, "acceptance", acceptanceProbeCatalog())
	require.NoError(t, err)
	assert.True(t, equivAfter.Equivalent, equivAfter.String())
}

func encodeLatest(archiveName, checksum string, version schemaver.SchemaVer, built time.Time) ([]byte, error) {
	doc := distribution.LatestDocument{
		Status: distribution.LifecycleStatus,
		Archive: distribution.Archive{
			Description: v6.Description{SchemaVersion: version, Built: v6.Time{Time: built}},
			Path:        archiveName,
			Checksum:    checksum,
		},
	}
	var buf bytes.Buffer
	if err := doc.Write(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
