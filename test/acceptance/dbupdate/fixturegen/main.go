// Command fixturegen generates a local, self-contained acceptance scenario for
// the Grype database incremental-update + schema-compatibility feature:
//
//	<out>/phase1/latest.json + v1.tar.zst            (full DB, schema 6.1.10)
//	<out>/phase2/latest.json + delta-v2.tar.zst      (incremental delta to 6.1.11)
//	<out>/phase3/latest.json + v3.tar.zst            (incompatible schema 7.0.0)
//	<out>/reference/latest.json + v2-full.tar.zst    (independent full rebuild of v2)
//	<out>/sbom-requests.json                         (CycloneDX SBOM with requests 1.0.0)
//
// Serve <out> with any static HTTP server and run run.sh (or drive grype
// manually) to exercise the three-update acceptance contract.
package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/mholt/archives"

	v6 "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/distribution"
	"github.com/anchore/grype/grype/db/v6/update"
	"github.com/anchore/grype/internal/schemaver"
)

type vulnSpec struct {
	ID      string
	PkgName string
}

func main() {
	out := flag.String("out", ".acceptance-scenario", "directory to write the scenario into")
	flag.Parse()

	if err := run(*out); err != nil {
		fmt.Fprintf(os.Stderr, "fixturegen failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("acceptance scenario written to %s\n", *out)
}

func run(out string) error {
	ctx := context.Background()
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}

	t1 := time.Now().UTC().Add(-3 * time.Hour).Truncate(time.Second)
	t2 := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
	t3 := time.Now().UTC().Add(-1 * time.Hour).Truncate(time.Second)

	v1Version := schemaver.New(6, 1, 10)
	v2Version := schemaver.New(6, 1, 11)
	v3Version := schemaver.New(7, 0, 0)

	v1Dir := filepath.Join(out, "build-v1")
	v2Dir := filepath.Join(out, "build-v2-full")
	v3Dir := filepath.Join(out, "build-v3")

	if err := buildDB(v1Dir, v1Version, t1, []vulnSpec{{ID: "CVE-2024-1001", PkgName: "requests"}}); err != nil {
		return fmt.Errorf("build v1: %w", err)
	}
	if err := buildDB(v2Dir, v2Version, t2, []vulnSpec{
		{ID: "CVE-2024-1001", PkgName: "requests"},
		{ID: "CVE-2024-2002", PkgName: "requests"},
	}); err != nil {
		return fmt.Errorf("build v2: %w", err)
	}
	if err := buildDB(v3Dir, v3Version, t3, []vulnSpec{{ID: "CVE-2024-3003", PkgName: "requests"}}); err != nil {
		return fmt.Errorf("build v3: %w", err)
	}

	deltaDir := filepath.Join(out, "delta-v2")
	if _, err := update.BuildDeltaDirectory(ctx, update.DeltaBuildOptions{
		BaseDBDir:   v1Dir,
		TargetDBDir: v2Dir,
		OutDir:      deltaDir,
	}); err != nil {
		return fmt.Errorf("build delta: %w", err)
	}

	if err := writePhase(out, "phase1", "v1.tar.zst", v1Version, t1, map[string]string{
		filepath.Join(v1Dir, v6.VulnerabilityDBFileName): v6.VulnerabilityDBFileName,
	}); err != nil {
		return err
	}
	if err := writePhase(out, "phase2", "delta-v2.tar.zst", v2Version, t2, map[string]string{
		filepath.Join(deltaDir, update.DeltaManifestFileName): update.DeltaManifestFileName,
		filepath.Join(deltaDir, update.DeltaScriptFileName):   update.DeltaScriptFileName,
	}); err != nil {
		return err
	}
	if err := writePhase(out, "phase3", "v3.tar.zst", v3Version, t3, map[string]string{
		filepath.Join(v3Dir, v6.VulnerabilityDBFileName): v6.VulnerabilityDBFileName,
	}); err != nil {
		return err
	}
	if err := writePhase(out, "reference", "v2-full.tar.zst", v2Version, t2, map[string]string{
		filepath.Join(v2Dir, v6.VulnerabilityDBFileName): v6.VulnerabilityDBFileName,
	}); err != nil {
		return err
	}

	return writeSBOM(filepath.Join(out, "sbom-requests.json"))
}

func writePhase(out, phaseDir, archiveName string, version schemaver.SchemaVer, built time.Time, files map[string]string) error {
	dir := filepath.Join(out, phaseDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	archivePath := filepath.Join(dir, archiveName)
	data, err := packTarZst(files)
	if err != nil {
		return fmt.Errorf("pack %s: %w", archiveName, err)
	}
	if err := os.WriteFile(archivePath, data, 0o644); err != nil {
		return err
	}
	checksum, err := update.FileSHA256(archivePath)
	if err != nil {
		return err
	}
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
		return err
	}
	return os.WriteFile(filepath.Join(dir, distribution.LatestFileName), buf.Bytes(), 0o644)
}

func packTarZst(files map[string]string) ([]byte, error) {
	fileInfos, err := archives.FilesFromDisk(context.Background(), nil, files)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	format := archives.CompressedArchive{Compression: archives.Zstd{}, Archival: archives.Tar{}}
	if err := format.Archive(context.Background(), &buf, fileInfos); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func buildDB(dir string, version schemaver.SchemaVer, built time.Time, vulns []vulnSpec) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	writer, err := v6.NewWriter(v6.Config{DBDirPath: dir})
	if err != nil {
		return err
	}
	provider := &v6.Provider{
		ID:           "acceptance-python",
		Version:      "1",
		DateCaptured: &built,
		Processor:    "acceptance-python-processor",
		InputDigest:  "sha256:" + repeatHex("ab", 32),
	}
	for _, fv := range vulns {
		vuln := &v6.VulnerabilityHandle{
			Name:       fv.ID,
			ProviderID: provider.ID,
			Provider:   provider,
			BlobValue:  &v6.VulnerabilityBlob{ID: fv.ID, Description: fv.ID + " advisory"},
		}
		if err := writer.AddVulnerabilities(vuln); err != nil {
			return err
		}
		pkgModel := &v6.Package{Ecosystem: "python", Name: fv.PkgName}
		affected := &v6.AffectedPackageHandle{
			Vulnerability: vuln,
			Package:       pkgModel,
			BlobValue: &v6.PackageBlob{
				Ranges: []v6.Range{{Version: v6.Version{Type: "python", Constraint: "<2.0.0"}}},
			},
		}
		if err := writer.AddAffectedPackages(affected); err != nil {
			return err
		}
	}
	if err := writer.SetDBMetadata(); err != nil {
		return err
	}
	if err := writer.Close(); err != nil {
		return err
	}
	dbFile := filepath.Join(dir, v6.VulnerabilityDBFileName)
	db, err := v6.NewLowLevelDB(dbFile, false, true, false)
	if err != nil {
		return err
	}
	if err := db.Exec(
		`UPDATE db_metadata SET build_timestamp = ?, model = ?, revision = ?, addition = ?`,
		built.UTC(), version.Model, version.Revision, version.Addition,
	).Error; err != nil {
		return err
	}
	sqlDB, err := db.DB()
	if err != nil {
		return err
	}
	return sqlDB.Close()
}

func repeatHex(s string, n int) string {
	out := ""
	for range n {
		out += s
	}
	return out
}

func writeSBOM(path string) error {
	sbom := `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "version": 1,
  "components": [
    {
      "type": "library",
      "bom-ref": "pkg:pypi/requests@1.0.0",
      "name": "requests",
      "version": "1.0.0",
      "purl": "pkg:pypi/requests@1.0.0"
    }
  ]
}
`
	return os.WriteFile(path, []byte(sbom), 0o644)
}
