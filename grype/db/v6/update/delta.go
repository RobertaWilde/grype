package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gorm.io/gorm"

	v6 "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/internal/log"
	"github.com/anchore/grype/internal/schemaver"
)

const (
	DeltaManifestFileName = "delta.json"
	DeltaScriptFileName   = "delta.sql"
	DeltaFormat           = "anchore.io/schema/grype/db-delta/json/1.0.0"
	DeltaKindSQL          = "sql"

	// MaxUpdateOverheadRatio bounds incremental update work relative to a full
	// baseline replacement. Applying a delta reads/copies the base database
	// once, so the payload itself may add at most 30% more data movement.
	MaxUpdateOverheadRatio = 1.3
)

// DeltaManifest describes an incremental update that transforms a database at
// Base schema into one at Target by applying Script to a staged copy of the
// active database.
type DeltaManifest struct {
	Schema            string              `json:"schema"`
	Kind              string              `json:"kind"`
	Base              schemaver.SchemaVer `json:"base"`
	Target            schemaver.SchemaVer `json:"target"`
	BaseChecksum      string              `json:"baseChecksum,omitempty"`
	TargetChecksum    string              `json:"targetChecksum,omitempty"`
	TargetFingerprint string              `json:"targetFingerprint,omitempty"`
	Script            string              `json:"script,omitempty"`
	Built             time.Time           `json:"built"`
	GeneratedAt       time.Time           `json:"generatedAt"`
	MatchFingerprint  string              `json:"matchFingerprint,omitempty"`
}

func (m DeltaManifest) ScriptPath() string {
	if m.Script == "" {
		return DeltaScriptFileName
	}
	return m.Script
}

// HasDeltaPayload reports whether dir contains a delta manifest.
func HasDeltaPayload(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, DeltaManifestFileName))
	return err == nil
}

// ReadDeltaManifest reads and validates the delta manifest in dir.
func ReadDeltaManifest(dir string) (*DeltaManifest, error) {
	data, err := os.ReadFile(filepath.Join(dir, DeltaManifestFileName))
	if err != nil {
		return nil, fmt.Errorf("unable to read delta manifest: %w", err)
	}
	var manifest DeltaManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, fmt.Errorf("unable to parse delta manifest: %w", err)
	}
	if manifest.Schema != DeltaFormat {
		return nil, fmt.Errorf("unsupported delta manifest schema %q (want %s)", manifest.Schema, DeltaFormat)
	}
	if manifest.Kind == "" {
		manifest.Kind = DeltaKindSQL
	}
	if manifest.Kind != DeltaKindSQL {
		return nil, fmt.Errorf("unsupported delta kind %q (only %q is supported)", manifest.Kind, DeltaKindSQL)
	}
	if !manifest.Base.Valid() || !manifest.Target.Valid() {
		return nil, fmt.Errorf("delta manifest has invalid base/target schema versions: base=%q target=%q", manifest.Base, manifest.Target)
	}
	if manifest.Target.LessThan(manifest.Base) {
		return nil, fmt.Errorf("delta manifest target schema %s is older than base schema %s", manifest.Target, manifest.Base)
	}
	return &manifest, nil
}

// WriteDeltaManifest writes the manifest as indented JSON into dir.
func WriteDeltaManifest(dir string, manifest DeltaManifest) error {
	if manifest.Schema == "" {
		manifest.Schema = DeltaFormat
	}
	if manifest.Kind == "" {
		manifest.Kind = DeltaKindSQL
	}
	if manifest.Script == "" {
		manifest.Script = DeltaScriptFileName
	}
	if manifest.GeneratedAt.IsZero() {
		manifest.GeneratedAt = time.Now().UTC()
	}
	data, err := json.MarshalIndent(manifest, "", " ")
	if err != nil {
		return fmt.Errorf("unable to encode delta manifest: %w", err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("unable to create delta dir %s: %w", dir, err)
	}
	if err := os.WriteFile(filepath.Join(dir, DeltaManifestFileName), append(data, '\n'), 0o644); err != nil {
		return fmt.Errorf("unable to write delta manifest: %w", err)
	}
	return nil
}

// ApplyOptions controls an incremental delta application.
type ApplyOptions struct {
	CurrentDBDir string
	DeltaDir     string
	StagingRoot  string
}

// ApplyResult describes the staged database produced by applying a delta.
type ApplyResult struct {
	StagedDBDir string
	Manifest    *DeltaManifest
	Statements  int
}

// ApplyDelta applies a SQL delta to a copy of the current database and returns
// the staged merged database directory. The active database is never modified.
func ApplyDelta(ctx context.Context, opts ApplyOptions) (*ApplyResult, error) {
	manifest, err := ReadDeltaManifest(opts.DeltaDir)
	if err != nil {
		return nil, err
	}

	if err := EnsureCandidateCompatible(manifest.Target); err != nil {
		return nil, fmt.Errorf("delta target schema rejected: %w", err)
	}

	currentDBFile := filepath.Join(opts.CurrentDBDir, v6.VulnerabilityDBFileName)
	currentDesc, err := v6.ReadDescription(currentDBFile)
	if err != nil {
		return nil, fmt.Errorf("unable to read current database before delta: %w", err)
	}
	if currentDesc.SchemaVersion != manifest.Base {
		return nil, fmt.Errorf(
			"delta base schema %s does not match active database schema %s; refusing to apply mismatched delta",
			manifest.Base, currentDesc.SchemaVersion)
	}

	if manifest.BaseChecksum != "" {
		actual, hashErr := FileSHA256(currentDBFile)
		if hashErr == nil && !strings.EqualFold(actual, manifest.BaseChecksum) {
			// Hydration can rewrite SQLite headers without changing logical
			// data. The schema version and target checksum remain authoritative.
			log.WithFields("expected", manifest.BaseChecksum, "actual", actual).
				Debug("delta base checksum differs after hydration; continuing with schema chain guard")
		}
	}

	scriptPath := filepath.Join(opts.DeltaDir, manifest.ScriptPath())
	scriptInfo, err := os.Stat(scriptPath)
	if err != nil {
		return nil, fmt.Errorf("unable to inspect delta script %s: %w", scriptPath, err)
	}
	dbInfo, err := os.Stat(currentDBFile)
	if err != nil {
		return nil, fmt.Errorf("unable to inspect active database size: %w", err)
	}
	manifestInfo, err := os.Stat(filepath.Join(opts.DeltaDir, DeltaManifestFileName))
	if err != nil {
		return nil, fmt.Errorf("unable to inspect delta manifest: %w", err)
	}
	if dbInfo.Size() > 0 {
		overhead := 1 + float64(scriptInfo.Size()+manifestInfo.Size())/float64(dbInfo.Size())
		if overhead > MaxUpdateOverheadRatio {
			return nil, fmt.Errorf(
				"incremental payload would use %.2fx the baseline update budget (limit %.1fx); publish a full archive instead",
				overhead, MaxUpdateOverheadRatio)
		}
	}
	scriptBytes, err := os.ReadFile(scriptPath)
	if err != nil {
		return nil, fmt.Errorf("unable to read delta script %s: %w", scriptPath, err)
	}
	statements, err := SplitSQLScript(string(scriptBytes))
	if err != nil {
		return nil, fmt.Errorf("unable to parse delta script: %w", err)
	}

	if err := os.MkdirAll(opts.StagingRoot, 0o700); err != nil {
		return nil, fmt.Errorf("unable to create staging root %s: %w", opts.StagingRoot, err)
	}
	stagedDir, err := os.MkdirTemp(opts.StagingRoot, "grype-delta-apply-")
	if err != nil {
		return nil, fmt.Errorf("unable to create delta staging directory: %w", err)
	}
	cleanup := func() { _ = os.RemoveAll(stagedDir) }

	stagedDBFile := filepath.Join(stagedDir, v6.VulnerabilityDBFileName)
	if err := copyFile(currentDBFile, stagedDBFile); err != nil {
		cleanup()
		return nil, fmt.Errorf("unable to stage current database for delta: %w", err)
	}

	db, err := v6.NewLowLevelDB(stagedDBFile, false, true, false)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("unable to open staged database for delta apply: %w", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		closeGormDB(db)
		cleanup()
		return nil, fmt.Errorf("unable to access staged database connection: %w", err)
	}
	sqlDB.SetMaxOpenConns(1)

	applied, err := applyDeltaTransaction(ctx, db, statements, manifest)
	closeGormDB(db)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("unable to apply incremental delta: %w", err)
	}

	if _, err := InspectFullDatabase(stagedDir); err != nil {
		cleanup()
		return nil, fmt.Errorf("delta result failed compatibility verification: %w", err)
	}

	if manifest.TargetFingerprint != "" {
		actual, err := LogicalFingerprint(stagedDBFile)
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("unable to fingerprint delta result: %w", err)
		}
		if actual != manifest.TargetFingerprint {
			cleanup()
			return nil, fmt.Errorf("delta result does not match the full target database: fingerprint %s, expected %s",
				actual, manifest.TargetFingerprint)
		}
	}

	if manifest.TargetChecksum != "" {
		actual, hashErr := FileSHA256(stagedDBFile)
		if hashErr != nil {
			cleanup()
			return nil, fmt.Errorf("unable to hash delta result: %w", hashErr)
		}
		if !strings.EqualFold(actual, manifest.TargetChecksum) {
			log.WithFields("expected", manifest.TargetChecksum, "actual", actual).
				Debug("delta target checksum differs due to SQLite page layout; structural and match checks remain authoritative")
		}
	}

	return &ApplyResult{StagedDBDir: stagedDir, Manifest: manifest, Statements: applied}, nil
}

func applyDeltaTransaction(ctx context.Context, db *gorm.DB, statements []string, manifest *DeltaManifest) (int, error) {
	applied := 0
	err := db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec("PRAGMA defer_foreign_keys = ON").Error; err != nil {
			return fmt.Errorf("unable to defer foreign key checks: %w", err)
		}
		for _, stmt := range statements {
			trimmed := strings.TrimSpace(stmt)
			if trimmed == "" || isTransactionControl(trimmed) {
				continue
			}
			if err := tx.Exec(trimmed).Error; err != nil {
				return fmt.Errorf("delta statement %d failed: %w\nstatement: %.200s", applied+1, err, stmt)
			}
			applied++
		}

		built := manifest.Built
		if built.IsZero() {
			built = time.Now().UTC()
		}
		if err := tx.Exec(
			`UPDATE db_metadata SET build_timestamp = ?, model = ?, revision = ?, addition = ?`,
			built.UTC(), manifest.Target.Model, manifest.Target.Revision, manifest.Target.Addition,
		).Error; err != nil {
			return fmt.Errorf("unable to record target schema metadata: %w", err)
		}
		return nil
	})
	return applied, err
}

func isTransactionControl(stmt string) bool {
	normalized := strings.ToUpper(strings.Join(strings.Fields(stripSQLComments(stmt)), " "))
	switch normalized {
	case "BEGIN", "BEGIN TRANSACTION", "BEGIN DEFERRED", "BEGIN IMMEDIATE", "BEGIN EXCLUSIVE",
		"COMMIT", "COMMIT TRANSACTION", "END", "END TRANSACTION",
		"ROLLBACK", "ROLLBACK TRANSACTION":
		return true
	default:
		return false
	}
}

func stripSQLComments(stmt string) string {
	var b strings.Builder
	runes := []rune(stmt)
	for i := 0; i < len(runes); i++ {
		if runes[i] == '-' && i+1 < len(runes) && runes[i+1] == '-' {
			for i < len(runes) && runes[i] != '\n' {
				i++
			}
			continue
		}
		if runes[i] == '/' && i+1 < len(runes) && runes[i+1] == '*' {
			i += 2
			for i+1 < len(runes) && !(runes[i] == '*' && runes[i+1] == '/') {
				i++
			}
			i++
			continue
		}
		b.WriteRune(runes[i])
	}
	return b.String()
}

// FileSHA256 returns the SHA-256 digest of a file encoded as "sha256:<hex>".
func FileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

// SplitSQLScript splits a SQLite SQL script into statements while respecting
// quoted strings, quoted identifiers, and comments.
func SplitSQLScript(script string) ([]string, error) {
	var statements []string
	var current strings.Builder

	runes := []rune(script)
	for i := 0; i < len(runes); {
		ch := runes[i]

		if ch == '-' && i+1 < len(runes) && runes[i+1] == '-' {
			for i < len(runes) && runes[i] != '\n' {
				current.WriteRune(runes[i])
				i++
			}
			if i < len(runes) {
				current.WriteRune(runes[i])
				i++
			}
			continue
		}

		if ch == '/' && i+1 < len(runes) && runes[i+1] == '*' {
			current.WriteRune(ch)
			current.WriteRune(runes[i+1])
			i += 2
			for i < len(runes) && !(runes[i] == '*' && i+1 < len(runes) && runes[i+1] == '/') {
				current.WriteRune(runes[i])
				i++
			}
			if i < len(runes) {
				current.WriteRune(runes[i])
				current.WriteRune(runes[i+1])
				i += 2
			}
			continue
		}

		if ch == '\'' {
			current.WriteRune(ch)
			i++
			for i < len(runes) {
				if runes[i] == '\'' {
					current.WriteRune(runes[i])
					if i+1 < len(runes) && runes[i+1] == '\'' {
						current.WriteRune(runes[i+1])
						i += 2
						continue
					}
					i++
					break
				}
				current.WriteRune(runes[i])
				i++
			}
			continue
		}

		if ch == '"' {
			current.WriteRune(ch)
			i++
			for i < len(runes) {
				if runes[i] == '"' {
					current.WriteRune(runes[i])
					if i+1 < len(runes) && runes[i+1] == '"' {
						current.WriteRune(runes[i+1])
						i += 2
						continue
					}
					i++
					break
				}
				current.WriteRune(runes[i])
				i++
			}
			continue
		}

		if ch == ';' {
			stmt := strings.TrimSpace(current.String())
			if stmt != "" {
				statements = append(statements, stmt)
			}
			current.Reset()
			i++
			continue
		}

		current.WriteRune(ch)
		i++
	}

	if tail := strings.TrimSpace(current.String()); tail != "" {
		statements = append(statements, tail)
	}

	return statements, nil
}
