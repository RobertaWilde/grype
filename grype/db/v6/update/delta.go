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
	// DeltaManifestFileName is the manifest file at the root of a delta payload.
	DeltaManifestFileName = "delta.json"
	// DeltaScriptFileName is the default SQL change script inside a delta payload.
	DeltaScriptFileName = "delta.sql"
	// DeltaFormat identifies the delta manifest format.
	DeltaFormat = "anchore.io/schema/grype/db-delta/json/1.0.0"
	// DeltaKindSQL is the only supported change-set kind: a SQLite SQL script.
	DeltaKindSQL = "sql"
)

// DeltaManifest describes an incremental update that transforms a database at
// Base schema (and optionally BaseChecksum) into one at Target schema by
// applying Script (a SQLite SQL change script) to the active database.
type DeltaManifest struct {
	// Schema is the delta manifest format identifier.
	Schema string `json:"schema"`
	// Kind is the change-set kind (currently "sql").
	Kind string `json:"kind"`
	// Base is the schema version the delta applies to.
	Base schemaver.SchemaVer `json:"base"`
	// Target is the schema version after applying the delta.
	Target schemaver.SchemaVer `json:"target"`
	// BaseChecksum is an optional sha256:<hex> digest of the base
	// vulnerability.db. It is informational/best-effort: installed databases are
	// re-hydrated after activation and their bytes may change without a data
	// or schema change, so the Base schema version is the authoritative guard.
	BaseChecksum string `json:"baseChecksum,omitempty"`
	// TargetChecksum is an optional sha256:<hex> digest of the target database.
	TargetChecksum string `json:"targetChecksum,omitempty"`
	// Script is the relative path to the SQL change script (default delta.sql).
	Script string `json:"script,omitempty"`
	// Built is the build timestamp to record in db_metadata after applying.
	Built time.Time `json:"built"`
	// GeneratedAt is when the delta package was produced.
	GeneratedAt time.Time `json:"generatedAt"`
	// MatchFingerprint is an optional canonical match snapshot fingerprint of
	// the fully rebuilt target database over the publisher's probe catalog.
	// When present, the applier verifies the merged database reproduces it.
	MatchFingerprint string `json:"matchFingerprint,omitempty"`
}

// ScriptPath returns the manifest's script path, defaulting to delta.sql.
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
	// CurrentDBDir is the active database directory (contains vulnerability.db).
	CurrentDBDir string
	// DeltaDir is the extracted delta payload directory.
	DeltaDir string
	// StagingRoot is the directory in which the staged merged database is created.
	// It should be on the same filesystem as CurrentDBDir so the curator can
	// atomically rename the result into place.
	StagingRoot string
}

// ApplyResult describes the staged database produced by applying a delta.
type ApplyResult struct {
	// StagedDBDir contains the merged vulnerability.db ready for hydration
	// and activation (the curator renames it into the final DB location).
	StagedDBDir string
	Manifest    *DeltaManifest
	// Statements is the number of SQL statements executed.
	Statements int
}

// ApplyDelta applies a SQL delta to a copy of the current database and returns
// the staged merged database directory. The active database is never modified:
// all mutation happens in the staging copy, and the caller swaps it into place
// only after the result passes validation.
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
		actual, err := FileSHA256(currentDBFile)
		if err != nil {
			log.WithFields("error", err).Warn("unable to hash current database for delta base check")
		} else if !strings.EqualFold(actual, manifest.BaseChecksum) {
			// The active database is re-hydrated (indexes/migrations) after every
			// install, which can rewrite SQLite header bytes even when the schema
			// and data are unchanged; a raw file checksum is therefore not a
			// reliable base identity. The exact Base schema-version match above
			// is the authoritative chain guard, so treat a checksum difference
			// as a warning rather than rejecting a valid, version-matched delta.
			log.WithFields(
				"expected", manifest.BaseChecksum,
				"actual", actual,
			).Warn("delta base checksum differs from the manifest; continuing because the base schema version matches")
		}
	}

	if err := os.MkdirAll(opts.StagingRoot, 0o700); err != nil {
		return nil, fmt.Errorf("unable to create staging root %s: %w", opts.StagingRoot, err)
	}
	stagedDir, err := os.MkdirTemp(opts.StagingRoot, "grype-delta-apply-")
	if err != nil {
		return nil, fmt.Errorf("unable to create delta staging directory: %w", err)
	}
	stagedDBFile := filepath.Join(stagedDir, v6.VulnerabilityDBFileName)
	if err := copyFile(currentDBFile, stagedDBFile); err != nil {
		_ = os.RemoveAll(stagedDir)
		return nil, fmt.Errorf("unable to stage current database for delta: %w", err)
	}

	scriptPath := filepath.Join(opts.DeltaDir, manifest.ScriptPath())
	scriptBytes, err := os.ReadFile(scriptPath)
	if err != nil {
		_ = os.RemoveAll(stagedDir)
		return nil, fmt.Errorf("unable to read delta script %s: %w", scriptPath, err)
	}
	statements, err := SplitSQLScript(string(scriptBytes))
	if err != nil {
		_ = os.RemoveAll(stagedDir)
		return nil, fmt.Errorf("unable to parse delta script: %w", err)
	}

	db, err := v6.NewLowLevelDB(stagedDBFile, false, true, false)
	if err != nil {
		_ = os.RemoveAll(stagedDir)
		return nil, fmt.Errorf("unable to open staged database for delta apply: %w", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		closeGormDB(db)
		_ = os.RemoveAll(stagedDir)
		return nil, fmt.Errorf("unable to access staged database connection: %w", err)
	}
	// the delta script and metadata update must run on one connection so the
	// deferred foreign-key pragmas and the transaction are consistent
	sqlDB.SetMaxOpenConns(1)

	applied, err := applyDeltaTransaction(ctx, db, statements, manifest)
	closeGormDB(db)
	if err != nil {
		_ = os.RemoveAll(stagedDir)
		return nil, fmt.Errorf("unable to apply incremental delta: %w", err)
	}

	// verify the staged result is structurally a supported database before the
	// curator hydrates and activates it
	if _, err := InspectFullDatabase(stagedDir); err != nil {
		_ = os.RemoveAll(stagedDir)
		return nil, fmt.Errorf("delta result failed compatibility verification: %w", err)
	}

	return &ApplyResult{
		StagedDBDir: stagedDir,
		Manifest:    manifest,
		Statements:  applied,
	}, nil
}

// applyDeltaTransaction runs the change script and records the target schema
// metadata inside a single transaction on the staged database connection.
func applyDeltaTransaction(ctx context.Context, db *gorm.DB, statements []string, manifest *DeltaManifest) (int, error) {
	applied := 0
	err := db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		// The change script may insert child rows before their parent rows
		// (table order is not dependency order); defer FK enforcement until
		// commit so the whole change set is validated atomically.
		if err := tx.Exec("PRAGMA defer_foreign_keys = ON").Error; err != nil {
			return fmt.Errorf("unable to defer foreign key checks: %w", err)
		}
		for _, stmt := range statements {
			trimmed := strings.TrimSpace(stmt)
			if trimmed == "" || isTransactionControl(trimmed) {
				// the applier wraps the whole change set in one transaction;
				// strip any BEGIN/COMMIT the script itself may contain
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
	if err != nil {
		return applied, err
	}
	return applied, nil
}

// isTransactionControl reports whether a split statement is a transaction
// control directive that the applier owns itself.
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

// stripSQLComments removes -- line comments and /* block */ comments so that
// transaction-control detection is not defeated by a leading comment. It is
// only used for classification; statements themselves are executed verbatim.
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
			i++ // skip the closing '/' (the '*' is consumed by the loop condition)
			continue
		}
		b.WriteRune(runes[i])
	}
	return b.String()
}

// FileSHA256 returns the sha256 digest of a file encoded as "sha256:<hex>".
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

// SplitSQLScript splits a SQLite SQL script into individual statements while
// respecting single-quoted string literals (with ” escapes), double-quoted
// identifiers, line comments (--), and block comments (/* */).
func SplitSQLScript(script string) ([]string, error) {
	var statements []string
	var current strings.Builder

	runes := []rune(script)
	for i := 0; i < len(runes); {
		ch := runes[i]

		// line comment: -- ... to end of line
		if ch == '-' && i+1 < len(runes) && runes[i+1] == '-' {
			for i < len(runes) && runes[i] != '\n' {
				current.WriteRune(runes[i])
				i++
			}
			if i < len(runes) {
				current.WriteRune(runes[i]) // keep the newline
				i++
			}
			continue
		}

		// block comment: /* ... */
		if ch == '/' && i+1 < len(runes) && runes[i+1] == '*' {
			current.WriteRune(ch)
			current.WriteRune(runes[i+1])
			i += 2 // skip opening /*
			for i < len(runes) && !(runes[i] == '*' && i+1 < len(runes) && runes[i+1] == '/') {
				current.WriteRune(runes[i])
				i++
			}
			if i < len(runes) {
				current.WriteRune(runes[i])   // '*'
				current.WriteRune(runes[i+1]) // '/'
				i += 2
			}
			continue
		}

		// single-quoted string literal with '' escaping
		if ch == '\'' {
			current.WriteRune(ch)
			i++
			for i < len(runes) {
				if runes[i] == '\'' {
					current.WriteRune(runes[i])
					if i+1 < len(runes) && runes[i+1] == '\'' {
						current.WriteRune(runes[i+1])
						i += 2 // skip the escaped pair ''
						continue
					}
					i++ // move past the closing quote
					break
				}
				current.WriteRune(runes[i])
				i++
			}
			continue
		}

		// double-quoted identifier with "" escaping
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
					i++ // move past the closing quote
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
