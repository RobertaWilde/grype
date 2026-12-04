package update

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"

	"gorm.io/gorm"

	v6 "github.com/anchore/grype/grype/db/v6"
)

// requiredTables are the tables on the match hot path that every supported
// database must contain. A database that is missing any of them has a schema
// this client cannot query correctly (the exact failure mode where a schema
// change silently shrinks match results).
var requiredTables = []string{
	"db_metadata",
	"providers",
	"vulnerability_handles",
	"blobs",
	"packages",
	"affected_package_handles",
	"operating_systems",
	"cpes",
	"affected_cpe_handles",
}

// requiredColumns maps a table to the columns the matcher/reader relies on most
// heavily. Checking these before hydration catches renamed/dropped columns
// that version-only checks can miss.
var requiredColumns = map[string][]string{
	"db_metadata":              {"build_timestamp", "model", "revision", "addition"},
	"affected_package_handles": {"id", "vulnerability_id", "package_id", "operating_system_id", "blob_id"},
	"affected_cpe_handles":     {"id", "vulnerability_id", "cpe_id", "blob_id"},
	"packages":                 {"id", "ecosystem", "name"},
	"cpes":                     {"id", "part", "vendor", "product"},
	"vulnerability_handles":    {"id", "name", "provider_id"},
}

// smokeQueries run representative reads against the match hot path. They use
// LIMIT 1 so they are cheap even on large databases; a schema mismatch surfaces
// as a query error instead of silently returning an empty result set.
var smokeQueries = []string{
	`SELECT model, revision, addition FROM db_metadata LIMIT 1`,
	`SELECT id, vulnerability_id, package_id FROM affected_package_handles LIMIT 1`,
	`SELECT id, vulnerability_id, cpe_id FROM affected_cpe_handles LIMIT 1`,
	`SELECT id, ecosystem, name FROM packages LIMIT 1`,
	`SELECT id, part, vendor, product FROM cpes LIMIT 1`,
}

// CandidateReport is the result of validating a downloaded/extracted update
// payload directory that contains a full vulnerability database.
type CandidateReport struct {
	Dir           string
	Description   *v6.Description
	Compatibility Compatibility
}

// InspectFullDatabase validates a directory containing a full
// vulnerability.db: it reads the metadata version, applies the compatibility
// policy, and verifies the physical schema surface before any hydration
// (AutoMigrate) can mask a structural incompatibility.
func InspectFullDatabase(dbDir string) (*CandidateReport, error) {
	dbFile := filepath.Join(dbDir, v6.VulnerabilityDBFileName)
	desc, err := v6.ReadDescription(dbFile)
	if err != nil {
		return nil, fmt.Errorf("unable to read candidate database description at %s: %w", dbFile, err)
	}
	if desc == nil {
		return nil, fmt.Errorf("candidate database at %s has no metadata", dbFile)
	}

	compat := CheckSchemaCompatibility(desc.SchemaVersion, SupportedSchema)
	report := &CandidateReport{Dir: dbDir, Description: desc, Compatibility: compat}

	if compat.Decision == DecisionIncompatible {
		if structErr := VerifyStructure(dbFile); structErr != nil {
			return report, fmt.Errorf("%w: %s (additionally structural check failed: %v)",
				ErrIncompatibleSchema, compat.Reason, structErr)
		}
		return report, fmt.Errorf("%w: %s", ErrIncompatibleSchema, compat.Reason)
	}

	if err := VerifyStructure(dbFile); err != nil {
		return report, fmt.Errorf("%w: candidate schema %s passed the version policy but failed structural verification: %w",
			ErrIncompatibleSchema, desc.SchemaVersion, err)
	}

	return report, nil
}

// VerifyStructure opens the database read-only (no migrations) and verifies the
// required tables, columns, and representative match-path queries.
func VerifyStructure(dbFilePath string) error {
	db, err := v6.NewLowLevelDB(dbFilePath, false, false, false)
	if err != nil {
		return fmt.Errorf("unable to open database for schema verification: %w", err)
	}
	defer closeGormDB(db)

	rows, err := db.Raw(`SELECT name FROM sqlite_master WHERE type = 'table'`).Rows()
	if err != nil {
		return fmt.Errorf("unable to list tables: %w", err)
	}
	defer rows.Close()

	tables := map[string]struct{}{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return fmt.Errorf("unable to scan table name: %w", err)
		}
		tables[strings.ToLower(name)] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("error iterating tables: %w", err)
	}

	for _, table := range requiredTables {
		if _, ok := tables[table]; !ok {
			return fmt.Errorf("required table %q is missing (schema changed or database is not a Grype v6 DB)", table)
		}
	}

	for table, columns := range requiredColumns {
		got, err := tableColumns(db, table)
		if err != nil {
			return err
		}
		for _, column := range columns {
			if _, ok := got[strings.ToLower(column)]; !ok {
				return fmt.Errorf("required column %q.%q is missing (schema changed)", table, column)
			}
		}
	}

	for _, query := range smokeQueries {
		if err := db.Exec(query).Error; err != nil {
			return fmt.Errorf("match-path smoke query failed (%s): %w", query, err)
		}
	}

	return nil
}

func tableColumns(db *gorm.DB, table string) (map[string]struct{}, error) {
	rows, err := db.Raw(fmt.Sprintf("PRAGMA table_info(%s)", quoteIdentifier(table))).Rows()
	if err != nil {
		return nil, fmt.Errorf("unable to inspect columns of %q: %w", table, err)
	}
	defer rows.Close()

	columns := map[string]struct{}{}
	for rows.Next() {
		var cid int
		var name, colType string
		var notNull, pk int
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &colType, &notNull, &defaultValue, &pk); err != nil {
			return nil, fmt.Errorf("unable to scan columns of %q: %w", table, err)
		}
		columns[strings.ToLower(name)] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating columns of %q: %w", table, err)
	}
	return columns, nil
}

func quoteIdentifier(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

func closeGormDB(db *gorm.DB) {
	if sqlDB, err := db.DB(); err == nil && sqlDB != nil {
		_ = sqlDB.Close()
	}
}
