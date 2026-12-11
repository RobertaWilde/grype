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
// database must contain. A database missing any of them has a schema this
// client cannot query correctly.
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

// requiredColumns maps a table to the columns the matcher/reader relies on.
// Checking these before hydration catches renamed or dropped columns that
// version-only checks can miss.
var requiredColumns = map[string][]string{
	"db_metadata":              {"build_timestamp", "model", "revision", "addition"},
	"affected_package_handles": {"id", "vulnerability_id", "package_id", "operating_system_id", "blob_id"},
	"affected_cpe_handles":     {"id", "vulnerability_id", "cpe_id", "blob_id"},
	"packages":                 {"id", "ecosystem", "name"},
	"cpes":                     {"id", "part", "vendor", "product"},
	"vulnerability_handles":    {"id", "name", "provider_id"},
}

// smokeQueries run representative reads against the match hot path. They use
// LIMIT 1 so they stay cheap even on large databases.
var smokeQueries = []string{
	`SELECT model, revision, addition FROM db_metadata LIMIT 1`,
	`SELECT id, vulnerability_id, package_id FROM affected_package_handles LIMIT 1`,
	`SELECT id, vulnerability_id, cpe_id FROM affected_cpe_handles LIMIT 1`,
	`SELECT id, ecosystem, name FROM packages LIMIT 1`,
	`SELECT id, part, vendor, product FROM cpes LIMIT 1`,
}

// CandidateReport is the result of validating an update payload containing a
// full vulnerability database.
type CandidateReport struct {
	Dir           string
	Description   *v6.Description
	Compatibility Compatibility
}

// InspectFullDatabase validates a directory containing a full
// vulnerability.db. It applies the compatibility policy and verifies the
// physical schema surface before hydration can mask an incompatibility.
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

// VerifyStructure opens the database read-only and verifies the required
// tables, columns, and representative match-path queries.
func VerifyStructure(dbFilePath string) error {
	db, err := v6.NewLowLevelDB(dbFilePath, false, false, false)
	if err != nil {
		return fmt.Errorf("unable to open database for schema verification: %w", err)
	}
	defer closeGormDB(db)

	tables, err := sqliteTables(db)
	if err != nil {
		return err
	}
	for _, table := range requiredTables {
		if _, ok := tables[strings.ToLower(table)]; !ok {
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

// TableCounts returns row counts for the match-path tables. Curators can use
// this as a cheap secondary signal that a database update did not silently
// drop a large amount of data.
func TableCounts(dbFilePath string) (map[string]int64, error) {
	db, err := v6.NewLowLevelDB(dbFilePath, false, false, false)
	if err != nil {
		return nil, fmt.Errorf("unable to open database for row counts: %w", err)
	}
	defer closeGormDB(db)

	counts := make(map[string]int64, len(requiredTables))
	for _, table := range requiredTables {
		var count int64
		if err := db.Raw(fmt.Sprintf("SELECT COUNT(*) FROM %s", quoteIdentifier(table))).Scan(&count).Error; err != nil {
			return nil, fmt.Errorf("unable to count rows in %q: %w", table, err)
		}
		counts[table] = count
	}
	return counts, nil
}

func sqliteTables(db *gorm.DB) (map[string]struct{}, error) {
	rows, err := db.Raw(`SELECT name FROM sqlite_master WHERE type = 'table'`).Rows()
	if err != nil {
		return nil, fmt.Errorf("unable to list tables: %w", err)
	}
	defer rows.Close()

	tables := map[string]struct{}{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("unable to scan table name: %w", err)
		}
		tables[strings.ToLower(name)] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating tables: %w", err)
	}
	return tables, nil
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
