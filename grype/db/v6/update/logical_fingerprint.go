package update

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"sort"
	"strings"

	"gorm.io/gorm"

	v6 "github.com/anchore/grype/grype/db/v6"
)

// LogicalFingerprint hashes every user table and row in a database in a
// canonical order. It is independent of SQLite page layout, index ordering, and
// vacuum/auto-migrate byte-level differences, so it can compare an
// incrementally merged database with an independently built full database.
func LogicalFingerprint(dbFilePath string) (string, error) {
	db, err := v6.NewLowLevelDB(dbFilePath, false, false, false)
	if err != nil {
		return "", fmt.Errorf("unable to open database for logical fingerprint: %w", err)
	}
	defer closeGormDB(db)

	var tableNames []string
	if err := db.Raw(`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`).
		Scan(&tableNames).Error; err != nil {
		return "", fmt.Errorf("unable to list tables for logical fingerprint: %w", err)
	}

	h := sha256.New()
	for _, table := range tableNames {
		if err := hashTable(h, db, table); err != nil {
			return "", err
		}
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

func hashTable(h hash.Hash, db *gorm.DB, table string) error {
	rows, err := db.Raw(fmt.Sprintf("SELECT * FROM %s", quoteIdentifier(table))).Rows()
	if err != nil {
		return fmt.Errorf("unable to read table %q for logical fingerprint: %w", table, err)
	}
	defer rows.Close()

	columns, err := rows.Columns()
	if err != nil {
		return err
	}
	sort.Strings(columns)
	columnIndex := make(map[string]int, len(columns))
	for i, column := range columns {
		columnIndex[column] = i
	}

	var rowCount uint64
	var sumLo, sumHi uint64
	var xorLo, xorHi uint64
	for rows.Next() {
		values := make([]any, len(columns))
		dests := make([]any, len(columns))
		for i := range values {
			dests[i] = &values[i]
		}
		if err := rows.Scan(dests...); err != nil {
			return fmt.Errorf("unable to scan table %q for logical fingerprint: %w", table, err)
		}

		parts := make([]string, 0, len(columns))
		for _, column := range columns {
			value := normalizeScanned(values[columnIndex[column]])
			parts = append(parts, fmt.Sprintf("%s=%T:%s", column, value, literalValue(value)))
		}
		rowHash := sha256.Sum256([]byte(strings.Join(parts, "\x1f")))
		lo := binary.LittleEndian.Uint64(rowHash[:8])
		hi := binary.LittleEndian.Uint64(rowHash[8:16])
		rowCount++
		xorLo ^= lo
		xorHi ^= hi
		var carry uint64
		sumLo, carry = add64(sumLo, lo)
		sumHi = sumHi + hi + carry
	}
	if err := rows.Err(); err != nil {
		return err
	}

	fmt.Fprintf(h, "table:%s;columns:%s;rows:%d;sum:%016x%016x;xor:%016x%016x\n",
		table, strings.Join(columns, ","), rowCount, sumHi, sumLo, xorHi, xorLo)
	return nil
}

func add64(a, b uint64) (uint64, uint64) {
	sum := a + b
	if sum < a {
		return sum, 1
	}
	return sum, 0
}
