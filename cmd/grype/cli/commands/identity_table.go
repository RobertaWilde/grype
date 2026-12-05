package commands

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/anchore/grype/grype/identity"
)

func writeIdentityTable(path string, table *identity.Table) error {
	if path == "" {
		return nil
	}
	if table == nil {
		return fmt.Errorf("identity table is unavailable")
	}

	var contents []byte
	var err error
	switch strings.ToLower(filepath.Ext(path)) {
	case ".csv":
		csvContents, csvErr := table.CSV()
		if csvErr != nil {
			return fmt.Errorf("render identity CSV: %w", csvErr)
		}
		contents = []byte(csvContents)
	case ".md", ".markdown":
		contents = []byte(table.Markdown())
	default:
		contents, err = json.MarshalIndent(table, "", "  ")
		if err != nil {
			return fmt.Errorf("marshal identity JSON: %w", err)
		}
	}

	if err := os.WriteFile(path, contents, 0o600); err != nil {
		return fmt.Errorf("write identity table %q: %w", path, err)
	}
	return nil
}
