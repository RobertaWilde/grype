package commands

import (
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/anchore/grype/grype/identity"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/syft/syft/cpe"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

func TestWriteIdentityTableFormats(t *testing.T) {
	table := identity.Resolve([]pkg.Package{{
		ID:   pkg.ID("cli-identity"),
		Name: "OpenSSL",
		Type: syftPkg.DebPkg,
		CPEs: []cpe.CPE{
			cpe.Must("cpe:2.3:a:OpenSSL:OpenSSL:3.0.0:*:*:*:*:*:*:*", ""),
		},
	}})
	table.ApplyMatches(nil)

	t.Run("csv", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "identity.csv")
		require.NoError(t, writeIdentityTable(path, table))
		contents, err := os.ReadFile(path)
		require.NoError(t, err)
		records, err := csv.NewReader(strings.NewReader(string(contents))).ReadAll()
		require.NoError(t, err)
		require.Len(t, records, 2)
		require.Contains(t, records[0], "candidate_product")
		require.Equal(t, "openssl", records[1][6])
	})

	t.Run("markdown", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "identity.md")
		require.NoError(t, writeIdentityTable(path, table))
		contents, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Contains(t, string(contents), "| 包 | 候选产品 | 置信度 | 匹配结果 |")
		require.Contains(t, string(contents), "openssl")
	})

	t.Run("json", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "identity.json")
		require.NoError(t, writeIdentityTable(path, table))
		contents, err := os.ReadFile(path)
		require.NoError(t, err)
		var decoded identity.Table
		require.NoError(t, json.Unmarshal(contents, &decoded))
		require.Len(t, decoded.Rows, 1)
		require.Equal(t, identity.StatusNoMatch, decoded.Rows[0].MatchResult.Status)
	})

	require.NoError(t, writeIdentityTable("", table))
	require.Error(t, writeIdentityTable(filepath.Join(t.TempDir(), "missing.json"), nil))
}
