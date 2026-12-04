package update

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func ref(id, pkg string) MatchRef {
	return MatchRef{Ecosystem: "python", Package: pkg, Version: "1.0.0", Vulnerability: id, Provider: "python"}
}

func TestNewMatchSnapshot_Canonicalizes(t *testing.T) {
	snap := NewMatchSnapshot("probe", []MatchRef{
		ref("CVE-2024-2", "beta"),
		ref("CVE-2024-1", "alpha"),
		ref("CVE-2024-1", "alpha"), // duplicate
	})

	require.Len(t, snap.Matches, 2)
	assert.Equal(t, "alpha", snap.Matches[0].Package)
	assert.Equal(t, "beta", snap.Matches[1].Package)

	// order independence of the fingerprint
	reordered := NewMatchSnapshot("probe", []MatchRef{
		ref("CVE-2024-1", "alpha"),
		ref("CVE-2024-2", "beta"),
	})
	assert.Equal(t, snap.Fingerprint(), reordered.Fingerprint())
}

func TestCompareSnapshots(t *testing.T) {
	before := NewMatchSnapshot("probe", []MatchRef{
		ref("CVE-OLD", "pkg-a"),
		ref("CVE-KEEP", "pkg-b"),
	})

	t.Run("equivalent", func(t *testing.T) {
		after := NewMatchSnapshot("probe", []MatchRef{
			ref("CVE-KEEP", "pkg-b"),
			ref("CVE-OLD", "pkg-a"),
		})
		report := CompareSnapshots(before, after)
		assert.True(t, report.Equivalent)
		assert.Empty(t, report.Added)
		assert.Empty(t, report.Removed)
		assert.False(t, report.ResultLoss)
		assert.Contains(t, report.String(), "equivalent=true")
	})

	t.Run("added and removed is a normal data change", func(t *testing.T) {
		after := NewMatchSnapshot("probe", []MatchRef{
			ref("CVE-KEEP", "pkg-b"),
			ref("CVE-NEW", "pkg-c"),
		})
		report := CompareSnapshots(before, after)
		assert.False(t, report.Equivalent)
		assert.Len(t, report.Added, 1)
		assert.Len(t, report.Removed, 1)
		assert.False(t, report.ResultLoss, "mixed add/remove is not pure result loss")
	})

	t.Run("pure loss signals schema-driven drop", func(t *testing.T) {
		after := NewMatchSnapshot("probe", []MatchRef{
			ref("CVE-KEEP", "pkg-b"),
		})
		report := CompareSnapshots(before, after)
		assert.False(t, report.Equivalent)
		assert.Empty(t, report.Added)
		assert.Len(t, report.Removed, 1)
		assert.True(t, report.ResultLoss)
		assert.Contains(t, report.String(), "WARNING")
	})

	t.Run("fingerprints differ across snapshots", func(t *testing.T) {
		after := NewMatchSnapshot("probe", []MatchRef{ref("CVE-KEEP", "pkg-b")})
		assert.NotEqual(t, before.Fingerprint(), after.Fingerprint())
	})
}

func TestSplitSQLScript(t *testing.T) {
	script := `
-- a line comment; with semicolon
INSERT INTO t (a) VALUES ('x;y''z');
/* block; comment */
UPDATE t SET b = 1 WHERE id = 2;
INSERT INTO t (a) VALUES ("quoted;id");
`
	stmts, err := SplitSQLScript(script)
	require.NoError(t, err)
	require.Len(t, stmts, 3)
	assert.Contains(t, stmts[0], `'x;y''z'`)
	assert.Contains(t, stmts[1], "UPDATE t SET b = 1")
	assert.Contains(t, stmts[2], `"quoted;id"`)
}
