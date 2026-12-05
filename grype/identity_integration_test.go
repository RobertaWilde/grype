package grype

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/anchore/grype/grype/identity"
	"github.com/anchore/grype/grype/match"
	matcherMock "github.com/anchore/grype/grype/matcher/mock"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/vulnerability"
	vulnerabilityMock "github.com/anchore/grype/grype/vulnerability/mock"
	"github.com/anchore/syft/syft/cpe"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

func TestVulnerabilityMatcherBuildsIdentityTableBeforeMatching(t *testing.T) {
	packageValue := pkg.Package{
		ID:      pkg.ID("identity-integration-pkg"),
		Name:    "OpenSSL",
		Version: "3.0.0",
		Type:    syftPkg.DebPkg,
		CPEs: []cpe.CPE{
			cpe.Must("cpe:2.3:a:OpenSSL:OpenSSL:3.0.0:*:*:*:*:*:*:*", ""),
		},
	}

	matcher := matcherMock.New(syftPkg.DebPkg, func(_ vulnerability.Provider, got pkg.Package) ([]match.Match, []match.IgnoreFilter, error) {
		return []match.Match{{
			Vulnerability: vulnerability.Vulnerability{
				Reference: vulnerability.Reference{ID: "CVE-2024-IDENTITY", Namespace: "nvd:cpe"},
			},
			Package: got,
			Details: match.Details{{
				Type: match.CPEMatch,
				SearchedBy: match.CPEParameters{
					CPEs: []string{"cpe:2.3:a:OpenSSL:OpenSSL:3.0.0:*:*:*:*:*:*:*"},
				},
			}},
		}}, nil, nil
	})

	m := &VulnerabilityMatcher{
		VulnerabilityProvider: vulnerabilityMock.VulnerabilityProvider(),
		Matchers:              []match.Matcher{matcher},
	}

	matches, ignored, err := m.FindMatches([]pkg.Package{packageValue}, pkg.Context{})
	require.NoError(t, err)
	require.Empty(t, ignored)
	require.Equal(t, 1, matches.Count())

	table := m.ProductIdentityTable()
	require.NotNil(t, table)
	require.Len(t, table.Rows, 1)

	row := table.Rows[0]
	require.Equal(t, "identity-integration-pkg", row.Package.ID)
	require.Equal(t, "openssl", row.CandidateProduct.Name)
	require.Equal(t, "openssl", row.CandidateProduct.Vendor)
	require.GreaterOrEqual(t, row.Confidence, 0.95)
	require.Equal(t, identity.StatusMatched, row.MatchResult.Status)
	require.Equal(t, 1, row.MatchResult.MatchCount)
	require.Equal(t, []string{"CVE-2024-IDENTITY"}, row.MatchResult.VulnerabilityIDs)

	markdown := table.Markdown()
	require.Contains(t, markdown, "| 包 | 候选产品 | 置信度 | 匹配结果 |")
	require.Contains(t, markdown, "CVE-2024-IDENTITY")
}
