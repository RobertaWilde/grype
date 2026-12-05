package identity

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/vulnerability"
	syftcpe "github.com/anchore/syft/syft/cpe"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

func mustCPE(t *testing.T, value string) syftcpe.CPE {
	t.Helper()
	return syftcpe.Must(value, "")
}

func findRow(t *testing.T, table *Table, packageID, product string) Row {
	t.Helper()
	for _, row := range table.Rows {
		if row.Package.ID == packageID && row.CandidateProduct.Name == product {
			return row
		}
	}
	t.Fatalf("row not found for package=%q product=%q; rows=%+v", packageID, product, table.Rows)
	return Row{}
}

func rowsForPackage(table *Table, packageID string) []Row {
	var rows []Row
	for _, row := range table.Rows {
		if row.Package.ID == packageID {
			rows = append(rows, row)
		}
	}
	return rows
}

func TestResolveBoundaryCoverage(t *testing.T) {
	packages := []pkg.Package{
		{
			ID:      pkg.ID("p1"),
			Name:    "OpenSSL",
			Version: "3.0.0",
			Type:    syftPkg.DebPkg,
			CPEs: []syftcpe.CPE{
				mustCPE(t, "cpe:2.3:a:OpenSSL:OpenSSL:3.0.0:*:*:*:*:*:*:*"),
				mustCPE(t, "cpe:2.3:a:*:openssl:2.*:*:*:*:*:*:*:*"),
				mustCPE(t, "cpe:2.3:a:openssl:openssl:1.1.1:*:*:*:*:*:*:*"),
			},
		},
		{
			ID:      pkg.ID("p2"),
			Name:    "openssl",
			Version: "1.1.1",
			Type:    syftPkg.RpmPkg,
			CPEs: []syftcpe.CPE{
				mustCPE(t, "cpe:2.3:a:OPENSSL:OPENSSL:*:*:*:*:*:*:*:*"),
			},
		},
		{
			ID:      pkg.ID("p3"),
			Name:    "",
			Version: "8.0.0",
			Type:    syftPkg.ApkPkg,
			CPEs: []syftcpe.CPE{
				mustCPE(t, "cpe:2.3:a:curl:curl:8.0.0:*:*:*:*:*:*:*"),
			},
		},
		{
			ID:      pkg.ID("p4"),
			Name:    "",
			Version: "",
			Type:    syftPkg.BinaryPkg,
		},
		{
			ID:      pkg.ID("p5"),
			Name:    "Case_Product",
			Version: "1.0",
			Type:    syftPkg.DebPkg,
			CPEs: []syftcpe.CPE{
				mustCPE(t, "cpe:2.3:a:Vendor:Case_Product:*:*:*:*:*:*:*:*"),
			},
		},
		{
			ID:      pkg.ID("p6"),
			Name:    "CASE-PRODUCT",
			Version: "1.0",
			Type:    syftPkg.DebPkg,
		},
	}

	table := Resolve(packages)

	if table.Stats.PackageCount != len(packages) {
		t.Fatalf("package count = %d, want %d", table.Stats.PackageCount, len(packages))
	}
	if len(table.Rows) != 6 {
		t.Fatalf("row count = %d, want 6: %+v", len(table.Rows), table.Rows)
	}
	if table.Stats.CaseNormalizedMergeCount == 0 {
		t.Fatal("expected case-different identities to be merged")
	}
	if table.Stats.SeparatorNormalizedMergeCount == 0 {
		t.Fatal("expected separator/case variant identities to be merged")
	}

	first := findRow(t, table, "p1", "openssl")
	if first.Confidence < 0.95 {
		t.Fatalf("p1 confidence = %.2f, want >= 0.95", first.Confidence)
	}
	if !first.VersionWildcard {
		t.Fatal("p1 should retain CPE version wildcard evidence")
	}
	if len(first.Evidence) != 4 {
		t.Fatalf("p1 evidence count = %d, want one name plus three CPEs", len(first.Evidence))
	}
	if first.CandidateProduct.Vendor != "openssl" || first.CandidateProduct.Name != "openssl" {
		t.Fatalf("p1 candidate = %+v", first.CandidateProduct)
	}
	if first.MatchResult.Status != StatusPending {
		t.Fatalf("p1 initial status = %q, want pending", first.MatchResult.Status)
	}

	second := findRow(t, table, "p2", "openssl")
	if first.EquivalenceClassID == "" || first.EquivalenceClassID != second.EquivalenceClassID {
		t.Fatalf("case-different OpenSSL rows did not share class: %q vs %q",
			first.EquivalenceClassID, second.EquivalenceClassID)
	}

	var opensslClass *EquivalenceClass
	for i := range table.Classes {
		if table.Classes[i].ID == first.EquivalenceClassID {
			opensslClass = &table.Classes[i]
		}
	}
	if opensslClass == nil {
		t.Fatalf("missing class %q", first.EquivalenceClassID)
	}
	if len(opensslClass.PackageIDs) != 2 ||
		!slicesContains(opensslClass.PackageIDs, "p1") ||
		!slicesContains(opensslClass.PackageIDs, "p2") {
		t.Fatalf("openssl class packages = %v", opensslClass.PackageIDs)
	}

	curl := findRow(t, table, "p3", "curl")
	if curl.Confidence < 0.9 {
		t.Fatalf("empty-name CPE-only confidence = %.2f, want >= 0.9", curl.Confidence)
	}
	if curl.EquivalenceClassID == first.EquivalenceClassID {
		t.Fatal("curl must not merge with openssl")
	}

	unresolvedRows := rowsForPackage(table, "p4")
	if len(unresolvedRows) != 1 {
		t.Fatalf("p4 rows = %d, want 1", len(unresolvedRows))
	}
	unresolved := unresolvedRows[0]
	if unresolved.Confidence != 0 || unresolved.MatchResult.Status != StatusUnresolved {
		t.Fatalf("empty package without CPE = %+v", unresolved)
	}
	if unresolved.EquivalenceClassID == curl.EquivalenceClassID ||
		unresolved.EquivalenceClassID == first.EquivalenceClassID {
		t.Fatal("empty-name package must not join a named product class")
	}

	caseRow := findRow(t, table, "p5", "case_product")
	caseNameRow := findRow(t, table, "p6", "case_product")
	if caseRow.EquivalenceClassID != caseNameRow.EquivalenceClassID {
		t.Fatalf("case/separator variants did not merge: p5=%q p6=%q",
			caseRow.EquivalenceClassID, caseNameRow.EquivalenceClassID)
	}
	if caseRow.CandidateProduct.Vendor != "vendor" {
		t.Fatalf("p5 candidate vendor = %q, want normalized vendor", caseRow.CandidateProduct.Vendor)
	}

	payload, err := json.Marshal(table)
	if err != nil {
		t.Fatalf("marshal table: %v", err)
	}
	var decoded Table
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatalf("unmarshal table: %v", err)
	}
	if len(decoded.Rows) != len(table.Rows) {
		t.Fatal("JSON round trip changed row count")
	}

	markdown := table.Markdown()
	for _, wanted := range []string{
		"| 包 | 候选产品 | 置信度 | 匹配结果 |",
		"OpenSSL",
		"openssl",
		"curl",
		"(空包名)",
		"Case_Product",
		"case_product",
	} {
		if !strings.Contains(markdown, wanted) {
			t.Fatalf("Markdown table missing %q:\n%s", wanted, markdown)
		}
	}

	csvText, err := table.CSV()
	if err != nil {
		t.Fatalf("render CSV: %v", err)
	}
	reader := csv.NewReader(strings.NewReader(csvText))
	records, err := reader.ReadAll()
	if err != nil {
		t.Fatalf("parse CSV: %v", err)
	}
	if len(records) != len(table.Rows)+1 {
		t.Fatalf("CSV records = %d, want %d including header", len(records), len(table.Rows)+1)
	}
	header := strings.Join(records[0], ",")
	for _, column := range []string{"package_name", "candidate_product", "confidence", "match_status"} {
		if !strings.Contains(header, column) {
			t.Fatalf("CSV header %q missing %q", header, column)
		}
	}
}

func TestResolveCPEVersionWildcardDoesNotSplitClass(t *testing.T) {
	table := Resolve([]pkg.Package{{
		ID:   pkg.ID("wild"),
		Name: "nginx",
		Type: syftPkg.DebPkg,
		CPEs: []syftcpe.CPE{
			mustCPE(t, "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*"),
			mustCPE(t, "cpe:2.3:a:NGINX:NGINX:1.24.0:*:*:*:*:*:*:*"),
			mustCPE(t, "cpe:2.3:a:nginx:nginx:1.25.*:*:*:*:*:*:*:*"),
		},
	}})

	if len(table.Rows) != 1 {
		t.Fatalf("rows = %d, want one merged candidate: %+v", len(table.Rows), table.Rows)
	}
	row := table.Rows[0]
	if row.CandidateProduct.Name != "nginx" {
		t.Fatalf("candidate product = %q", row.CandidateProduct.Name)
	}
	if len(row.Evidence) != 4 {
		t.Fatalf("evidence = %d, want name plus three CPEs", len(row.Evidence))
	}
	if !row.VersionWildcard {
		t.Fatal("version wildcard was not recorded")
	}
	if table.Stats.EquivalenceClassCount != 1 {
		t.Fatalf("classes = %d, want 1", table.Stats.EquivalenceClassCount)
	}
}

func TestResolveEmptyNamesDoNotShareClass(t *testing.T) {
	table := Resolve([]pkg.Package{
		{ID: pkg.ID("e1"), Name: "", Type: syftPkg.ApkPkg},
		{ID: pkg.ID("e2"), Name: "   ", Type: syftPkg.ApkPkg},
		{ID: pkg.ID("e3"), Name: "", Type: syftPkg.DebPkg},
	})

	if len(table.Rows) != 3 {
		t.Fatalf("rows = %d, want 3", len(table.Rows))
	}
	classes := make(map[string]struct{})
	for _, row := range table.Rows {
		if row.Confidence != 0 || row.MatchResult.Status != StatusUnresolved {
			t.Fatalf("empty-name row not unresolved: %+v", row)
		}
		if _, exists := classes[row.EquivalenceClassID]; exists {
			t.Fatalf("empty-name packages shared class %q", row.EquivalenceClassID)
		}
		classes[row.EquivalenceClassID] = struct{}{}
	}
}

func TestResolveCaseOnlyPackageNamesMerge(t *testing.T) {
	table := Resolve([]pkg.Package{
		{ID: pkg.ID("n1"), Name: "OpenSSL", Type: syftPkg.DebPkg},
		{ID: pkg.ID("n2"), Name: "openssl", Type: syftPkg.DebPkg},
		{ID: pkg.ID("n3"), Name: "OPENSSL", Type: syftPkg.DebPkg},
	})

	if len(table.Rows) != 3 {
		t.Fatalf("rows = %d, want one row per package", len(table.Rows))
	}
	classID := table.Rows[0].EquivalenceClassID
	for _, row := range table.Rows[1:] {
		if row.EquivalenceClassID != classID {
			t.Fatalf("case variants split classes: %q vs %q", classID, row.EquivalenceClassID)
		}
		if row.CandidateProduct.Name != "openssl" {
			t.Fatalf("canonical product = %q, want openssl", row.CandidateProduct.Name)
		}
	}
}

func TestResolveBlankPackageNameWithCPEsDoesNotMergeThroughBlankName(t *testing.T) {
	table := Resolve([]pkg.Package{{
		ID:   pkg.ID("blank-cpe"),
		Name: "   ",
		Type: syftPkg.DebPkg,
		CPEs: []syftcpe.CPE{
			mustCPE(t, "cpe:2.3:a:curl:curl:8.0.0:*:*:*:*:*:*:*"),
			mustCPE(t, "cpe:2.3:a:wget:wget:1.21:*:*:*:*:*:*:*"),
		},
	}})

	if len(table.Rows) != 2 {
		t.Fatalf("rows = %d, want two CPE candidate rows: %+v", len(table.Rows), table.Rows)
	}
	products := map[string]string{}
	for _, row := range table.Rows {
		if row.Package.Name != "   " {
			t.Fatalf("raw package name was not retained: %q", row.Package.Name)
		}
		products[row.CandidateProduct.Name] = row.EquivalenceClassID
	}
	if products["curl"] == "" || products["wget"] == "" || products["curl"] == products["wget"] {
		t.Fatalf("blank name incorrectly merged CPE candidates: %+v", products)
	}
	for _, class := range table.Classes {
		for _, key := range class.IdentityKeys {
			if strings.Contains(key, "name:") && strings.HasSuffix(key, ":*") {
				t.Fatalf("blank package name created wildcard identity key %q", key)
			}
		}
	}
}

func TestResolveKeepsDistinctProductsSeparate(t *testing.T) {
	table := Resolve([]pkg.Package{{
		ID:   pkg.ID("multi"),
		Name: "",
		Type: syftPkg.DebPkg,
		CPEs: []syftcpe.CPE{
			mustCPE(t, "cpe:2.3:a:vendor_a:alpha:1.0:*:*:*:*:*:*:*"),
			mustCPE(t, "cpe:2.3:a:vendor_b:beta:1.0:*:*:*:*:*:*:*"),
		},
	}})

	if len(table.Rows) != 2 {
		t.Fatalf("rows = %d, want two distinct candidate products: %+v", len(table.Rows), table.Rows)
	}
	products := map[string]string{}
	for _, row := range table.Rows {
		products[row.CandidateProduct.Name] = row.EquivalenceClassID
	}
	if products["alpha"] == "" || products["beta"] == "" || products["alpha"] == products["beta"] {
		t.Fatalf("distinct products were not separated: %+v", products)
	}
}

func TestTableEvaluatePrecision(t *testing.T) {
	table := Resolve([]pkg.Package{
		{
			ID:   pkg.ID("good"),
			Name: "openssl",
			Type: syftPkg.DebPkg,
			CPEs: []syftcpe.CPE{
				mustCPE(t, "cpe:2.3:a:openssl:openssl:1.0.0:*:*:*:*:*:*:*"),
			},
		},
		{
			ID:   pkg.ID("none"),
			Name: "curl",
			Type: syftPkg.DebPkg,
			CPEs: []syftcpe.CPE{
				mustCPE(t, "cpe:2.3:a:curl:curl:8.0.0:*:*:*:*:*:*:*"),
			},
		},
		{ID: pkg.ID("empty"), Name: ""},
	})

	expected := make(map[string][]string)
	for _, row := range table.Rows {
		switch row.Package.ID {
		case "good":
			expected[row.ID] = []string{"CVE-2024-0001", "CVE-2024-0002"}
		case "none":
			expected[row.ID] = []string{}
		}
	}

	matcher := func(_ context.Context, row Row) ([]string, error) {
		if row.CandidateProduct.Name == "openssl" {
			return []string{"CVE-2024-0001", "CVE-2024-0001"}, nil
		}
		return nil, nil
	}

	report, err := table.Evaluate(context.Background(), matcher, WithExpectedMatches(expected))
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if !report.Labeled {
		t.Fatal("expected labeled precision report")
	}
	if report.RowsEvaluated != 2 || report.RowsMatched != 1 || report.RowsNoMatch != 1 || report.RowsSkipped != 1 {
		t.Fatalf("row counts = %+v", report)
	}
	if report.TruePositives != 1 || report.FalsePositives != 0 || report.FalseNegatives != 1 {
		t.Fatalf("confusion counts TP=%d FP=%d FN=%d", report.TruePositives, report.FalsePositives, report.FalseNegatives)
	}
	if report.Precision != 1 || report.Recall != 0.5 || report.F1 != 2.0/3.0 {
		t.Fatalf("metrics precision=%f recall=%f f1=%f", report.Precision, report.Recall, report.F1)
	}

	var matched *Row
	for i := range table.Rows {
		if table.Rows[i].Package.ID == "good" {
			matched = &table.Rows[i]
		}
	}
	if matched == nil || matched.MatchResult.Status != StatusMatched ||
		len(matched.MatchResult.VulnerabilityIDs) != 1 ||
		matched.MatchResult.VulnerabilityIDs[0] != "CVE-2024-0001" {
		t.Fatalf("good row result = %+v", matched)
	}

	foundBucket := false
	for _, bucket := range report.ConfidenceBuckets {
		if bucket.Threshold == 0.99 && bucket.Rows == 2 && bucket.Matched == 1 {
			foundBucket = true
		}
	}
	if !foundBucket {
		t.Fatalf("confidence buckets = %+v", report.ConfidenceBuckets)
	}
}

func TestApplyGrypeMatchesCorrelatesCPE(t *testing.T) {
	table := Resolve([]pkg.Package{{
		ID:   pkg.ID("pkg-1"),
		Name: "openssl",
		Type: syftPkg.DebPkg,
		CPEs: []syftcpe.CPE{
			mustCPE(t, "cpe:2.3:a:openssl:openssl:3.0.0:*:*:*:*:*:*:*"),
		},
	}})

	table.ApplyMatches([]match.Match{{
		Vulnerability: vulnerability.Vulnerability{Reference: vulnerability.Reference{ID: "CVE-2024-1234"}},
		Package:       pkg.Package{ID: pkg.ID("pkg-1"), Name: "openssl"},
		Details: match.Details{{
			Type: match.CPEMatch,
			SearchedBy: match.CPEParameters{
				CPEs: []string{"cpe:2.3:a:OpenSSL:OpenSSL:3.0.0:*:*:*:*:*:*:*"},
			},
		}},
	}})

	row := table.Rows[0]
	if row.MatchResult.Status != StatusMatched || row.MatchResult.MatchCount != 1 ||
		len(row.MatchResult.VulnerabilityIDs) != 1 || row.MatchResult.VulnerabilityIDs[0] != "CVE-2024-1234" {
		t.Fatalf("match result = %+v", row.MatchResult)
	}
}

func slicesContains(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}
