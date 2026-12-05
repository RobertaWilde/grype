package identity

import (
	"time"

	"github.com/anchore/grype/grype/match"
	syftcpe "github.com/anchore/syft/syft/cpe"
)

// ApplyMatches attaches completed Grype matches to the table rows. CPE match
// details are correlated by product/vendor/part; package and ecosystem matches
// fall back to the package name and finally to the whole package row set.
func (t *Table) ApplyMatches(matches []match.Match) {
	if t == nil {
		return
	}

	indexesByPackage := make(map[string][]int)
	for index := range t.Rows {
		packageID := t.Rows[index].Package.ID
		indexesByPackage[packageID] = append(indexesByPackage[packageID], index)
	}

	predicted := make(map[int]map[string]struct{})
	addMatchID := func(rowIndex int, vulnerabilityID string) {
		if vulnerabilityID == "" {
			return
		}
		if predicted[rowIndex] == nil {
			predicted[rowIndex] = make(map[string]struct{})
		}
		predicted[rowIndex][vulnerabilityID] = struct{}{}
	}

	for _, matched := range matches {
		rowIndexes := indexesByPackage[string(matched.Package.ID)]
		if len(rowIndexes) == 0 {
			continue
		}

		searchedCPEs := searchedCPEStrings(matched.Details)
		targets := t.correlateRows(rowIndexes, matched.Package.Name, searchedCPEs)
		for _, rowIndex := range targets {
			addMatchID(rowIndex, matched.Vulnerability.ID)
		}
	}

	now := time.Now()
	for index := range t.Rows {
		ids := sortedSet(predicted[index])
		status := StatusNoMatch
		if len(ids) > 0 {
			status = StatusMatched
		} else if t.Rows[index].Confidence == 0 {
			status = StatusUnresolved
		}
		t.Rows[index].MatchResult = MatchResult{
			Status:           status,
			MatchCount:       len(ids),
			VulnerabilityIDs: ids,
			EvaluatedAt:      now,
		}
	}
}

func searchedCPEStrings(details match.Details) []string {
	var values []string
	for _, detail := range details {
		parameters, ok := detail.SearchedBy.(match.CPEParameters)
		if !ok {
			continue
		}
		values = append(values, parameters.CPEs...)
	}
	return uniqueSortedStrings(values)
}

func (t *Table) correlateRows(rowIndexes []int, packageName string, searchedCPEs []string) []int {
	for _, cpeString := range searchedCPEs {
		parsed, err := syftcpe.New(cpeString, "")
		if err != nil {
			continue
		}
		var targets []int
		for _, rowIndex := range rowIndexes {
			if rowContainsCPE(t.Rows[rowIndex], parsed.Attributes) {
				targets = appendUniqueInt(targets, rowIndex)
			}
		}
		if len(targets) > 0 {
			return targets
		}
	}

	name := NormalizeProduct(packageName)
	if name != Wildcard {
		var targets []int
		for _, rowIndex := range rowIndexes {
			row := t.Rows[rowIndex]
			if row.CandidateProduct.Name == name {
				targets = appendUniqueInt(targets, rowIndex)
				continue
			}
			for _, evidence := range row.Evidence {
				if evidence.Kind == EvidencePackageName && evidence.Product == name {
					targets = appendUniqueInt(targets, rowIndex)
					break
				}
			}
		}
		if len(targets) > 0 {
			return targets
		}
	}

	return append([]int(nil), rowIndexes...)
}

func rowContainsCPE(row Row, searched syftcpe.Attributes) bool {
	for _, evidence := range row.Evidence {
		if evidence.Kind != EvidenceCPE {
			continue
		}
		if FieldsCompatible(evidence.Part, searched.Part) &&
			FieldsCompatible(evidence.Vendor, searched.Vendor) &&
			FieldsCompatible(evidence.Product, searched.Product) {
			return true
		}
	}
	return false
}

func sortedSet(values map[string]struct{}) []string {
	if len(values) == 0 {
		return nil
	}
	out := make([]string, 0, len(values))
	for value := range values {
		out = append(out, value)
	}
	return uniqueSortedStrings(out)
}

func appendUniqueInt(values []int, value int) []int {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}
