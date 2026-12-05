package identity

import (
	"encoding/csv"
	"strconv"
	"strings"
)

// Markdown renders the mandatory four-column table with Chinese headers.
func (t *Table) Markdown() string {
	if t == nil {
		return ""
	}

	var builder strings.Builder
	builder.WriteString("| 包 | 候选产品 | 置信度 | 匹配结果 |\n")
	builder.WriteString("|---|---|---:|---|\n")
	for _, row := range t.Rows {
		packageCell := row.Package.Name
		if strings.TrimSpace(packageCell) == "" {
			packageCell = "(空包名)"
		}
		if row.Package.ID != "" {
			packageCell += " (`" + row.Package.ID + "`)"
		}

		productCell := row.CandidateProduct.String()
		if productCell == "" || productCell == Wildcard {
			productCell = "(未识别产品)"
		}
		if row.EquivalenceClassID != "" {
			productCell += " [" + row.EquivalenceClassID + "]"
		}

		resultCell := string(row.MatchResult.Status)
		if row.MatchResult.MatchCount > 0 {
			resultCell += ": " + strings.Join(row.MatchResult.VulnerabilityIDs, ", ")
		}
		if row.MatchResult.Error != "" {
			resultCell += ": " + row.MatchResult.Error
		}

		builder.WriteString("| ")
		builder.WriteString(markdownCell(packageCell))
		builder.WriteString(" | ")
		builder.WriteString(markdownCell(productCell))
		builder.WriteString(" | ")
		builder.WriteString(formatConfidence(row.Confidence))
		builder.WriteString(" | ")
		builder.WriteString(markdownCell(resultCell))
		builder.WriteString(" |\n")
	}
	return builder.String()
}

// CSV renders the table with stable machine-readable column names.
func (t *Table) CSV() (string, error) {
	if t == nil {
		return "", nil
	}

	var builder strings.Builder
	writer := csv.NewWriter(&builder)
	header := []string{
		"row_id",
		"package_id",
		"package_name",
		"package_type",
		"candidate_part",
		"candidate_vendor",
		"candidate_product",
		"equivalence_class_id",
		"confidence",
		"version_wildcard",
		"vendor_ambiguous",
		"match_status",
		"match_count",
		"vulnerability_ids",
	}
	if err := writer.Write(header); err != nil {
		return "", err
	}

	for _, row := range t.Rows {
		record := []string{
			row.ID,
			row.Package.ID,
			row.Package.Name,
			row.Package.Type,
			row.CandidateProduct.Part,
			row.CandidateProduct.Vendor,
			row.CandidateProduct.Name,
			row.EquivalenceClassID,
			formatConfidence(row.Confidence),
			boolString(row.VersionWildcard),
			boolString(row.VendorAmbiguous),
			string(row.MatchResult.Status),
			strconv.Itoa(row.MatchResult.MatchCount),
			strings.Join(row.MatchResult.VulnerabilityIDs, ";"),
		}
		if err := writer.Write(record); err != nil {
			return "", err
		}
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return "", err
	}
	return builder.String(), nil
}

func markdownCell(value string) string {
	value = strings.ReplaceAll(value, "|", `\|`)
	value = strings.ReplaceAll(value, "\r", " ")
	value = strings.ReplaceAll(value, "\n", " ")
	return value
}

func formatConfidence(value float64) string {
	return strings.TrimRight(strings.TrimRight(strconv.FormatFloat(value, 'f', 2, 64), "0"), ".")
}

func boolString(value bool) string {
	if value {
		return "true"
	}
	return "false"
}
