package identity

import (
	"strings"
	"unicode"
)

const Wildcard = "*"

// NormalizeField canonicalizes one CPE or package-name field for equality
// testing. It is case-insensitive and treats underscores, hyphens, dots and
// whitespace as equivalent separators. Wildcards are preserved.
func NormalizeField(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || value == Wildcard || value == "-" {
		return Wildcard
	}

	var builder strings.Builder
	builder.Grow(len(value))
	for _, r := range value {
		switch {
		case unicode.IsSpace(r), r == '_', r == '-', r == '.':
			builder.WriteRune('_')
		default:
			builder.WriteRune(unicode.ToLower(r))
		}
	}

	return collapseSeparators(strings.Trim(builder.String(), "_"))
}

// NormalizeProduct is the product-name normalization used by equivalence keys.
func NormalizeProduct(value string) string {
	return NormalizeField(value)
}

func collapseSeparators(value string) string {
	for strings.Contains(value, "__") {
		value = strings.ReplaceAll(value, "__", "_")
	}
	return value
}

// FieldsCompatible reports whether two identity fields can denote the same
// value. An empty or wildcard field is a CPE/name wildcard.
func FieldsCompatible(a, b string) bool {
	normalizedA := NormalizeField(a)
	normalizedB := NormalizeField(b)
	if normalizedA == Wildcard || normalizedB == Wildcard {
		return true
	}
	return normalizedA == normalizedB
}

// IsWildcardVersion reports whether a CPE version uses ANY, NA or a wildcard.
func IsWildcardVersion(version string) bool {
	version = strings.TrimSpace(version)
	if version == "" || version == Wildcard || version == "-" || strings.EqualFold(version, "NA") {
		return true
	}
	return strings.ContainsAny(version, "*?")
}

func packageScope(typeName string, language string) string {
	if strings.TrimSpace(language) != "" {
		return "language:" + NormalizeField(language)
	}
	if strings.TrimSpace(typeName) != "" {
		return "package-type:" + NormalizeField(typeName)
	}
	return "package-type:unknown"
}

func packageNameKey(packageName string, typeName string, language string) string {
	return "name:" + packageScope(typeName, language) + ":" + NormalizeProduct(packageName)
}

func cpeIdentityKey(part, vendor, product string) string {
	return "cpe:" + NormalizeField(part) + ":" + NormalizeField(vendor) + ":" + NormalizeProduct(product)
}
