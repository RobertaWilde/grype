package identity

import "time"

// MatchStatus describes the outcome attached to one package-candidate row.
type MatchStatus string

const (
	// StatusPending means the table has been resolved but matching has not run yet.
	StatusPending MatchStatus = "pending"
	// StatusMatched means at least one vulnerability was associated with the candidate.
	StatusMatched MatchStatus = "matched"
	// StatusNoMatch means matching completed without a vulnerability for the candidate.
	StatusNoMatch MatchStatus = "no_match"
	// StatusUnresolved means the package had neither a usable name nor a CPE product.
	StatusUnresolved MatchStatus = "unresolved"
	// StatusError means the matcher returned an error for the candidate.
	StatusError MatchStatus = "error"
)

// EvidenceKind identifies where a product identity came from.
type EvidenceKind string

const (
	EvidencePackageName EvidenceKind = "package-name"
	EvidenceCPE         EvidenceKind = "cpe"
)

// Product is the canonical candidate product shown in the resolution table.
type Product struct {
	Part   string `json:"part,omitempty"`
	Vendor string `json:"vendor,omitempty"`
	Name   string `json:"product"`
	CPE    string `json:"cpe,omitempty"`
}

func (p Product) String() string {
	if p.Vendor != "" && p.Vendor != Wildcard {
		return p.Vendor + "/" + p.Name
	}
	return p.Name
}

// PackageRef is the minimal package coordinate retained by a table row.
type PackageRef struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Type    string `json:"type,omitempty"`
	Version string `json:"version,omitempty"`
}

// Evidence is one raw identifier that supports a candidate row.
type Evidence struct {
	Kind            EvidenceKind `json:"kind"`
	Raw             string       `json:"raw"`
	NormalizedKey   string       `json:"normalized_key"`
	Source          string       `json:"source,omitempty"`
	Confidence      float64      `json:"confidence"`
	Part            string       `json:"part,omitempty"`
	Vendor          string       `json:"vendor,omitempty"`
	Product         string       `json:"product,omitempty"`
	RawVendor       string       `json:"raw_vendor,omitempty"`
	RawProduct      string       `json:"raw_product,omitempty"`
	Version         string       `json:"version,omitempty"`
	VersionWildcard bool         `json:"version_wildcard,omitempty"`
}

// MatchResult is the fourth column of the required package-candidate table.
type MatchResult struct {
	Status           MatchStatus `json:"status"`
	MatchCount       int         `json:"match_count"`
	VulnerabilityIDs []string    `json:"vulnerability_ids,omitempty"`
	Error            string      `json:"error,omitempty"`
	EvaluatedAt      time.Time   `json:"evaluated_at,omitempty"`
}

// Row is one package-candidate product-confidence-match result record.
type Row struct {
	ID                 string      `json:"id"`
	Package            PackageRef  `json:"package"`
	CandidateProduct   Product     `json:"candidate_product"`
	EquivalenceClassID string      `json:"equivalence_class_id"`
	Confidence         float64     `json:"confidence"`
	VendorAmbiguous    bool        `json:"vendor_ambiguous,omitempty"`
	VersionWildcard    bool        `json:"version_wildcard,omitempty"`
	Evidence           []Evidence  `json:"evidence"`
	MatchResult        MatchResult `json:"match_result"`
}

// EquivalenceClass groups identifiers that resolve to the same product identity.
type EquivalenceClass struct {
	ID               string   `json:"id"`
	CanonicalProduct Product  `json:"canonical_product"`
	IdentityKeys     []string `json:"identity_keys"`
	PackageIDs       []string `json:"package_ids"`
	EvidenceCount    int      `json:"evidence_count"`
	Confidence       float64  `json:"confidence"`
}

// Stats summarizes the merge before matching.
type Stats struct {
	PackageCount                  int           `json:"package_count"`
	RowCount                      int           `json:"candidate_row_count"`
	EvidenceCount                 int           `json:"evidence_count"`
	EquivalenceClassCount         int           `json:"equivalence_class_count"`
	MultiEvidenceRowCount         int           `json:"multi_evidence_row_count"`
	CaseNormalizedMergeCount      int           `json:"case_normalized_merge_count"`
	SeparatorNormalizedMergeCount int           `json:"separator_normalized_merge_count"`
	MultipleCPEPackageCount       int           `json:"multiple_cpe_package_count"`
	WildcardVersionRowCount       int           `json:"wildcard_version_row_count"`
	EmptyNamePackageCount         int           `json:"empty_name_package_count"`
	UnresolvedPackageCount        int           `json:"unresolved_package_count"`
	AmbiguousVendorRowCount       int           `json:"ambiguous_vendor_row_count"`
	MergeDuration                 time.Duration `json:"merge_duration"`
	MergeDurationMilliseconds     float64       `json:"merge_duration_ms"`
}

// Table is the required package-candidate product-confidence-match result table
// together with the equivalence classes produced before matching.
type Table struct {
	Rows    []Row              `json:"rows"`
	Classes []EquivalenceClass `json:"equivalence_classes"`
	Stats   Stats              `json:"stats"`
}

// Options controls deterministic identity merging.
type Options struct {
	// Aliases maps normalized product names that are known to name the same product.
	Aliases map[string]string
}

// Option configures a Resolver.
type Option func(*Options)

// WithAliases adds explicit normalized product-name equivalence edges.
func WithAliases(aliases map[string]string) Option {
	return func(cfg *Options) {
		cfg.Aliases = make(map[string]string, len(aliases))
		for from, to := range aliases {
			cfg.Aliases[NormalizeProduct(from)] = NormalizeProduct(to)
		}
	}
}
