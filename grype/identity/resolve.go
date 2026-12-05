package identity

import (
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/anchore/grype/grype/pkg"
	syftcpe "github.com/anchore/syft/syft/cpe"
)

type packageState struct {
	ref           PackageRef
	nameKey       string
	evidence      []Evidence
	unresolvedKey string
}

type resolver struct {
	union        *unionFind
	productNodes map[string][]string
}

// Resolve builds the pre-matching package-candidate product table and its
// equivalence classes. The merge is linear in the number of package and CPE
// identity records plus a small sort over class identifiers.
func Resolve(packages []pkg.Package, options ...Option) *Table {
	started := time.Now()
	config := Options{}
	for _, option := range options {
		option(&config)
	}

	r := &resolver{
		union:        newUnionFind(),
		productNodes: make(map[string][]string),
	}

	states := make([]packageState, 0, len(packages))
	evidenceCount := 0
	multipleCPEPackages := 0
	emptyNamePackages := 0

	for index, packageValue := range packages {
		if strings.TrimSpace(packageValue.Name) == "" {
			emptyNamePackages++
		}
		if len(packageValue.CPEs) > 1 {
			multipleCPEPackages++
		}
		state := r.processPackage(index, packageValue)
		evidenceCount += len(state.evidence)
		states = append(states, state)
	}

	for from, to := range config.Aliases {
		for _, left := range r.productNodes[from] {
			for _, right := range r.productNodes[to] {
				r.union.Union(left, right)
			}
		}
	}

	rows, rowRoots := r.buildRows(states)
	classIDs := assignClassIDs(rowRoots)
	for index := range rows {
		rows[index].EquivalenceClassID = classIDs[rowRoots[index]]
	}

	classes := buildClasses(rows, rowRoots)
	stats := buildStats(len(packages), rows, classes, evidenceCount, multipleCPEPackages, emptyNamePackages, started)

	return &Table{
		Rows:    rows,
		Classes: classes,
		Stats:   stats,
	}
}

const ConfidencePackageNameOnly = 0.82

func (r *resolver) processPackage(index int, packageValue pkg.Package) packageState {
	state := packageState{
		ref: PackageRef{
			ID:      string(packageValue.ID),
			Name:    packageValue.Name,
			Type:    string(packageValue.Type),
			Version: packageValue.Version,
		},
	}
	if state.ref.ID == "" {
		state.ref.ID = fmt.Sprintf("package-%06d", index)
	}

	if strings.TrimSpace(packageValue.Name) != "" {
		nameKey := packageNameKey(packageValue.Name, string(packageValue.Type), string(packageValue.Language))
		state.nameKey = nameKey
		r.union.Add(nameKey)
		nameProduct := NormalizeProduct(packageValue.Name)
		r.productNodes[nameProduct] = append(r.productNodes[nameProduct], nameKey)
		state.evidence = append(state.evidence, Evidence{
			Kind:          EvidencePackageName,
			Raw:           packageValue.Name,
			RawProduct:    packageValue.Name,
			NormalizedKey: nameKey,
			Product:       nameProduct,
			Confidence:    ConfidencePackageNameOnly,
		})
	}

	for _, cpeValue := range packageValue.CPEs {
		evidence := cpeEvidence(cpeValue)
		r.union.Add(evidence.NormalizedKey)
		r.productNodes[evidence.Product] = append(r.productNodes[evidence.Product], evidence.NormalizedKey)
		state.evidence = append(state.evidence, evidence)
	}

	r.linkPackageIdentities(&state)

	if len(state.evidence) == 0 {
		state.unresolvedKey = "unresolved:" + state.ref.ID
		r.union.Add(state.unresolvedKey)
	}

	return state
}

func (r *resolver) linkPackageIdentities(state *packageState) {
	packageName := strings.TrimSpace(state.ref.Name)
	if packageName == "" {
		return
	}
	nameProduct := NormalizeProduct(packageName)
	if nameProduct == Wildcard {
		return
	}
	nameKey := state.nameKey

	cpeIndexes := make([]int, 0, len(state.evidence))
	for index, evidence := range state.evidence {
		if evidence.Kind != EvidenceCPE {
			continue
		}
		cpeIndexes = append(cpeIndexes, index)
		if FieldsCompatible(nameProduct, evidence.Product) {
			r.union.Union(nameKey, evidence.NormalizedKey)
		}
	}

	for leftPosition := 0; leftPosition < len(cpeIndexes); leftPosition++ {
		left := state.evidence[cpeIndexes[leftPosition]]
		for rightPosition := leftPosition + 1; rightPosition < len(cpeIndexes); rightPosition++ {
			right := state.evidence[cpeIndexes[rightPosition]]
			if FieldsCompatible(left.Part, right.Part) &&
				FieldsCompatible(left.Product, right.Product) &&
				vendorsCompatible(left.Vendor, right.Vendor) {
				r.union.Union(left.NormalizedKey, right.NormalizedKey)
			}
		}
	}
}

func vendorsCompatible(left, right string) bool {
	return FieldsCompatible(left, right)
}

func cpeEvidence(cpeValue syftcpe.CPE) Evidence {
	attributes := cpeValue.Attributes
	part := NormalizeField(attributes.Part)
	vendor := NormalizeField(attributes.Vendor)
	product := NormalizeProduct(attributes.Product)
	versionWildcard := IsWildcardVersion(attributes.Version)

	confidence := 0.92
	if vendor != Wildcard && product != Wildcard {
		confidence += 0.04
	}
	if vendor == Wildcard {
		confidence -= 0.08
	}
	if product == Wildcard {
		confidence -= 0.20
	}

	switch cpeValue.Source {
	case syftcpe.DeclaredSource:
		confidence += 0.02
	case syftcpe.NVDDictionaryLookupSource:
		confidence += 0.01
	case syftcpe.GeneratedSource:
		confidence -= 0.03
	}

	return Evidence{
		Kind:            EvidenceCPE,
		Raw:             attributes.BindToFmtString(),
		RawVendor:       attributes.Vendor,
		RawProduct:      attributes.Product,
		NormalizedKey:   cpeIdentityKey(attributes.Part, attributes.Vendor, attributes.Product),
		Source:          string(cpeValue.Source),
		Confidence:      roundConfidence(confidence),
		Part:            part,
		Vendor:          vendor,
		Product:         product,
		Version:         attributes.Version,
		VersionWildcard: versionWildcard,
	}
}

func (r *resolver) buildRows(states []packageState) ([]Row, []string) {
	rows := make([]Row, 0, len(states))
	roots := make([]string, 0, len(states))
	rowNumber := 0

	for _, state := range states {
		groups := make(map[string]*Row)
		order := make([]string, 0)

		for _, evidence := range state.evidence {
			root := r.union.Find(evidence.NormalizedKey)
			row, exists := groups[root]
			if !exists {
				rowNumber++
				row = &Row{
					ID:          fmt.Sprintf("R-%06d", rowNumber),
					Package:     state.ref,
					Evidence:    make([]Evidence, 0, 1),
					MatchResult: MatchResult{Status: StatusPending},
				}
				groups[root] = row
				order = append(order, root)
			}
			row.Evidence = append(row.Evidence, evidence)
		}

		if state.unresolvedKey != "" {
			root := r.union.Find(state.unresolvedKey)
			rowNumber++
			groups[root] = &Row{
				ID:               fmt.Sprintf("R-%06d", rowNumber),
				Package:          state.ref,
				CandidateProduct: Product{Name: ""},
				Confidence:       0,
				Evidence:         []Evidence{},
				MatchResult:      MatchResult{Status: StatusUnresolved},
			}
			order = append(order, root)
		}

		for _, root := range order {
			row := groups[root]
			finalizeRow(row)
			rows = append(rows, *row)
			roots = append(roots, root)
		}
	}

	return rows, roots
}

func finalizeRow(row *Row) {
	if len(row.Evidence) == 0 {
		row.Confidence = 0
		row.MatchResult.Status = StatusUnresolved
		return
	}

	row.Confidence = rowConfidence(row.Evidence)
	row.VersionWildcard = slices.ContainsFunc(row.Evidence, func(evidence Evidence) bool {
		return evidence.VersionWildcard
	})

	vendors := make(map[string]struct{})
	for _, evidence := range row.Evidence {
		if evidence.Kind == EvidenceCPE && evidence.Vendor != "" && evidence.Vendor != Wildcard {
			vendors[evidence.Vendor] = struct{}{}
		}
	}
	row.VendorAmbiguous = len(vendors) > 1

	best := row.Evidence[0]
	for _, evidence := range row.Evidence[1:] {
		if evidenceIdentityRank(evidence) > evidenceIdentityRank(best) {
			best = evidence
		}
	}

	if best.Kind == EvidenceCPE {
		row.CandidateProduct = Product{
			Part:   best.Part,
			Vendor: best.Vendor,
			Name:   best.Product,
			CPE:    best.Raw,
		}
	} else {
		row.CandidateProduct = Product{Name: best.Product}
	}

	if row.MatchResult.Status == "" {
		row.MatchResult.Status = StatusPending
	}
}

func rowConfidence(evidence []Evidence) float64 {
	best := 0.0
	hasName := false
	cpeCount := 0
	vendors := make(map[string]struct{})
	for _, item := range evidence {
		best = math.Max(best, item.Confidence)
		switch item.Kind {
		case EvidencePackageName:
			hasName = true
		case EvidenceCPE:
			cpeCount++
			if item.Vendor != "" && item.Vendor != Wildcard {
				vendors[item.Vendor] = struct{}{}
			}
		}
	}

	if hasName && cpeCount > 0 {
		best += 0.03
	}
	if cpeCount > 1 {
		best += 0.01
	}
	if len(vendors) > 1 {
		best -= 0.08
	}
	return roundConfidence(math.Min(0.99, math.Max(0, best)))
}

func evidenceIdentityRank(evidence Evidence) float64 {
	rank := evidence.Confidence
	if evidence.Kind == EvidenceCPE {
		rank += 0.001
		if evidence.Vendor != Wildcard && evidence.Product != Wildcard {
			rank += 0.001
		}
	}
	return rank
}

func roundConfidence(value float64) float64 {
	return math.Round(value*100) / 100
}

func assignClassIDs(roots []string) map[string]string {
	unique := make(map[string]struct{}, len(roots))
	for _, root := range roots {
		unique[root] = struct{}{}
	}
	sorted := make([]string, 0, len(unique))
	for root := range unique {
		sorted = append(sorted, root)
	}
	sort.Strings(sorted)

	ids := make(map[string]string, len(sorted))
	for index, root := range sorted {
		ids[root] = fmt.Sprintf("EC-%04d", index+1)
	}
	return ids
}

func buildClasses(rows []Row, rowRoots []string) []EquivalenceClass {
	type classBuilder struct {
		class      EquivalenceClass
		packageSet map[string]struct{}
		keySet     map[string]struct{}
	}
	byID := make(map[string]*classBuilder)
	for index, row := range rows {
		classID := row.EquivalenceClassID
		class, exists := byID[classID]
		if !exists {
			class = &classBuilder{
				class:      EquivalenceClass{ID: classID, CanonicalProduct: row.CandidateProduct},
				packageSet: make(map[string]struct{}),
				keySet:     make(map[string]struct{}),
			}
			byID[classID] = class
		}

		if row.Confidence > class.class.Confidence {
			class.class.Confidence = row.Confidence
			class.class.CanonicalProduct = row.CandidateProduct
		}
		class.class.EvidenceCount += len(row.Evidence)
		class.packageSet[row.Package.ID] = struct{}{}
		for _, evidence := range row.Evidence {
			class.keySet[evidence.NormalizedKey] = struct{}{}
		}
		if len(row.Evidence) == 0 {
			class.keySet[rowRoots[index]] = struct{}{}
		}
	}

	classes := make([]EquivalenceClass, 0, len(byID))
	for _, class := range byID {
		class.class.PackageIDs = sortedSetKeys(class.packageSet)
		class.class.IdentityKeys = sortedSetKeys(class.keySet)
		classes = append(classes, class.class)
	}
	sort.Slice(classes, func(i, j int) bool { return classes[i].ID < classes[j].ID })
	return classes
}

func sortedSetKeys(values map[string]struct{}) []string {
	if len(values) == 0 {
		return nil
	}
	out := make([]string, 0, len(values))
	for value := range values {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func buildStats(
	packageCount int,
	rows []Row,
	classes []EquivalenceClass,
	evidenceCount int,
	multipleCPEPackages int,
	emptyNamePackages int,
	started time.Time,
) Stats {
	stats := Stats{
		PackageCount:            packageCount,
		RowCount:                len(rows),
		EvidenceCount:           evidenceCount,
		EquivalenceClassCount:   len(classes),
		MultipleCPEPackageCount: multipleCPEPackages,
		EmptyNamePackageCount:   emptyNamePackages,
	}

	rawProductsByClass := make(map[string][]string)

	for _, row := range rows {
		if len(row.Evidence) > 1 {
			stats.MultiEvidenceRowCount++
		}
		if row.VersionWildcard {
			stats.WildcardVersionRowCount++
		}
		if row.VendorAmbiguous {
			stats.AmbiguousVendorRowCount++
		}
		if row.MatchResult.Status == StatusUnresolved {
			stats.UnresolvedPackageCount++
		}
		for _, evidence := range row.Evidence {
			rawProduct := evidence.RawProduct
			if rawProduct == "" && evidence.Kind == EvidencePackageName {
				rawProduct = evidence.Raw
			}
			if rawProduct == "" {
				continue
			}
			rawProductsByClass[row.EquivalenceClassID] = append(rawProductsByClass[row.EquivalenceClassID], rawProduct)
		}
	}

	for _, rawProducts := range rawProductsByClass {
		caseMerged, separatorMerged := normalizationMergeKinds(rawProducts)
		if caseMerged {
			stats.CaseNormalizedMergeCount++
		}
		if separatorMerged {
			stats.SeparatorNormalizedMergeCount++
		}
	}
	stats.MergeDuration = time.Since(started)
	stats.MergeDurationMilliseconds = float64(stats.MergeDuration.Microseconds()) / 1000.0
	return stats
}

func normalizationMergeKinds(rawProducts []string) (caseMerged bool, separatorMerged bool) {
	seen := make(map[string]struct{}, len(rawProducts))
	distinct := make([]string, 0, len(rawProducts))
	for _, raw := range rawProducts {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if _, exists := seen[trimmed]; exists {
			continue
		}
		seen[trimmed] = struct{}{}
		distinct = append(distinct, trimmed)
	}

	for leftIndex := 0; leftIndex < len(distinct); leftIndex++ {
		for rightIndex := leftIndex + 1; rightIndex < len(distinct); rightIndex++ {
			left := distinct[leftIndex]
			right := distinct[rightIndex]
			if strings.EqualFold(left, right) && left != right {
				caseMerged = true
			}
			if NormalizeProduct(left) == NormalizeProduct(right) &&
				!strings.EqualFold(left, right) {
				separatorMerged = true
			}
		}
	}
	return caseMerged, separatorMerged
}
