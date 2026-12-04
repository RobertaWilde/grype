// Package update implements incremental vulnerability database updates and the
// safety checks that guard every update: schema compatibility validation and
// match-result consistency verification.
//
// The package is intentionally low-level (it only depends on the v6 storage
// layer and schema version helpers) so that both the distribution client and
// the installation curator can use the same compatibility policy without
// introducing import cycles. The matcher-backed fingerprinting lives in the
// sibling `consistency` package.
package update

import (
	"errors"
	"fmt"

	v6 "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/internal/schemaver"
)

// SupportedSchema is the database schema version this Grype build knows how to
// read. It mirrors the constants in the v6 package and is the authoritative
// compatibility ceiling for any update payload.
var SupportedSchema = schemaver.New(v6.ModelVersion, v6.Revision, v6.Addition)

// ErrIncompatibleSchema is returned when an update advertises or contains a
// database schema that this Grype build cannot safely interpret. Callers should
// treat it as a rejection: the active database must be left untouched and the
// update command must fail non-zero.
var ErrIncompatibleSchema = errors.New("incompatible vulnerability database schema")

// Decision is the compatibility verdict for a candidate schema.
type Decision int

const (
	// DecisionCompatible means the candidate can be used safely (same model and
	// revision, including additive-only higher additions).
	DecisionCompatible Decision = iota
	// DecisionOlder means the candidate is an older schema that the current
	// client can still read and rehydrate.
	DecisionOlder
	// DecisionIncompatible means the candidate schema is breaking or newer than
	// the client's capabilities and the update must be rejected.
	DecisionIncompatible
)

// Compatibility describes the result of comparing a candidate schema with the
// schema supported by this client.
type Compatibility struct {
	Candidate schemaver.SchemaVer
	Supported schemaver.SchemaVer
	Decision  Decision
	Reason    string
}

// Compatible reports whether the verdict allows the update to proceed.
func (c Compatibility) Compatible() bool {
	return c.Decision != DecisionIncompatible
}

// CheckSchemaCompatibility applies Grype's SchemaVer policy:
//
//   - A missing/invalid candidate version is incompatible.
//   - A different Model number is a breaking schema change and is rejected
//     (e.g. a v7 database offered to a v6 client).
//   - A newer Revision within the same Model may carry potentially-breaking
//     structural changes that this client's reader does not understand, so it
//     is rejected.
//   - The same Model/Revision with a higher Addition is additive-only and is
//     accepted; hydration brings indexes and additive tables up to date.
//   - An older version is accepted (the reader supports historical data and the
//     curator rehydrates as needed).
func CheckSchemaCompatibility(candidate, supported schemaver.SchemaVer) Compatibility {
	if !candidate.Valid() {
		return Compatibility{
			Candidate: candidate,
			Supported: supported,
			Decision:  DecisionIncompatible,
			Reason:    "candidate database has no valid schema version (expected model.revision.addition)",
		}
	}

	if candidate.Model != supported.Model {
		return Compatibility{
			Candidate: candidate,
			Supported: supported,
			Decision:  DecisionIncompatible,
			Reason: fmt.Sprintf(
				"schema model mismatch: update is %s but this grype build supports %s (model %d); "+
					"a model bump is a breaking schema change and the update is rejected to avoid silently "+
					"losing matches",
				candidate, supported, supported.Model,
			),
		}
	}

	if candidate.Revision > supported.Revision {
		return Compatibility{
			Candidate: candidate,
			Supported: supported,
			Decision:  DecisionIncompatible,
			Reason: fmt.Sprintf(
				"schema revision mismatch: update is %s but this grype build supports up to %s (revision %d); "+
					"the newer revision may change tables or columns the matcher relies on, so the update is rejected",
				candidate, supported, supported.Revision,
			),
		}
	}

	if candidate.LessThan(supported) {
		return Compatibility{
			Candidate: candidate,
			Supported: supported,
			Decision:  DecisionOlder,
			Reason:    fmt.Sprintf("candidate schema %s is older than supported %s; reading and rehydration are supported", candidate, supported),
		}
	}

	return Compatibility{
		Candidate: candidate,
		Supported: supported,
		Decision:  DecisionCompatible,
		Reason:    fmt.Sprintf("candidate schema %s is compatible with supported %s", candidate, supported),
	}
}

// EnsureSchemaCompatible returns an error wrapping ErrIncompatibleSchema when
// the candidate schema is not accepted.
func EnsureSchemaCompatible(candidate, supported schemaver.SchemaVer) error {
	c := CheckSchemaCompatibility(candidate, supported)
	if c.Decision == DecisionIncompatible {
		return fmt.Errorf("%w: %s", ErrIncompatibleSchema, c.Reason)
	}
	return nil
}

// EnsureCandidateCompatible validates a candidate against the client's
// supported schema.
func EnsureCandidateCompatible(candidate schemaver.SchemaVer) error {
	return EnsureSchemaCompatible(candidate, SupportedSchema)
}
