// Package update implements incremental vulnerability database updates and the
// safety checks that guard every update: schema compatibility validation and
// match-result consistency verification.
package update

import (
	"errors"
	"fmt"

	v6 "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/internal/schemaver"
)

// SupportedSchema is the database schema version this Grype build knows how to
// read. It mirrors the constants in the v6 package and is the authoritative
// compatibility ceiling for update payloads.
var SupportedSchema = schemaver.New(v6.ModelVersion, v6.Revision, v6.Addition)

// ErrIncompatibleSchema is returned when an update contains a database schema
// this client cannot safely interpret. The active database must not be changed.
var ErrIncompatibleSchema = errors.New("incompatible vulnerability database schema")

// Decision is the compatibility verdict for a candidate schema.
type Decision int

const (
	DecisionCompatible Decision = iota
	DecisionOlder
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
//   - a different model is a breaking change and is rejected;
//   - a newer revision is potentially breaking and is rejected;
//   - an additive addition bump is accepted;
//   - an older schema is accepted and may be rehydrated.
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
					"a model bump is a breaking schema change and the update is rejected to avoid silently losing matches",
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

// EnsureCandidateCompatible validates a candidate against the client's schema.
func EnsureCandidateCompatible(candidate schemaver.SchemaVer) error {
	return EnsureSchemaCompatible(candidate, SupportedSchema)
}
