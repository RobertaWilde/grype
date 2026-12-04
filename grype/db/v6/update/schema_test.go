package update

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/grype/internal/schemaver"
)

func TestCheckSchemaCompatibility(t *testing.T) {
	supported := SupportedSchema

	tests := []struct {
		name      string
		candidate schemaver.SchemaVer
		decision  Decision
	}{
		{name: "exact supported", candidate: supported, decision: DecisionCompatible},
		{name: "additive addition bump", candidate: schemaver.New(6, 1, 11), decision: DecisionCompatible},
		{name: "higher additive addition", candidate: schemaver.New(6, 1, 99), decision: DecisionCompatible},
		{name: "older addition", candidate: schemaver.New(6, 1, 0), decision: DecisionOlder},
		{name: "older revision", candidate: schemaver.New(6, 0, 0), decision: DecisionOlder},
		{name: "newer revision is potentially breaking", candidate: schemaver.New(6, 2, 0), decision: DecisionIncompatible},
		{name: "newer model is breaking", candidate: schemaver.New(7, 0, 0), decision: DecisionIncompatible},
		{name: "older model is a different schema line", candidate: schemaver.New(5, 9, 9), decision: DecisionIncompatible},
		{name: "zero version invalid", candidate: schemaver.SchemaVer{}, decision: DecisionIncompatible},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := CheckSchemaCompatibility(tt.candidate, supported)
			assert.Equal(t, tt.decision, got.Decision, "reason: %s", got.Reason)
			if tt.decision == DecisionIncompatible {
				err := EnsureSchemaCompatible(tt.candidate, supported)
				require.Error(t, err)
				assert.True(t, errors.Is(err, ErrIncompatibleSchema), "expected ErrIncompatibleSchema wrap, got %v", err)
			} else {
				require.NoError(t, EnsureSchemaCompatible(tt.candidate, supported))
			}
		})
	}
}

func TestSupportedSchemaMatchesClientConstants(t *testing.T) {
	assert.Equal(t, 6, SupportedSchema.Model)
	assert.Equal(t, 1, SupportedSchema.Revision)
	assert.Equal(t, 10, SupportedSchema.Addition)
}
