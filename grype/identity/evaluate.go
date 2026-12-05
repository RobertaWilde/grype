package identity

import (
	"context"
	"sort"
	"time"
)

// CandidateMatcher evaluates one resolved candidate row and returns the
// vulnerability identifiers found by the caller's matching strategy.
type CandidateMatcher func(context.Context, Row) ([]string, error)

// EvaluationOption configures precision evaluation.
type EvaluationOption func(*EvaluationConfig)

// EvaluationConfig contains optional labeled expectations and confidence
// thresholds for calibration buckets.
type EvaluationConfig struct {
	Expected             map[string][]string
	ConfidenceThresholds []float64
}

// WithExpectedMatches supplies expected vulnerability IDs keyed by Row.ID.
func WithExpectedMatches(expected map[string][]string) EvaluationOption {
	return func(config *EvaluationConfig) {
		config.Expected = make(map[string][]string, len(expected))
		for rowID, ids := range expected {
			config.Expected[rowID] = append([]string(nil), ids...)
		}
	}
}

// WithConfidenceThresholds overrides the default calibration thresholds.
func WithConfidenceThresholds(thresholds ...float64) EvaluationOption {
	return func(config *EvaluationConfig) {
		config.ConfidenceThresholds = append([]float64(nil), thresholds...)
	}
}

// ConfidenceBucket reports match behavior at one confidence cutoff.
type ConfidenceBucket struct {
	Threshold float64 `json:"threshold"`
	Rows      int     `json:"rows"`
	Matched   int     `json:"matched"`
	MatchRate float64 `json:"match_rate"`
}

// PrecisionReport contains outcome counts and optional labeled precision,
// recall and F1.
type PrecisionReport struct {
	Labeled           bool               `json:"labeled"`
	RowsEvaluated     int                `json:"rows_evaluated"`
	RowsMatched       int                `json:"rows_matched"`
	RowsNoMatch       int                `json:"rows_no_match"`
	RowsSkipped       int                `json:"rows_skipped"`
	RowsError         int                `json:"rows_error"`
	PredictedCVECount int                `json:"predicted_cve_count"`
	ExpectedCVECount  int                `json:"expected_cve_count"`
	TruePositives     int                `json:"true_positives"`
	FalsePositives    int                `json:"false_positives"`
	FalseNegatives    int                `json:"false_negatives"`
	Precision         float64            `json:"precision"`
	Recall            float64            `json:"recall"`
	F1                float64            `json:"f1"`
	ConfidenceBuckets []ConfidenceBucket `json:"confidence_buckets"`
}

// Evaluate runs a matcher over every table row, writes MatchResult back into
// the table and computes precision metrics when expected IDs are supplied.
func (t *Table) Evaluate(ctx context.Context, matcher CandidateMatcher, options ...EvaluationOption) (*PrecisionReport, error) {
	if t == nil {
		return nil, nil
	}

	config := EvaluationConfig{ConfidenceThresholds: []float64{0.50, 0.75, 0.90, 0.95, 0.99}}
	for _, option := range options {
		option(&config)
	}

	report := &PrecisionReport{}
	now := time.Now()

	for index := range t.Rows {
		evaluateRow(ctx, &t.Rows[index], config, report, now, matcher)
	}

	finalizePrecisionMetrics(report)
	report.ConfidenceBuckets = t.confidenceBuckets(config.ConfidenceThresholds)

	return report, nil
}

func evaluateRow(
	ctx context.Context,
	row *Row,
	config EvaluationConfig,
	report *PrecisionReport,
	now time.Time,
	matcher CandidateMatcher,
) {
	if row.Confidence == 0 || row.MatchResult.Status == StatusUnresolved {
		row.MatchResult = MatchResult{Status: StatusUnresolved, EvaluatedAt: now}
		report.RowsSkipped++
		return
	}

	ids, err := matcher(ctx, *row)
	if err != nil {
		row.MatchResult = MatchResult{Status: StatusError, Error: err.Error(), EvaluatedAt: now}
		report.RowsError++
		return
	}

	ids = uniqueSortedStrings(ids)
	if len(ids) > 0 {
		row.MatchResult.Status = StatusMatched
		report.RowsMatched++
	} else {
		row.MatchResult.Status = StatusNoMatch
		report.RowsNoMatch++
	}
	report.RowsEvaluated++
	report.PredictedCVECount += len(ids)
	row.MatchResult.MatchCount = len(ids)
	row.MatchResult.VulnerabilityIDs = ids
	row.MatchResult.EvaluatedAt = now

	if expected, ok := config.Expected[row.ID]; ok {
		updateLabeledMetrics(report, expected, ids)
	}
}

func updateLabeledMetrics(report *PrecisionReport, expected []string, predicted []string) {
	report.Labeled = true
	expectedSet := make(map[string]struct{}, len(expected))
	for _, id := range expected {
		expectedSet[id] = struct{}{}
	}
	report.ExpectedCVECount += len(expectedSet)

	predictedSet := make(map[string]struct{}, len(predicted))
	for _, id := range predicted {
		predictedSet[id] = struct{}{}
		if _, ok := expectedSet[id]; ok {
			report.TruePositives++
		} else {
			report.FalsePositives++
		}
	}
	for id := range expectedSet {
		if _, ok := predictedSet[id]; !ok {
			report.FalseNegatives++
		}
	}
}

func finalizePrecisionMetrics(report *PrecisionReport) {
	if !report.Labeled {
		return
	}
	if denominator := report.TruePositives + report.FalsePositives; denominator > 0 {
		report.Precision = float64(report.TruePositives) / float64(denominator)
	}
	if denominator := report.TruePositives + report.FalseNegatives; denominator > 0 {
		report.Recall = float64(report.TruePositives) / float64(denominator)
	}
	if report.Precision+report.Recall > 0 {
		report.F1 = 2 * report.Precision * report.Recall / (report.Precision + report.Recall)
	}
}

func (t *Table) confidenceBuckets(thresholds []float64) []ConfidenceBucket {
	buckets := make([]ConfidenceBucket, 0, len(thresholds))
	for _, threshold := range thresholds {
		bucket := ConfidenceBucket{Threshold: threshold}
		for _, row := range t.Rows {
			if row.Confidence < threshold {
				continue
			}
			bucket.Rows++
			if row.MatchResult.Status == StatusMatched {
				bucket.Matched++
			}
		}
		if bucket.Rows > 0 {
			bucket.MatchRate = float64(bucket.Matched) / float64(bucket.Rows)
		}
		buckets = append(buckets, bucket)
	}
	return buckets
}

func uniqueSortedStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	sort.Strings(out)
	if len(out) == 0 {
		return nil
	}
	return out
}
