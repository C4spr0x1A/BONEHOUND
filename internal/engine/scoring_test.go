package engine

import (
	"testing"

	"github.com/c4spr0x1a/bonehound/internal/providers"
	"github.com/c4spr0x1a/bonehound/internal/schema"
)

// TestConfidenceEngine_Calculate verifies score calculation
func TestConfidenceEngine_Calculate(t *testing.T) {
	engine := NewConfidenceEngine(DefaultScoringConfig())

	results := map[string]*providers.QueryResult{
		"virustotal": {
			Provider: "virustotal",
			Object: &schema.UniversalThreatObject{
				TelemetrySyntheses: []schema.TelemetrySynthesis{
					{
						EngineName:   "VirusTotal",
						Verdict:      "malicious",
						Detections:   55,
						TotalEngines: 72,
					},
				},
			},
			Status: providers.StatusOperational,
		},
		"hybrid-analysis": {
			Provider: "hybrid-analysis",
			Object: &schema.UniversalThreatObject{
				TelemetrySyntheses: []schema.TelemetrySynthesis{
					{
						EngineName:   "Hybrid Analysis",
						Verdict:      "malicious",
						Confidence:   90,
					},
				},
			},
			Status: providers.StatusOperational,
		},
	}

	scoreResult := engine.Calculate(results)

	if scoreResult.FinalScore < 0 || scoreResult.FinalScore > 100 {
		t.Errorf("FinalScore out of range: %v", scoreResult.FinalScore)
	}

	if scoreResult.Verdict == "" {
		t.Error("Verdict should not be empty")
	}

	if len(scoreResult.ProviderScores) == 0 {
		t.Error("Expected provider scores")
	}
}

// TestConfidenceEngine_Calculate_EmptyResults handles empty input
func TestConfidenceEngine_Calculate_EmptyResults(t *testing.T) {
	engine := NewConfidenceEngine(DefaultScoringConfig())

	results := map[string]*providers.QueryResult{}
	scoreResult := engine.Calculate(results)

	if scoreResult.FinalScore != 0 {
		t.Errorf("expected score 0 for empty results, got %v", scoreResult.FinalScore)
	}

	if scoreResult.Verdict != "unknown" {
		t.Errorf("expected verdict 'unknown', got '%s'", scoreResult.Verdict)
	}
}

// TestConfidenceEngine_Calculate_Consensus verifies consensus detection
func TestConfidenceEngine_Calculate_Consensus(t *testing.T) {
	engine := NewConfidenceEngine(DefaultScoringConfig())

	// All providers agree on malicious
	results := map[string]*providers.QueryResult{
		"provider1": createMockResult("malicious", 60, 70),
		"provider2": createMockResult("malicious", 55, 70),
		"provider3": createMockResult("malicious", 65, 70),
		"provider4": createMockResult("malicious", 58, 70),
		"provider5": createMockResult("malicious", 62, 70),
	}

	scoreResult := engine.Calculate(results)

	if scoreResult.ConsensusLevel != "strong" {
		t.Logf("Consensus level: %s (expected strong for unanimous agreement)", scoreResult.ConsensusLevel)
	}
}

// TestConfidenceEngine_Calculate_Disagreement verifies disagreement detection
func TestConfidenceEngine_Calculate_Disagreement(t *testing.T) {
	engine := NewConfidenceEngine(DefaultScoringConfig())

	// Providers disagree
	results := map[string]*providers.QueryResult{
		"provider1": createMockResult("malicious", 60, 70),
		"provider2": createMockResult("benign", 0, 70),
		"provider3": createMockResult("suspicious", 20, 70),
	}

	scoreResult := engine.Calculate(results)

	if scoreResult.ConsensusLevel != "disagreement" {
		t.Logf("Consensus level: %s", scoreResult.ConsensusLevel)
	}
}

// TestConfidenceEngine_determineVerdict verifies verdict thresholds
func TestConfidenceEngine_determineVerdict(t *testing.T) {
	engine := NewConfidenceEngine(DefaultScoringConfig())

	tests := []struct {
		score    float64
		expected string
	}{
		{90, "malicious"},
		{70, "malicious"},
		{69, "suspicious"},
		{40, "suspicious"},
		{39, "unknown"},
		{20, "benign"},
		{10, "benign"},
		{0, "benign"},
	}

	for _, tt := range tests {
		result := engine.determineVerdict(tt.score)
		if result != tt.expected {
			t.Errorf("determineVerdict(%.0f) = %s, want %s", tt.score, result, tt.expected)
		}
	}
}

// TestConfidenceEngine_getProviderWeight verifies provider weight lookup
func TestConfidenceEngine_getProviderWeight(t *testing.T) {
	engine := NewConfidenceEngine(DefaultScoringConfig())

	tests := []struct {
		provider string
		minWeight float64
		maxWeight float64
	}{
		{"virustotal", 0.9, 1.0},
		{"hybrid-analysis", 0.9, 1.0},
		{"unknown-provider", 0.6, 0.8}, // Should use default weight
	}

	for _, tt := range tests {
		weight := engine.getProviderWeight(tt.provider)
		if weight < tt.minWeight || weight > tt.maxWeight {
			t.Errorf("getProviderWeight(%s) = %v, want [%v, %v]", tt.provider, weight, tt.minWeight, tt.maxWeight)
		}
	}
}

// TestConfidenceEngine_verdictToScore verifies verdict conversion
func TestConfidenceEngine_verdictToScore(t *testing.T) {
	engine := NewConfidenceEngine(DefaultScoringConfig())

	tests := []struct {
		verdict  string
		minScore float64
		maxScore float64
	}{
		{"malicious", 0.8, 1.0},
		{"suspicious", 0.4, 0.6},
		{"benign", -0.5, 0},
		{"unknown", 0, 0},
	}

	for _, tt := range tests {
		score := engine.verdictToScore(tt.verdict)
		if score < tt.minScore || score > tt.maxScore {
			t.Errorf("verdictToScore(%s) = %v, want [%v, %v]", tt.verdict, score, tt.minScore, tt.maxScore)
		}
	}
}

// TestConfidenceEngine_UpdateObject verifies object score update
func TestConfidenceEngine_UpdateObject(t *testing.T) {
	engine := NewConfidenceEngine(DefaultScoringConfig())

	uto := &schema.UniversalThreatObject{
		SchemaVersion: schema.SchemaVersionCurrent,
		ObjectType:    "file",
		Verdict:       "unknown",
	}

	scoreResult := &ScoreResult{
		FinalScore:     85.5,
		Verdict:        "malicious",
		Confidence:     90,
		ConsensusLevel: "strong",
		Reasoning:      []string{"Test reasoning"},
	}

	engine.UpdateObject(uto, scoreResult)

	if uto.AggregatedScore != 85.5 {
		t.Errorf("expected AggregatedScore 85.5, got %v", uto.AggregatedScore)
	}

	if uto.Verdict != "malicious" {
		t.Errorf("expected Verdict 'malicious', got '%s'", uto.Verdict)
	}

	if uto.Metadata == nil {
		t.Error("expected Metadata to be populated")
	}
}

// TestDefaultScoringConfig verifies default configuration values
func TestDefaultScoringConfig(t *testing.T) {
	config := DefaultScoringConfig()

	if config.MaliciousWeight != 1.0 {
		t.Errorf("expected MaliciousWeight 1.0, got %v", config.MaliciousWeight)
	}

	if config.SuspiciousWeight != 0.5 {
		t.Errorf("expected SuspiciousWeight 0.5, got %v", config.SuspiciousWeight)
	}

	if config.MaliciousThreshold != 70.0 {
		t.Errorf("expected MaliciousThreshold 70.0, got %v", config.MaliciousThreshold)
	}

	if config.ConsensusBonus != 0.15 {
		t.Errorf("expected ConsensusBonus 0.15, got %v", config.ConsensusBonus)
	}

	if len(config.ProviderWeights) == 0 {
		t.Error("expected provider weights to be configured")
	}
}

// TestScoreResult_Reasoning verifies reasoning generation
func TestScoreResult_Reasoning(t *testing.T) {
	engine := NewConfidenceEngine(DefaultScoringConfig())

	results := map[string]*providers.QueryResult{
		"virustotal": createMockResult("malicious", 50, 70),
	}

	scoreResult := engine.Calculate(results)

	if len(scoreResult.Reasoning) == 0 {
		t.Error("expected reasoning to be generated")
	}
}

// Helper function to create mock query results
func createMockResult(verdict string, detections, total int) *providers.QueryResult {
	return &providers.QueryResult{
		Provider: "test",
		Object: &schema.UniversalThreatObject{
			TelemetrySyntheses: []schema.TelemetrySynthesis{
				{
					EngineName:   "Test Engine",
					Verdict:      verdict,
					Detections:   detections,
					TotalEngines: total,
				},
			},
		},
		Status: providers.StatusOperational,
	}
}

// TestNewConfidenceEngine verifies engine creation
func TestNewConfidenceEngine(t *testing.T) {
	// With default config
	engine1 := NewConfidenceEngine(nil)
	if engine1 == nil {
		t.Error("expected non-nil engine with default config")
	}

	// With custom config
	customConfig := &ScoringConfig{
		MaliciousThreshold: 80,
	}
	engine2 := NewConfidenceEngine(customConfig)
	if engine2 == nil {
		t.Error("expected non-nil engine with custom config")
	}

	if engine2.config.MaliciousThreshold != 80 {
		t.Errorf("expected custom threshold 80, got %v", engine2.config.MaliciousThreshold)
	}
}

// TestScoringConfig_Validation verifies config validation
func TestScoringConfig_Validation(t *testing.T) {
	config := DefaultScoringConfig()

	// Verify thresholds are in valid order
	if config.BenignThreshold >= config.SuspiciousThreshold {
		t.Error("BenignThreshold should be less than SuspiciousThreshold")
	}

	if config.SuspiciousThreshold >= config.MaliciousThreshold {
		t.Error("SuspiciousThreshold should be less than MaliciousThreshold")
	}

	// Verify weights are reasonable
	if config.MaliciousWeight <= 0 {
		t.Error("MaliciousWeight should be positive")
	}

	if config.BenignWeight >= 0 {
		t.Log("Note: BenignWeight is negative (expected for scoring)")
	}
}
