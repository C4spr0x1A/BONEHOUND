// Package engine implements scoring and analysis components
package engine

import (
	"fmt"
	"math"
	"time"

	"github.com/c4spr0x1a/bonehound/internal/providers"
	"github.com/c4spr0x1a/bonehound/internal/schema"
)

// ConfidenceEngine calculates heuristic threat scores
type ConfidenceEngine struct {
	config *ScoringConfig
}

// ScoringConfig holds scoring algorithm parameters
type ScoringConfig struct {
	// Base weights for different signal types
	MaliciousWeight    float64 `json:"malicious_weight"`
	SuspiciousWeight   float64 `json:"suspicious_weight"`
	BenignWeight       float64 `json:"benign_weight"`
	UnknownWeight      float64 `json:"unknown_weight"`

	// Provider reputation weights
	ProviderWeights map[string]float64 `json:"provider_weights"`

	// Temporal decay
	TemporalDecay     float64 `json:"temporal_decay"` // half-life in hours
	DecayEnabled      bool    `json:"decay_enabled"`

	// Consensus bonuses
	ConsensusBonus    float64 `json:"consensus_bonus"`
	DisagreementPenalty float64 `json:"disagreement_penalty"`

	// Thresholds
	MaliciousThreshold float64 `json:"malicious_threshold"`
	SuspiciousThreshold float64 `json:"suspicious_threshold"`
	BenignThreshold   float64 `json:"benign_threshold"`
}

// DefaultScoringConfig returns sensible scoring defaults
func DefaultScoringConfig() *ScoringConfig {
	return &ScoringConfig{
		MaliciousWeight:    1.0,
		SuspiciousWeight:   0.5,
		BenignWeight:       -0.3,
		UnknownWeight:      0.0,
		ProviderWeights: map[string]float64{
			"virustotal":      1.0,
			"hybrid-analysis": 0.95,
			"alienvault":      0.85,
			"triage":          0.90,
			"polyswarm":       0.88,
			"urlhaus":         0.80,
			"malshare":        0.75,
			"malpedia":        0.85,
			"bazaar":          0.80,
			"threatfox":       0.80,
			"default":         0.70,
		},
		TemporalDecay:       24.0, // 24 hour half-life
		DecayEnabled:        true,
		ConsensusBonus:      0.15,
		DisagreementPenalty: 0.10,
		MaliciousThreshold:  70.0,
		SuspiciousThreshold: 40.0,
		BenignThreshold:     20.0,
	}
}

// NewConfidenceEngine creates a new scoring engine
func NewConfidenceEngine(config *ScoringConfig) *ConfidenceEngine {
	if config == nil {
		config = DefaultScoringConfig()
	}
	return &ConfidenceEngine{config: config}
}

// ScoreResult holds scoring breakdown
type ScoreResult struct {
	FinalScore      float64            `json:"final_score"`
	Verdict         string             `json:"verdict"`
	Confidence      float64            `json:"confidence"`
	ProviderScores  []ProviderScore    `json:"provider_scores"`
	ConsensusLevel  string             `json:"consensus_level"`
	TemporalFactor  float64            `json:"temporal_factor"`
	Reasoning       []string           `json:"reasoning"`
	CalculatedAt    time.Time          `json:"calculated_at"`
}

// ProviderScore holds individual provider contribution
type ProviderScore struct {
	Provider    string  `json:"provider"`
	RawScore    float64 `json:"raw_score"`
	Weight      float64 `json:"weight"`
	WeightedScore float64 `json:"weighted_score"`
	Verdict     string  `json:"verdict"`
	Detections  int     `json:"detections"`
	Total       int     `json:"total"`
}

// Calculate computes heuristic confidence score from query results
func (e *ConfidenceEngine) Calculate(results map[string]*providers.QueryResult) *ScoreResult {
	result := &ScoreResult{
		ProviderScores: make([]ProviderScore, 0),
		Reasoning:      make([]string, 0),
		CalculatedAt:   time.Now().UTC(),
	}

	if len(results) == 0 {
		result.FinalScore = 0
		result.Verdict = "unknown"
		result.Confidence = 0
		result.ConsensusLevel = "none"
		return result
	}

	// Calculate weighted scores from each provider
	var totalWeight float64
	var weightedSum float64
	verdictCounts := make(map[string]int)

	for providerID, queryResult := range results {
		if queryResult.Error != nil {
			continue
		}

		providerScore := e.calculateProviderScore(providerID, queryResult)
		result.ProviderScores = append(result.ProviderScores, providerScore)

		weight := e.getProviderWeight(providerID)
		totalWeight += weight
		weightedSum += providerScore.WeightedScore

		verdictCounts[providerScore.Verdict]++
	}

	if totalWeight == 0 {
		result.FinalScore = 0
		result.Verdict = "unknown"
		result.Confidence = 0
		return result
	}

	// Calculate base score
	baseScore := (weightedSum / totalWeight) * 100

	// Apply consensus bonus/penalty
	consensusFactor, consensusLevel := e.calculateConsensus(verdictCounts, len(result.ProviderScores))
	result.ConsensusLevel = consensusLevel
	baseScore += consensusFactor

	// Apply temporal decay if applicable
	temporalFactor := e.calculateTemporalDecay(results)
	result.TemporalFactor = temporalFactor
	if e.config.DecayEnabled && temporalFactor < 1.0 {
		baseScore *= temporalFactor
	}

	// Normalize to 0-100
	result.FinalScore = math.Max(0, math.Min(100, baseScore))
	result.Confidence = e.calculateConfidence(result.ProviderScores)
	result.Verdict = e.determineVerdict(result.FinalScore)

	// Generate reasoning
	result.Reasoning = e.generateReasoning(result)

	return result
}

// calculateProviderScore computes score contribution from single provider
func (e *ConfidenceEngine) calculateProviderScore(providerID string, result *providers.QueryResult) ProviderScore {
	score := ProviderScore{
		Provider: providerID,
		Weight:   e.getProviderWeight(providerID),
	}

	if result.Object != nil && len(result.Object.TelemetrySyntheses) > 0 {
		telemetry := result.Object.TelemetrySyntheses[0]
		score.Detections = telemetry.Detections
		score.Total = telemetry.TotalEngines
		score.Verdict = telemetry.Verdict

		// Calculate raw score from detection ratio
		if score.Total > 0 {
			score.RawScore = float64(telemetry.Detections) / float64(score.Total)
		} else {
			score.RawScore = e.verdictToScore(telemetry.Verdict)
		}
	} else {
		score.RawScore = 0
		score.Verdict = "unknown"
	}

	score.WeightedScore = score.RawScore * score.Weight
	return score
}

// getProviderWeight returns reputation weight for provider
func (e *ConfidenceEngine) getProviderWeight(providerID string) float64 {
	if weight, exists := e.config.ProviderWeights[providerID]; exists {
		return weight
	}
	return e.config.ProviderWeights["default"]
}

// verdictToScore converts verdict string to numeric score
func (e *ConfidenceEngine) verdictToScore(verdict string) float64 {
	switch verdict {
	case "malicious":
		return e.config.MaliciousWeight
	case "suspicious":
		return e.config.SuspiciousWeight
	case "benign":
		return e.config.BenignWeight
	default:
		return e.config.UnknownWeight
	}
}

// calculateConsensus determines consensus bonus/penalty
func (e *ConfidenceEngine) calculateConsensus(verdictCounts map[string]int, totalProviders int) (float64, string) {
	if totalProviders == 0 {
		return 0, "none"
	}

	// Find dominant verdict
	var dominantVerdict string
	var dominantCount int
	for verdict, count := range verdictCounts {
		if count > dominantCount {
			dominantCount = count
			dominantVerdict = verdict
		}
	}

	ratio := float64(dominantCount) / float64(totalProviders)

	// Determine consensus level
	var consensusLevel string
	var factor float64

	if ratio >= 0.9 {
		consensusLevel = "strong"
		factor = e.config.ConsensusBonus
	} else if ratio >= 0.7 {
		consensusLevel = "moderate"
		factor = e.config.ConsensusBonus * 0.5
	} else if ratio >= 0.5 {
		consensusLevel = "weak"
		factor = 0
	} else {
		consensusLevel = "disagreement"
		factor = -e.config.DisagreementPenalty
	}

	// Adjust sign based on dominant verdict
	if dominantVerdict == "benign" {
		factor = -factor
	}

	return factor * 100, consensusLevel
}

// calculateTemporalDecay applies time-based score decay
func (e *ConfidenceEngine) calculateTemporalDecay(results map[string]*providers.QueryResult) float64 {
	if !e.config.DecayEnabled {
		return 1.0
	}

	var totalAge float64
	var count int

	for _, result := range results {
		if result.Object == nil {
			continue
		}

		// Find most recent telemetry
		var latestTime time.Time
		for _, telemetry := range result.Object.TelemetrySyntheses {
			if telemetry.CompletedAt.After(latestTime) {
				latestTime = telemetry.CompletedAt
			}
		}

		if !latestTime.IsZero() {
			age := time.Since(latestTime).Hours()
			totalAge += age
			count++
		}
	}

	if count == 0 {
		return 1.0
	}

	avgAge := totalAge / float64(count)
	halfLife := e.config.TemporalDecay

	// Exponential decay: factor = 0.5^(age/halfLife)
	factor := math.Pow(0.5, avgAge/halfLife)
	return factor
}

// calculateConfidence determines confidence in the score
func (e *ConfidenceEngine) calculateConfidence(scores []ProviderScore) float64 {
	if len(scores) == 0 {
		return 0
	}

	// Confidence based on:
	// 1. Number of providers
	// 2. Agreement between providers
	// 3. Individual provider confidence

	providerFactor := math.Min(1.0, float64(len(scores))/5.0)

	var agreementSum float64
	var avgRawScore float64
	for _, s := range scores {
		avgRawScore += s.RawScore
	}
	avgRawScore /= float64(len(scores))

	for _, s := range scores {
		deviation := math.Abs(s.RawScore - avgRawScore)
		agreementSum += (1 - deviation)
	}
	agreementFactor := agreementSum / float64(len(scores))

	confidence := (providerFactor*0.5 + agreementFactor*0.5) * 100
	return math.Min(100, confidence)
}

// determineVerdict maps score to verdict string
func (e *ConfidenceEngine) determineVerdict(score float64) string {
	if score >= e.config.MaliciousThreshold {
		return "malicious"
	}
	if score >= e.config.SuspiciousThreshold {
		return "suspicious"
	}
	if score <= e.config.BenignThreshold {
		return "benign"
	}
	return "unknown"
}

// generateReasoning creates human-readable score explanation
func (e *ConfidenceEngine) generateReasoning(result *ScoreResult) []string {
	reasoning := make([]string, 0)

	providerCount := len(result.ProviderScores)
	reasoning = append(reasoning, fmt.Sprintf("Analyzed %d intelligence providers", providerCount))

	// Count verdicts
	verdictCounts := make(map[string]int)
	for _, ps := range result.ProviderScores {
		verdictCounts[ps.Verdict]++
	}

	if verdictCounts["malicious"] > 0 {
		reasoning = append(reasoning, fmt.Sprintf("%d provider(s) reported malicious indicators", verdictCounts["malicious"]))
	}
	if verdictCounts["suspicious"] > 0 {
		reasoning = append(reasoning, fmt.Sprintf("%d provider(s) flagged as suspicious", verdictCounts["suspicious"]))
	}

	switch result.ConsensusLevel {
	case "strong":
		reasoning = append(reasoning, "Strong consensus among providers")
	case "disagreement":
		reasoning = append(reasoning, "Significant disagreement detected among providers")
	}

	if result.TemporalFactor < 0.5 {
		reasoning = append(reasoning, "Score reduced due to aged intelligence data")
	}

	return reasoning
}

// UpdateObject applies score to threat object
func (e *ConfidenceEngine) UpdateObject(uto *schema.UniversalThreatObject, scoreResult *ScoreResult) {
	uto.AggregatedScore = scoreResult.FinalScore
	uto.Verdict = scoreResult.Verdict

	if uto.Metadata == nil {
		uto.Metadata = make(map[string]interface{})
	}

	uto.Metadata["scoring"] = map[string]interface{}{
		"confidence":      scoreResult.Confidence,
		"consensus_level": scoreResult.ConsensusLevel,
		"reasoning":       scoreResult.Reasoning,
		"provider_count":  len(scoreResult.ProviderScores),
	}
}
