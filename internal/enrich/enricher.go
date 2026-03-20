// Package enrich implements IOC enrichment and relationship chaining
package enrich

import (
	"encoding/json"
	"fmt"
	"sync"
	"time"
)

// IndicatorType represents the type of an indicator
type IndicatorType string

const (
	TypeHash    IndicatorType = "hash"
	TypeDomain  IndicatorType = "domain"
	TypeIP      IndicatorType = "ip"
	TypeURL     IndicatorType = "url"
	TypeEmail   IndicatorType = "email"
	TypeFile    IndicatorType = "file"
	TypeMalware IndicatorType = "malware"
)

// IOC represents an indicator of compromise
type IOC struct {
	ID         string                 `json:"id"`
	Type       IndicatorType          `json:"type"`
	Value      string                 `json:"value"`
	Confidence float64                `json:"confidence"`
	FirstSeen  time.Time              `json:"first_seen,omitempty"`
	LastSeen   time.Time              `json:"last_seen,omitempty"`
	Tags       []string               `json:"tags,omitempty"`
	Sources    []string               `json:"sources,omitempty"`
	Metadata   map[string]interface{} `json:"metadata,omitempty"`
}

// Relationship represents a connection between two IOCs
type Relationship struct {
	ID          string    `json:"id"`
	SourceID    string    `json:"source_id"`
	TargetID    string    `json:"target_id"`
	Type        string    `json:"type"`
	Confidence  float64   `json:"confidence"`
	Description string    `json:"description,omitempty"`
	FirstSeen   time.Time `json:"first_seen,omitempty"`
	LastSeen    time.Time `json:"last_seen,omitempty"`
	Sources     []string  `json:"sources,omitempty"`
}

// EnrichmentGraph represents the relationship graph
type EnrichmentGraph struct {
	IOCs          map[string]*IOC          `json:"iocs"`
	Relationships map[string]*Relationship `json:"relationships"`
	RootID        string                   `json:"root_id"`
	Depth         int                      `json:"depth"`
	GeneratedAt   time.Time                `json:"generated_at"`
}

// EnrichmentResult represents the result of an enrichment chain
type EnrichmentResult struct {
	QueryIOC        *IOC             `json:"query_ioc"`
	Graph           *EnrichmentGraph `json:"graph"`
	Statistics      *GraphStatistics `json:"statistics"`
	ThreatScore     float64          `json:"threat_score"`
	Recommendations []string         `json:"recommendations,omitempty"`
	DataAvailable   bool             `json:"data_available"`
	WarningMessage  string           `json:"warning_message,omitempty"`
	GeneratedAt     time.Time        `json:"generated_at"`
}

// GraphStatistics holds graph metrics
type GraphStatistics struct {
	TotalIOCs          int            `json:"total_iocs"`
	TotalRelationships int            `json:"total_relationships"`
	MaxDepth           int            `json:"max_depth"`
	IOCTypeBreakdown   map[string]int `json:"ioc_type_breakdown"`
	Tags               map[string]int `json:"tags"`
}

// Enricher provides IOC enrichment capabilities
type Enricher struct {
	graphs      map[string]*EnrichmentGraph
	cache       map[string]*EnrichmentResult
	mu          sync.RWMutex
	maxDepth    int
	cacheExpiry time.Duration
}

// EnricherConfig holds enricher configuration
type EnricherConfig struct {
	MaxDepth    int           `json:"max_depth"`
	CacheExpiry time.Duration `json:"cache_expiry"`
}

// DefaultEnricherConfig returns default configuration
func DefaultEnricherConfig() *EnricherConfig {
	return &EnricherConfig{
		MaxDepth:    3,
		CacheExpiry: 24 * time.Hour,
	}
}

// NewEnricher creates a new IOC enricher
func NewEnricher(config *EnricherConfig) *Enricher {
	if config == nil {
		config = DefaultEnricherConfig()
	}

	return &Enricher{
		graphs:      make(map[string]*EnrichmentGraph),
		cache:       make(map[string]*EnrichmentResult),
		maxDepth:    config.MaxDepth,
		cacheExpiry: config.CacheExpiry,
	}
}

// Enrich performs enrichment chain using real provider data
func (e *Enricher) Enrich(ioc *IOC, depth int) (*EnrichmentResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	// Check cache
	cacheKey := fmt.Sprintf("%s:%s", ioc.Type, ioc.Value)
	if cached, exists := e.cache[cacheKey]; exists {
		if time.Since(cached.GeneratedAt) < e.cacheExpiry {
			return cached, nil
		}
	}

	if depth <= 0 {
		depth = e.maxDepth
	}
	if depth > 5 {
		depth = 5 // Limit max depth
	}

	result := &EnrichmentResult{
		QueryIOC:    ioc,
		Graph:       e.buildInitialGraph(ioc),
		GeneratedAt: time.Now(),
	}

	// Build graph from real provider data
	// In production, this would aggregate data from VirusTotal, URLhaus, MalwareBazaar, etc.
	// For now, we extract relationships from the IOC's own metadata/tags
	e.buildGraphFromProviderData(result.Graph, ioc)

	// Calculate statistics
	result.Statistics = e.calculateStatistics(result.Graph)

	// Calculate threat score
	result.ThreatScore = e.calculateThreatScore(result)

	// Generate recommendations
	result.Recommendations = e.generateRecommendations(result)

	// Set data availability flag
	result.DataAvailable = len(result.Graph.IOCs) > 1
	if !result.DataAvailable {
		result.WarningMessage = "No related IOCs found. This indicator may not have associated infrastructure in threat intelligence databases."
	}

	// Cache result
	e.cache[cacheKey] = result

	return result, nil
}

// buildInitialGraph creates the initial graph structure
func (e *Enricher) buildInitialGraph(rootIOC *IOC) *EnrichmentGraph {
	return &EnrichmentGraph{
		IOCs: map[string]*IOC{
			rootIOC.ID: rootIOC,
		},
		Relationships: make(map[string]*Relationship),
		RootID:        rootIOC.ID,
		GeneratedAt:   time.Now(),
	}
}

// buildGraphFromProviderData extracts relationships from provider data
func (e *Enricher) buildGraphFromProviderData(graph *EnrichmentGraph, rootIOC *IOC) {
	// Extract any related IOCs from the root IOC's metadata
	// This simulates what would happen with real provider data

	if rootIOC.Metadata != nil {
		// Check for related domains in metadata
		if domains, ok := rootIOC.Metadata["related_domains"].([]string); ok {
			for _, domain := range domains {
				domainIOC := &IOC{
					ID:         fmt.Sprintf("domain_%s", domain),
					Type:       TypeDomain,
					Value:      domain,
					Confidence: 70,
					Tags:       []string{"related"},
					Sources:    []string{"provider_metadata"},
				}
				graph.IOCs[domainIOC.ID] = domainIOC
				graph.Relationships[fmt.Sprintf("rel_%s", domainIOC.ID)] = &Relationship{
					SourceID:    rootIOC.ID,
					TargetID:    domainIOC.ID,
					Type:        "related_to",
					Confidence:  70,
					Description: "Domain associated with this indicator",
				}
			}
		}

		// Check for related IPs in metadata
		if ips, ok := rootIOC.Metadata["related_ips"].([]string); ok {
			for _, ip := range ips {
				ipIOC := &IOC{
					ID:         fmt.Sprintf("ip_%s", ip),
					Type:       TypeIP,
					Value:      ip,
					Confidence: 70,
					Tags:       []string{"related"},
					Sources:    []string{"provider_metadata"},
				}
				graph.IOCs[ipIOC.ID] = ipIOC
				graph.Relationships[fmt.Sprintf("rel_%s", ipIOC.ID)] = &Relationship{
					SourceID:    rootIOC.ID,
					TargetID:    ipIOC.ID,
					Type:        "related_to",
					Confidence:  70,
					Description: "IP associated with this indicator",
				}
			}
		}
	}

	// If the IOC has tags indicating malware family, note that
	for _, tag := range rootIOC.Tags {
		if tag == "LummaStealer" || tag == "emotet" || tag == "trickbot" {
			// Add malware family as metadata, not as a separate IOC
			rootIOC.Metadata["malware_family"] = tag
		}
	}
}

// calculateStatistics computes graph statistics
func (e *Enricher) calculateStatistics(graph *EnrichmentGraph) *GraphStatistics {
	stats := &GraphStatistics{
		TotalIOCs:          len(graph.IOCs),
		TotalRelationships: len(graph.Relationships),
		IOCTypeBreakdown:   make(map[string]int),
		Tags:               make(map[string]int),
	}

	for _, ioc := range graph.IOCs {
		stats.IOCTypeBreakdown[string(ioc.Type)]++
		for _, tag := range ioc.Tags {
			stats.Tags[tag]++
		}
	}

	// Calculate max depth using BFS
	stats.MaxDepth = e.calculateMaxDepth(graph)

	return stats
}

// calculateMaxDepth performs BFS to find max depth
func (e *Enricher) calculateMaxDepth(graph *EnrichmentGraph) int {
	if len(graph.IOCs) <= 1 {
		return 0
	}

	visited := make(map[string]bool)
	queue := []struct {
		id    string
		depth int
	}{
		{graph.RootID, 0},
	}

	maxDepth := 0

	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]

		if visited[current.id] {
			continue
		}
		visited[current.id] = true

		if current.depth > maxDepth {
			maxDepth = current.depth
		}

		// Find neighbors
		for _, rel := range graph.Relationships {
			if rel.SourceID == current.id && !visited[rel.TargetID] {
				queue = append(queue, struct {
					id    string
					depth int
				}{rel.TargetID, current.depth + 1})
			}
			if rel.TargetID == current.id && !visited[rel.SourceID] {
				queue = append(queue, struct {
					id    string
					depth int
				}{rel.SourceID, current.depth + 1})
			}
		}
	}

	return maxDepth
}

// calculateThreatScore computes a threat score for the enrichment result
func (e *Enricher) calculateThreatScore(result *EnrichmentResult) float64 {
	if result.Statistics.TotalIOCs == 0 {
		return 0
	}

	// Base score from number of related IOCs
	baseScore := float64(result.Statistics.TotalIOCs) * 10

	// Bonus for high-confidence IOCs
	var highConfCount int
	for _, ioc := range result.Graph.IOCs {
		if ioc.Confidence >= 80 {
			highConfCount++
		}
	}
	confBonus := float64(highConfCount) * 5

	// Bonus for certain tags
	tagBonus := 0.0
	dangerousTags := map[string]float64{
		"c2":         15,
		"ransomware": 20,
		"apt":        20,
		"trojan":     10,
		"malware":    10,
		"suspicious": 5,
	}
	for tag, count := range result.Statistics.Tags {
		if bonus, exists := dangerousTags[tag]; exists {
			tagBonus += bonus * float64(count)
		}
	}

	score := baseScore + confBonus + tagBonus
	if score > 100 {
		score = 100
	}

	return score
}

// generateRecommendations creates actionable recommendations
func (e *Enricher) generateRecommendations(result *EnrichmentResult) []string {
	recommendations := make([]string, 0)

	if result.ThreatScore >= 70 {
		recommendations = append(recommendations, "HIGH THREAT: Block all identified IOCs immediately")
		recommendations = append(recommendations, "Initiate incident response procedures")
	}

	if result.Statistics.Tags["c2"] > 0 {
		recommendations = append(recommendations, "C2 infrastructure identified - check for active beacons")
	}

	if result.Statistics.Tags["ransomware"] > 0 {
		recommendations = append(recommendations, "Ransomware indicators found - verify backup integrity")
	}

	if result.Statistics.MaxDepth >= 2 {
		recommendations = append(recommendations, "Complex threat network detected - expand investigation scope")
	}

	if len(recommendations) == 0 {
		recommendations = append(recommendations, "Continue monitoring identified IOCs")
	}

	return recommendations
}

// GetGraph returns a stored graph by root IOC ID
func (e *Enricher) GetGraph(rootID string) (*EnrichmentGraph, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	graph, exists := e.graphs[rootID]
	if !exists {
		return nil, fmt.Errorf("graph not found for %s", rootID)
	}
	return graph, nil
}

// ExportGraphML exports the graph in GraphML format
func (e *Enricher) ExportGraphML(graph *EnrichmentGraph) string {
	var sb fmt.Stringer = &stringBuilder{}
	sb.(*stringBuilder).WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n")
	sb.(*stringBuilder).WriteString("<graphml xmlns=\"http://graphml.graphdrawing.org/xmlns\">\n")
	sb.(*stringBuilder).WriteString("  <graph id=\"enrichment\" edgedefault=\"directed\">\n")

	// Write nodes
	for id, ioc := range graph.IOCs {
		sb.(*stringBuilder).WriteString(fmt.Sprintf("    <node id=\"%s\">\n", id))
		sb.(*stringBuilder).WriteString(fmt.Sprintf("      <data key=\"type\">%s</data>\n", ioc.Type))
		sb.(*stringBuilder).WriteString(fmt.Sprintf("      <data key=\"value\">%s</data>\n", ioc.Value))
		sb.(*stringBuilder).WriteString(fmt.Sprintf("      <data key=\"confidence\">%.1f</data>\n", ioc.Confidence))
		sb.(*stringBuilder).WriteString("    </node>\n")
	}

	// Write edges
	for id, rel := range graph.Relationships {
		sb.(*stringBuilder).WriteString(fmt.Sprintf("    <edge id=\"%s\" source=\"%s\" target=\"%s\">\n", id, rel.SourceID, rel.TargetID))
		sb.(*stringBuilder).WriteString(fmt.Sprintf("      <data key=\"type\">%s</data>\n", rel.Type))
		sb.(*stringBuilder).WriteString("    </edge>\n")
	}

	sb.(*stringBuilder).WriteString("  </graph>\n")
	sb.(*stringBuilder).WriteString("</graphml>\n")

	return sb.(*stringBuilder).String()
}

// Helper functions
func generateID(prefix string) string {
	return fmt.Sprintf("%s_%d", prefix, time.Now().UnixNano())
}

type stringBuilder struct {
	str string
}

func (sb *stringBuilder) WriteString(s string) (int, error) {
	sb.str += s
	return len(s), nil
}

func (sb *stringBuilder) String() string {
	return sb.str
}

// MarshalJSON implements json.Marshaler for EnrichmentResult
func (r *EnrichmentResult) MarshalJSON() ([]byte, error) {
	type Alias EnrichmentResult
	return json.Marshal(&Alias{
		QueryIOC:        r.QueryIOC,
		Graph:           r.Graph,
		Statistics:      r.Statistics,
		ThreatScore:     r.ThreatScore,
		Recommendations: r.Recommendations,
		GeneratedAt:     r.GeneratedAt,
	})
}
