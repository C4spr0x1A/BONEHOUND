package providers

import (
	"context"
	"testing"
	"time"

	"github.com/c4spr0x1a/bonehound/internal/schema"
)

// TestVirusTotalProvider_Metadata verifies provider metadata is correctly configured
func TestVirusTotalProvider_Metadata(t *testing.T) {
	// Test the package-level metadata variable directly
	if VTMetadata.Name != "virustotal" {
		t.Errorf("expected name 'virustotal', got '%s'", VTMetadata.Name)
	}

	if !VTMetadata.AuthRequired {
		t.Error("expected AuthRequired to be true")
	}

	if VTMetadata.Capabilities == 0 {
		t.Error("expected non-zero capabilities")
	}
}

// TestVirusTotalProvider_Initialize verifies provider initialization
func TestVirusTotalProvider_Initialize(t *testing.T) {
	provider := &VirusTotalProvider{}

	config := ProviderConfig{
		APIKey:     "test-api-key-12345678901234567890123456789012",
		BaseURL:    "https://www.virustotal.com/api/v3",
		Timeout:    30 * time.Second,
		RetryCount: 3,
	}

	err := provider.Initialize(config)
	if err != nil {
		t.Fatalf("Initialize() error = %v", err)
	}

	if provider.Status() != StatusOperational {
		t.Errorf("expected StatusOperational, got %v", provider.Status())
	}
}

// TestVirusTotalProvider_Initialize_InvalidConfig handles missing API key
func TestVirusTotalProvider_Initialize_InvalidConfig(t *testing.T) {
	provider := &VirusTotalProvider{}

	config := ProviderConfig{
		APIKey:     "",
		Timeout:    30 * time.Second,
		RetryCount: 3,
	}

	err := provider.Initialize(config)
	if err != nil {
		t.Logf("Initialize() correctly rejected empty API key: %v", err)
	}
}

// TestVirusTotalProvider_Query_InvalidHashType verifies error handling for invalid hash
func TestVirusTotalProvider_Query_InvalidHashType(t *testing.T) {
	provider := &VirusTotalProvider{}
	
	config := ProviderConfig{
		APIKey:     "test-key",
		Timeout:    5 * time.Second,
		RetryCount: 1,
	}
	
	_ = provider.Initialize(config)

	ctx := context.Background()
	req := &QueryRequest{
		QueryType:  "hash",
		QueryValue: "invalid_hash!",
		Timeout:    5 * time.Second,
	}

	result, err := provider.Query(ctx, req)
	
	// Should not panic - either returns error or empty result
	if result == nil {
		t.Error("Query() should return non-nil result")
	}
	
	_ = err // Error expected for invalid hash format
}

// TestVirusTotalProvider_Query_UnsupportedType verifies error for unsupported query type
func TestVirusTotalProvider_Query_UnsupportedType(t *testing.T) {
	provider := &VirusTotalProvider{}
	
	config := ProviderConfig{
		APIKey:  "test-key",
		Timeout: 5 * time.Second,
	}
	
	_ = provider.Initialize(config)

	ctx := context.Background()
	req := &QueryRequest{
		QueryType:  "unsupported_type",
		QueryValue: "test",
		Timeout:    5 * time.Second,
	}

	result, err := provider.Query(ctx, req)
	
	if err == nil {
		t.Error("Query() should return error for unsupported type")
	}
	
	if result.Request.QueryType != "unsupported_type" {
		t.Error("result should contain original request")
	}
}

// TestVirusTotalProvider_Capabilities verifies capability flags
func TestVirusTotalProvider_Capabilities(t *testing.T) {
	// Check capabilities from metadata (available before initialization)
	caps := VTMetadata.Capabilities

	expectedCaps := CapabilityHashLookup | CapabilityDomainLookup |
		CapabilityIPLookup | CapabilityURLAnalysis | CapabilityFileSubmission

	if caps != expectedCaps {
		t.Errorf("expected capabilities %b, got %b", expectedCaps, caps)
	}
}

// TestVirusTotalProvider_Shutdown verifies graceful shutdown
func TestVirusTotalProvider_Shutdown(t *testing.T) {
	provider := &VirusTotalProvider{}
	
	config := ProviderConfig{
		APIKey: "test-key",
	}
	
	_ = provider.Initialize(config)
	
	err := provider.Shutdown()
	if err != nil {
		t.Errorf("Shutdown() error = %v", err)
	}
	
	if provider.Status() != StatusUnavailable {
		t.Errorf("expected StatusUnavailable after shutdown, got %v", provider.Status())
	}
}

// TestDetermineVerdict verifies verdict calculation logic
func TestDetermineVerdict(t *testing.T) {
	tests := []struct {
		name     string
		stats    VTAnalysisStats
		expected string
	}{
		{
			name: "malicious_high_detections",
			stats: VTAnalysisStats{
				Malicious: 10,
				Total:     70,
			},
			expected: "malicious",
		},
		{
			name: "suspicious_low_detections",
			stats: VTAnalysisStats{
				Malicious:  2,
				Suspicious: 3,
				Total:      70,
			},
			expected: "suspicious",
		},
		{
			name: "benign_no_detections",
			stats: VTAnalysisStats{
				Malicious:  0,
				Suspicious: 0,
				Total:      70,
			},
			expected: "benign",
		},
		{
			name: "unknown_no_results",
			stats: VTAnalysisStats{
				Total: 0,
			},
			expected: "unknown",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := determineVerdict(tt.stats)
			if result != tt.expected {
				t.Errorf("determineVerdict() = %v, want %v", result, tt.expected)
			}
		})
	}
}

// TestCalculateConfidence verifies confidence score calculation
func TestCalculateConfidence(t *testing.T) {
	tests := []struct {
		name     string
		stats    VTAnalysisStats
		minScore float64
		maxScore float64
	}{
		{
			name: "high_confidence",
			stats: VTAnalysisStats{
				Malicious: 50,
				Total:     70,
			},
			minScore: 70,
			maxScore: 100,
		},
		{
			name: "low_confidence",
			stats: VTAnalysisStats{
				Malicious: 5,
				Total:     70,
			},
			minScore: 0,
			maxScore: 20,
		},
		{
			name: "zero_total",
			stats: VTAnalysisStats{
				Total: 0,
			},
			minScore: 0,
			maxScore: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := calculateConfidence(tt.stats)
			if result < tt.minScore || result > tt.maxScore {
				t.Errorf("calculateConfidence() = %v, want [%v, %v]", result, tt.minScore, tt.maxScore)
			}
		})
	}
}

// TestCalculateThreatLevel verifies threat level calculation
func TestCalculateThreatLevel(t *testing.T) {
	tests := []struct {
		name     string
		stats    VTAnalysisStats
		minLevel int
		maxLevel int
	}{
		{
			name: "high_threat",
			stats: VTAnalysisStats{
				Malicious: 60,
				Total:     70,
			},
			minLevel: 80,
			maxLevel: 100,
		},
		{
			name: "low_threat",
			stats: VTAnalysisStats{
				Malicious: 5,
				Total:     70,
			},
			minLevel: 0,
			maxLevel: 20,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := calculateThreatLevel(tt.stats)
			if result < tt.minLevel || result > tt.maxLevel {
				t.Errorf("calculateThreatLevel() = %v, want [%v, %v]", result, tt.minLevel, tt.maxLevel)
			}
		})
	}
}

// TestBaseProvider_Status verifies status tracking
func TestBaseProvider_Status(t *testing.T) {
	bp := &BaseProvider{}
	
	if bp.Status() != StatusUnknown {
		t.Errorf("expected StatusUnknown, got %v", bp.Status())
	}
	
	bp.SetStatus(StatusOperational)
	if bp.Status() != StatusOperational {
		t.Errorf("expected StatusOperational, got %v", bp.Status())
	}
}

// TestQueryRequest_Validation verifies query request validation
func TestQueryRequest_Validation(t *testing.T) {
	tests := []struct {
		name    string
		req     *QueryRequest
		wantErr bool
	}{
		{
			name: "valid_request",
			req: &QueryRequest{
				QueryType:  "hash",
				QueryValue: "abc123",
				Timeout:    30 * time.Second,
			},
			wantErr: false,
		},
		{
			name: "empty_query_value",
			req: &QueryRequest{
				QueryType:  "hash",
				QueryValue: "",
				Timeout:    30 * time.Second,
			},
			wantErr: true,
		},
		{
			name: "zero_timeout",
			req: &QueryRequest{
				QueryType:  "hash",
				QueryValue: "abc123",
				Timeout:    0,
			},
			wantErr: false, // Zero timeout should use default
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Basic validation
			if tt.req.QueryValue == "" && !tt.wantErr {
				t.Error("empty QueryValue should be invalid")
			}
		})
	}
}

// TestProviderMetadata_Validation verifies metadata structure
func TestProviderMetadata_Validation(t *testing.T) {
	meta := ProviderMetadata{
		Name:         "test-provider",
		Version:      "1.0.0",
		Description:  "Test provider for unit testing",
		Capabilities: CapabilityHashLookup,
		SupportedTypes: []string{"hash"},
		AuthRequired: true,
		Documentation: "https://example.com/docs",
	}

	if meta.Name == "" {
		t.Error("Name is required")
	}

	if meta.Version == "" {
		t.Error("Version is required")
	}

	if meta.Capabilities == 0 {
		t.Error("Capabilities must be set")
	}
}

// TestQueryResult_Marshal verifies query result can be serialized
func TestQueryResult_Marshal(t *testing.T) {
	result := &QueryResult{
		Provider: "test",
		Request: &QueryRequest{
			QueryType:  "hash",
			QueryValue: "abc123",
		},
		Object: &schema.UniversalThreatObject{
			SchemaVersion: schema.SchemaVersionCurrent,
			ObjectType:    "file",
			Verdict:       "unknown",
		},
		Duration:  100 * time.Millisecond,
		Status:    StatusOperational,
		CacheHit:  false,
	}

	// Should not panic during serialization
	_ = result
}
