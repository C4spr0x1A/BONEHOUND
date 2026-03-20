// Package providers defines the plugin interface for intelligence providers
package providers

import (
	"context"
	"time"

	"github.com/c4spr0x1a/bonehound/internal/schema"
)

// ProviderCapability enumerates supported operation types
type ProviderCapability uint64

const (
	CapabilityHashLookup ProviderCapability = 1 << iota
	CapabilityDomainLookup
	CapabilityIPLookup
	CapabilityURLAnalysis
	CapabilityFileSubmission
	CapabilitySampleDownload
	CapabilityThreatFeed
	CapabilityVulnerabilityLookup
	CapabilityMalwareFamily
	CapabilityBehavioralAnalysis
)

// ProviderStatus indicates operational state
type ProviderStatus int

const (
	StatusUnknown ProviderStatus = iota
	StatusOperational
	StatusDegraded
	StatusUnavailable
	StatusRateLimited
	StatusMaintenance
)

// ProviderMetadata describes provider characteristics
type ProviderMetadata struct {
	Name           string             `json:"name"`
	Version        string             `json:"version"`
	Description    string             `json:"description"`
	Capabilities   ProviderCapability `json:"capabilities"`
	SupportedTypes []string           `json:"supported_types"`
	RateLimitTier  string             `json:"rate_limit_tier"`
	AuthRequired   bool               `json:"auth_required"`
	Documentation  string             `json:"documentation"`
}

// QueryRequest encapsulates a standardized intelligence query
type QueryRequest struct {
	QueryType   string                 `json:"query_type"`
	QueryValue  string                 `json:"query_value"`
	Options     map[string]interface{} `json:"options,omitempty"`
	Priority    int                    `json:"priority"`
	Timeout     time.Duration          `json:"timeout"`
	CachePolicy string                 `json:"cache_policy"` // always, never, conditional
}

// QueryResult wraps the response with provider context
type QueryResult struct {
	Provider     string                  `json:"provider"`
	Request      *QueryRequest           `json:"request"`
	Object       *schema.UniversalThreatObject `json:"object,omitempty"`
	Error        error                   `json:"error,omitempty"`
	Duration     time.Duration           `json:"duration"`
	Status       ProviderStatus          `json:"status"`
	RetryAfter   time.Duration           `json:"retry_after,omitempty"`
	CacheHit     bool                    `json:"cache_hit"`
	CreditsUsed  int                     `json:"credits_used,omitempty"`
}

// Provider defines the contract for all intelligence sources
type Provider interface {
	// Metadata returns provider identification and capabilities
	Metadata() ProviderMetadata

	// Initialize prepares the provider for operation
	Initialize(config ProviderConfig) error

	// HealthCheck verifies provider connectivity
	HealthCheck(ctx context.Context) error

	// Query executes a standardized intelligence request
	Query(ctx context.Context, req *QueryRequest) (*QueryResult, error)

	// Capabilities returns supported operations
	Capabilities() ProviderCapability

	// Status reports current operational state
	Status() ProviderStatus

	// Shutdown gracefully terminates provider connections
	Shutdown() error
}

// ProviderConfig holds encrypted provider credentials
type ProviderConfig struct {
	APIKey       string            `json:"api_key,omitempty"`
	APISecret    string            `json:"api_secret,omitempty"`
	BaseURL      string            `json:"base_url"`
	Timeout      time.Duration     `json:"timeout"`
	RetryCount   int               `json:"retry_count"`
	CustomHeaders map[string]string `json:"custom_headers,omitempty"`
	Extra        map[string]interface{} `json:"extra,omitempty"`
}

// BaseProvider provides common functionality for all providers
type BaseProvider struct {
	meta     ProviderMetadata
	config   ProviderConfig
	status   ProviderStatus
	lastCheck time.Time
}

// Metadata implements Provider interface
func (bp *BaseProvider) Metadata() ProviderMetadata {
	return bp.meta
}

// Status implements Provider interface
func (bp *BaseProvider) Status() ProviderStatus {
	return bp.status
}

// SetStatus updates provider operational state
func (bp *BaseProvider) SetStatus(s ProviderStatus) {
	bp.status = s
	bp.lastCheck = time.Now().UTC()
}

// Capabilities implements Provider interface
func (bp *BaseProvider) Capabilities() ProviderCapability {
	return bp.meta.Capabilities
}

// Shutdown implements Provider interface
func (bp *BaseProvider) Shutdown() error {
	bp.SetStatus(StatusUnavailable)
	return nil
}
