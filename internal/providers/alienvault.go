// Package providers implements intelligence source connectors
package providers

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/c4spr0x1a/bonehound/internal/schema"
	"github.com/go-resty/resty/v2"
)

// AlienVaultProvider implements the AlienVault OTX connector
type AlienVaultProvider struct {
	BaseProvider
	client *resty.Client
}

// OTXMetadata defines provider metadata
var OTXMetadata = ProviderMetadata{
	Name:           "alienvault",
	Version:        "1.0.0",
	Description:    "AlienVault OTX - Open threat intelligence exchange pulses",
	Capabilities:   CapabilityHashLookup | CapabilityDomainLookup | CapabilityIPLookup | CapabilityURLAnalysis | CapabilityThreatFeed,
	SupportedTypes: []string{"hash", "domain", "ip", "url", "pulse"},
	RateLimitTier:  "free",
	AuthRequired:   true,
	Documentation:  "https://otx.alienvault.com/api",
}

// Initialize sets up the AlienVault provider
func (p *AlienVaultProvider) Initialize(config ProviderConfig) error {
	p.meta = OTXMetadata
	p.config = config
	p.SetStatus(StatusOperational)

	p.client = resty.New().
		SetBaseURL("https://otx.alienvault.com/api/v1").
		SetHeader("X-OTX-API-KEY", config.APIKey).
		SetHeader("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36").
		SetTimeout(config.Timeout).
		SetRetryCount(config.RetryCount)

	return nil
}

// HealthCheck verifies AlienVault API connectivity
func (p *AlienVaultProvider) HealthCheck(ctx context.Context) error {
	resp, err := p.client.R().
		SetContext(ctx).
		Get("/pulses/subscribed")

	if err != nil {
		p.SetStatus(StatusUnavailable)
		return fmt.Errorf("health check failed: %w", err)
	}

	if resp.StatusCode() != http.StatusOK {
		p.SetStatus(StatusDegraded)
		return fmt.Errorf("unexpected status: %d", resp.StatusCode())
	}

	p.SetStatus(StatusOperational)
	return nil
}

// Query executes an AlienVault intelligence request
func (p *AlienVaultProvider) Query(ctx context.Context, req *QueryRequest) (*QueryResult, error) {
	startTime := time.Now()
	result := &QueryResult{
		Provider: p.meta.Name,
		Request:  req,
		Status:   p.Status(),
	}

	if req.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, req.Timeout)
		defer cancel()
	}

	var uto *schema.UniversalThreatObject
	var err error

	switch req.QueryType {
	case "ip":
		uto, err = p.queryByIP(ctx, req.QueryValue)
	case "domain":
		uto, err = p.queryByDomain(ctx, req.QueryValue)
	case "hash":
		uto, err = p.queryByHash(ctx, req.QueryValue)
	case "url":
		uto, err = p.queryByURL(ctx, req.QueryValue)
	case "pulse":
		uto, err = p.queryPulse(ctx, req.QueryValue)
	default:
		err = fmt.Errorf("unsupported query type: %s", req.QueryType)
	}

	result.Duration = time.Since(startTime)

	if err != nil {
		result.Error = err
		return result, err
	}

	result.Object = uto
	return result, nil
}

// queryByIP retrieves IP intelligence from OTX
func (p *AlienVaultProvider) queryByIP(ctx context.Context, ip string) (*schema.UniversalThreatObject, error) {
	endpoint := fmt.Sprintf("/indicators/IPv4/%s/general", ip)

	resp, err := p.client.R().
		SetContext(ctx).
		SetResult(&OTXGeneralResponse{}).
		Get(endpoint)

	if err != nil {
		return nil, err
	}

	if resp.StatusCode() == http.StatusNotFound {
		return p.createEmptyObject("ip", ip), nil
	}

	otxResp := resp.Result().(*OTXGeneralResponse)
	return p.buildIPObject(otxResp, ip), nil
}

// queryByDomain retrieves domain intelligence from OTX
func (p *AlienVaultProvider) queryByDomain(ctx context.Context, domain string) (*schema.UniversalThreatObject, error) {
	endpoint := fmt.Sprintf("/indicators/domain/%s/general", domain)

	resp, err := p.client.R().
		SetContext(ctx).
		SetResult(&OTXGeneralResponse{}).
		Get(endpoint)

	if err != nil {
		return nil, err
	}

	if resp.StatusCode() == http.StatusNotFound {
		return p.createEmptyObject("domain", domain), nil
	}

	otxResp := resp.Result().(*OTXGeneralResponse)
	return p.buildDomainObject(otxResp, domain), nil
}

// queryByHash retrieves hash intelligence from OTX
func (p *AlienVaultProvider) queryByHash(ctx context.Context, hash string) (*schema.UniversalThreatObject, error) {
	endpoint := fmt.Sprintf("/indicators/file/%s/general", hash)

	resp, err := p.client.R().
		SetContext(ctx).
		SetResult(&OTXGeneralResponse{}).
		Get(endpoint)

	if err != nil {
		return nil, fmt.Errorf("API request failed: %w", err)
	}

	// Log response for debugging
	if resp.StatusCode() != http.StatusOK {
		return nil, fmt.Errorf("unexpected status code: %d, body: %s", resp.StatusCode(), string(resp.Body()))
	}

	otxResp := resp.Result().(*OTXGeneralResponse)

	// Check if we got valid data
	if otxResp == nil || otxResp.PulseInfo.Count == 0 {
		return p.createEmptyObject("hash", hash), nil
	}

	return p.buildHashObject(otxResp, hash), nil
}

// queryByURL retrieves URL intelligence from OTX
func (p *AlienVaultProvider) queryByURL(ctx context.Context, rawURL string) (*schema.UniversalThreatObject, error) {
	endpoint := fmt.Sprintf("/indicators/url/%s/general", rawURL)

	resp, err := p.client.R().
		SetContext(ctx).
		SetResult(&OTXGeneralResponse{}).
		Get(endpoint)

	if err != nil {
		return nil, err
	}

	if resp.StatusCode() == http.StatusNotFound {
		return p.createEmptyObject("url", rawURL), nil
	}

	otxResp := resp.Result().(*OTXGeneralResponse)
	return p.buildURLObject(otxResp, rawURL), nil
}

// queryPulse retrieves pulse information
func (p *AlienVaultProvider) queryPulse(ctx context.Context, pulseID string) (*schema.UniversalThreatObject, error) {
	endpoint := fmt.Sprintf("/pulses/%s", pulseID)

	resp, err := p.client.R().
		SetContext(ctx).
		SetResult(&OTXPulseResponse{}).
		Get(endpoint)

	if err != nil {
		return nil, err
	}

	if resp.StatusCode() == http.StatusNotFound {
		return p.createEmptyObject("pulse", pulseID), nil
	}

	pulseResp := resp.Result().(*OTXPulseResponse)
	return p.buildPulseObject(pulseResp), nil
}

// buildIPObject constructs normalized threat object from OTX IP response
func (p *AlienVaultProvider) buildIPObject(otxResp *OTXGeneralResponse, ip string) *schema.UniversalThreatObject {
	indicators := []schema.ThreatIndicator{
		{
			Type:            "ipv4",
			Value:           ip,
			ConfidenceScore: calculateOTXConfidence(otxResp),
			Labels:          extractOTXTags(otxResp),
		},
	}

	telemetry := schema.TelemetrySynthesis{
		EngineName:  "AlienVault OTX",
		Verdict:     determineOTXVerdict(otxResp),
		Confidence:  calculateOTXConfidence(otxResp),
		ThreatLevel: calculateOTXThreatLevel(otxResp),
	}

	attributions := []schema.SourceAttribution{
		{
			Provider:   "AlienVault OTX",
			Collection: time.Now().UTC(),
			Tier:       "free",
		},
	}

	return &schema.UniversalThreatObject{
		SchemaVersion:      schema.SchemaVersionCurrent,
		ObjectType:         "ip",
		Indicators:         indicators,
		TelemetrySyntheses: []schema.TelemetrySynthesis{telemetry},
		Attributions:       attributions,
		AggregatedScore:    calculateOTXConfidence(otxResp),
		Verdict:            determineOTXVerdict(otxResp),
		GeneratedAt:        time.Now().UTC(),
		Metadata: map[string]interface{}{
			"pulse_count":     otxResp.PulseInfo.Count,
			"indicator_count": len(otxResp.Indicators),
		},
	}
}

// buildDomainObject constructs normalized threat object from OTX domain response
func (p *AlienVaultProvider) buildDomainObject(otxResp *OTXGeneralResponse, domain string) *schema.UniversalThreatObject {
	indicators := []schema.ThreatIndicator{
		{
			Type:            "domain",
			Value:           domain,
			ConfidenceScore: calculateOTXConfidence(otxResp),
			Labels:          extractOTXTags(otxResp),
		},
	}

	telemetry := schema.TelemetrySynthesis{
		EngineName:  "AlienVault OTX",
		Verdict:     determineOTXVerdict(otxResp),
		Confidence:  calculateOTXConfidence(otxResp),
		ThreatLevel: calculateOTXThreatLevel(otxResp),
	}

	return &schema.UniversalThreatObject{
		SchemaVersion:      schema.SchemaVersionCurrent,
		ObjectType:         "domain",
		Indicators:         indicators,
		TelemetrySyntheses: []schema.TelemetrySynthesis{telemetry},
		Attributions: []schema.SourceAttribution{
			{
				Provider:   "AlienVault OTX",
				Collection: time.Now().UTC(),
				Tier:       "free",
			},
		},
		AggregatedScore: calculateOTXConfidence(otxResp),
		Verdict:         determineOTXVerdict(otxResp),
		GeneratedAt:     time.Now().UTC(),
		Metadata: map[string]interface{}{
			"pulse_count": otxResp.PulseInfo.Count,
		},
	}
}

// buildHashObject constructs normalized threat object from OTX hash response
func (p *AlienVaultProvider) buildHashObject(otxResp *OTXGeneralResponse, hash string) *schema.UniversalThreatObject {
	fingerprint := &schema.IdentityFingerprint{
		SHA256: hash,
	}

	indicators := []schema.ThreatIndicator{
		{
			Type:            "hash",
			Value:           hash,
			ConfidenceScore: calculateOTXConfidence(otxResp),
			Labels:          extractOTXTags(otxResp),
		},
	}

	telemetry := schema.TelemetrySynthesis{
		EngineName:  "AlienVault OTX",
		Verdict:     determineOTXVerdict(otxResp),
		Confidence:  calculateOTXConfidence(otxResp),
		ThreatLevel: calculateOTXThreatLevel(otxResp),
	}

	return &schema.UniversalThreatObject{
		SchemaVersion:       schema.SchemaVersionCurrent,
		ObjectType:          "file",
		IdentityFingerprint: fingerprint,
		Indicators:          indicators,
		TelemetrySyntheses:  []schema.TelemetrySynthesis{telemetry},
		Attributions: []schema.SourceAttribution{
			{
				Provider:   "AlienVault OTX",
				Collection: time.Now().UTC(),
				Tier:       "free",
			},
		},
		AggregatedScore: calculateOTXConfidence(otxResp),
		Verdict:         determineOTXVerdict(otxResp),
		GeneratedAt:     time.Now().UTC(),
	}
}

// buildURLObject constructs normalized threat object from OTX URL response
func (p *AlienVaultProvider) buildURLObject(otxResp *OTXGeneralResponse, rawURL string) *schema.UniversalThreatObject {
	indicators := []schema.ThreatIndicator{
		{
			Type:            "url",
			Value:           rawURL,
			ConfidenceScore: calculateOTXConfidence(otxResp),
			Labels:          extractOTXTags(otxResp),
		},
	}

	telemetry := schema.TelemetrySynthesis{
		EngineName:  "AlienVault OTX",
		Verdict:     determineOTXVerdict(otxResp),
		Confidence:  calculateOTXConfidence(otxResp),
		ThreatLevel: calculateOTXThreatLevel(otxResp),
	}

	return &schema.UniversalThreatObject{
		SchemaVersion:      schema.SchemaVersionCurrent,
		ObjectType:         "url",
		Indicators:         indicators,
		TelemetrySyntheses: []schema.TelemetrySynthesis{telemetry},
		Attributions: []schema.SourceAttribution{
			{
				Provider:   "AlienVault OTX",
				Collection: time.Now().UTC(),
				Tier:       "free",
			},
		},
		AggregatedScore: calculateOTXConfidence(otxResp),
		Verdict:         determineOTXVerdict(otxResp),
		GeneratedAt:     time.Now().UTC(),
	}
}

// buildPulseObject constructs threat object from OTX pulse
func (p *AlienVaultProvider) buildPulseObject(pulseResp *OTXPulseResponse) *schema.UniversalThreatObject {
	indicators := make([]schema.ThreatIndicator, 0)

	for _, ind := range pulseResp.Indicators {
		indicators = append(indicators, schema.ThreatIndicator{
			Type:            ind.Type,
			Value:           ind.Indicator,
			ConfidenceScore: 50,
			Labels:          pulseResp.Tags,
		})
	}

	telemetry := schema.TelemetrySynthesis{
		EngineName: "AlienVault OTX",
		Verdict:    "unknown",
		Confidence: 50,
	}

	return &schema.UniversalThreatObject{
		SchemaVersion:      schema.SchemaVersionCurrent,
		ObjectType:         "pulse",
		Indicators:         indicators,
		TelemetrySyntheses: []schema.TelemetrySynthesis{telemetry},
		Attributions: []schema.SourceAttribution{
			{
				Provider:   "AlienVault OTX",
				SourceID:   pulseResp.ID,
				Collection: time.Now().UTC(),
				Tier:       "free",
			},
		},
		GeneratedAt: time.Now().UTC(),
		Metadata: map[string]interface{}{
			"pulse_name":      pulseResp.Name,
			"description":     pulseResp.Description,
			"author":          pulseResp.AuthorName,
			"indicator_count": len(pulseResp.Indicators),
		},
	}
}

// createEmptyObject creates placeholder for not-found queries
func (p *AlienVaultProvider) createEmptyObject(objType, value string) *schema.UniversalThreatObject {
	return &schema.UniversalThreatObject{
		SchemaVersion: schema.SchemaVersionCurrent,
		ObjectType:    objType,
		Indicators: []schema.ThreatIndicator{
			{
				Type:            objType,
				Value:           value,
				ConfidenceScore: 0,
			},
		},
		Attributions: []schema.SourceAttribution{
			{
				Provider:   "AlienVault OTX",
				Collection: time.Now().UTC(),
				Tier:       "free",
			},
		},
		Verdict:     "unknown",
		GeneratedAt: time.Now().UTC(),
		Metadata: map[string]interface{}{
			"status": "not_found_in_database",
		},
	}
}

// Helper functions
func determineOTXVerdict(otxResp *OTXGeneralResponse) string {
	if otxResp == nil {
		return "unknown"
	}
	if otxResp.PulseInfo.Count > 5 {
		return "malicious"
	}
	if otxResp.PulseInfo.Count > 0 {
		return "suspicious"
	}
	return "unknown"
}

func calculateOTXConfidence(otxResp *OTXGeneralResponse) float64 {
	if otxResp == nil {
		return 0
	}
	count := otxResp.PulseInfo.Count
	if count == 0 {
		return 0
	}
	if count >= 10 {
		return 100
	}
	return float64(count) * 10
}

func calculateOTXThreatLevel(otxResp *OTXGeneralResponse) int {
	if otxResp == nil {
		return 0
	}
	count := otxResp.PulseInfo.Count
	if count >= 10 {
		return 100
	}
	return count * 10
}

func extractOTXTags(otxResp *OTXGeneralResponse) []string {
	if otxResp == nil || otxResp.PulseInfo.Tags == nil {
		return []string{}
	}
	return otxResp.PulseInfo.Tags
}

// OTX API Response Structures
type OTXGeneralResponse struct {
	Indicators []OTXIndicator `json:"indicators"`
	PulseInfo  OTXPulseInfo   `json:"pulse_info"`
}

type OTXIndicator struct {
	Type      string `json:"type"`
	Indicator string `json:"indicator"`
	Title     string `json:"title"`
	Content   string `json:"content"`
	Created   string `json:"created"`
	Updated   string `json:"updated"`
}

type OTXPulseInfo struct {
	Count int      `json:"count"`
	Tags  []string `json:"tags"`
}

type OTXPulseResponse struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	Description string         `json:"description"`
	AuthorName  string         `json:"author_name"`
	Tags        []string       `json:"tags"`
	Indicators  []OTXIndicator `json:"indicators"`
	Created     string         `json:"created"`
	Modified    string         `json:"modified"`
}
