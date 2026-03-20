// Package providers implements intelligence source connectors
package providers

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/c4spr0x1a/bonehound/internal/schema"
	"github.com/go-resty/resty/v2"
)

// PolySwarmProvider implements the PolySwarm decentralized threat detection connector
type PolySwarmProvider struct {
	BaseProvider
	client *resty.Client
}

// PolySwarmMetadata defines provider metadata
var PolySwarmMetadata = ProviderMetadata{
	Name:           "polyswarm",
	Version:        "1.0.0",
	Description:    "PolySwarm - Decentralized threat detection network",
	Capabilities:   CapabilityHashLookup | CapabilityDomainLookup | CapabilityIPLookup | CapabilityURLAnalysis | CapabilityFileSubmission,
	SupportedTypes: []string{"hash", "domain", "ip", "url", "file"},
	RateLimitTier:  "premium",
	AuthRequired:   true,
	Documentation:  "https://docs.polyswarm.io/",
}

// Initialize sets up the PolySwarm provider
func (p *PolySwarmProvider) Initialize(config ProviderConfig) error {
	p.meta = PolySwarmMetadata
	p.config = config
	p.SetStatus(StatusOperational)

	p.client = resty.New().
		SetBaseURL("https://api.polyswarm.network/v2").
		SetHeader("Authorization", "Bearer "+config.APIKey).
		SetHeader("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36").
		SetTimeout(config.Timeout).
		SetRetryCount(config.RetryCount)

	return nil
}

// HealthCheck verifies PolySwarm API connectivity
func (p *PolySwarmProvider) HealthCheck(ctx context.Context) error {
	resp, err := p.client.R().
		SetContext(ctx).
		Get("/metadata")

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

// Query executes a PolySwarm intelligence request
func (p *PolySwarmProvider) Query(ctx context.Context, req *QueryRequest) (*QueryResult, error) {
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
	case "hash":
		uto, err = p.queryByHash(ctx, req.QueryValue)
	case "domain":
		uto, err = p.queryByDomain(ctx, req.QueryValue)
	case "ip":
		uto, err = p.queryByIP(ctx, req.QueryValue)
	case "url":
		uto, err = p.queryByURL(ctx, req.QueryValue)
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

// queryByHash queries PolySwarm for hash analysis
func (p *PolySwarmProvider) queryByHash(ctx context.Context, hash string) (*schema.UniversalThreatObject, error) {
	resp, err := p.client.R().
		SetContext(ctx).
		Get(fmt.Sprintf("/search/md5/%s", hash))

	if err != nil {
		return nil, err
	}

	if resp.StatusCode() == http.StatusNotFound {
		return p.createEmptyObject("hash", hash), nil
	}

	var searchResp PolySwarmSearchResponse
	if err := parsePolySwarmResponse(resp.Body(), &searchResp); err != nil {
		return nil, err
	}

	if len(searchResp.Artifacts) == 0 {
		return p.createEmptyObject("hash", hash), nil
	}

	// Get detailed analysis
	artifactID := searchResp.Artifacts[0].ID
	return p.getArtifactDetails(ctx, artifactID, hash)
}

// queryByDomain queries PolySwarm for domain intelligence
func (p *PolySwarmProvider) queryByDomain(ctx context.Context, domain string) (*schema.UniversalThreatObject, error) {
	resp, err := p.client.R().
		SetContext(ctx).
		SetQueryParam("domain", domain).
		Get("/search")

	if err != nil {
		return nil, err
	}

	var searchResp PolySwarmSearchResponse
	if err := parsePolySwarmResponse(resp.Body(), &searchResp); err != nil {
		return nil, err
	}

	return p.buildDomainSearchObject(&searchResp, domain), nil
}

// queryByIP queries PolySwarm for IP intelligence
func (p *PolySwarmProvider) queryByIP(ctx context.Context, ip string) (*schema.UniversalThreatObject, error) {
	resp, err := p.client.R().
		SetContext(ctx).
		SetQueryParam("ip_address", ip).
		Get("/search")

	if err != nil {
		return nil, err
	}

	var searchResp PolySwarmSearchResponse
	if err := parsePolySwarmResponse(resp.Body(), &searchResp); err != nil {
		return nil, err
	}

	return p.buildIPSearchObject(&searchResp, ip), nil
}

// queryByURL queries PolySwarm for URL analysis
func (p *PolySwarmProvider) queryByURL(ctx context.Context, rawURL string) (*schema.UniversalThreatObject, error) {
	encodedURL := base64.URLEncoding.EncodeToString([]byte(rawURL))

	resp, err := p.client.R().
		SetContext(ctx).
		Get(fmt.Sprintf("/search/url/%s", encodedURL))

	if err != nil {
		return nil, err
	}

	if resp.StatusCode() == http.StatusNotFound {
		return p.createEmptyObject("url", rawURL), nil
	}

	var searchResp PolySwarmSearchResponse
	if err := parsePolySwarmResponse(resp.Body(), &searchResp); err != nil {
		return nil, err
	}

	return p.buildURLSearchObject(&searchResp, rawURL), nil
}

// getArtifactDetails retrieves detailed artifact analysis
func (p *PolySwarmProvider) getArtifactDetails(ctx context.Context, artifactID, hash string) (*schema.UniversalThreatObject, error) {
	resp, err := p.client.R().
		SetContext(ctx).
		Get(fmt.Sprintf("/artifacts/%s", artifactID))

	if err != nil {
		return nil, err
	}

	var artifactResp PolySwarmArtifactResponse
	if err := parsePolySwarmResponse(resp.Body(), &artifactResp); err != nil {
		return nil, err
	}

	return p.buildArtifactObject(&artifactResp, hash), nil
}

// buildArtifactObject constructs threat object from PolySwarm artifact
func (p *PolySwarmProvider) buildArtifactObject(artifact *PolySwarmArtifactResponse, hash string) *schema.UniversalThreatObject {
	data := artifact.Data
	attrs := data.Attributes

	// Calculate verdict from assertions
	malicious := 0
	benign := 0
	total := len(attrs.Assertions)

	for _, assertion := range attrs.Assertions {
		if assertion.Verdict == "malicious" {
			malicious++
		} else if assertion.Verdict == "benign" {
			benign++
		}
	}

	verdict := "unknown"
	confidence := 0.0
	if total > 0 {
		confidence = float64(malicious) / float64(total) * 100
		if confidence >= 70 {
			verdict = "malicious"
		} else if confidence >= 30 {
			verdict = "suspicious"
		} else {
			verdict = "benign"
		}
	}

	fingerprint := &schema.IdentityFingerprint{
		MD5:     attrs.MD5,
		SHA1:    attrs.SHA1,
		SHA256:  attrs.SHA256,
		SSDeep:  attrs.SSDeep,
		Imphash: attrs.Imphash,
	}

	indicators := []schema.ThreatIndicator{
		{
			Type:            "hash",
			Value:           hash,
			ConfidenceScore: confidence,
			Labels:          attrs.Tags,
		},
	}

	telemetry := schema.TelemetrySynthesis{
		EngineName:   "PolySwarm",
		Verdict:      verdict,
		Confidence:   confidence,
		ThreatLevel:  int(confidence),
		AnalysisID:   data.ID,
		Detections:   malicious,
		TotalEngines: total,
	}

	// Extract engine names and verdicts
	signatures := make([]string, 0)
	for _, assertion := range attrs.Assertions {
		signatures = append(signatures, fmt.Sprintf("%s: %s", assertion.Engine, assertion.Verdict))
	}
	telemetry.Signatures = signatures

	return &schema.UniversalThreatObject{
		SchemaVersion:       schema.SchemaVersionCurrent,
		ObjectType:          "file",
		IdentityFingerprint: fingerprint,
		Indicators:          indicators,
		TelemetrySyntheses:  []schema.TelemetrySynthesis{telemetry},
		Attributions: []schema.SourceAttribution{
			{
				Provider:   "PolySwarm",
				SourceID:   data.ID,
				Collection: time.Now().UTC(),
				Tier:       "premium",
			},
		},
		AggregatedScore: confidence,
		Verdict:         verdict,
		GeneratedAt:     time.Now().UTC(),
		Metadata: map[string]interface{}{
			"file_size":  attrs.Size,
			"file_type":  attrs.MimeType,
			"first_seen": attrs.FirstSeen,
			"last_seen":  attrs.LastSeen,
			"assertions": total,
		},
	}
}

// buildDomainSearchObject constructs object from domain search
func (p *PolySwarmProvider) buildDomainSearchObject(searchResp *PolySwarmSearchResponse, domain string) *schema.UniversalThreatObject {
	indicators := []schema.ThreatIndicator{
		{
			Type:            "domain",
			Value:           domain,
			ConfidenceScore: 50,
		},
	}

	return &schema.UniversalThreatObject{
		SchemaVersion: schema.SchemaVersionCurrent,
		ObjectType:    "domain",
		Indicators:    indicators,
		Attributions: []schema.SourceAttribution{
			{
				Provider:   "PolySwarm",
				Collection: time.Now().UTC(),
				Tier:       "premium",
			},
		},
		GeneratedAt: time.Now().UTC(),
		Metadata: map[string]interface{}{
			"result_count": len(searchResp.Artifacts),
		},
	}
}

// buildIPSearchObject constructs object from IP search
func (p *PolySwarmProvider) buildIPSearchObject(searchResp *PolySwarmSearchResponse, ip string) *schema.UniversalThreatObject {
	indicators := []schema.ThreatIndicator{
		{
			Type:            "ipv4",
			Value:           ip,
			ConfidenceScore: 50,
		},
	}

	return &schema.UniversalThreatObject{
		SchemaVersion: schema.SchemaVersionCurrent,
		ObjectType:    "ip",
		Indicators:    indicators,
		Attributions: []schema.SourceAttribution{
			{
				Provider:   "PolySwarm",
				Collection: time.Now().UTC(),
				Tier:       "premium",
			},
		},
		GeneratedAt: time.Now().UTC(),
		Metadata: map[string]interface{}{
			"result_count": len(searchResp.Artifacts),
		},
	}
}

// buildURLSearchObject constructs object from URL search
func (p *PolySwarmProvider) buildURLSearchObject(searchResp *PolySwarmSearchResponse, rawURL string) *schema.UniversalThreatObject {
	indicators := []schema.ThreatIndicator{
		{
			Type:            "url",
			Value:           rawURL,
			ConfidenceScore: 50,
		},
	}

	return &schema.UniversalThreatObject{
		SchemaVersion: schema.SchemaVersionCurrent,
		ObjectType:    "url",
		Indicators:    indicators,
		Attributions: []schema.SourceAttribution{
			{
				Provider:   "PolySwarm",
				Collection: time.Now().UTC(),
				Tier:       "premium",
			},
		},
		GeneratedAt: time.Now().UTC(),
		Metadata: map[string]interface{}{
			"result_count": len(searchResp.Artifacts),
		},
	}
}

// createEmptyObject creates placeholder for not-found queries
func (p *PolySwarmProvider) createEmptyObject(objType, value string) *schema.UniversalThreatObject {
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
				Provider:   "PolySwarm",
				Collection: time.Now().UTC(),
				Tier:       "premium",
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
func parsePolySwarmResponse(body []byte, v interface{}) error {
	return json.Unmarshal(body, v)
}

// PolySwarm API Response Structures
type PolySwarmSearchResponse struct {
	Artifacts []PolySwarmArtifact `json:"artifacts"`
}

type PolySwarmArtifact struct {
	ID         string                      `json:"id"`
	Type       string                      `json:"type"`
	Attributes PolySwarmArtifactAttributes `json:"attributes"`
}

type PolySwarmArtifactAttributes struct {
	MD5        string               `json:"md5"`
	SHA1       string               `json:"sha1"`
	SHA256     string               `json:"sha256"`
	SSDeep     string               `json:"ssdeep"`
	Imphash    string               `json:"imphash"`
	Size       int                  `json:"size"`
	MimeType   string               `json:"mime_type"`
	Tags       []string             `json:"tags"`
	FirstSeen  string               `json:"first_seen"`
	LastSeen   string               `json:"last_seen"`
	Assertions []PolySwarmAssertion `json:"assertions"`
}

type PolySwarmAssertion struct {
	Engine     string `json:"engine"`
	Verdict    string `json:"verdict"`
	Confidence int    `json:"confidence"`
}

type PolySwarmArtifactResponse struct {
	Data PolySwarmArtifact `json:"data"`
}
