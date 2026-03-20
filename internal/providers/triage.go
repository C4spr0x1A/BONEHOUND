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

// TriageProvider implements the Triage sandbox connector
type TriageProvider struct {
	BaseProvider
	client *resty.Client
}

// TriageMetadata defines provider metadata
var TriageMetadata = ProviderMetadata{
	Name:         "triage",
	Version:      "1.0.0",
	Description:  "Triage - Automated malware analysis sandbox",
	Capabilities: CapabilityHashLookup | CapabilityFileSubmission | CapabilitySampleDownload | CapabilityBehavioralAnalysis | CapabilityURLAnalysis,
	SupportedTypes: []string{"hash", "file", "url", "sample_id"},
	RateLimitTier: "freemium",
	AuthRequired: true,
	Documentation: "https://tria.ge/docs/",
}

// Initialize sets up the Triage provider
func (p *TriageProvider) Initialize(config ProviderConfig) error {
	p.meta = TriageMetadata
	p.config = config
	p.SetStatus(StatusOperational)

	p.client = resty.New().
		SetBaseURL("https://api.tria.ge/v0").
		SetHeader("Authorization", "Bearer "+config.APIKey).
		SetHeader("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36").
		SetTimeout(config.Timeout).
		SetRetryCount(config.RetryCount)

	return nil
}

// HealthCheck verifies Triage API connectivity
func (p *TriageProvider) HealthCheck(ctx context.Context) error {
	resp, err := p.client.R().
		SetContext(ctx).
		Get("/account/profile")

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

// Query executes a Triage intelligence request
func (p *TriageProvider) Query(ctx context.Context, req *QueryRequest) (*QueryResult, error) {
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
		uto, err = p.searchByHash(ctx, req.QueryValue)
	case "url":
		uto, err = p.searchByURL(ctx, req.QueryValue)
	case "sample_id":
		uto, err = p.getSampleReport(ctx, req.QueryValue)
	case "family":
		uto, err = p.searchByFamily(ctx, req.QueryValue)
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

// searchByHash searches for samples by hash
func (p *TriageProvider) searchByHash(ctx context.Context, hash string) (*schema.UniversalThreatObject, error) {
	resp, err := p.client.R().
		SetContext(ctx).
		SetQueryParams(map[string]string{
			"kind": "file",
			"query": hash,
		}).
		Get("/search")

	if err != nil {
		return nil, err
	}

	var searchResp TriageSearchResponse
	if err := parseTriageResponse(resp.Body(), &searchResp); err != nil {
		return nil, err
	}

	if len(searchResp.Data) == 0 {
		return p.createEmptyObject("hash", hash), nil
	}

	// Get the first sample's full report
	sampleID := searchResp.Data[0].ID
	return p.getSampleReport(ctx, sampleID)
}

// searchByURL searches for URL submissions
func (p *TriageProvider) searchByURL(ctx context.Context, rawURL string) (*schema.UniversalThreatObject, error) {
	encodedURL := base64.URLEncoding.EncodeToString([]byte(rawURL))
	
	resp, err := p.client.R().
		SetContext(ctx).
		SetQueryParams(map[string]string{
			"kind": "url",
			"query": encodedURL,
		}).
		Get("/search")

	if err != nil {
		return nil, err
	}

	var searchResp TriageSearchResponse
	if err := parseTriageResponse(resp.Body(), &searchResp); err != nil {
		return nil, err
	}

	if len(searchResp.Data) == 0 {
		return p.createEmptyObject("url", rawURL), nil
	}

	sampleID := searchResp.Data[0].ID
	return p.getSampleReport(ctx, sampleID)
}

// getSampleReport retrieves full sample report
func (p *TriageProvider) getSampleReport(ctx context.Context, sampleID string) (*schema.UniversalThreatObject, error) {
	// Get sample overview
	resp, err := p.client.R().
		SetContext(ctx).
		Get(fmt.Sprintf("/samples/%s", sampleID))

	if err != nil {
		return nil, err
	}

	var overviewResp TriageOverviewResponse
	if err := parseTriageResponse(resp.Body(), &overviewResp); err != nil {
		return nil, err
	}

	return p.buildSampleObject(&overviewResp), nil
}

// searchByFamily searches for malware family samples
func (p *TriageProvider) searchByFamily(ctx context.Context, family string) (*schema.UniversalThreatObject, error) {
	resp, err := p.client.R().
		SetContext(ctx).
		SetQueryParams(map[string]string{
			"kind": "file",
			"query": "family:" + family,
		}).
		Get("/search")

	if err != nil {
		return nil, err
	}

	var searchResp TriageSearchResponse
	if err := parseTriageResponse(resp.Body(), &searchResp); err != nil {
		return nil, err
	}

	return p.buildFamilySearchObject(&searchResp, family), nil
}

// buildSampleObject constructs threat object from Triage sample data
func (p *TriageProvider) buildSampleObject(overview *TriageOverviewResponse) *schema.UniversalThreatObject {
	data := overview.Data
	attrs := data.Attributes

	// Calculate threat score
	threatScore := 0
	if attrs.Score > 0 {
		threatScore = attrs.Score * 10
	}

	verdict := "unknown"
	if attrs.Score >= 8 {
		verdict = "malicious"
	} else if attrs.Score >= 5 {
		verdict = "suspicious"
	} else if attrs.Score > 0 {
		verdict = "benign"
	}

	fingerprint := &schema.IdentityFingerprint{
		MD5:    attrs.MD5,
		SHA1:   attrs.SHA1,
		SHA256: attrs.SHA256,
	}

	indicators := []schema.ThreatIndicator{
		{
			Type:      "hash",
			Value:     attrs.SHA256,
			ConfidenceScore: float64(attrs.Score) * 10,
			Labels:    attrs.Tags,
		},
	}

	// Extract malware families
	families := make([]string, 0)
	for _, f := range attrs.MalwareClassification {
		families = append(families, f.Family)
	}

	telemetry := schema.TelemetrySynthesis{
		EngineName:   "Triage",
		Verdict:      verdict,
		Confidence:   float64(attrs.Score) * 10,
		ThreatLevel:  threatScore,
		AnalysisID:   data.ID,
		AnalysisURL:  attrs.URL,
		SubmittedAt:  parseTime(attrs.Submitted),
		CompletedAt:  parseTime(attrs.Completed),
		Detections:   len(attrs.Signatures),
		TotalEngines: 1,
	}

	// Extract signatures
	signatures := make([]string, 0)
	for _, sig := range attrs.Signatures {
		signatures = append(signatures, fmt.Sprintf("%s: %s", sig.Name, sig.Description))
	}
	telemetry.Signatures = signatures

	acquisition := &schema.ObjectAcquisition{
		Available:       true,
		PasswordProtected: true,
		ArchivePassword: "infected",
	}

	return &schema.UniversalThreatObject{
		SchemaVersion:     schema.SchemaVersionCurrent,
		ObjectType:        "file",
		IdentityFingerprint: fingerprint,
		Indicators:        indicators,
		TelemetrySyntheses: []schema.TelemetrySynthesis{telemetry},
		ObjectAcquisition: acquisition,
		Attributions: []schema.SourceAttribution{
			{
				Provider:   "Triage",
				SourceID:   data.ID,
				Collection: time.Now().UTC(),
				Tier:       "freemium",
			},
		},
		AggregatedScore: float64(attrs.Score) * 10,
		Verdict:         verdict,
		GeneratedAt:     time.Now().UTC(),
		Metadata: map[string]interface{}{
			"filename":           attrs.Filename,
			"filesize":           attrs.Size,
			"filetype":           attrs.Filetype,
			"malware_families":   families,
			"targets":            attrs.Targets,
			"signatures_count":   len(attrs.Signatures),
		},
	}
}

// buildFamilySearchObject constructs object from family search
func (p *TriageProvider) buildFamilySearchObject(searchResp *TriageSearchResponse, family string) *schema.UniversalThreatObject {
	indicators := make([]schema.ThreatIndicator, 0)

	for _, item := range searchResp.Data {
		indicators = append(indicators, schema.ThreatIndicator{
			Type:      "hash",
			Value:     item.Attributes.SHA256,
			ConfidenceScore: float64(item.Attributes.Score) * 10,
			Labels:    item.Attributes.Tags,
		})
	}

	return &schema.UniversalThreatObject{
		SchemaVersion: schema.SchemaVersionCurrent,
		ObjectType:    "family_search",
		Indicators:    indicators,
		Attributions: []schema.SourceAttribution{
			{
				Provider:   "Triage",
				Collection: time.Now().UTC(),
				Tier:       "freemium",
			},
		},
		GeneratedAt: time.Now().UTC(),
		Metadata: map[string]interface{}{
			"family":        family,
			"sample_count":  len(searchResp.Data),
		},
	}
}

// createEmptyObject creates placeholder for not-found queries
func (p *TriageProvider) createEmptyObject(objType, value string) *schema.UniversalThreatObject {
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
				Provider:   "Triage",
				Collection: time.Now().UTC(),
				Tier:       "freemium",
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
func parseTriageResponse(body []byte, v interface{}) error {
	return json.Unmarshal(body, v)
}

func parseTime(s string) time.Time {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t
	}
	return time.Time{}
}

// Triage API Response Structures
type TriageSearchResponse struct {
	Data []TriageSearchItem `json:"data"`
}

type TriageSearchItem struct {
	ID         string              `json:"id"`
	Type       string              `json:"type"`
	Attributes TriageSearchAttributes `json:"attributes"`
}

type TriageSearchAttributes struct {
	SHA256     string   `json:"sha256"`
	Score      int      `json:"score"`
	Tags       []string `json:"tags"`
	Filename   string   `json:"filename"`
	Submitted  string   `json:"submitted"`
}

type TriageOverviewResponse struct {
	Data TriageSampleData `json:"data"`
}

type TriageSampleData struct {
	ID         string              `json:"id"`
	Type       string              `json:"type"`
	Attributes TriageAttributes    `json:"attributes"`
}

type TriageAttributes struct {
	SHA256               string                    `json:"sha256"`
	SHA1                 string                    `json:"sha1"`
	MD5                  string                    `json:"md5"`
	Score                int                       `json:"score"`
	Filename             string                    `json:"filename"`
	Size                 int                       `json:"size"`
	Filetype             string                    `json:"filetype"`
	Tags                 []string                  `json:"tags"`
	URL                  string                    `json:"url"`
	Submitted            string                    `json:"submitted"`
	Completed            string                    `json:"completed"`
	Targets              []string                  `json:"targets"`
	Signatures           []TriageSignature         `json:"signatures"`
	MalwareClassification []TriageMalwareFamily    `json:"malware_classification"`
}

type TriageSignature struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Severity    int    `json:"severity"`
}

type TriageMalwareFamily struct {
	Family    string  `json:"family"`
	Confidence float64 `json:"confidence"`
}
