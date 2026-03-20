// Package providers implements intelligence source connectors
package providers

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/c4spr0x1a/bonehound/internal/schema"
	"github.com/go-resty/resty/v2"
)

// VirusTotalProvider implements the VirusTotal intelligence connector
type VirusTotalProvider struct {
	BaseProvider
	client *resty.Client
}

// VTMetadata defines provider metadata
var VTMetadata = ProviderMetadata{
	Name:           "virustotal",
	Version:        "1.0.0",
	Description:    "VirusTotal Intelligence - Malware analysis and threat correlation",
	Capabilities:   CapabilityHashLookup | CapabilityDomainLookup | CapabilityIPLookup | CapabilityURLAnalysis | CapabilityFileSubmission,
	SupportedTypes: []string{"hash", "domain", "ip", "url", "file"},
	RateLimitTier:  "premium",
	AuthRequired:   true,
	Documentation:  "https://docs.virustotal.com/reference/api-v3",
}

// VTConfig holds VirusTotal-specific configuration
type VTConfig struct {
	APIKey      string
	BaseURL     string
	UploadURL   string
	PremiumTier bool
	Timeout     time.Duration
}

// Initialize sets up the VirusTotal provider
func (p *VirusTotalProvider) Initialize(config ProviderConfig) error {
	p.meta = VTMetadata
	p.config = config
	p.SetStatus(StatusOperational)

	p.client = resty.New().
		SetBaseURL("https://www.virustotal.com/api/v3").
		SetHeader("x-apikey", config.APIKey).
		SetHeader("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36").
		SetTimeout(config.Timeout).
		SetRetryCount(config.RetryCount)

	return nil
}

// HealthCheck verifies VirusTotal API connectivity and quota
func (p *VirusTotalProvider) HealthCheck(ctx context.Context) error {
	resp, err := p.client.R().
		SetContext(ctx).
		Get("/quota")

	if err != nil {
		p.SetStatus(StatusUnavailable)
		return fmt.Errorf("API connection failed: %w", err)
	}

	switch resp.StatusCode() {
	case http.StatusOK:
		p.SetStatus(StatusOperational)
		return nil
	case http.StatusUnauthorized:
		p.SetStatus(StatusUnavailable)
		return fmt.Errorf("invalid API key")
	case http.StatusForbidden:
		p.SetStatus(StatusUnavailable)
		return fmt.Errorf("API key access denied")
	default:
		p.SetStatus(StatusDegraded)
		return fmt.Errorf("unexpected status: %d", resp.StatusCode())
	}
}

// Query executes a VirusTotal intelligence request
func (p *VirusTotalProvider) Query(ctx context.Context, req *QueryRequest) (*QueryResult, error) {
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
		if err.Error() == "rate limit exceeded" {
			p.SetStatus(StatusRateLimited)
		}
		return result, err
	}

	result.Object = uto
	return result, nil
}

// queryByHash retrieves file report by hash
func (p *VirusTotalProvider) queryByHash(ctx context.Context, hash string) (*schema.UniversalThreatObject, error) {
	endpoint := fmt.Sprintf("/files/%s", hash)

	resp, err := p.client.R().
		SetContext(ctx).
		SetResult(&VTFileResponse{}).
		Get(endpoint)

	if err != nil {
		return nil, err
	}

	if resp.StatusCode() == http.StatusNotFound {
		return p.createEmptyObject("hash", hash), nil
	}

	if resp.StatusCode() == http.StatusTooManyRequests {
		return nil, fmt.Errorf("rate limit exceeded")
	}

	vtResp := resp.Result().(*VTFileResponse)
	return p.buildFileObject(vtResp, hash), nil
}

// queryByDomain retrieves domain intelligence
func (p *VirusTotalProvider) queryByDomain(ctx context.Context, domain string) (*schema.UniversalThreatObject, error) {
	endpoint := fmt.Sprintf("/domains/%s", domain)

	resp, err := p.client.R().
		SetContext(ctx).
		SetResult(&VTDomainResponse{}).
		Get(endpoint)

	if err != nil {
		return nil, err
	}

	if resp.StatusCode() == http.StatusNotFound {
		return p.createEmptyObject("domain", domain), nil
	}

	vtResp := resp.Result().(*VTDomainResponse)
	return p.buildDomainObject(vtResp, domain), nil
}

// queryByIP retrieves IP address intelligence
func (p *VirusTotalProvider) queryByIP(ctx context.Context, ip string) (*schema.UniversalThreatObject, error) {
	endpoint := fmt.Sprintf("/ip_addresses/%s", ip)

	resp, err := p.client.R().
		SetContext(ctx).
		SetResult(&VTIPResponse{}).
		Get(endpoint)

	if err != nil {
		return nil, err
	}

	if resp.StatusCode() == http.StatusNotFound {
		return p.createEmptyObject("ip", ip), nil
	}

	vtResp := resp.Result().(*VTIPResponse)
	return p.buildIPObject(vtResp, ip), nil
}

// queryByURL retrieves URL analysis
func (p *VirusTotalProvider) queryByURL(ctx context.Context, rawURL string) (*schema.UniversalThreatObject, error) {
	// URL must be base64 encoded for VT API
	encoded := base64Encode(rawURL)
	endpoint := fmt.Sprintf("/urls/%s", encoded)

	resp, err := p.client.R().
		SetContext(ctx).
		SetResult(&VTURLResponse{}).
		Get(endpoint)

	if err != nil {
		return nil, err
	}

	if resp.StatusCode() == http.StatusNotFound {
		return p.createEmptyObject("url", rawURL), nil
	}

	vtResp := resp.Result().(*VTURLResponse)
	return p.buildURLObject(vtResp, rawURL), nil
}

// buildFileObject constructs normalized threat object from VT file response
func (p *VirusTotalProvider) buildFileObject(vtResp *VTFileResponse, hash string) *schema.UniversalThreatObject {
	data := vtResp.Data
	attrs := data.Attributes

	telemetry := schema.TelemetrySynthesis{
		EngineName:   "VirusTotal",
		Verdict:      determineVerdict(attrs.LastAnalysisStats),
		Confidence:   calculateConfidence(attrs.LastAnalysisStats),
		ThreatLevel:  calculateThreatLevel(attrs.LastAnalysisStats),
		AnalysisID:   data.ID,
		Detections:   attrs.LastAnalysisStats.Malicious,
		TotalEngines: attrs.LastAnalysisStats.Total,
	}

	telemetry.Signatures = make([]string, 0)
	for engine, result := range attrs.LastAnalysisResults {
		if result.Category == "malicious" || result.Category == "suspicious" {
			telemetry.Signatures = append(telemetry.Signatures, fmt.Sprintf("%s: %s", engine, result.Result))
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
			ConfidenceScore: calculateConfidence(attrs.LastAnalysisStats),
			Labels:          attrs.Tags,
		},
	}

	attributions := []schema.SourceAttribution{
		{
			Provider:   "VirusTotal",
			SourceID:   data.ID,
			Collection: time.Unix(int64(attrs.FirstSubmissionDate), 0).UTC(),
			Tier:       "premium",
		},
	}

	return &schema.UniversalThreatObject{
		SchemaVersion:       schema.SchemaVersionCurrent,
		ObjectType:          "file",
		IdentityFingerprint: fingerprint,
		Indicators:          indicators,
		TelemetrySyntheses:  []schema.TelemetrySynthesis{telemetry},
		Attributions:        attributions,
		AggregatedScore:     calculateConfidence(attrs.LastAnalysisStats),
		Verdict:             determineVerdict(attrs.LastAnalysisStats),
		GeneratedAt:         time.Now().UTC(),
		Metadata: map[string]interface{}{
			"file_type":       attrs.TypeDescription,
			"file_size":       attrs.Size,
			"first_seen":      attrs.FirstSubmissionDate,
			"last_seen":       attrs.LastSubmissionDate,
			"times_submitted": attrs.TimesSubmitted,
		},
	}
}

// buildDomainObject constructs normalized threat object from VT domain response
func (p *VirusTotalProvider) buildDomainObject(vtResp *VTDomainResponse, domain string) *schema.UniversalThreatObject {
	data := vtResp.Data
	attrs := data.Attributes

	telemetry := schema.TelemetrySynthesis{
		EngineName:   "VirusTotal",
		Verdict:      determineVerdict(attrs.LastAnalysisStats),
		Confidence:   calculateConfidence(attrs.LastAnalysisStats),
		ThreatLevel:  calculateThreatLevel(attrs.LastAnalysisStats),
		Detections:   attrs.LastAnalysisStats.Malicious,
		TotalEngines: attrs.LastAnalysisStats.Total,
	}

	indicators := []schema.ThreatIndicator{
		{
			Type:            "domain",
			Value:           domain,
			ConfidenceScore: calculateConfidence(attrs.LastAnalysisStats),
			Labels:          attrs.Tags,
			LastSeen:        time.Unix(int64(attrs.LastAnalysisDate), 0).UTC(),
		},
	}

	return &schema.UniversalThreatObject{
		SchemaVersion:      schema.SchemaVersionCurrent,
		ObjectType:         "domain",
		Indicators:         indicators,
		TelemetrySyntheses: []schema.TelemetrySynthesis{telemetry},
		Attributions: []schema.SourceAttribution{
			{
				Provider:   "VirusTotal",
				Collection: time.Now().UTC(),
				Tier:       "premium",
			},
		},
		AggregatedScore: calculateConfidence(attrs.LastAnalysisStats),
		Verdict:         determineVerdict(attrs.LastAnalysisStats),
		GeneratedAt:     time.Now().UTC(),
		Metadata: map[string]interface{}{
			"registrar":     attrs.Registrar,
			"creation_date": attrs.CreationDate,
			"last_update":   attrs.LastUpdateDate,
		},
	}
}

// buildIPObject constructs normalized threat object from VT IP response
func (p *VirusTotalProvider) buildIPObject(vtResp *VTIPResponse, ip string) *schema.UniversalThreatObject {
	data := vtResp.Data
	attrs := data.Attributes

	telemetry := schema.TelemetrySynthesis{
		EngineName:   "VirusTotal",
		Verdict:      determineVerdict(attrs.LastAnalysisStats),
		Confidence:   calculateConfidence(attrs.LastAnalysisStats),
		ThreatLevel:  calculateThreatLevel(attrs.LastAnalysisStats),
		Detections:   attrs.LastAnalysisStats.Malicious,
		TotalEngines: attrs.LastAnalysisStats.Total,
	}

	indicators := []schema.ThreatIndicator{
		{
			Type:            "ipv4",
			Value:           ip,
			ConfidenceScore: calculateConfidence(attrs.LastAnalysisStats),
			Labels:          attrs.Tags,
		},
	}

	return &schema.UniversalThreatObject{
		SchemaVersion:      schema.SchemaVersionCurrent,
		ObjectType:         "ip",
		Indicators:         indicators,
		TelemetrySyntheses: []schema.TelemetrySynthesis{telemetry},
		Attributions: []schema.SourceAttribution{
			{
				Provider:   "VirusTotal",
				Collection: time.Now().UTC(),
				Tier:       "premium",
			},
		},
		AggregatedScore: calculateConfidence(attrs.LastAnalysisStats),
		Verdict:         determineVerdict(attrs.LastAnalysisStats),
		GeneratedAt:     time.Now().UTC(),
	}
}

// buildURLObject constructs normalized threat object from VT URL response
func (p *VirusTotalProvider) buildURLObject(vtResp *VTURLResponse, rawURL string) *schema.UniversalThreatObject {
	data := vtResp.Data
	attrs := data.Attributes

	telemetry := schema.TelemetrySynthesis{
		EngineName:   "VirusTotal",
		Verdict:      determineVerdict(attrs.LastAnalysisStats),
		Confidence:   calculateConfidence(attrs.LastAnalysisStats),
		ThreatLevel:  calculateThreatLevel(attrs.LastAnalysisStats),
		Detections:   attrs.LastAnalysisStats.Malicious,
		TotalEngines: attrs.LastAnalysisStats.Total,
	}

	indicators := []schema.ThreatIndicator{
		{
			Type:            "url",
			Value:           rawURL,
			ConfidenceScore: calculateConfidence(attrs.LastAnalysisStats),
			Labels:          attrs.Tags,
		},
	}

	return &schema.UniversalThreatObject{
		SchemaVersion:      schema.SchemaVersionCurrent,
		ObjectType:         "url",
		Indicators:         indicators,
		TelemetrySyntheses: []schema.TelemetrySynthesis{telemetry},
		Attributions: []schema.SourceAttribution{
			{
				Provider:   "VirusTotal",
				Collection: time.Now().UTC(),
				Tier:       "premium",
			},
		},
		AggregatedScore: calculateConfidence(attrs.LastAnalysisStats),
		Verdict:         determineVerdict(attrs.LastAnalysisStats),
		GeneratedAt:     time.Now().UTC(),
	}
}

// createEmptyObject creates a placeholder for not-found queries
func (p *VirusTotalProvider) createEmptyObject(objType, value string) *schema.UniversalThreatObject {
	return &schema.UniversalThreatObject{
		SchemaVersion: schema.SchemaVersionCurrent,
		ObjectType:    objType,
		Indicators: []schema.ThreatIndicator{
			{
				Type:            getIndicatorType(objType),
				Value:           value,
				ConfidenceScore: 0,
			},
		},
		Attributions: []schema.SourceAttribution{
			{
				Provider:   "VirusTotal",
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
func determineVerdict(stats VTAnalysisStats) string {
	if stats.Malicious >= 5 {
		return "malicious"
	}
	if stats.Suspicious >= 1 {
		return "suspicious"
	}
	if stats.Total > 0 && stats.Malicious == 0 {
		return "benign"
	}
	return "unknown"
}

func calculateConfidence(stats VTAnalysisStats) float64 {
	if stats.Total == 0 {
		return 0
	}
	ratio := float64(stats.Malicious+stats.Suspicious) / float64(stats.Total)
	return min(100, ratio*100)
}

func calculateThreatLevel(stats VTAnalysisStats) int {
	if stats.Total == 0 {
		return 0
	}
	return int(min(100, float64(stats.Malicious)*100/float64(stats.Total)))
}

func getIndicatorType(objType string) string {
	switch objType {
	case "hash":
		return "hash"
	case "domain":
		return "domain"
	case "ip":
		return "ipv4"
	case "url":
		return "url"
	default:
		return "unknown"
	}
}

func min(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}

// VT API Response Structures
type VTFileResponse struct {
	Data VTFileData `json:"data"`
}

type VTFileData struct {
	ID         string           `json:"id"`
	Type       string           `json:"type"`
	Attributes VTFileAttributes `json:"attributes"`
}

type VTFileAttributes struct {
	MD5                 string                      `json:"md5"`
	SHA1                string                      `json:"sha1"`
	SHA256              string                      `json:"sha256"`
	SSDeep              string                      `json:"ssdeep"`
	Imphash             string                      `json:"imphash"`
	TypeDescription     string                      `json:"type_description"`
	Size                int64                       `json:"size"`
	Tags                []string                    `json:"tags"`
	TimesSubmitted      int                         `json:"times_submitted"`
	FirstSubmissionDate int64                       `json:"first_submission_date"`
	LastSubmissionDate  int64                       `json:"last_submission_date"`
	LastAnalysisStats   VTAnalysisStats             `json:"last_analysis_stats"`
	LastAnalysisResults map[string]VTAnalysisResult `json:"last_analysis_results"`
}

type VTAnalysisStats struct {
	Harmless        int `json:"harmless"`
	Malicious       int `json:"malicious"`
	Suspicious      int `json:"suspicious"`
	Timeout         int `json:"timeout"`
	TypeUnsupported int `json:"type-unsupported"`
	Total           int `json:"total"`
}

type VTAnalysisResult struct {
	Category   string `json:"category"`
	Result     string `json:"result"`
	Method     string `json:"method"`
	EngineName string `json:"engine_name"`
}

type VTDomainResponse struct {
	Data VTDomainData `json:"data"`
}

type VTDomainData struct {
	ID         string             `json:"id"`
	Type       string             `json:"type"`
	Attributes VTDomainAttributes `json:"attributes"`
}

type VTDomainAttributes struct {
	LastAnalysisStats VTAnalysisStats `json:"last_analysis_stats"`
	LastAnalysisDate  int64           `json:"last_analysis_date"`
	Tags              []string        `json:"tags"`
	Registrar         string          `json:"registrar"`
	CreationDate      int64           `json:"creation_date"`
	LastUpdateDate    int64           `json:"last_update_date"`
}

type VTIPResponse struct {
	Data VTIPData `json:"data"`
}

type VTIPData struct {
	ID         string         `json:"id"`
	Type       string         `json:"type"`
	Attributes VTIPAttributes `json:"attributes"`
}

type VTIPAttributes struct {
	LastAnalysisStats VTAnalysisStats `json:"last_analysis_stats"`
	Tags              []string        `json:"tags"`
}

type VTURLResponse struct {
	Data VTURLData `json:"data"`
}

type VTURLData struct {
	ID         string          `json:"id"`
	Type       string          `json:"type"`
	Attributes VTURLAttributes `json:"attributes"`
}

type VTURLAttributes struct {
	LastAnalysisStats VTAnalysisStats `json:"last_analysis_stats"`
	Tags              []string        `json:"tags"`
}

// base64Encode encodes a URL for VT API (base64url without padding)
func base64Encode(s string) string {
	encoded := base64.URLEncoding.EncodeToString([]byte(s))
	return strings.TrimRight(encoded, "=")
}
