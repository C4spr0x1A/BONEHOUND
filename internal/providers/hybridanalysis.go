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

// HybridAnalysisProvider implements the Hybrid Analysis sandbox connector
type HybridAnalysisProvider struct {
	BaseProvider
	client *resty.Client
}

// HAMetadata defines provider metadata
var HAMetadata = ProviderMetadata{
	Name:           "hybrid-analysis",
	Version:        "1.0.0",
	Description:    "Hybrid Analysis Sandbox - Dynamic malware behavior telemetry",
	Capabilities:   CapabilityHashLookup | CapabilityFileSubmission | CapabilitySampleDownload | CapabilityBehavioralAnalysis,
	SupportedTypes: []string{"hash", "file"},
	RateLimitTier:  "premium",
	AuthRequired:   true,
	Documentation:  "https://github.com/hybrid-analysis/api",
}

// Initialize sets up the Hybrid Analysis provider
func (p *HybridAnalysisProvider) Initialize(config ProviderConfig) error {
	p.meta = HAMetadata
	p.config = config
	p.SetStatus(StatusOperational)

	p.client = resty.New().
		SetBaseURL("https://www.hybrid-analysis.com/api/v2").
		SetHeader("api-key", config.APIKey).
		SetHeader("User-Agent", "Falcon Sandbox").
		SetHeader("accept", "application/json").
		SetTimeout(config.Timeout).
		SetRetryCount(config.RetryCount)

	return nil
}

// HealthCheck verifies Hybrid Analysis API connectivity and API key permissions
func (p *HybridAnalysisProvider) HealthCheck(ctx context.Context) error {
	// Verify API key by checking current key info
	// This endpoint requires valid API key with proper permissions
	resp, err := p.client.R().
		SetContext(ctx).
		Get("/key/current")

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
		return fmt.Errorf("invalid API key format")
	case http.StatusForbidden:
		p.SetStatus(StatusUnavailable)
		return fmt.Errorf("API key lacks required permissions (need 'restricted' level or higher). Visit https://www.hybrid-analysis.com to upgrade")
	case http.StatusTooManyRequests:
		p.SetStatus(StatusDegraded)
		return fmt.Errorf("rate limit exceeded")
	default:
		p.SetStatus(StatusDegraded)
		return fmt.Errorf("unexpected status: %d", resp.StatusCode())
	}
}

// Query executes a Hybrid Analysis intelligence request
func (p *HybridAnalysisProvider) Query(ctx context.Context, req *QueryRequest) (*QueryResult, error) {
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
	case "submission":
		uto, err = p.queryBySubmissionID(ctx, req.QueryValue)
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

// queryByHash retrieves sandbox reports by hash
func (p *HybridAnalysisProvider) queryByHash(ctx context.Context, hash string) (*schema.UniversalThreatObject, error) {
	// Use the search/hash endpoint with query parameter
	// Documentation: https://www.hybrid-analysis.com/docs/api/v2#/Search/get_search_hash
	resp, err := p.client.R().
		SetContext(ctx).
		SetQueryParams(map[string]string{
			"hash": hash,
		}).
		SetResult(&HAOverviewResponse{}).
		Get("/search/hash")

	if err != nil {
		return nil, fmt.Errorf("API request failed: %w", err)
	}

	// Check for specific HTTP status codes
	switch resp.StatusCode() {
	case http.StatusOK:
		// Continue processing
	case http.StatusNotFound:
		return p.createEmptyObject("hash", hash), nil
	case http.StatusUnauthorized:
		return nil, fmt.Errorf("authentication failed: invalid API key format")
	case http.StatusForbidden:
		return nil, fmt.Errorf("access denied: API key does not have 'restricted' level access or higher. Visit https://www.hybrid-analysis.com to upgrade your API key")
	case http.StatusTooManyRequests:
		return nil, fmt.Errorf("rate limit exceeded. Hybrid Analysis limits: check your quota at https://www.hybrid-analysis.com")
	default:
		return nil, fmt.Errorf("unexpected status code: %d. Response: %s", resp.StatusCode(), string(resp.Body()))
	}

	haResp := resp.Result().(*HAOverviewResponse)

	// Check if we got valid data - HA returns reports array
	if haResp.SHA256 == "" && len(haResp.Reports) == 0 {
		return p.createEmptyObject("hash", hash), nil
	}

	return p.buildOverviewObject(haResp, hash), nil
}

// queryBySubmissionID retrieves detailed report by submission ID
func (p *HybridAnalysisProvider) queryBySubmissionID(ctx context.Context, submissionID string) (*schema.UniversalThreatObject, error) {
	endpoint := fmt.Sprintf("/report/%s/summary", submissionID)

	resp, err := p.client.R().
		SetContext(ctx).
		SetResult(&HASummaryResponse{}).
		Get(endpoint)

	if err != nil {
		return nil, err
	}

	if resp.StatusCode() == http.StatusNotFound {
		return p.createEmptyObject("submission", submissionID), nil
	}

	haResp := resp.Result().(*HASummaryResponse)
	return p.buildDetailedReportObject(haResp, submissionID), nil
}

// buildOverviewObject constructs normalized threat object from HA overview response
func (p *HybridAnalysisProvider) buildOverviewObject(overview *HAOverviewResponse, queryHash string) *schema.UniversalThreatObject {
	// Use the first report if available
	if len(overview.Reports) == 0 {
		return p.createEmptyObject("hash", queryHash)
	}

	report := overview.Reports[0]

	// Determine verdict from threat score
	verdict := "unknown"
	if report.ThreatScore >= 80 {
		verdict = "malicious"
	} else if report.ThreatScore >= 50 {
		verdict = "suspicious"
	} else if report.ThreatScore > 0 {
		verdict = "benign"
	}

	telemetry := schema.TelemetrySynthesis{
		EngineName:  "Hybrid Analysis",
		Verdict:     verdict,
		Confidence:  float64(report.ThreatScore),
		ThreatLevel: report.ThreatScore,
		AnalysisID:  report.JobID,
		AnalysisURL: fmt.Sprintf("https://www.hybrid-analysis.com/sample/%s", report.SHA256),
	}

	fingerprint := &schema.IdentityFingerprint{
		MD5:     report.MD5,
		SHA1:    report.SHA1,
		SHA256:  report.SHA256,
		Imphash: report.Imphash,
	}

	indicators := []schema.ThreatIndicator{
		{
			Type:            "hash",
			Value:           queryHash,
			ConfidenceScore: float64(report.ThreatScore),
			Labels:          []string{},
		},
	}

	attributions := []schema.SourceAttribution{
		{
			Provider:   "Hybrid Analysis",
			SourceID:   report.JobID,
			Collection: time.Now().UTC(),
			Tier:       "premium",
		},
	}

	acquisition := &schema.ObjectAcquisition{
		Available:         report.AvailableForDownload,
		FileSize:          int64(report.FileSize),
		FileType:          report.FileType,
		PasswordProtected: true,
		ArchivePassword:   "infected",
	}

	return &schema.UniversalThreatObject{
		SchemaVersion:       schema.SchemaVersionCurrent,
		ObjectType:          "file",
		IdentityFingerprint: fingerprint,
		Indicators:          indicators,
		TelemetrySyntheses:  []schema.TelemetrySynthesis{telemetry},
		ObjectAcquisition:   acquisition,
		Attributions:        attributions,
		AggregatedScore:     float64(report.ThreatScore),
		Verdict:             verdict,
		GeneratedAt:         time.Now().UTC(),
		Metadata: map[string]interface{}{
			"environment": report.EnvironmentDescription,
			"file_type":   report.FileType,
			"file_size":   report.FileSize,
			"submit_name": report.SubmitName,
			"verdict":     report.Verdict,
		},
	}
}

// buildReportObject constructs normalized threat object from HA report summary
func (p *HybridAnalysisProvider) buildReportObject(report *HAReportSummary, queryHash string) *schema.UniversalThreatObject {
	verdict := "unknown"
	if report.Verdict == "malicious" {
		verdict = "malicious"
	} else if report.Verdict == "no threat found" {
		verdict = "benign"
	} else if report.Verdict == "suspicious" {
		verdict = "suspicious"
	}

	telemetry := schema.TelemetrySynthesis{
		EngineName:  "Hybrid Analysis",
		Verdict:     verdict,
		Confidence:  float64(report.ThreatScore) / 10.0 * 100,
		ThreatLevel: report.ThreatScore * 10,
		AnalysisID:  report.JobID,
		AnalysisURL: fmt.Sprintf("https://www.hybrid-analysis.com/sample/%s", report.JobID),
		SubmittedAt: time.Unix(int64(report.SubmitTime), 0).UTC(),
		CompletedAt: time.Unix(int64(report.AnalysisStartTime), 0).UTC(),
	}

	fingerprint := &schema.IdentityFingerprint{
		MD5:     report.MD5,
		SHA1:    report.SHA1,
		SHA256:  report.SHA256,
		Imphash: report.Imphash,
	}

	indicators := []schema.ThreatIndicator{
		{
			Type:            "hash",
			Value:           queryHash,
			ConfidenceScore: float64(report.ThreatScore) / 10.0 * 100,
			LastSeen:        time.Unix(int64(report.SubmitTime), 0).UTC(),
		},
	}

	attributions := []schema.SourceAttribution{
		{
			Provider:   "Hybrid Analysis",
			SourceID:   report.JobID,
			Collection: time.Unix(int64(report.SubmitTime), 0).UTC(),
			Tier:       "premium",
		},
	}

	acquisition := &schema.ObjectAcquisition{
		Available:         report.AvailableForDownload,
		FileSize:          int64(report.FileSize),
		FileType:          report.FileType,
		PasswordProtected: true,
		ArchivePassword:   "infected",
	}

	return &schema.UniversalThreatObject{
		SchemaVersion:       schema.SchemaVersionCurrent,
		ObjectType:          "file",
		IdentityFingerprint: fingerprint,
		Indicators:          indicators,
		TelemetrySyntheses:  []schema.TelemetrySynthesis{telemetry},
		ObjectAcquisition:   acquisition,
		Attributions:        attributions,
		AggregatedScore:     float64(report.ThreatScore) / 10.0 * 100,
		Verdict:             verdict,
		GeneratedAt:         time.Now().UTC(),
		Metadata: map[string]interface{}{
			"environment":      report.EnvironmentDescription,
			"file_type":        report.FileType,
			"file_size":        report.FileSize,
			"submit_name":      report.SubmitName,
			"total_signatures": len(report.Signatures),
			"total_iocs":       len(report.Iocs),
		},
	}
}

// buildDetailedReportObject constructs threat object from detailed report
func (p *HybridAnalysisProvider) buildDetailedReportObject(summary *HASummaryResponse, submissionID string) *schema.UniversalThreatObject {
	telemetry := schema.TelemetrySynthesis{
		EngineName:  "Hybrid Analysis",
		Verdict:     summary.Verdict,
		Confidence:  float64(summary.ThreatScore) / 10.0 * 100,
		ThreatLevel: summary.ThreatScore * 10,
		AnalysisID:  submissionID,
	}

	// Extract signatures
	signatures := make([]string, 0)
	for _, sig := range summary.Signatures {
		signatures = append(signatures, fmt.Sprintf("%s: %s", sig.Name, sig.Description))
	}
	telemetry.Signatures = signatures

	// Extract dynamic analysis highlights
	dynamicAnalysis := map[string]interface{}{
		"drops":         summary.Drops,
		"contacts":      summary.Contacts,
		"dns_lookups":   summary.DnsLookups,
		"http_requests": summary.HttpRequests,
		"registry_keys": summary.RegistryKeys,
		"mutexes":       summary.Mutexes,
	}

	return &schema.UniversalThreatObject{
		SchemaVersion:      schema.SchemaVersionCurrent,
		ObjectType:         "file",
		TelemetrySyntheses: []schema.TelemetrySynthesis{telemetry},
		Attributions: []schema.SourceAttribution{
			{
				Provider:   "Hybrid Analysis",
				SourceID:   submissionID,
				Collection: time.Now().UTC(),
				Tier:       "premium",
			},
		},
		AggregatedScore: float64(summary.ThreatScore) / 10.0 * 100,
		Verdict:         summary.Verdict,
		GeneratedAt:     time.Now().UTC(),
		Metadata: map[string]interface{}{
			"dynamic_analysis": dynamicAnalysis,
			"environment":      summary.EnvironmentDescription,
		},
	}
}

// createEmptyObject creates placeholder for not-found queries
func (p *HybridAnalysisProvider) createEmptyObject(objType, value string) *schema.UniversalThreatObject {
	return &schema.UniversalThreatObject{
		SchemaVersion: schema.SchemaVersionCurrent,
		ObjectType:    objType,
		Indicators: []schema.ThreatIndicator{
			{
				Type:            "hash",
				Value:           value,
				ConfidenceScore: 0,
			},
		},
		Attributions: []schema.SourceAttribution{
			{
				Provider:   "Hybrid Analysis",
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

// HA API Response Structures
// HAOverviewResponse represents the search/hash endpoint response
type HAOverviewResponse struct {
	SHA256  string            `json:"sha256"`
	Reports []HAReportSummary `json:"reports"`
}

// HAReportSummary represents a single report in search results
type HAReportSummary struct {
	JobID                  string        `json:"jobid"`
	SubmitName             string        `json:"submit_name"`
	MD5                    string        `json:"md5"`
	SHA1                   string        `json:"sha1"`
	SHA256                 string        `json:"sha256"`
	Imphash                string        `json:"imphash"`
	FileType               string        `json:"file_type"`
	FileSize               int           `json:"file_size"`
	ThreatScore            int           `json:"threat_score"`
	Verdict                string        `json:"verdict"`
	SubmitTime             int64         `json:"submit_time"`
	AnalysisStartTime      int64         `json:"analysis_start_time"`
	EnvironmentDescription string        `json:"environment_description"`
	AvailableForDownload   bool          `json:"available_for_download"`
	Signatures             []HASignature `json:"signatures"`
	Iocs                   []HAIOC       `json:"iocs"`
}

type HASignature struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Severity    int    `json:"severity"`
}

type HAIOC struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type HASummaryResponse struct {
	Verdict                string        `json:"verdict"`
	ThreatScore            int           `json:"threat_score"`
	EnvironmentDescription string        `json:"environment_description"`
	Signatures             []HASignature `json:"signatures"`
	Drops                  int           `json:"drops"`
	Contacts               int           `json:"contacts"`
	DnsLookups             int           `json:"dns_lookups"`
	HttpRequests           int           `json:"http_requests"`
	RegistryKeys           int           `json:"registry_keys"`
	Mutexes                int           `json:"mutexes"`
}
