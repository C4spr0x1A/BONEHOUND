// Package providers implements intelligence source connectors
package providers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/c4spr0x1a/bonehound/internal/schema"
	"github.com/go-resty/resty/v2"
)

// URLHausProvider implements the URLhaus malware URL database connector
type URLHausProvider struct {
	BaseProvider
	client *resty.Client
}

// URLHausMetadata defines provider metadata
var URLHausMetadata = ProviderMetadata{
	Name:           "urlhaus",
	Version:        "1.0.0",
	Description:    "URLhaus - Malicious URL database by Abuse.ch",
	Capabilities:   CapabilityURLAnalysis | CapabilityHashLookup | CapabilityThreatFeed | CapabilitySampleDownload,
	SupportedTypes: []string{"url", "hash", "payload", "tag"},
	RateLimitTier:  "free",
	AuthRequired:   true,
	Documentation:  "https://urlhaus.abuse.ch/api/",
}

// Initialize sets up the URLhaus provider
func (p *URLHausProvider) Initialize(config ProviderConfig) error {
	p.meta = URLHausMetadata
	p.config = config
	p.SetStatus(StatusOperational)

	p.client = resty.New().
		SetBaseURL("https://urlhaus-api.abuse.ch/v1").
		SetHeader("Auth-Key", config.APIKey).
		SetHeader("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36").
		SetHeader("Content-Type", "application/x-www-form-urlencoded").
		SetTimeout(config.Timeout).
		SetRetryCount(config.RetryCount)

	return nil
}

// HealthCheck verifies URLhaus API connectivity
func (p *URLHausProvider) HealthCheck(ctx context.Context) error {
	resp, err := p.client.R().
		SetContext(ctx).
		SetBody(map[string]string{"api_key": p.config.APIKey}).
		Post("/auth_info/")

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

// Query executes a URLhaus intelligence request
func (p *URLHausProvider) Query(ctx context.Context, req *QueryRequest) (*QueryResult, error) {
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
	case "url":
		uto, err = p.queryByURL(ctx, req.QueryValue)
	case "hash":
		uto, err = p.queryByHash(ctx, req.QueryValue)
	case "payload":
		uto, err = p.queryPayloads(ctx, req.QueryValue)
	case "tag":
		uto, err = p.queryByTag(ctx, req.QueryValue)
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

// queryByURL queries URLhaus for URL information
func (p *URLHausProvider) queryByURL(ctx context.Context, rawURL string) (*schema.UniversalThreatObject, error) {
	resp, err := p.client.R().
		SetContext(ctx).
		SetFormData(map[string]string{
			"url": rawURL,
		}).
		Post("/url/")

	if err != nil {
		return nil, err
	}

	var urlResp URLHausURLResponse
	if err := json.Unmarshal(resp.Body(), &urlResp); err != nil {
		return nil, err
	}

	if urlResp.QueryStatus == "no_results" {
		return p.createEmptyObject("url", rawURL), nil
	}

	return p.buildURLObject(&urlResp, rawURL), nil
}

// queryByHash queries URLhaus for hash information
func (p *URLHausProvider) queryByHash(ctx context.Context, hash string) (*schema.UniversalThreatObject, error) {
	resp, err := p.client.R().
		SetContext(ctx).
		SetFormData(map[string]string{
			"sha256_hash": hash,
		}).
		Post("/payload/")

	if err != nil {
		return nil, fmt.Errorf("API request failed: %w", err)
	}

	// Log response for debugging
	if resp.StatusCode() != http.StatusOK {
		return nil, fmt.Errorf("unexpected status code: %d, body: %s", resp.StatusCode(), string(resp.Body()))
	}

	var payloadResp URLHausPayloadResponse
	if err := json.Unmarshal(resp.Body(), &payloadResp); err != nil {
		return nil, fmt.Errorf("parse response: %w, body: %s", err, string(resp.Body()))
	}

	if payloadResp.QueryStatus == "no_results" || payloadResp.QueryStatus == "hash_not_found" {
		return p.createEmptyObject("hash", hash), nil
	}

	if payloadResp.QueryStatus != "ok" {
		return nil, fmt.Errorf("query returned status: %s", payloadResp.QueryStatus)
	}

	return p.buildPayloadObject(&payloadResp, hash), nil
}

// queryPayloads retrieves recent payloads
func (p *URLHausProvider) queryPayloads(ctx context.Context, limit string) (*schema.UniversalThreatObject, error) {
	resp, err := p.client.R().
		SetContext(ctx).
		SetFormData(map[string]string{
			"limit": limit,
		}).
		Post("/recent_payloads/")

	if err != nil {
		return nil, err
	}

	var payloadsResp URLHausPayloadsResponse
	if err := json.Unmarshal(resp.Body(), &payloadsResp); err != nil {
		return nil, err
	}

	return p.buildPayloadsListObject(&payloadsResp), nil
}

// queryByTag queries payloads by tag
func (p *URLHausProvider) queryByTag(ctx context.Context, tag string) (*schema.UniversalThreatObject, error) {
	resp, err := p.client.R().
		SetContext(ctx).
		SetFormData(map[string]string{
			"tag": tag,
		}).
		Post("/payloads_by_tag/")

	if err != nil {
		return nil, err
	}

	var tagResp URLHausTagResponse
	if err := json.Unmarshal(resp.Body(), &tagResp); err != nil {
		return nil, err
	}

	return p.buildTagObject(&tagResp, tag), nil
}

// buildURLObject constructs normalized threat object from URLhaus response
func (p *URLHausProvider) buildURLObject(urlResp *URLHausURLResponse, rawURL string) *schema.UniversalThreatObject {
	indicators := []schema.ThreatIndicator{
		{
			Type:            "url",
			Value:           rawURL,
			ConfidenceScore: 90,
			Labels:          []string{urlResp.URLStatus},
		},
	}

	telemetry := schema.TelemetrySynthesis{
		EngineName:  "URLhaus",
		Verdict:     urlResp.URLStatus,
		Confidence:  90,
		ThreatLevel: 85,
		AnalysisID:  fmt.Sprintf("%d", urlResp.ID),
	}

	acquisition := &schema.ObjectAcquisition{
		Available:         true,
		FileSize:          int64(urlResp.ResponseSize),
		ContentType:       urlResp.ResponseContentType,
		PasswordProtected: false,
	}

	return &schema.UniversalThreatObject{
		SchemaVersion:      schema.SchemaVersionCurrent,
		ObjectType:         "url",
		Indicators:         indicators,
		TelemetrySyntheses: []schema.TelemetrySynthesis{telemetry},
		ObjectAcquisition:  acquisition,
		Attributions: []schema.SourceAttribution{
			{
				Provider:   "URLhaus",
				Collection: time.Now().UTC(),
				Tier:       "free",
			},
		},
		AggregatedScore: 90,
		Verdict:         urlResp.URLStatus,
		GeneratedAt:     time.Now().UTC(),
		Metadata: map[string]interface{}{
			"urlhaus_id":       urlResp.ID,
			"date_added":       urlResp.DateAdded,
			"threat":           urlResp.Threat,
			"reporter":         urlResp.Reporter,
			"response_size":    urlResp.ResponseSize,
			"response_content": urlResp.ResponseContentType,
		},
	}
}

// buildPayloadObject constructs threat object from payload response
func (p *URLHausProvider) buildPayloadObject(payloadResp *URLHausPayloadResponse, hash string) *schema.UniversalThreatObject {
	fingerprint := &schema.IdentityFingerprint{
		MD5:    payloadResp.MD5Hash,
		SHA1:   payloadResp.SHA1Hash,
		SHA256: payloadResp.SHA256Hash,
	}

	indicators := []schema.ThreatIndicator{
		{
			Type:            "hash",
			Value:           hash,
			ConfidenceScore: 95,
			Labels:          strings.Split(payloadResp.Tags, ","),
		},
	}

	acquisition := &schema.ObjectAcquisition{
		Available:         true,
		DownloadURL:       payloadResp.URLhausDownload,
		FileSize:          int64(payloadResp.Filesize),
		PasswordProtected: true,
		ArchivePassword:   "infected",
	}

	return &schema.UniversalThreatObject{
		SchemaVersion:       schema.SchemaVersionCurrent,
		ObjectType:          "file",
		IdentityFingerprint: fingerprint,
		Indicators:          indicators,
		ObjectAcquisition:   acquisition,
		Attributions: []schema.SourceAttribution{
			{
				Provider:   "URLhaus",
				Collection: time.Now().UTC(),
				Tier:       "free",
			},
		},
		AggregatedScore: 95,
		Verdict:         "malicious",
		GeneratedAt:     time.Now().UTC(),
		Metadata: map[string]interface{}{
			"file_type":  payloadResp.Filetype,
			"first_seen": payloadResp.Firstseen,
			"signature":  payloadResp.Signature,
			"clamav":     payloadResp.Clamav,
			"virustotal": payloadResp.Virustotal,
			"imphash":    payloadResp.Imphash,
			"tlsh":       payloadResp.TLSH,
		},
	}
}

// buildPayloadsListObject constructs object from payloads list
func (p *URLHausProvider) buildPayloadsListObject(payloadsResp *URLHausPayloadsResponse) *schema.UniversalThreatObject {
	indicators := make([]schema.ThreatIndicator, 0, len(payloadsResp.Payloads))

	for _, payload := range payloadsResp.Payloads {
		indicators = append(indicators, schema.ThreatIndicator{
			Type:            "hash",
			Value:           payload.SHA256Hash,
			ConfidenceScore: 90,
			Labels:          strings.Split(payload.Tags, ","),
		})
	}

	return &schema.UniversalThreatObject{
		SchemaVersion: schema.SchemaVersionCurrent,
		ObjectType:    "payload_list",
		Indicators:    indicators,
		Attributions: []schema.SourceAttribution{
			{
				Provider:   "URLhaus",
				Collection: time.Now().UTC(),
				Tier:       "free",
			},
		},
		GeneratedAt: time.Now().UTC(),
		Metadata: map[string]interface{}{
			"payload_count": len(payloadsResp.Payloads),
		},
	}
}

// buildTagObject constructs object from tag query
func (p *URLHausProvider) buildTagObject(tagResp *URLHausTagResponse, tag string) *schema.UniversalThreatObject {
	indicators := make([]schema.ThreatIndicator, 0)

	for _, payload := range tagResp.Payloads {
		indicators = append(indicators, schema.ThreatIndicator{
			Type:            "hash",
			Value:           payload.SHA256Hash,
			ConfidenceScore: 85,
			Labels:          []string{tag},
		})
	}

	return &schema.UniversalThreatObject{
		SchemaVersion: schema.SchemaVersionCurrent,
		ObjectType:    "tag_query",
		Indicators:    indicators,
		Attributions: []schema.SourceAttribution{
			{
				Provider:   "URLhaus",
				Collection: time.Now().UTC(),
				Tier:       "free",
			},
		},
		GeneratedAt: time.Now().UTC(),
		Metadata: map[string]interface{}{
			"tag":           tag,
			"payload_count": len(tagResp.Payloads),
		},
	}
}

// createEmptyObject creates placeholder for not-found queries
func (p *URLHausProvider) createEmptyObject(objType, value string) *schema.UniversalThreatObject {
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
				Provider:   "URLhaus",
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

// URLhaus API Response Structures
type URLHausURLResponse struct {
	QueryStatus         string `json:"query_status"`
	ID                  int64  `json:"id"`
	URLStatus           string `json:"url_status"`
	DateAdded           string `json:"date_added"`
	URL                 string `json:"url"`
	URLhausReference    string `json:"urlhaus_reference"`
	Threat              string `json:"threat"`
	ThreatDoc           string `json:"threat_doc"`
	Reporter            string `json:"reporter"`
	Tags                string `json:"tags"`
	ResponseSize        int    `json:"response_size"`
	ResponseContentType string `json:"response_content_type"`
}

type URLHausPayloadResponse struct {
	QueryStatus     string `json:"query_status"`
	SHA256Hash      string `json:"sha256_hash"`
	SHA1Hash        string `json:"sha1_hash"`
	MD5Hash         string `json:"md5_hash"`
	SHA333Hash      string `json:"sha3_384_hash"`
	Filesize        int    `json:"filesize"`
	Filetype        string `json:"filetype"`
	Firstseen       string `json:"firstseen"`
	URLhausDownload string `json:"urlhaus_download"`
	Tags            string `json:"tags"`
	Signature       string `json:"signature"`
	Clamav          string `json:"clamav"`
	Virustotal      string `json:"virustotal"`
	Imphash         string `json:"imphash"`
	TLSH            string `json:"tlsh"`
}

type URLHausPayload struct {
	SHA256Hash      string `json:"sha256_hash"`
	SHA333Hash      string `json:"sha3_384_hash"`
	Firstseen       string `json:"firstseen"`
	Filesize        int    `json:"filesize"`
	Filetype        string `json:"filetype"`
	ResponseSize    int    `json:"response_size"`
	ResponseMD5     string `json:"response_md5"`
	ResponseSHA1    string `json:"response_sha1"`
	ResponseSHA256  string `json:"response_sha256"`
	ResponseSHA512  string `json:"response_sha512"`
	URLhausDownload string `json:"urlhaus_download"`
	Tags            string `json:"tags"`
	Signature       string `json:"signature"`
	Clamav          string `json:"clamav"`
	Virustotal      string `json:"virustotal"`
	Imphash         string `json:"imphash"`
	TLSH            string `json:"tlsh"`
}

type URLHausPayloadsResponse struct {
	QueryStatus string           `json:"query_status"`
	Payloads    []URLHausPayload `json:"payloads"`
}

type URLHausTagResponse struct {
	QueryStatus string           `json:"query_status"`
	Tag         string           `json:"tag"`
	Payloads    []URLHausPayload `json:"payloads"`
}
