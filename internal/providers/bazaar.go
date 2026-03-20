// Package providers implements intelligence source connectors
package providers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/c4spr0x1a/bonehound/internal/schema"
	"github.com/go-resty/resty/v2"
)

// BazaarProvider implements Malware Bazaar and ThreatFox connectors
type BazaarProvider struct {
	BaseProvider
	bazaarClient    *resty.Client
	threatfoxClient *resty.Client
}

// BazaarMetadata defines provider metadata
var BazaarMetadata = ProviderMetadata{
	Name:           "bazaar",
	Version:        "1.0.0",
	Description:    "Malware Bazaar & ThreatFox - IOC repository by Abuse.ch",
	Capabilities:   CapabilityHashLookup | CapabilitySampleDownload | CapabilityThreatFeed | CapabilityMalwareFamily,
	SupportedTypes: []string{"hash", "tag", "imphash", "signature", "family", "ioc"},
	RateLimitTier:  "free",
	AuthRequired:   true,
	Documentation:  "https://bazaar.abuse.ch/api/",
}

// Initialize sets up the Bazaar provider
func (p *BazaarProvider) Initialize(config ProviderConfig) error {
	p.meta = BazaarMetadata
	p.config = config
	p.SetStatus(StatusOperational)

	p.bazaarClient = resty.New().
		SetBaseURL("https://mb-api.abuse.ch/api/v1/").
		SetHeader("Auth-Key", config.APIKey).
		SetHeader("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36").
		SetHeader("Content-Type", "application/x-www-form-urlencoded").
		SetTimeout(config.Timeout).
		SetRetryCount(config.RetryCount)

	p.threatfoxClient = resty.New().
		SetBaseURL("https://threatfox.abuse.ch/api/v1/").
		SetHeader("Auth-Key", config.APIKey).
		SetHeader("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36").
		SetHeader("Content-Type", "application/x-www-form-urlencoded").
		SetTimeout(config.Timeout).
		SetRetryCount(config.RetryCount)

	return nil
}

// HealthCheck verifies API connectivity
func (p *BazaarProvider) HealthCheck(ctx context.Context) error {
	resp, err := p.bazaarClient.R().
		SetContext(ctx).
		SetBody(map[string]interface{}{
			"query": "get_api_key_info",
		}).
		Post("/")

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

// Query executes a Bazaar/ThreatFox intelligence request
func (p *BazaarProvider) Query(ctx context.Context, req *QueryRequest) (*QueryResult, error) {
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
		uto, err = p.queryHash(ctx, req.QueryValue)
	case "tag":
		uto, err = p.queryTag(ctx, req.QueryValue)
	case "imphash":
		uto, err = p.queryImphash(ctx, req.QueryValue)
	case "signature":
		uto, err = p.querySignature(ctx, req.QueryValue)
	case "family":
		uto, err = p.queryFamily(ctx, req.QueryValue)
	case "ioc":
		uto, err = p.queryThreatFox(ctx, req.QueryValue)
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

// queryHash queries Malware Bazaar by hash
func (p *BazaarProvider) queryHash(ctx context.Context, hash string) (*schema.UniversalThreatObject, error) {
	resp, err := p.bazaarClient.R().
		SetContext(ctx).
		SetFormData(map[string]string{
			"query": "get_info",
			"hash":  hash,
		}).
		Post("/")

	if err != nil {
		return nil, fmt.Errorf("API request failed: %w", err)
	}

	// Log response for debugging
	if resp.StatusCode() != http.StatusOK {
		return nil, fmt.Errorf("unexpected status code: %d, body: %s", resp.StatusCode(), string(resp.Body()))
	}

	var fileResp BazaarFileResponse
	if err := json.Unmarshal(resp.Body(), &fileResp); err != nil {
		return nil, fmt.Errorf("parse response: %w, body: %s", err, string(resp.Body()))
	}

	if fileResp.QueryStatus == "hash_not_found" || fileResp.QueryStatus == "no_results" {
		return p.createEmptyObject("hash", hash), nil
	}

	if fileResp.QueryStatus != "ok" {
		return nil, fmt.Errorf("query returned status: %s", fileResp.QueryStatus)
	}

	if len(fileResp.Data) == 0 {
		return p.createEmptyObject("hash", hash), nil
	}

	return p.buildFileObject(&fileResp.Data[0], hash), nil
}

// queryTag queries samples by tag
func (p *BazaarProvider) queryTag(ctx context.Context, tag string) (*schema.UniversalThreatObject, error) {
	resp, err := p.bazaarClient.R().
		SetContext(ctx).
		SetFormData(map[string]string{
			"query": "get_tag",
			"tag":   tag,
		}).
		Post("/")

	if err != nil {
		return nil, fmt.Errorf("API request failed: %w", err)
	}

	var tagResp BazaarTagResponse
	if err := json.Unmarshal(resp.Body(), &tagResp); err != nil {
		return nil, fmt.Errorf("parse response: %w", err)
	}

	return p.buildTagObject(&tagResp, tag), nil
}

// queryImphash queries samples by imphash
func (p *BazaarProvider) queryImphash(ctx context.Context, imphash string) (*schema.UniversalThreatObject, error) {
	resp, err := p.bazaarClient.R().
		SetContext(ctx).
		SetFormData(map[string]string{
			"query":   "get_imphash",
			"imphash": imphash,
		}).
		Post("/")

	if err != nil {
		return nil, fmt.Errorf("API request failed: %w", err)
	}

	var imphashResp BazaarImphashResponse
	if err := json.Unmarshal(resp.Body(), &imphashResp); err != nil {
		return nil, fmt.Errorf("parse response: %w", err)
	}

	return p.buildImphashObject(&imphashResp, imphash), nil
}

// querySignature queries samples by signature
func (p *BazaarProvider) querySignature(ctx context.Context, signature string) (*schema.UniversalThreatObject, error) {
	resp, err := p.bazaarClient.R().
		SetContext(ctx).
		SetFormData(map[string]string{
			"query":     "get_signature",
			"signature": signature,
		}).
		Post("/")

	if err != nil {
		return nil, fmt.Errorf("API request failed: %w", err)
	}

	var sigResp BazaarSignatureResponse
	if err := json.Unmarshal(resp.Body(), &sigResp); err != nil {
		return nil, fmt.Errorf("parse response: %w", err)
	}

	return p.buildSignatureObject(&sigResp, signature), nil
}

// queryFamily queries ThreatFox by malware family
func (p *BazaarProvider) queryFamily(ctx context.Context, family string) (*schema.UniversalThreatObject, error) {
	resp, err := p.threatfoxClient.R().
		SetContext(ctx).
		SetFormData(map[string]string{
			"query":   "malwareinfo",
			"malware": family,
		}).
		Post("/")

	if err != nil {
		return nil, fmt.Errorf("API request failed: %w", err)
	}

	var familyResp ThreatFoxResponse
	if err := json.Unmarshal(resp.Body(), &familyResp); err != nil {
		return nil, fmt.Errorf("parse response: %w", err)
	}

	return p.buildFamilyObject(&familyResp, family), nil
}

// queryThreatFox queries ThreatFox for IOC information
func (p *BazaarProvider) queryThreatFox(ctx context.Context, ioc string) (*schema.UniversalThreatObject, error) {
	resp, err := p.threatfoxClient.R().
		SetContext(ctx).
		SetFormData(map[string]string{
			"query":       "search_ioc",
			"search_term": ioc,
		}).
		Post("/")

	if err != nil {
		return nil, fmt.Errorf("API request failed: %w", err)
	}

	var tfResp ThreatFoxResponse
	if err := json.Unmarshal(resp.Body(), &tfResp); err != nil {
		return nil, fmt.Errorf("parse response: %w", err)
	}

	return p.buildThreatFoxObject(&tfResp, ioc), nil
}

// buildFileObject constructs threat object from Bazaar file data
func (p *BazaarProvider) buildFileObject(fileData *BazaarFileData, hash string) *schema.UniversalThreatObject {
	fingerprint := &schema.IdentityFingerprint{
		MD5:     fileData.MD5Hash,
		SHA1:    fileData.SHA1Hash,
		SHA256:  fileData.SHA256Hash,
		SSDeep:  fileData.SSDeep,
		TLSHash: fileData.TLSH,
		Imphash: fileData.Imphash,
	}

	indicators := []schema.ThreatIndicator{
		{
			Type:            "hash",
			Value:           hash,
			ConfidenceScore: 95,
			Labels:          fileData.Tags,
		},
	}

	acquisition := &schema.ObjectAcquisition{
		Available:         true,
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
				Provider:   "Malware Bazaar",
				Collection: time.Now().UTC(),
				Tier:       "free",
			},
		},
		AggregatedScore: 95,
		Verdict:         "malicious",
		GeneratedAt:     time.Now().UTC(),
		Metadata: map[string]interface{}{
			"file_name":      fileData.FileName,
			"file_size":      fileData.FileSize,
			"file_type":      fileData.FileType,
			"reporter":       fileData.Reporter,
			"origin_country": fileData.OriginCountry,
			"intelligence":   fileData.Intelligence,
			"vendor_intel":   fileData.VendorIntel,
		},
	}
}

// buildTagObject constructs object from tag query
func (p *BazaarProvider) buildTagObject(tagResp *BazaarTagResponse, tag string) *schema.UniversalThreatObject {
	indicators := make([]schema.ThreatIndicator, 0)

	for _, file := range tagResp.Data {
		indicators = append(indicators, schema.ThreatIndicator{
			Type:            "hash",
			Value:           file.SHA256Hash,
			ConfidenceScore: 90,
			Labels:          file.Tags,
		})
	}

	return &schema.UniversalThreatObject{
		SchemaVersion: schema.SchemaVersionCurrent,
		ObjectType:    "tag_query",
		Indicators:    indicators,
		Attributions: []schema.SourceAttribution{
			{
				Provider:   "Malware Bazaar",
				Collection: time.Now().UTC(),
				Tier:       "free",
			},
		},
		GeneratedAt: time.Now().UTC(),
		Metadata: map[string]interface{}{
			"tag":          tag,
			"sample_count": len(tagResp.Data),
		},
	}
}

// buildImphashObject constructs object from imphash query
func (p *BazaarProvider) buildImphashObject(imphashResp *BazaarImphashResponse, imphash string) *schema.UniversalThreatObject {
	indicators := make([]schema.ThreatIndicator, 0)

	for _, file := range imphashResp.Data {
		indicators = append(indicators, schema.ThreatIndicator{
			Type:            "hash",
			Value:           file.SHA256Hash,
			ConfidenceScore: 85,
			Labels:          []string{"same_imphash"},
		})
	}

	return &schema.UniversalThreatObject{
		SchemaVersion: schema.SchemaVersionCurrent,
		ObjectType:    "imphash_query",
		Indicators:    indicators,
		Attributions: []schema.SourceAttribution{
			{
				Provider:   "Malware Bazaar",
				Collection: time.Now().UTC(),
				Tier:       "free",
			},
		},
		GeneratedAt: time.Now().UTC(),
		Metadata: map[string]interface{}{
			"imphash":      imphash,
			"sample_count": len(imphashResp.Data),
		},
	}
}

// buildSignatureObject constructs object from signature query
func (p *BazaarProvider) buildSignatureObject(sigResp *BazaarSignatureResponse, signature string) *schema.UniversalThreatObject {
	indicators := make([]schema.ThreatIndicator, 0)

	for _, file := range sigResp.Data {
		indicators = append(indicators, schema.ThreatIndicator{
			Type:            "hash",
			Value:           file.SHA256Hash,
			ConfidenceScore: 90,
			Labels:          []string{signature},
		})
	}

	return &schema.UniversalThreatObject{
		SchemaVersion: schema.SchemaVersionCurrent,
		ObjectType:    "signature_query",
		Indicators:    indicators,
		Attributions: []schema.SourceAttribution{
			{
				Provider:   "Malware Bazaar",
				Collection: time.Now().UTC(),
				Tier:       "free",
			},
		},
		GeneratedAt: time.Now().UTC(),
		Metadata: map[string]interface{}{
			"signature":    signature,
			"sample_count": len(sigResp.Data),
		},
	}
}

// buildFamilyObject constructs object from family query
func (p *BazaarProvider) buildFamilyObject(familyResp *ThreatFoxResponse, family string) *schema.UniversalThreatObject {
	indicators := make([]schema.ThreatIndicator, 0)

	for _, ioc := range familyResp.Data {
		indicators = append(indicators, schema.ThreatIndicator{
			Type:            getIOCType(ioc.IOCType),
			Value:           ioc.IOC,
			ConfidenceScore: 85,
			Labels:          []string{family},
		})
	}

	return &schema.UniversalThreatObject{
		SchemaVersion: schema.SchemaVersionCurrent,
		ObjectType:    "family_query",
		Indicators:    indicators,
		Attributions: []schema.SourceAttribution{
			{
				Provider:   "ThreatFox",
				Collection: time.Now().UTC(),
				Tier:       "free",
			},
		},
		GeneratedAt: time.Now().UTC(),
		Metadata: map[string]interface{}{
			"family":    family,
			"ioc_count": len(familyResp.Data),
		},
	}
}

// buildThreatFoxObject constructs object from IOC query
func (p *BazaarProvider) buildThreatFoxObject(tfResp *ThreatFoxResponse, ioc string) *schema.UniversalThreatObject {
	indicators := make([]schema.ThreatIndicator, 0)

	for _, item := range tfResp.Data {
		indicators = append(indicators, schema.ThreatIndicator{
			Type:            getIOCType(item.IOCType),
			Value:           item.IOC,
			ConfidenceScore: 80,
			Labels:          []string{item.MalwarePrintable},
		})
	}

	return &schema.UniversalThreatObject{
		SchemaVersion: schema.SchemaVersionCurrent,
		ObjectType:    "ioc_query",
		Indicators:    indicators,
		Attributions: []schema.SourceAttribution{
			{
				Provider:   "ThreatFox",
				Collection: time.Now().UTC(),
				Tier:       "free",
			},
		},
		GeneratedAt: time.Now().UTC(),
		Metadata: map[string]interface{}{
			"query_ioc":    ioc,
			"result_count": len(tfResp.Data),
		},
	}
}

// createEmptyObject creates placeholder for not-found queries
func (p *BazaarProvider) createEmptyObject(objType, value string) *schema.UniversalThreatObject {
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
				Provider:   "Malware Bazaar",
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
func parseBazaarResponse(body []byte, v interface{}) error {
	return json.Unmarshal(body, v)
}

func getIOCType(t string) string {
	switch t {
	case "ip":
		return "ipv4"
	case "domain":
		return "domain"
	case "url":
		return "url"
	case "sha256":
		return "hash"
	default:
		return "unknown"
	}
}

// Bazaar API Response Structures
type BazaarFileResponse struct {
	QueryStatus string           `json:"query_status"`
	Data        []BazaarFileData `json:"data"`
}

type BazaarFileData struct {
	SHA256Hash    string      `json:"sha256_hash"`
	SHA1Hash      string      `json:"sha1_hash"`
	MD5Hash       string      `json:"md5_hash"`
	SHA333Hash    string      `json:"sha3_384_hash"`
	SSDeep        string      `json:"ssdeep"`
	TLSH          string      `json:"tlsh"`
	Imphash       string      `json:"imphash"`
	FileName      string      `json:"file_name"`
	FileSize      int         `json:"file_size"`
	FileType      string      `json:"file_type"`
	Tags          []string    `json:"tags"`
	Reporter      string      `json:"reporter"`
	OriginCountry string      `json:"origin_country"`
	Intelligence  interface{} `json:"intelligence"`
	VendorIntel   interface{} `json:"vendor_intel"`
	Signature     string      `json:"signature"`
}

type BazaarTagResponse struct {
	QueryStatus string           `json:"query_status"`
	Data        []BazaarFileData `json:"data"`
}

type BazaarImphashResponse struct {
	QueryStatus string           `json:"query_status"`
	Data        []BazaarFileData `json:"data"`
}

type BazaarSignatureResponse struct {
	QueryStatus string           `json:"query_status"`
	Data        []BazaarFileData `json:"data"`
}

type ThreatFoxResponse struct {
	QueryStatus string         `json:"query_status"`
	Data        []ThreatFoxIOC `json:"data"`
}

type ThreatFoxIOC struct {
	ID               int    `json:"id"`
	IOC              string `json:"ioc"`
	IOCType          string `json:"ioc_type"`
	MalwarePrintable string `json:"malware_printable"`
	MalwareAlias     string `json:"malware_alias"`
	ThreatFoxID      int    `json:"threatfox_id"`
	FirstSeen        string `json:"first_seen"`
	LastSeen         string `json:"last_seen"`
	ConfidenceLevel  string `json:"confidence_level"`
	Tags             string `json:"tags"`
}
