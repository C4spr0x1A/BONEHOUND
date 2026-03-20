// Package providers implements intelligence source connectors
package providers

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/c4spr0x1a/bonehound/internal/schema"
	"github.com/go-resty/resty/v2"
)

// MalShareProvider implements the MalShare malware repository connector
type MalShareProvider struct {
	BaseProvider
	client *resty.Client
}

// MalShareMetadata defines provider metadata
var MalShareMetadata = ProviderMetadata{
	Name:         "malshare",
	Version:      "1.0.0",
	Description:  "MalShare - Open source malware repository",
	Capabilities: CapabilityHashLookup | CapabilitySampleDownload | CapabilityThreatFeed,
	SupportedTypes: []string{"hash", "filetype", "tag"},
	RateLimitTier: "free",
	AuthRequired: true,
	Documentation: "https://malshare.com/doc.php",
}

// Initialize sets up the MalShare provider
func (p *MalShareProvider) Initialize(config ProviderConfig) error {
	p.meta = MalShareMetadata
	p.config = config
	p.SetStatus(StatusOperational)

	p.client = resty.New().
		SetBaseURL("https://malshare.com/api.php").
		SetQueryParam("api_key", config.APIKey).
		SetHeader("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36").
		SetTimeout(config.Timeout).
		SetRetryCount(config.RetryCount)

	return nil
}

// HealthCheck verifies MalShare API connectivity
func (p *MalShareProvider) HealthCheck(ctx context.Context) error {
	resp, err := p.client.R().
		SetContext(ctx).
		SetQueryParam("action", "getfilelist").
		Get("")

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

// Query executes a MalShare intelligence request
func (p *MalShareProvider) Query(ctx context.Context, req *QueryRequest) (*QueryResult, error) {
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
	case "filetype":
		uto, err = p.queryByFileType(ctx, req.QueryValue)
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

// queryByHash queries MalShare for hash information and download
func (p *MalShareProvider) queryByHash(ctx context.Context, hash string) (*schema.UniversalThreatObject, error) {
	// First check if file exists
	resp, err := p.client.R().
		SetContext(ctx).
		SetQueryParam("action", "search").
		SetQueryParam("query", hash).
		Get("")

	if err != nil {
		return nil, err
	}

	// MalShare returns "No matches found" or hash list
	responseStr := string(resp.Body())
	if strings.Contains(responseStr, "No matches") || responseStr == "" {
		return p.createEmptyObject("hash", hash), nil
	}

	// Get file details
	detailResp, err := p.client.R().
		SetContext(ctx).
		SetQueryParam("action", "getfiledetails").
		SetQueryParam("hash", hash).
		Get("")

	if err != nil {
		return nil, err
	}

	return p.buildFileObject(string(detailResp.Body()), hash), nil
}

// queryByFileType queries samples by file type
func (p *MalShareProvider) queryByFileType(ctx context.Context, filetype string) (*schema.UniversalThreatObject, error) {
	resp, err := p.client.R().
		SetContext(ctx).
		SetQueryParam("action", "getfilelist").
		SetQueryParam("filetype", filetype).
		Get("")

	if err != nil {
		return nil, err
	}

	return p.buildFileListObject(string(resp.Body()), "filetype:"+filetype), nil
}

// queryByTag queries samples by tag
func (p *MalShareProvider) queryByTag(ctx context.Context, tag string) (*schema.UniversalThreatObject, error) {
	resp, err := p.client.R().
		SetContext(ctx).
		SetQueryParam("action", "getfilelist").
		SetQueryParam("tag", tag).
		Get("")

	if err != nil {
		return nil, err
	}

	return p.buildFileListObject(string(resp.Body()), "tag:"+tag), nil
}

// buildFileObject constructs threat object from MalShare response
func (p *MalShareProvider) buildFileObject(detailStr, hash string) *schema.UniversalThreatObject {
	// Parse MalShare detail response (pipe-delimited)
	// Format: hash|type|md5|sha1|sha256|size|crc32|ssdeep|tags
	parts := strings.Split(strings.TrimSpace(detailStr), "|")

	fingerprint := &schema.IdentityFingerprint{
		SHA256: hash,
	}

	if len(parts) >= 9 {
		fingerprint.MD5 = parts[2]
		fingerprint.SHA1 = parts[3]
		fingerprint.SHA256 = parts[4]
		fingerprint.SSDeep = parts[7]
	}

	indicators := []schema.ThreatIndicator{
		{
			Type:      "hash",
			Value:     hash,
			ConfidenceScore: 95,
		},
	}

	acquisition := &schema.ObjectAcquisition{
		Available:       true,
		DownloadURL:     fmt.Sprintf("https://malshare.com/api.php?api_key=XXX&action=getfile&hash=%s", hash),
		PasswordProtected: true,
		ArchivePassword: "infected",
	}

	tags := []string{"malshare"}
	if len(parts) >= 9 && parts[8] != "" {
		tags = append(tags, strings.Split(parts[8], ",")...)
	}
	indicators[0].Labels = tags

	return &schema.UniversalThreatObject{
		SchemaVersion:     schema.SchemaVersionCurrent,
		ObjectType:        "file",
		IdentityFingerprint: fingerprint,
		Indicators:        indicators,
		ObjectAcquisition: acquisition,
		Attributions: []schema.SourceAttribution{
			{
				Provider:   "MalShare",
				Collection: time.Now().UTC(),
				Tier:       "free",
			},
		},
		AggregatedScore: 95,
		Verdict:         "malicious",
		GeneratedAt:     time.Now().UTC(),
		Metadata: map[string]interface{}{
			"source": "malshare",
		},
	}
}

// buildFileListObject constructs object from file list
func (p *MalShareProvider) buildFileListObject(listStr, queryType string) *schema.UniversalThreatObject {
	indicators := make([]schema.ThreatIndicator, 0)

	// MalShare returns newline-separated hashes
	hashes := strings.Split(strings.TrimSpace(listStr), "\n")
	for _, hash := range hashes {
		hash = strings.TrimSpace(hash)
		if hash != "" {
			indicators = append(indicators, schema.ThreatIndicator{
				Type:      "hash",
				Value:     hash,
				ConfidenceScore: 90,
			})
		}
	}

	return &schema.UniversalThreatObject{
		SchemaVersion: schema.SchemaVersionCurrent,
		ObjectType:    "file_list",
		Indicators:    indicators,
		Attributions: []schema.SourceAttribution{
			{
				Provider:   "MalShare",
				Collection: time.Now().UTC(),
				Tier:       "free",
			},
		},
		GeneratedAt: time.Now().UTC(),
		Metadata: map[string]interface{}{
			"query_type":    queryType,
			"sample_count":  len(indicators),
		},
	}
}

// createEmptyObject creates placeholder for not-found queries
func (p *MalShareProvider) createEmptyObject(objType, value string) *schema.UniversalThreatObject {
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
				Provider:   "MalShare",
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
