// Package schema defines the Universal Threat Schema (UTS) for normalized threat intelligence
package schema

import (
	"encoding/json"
	"time"
)

// IdentityFingerprint represents normalized hash/identifier data
type IdentityFingerprint struct {
	MD5       string `json:"md5,omitempty"`
	SHA1      string `json:"sha1,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
	SSDeep    string `json:"ssdeep,omitempty"`
	Imphash   string `json:"imphash,omitempty"`
	TLSHash   string `json:"tlsh,omitempty"`
	Authhash  string `json:"authhash,omitempty"`
}

// ThreatIndicator represents a single observable indicator
type ThreatIndicator struct {
	Type      string    `json:"type"` // ipv4, ipv6, domain, url, hash, email, file
	Value     string    `json:"value"`
	ConfidenceScore float64   `json:"confidence_score"`
	FirstSeen   time.Time `json:"first_seen,omitempty"`
	LastSeen    time.Time `json:"last_seen,omitempty"`
	Labels      []string  `json:"labels,omitempty"`
	TTPs        []string  `json:"ttps,omitempty"` // MITRE ATT&CK IDs
}

// TelemetrySynthesis represents aggregated analysis from sandbox engines
type TelemetrySynthesis struct {
	EngineName      string                 `json:"engine_name"`
	Verdict         string                 `json:"verdict"` // benign, suspicious, malicious, unknown
	Confidence      float64                `json:"confidence"`
	ThreatLevel     int                    `json:"threat_level"` // 0-100
	AnalysisID      string                 `json:"analysis_id"`
	AnalysisURL     string                 `json:"analysis_url"`
	SubmittedAt     time.Time              `json:"submitted_at"`
	CompletedAt     time.Time              `json:"completed_at"`
	StaticAnalysis  map[string]interface{} `json:"static_analysis,omitempty"`
	DynamicAnalysis map[string]interface{} `json:"dynamic_analysis,omitempty"`
	Signatures      []string               `json:"signatures,omitempty"`
	Detections      int                    `json:"detections"`
	TotalEngines    int                    `json:"total_engines"`
}

// ObjectAcquisition represents downloadable artifact metadata
type ObjectAcquisition struct {
	Available       bool     `json:"available"`
	DownloadURL     string   `json:"download_url,omitempty"`
	FileSize        int64    `json:"file_size"`
	FileType        string   `json:"file_type"`
	ContentType     string   `json:"content_type"`
	PasswordProtected bool   `json:"password_protected"`
	ArchivePassword string   `json:"archive_password,omitempty"`
	AcquiredAt      time.Time `json:"acquired_at"`
}

// SourceAttribution tracks intelligence origin
type SourceAttribution struct {
	Provider    string    `json:"provider"`
	SourceID    string    `json:"source_id"`
	Collection  time.Time `json:"collection_time"`
	License     string    `json:"license,omitempty"`
	Tier        string    `json:"tier"` // free, premium, enterprise
	CreditsUsed int       `json:"credits_used,omitempty"`
}

// UniversalThreatObject is the canonical schema for all threat intelligence
type UniversalThreatObject struct {
	SchemaVersion     string                 `json:"schema_version"`
	ObjectID          string                 `json:"object_id"`
	ObjectType        string                 `json:"object_type"`
	IdentityFingerprint *IdentityFingerprint `json:"identity_fingerprint,omitempty"`
	Indicators        []ThreatIndicator      `json:"indicators,omitempty"`
	TelemetrySyntheses []TelemetrySynthesis  `json:"telemetry_syntheses,omitempty"`
	ObjectAcquisition *ObjectAcquisition     `json:"object_acquisition,omitempty"`
	Attributions      []SourceAttribution    `json:"attributions"`
	Metadata          map[string]interface{} `json:"metadata,omitempty"`
	AggregatedScore   float64                `json:"aggregated_score"`
	Verdict           string                 `json:"verdict"`
	GeneratedAt       time.Time              `json:"generated_at"`
	TTL               time.Duration          `json:"ttl,omitempty"`
}

// MarshalSafe ensures safe JSON marshaling with error handling
func (uto *UniversalThreatObject) MarshalSafe() ([]byte, error) {
	if uto == nil {
		return nil, ErrNilObject
	}
	uto.GeneratedAt = time.Now().UTC()
	return json.MarshalIndent(uto, "", "  ")
}

// Schema errors
type SchemaError struct {
	Code    string
	Message string
}

func (e *SchemaError) Error() string {
	return e.Message
}

var (
	ErrNilObject = &SchemaError{Code: "SCHEMA_001", Message: "nil threat object reference"}
)

// Schema version constant
const (
	SchemaVersionCurrent = "bonehound-uts-v1.0.0"
)
