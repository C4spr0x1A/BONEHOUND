// Package api implements REST API server functionality
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/c4spr0x1a/bonehound/internal/attack"
	"github.com/c4spr0x1a/bonehound/internal/cache"
	"github.com/c4spr0x1a/bonehound/internal/engine"
	"github.com/c4spr0x1a/bonehound/internal/enrich"
	"github.com/c4spr0x1a/bonehound/internal/providers"
	"github.com/c4spr0x1a/bonehound/internal/ratelimit"
	"github.com/c4spr0x1a/bonehound/internal/vault"
	"github.com/c4spr0x1a/bonehound/internal/yara"
)

// Server represents the REST API server
type Server struct {
	config      *ServerConfig
	httpServer  *http.Server
	mux         *http.ServeMux
	middleware  []Middleware
	started     bool
	mu          sync.Mutex
	vault       *vault.Vault
	vaultConfig *vault.VaultConfig
}

// ServerConfig holds server configuration
type ServerConfig struct {
	Host         string             `json:"host"`
	Port         int                `json:"port"`
	ReadTimeout  time.Duration      `json:"read_timeout"`
	WriteTimeout time.Duration      `json:"write_timeout"`
	IdleTimeout  time.Duration      `json:"idle_timeout"`
	EnableCORS   bool               `json:"enable_cors"`
	EnableAuth   bool               `json:"enable_auth"`
	APIKey       string             `json:"api_key"`
	EnableTLS    bool               `json:"enable_tls"`
	TLSCert      string             `json:"tls_cert"`
	TLSKey       string             `json:"tls_key"`
	VaultConfig  *vault.VaultConfig `json:"-"`
}

// DefaultServerConfig returns default server configuration
func DefaultServerConfig() *ServerConfig {
	home, _ := os.UserHomeDir()
	return &ServerConfig{
		Host:         "0.0.0.0",
		Port:         8080,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 60 * time.Second,
		IdleTimeout:  120 * time.Second,
		EnableCORS:   true,
		EnableAuth:   false,
		APIKey:       "",
		EnableTLS:    false,
		VaultConfig: &vault.VaultConfig{
			KeyFile:        home + "/.bonehound/vault.key",
			CredentialFile: home + "/.bonehound/vault.db",
		},
	}
}

// Middleware represents HTTP middleware function
type Middleware func(http.Handler) http.Handler

// Response represents a standard API response
type Response struct {
	Success   bool        `json:"success"`
	Data      interface{} `json:"data,omitempty"`
	Error     string      `json:"error,omitempty"`
	Message   string      `json:"message,omitempty"`
	Timestamp time.Time   `json:"timestamp"`
	RequestID string      `json:"request_id,omitempty"`
}

// HealthResponse represents health check response
type HealthResponse struct {
	Status     string            `json:"status"`
	Version    string            `json:"version"`
	Uptime     string            `json:"uptime"`
	Providers  map[string]string `json:"providers"`
	Configured []string          `json:"configured_providers"`
	Timestamp  time.Time         `json:"timestamp"`
}

// QueryRequest represents an API query request
type QueryRequest struct {
	Type      string   `json:"type"`
	Value     string   `json:"value"`
	Providers []string `json:"providers,omitempty"`
	Timeout   int      `json:"timeout,omitempty"`
}

// QueryResponse represents an API query response
type QueryResponse struct {
	QueryType   string                 `json:"query_type"`
	QueryValue  string                 `json:"query_value"`
	Verdict     string                 `json:"verdict"`
	Score       float64                `json:"score"`
	Providers   []ProviderResult       `json:"providers"`
	Indicators  []IndicatorResult      `json:"indicators,omitempty"`
	Metadata    map[string]interface{} `json:"metadata,omitempty"`
	ProcessedAt time.Time              `json:"processed_at"`
	DurationMs  int64                  `json:"duration_ms"`
}

// ProviderResult represents a single provider's result
type ProviderResult struct {
	Name       string      `json:"name"`
	Status     string      `json:"status"`
	Verdict    string      `json:"verdict,omitempty"`
	Score      float64     `json:"score,omitempty"`
	Error      string      `json:"error,omitempty"`
	DurationMs int64       `json:"duration_ms"`
	Data       interface{} `json:"data,omitempty"`
}

// IndicatorResult represents an indicator in the response
type IndicatorResult struct {
	Type       string   `json:"type"`
	Value      string   `json:"value"`
	Confidence float64  `json:"confidence"`
	Labels     []string `json:"labels,omitempty"`
}

// NewServer creates a new API server
func NewServer(config *ServerConfig) *Server {
	if config == nil {
		config = DefaultServerConfig()
	}

	s := &Server{
		config:      config,
		mux:         http.NewServeMux(),
		vaultConfig: config.VaultConfig,
	}

	// Initialize vault with optional password from environment
	if s.vaultConfig != nil {
		// Check for vault password in environment
		vaultPassword := os.Getenv("BONEHOUND_VAULT_PASSWORD")
		if vaultPassword != "" {
			s.vaultConfig.MasterPassword = vaultPassword
		}

		v, err := vault.NewVault(s.vaultConfig)
		if err == nil {
			s.vault = v
		}
	}

	s.setupRoutes()
	return s
}

// setupRoutes configures HTTP routes
func (s *Server) setupRoutes() {
	// Health and status endpoints
	s.mux.HandleFunc("/health", s.handleHealth)
	s.mux.HandleFunc("/ready", s.handleReady)
	s.mux.HandleFunc("/version", s.handleVersion)

	// API v1 endpoints - REAL provider integration
	s.mux.HandleFunc("/api/v1/query", s.handleQuery)
	s.mux.HandleFunc("/api/v1/query/hash", s.handleQueryHash)
	s.mux.HandleFunc("/api/v1/query/domain", s.handleQueryDomain)
	s.mux.HandleFunc("/api/v1/query/ip", s.handleQueryIP)
	s.mux.HandleFunc("/api/v1/query/url", s.handleQueryURL)

	// Provider endpoints
	s.mux.HandleFunc("/api/v1/providers", s.handleListProviders)
	s.mux.HandleFunc("/api/v1/providers/", s.handleGetProvider)

	// Batch endpoints
	s.mux.HandleFunc("/api/v1/batch", s.handleBatchQuery)

	// YARA endpoints
	s.mux.HandleFunc("/api/v1/yara/scan", s.handleYaraScan)

	// ATT&CK endpoints
	s.mux.HandleFunc("/api/v1/attack/map", s.handleAttackMap)

	// Enrichment endpoints
	s.mux.HandleFunc("/api/v1/enrich", s.handleEnrich)
}

// Use adds middleware to the server
func (s *Server) Use(middleware ...Middleware) {
	s.middleware = append(s.middleware, middleware...)
}

// Start starts the HTTP server
func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.started {
		return fmt.Errorf("server already started")
	}

	handler := http.Handler(s.mux)

	// Apply middleware
	for i := len(s.middleware) - 1; i >= 0; i-- {
		handler = s.middleware[i](handler)
	}

	s.httpServer = &http.Server{
		Addr:         fmt.Sprintf("%s:%d", s.config.Host, s.config.Port),
		Handler:      handler,
		ReadTimeout:  s.config.ReadTimeout,
		WriteTimeout: s.config.WriteTimeout,
		IdleTimeout:  s.config.IdleTimeout,
	}

	s.started = true

	var err error
	if s.config.EnableTLS && s.config.TLSCert != "" && s.config.TLSKey != "" {
		err = s.httpServer.ListenAndServeTLS(s.config.TLSCert, s.config.TLSKey)
	} else {
		err = s.httpServer.ListenAndServe()
	}

	return err
}

// Shutdown gracefully shuts down the server
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.started {
		return nil
	}

	if s.vault != nil {
		s.vault.Lock()
	}

	s.started = false
	return s.httpServer.Shutdown(ctx)
}

// handleHealth handles health check requests
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	configuredProviders := []string{}
	if s.vault != nil {
		configuredProviders = s.vault.ListCredentials()
	}

	providerStatus := make(map[string]string)
	allProviders := []string{"virustotal", "hybrid-analysis", "alienvault", "urlhaus", "malshare", "bazaar", "polyswarm", "triage"}
	for _, p := range allProviders {
		if contains(configuredProviders, p) {
			providerStatus[p] = "configured"
		} else {
			providerStatus[p] = "not_configured"
		}
	}

	response := HealthResponse{
		Status:     "healthy",
		Version:    "1.0.0",
		Uptime:     "running",
		Providers:  providerStatus,
		Configured: configuredProviders,
		Timestamp:  time.Now().UTC(),
	}

	s.writeJSON(w, http.StatusOK, response)
}

// handleReady handles readiness check
func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	response := map[string]string{
		"status": "ready",
	}
	s.writeJSON(w, http.StatusOK, response)
}

// handleVersion handles version requests
func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	response := map[string]interface{}{
		"version":     "1.0.0",
		"build_time":  "dev",
		"git_commit":  "dev",
		"go_version":  "1.21+",
		"api_version": "v1",
	}
	s.writeJSON(w, http.StatusOK, response)
}

// handleQuery handles general query requests - REAL provider integration
func (s *Server) handleQuery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var req QueryRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.Type == "" || req.Value == "" {
		s.writeError(w, http.StatusBadRequest, "type and value are required")
		return
	}

	// Execute real query
	queryResponse, err := s.executeQuery(req.Type, req.Value, req.Providers, req.Timeout)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.writeJSON(w, http.StatusOK, Response{
		Success:   true,
		Data:      queryResponse,
		Timestamp: time.Now().UTC(),
	})
}

// handleQueryHash handles hash query requests
func (s *Server) handleQueryHash(w http.ResponseWriter, r *http.Request) {
	s.handleSpecificQuery(w, r, "hash")
}

// handleQueryDomain handles domain query requests
func (s *Server) handleQueryDomain(w http.ResponseWriter, r *http.Request) {
	s.handleSpecificQuery(w, r, "domain")
}

// handleQueryIP handles IP query requests
func (s *Server) handleQueryIP(w http.ResponseWriter, r *http.Request) {
	s.handleSpecificQuery(w, r, "ip")
}

// handleQueryURL handles URL query requests
func (s *Server) handleQueryURL(w http.ResponseWriter, r *http.Request) {
	s.handleSpecificQuery(w, r, "url")
}

// handleSpecificQuery handles specific type queries with REAL provider integration
func (s *Server) handleSpecificQuery(w http.ResponseWriter, r *http.Request, queryType string) {
	var queryValue string

	if r.Method == http.MethodGet {
		queryValue = r.URL.Query().Get("value")
		if queryValue == "" {
			s.writeError(w, http.StatusBadRequest, "value parameter required")
			return
		}
	} else if r.Method == http.MethodPost {
		var req QueryRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			s.writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		queryValue = req.Value
	} else {
		s.writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	req := QueryRequest{
		Type:  queryType,
		Value: queryValue,
	}

	queryResponse, err := s.executeQuery(req.Type, req.Value, req.Providers, req.Timeout)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.writeJSON(w, http.StatusOK, Response{
		Success:   true,
		Data:      queryResponse,
		Timestamp: time.Now().UTC(),
	})
}

// executeQuery executes a real query against configured providers
func (s *Server) executeQuery(queryType, queryValue string, providerFilter []string, timeout int) (*QueryResponse, error) {
	if s.vault == nil {
		return nil, fmt.Errorf("vault not initialized - no providers configured")
	}

	ctx := context.Background()
	if timeout <= 0 {
		timeout = 30
	}

	// Initialize worker pool with cache and rate limiter
	cfg := engine.DefaultConfig()
	rl := ratelimit.NewRateLimiter()
	cfg.RateLimiter = rl
	home, _ := os.UserHomeDir()
	cacheCfg := &cache.CacheConfig{
		DatabasePath:    filepath.Join(home, ".bonehound", "cache.db"),
		DefaultTTL:      24 * time.Hour,
		MaxEntries:      10000,
		CleanupInterval: 1 * time.Hour,
		Enabled:         true,
	}
	if c, err := cache.NewCache(cacheCfg); err == nil {
		cfg.Cache = c
		cfg.CachePolicy = "conditional"
	}
	wp := engine.NewWorkerPool(ctx, cfg)
	defer wp.Shutdown()

	// Register configured providers
	providerCount := 0

	providerNames := s.vault.ListCredentials()
	if len(providerFilter) > 0 {
		filtered := []string{}
		filterMap := make(map[string]bool)
		for _, p := range providerFilter {
			filterMap[p] = true
		}
		for _, p := range providerNames {
			if filterMap[p] {
				filtered = append(filtered, p)
			}
		}
		providerNames = filtered
	}

	for _, name := range providerNames {
		cred, err := s.vault.GetCredential(name)
		if err != nil {
			continue
		}

		provider := s.createProvider(name, cred, rl)
		if provider != nil {
			wp.RegisterProvider(name, provider)
			providerCount++
		}
	}

	if providerCount == 0 {
		return nil, fmt.Errorf("no providers configured. Please add API credentials first")
	}

	// Build query request
	req := &providers.QueryRequest{
		QueryType:   queryType,
		QueryValue:  queryValue,
		Timeout:     time.Duration(timeout) * time.Second,
		Priority:    1,
		CachePolicy: "conditional",
	}

	// Execute query
	results := wp.QueryAll(req)

	// Build response
	return s.buildQueryResponse(queryType, queryValue, results, providerCount)
}

// createProvider creates a provider instance
func (s *Server) createProvider(name string, cred *vault.Credential, rl *ratelimit.RateLimiter) providers.Provider {
	cfg := providers.ProviderConfig{
		APIKey:     cred.APIKey,
		APISecret:  cred.APISecret,
		BaseURL:    cred.Endpoint,
		Timeout:    30 * time.Second,
		RetryCount: 3,
	}

	var provider providers.Provider

	switch name {
	case "virustotal":
		provider = &providers.VirusTotalProvider{}
	case "hybrid-analysis":
		provider = &providers.HybridAnalysisProvider{}
	case "alienvault":
		provider = &providers.AlienVaultProvider{}
	case "urlhaus":
		provider = &providers.URLHausProvider{}
	case "malshare":
		provider = &providers.MalShareProvider{}
	case "bazaar":
		provider = &providers.BazaarProvider{}
	case "polyswarm":
		provider = &providers.PolySwarmProvider{}
	case "triage":
		provider = &providers.TriageProvider{}
	default:
		return nil
	}

	if err := provider.Initialize(cfg); err != nil {
		return nil
	}

	return provider
}

// buildQueryResponse builds API response from provider results
func (s *Server) buildQueryResponse(queryType, queryValue string, results map[string]*providers.QueryResult, providerCount int) (*QueryResponse, error) {
	response := &QueryResponse{
		QueryType:   queryType,
		QueryValue:  queryValue,
		Verdict:     "unknown",
		Score:       0,
		Providers:   make([]ProviderResult, 0),
		Indicators:  make([]IndicatorResult, 0),
		ProcessedAt: time.Now().UTC(),
	}

	maliciousCount := 0
	suspiciousCount := 0
	totalScore := 0.0
	validResults := 0

	for providerName, result := range results {
		providerResult := ProviderResult{
			Name:       providerName,
			DurationMs: result.Duration.Milliseconds(),
		}

		if result.Error != nil {
			providerResult.Status = "error"
			providerResult.Error = result.Error.Error()
		} else if result.Object != nil {
			providerResult.Status = "success"
			providerResult.Verdict = result.Object.Verdict
			providerResult.Score = result.Object.AggregatedScore

			validResults++
			totalScore += result.Object.AggregatedScore

			if result.Object.Verdict == "malicious" || result.Object.AggregatedScore >= 70 {
				maliciousCount++
			} else if result.Object.Verdict == "suspicious" || result.Object.AggregatedScore >= 40 {
				suspiciousCount++
			}

			// Add indicators
			for _, ind := range result.Object.Indicators {
				response.Indicators = append(response.Indicators, IndicatorResult{
					Type:       ind.Type,
					Value:      ind.Value,
					Confidence: ind.ConfidenceScore,
					Labels:     ind.Labels,
				})
			}

			// Add telemetry data
			if len(result.Object.TelemetrySyntheses) > 0 {
				tel := result.Object.TelemetrySyntheses[0]
				providerResult.Data = map[string]interface{}{
					"detections": tel.Detections,
					"total":      tel.TotalEngines,
					"signatures": tel.Signatures,
				}
			}
		} else {
			providerResult.Status = "not_found"
		}

		response.Providers = append(response.Providers, providerResult)
	}

	// Calculate overall verdict
	if validResults > 0 {
		response.Score = totalScore / float64(validResults)
		if maliciousCount > validResults/2 {
			response.Verdict = "malicious"
		} else if suspiciousCount > 0 {
			response.Verdict = "suspicious"
		} else if response.Score < 20 {
			response.Verdict = "benign"
		}
	}

	response.Metadata = map[string]interface{}{
		"providers_queried":  providerCount,
		"successful_queries": validResults,
		"malicious_count":    maliciousCount,
		"suspicious_count":   suspiciousCount,
	}

	response.DurationMs = time.Since(response.ProcessedAt).Milliseconds()

	return response, nil
}

// handleListProviders handles provider list requests
func (s *Server) handleListProviders(w http.ResponseWriter, r *http.Request) {
	configuredProviders := []string{}
	if s.vault != nil {
		configuredProviders = s.vault.ListCredentials()
	}

	allProviders := []map[string]interface{}{
		{"name": "virustotal", "type": "sandbox", "status": "available", "configured": contains(configuredProviders, "virustotal")},
		{"name": "hybrid-analysis", "type": "sandbox", "status": "available", "configured": contains(configuredProviders, "hybrid-analysis")},
		{"name": "alienvault", "type": "threat-feed", "status": "available", "configured": contains(configuredProviders, "alienvault")},
		{"name": "urlhaus", "type": "url-database", "status": "available", "configured": contains(configuredProviders, "urlhaus")},
		{"name": "malshare", "type": "repository", "status": "available", "configured": contains(configuredProviders, "malshare")},
		{"name": "bazaar", "type": "repository", "status": "available", "configured": contains(configuredProviders, "bazaar")},
		{"name": "polyswarm", "type": "decentralized", "status": "available", "configured": contains(configuredProviders, "polyswarm")},
		{"name": "triage", "type": "sandbox", "status": "available", "configured": contains(configuredProviders, "triage")},
	}

	s.writeJSON(w, http.StatusOK, Response{
		Success:   true,
		Data:      allProviders,
		Timestamp: time.Now().UTC(),
	})
}

// handleGetProvider handles single provider info requests
func (s *Server) handleGetProvider(w http.ResponseWriter, r *http.Request) {
	provider := r.URL.Path[len("/api/v1/providers/"):]
	if provider == "" {
		s.writeError(w, http.StatusBadRequest, "provider name required")
		return
	}

	providerInfo := map[string]interface{}{
		"name":    provider,
		"status":  "available",
		"version": "1.0.0",
	}

	s.writeJSON(w, http.StatusOK, Response{
		Success:   true,
		Data:      providerInfo,
		Timestamp: time.Now().UTC(),
	})
}

// handleBatchQuery handles batch query requests
func (s *Server) handleBatchQuery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var req struct {
		Queries []QueryRequest `json:"queries"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	results := make([]QueryResponse, 0, len(req.Queries))
	for _, q := range req.Queries {
		queryResp, err := s.executeQuery(q.Type, q.Value, q.Providers, q.Timeout)
		if err != nil {
			results = append(results, QueryResponse{
				QueryType:  q.Type,
				QueryValue: q.Value,
				Verdict:    "error",
				Metadata: map[string]interface{}{
					"error": err.Error(),
				},
			})
		} else {
			results = append(results, *queryResp)
		}
	}

	s.writeJSON(w, http.StatusOK, Response{
		Success:   true,
		Data:      map[string]interface{}{"results": results, "total": len(results)},
		Timestamp: time.Now().UTC(),
	})
}

// handleYaraScan handles YARA scan requests
func (s *Server) handleYaraScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var req struct {
		FilePath string `json:"file_path"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.FilePath == "" {
		s.writeError(w, http.StatusBadRequest, "file_path required")
		return
	}

	// Create scanner and scan
	scanner := yara.NewScanner(nil)
	result, err := scanner.ScanFile(req.FilePath)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	response := map[string]interface{}{
		"status":       "ok",
		"file_path":    req.FilePath,
		"file_size":    result.FileSize,
		"file_hash":    result.FileHash,
		"match_count":  result.MatchCount,
		"threat_level": result.ThreatLevel,
		"matches":      result.Matches,
		"duration_ms":  result.Duration.Milliseconds(),
	}

	s.writeJSON(w, http.StatusOK, Response{
		Success:   true,
		Data:      response,
		Timestamp: time.Now().UTC(),
	})
}

// handleAttackMap handles ATT&CK mapping requests
func (s *Server) handleAttackMap(w http.ResponseWriter, r *http.Request) {
	family := r.URL.Query().Get("family")
	if family == "" {
		s.writeError(w, http.StatusBadRequest, "family parameter required")
		return
	}

	mapper := attack.NewMapper()
	result := mapper.MapMalwareFamily(family)

	response := map[string]interface{}{
		"family":           family,
		"techniques":       result.Mappings,
		"tactic_summary":   result.TacticSummary,
		"threat_score":     result.ThreatScore,
		"techniques_count": len(result.Mappings),
	}

	if len(result.Mappings) == 0 {
		response["message"] = "No ATT&CK mapping found for this malware family. Try variations or check spelling."
	}

	s.writeJSON(w, http.StatusOK, Response{
		Success:   true,
		Data:      response,
		Timestamp: time.Now().UTC(),
	})
}

// handleEnrich handles enrichment requests
func (s *Server) handleEnrich(w http.ResponseWriter, r *http.Request) {
	ioc := r.URL.Query().Get("ioc")
	iocType := r.URL.Query().Get("type")
	if ioc == "" {
		s.writeError(w, http.StatusBadRequest, "ioc parameter required")
		return
	}
	if iocType == "" {
		iocType = "hash"
	}

	enricher := enrich.NewEnricher(nil)
	iocObj := &enrich.IOC{
		ID:         fmt.Sprintf("%s_%s", iocType, ioc),
		Type:       enrich.IndicatorType(iocType),
		Value:      ioc,
		Confidence: 100,
		Tags:       []string{"seed"},
		Sources:    []string{"api"},
	}

	result, err := enricher.Enrich(iocObj, 2)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	response := map[string]interface{}{
		"ioc":             ioc,
		"type":            iocType,
		"data_available":  result.DataAvailable,
		"threat_score":    result.ThreatScore,
		"statistics":      result.Statistics,
		"recommendations": result.Recommendations,
	}

	if !result.DataAvailable {
		response["message"] = result.WarningMessage
	}

	s.writeJSON(w, http.StatusOK, Response{
		Success:   true,
		Data:      response,
		Timestamp: time.Now().UTC(),
	})
}

// Helper functions
func (s *Server) writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	if s.config.EnableCORS {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
	}
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}

func (s *Server) writeError(w http.ResponseWriter, status int, message string) {
	s.writeJSON(w, status, Response{
		Success:   false,
		Error:     message,
		Timestamp: time.Now().UTC(),
	})
}

func contains(slice []string, item string) bool {
	for _, s := range slice {
		if s == item {
			return true
		}
	}
	return false
}

// CORS middleware
func CORSMiddleware() Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key")

			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// AuthMiddleware creates API key authentication middleware
func AuthMiddleware(apiKey string) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if apiKey == "" {
				next.ServeHTTP(w, r)
				return
			}

			key := r.Header.Get("X-API-Key")
			if key == "" {
				key = r.URL.Query().Get("api_key")
			}

			if key != apiKey {
				http.Error(w, `{"success":false,"error":"unauthorized"}`, http.StatusUnauthorized)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// Logging middleware
func LoggingMiddleware() Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			next.ServeHTTP(w, r)
			fmt.Printf("[API] %s %s %s %v\n", r.Method, r.URL.Path, r.RemoteAddr, time.Since(start))
		})
	}
}

// RateLimitMiddleware creates rate limiting middleware (per-IP token bucket)
func RateLimitMiddleware(requestsPerMinute int) Middleware {
	type bucket struct {
		tokens     float64
		lastRefill time.Time
	}
	buckets := make(map[string]*bucket)
	var mu sync.Mutex
	refillRate := float64(requestsPerMinute) / 60.0
	maxTokens := float64(requestsPerMinute) / 6 // 10-second burst

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := r.RemoteAddr
			if idx := strings.Index(ip, ":"); idx >= 0 {
				ip = ip[:idx]
			}

			mu.Lock()
			b, ok := buckets[ip]
			if !ok {
				b = &bucket{tokens: maxTokens, lastRefill: time.Now()}
				buckets[ip] = b
			}
			elapsed := time.Since(b.lastRefill).Seconds()
			b.tokens += elapsed * refillRate
			if b.tokens > maxTokens {
				b.tokens = maxTokens
			}
			b.lastRefill = time.Now()

			if b.tokens < 1 {
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusTooManyRequests)
				json.NewEncoder(w).Encode(Response{
					Success:   false,
					Error:     "rate limit exceeded",
					Timestamp: time.Now().UTC(),
				})
				return
			}
			b.tokens--
			mu.Unlock()

			next.ServeHTTP(w, r)
		})
	}
}
