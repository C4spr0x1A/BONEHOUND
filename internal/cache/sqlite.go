// Package cache implements SQLite-based response caching
package cache

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/c4spr0x1a/bonehound/internal/providers"
	"github.com/c4spr0x1a/bonehound/internal/schema"
	_ "github.com/mattn/go-sqlite3"
)

// CacheEntry represents a cached query result
type CacheEntry struct {
	ID           int64     `json:"id"`
	CacheKey     string    `json:"cache_key"`
	Provider     string    `json:"provider"`
	QueryType    string    `json:"query_type"`
	QueryValue   string    `json:"query_value"`
	ResponseData []byte    `json:"response_data"`
	StatusCode   int       `json:"status_code"`
	Headers      string    `json:"headers"`
	CreatedAt    time.Time `json:"created_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	HitCount     int       `json:"hit_count"`
	LastHitAt    time.Time `json:"last_hit_at"`
	CreditsSaved int       `json:"credits_saved"`
}

// CacheConfig holds cache configuration
type CacheConfig struct {
	DatabasePath    string        `json:"database_path"`
	DefaultTTL      time.Duration `json:"default_ttl"`
	MaxEntries      int           `json:"max_entries"`
	CleanupInterval time.Duration `json:"cleanup_interval"`
	Enabled         bool          `json:"enabled"`
}

// Cache manages SQLite-backed response caching
type Cache struct {
	db       *sql.DB
	config   *CacheConfig
	stopChan chan struct{}
}

// DefaultConfig returns sensible cache defaults
func DefaultConfig() *CacheConfig {
	return &CacheConfig{
		DatabasePath:    "~/.bonehound/cache.db",
		DefaultTTL:      24 * time.Hour,
		MaxEntries:      10000,
		CleanupInterval: 1 * time.Hour,
		Enabled:         true,
	}
}

// NewCache creates a new cache instance
func NewCache(config *CacheConfig) (*Cache, error) {
	if config == nil {
		config = DefaultConfig()
	}

	if !config.Enabled {
		return &Cache{config: config}, nil
	}

	db, err := sql.Open("sqlite3", config.DatabasePath)
	if err != nil {
		return nil, err
	}

	cache := &Cache{
		db:       db,
		config:   config,
		stopChan: make(chan struct{}),
	}

	if err := cache.initSchema(); err != nil {
		return nil, err
	}

	go cache.cleanupLoop()
	return cache, nil
}

// initSchema creates the cache table structure
func (c *Cache) initSchema() error {
	schema := `
	CREATE TABLE IF NOT EXISTS cache_entries (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		cache_key TEXT UNIQUE NOT NULL,
		provider TEXT NOT NULL,
		query_type TEXT NOT NULL,
		query_value TEXT NOT NULL,
		response_data BLOB NOT NULL,
		status_code INTEGER DEFAULT 200,
		headers TEXT,
		created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		expires_at TIMESTAMP NOT NULL,
		hit_count INTEGER DEFAULT 0,
		last_hit_at TIMESTAMP,
		credits_saved INTEGER DEFAULT 1
	);

	CREATE INDEX IF NOT EXISTS idx_cache_key ON cache_entries(cache_key);
	CREATE INDEX IF NOT EXISTS idx_provider ON cache_entries(provider);
	CREATE INDEX IF NOT EXISTS idx_expires_at ON cache_entries(expires_at);
	CREATE INDEX IF NOT EXISTS idx_query_value ON cache_entries(query_value);
	`

	_, err := c.db.Exec(schema)
	return err
}

// cleanupLoop periodically removes expired entries
func (c *Cache) cleanupLoop() {
	ticker := time.NewTicker(c.config.CleanupInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			c.CleanupExpired()
			c.TrimOldest()
		case <-c.stopChan:
			return
		}
	}
}

// GenerateKey creates a unique cache key
func GenerateKey(provider, queryType, queryValue string) string {
	return fmt.Sprintf("%s:%s:%s", provider, queryType, queryValue)
}

// Get retrieves a cached response
func (c *Cache) Get(key string) (*CacheEntry, error) {
	if !c.config.Enabled {
		return nil, ErrCacheDisabled
	}

	query := `
		SELECT id, cache_key, provider, query_type, query_value, 
		       response_data, status_code, headers, created_at, 
		       expires_at, hit_count, last_hit_at, credits_saved
		FROM cache_entries
		WHERE cache_key = ? AND expires_at > ?
	`

	row := c.db.QueryRow(query, key, time.Now())

	entry := &CacheEntry{}
	var createdAt, expiresAt, lastHitAt sql.NullTime

	err := row.Scan(
		&entry.ID, &entry.CacheKey, &entry.Provider, &entry.QueryType,
		&entry.QueryValue, &entry.ResponseData, &entry.StatusCode,
		&entry.Headers, &createdAt, &expiresAt, &entry.HitCount,
		&lastHitAt, &entry.CreditsSaved,
	)

	if err == sql.ErrNoRows {
		return nil, ErrCacheMiss
	}
	if err != nil {
		return nil, err
	}

	entry.CreatedAt = createdAt.Time
	entry.ExpiresAt = expiresAt.Time
	if lastHitAt.Valid {
		entry.LastHitAt = lastHitAt.Time
	}

	// Update hit statistics
	c.updateHit(entry.ID)

	return entry, nil
}

// Set stores a response in the cache
func (c *Cache) Set(entry *CacheEntry) error {
	if !c.config.Enabled {
		return ErrCacheDisabled
	}

	if entry.ExpiresAt.IsZero() {
		entry.ExpiresAt = time.Now().Add(c.config.DefaultTTL)
	}

	query := `
		INSERT OR REPLACE INTO cache_entries 
		(cache_key, provider, query_type, query_value, response_data, 
		 status_code, headers, created_at, expires_at, hit_count, credits_saved)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`

	_, err := c.db.Exec(
		query, entry.CacheKey, entry.Provider, entry.QueryType,
		entry.QueryValue, entry.ResponseData, entry.StatusCode,
		entry.Headers, time.Now(), entry.ExpiresAt, entry.HitCount,
		entry.CreditsSaved,
	)

	return err
}

// SetQueryResult caches a provider query result
func (c *Cache) SetQueryResult(result *providers.QueryResult, ttl time.Duration) error {
	if result.Object == nil {
		return nil
	}

	responseData, err := result.Object.MarshalSafe()
	if err != nil {
		return err
	}

	key := GenerateKey(result.Provider, result.Request.QueryType, result.Request.QueryValue)

	entry := &CacheEntry{
		CacheKey:     key,
		Provider:     result.Provider,
		QueryType:    result.Request.QueryType,
		QueryValue:   result.Request.QueryValue,
		ResponseData: responseData,
		StatusCode:   200,
		Headers:      "{}",
		CreatedAt:    time.Now(),
		ExpiresAt:    time.Now().Add(ttl),
		HitCount:     0,
		CreditsSaved: 1,
	}

	return c.Set(entry)
}

// GetQueryResult retrieves a cached query result
func (c *Cache) GetQueryResult(key string) (*providers.QueryResult, error) {
	entry, err := c.Get(key)
	if err != nil {
		return nil, err
	}

	var uto schema.UniversalThreatObject
	if err := json.Unmarshal(entry.ResponseData, &uto); err != nil {
		return nil, err
	}

	return &providers.QueryResult{
		Provider:  entry.Provider,
		Object:    &uto,
		CacheHit:  true,
		CreditsUsed: 0,
	}, nil
}

// updateHit increments hit counter
func (c *Cache) updateHit(id int64) {
	query := `
		UPDATE cache_entries 
		SET hit_count = hit_count + 1, last_hit_at = ?
		WHERE id = ?
	`
	c.db.Exec(query, time.Now(), id)
}

// CleanupExpired removes expired entries
func (c *Cache) CleanupExpired() (int64, error) {
	query := `DELETE FROM cache_entries WHERE expires_at <= ?`
	result, err := c.db.Exec(query, time.Now())
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// TrimOldest removes oldest entries if over capacity
func (c *Cache) TrimOldest() (int64, error) {
	query := `
		DELETE FROM cache_entries 
		WHERE id IN (
			SELECT id FROM cache_entries 
			ORDER BY created_at DESC 
			LIMIT -1 OFFSET ?
		)
	`
	result, err := c.db.Exec(query, c.config.MaxEntries)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// Count returns total cached entries
func (c *Cache) Count() (int64, error) {
	var count int64
	err := c.db.QueryRow("SELECT COUNT(*) FROM cache_entries").Scan(&count)
	return count, err
}

// Stats returns cache statistics
type CacheStats struct {
	TotalEntries   int64 `json:"total_entries"`
	HitCount       int64 `json:"hit_count"`
	MissCount      int64 `json:"miss_count"`
	ExpiredCount   int64 `json:"expired_count"`
	CreditsSaved   int64 `json:"credits_saved"`
	AverageHitRate float64 `json:"average_hit_rate"`
}

// GetStats returns current cache statistics
func (c *Cache) GetStats() (*CacheStats, error) {
	stats := &CacheStats{}

	queries := []struct {
		query string
		dest  interface{}
	}{
		{"SELECT COUNT(*) FROM cache_entries", &stats.TotalEntries},
		{"SELECT COALESCE(SUM(hit_count), 0) FROM cache_entries", &stats.HitCount},
		{"SELECT COALESCE(SUM(credits_saved), 0) FROM cache_entries", &stats.CreditsSaved},
	}

	for _, q := range queries {
		if err := c.db.QueryRow(q.query).Scan(q.dest); err != nil {
			return nil, err
		}
	}

	if stats.TotalEntries > 0 {
		stats.AverageHitRate = float64(stats.HitCount) / float64(stats.TotalEntries)
	}

	return stats, nil
}

// Close shuts down the cache
func (c *Cache) Close() error {
	if !c.config.Enabled {
		return nil
	}

	close(c.stopChan)
	return c.db.Close()
}

// Cache errors
type CacheError struct {
	Code    string
	Message string
}

func (e *CacheError) Error() string {
	return e.Message
}

var (
	ErrCacheDisabled = &CacheError{Code: "CACHE_001", Message: "cache is disabled"}
	ErrCacheMiss     = &CacheError{Code: "CACHE_002", Message: "cache miss"}
)
