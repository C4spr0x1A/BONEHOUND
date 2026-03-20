// Package ratelimit implements intelligent rate limiting with adaptive backoff
package ratelimit

import (
	"math"
	"math/rand"
	"sync"
	"time"
)

// TokenBucket implements token bucket rate limiting
type TokenBucket struct {
	tokens     float64
	maxTokens  float64
	refillRate float64 // tokens per second
	lastRefill time.Time
	mu         sync.Mutex
}

// BackoffStrategy defines exponential backoff with jitter
type BackoffStrategy struct {
	baseDelay   time.Duration
	maxDelay    time.Duration
	multiplier  float64
	jitter      float64
	attempt     int
	mu          sync.Mutex
}

// RateLimiter manages per-provider rate limits
type RateLimiter struct {
	buckets    map[string]*TokenBucket
	strategies map[string]*BackoffStrategy
	configs    map[string]*ProviderConfig
	mu         sync.RWMutex
}

// ProviderConfig holds rate limit configuration per provider
type ProviderConfig struct {
	RequestsPerMinute int           `json:"requests_per_minute"`
	RequestsPerDay    int           `json:"requests_per_day"`
	BurstSize         int           `json:"burst_size"`
	BaseDelay         time.Duration `json:"base_delay"`
	MaxDelay          time.Duration `json:"max_delay"`
	Multiplier        float64       `json:"multiplier"`
	JitterPercent     float64       `json:"jitter_percent"`
}

// DefaultProviderConfigs provides sensible defaults for known providers
var DefaultProviderConfigs = map[string]*ProviderConfig{
	"virustotal": {
		RequestsPerMinute: 4,
		RequestsPerDay:    500,
		BurstSize:         1,
		BaseDelay:         15 * time.Second,
		MaxDelay:          5 * time.Minute,
		Multiplier:        2.0,
		JitterPercent:     0.1,
	},
	"hybrid-analysis": {
		RequestsPerMinute: 10,
		RequestsPerDay:    200,
		BurstSize:         2,
		BaseDelay:         6 * time.Second,
		MaxDelay:          2 * time.Minute,
		Multiplier:        2.0,
		JitterPercent:     0.15,
	},
	"polyswarm": {
		RequestsPerMinute: 10,
		RequestsPerDay:    1000,
		BurstSize:         5,
		BaseDelay:         1 * time.Second,
		MaxDelay:          30 * time.Second,
		Multiplier:        1.5,
		JitterPercent:     0.2,
	},
	"urlhaus": {
		RequestsPerMinute: 30,
		RequestsPerDay:    10000,
		BurstSize:         10,
		BaseDelay:         500 * time.Millisecond,
		MaxDelay:          10 * time.Second,
		Multiplier:        1.5,
		JitterPercent:     0.1,
	},
	"malshare": {
		RequestsPerMinute: 5,
		RequestsPerDay:    100,
		BurstSize:         1,
		BaseDelay:         12 * time.Second,
		MaxDelay:          3 * time.Minute,
		Multiplier:        2.0,
		JitterPercent:     0.1,
	},
	"alienvault": {
		RequestsPerMinute: 20,
		RequestsPerDay:    5000,
		BurstSize:         5,
		BaseDelay:         3 * time.Second,
		MaxDelay:          1 * time.Minute,
		Multiplier:        1.5,
		JitterPercent:     0.15,
	},
	"malpedia": {
		RequestsPerMinute: 6,
		RequestsPerDay:    1000,
		BurstSize:         2,
		BaseDelay:         10 * time.Second,
		MaxDelay:          2 * time.Minute,
		Multiplier:        2.0,
		JitterPercent:     0.1,
	},
	"triage": {
		RequestsPerMinute: 30,
		RequestsPerDay:    500,
		BurstSize:         5,
		BaseDelay:         2 * time.Second,
		MaxDelay:          30 * time.Second,
		Multiplier:        1.5,
		JitterPercent:     0.2,
	},
	"bazaar": {
		RequestsPerMinute: 30,
		RequestsPerDay:    10000,
		BurstSize:         10,
		BaseDelay:         500 * time.Millisecond,
		MaxDelay:          10 * time.Second,
		Multiplier:        1.5,
		JitterPercent:     0.1,
	},
	"threatfox": {
		RequestsPerMinute: 30,
		RequestsPerDay:    10000,
		BurstSize:         10,
		BaseDelay:         500 * time.Millisecond,
		MaxDelay:          10 * time.Second,
		Multiplier:        1.5,
		JitterPercent:     0.1,
	},
	"default": {
		RequestsPerMinute: 10,
		RequestsPerDay:    1000,
		BurstSize:         2,
		BaseDelay:         6 * time.Second,
		MaxDelay:          1 * time.Minute,
		Multiplier:        2.0,
		JitterPercent:     0.15,
	},
}

// NewTokenBucket creates a token bucket rate limiter
func NewTokenBucket(maxTokens, refillRate float64) *TokenBucket {
	return &TokenBucket{
		tokens:     maxTokens,
		maxTokens:  maxTokens,
		refillRate: refillRate,
		lastRefill: time.Now(),
	}
}

// Allow checks if a request can proceed
func (tb *TokenBucket) Allow() bool {
	tb.mu.Lock()
	defer tb.mu.Unlock()

	now := time.Now()
	elapsed := now.Sub(tb.lastRefill).Seconds()
	tb.tokens = math.Min(tb.maxTokens, tb.tokens+elapsed*tb.refillRate)
	tb.lastRefill = now

	if tb.tokens >= 1 {
		tb.tokens--
		return true
	}
	return false
}

// WaitTime returns duration until next token available
func (tb *TokenBucket) WaitTime() time.Duration {
	tb.mu.Lock()
	defer tb.mu.Unlock()

	if tb.tokens >= 1 {
		return 0
	}

	tokensNeeded := 1 - tb.tokens
	return time.Duration(tokensNeeded/tb.refillRate*1000) * time.Millisecond
}

// NewBackoffStrategy creates exponential backoff with jitter
func NewBackoffStrategy(base, max time.Duration, multiplier, jitter float64) *BackoffStrategy {
	return &BackoffStrategy{
		baseDelay:  base,
		maxDelay:   max,
		multiplier: multiplier,
		jitter:     jitter,
		attempt:    0,
	}
}

// NextDelay calculates next backoff duration with jitter
func (bs *BackoffStrategy) NextDelay() time.Duration {
	bs.mu.Lock()
	defer bs.mu.Unlock()

	bs.attempt++

	if bs.attempt == 1 {
		return bs.baseDelay
	}

	delay := float64(bs.baseDelay) * math.Pow(bs.multiplier, float64(bs.attempt-1))
	delay = math.Min(delay, float64(bs.maxDelay))

	// Add jitter
	jitterRange := delay * bs.jitter
	jitter := (rand.Float64() * 2 - 1) * jitterRange
	delay += jitter

	return time.Duration(delay)
}

// Reset clears backoff state
func (bs *BackoffStrategy) Reset() {
	bs.mu.Lock()
	defer bs.mu.Unlock()
	bs.attempt = 0
}

// Attempt returns current attempt number
func (bs *BackoffStrategy) Attempt() int {
	bs.mu.Lock()
	defer bs.mu.Unlock()
	return bs.attempt
}

// NewRateLimiter creates a rate limiter for multiple providers
func NewRateLimiter() *RateLimiter {
	rl := &RateLimiter{
		buckets:    make(map[string]*TokenBucket),
		strategies: make(map[string]*BackoffStrategy),
		configs:    make(map[string]*ProviderConfig),
	}

	// Initialize with defaults
	for provider, cfg := range DefaultProviderConfigs {
		rl.RegisterProvider(provider, cfg)
	}

	return rl
}

// RegisterProvider configures rate limiting for a provider
func (rl *RateLimiter) RegisterProvider(name string, cfg *ProviderConfig) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	rl.configs[name] = cfg

	burst := float64(cfg.BurstSize)
	refillRate := float64(cfg.RequestsPerMinute) / 60.0

	rl.buckets[name] = NewTokenBucket(burst, refillRate)
	rl.strategies[name] = NewBackoffStrategy(
		cfg.BaseDelay,
		cfg.MaxDelay,
		cfg.Multiplier,
		cfg.JitterPercent,
	)
}

// Acquire attempts to acquire a rate limit token
func (rl *RateLimiter) Acquire(provider string) (bool, time.Duration) {
	rl.mu.RLock()
	bucket, exists := rl.buckets[provider]
	if !exists {
		// Use default config
		bucket = rl.buckets["default"]
	}
	rl.mu.RUnlock()

	if bucket.Allow() {
		return true, 0
	}

	return false, bucket.WaitTime()
}

// Backoff returns the next backoff duration for a provider
func (rl *RateLimiter) Backoff(provider string) time.Duration {
	rl.mu.RLock()
	strategy, exists := rl.strategies[provider]
	if !exists {
		strategy = rl.strategies["default"]
	}
	rl.mu.RUnlock()

	return strategy.NextDelay()
}

// ResetBackoff clears backoff for a provider
func (rl *RateLimiter) ResetBackoff(provider string) {
	rl.mu.RLock()
	strategy, exists := rl.strategies[provider]
	rl.mu.RUnlock()

	if exists {
		strategy.Reset()
	}
}

// GetConfig returns configuration for a provider
func (rl *RateLimiter) GetConfig(provider string) *ProviderConfig {
	rl.mu.RLock()
	defer rl.mu.RUnlock()

	if cfg, exists := rl.configs[provider]; exists {
		return cfg
	}
	return rl.configs["default"]
}

// WaitForToken blocks until a token is available or timeout
func (rl *RateLimiter) WaitForToken(provider string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)

	for time.Now().Before(deadline) {
		if allowed, waitTime := rl.Acquire(provider); allowed {
			return true
		} else {
			sleepTime := waitTime
			if sleepTime > 100*time.Millisecond {
				sleepTime = 100 * time.Millisecond
			}
			time.Sleep(sleepTime)
		}
	}

	return false
}
