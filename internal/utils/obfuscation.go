// Package utils implements identity obfuscation and stealth utilities
package utils

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"net/http"
	"time"
)

// UserAgentRotator provides randomized browser signatures
type UserAgentRotator struct {
	signatures []string
	lastIndex  int
	lastRotate time.Time
	rotateInterval time.Duration
}

// HeaderProfile represents a complete browser header set
type HeaderProfile struct {
	UserAgent      string            `json:"user_agent"`
	Accept         string            `json:"accept"`
	AcceptLanguage string            `json:"accept_language"`
	AcceptEncoding string            `json:"accept_encoding"`
	Connection     string            `json:"connection"`
	Upgrade        string            `json:"upgrade_insecure_requests,omitempty"`
	SecFetch       map[string]string `json:"sec_fetch,omitempty"`
}

// Common browser user agents for rotation
var browserUserAgents = []string{
	// Chrome Windows
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/118.0.0.0 Safari/537.36",
	
	// Firefox Windows
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:120.0) Gecko/20100101 Firefox/120.0",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:119.0) Gecko/20100101 Firefox/119.0",
	
	// Safari macOS
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
	
	// Edge Windows
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36 Edg/119.0.0.0",
	
	// Chrome Linux
	"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
	"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36",
	
	// Chrome Android
	"Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.6099.43 Mobile Safari/537.36",
	"Mozilla/5.0 (Linux; Android 13; Pixel 7 Pro) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.6099.43 Mobile Safari/537.36",
}

// Header profiles matching browser signatures
var headerProfiles = []HeaderProfile{
	{
		UserAgent:      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
		Accept:         "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8",
		AcceptLanguage: "en-US,en;q=0.9",
		AcceptEncoding: "gzip, deflate, br",
		Connection:     "keep-alive",
		Upgrade:        "1",
		SecFetch: map[string]string{
			"Dest":  "document",
			"Mode":  "navigate",
			"Site":  "none",
			"User":  "?1",
		},
	},
	{
		UserAgent:      "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
		Accept:         "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
		AcceptLanguage: "en-US,en;q=0.5",
		AcceptEncoding: "gzip, deflate, br",
		Connection:     "keep-alive",
		Upgrade:        "1",
	},
	{
		UserAgent:      "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
		Accept:         "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
		AcceptLanguage: "en-US,en;q=0.9",
		AcceptEncoding: "gzip, deflate, br",
		Connection:     "keep-alive",
	},
}

// NewUserAgentRotator creates a new rotator
func NewUserAgentRotator(interval time.Duration) *UserAgentRotator {
	return &UserAgentRotator{
		signatures:     browserUserAgents,
		lastIndex:      -1,
		lastRotate:     time.Now(),
		rotateInterval: interval,
	}
}

// GetRandom returns a random user agent
func (r *UserAgentRotator) GetRandom() string {
	n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(r.signatures))))
	return r.signatures[n.Int64()]
}

// GetNext returns the next user agent in rotation
func (r *UserAgentRotator) GetNext() string {
	if time.Since(r.lastRotate) > r.rotateInterval {
		r.lastIndex = (r.lastIndex + 1) % len(r.signatures)
		r.lastRotate = time.Now()
	} else if r.lastIndex == -1 {
		r.lastIndex = 0
	}
	return r.signatures[r.lastIndex]
}

// GetProfile returns a complete header profile
func GetProfile(index int) HeaderProfile {
	if index < 0 || index >= len(headerProfiles) {
		n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(headerProfiles))))
		index = int(n.Int64())
	}
	return headerProfiles[index]
}

// GetRandomProfile returns a random header profile
func GetRandomProfile() HeaderProfile {
	return GetProfile(-1)
}

// ApplyHeaders applies browser-like headers to HTTP request
func ApplyHeaders(req *http.Request, profile HeaderProfile) {
	req.Header.Set("User-Agent", profile.UserAgent)
	req.Header.Set("Accept", profile.Accept)
	req.Header.Set("Accept-Language", profile.AcceptLanguage)
	req.Header.Set("Accept-Encoding", profile.AcceptEncoding)
	req.Header.Set("Connection", profile.Connection)
	
	if profile.Upgrade != "" {
		req.Header.Set("Upgrade-Insecure-Requests", profile.Upgrade)
	}
	
	for key, value := range profile.SecFetch {
		req.Header.Set(fmt.Sprintf("Sec-Fetch-%s", key), value)
	}
}

// RandomizeHeaders applies randomized headers to request
func RandomizeHeaders(req *http.Request) {
	profile := GetRandomProfile()
	ApplyHeaders(req, profile)
}

// GenerateRequestID creates unique request identifier
func GenerateRequestID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}

// FingerprintJitter adds small variations to avoid pattern detection
func FingerprintJitter(baseValue string, variance int) string {
	// Add subtle variations to avoid fingerprinting
	n, _ := rand.Int(rand.Reader, big.NewInt(int64(variance)))
	return fmt.Sprintf("%s-j%d", baseValue, int(n.Int64()))
}

// TimeObfuscate returns time with small random offset
func TimeObfuscate(t time.Time, maxOffsetSeconds int) time.Time {
	n, _ := rand.Int(rand.Reader, big.NewInt(int64(maxOffsetSeconds*2)))
	offset := int(n.Int64()) - maxOffsetSeconds
	return t.Add(time.Duration(offset) * time.Second)
}
