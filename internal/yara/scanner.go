// Package yara implements YARA rule scanning and management
package yara

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// YaraRule represents a single YARA rule
type YaraRule struct {
	Name        string            `json:"name"`
	Namespace   string            `json:"namespace,omitempty"`
	Tags        []string          `json:"tags,omitempty"`
	Meta        map[string]string `json:"meta,omitempty"`
	Author      string            `json:"author,omitempty"`
	Description string            `json:"description,omitempty"`
	Hash        string            `json:"hash,omitempty"`
	CreatedAt   time.Time         `json:"created_at"`
	UpdatedAt   time.Time         `json:"updated_at"`
	Source      string            `json:"source,omitempty"` // file path or URL
	Raw         string            `json:"-"`                // Raw rule content
}

// ScanResult represents the result of scanning a file
type ScanResult struct {
	FilePath    string       `json:"file_path"`
	FileSize    int64        `json:"file_size"`
	FileHash    string       `json:"file_hash"`
	ScanTime    time.Time    `json:"scan_time"`
	Duration    time.Duration `json:"duration"`
	Matches     []RuleMatch  `json:"matches"`
	MatchCount  int          `json:"match_count"`
	ThreatLevel string       `json:"threat_level"` // none, low, medium, high, critical
}

// RuleMatch represents a single YARA rule match
type RuleMatch struct {
	RuleName    string            `json:"rule_name"`
	Namespace   string            `json:"namespace,omitempty"`
	Tags        []string          `json:"tags,omitempty"`
	Offset      int64             `json:"offset,omitempty"`
	Data        string            `json:"data,omitempty"`
	Meta        map[string]string `json:"meta,omitempty"`
	Confidence  float64           `json:"confidence"`
}

// RuleRepository represents a YARA rule source
type RuleRepository struct {
	Name        string `json:"name"`
	Type        string `json:"type"` // local, git, url
	Path        string `json:"path"`
	URL         string `json:"url,omitempty"`
	Branch      string `json:"branch,omitempty"`
	LastSync    time.Time `json:"last_sync"`
	RuleCount   int    `json:"rule_count"`
	Enabled     bool   `json:"enabled"`
}

// Scanner provides YARA scanning capabilities
type Scanner struct {
	rules      map[string]*YaraRule
	repos      []*RuleRepository
	mu         sync.RWMutex
	compiled   interface{} // Will hold compiled rules when using go-yara
	maxFileSize int64
	timeout    time.Duration
}

// ScannerConfig holds scanner configuration
type ScannerConfig struct {
	MaxFileSize int64         `json:"max_file_size"`
	Timeout     time.Duration `json:"timeout"`
	RuleDirs    []string      `json:"rule_dirs"`
}

// DefaultConfig returns sensible scanner defaults
func DefaultConfig() *ScannerConfig {
	return &ScannerConfig{
		MaxFileSize: 100 * 1024 * 1024, // 100MB
		Timeout:     60 * time.Second,
		RuleDirs:    []string{"~/.bonehound/yara/rules"},
	}
}

// NewScanner creates a new YARA scanner
func NewScanner(config *ScannerConfig) *Scanner {
	if config == nil {
		config = DefaultConfig()
	}

	s := &Scanner{
		rules:       make(map[string]*YaraRule),
		repos:       make([]*RuleRepository, 0),
		maxFileSize: config.MaxFileSize,
		timeout:     config.Timeout,
	}

	// Load rules from configured directories
	for _, dir := range config.RuleDirs {
		expanded := expandPath(dir)
		if err := s.LoadRulesFromDir(expanded); err != nil {
			// Log but don't fail - directory may not exist yet
		}
	}

	return s
}

// LoadRulesFromDir loads all YARA rules from a directory
func (s *Scanner) LoadRulesFromDir(dir string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := os.Stat(dir); os.IsNotExist(err) {
		return os.MkdirAll(dir, 0755)
	}

	return filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		if info.IsDir() {
			return nil
		}

		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".yar" && ext != ".yara" {
			return nil
		}

		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}

		rules, err := ParseRules(string(content), path)
		if err != nil {
			return fmt.Errorf("parsing %s: %w", path, err)
		}

		for _, rule := range rules {
			s.rules[rule.Name] = rule
		}

		return nil
	})
}

// ParseRules extracts YARA rules from content
func ParseRules(content, source string) ([]*YaraRule, error) {
	rules := make([]*YaraRule, 0)

	// Regex to extract rule name
	ruleNameRe := regexp.MustCompile(`(?m)^\s*rule\s+(\w+)`)
	// Regex to extract tags
	tagsRe := regexp.MustCompile(`:\s*([\w\s,]+)\s*{`)
	// Regex to extract meta values
	metaRe := regexp.MustCompile(`(\w+)\s*=\s*"([^"]*)"`)
	// Regex to extract author
	authorRe := regexp.MustCompile(`author\s*=\s*"([^"]*)"`)
	// Regex to extract description
	descRe := regexp.MustCompile(`description\s*=\s*"([^"]*)"`)

	matches := ruleNameRe.FindAllStringSubmatch(content, -1)
	for _, match := range matches {
		if len(match) < 2 {
			continue
		}

		rule := &YaraRule{
			Name:      match[1],
			CreatedAt: time.Now(),
			UpdatedAt: time.Now(),
			Source:    source,
			Raw:       content,
			Meta:      make(map[string]string),
		}

		// Extract tags
		if tagMatch := tagsRe.FindStringSubmatch(content); len(tagMatch) > 1 {
			tags := strings.Split(tagMatch[1], ",")
			for i, tag := range tags {
				tags[i] = strings.TrimSpace(tag)
			}
			rule.Tags = tags
		}

		// Extract meta
		if metaMatch := metaRe.FindAllStringSubmatch(content, -1); metaMatch != nil {
			for _, m := range metaMatch {
				if len(m) > 2 {
					rule.Meta[m[1]] = m[2]
				}
			}
		}

		// Extract author
		if authorMatch := authorRe.FindStringSubmatch(content); len(authorMatch) > 1 {
			rule.Author = authorMatch[1]
		}

		// Extract description
		if descMatch := descRe.FindStringSubmatch(content); len(descMatch) > 1 {
			rule.Description = descMatch[1]
		}

		rules = append(rules, rule)
	}

	return rules, nil
}

// ScanFile scans a file with loaded YARA rules
func (s *Scanner) ScanFile(filePath string) (*ScanResult, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	startTime := time.Now()
	result := &ScanResult{
		FilePath: filePath,
		ScanTime: startTime,
		Matches:  make([]RuleMatch, 0),
	}

	// Get file info
	info, err := os.Stat(filePath)
	if err != nil {
		return nil, fmt.Errorf("stat file: %w", err)
	}

	result.FileSize = info.Size()

	// Check file size limit
	if result.FileSize > s.maxFileSize {
		return nil, fmt.Errorf("file size %d exceeds maximum %d", result.FileSize, s.maxFileSize)
	}

	// Read file content
	content, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("read file: %w", err)
	}

	// Calculate file hash
	result.FileHash = calculateHash(content)

	// Scan with each rule (simplified pattern matching)
	// In production, this would use the actual YARA C library via go-yara
	for _, rule := range s.rules {
		matches := s.matchRule(rule, content)
		for _, m := range matches {
			result.Matches = append(result.Matches, m)
		}
	}

	result.MatchCount = len(result.Matches)
	result.Duration = time.Since(startTime)
	result.ThreatLevel = s.calculateThreatLevel(result.Matches)

	return result, nil
}

// matchRule performs pattern matching for a rule (simplified)
func (s *Scanner) matchRule(rule *YaraRule, content []byte) []RuleMatch {
	matches := make([]RuleMatch, 0)

	// Extract strings from rule
	stringRe := regexp.MustCompile(`\$[\w]+\s*=\s*"([^"]+)"`)
	hexRe := regexp.MustCompile(`\$[\w]+\s*=\s*\{([^}]+)\}`)
	regexRe := regexp.MustCompile(`\$[\w]+\s*=\s*/([^/]+)/`)

	// Check string matches
	for _, match := range stringRe.FindAllStringSubmatch(rule.Raw, -1) {
		if len(match) < 2 {
			continue
		}
		pattern := []byte(match[1])
		if idx := findBytes(content, pattern); idx >= 0 {
			matches = append(matches, RuleMatch{
				RuleName:   rule.Name,
				Tags:       rule.Tags,
				Offset:     int64(idx),
				Meta:       rule.Meta,
				Confidence: 80,
			})
		}
	}

	// Check hex patterns
	for _, match := range hexRe.FindAllStringSubmatch(rule.Raw, -1) {
		if len(match) < 2 {
			continue
		}
		// Simplified hex matching - in production would parse hex properly
		hexPattern := strings.ReplaceAll(match[1], " ", "")
		if len(hexPattern) > 0 {
			// Mark as potential match for hex patterns
			matches = append(matches, RuleMatch{
				RuleName:   rule.Name,
				Tags:       rule.Tags,
				Meta:       rule.Meta,
				Confidence: 70,
			})
		}
	}

	// Check regex patterns
	for _, match := range regexRe.FindAllStringSubmatch(rule.Raw, -1) {
		if len(match) < 2 {
			continue
		}
		re, err := regexp.Compile(match[1])
		if err != nil {
			continue
		}
		if re.Match(content) {
			matches = append(matches, RuleMatch{
				RuleName:   rule.Name,
				Tags:       rule.Tags,
				Meta:       rule.Meta,
				Confidence: 85,
			})
		}
	}

	return matches
}

// calculateThreatLevel determines threat level based on matches
func (s *Scanner) calculateThreatLevel(matches []RuleMatch) string {
	if len(matches) == 0 {
		return "none"
	}

	// Check for critical tags
	criticalTags := []string{"ransomware", "apt", "trojan", "backdoor", "rootkit"}
	highTags := []string{"infostealer", "downloader", "dropper", "keylogger"}
	mediumTags := []string{"suspicious", "packed", "obfuscated"}

	hasCritical := false
	hasHigh := false
	hasMedium := false

	for _, match := range matches {
		for _, tag := range match.Tags {
			tagLower := strings.ToLower(tag)
			for _, ct := range criticalTags {
				if strings.Contains(tagLower, ct) {
					hasCritical = true
				}
			}
			for _, ht := range highTags {
				if strings.Contains(tagLower, ht) {
					hasHigh = true
				}
			}
			for _, mt := range mediumTags {
				if strings.Contains(tagLower, mt) {
					hasMedium = true
				}
			}
		}
	}

	if hasCritical || len(matches) >= 5 {
		return "critical"
	}
	if hasHigh || len(matches) >= 3 {
		return "high"
	}
	if hasMedium || len(matches) >= 2 {
		return "medium"
	}
	return "low"
}

// AddRule adds a new rule to the scanner
func (s *Scanner) AddRule(rule *YaraRule) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.rules[rule.Name]; exists {
		return fmt.Errorf("rule %s already exists", rule.Name)
	}

	rule.CreatedAt = time.Now()
	rule.UpdatedAt = time.Now()
	s.rules[rule.Name] = rule
	return nil
}

// RemoveRule removes a rule from the scanner
func (s *Scanner) RemoveRule(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.rules[name]; !exists {
		return fmt.Errorf("rule %s not found", name)
	}

	delete(s.rules, name)
	return nil
}

// GetRule returns a specific rule
func (s *Scanner) GetRule(name string) (*YaraRule, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	rule, exists := s.rules[name]
	if !exists {
		return nil, fmt.Errorf("rule %s not found", name)
	}

	return rule, nil
}

// ListRules returns all loaded rules
func (s *Scanner) ListRules() []*YaraRule {
	s.mu.RLock()
	defer s.mu.RUnlock()

	rules := make([]*YaraRule, 0, len(s.rules))
	for _, rule := range s.rules {
		rules = append(rules, rule)
	}
	return rules
}

// RuleCount returns the number of loaded rules
func (s *Scanner) RuleCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.rules)
}

// AddRepository adds a rule repository
func (s *Scanner) AddRepository(repo *RuleRepository) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.repos = append(s.repos, repo)
}

// ListRepositories returns all configured repositories
func (s *Scanner) ListRepositories() []*RuleRepository {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.repos
}

// ScanDirectory scans all files in a directory
func (s *Scanner) ScanDirectory(dir string, recursive bool) ([]*ScanResult, error) {
	results := make([]*ScanResult, 0)

	var walkErr error
	filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		if info.IsDir() {
			if !recursive && path != dir {
				return filepath.SkipDir
			}
			return nil
		}

		result, err := s.ScanFile(path)
		if err != nil {
			walkErr = err
			return nil
		}

		if result.MatchCount > 0 {
			results = append(results, result)
		}

		return nil
	})

	return results, walkErr
}

// Helper functions
func expandPath(path string) string {
	if strings.HasPrefix(path, "~") {
		home, _ := os.UserHomeDir()
		return filepath.Join(home, path[1:])
	}
	return path
}

func calculateHash(data []byte) string {
	// Simple hash for identification - in production use proper crypto hash
	sum := uint64(0)
	for _, b := range data {
		sum = sum*31 + uint64(b)
	}
	return fmt.Sprintf("%016x", sum)
}

func findBytes(haystack, needle []byte) int {
	if len(needle) == 0 {
		return 0
	}
	for i := 0; i <= len(haystack)-len(needle); i++ {
		if string(haystack[i:i+len(needle)]) == string(needle) {
			return i
		}
	}
	return -1
}
