// Package alert implements real-time alerting and notification system with SQLite persistence
package alert

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

// AlertLevel represents alert severity
type AlertLevel string

const (
	LevelCritical AlertLevel = "critical"
	LevelHigh     AlertLevel = "high"
	LevelMedium   AlertLevel = "medium"
	LevelLow      AlertLevel = "low"
	LevelInfo     AlertLevel = "info"
)

// Alert represents a security alert
type Alert struct {
	ID             int64                  `json:"id"`
	Title          string                 `json:"title"`
	Description    string                 `json:"description"`
	Level          AlertLevel             `json:"level"`
	Source         string                 `json:"source"`
	Indicator      string                 `json:"indicator"`
	IndicatorType  string                 `json:"indicator_type"`
	Score          float64                `json:"score"`
	Tags           []string               `json:"tags"`
	Metadata       map[string]interface{} `json:"metadata,omitempty"`
	CreatedAt      time.Time              `json:"created_at"`
	Acknowledged   bool                   `json:"acknowledged"`
	AcknowledgedBy string                 `json:"acknowledged_by,omitempty"`
	AcknowledgedAt time.Time              `json:"acknowledged_at,omitempty"`
}

// AlertRule defines conditions for triggering alerts
type AlertRule struct {
	ID            string      `json:"id"`
	Name          string      `json:"name"`
	Description   string      `json:"description"`
	Enabled       bool        `json:"enabled"`
	Conditions    []Condition `json:"conditions"`
	Actions       []Action    `json:"actions"`
	Throttle      int64       `json:"throttle"` // Minimum time between alerts in seconds
	LastTriggered time.Time   `json:"last_triggered"`
}

// Condition defines an alert condition
type Condition struct {
	Field    string      `json:"field"`
	Operator string      `json:"operator"` // eq, ne, gt, lt, gte, lte, contains, matches
	Value    interface{} `json:"value"`
}

// Action defines an alert action
type Action struct {
	Type       string            `json:"type"` // webhook, email, slack, teams, syslog
	Config     map[string]string `json:"config"`
	RetryCount int               `json:"retry_count"`
	Timeout    int64             `json:"timeout"`
}

// AlertConfig holds alerting configuration
type AlertConfig struct {
	Enabled          bool         `json:"enabled"`
	DatabasePath     string       `json:"database_path"`
	Rules            []*AlertRule `json:"rules"`
	DefaultActions   []Action     `json:"default_actions"`
	ThrottleWindow   int64        `json:"throttle_window"` // seconds
	MaxAlertsPerHour int          `json:"max_alerts_per_hour"`
}

// DefaultAlertConfig returns default alerting configuration
func DefaultAlertConfig() *AlertConfig {
	home, _ := os.UserHomeDir()
	return &AlertConfig{
		Enabled:          true,
		DatabasePath:     home + "/.bonehound/alerts.db",
		ThrottleWindow:   300, // 5 minutes
		MaxAlertsPerHour: 100,
		Rules:            make([]*AlertRule, 0),
		DefaultActions:   make([]Action, 0),
	}
}

// Manager handles alert generation and dispatch
type Manager struct {
	config    *AlertConfig
	db        *sql.DB
	rules     []*AlertRule
	mu        sync.RWMutex
	alertChan chan *Alert
	stopChan  chan struct{}
	stats     *AlertStats
}

// AlertStats holds alerting statistics
type AlertStats struct {
	TotalAlerts       int64                `json:"total_alerts"`
	AlertsByLevel     map[AlertLevel]int64 `json:"alerts_by_level"`
	AlertsLastHour    int64                `json:"alerts_last_hour"`
	AlertsLast24Hours int64                `json:"alerts_last_24h"`
	RulesTriggered    map[string]int64     `json:"rules_triggered"`
}

// NewManager creates a new alert manager with SQLite persistence
func NewManager(config *AlertConfig) (*Manager, error) {
	if config == nil {
		config = DefaultAlertConfig()
	}

	m := &Manager{
		config:    config,
		rules:     config.Rules,
		alertChan: make(chan *Alert, 100),
		stopChan:  make(chan struct{}),
		stats: &AlertStats{
			AlertsByLevel:  make(map[AlertLevel]int64),
			RulesTriggered: make(map[string]int64),
		},
	}

	// Initialize database
	if err := m.initDB(); err != nil {
		return nil, fmt.Errorf("failed to initialize database: %w", err)
	}

	// Load stats and rules from database
	if err := m.loadStats(); err != nil {
		return nil, fmt.Errorf("failed to load stats: %w", err)
	}
	if err := m.loadRules(); err != nil {
		return nil, fmt.Errorf("failed to load rules: %w", err)
	}

	// Start alert processor
	go m.processAlerts()

	return m, nil
}

// initDB initializes the SQLite database
func (m *Manager) initDB() error {
	db, err := sql.Open("sqlite3", m.config.DatabasePath)
	if err != nil {
		return err
	}

	// Create alerts and alert_rules tables
	schema := `
	CREATE TABLE IF NOT EXISTS alerts (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		title TEXT NOT NULL,
		description TEXT,
		level TEXT NOT NULL,
		source TEXT,
		indicator TEXT,
		indicator_type TEXT,
		score REAL,
		tags TEXT,
		metadata TEXT,
		created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		acknowledged INTEGER DEFAULT 0,
		acknowledged_by TEXT,
		acknowledged_at TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS alert_rules (
		id TEXT PRIMARY KEY,
		name TEXT NOT NULL,
		description TEXT,
		enabled INTEGER DEFAULT 1,
		conditions TEXT,
		actions TEXT,
		throttle INTEGER DEFAULT 300,
		last_triggered TIMESTAMP
	);
	
	CREATE INDEX IF NOT EXISTS idx_level ON alerts(level);
	CREATE INDEX IF NOT EXISTS idx_created ON alerts(created_at);
	CREATE INDEX IF NOT EXISTS idx_acknowledged ON alerts(acknowledged);
	CREATE INDEX IF NOT EXISTS idx_indicator ON alerts(indicator);
	`

	_, err = db.Exec(schema)
	if err != nil {
		return err
	}

	m.db = db
	return nil
}

// loadStats loads statistics from database
func (m *Manager) loadStats() error {
	// Total alerts
	var total int64
	err := m.db.QueryRow("SELECT COUNT(*) FROM alerts").Scan(&total)
	if err != nil {
		return err
	}
	m.stats.TotalAlerts = total

	// Alerts by level
	levels := []AlertLevel{LevelCritical, LevelHigh, LevelMedium, LevelLow, LevelInfo}
	for _, level := range levels {
		var count int64
		err := m.db.QueryRow("SELECT COUNT(*) FROM alerts WHERE level = ?", level).Scan(&count)
		if err == nil {
			m.stats.AlertsByLevel[level] = count
		}
	}

	// Alerts last hour
	err = m.db.QueryRow("SELECT COUNT(*) FROM alerts WHERE created_at >= datetime('now', '-1 hour')").Scan(&m.stats.AlertsLastHour)
	if err != nil {
		return err
	}

	// Alerts last 24 hours
	err = m.db.QueryRow("SELECT COUNT(*) FROM alerts WHERE created_at >= datetime('now', '-24 hours')").Scan(&m.stats.AlertsLast24Hours)
	if err != nil {
		return err
	}

	return nil
}

// loadRules loads alert rules from database
func (m *Manager) loadRules() error {
	rows, err := m.db.Query("SELECT id, name, description, enabled, conditions, actions, throttle, last_triggered FROM alert_rules")
	if err != nil {
		return err
	}
	defer rows.Close()

	m.mu.Lock()
	defer m.mu.Unlock()
	m.rules = make([]*AlertRule, 0)

	for rows.Next() {
		var r AlertRule
		var condJSON, actJSON string
		var enabled int
		var lastTriggered sql.NullTime

		if err := rows.Scan(&r.ID, &r.Name, &r.Description, &enabled, &condJSON, &actJSON, &r.Throttle, &lastTriggered); err != nil {
			continue
		}
		r.Enabled = enabled == 1
		if lastTriggered.Valid {
			r.LastTriggered = lastTriggered.Time
		}
		json.Unmarshal([]byte(condJSON), &r.Conditions)
		json.Unmarshal([]byte(actJSON), &r.Actions)
		m.rules = append(m.rules, &r)
	}
	return rows.Err()
}

// persistRule saves a rule to database
func (m *Manager) persistRule(rule *AlertRule) error {
	condJSON, _ := json.Marshal(rule.Conditions)
	actJSON, _ := json.Marshal(rule.Actions)
	enabled := 0
	if rule.Enabled {
		enabled = 1
	}
	_, err := m.db.Exec(
		`INSERT OR REPLACE INTO alert_rules (id, name, description, enabled, conditions, actions, throttle, last_triggered)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		rule.ID, rule.Name, rule.Description, enabled, string(condJSON), string(actJSON),
		rule.Throttle, rule.LastTriggered,
	)
	return err
}

// AddRule adds an alert rule and persists to database
func (m *Manager) AddRule(rule *AlertRule) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	for _, r := range m.rules {
		if r.ID == rule.ID {
			return fmt.Errorf("rule %s already exists", rule.ID)
		}
	}

	m.rules = append(m.rules, rule)
	return m.persistRule(rule)
}

// GetRules returns all alert rules
func (m *Manager) GetRules() []*AlertRule {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rules := make([]*AlertRule, len(m.rules))
	copy(rules, m.rules)
	return rules
}

// RemoveRule removes an alert rule from memory and database
func (m *Manager) RemoveRule(ruleID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	for i, r := range m.rules {
		if r.ID == ruleID {
			m.rules = append(m.rules[:i], m.rules[i+1:]...)
			_, err := m.db.Exec("DELETE FROM alert_rules WHERE id = ?", ruleID)
			return err
		}
	}
	return fmt.Errorf("rule not found: %s", ruleID)
}

// EnableRule enables a rule
func (m *Manager) EnableRule(ruleID string) error {
	return m.setRuleEnabled(ruleID, true)
}

// DisableRule disables a rule
func (m *Manager) DisableRule(ruleID string) error {
	return m.setRuleEnabled(ruleID, false)
}

func (m *Manager) setRuleEnabled(ruleID string, enabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	for _, r := range m.rules {
		if r.ID == ruleID {
			r.Enabled = enabled
			return m.persistRule(r)
		}
	}
	return fmt.Errorf("rule not found: %s", ruleID)
}

// Evaluate checks if an alert should be triggered based on rules
func (m *Manager) Evaluate(data map[string]interface{}) []*Alert {
	m.mu.RLock()
	defer m.mu.RUnlock()

	alerts := make([]*Alert, 0)

	for _, rule := range m.rules {
		if !rule.Enabled {
			continue
		}

		// Check throttle
		if time.Since(rule.LastTriggered).Seconds() < float64(rule.Throttle) {
			continue
		}

		// Evaluate conditions
		if m.evaluateConditions(rule.Conditions, data) {
			alert := m.createAlertFromRule(rule, data)
			alerts = append(alerts, alert)
			rule.LastTriggered = time.Now()
			m.stats.RulesTriggered[rule.ID]++
		}
	}

	return alerts
}

// evaluateConditions checks if all conditions are met
func (m *Manager) evaluateConditions(conditions []Condition, data map[string]interface{}) bool {
	for _, cond := range conditions {
		if !m.evaluateCondition(cond, data) {
			return false
		}
	}
	return true
}

func (m *Manager) evaluateCondition(cond Condition, data map[string]interface{}) bool {
	value, exists := data[cond.Field]
	if !exists {
		return false
	}

	switch cond.Operator {
	case "eq", "=":
		return value == cond.Value
	case "ne":
		return value != cond.Value
	case "gt":
		return toFloat64(value) > toFloat64(cond.Value)
	case "gte":
		return toFloat64(value) >= toFloat64(cond.Value)
	case "lt":
		return toFloat64(value) < toFloat64(cond.Value)
	case "lte":
		return toFloat64(value) <= toFloat64(cond.Value)
	case "contains":
		return contains(value, cond.Value)
	case "matches":
		return contains(value, cond.Value)
	}

	return false
}

func (m *Manager) createAlertFromRule(rule *AlertRule, data map[string]interface{}) *Alert {
	alert := &Alert{
		Title:       rule.Name,
		Description: rule.Description,
		Level:       LevelMedium,
		Source:      "rule:" + rule.ID,
		CreatedAt:   time.Now(),
		Metadata:    data,
	}

	// Extract indicator info from data
	if ind, ok := data["indicator"].(string); ok {
		alert.Indicator = ind
	}
	if indType, ok := data["indicator_type"].(string); ok {
		alert.IndicatorType = indType
	}
	if score, ok := data["score"].(float64); ok {
		alert.Score = score
		if score >= 80 {
			alert.Level = LevelCritical
		} else if score >= 60 {
			alert.Level = LevelHigh
		} else if score >= 40 {
			alert.Level = LevelMedium
		} else {
			alert.Level = LevelLow
		}
	}

	return alert
}

// SendAlert sends an alert through configured channels and persists to database
func (m *Manager) SendAlert(alert *Alert) error {
	// Persist to database first
	if err := m.persistAlert(alert); err != nil {
		return fmt.Errorf("failed to persist alert: %w", err)
	}

	// Then send to channels
	select {
	case m.alertChan <- alert:
		return nil
	default:
		return fmt.Errorf("alert queue full")
	}
}

// persistAlert saves alert to SQLite database
func (m *Manager) persistAlert(alert *Alert) error {
	tagsJSON, _ := json.Marshal(alert.Tags)
	metadataJSON, _ := json.Marshal(alert.Metadata)

	query := `
	INSERT INTO alerts (title, description, level, source, indicator, indicator_type, score, tags, metadata, created_at, acknowledged, acknowledged_by, acknowledged_at)
	VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`

	result, err := m.db.Exec(query,
		alert.Title,
		alert.Description,
		alert.Level,
		alert.Source,
		alert.Indicator,
		alert.IndicatorType,
		alert.Score,
		string(tagsJSON),
		string(metadataJSON),
		alert.CreatedAt,
		alert.Acknowledged,
		alert.AcknowledgedBy,
		alert.AcknowledgedAt,
	)

	if err != nil {
		return err
	}

	// Set the generated ID
	id, _ := result.LastInsertId()
	alert.ID = id

	// Update stats
	m.stats.TotalAlerts++
	m.stats.AlertsByLevel[alert.Level]++
	m.stats.AlertsLastHour++
	m.stats.AlertsLast24Hours++

	return nil
}

// processAlerts processes alerts from the channel
func (m *Manager) processAlerts() {
	for {
		select {
		case alert := <-m.alertChan:
			m.handleAlert(alert)
		case <-m.stopChan:
			return
		}
	}
}

func (m *Manager) handleAlert(alert *Alert) {
	// Execute actions
	for _, action := range m.config.DefaultActions {
		m.executeAction(action, alert)
	}
}

func (m *Manager) executeAction(action Action, alert *Alert) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(action.Timeout)*time.Second)
	defer cancel()

	switch action.Type {
	case "webhook":
		m.sendWebhook(ctx, action, alert)
	case "slack":
		m.sendSlack(ctx, action, alert)
	case "teams":
		m.sendTeams(ctx, action, alert)
	case "syslog":
		m.sendSyslog(action, alert)
	}
}

func (m *Manager) sendWebhook(ctx context.Context, action Action, alert *Alert) error {
	url := action.Config["url"]
	if url == "" {
		return fmt.Errorf("webhook URL not configured")
	}

	payload, _ := json.Marshal(alert)
	req, _ := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: time.Duration(action.Timeout) * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	return nil
}

func (m *Manager) sendSlack(ctx context.Context, action Action, alert *Alert) error {
	webhookURL := action.Config["webhook_url"]
	if webhookURL == "" {
		return fmt.Errorf("Slack webhook URL not configured")
	}

	color := "good"
	switch alert.Level {
	case LevelCritical:
		color = "danger"
	case LevelHigh:
		color = "warning"
	case LevelMedium:
		color = "#ffcc00"
	}

	slackMsg := map[string]interface{}{
		"attachments": []map[string]interface{}{
			{
				"color": color,
				"title": fmt.Sprintf("[%s] %s", alert.Level, alert.Title),
				"text":  alert.Description,
				"fields": []map[string]interface{}{
					{"title": "Indicator", "value": alert.Indicator, "short": true},
					{"title": "Type", "value": alert.IndicatorType, "short": true},
					{"title": "Score", "value": alert.Score, "short": true},
					{"title": "Source", "value": alert.Source, "short": true},
				},
				"ts": time.Now().Unix(),
			},
		},
	}

	payload, _ := json.Marshal(slackMsg)
	req, _ := http.NewRequestWithContext(ctx, "POST", webhookURL, bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: time.Duration(action.Timeout) * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	return nil
}

func (m *Manager) sendTeams(ctx context.Context, action Action, alert *Alert) error {
	webhookURL := action.Config["webhook_url"]
	if webhookURL == "" {
		return fmt.Errorf("Teams webhook URL not configured")
	}

	themeColor := "0078D4"
	switch alert.Level {
	case LevelCritical:
		themeColor = "FF0000"
	case LevelHigh:
		themeColor = "FFA500"
	case LevelMedium:
		themeColor = "FFFF00"
	}

	teamsMsg := map[string]interface{}{
		"@type":      "MessageCard",
		"@context":   "http://schema.org/extensions",
		"themeColor": themeColor,
		"summary":    alert.Title,
		"sections": []map[string]interface{}{
			{
				"activityTitle":    alert.Title,
				"activitySubtitle": alert.Description,
				"facts": []map[string]interface{}{
					{"name": "Indicator", "value": alert.Indicator},
					{"name": "Type", "value": alert.IndicatorType},
					{"name": "Score", "value": fmt.Sprintf("%.1f", alert.Score)},
					{"name": "Level", "value": alert.Level},
				},
			},
		},
	}

	payload, _ := json.Marshal(teamsMsg)
	req, _ := http.NewRequestWithContext(ctx, "POST", webhookURL, bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: time.Duration(action.Timeout) * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	return nil
}

func (m *Manager) sendSyslog(action Action, alert *Alert) error {
	// Simplified - would use actual syslog in production
	fmt.Printf("[SYSLOG] [%s] %s: %s\n", alert.Level, alert.Title, alert.Description)
	return nil
}

// GetAlerts returns recent alerts from database
func (m *Manager) GetAlerts(limit int, level AlertLevel, acknowledged *bool) ([]*Alert, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	query := "SELECT id, title, description, level, source, indicator, indicator_type, score, tags, metadata, created_at, acknowledged, acknowledged_by, acknowledged_at FROM alerts WHERE 1=1"
	args := []interface{}{}

	if level != "" {
		query += " AND level = ?"
		args = append(args, level)
	}

	if acknowledged != nil {
		query += " AND acknowledged = ?"
		args = append(args, *acknowledged)
	}

	query += " ORDER BY created_at DESC LIMIT ?"
	args = append(args, limit)

	rows, err := m.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	alerts := make([]*Alert, 0)
	for rows.Next() {
		var alert Alert
		var tagsJSON, metadataJSON string
		var ackBy sql.NullString
		var ackAt sql.NullTime

		err := rows.Scan(
			&alert.ID,
			&alert.Title,
			&alert.Description,
			&alert.Level,
			&alert.Source,
			&alert.Indicator,
			&alert.IndicatorType,
			&alert.Score,
			&tagsJSON,
			&metadataJSON,
			&alert.CreatedAt,
			&alert.Acknowledged,
			&ackBy,
			&ackAt,
		)
		if err != nil {
			return nil, err
		}

		json.Unmarshal([]byte(tagsJSON), &alert.Tags)
		json.Unmarshal([]byte(metadataJSON), &alert.Metadata)

		if ackBy.Valid {
			alert.AcknowledgedBy = ackBy.String
		}
		if ackAt.Valid {
			alert.AcknowledgedAt = ackAt.Time
		}

		alerts = append(alerts, &alert)
	}

	return alerts, nil
}

// GetAlert returns a single alert by ID
func (m *Manager) GetAlert(id int64) (*Alert, error) {
	query := `SELECT id, title, description, level, source, indicator, indicator_type, score, tags, metadata, created_at, acknowledged, acknowledged_by, acknowledged_at FROM alerts WHERE id = ?`

	var alert Alert
	var tagsJSON, metadataJSON string
	var ackBy sql.NullString
	var ackAt sql.NullTime

	err := m.db.QueryRow(query, id).Scan(
		&alert.ID,
		&alert.Title,
		&alert.Description,
		&alert.Level,
		&alert.Source,
		&alert.Indicator,
		&alert.IndicatorType,
		&alert.Score,
		&tagsJSON,
		&metadataJSON,
		&alert.CreatedAt,
		&alert.Acknowledged,
		&ackBy,
		&ackAt,
	)
	if err != nil {
		return nil, err
	}

	json.Unmarshal([]byte(tagsJSON), &alert.Tags)
	json.Unmarshal([]byte(metadataJSON), &alert.Metadata)

	if ackBy.Valid {
		alert.AcknowledgedBy = ackBy.String
	}
	if ackAt.Valid {
		alert.AcknowledgedAt = ackAt.Time
	}

	return &alert, nil
}

// AcknowledgeAlert acknowledges an alert in the database
func (m *Manager) AcknowledgeAlert(alertID int64, user string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	query := `UPDATE alerts SET acknowledged = 1, acknowledged_by = ?, acknowledged_at = ? WHERE id = ?`
	_, err := m.db.Exec(query, user, time.Now(), alertID)
	return err
}

// DeleteAlert deletes an alert from the database
func (m *Manager) DeleteAlert(alertID int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	query := `DELETE FROM alerts WHERE id = ?`
	_, err := m.db.Exec(query, alertID)
	return err
}

// GetStats returns alert statistics from database
func (m *Manager) GetStats() *AlertStats {
	m.mu.RLock()
	defer m.mu.RUnlock()

	// Refresh stats from database
	m.loadStats()

	stats := &AlertStats{
		TotalAlerts:       m.stats.TotalAlerts,
		AlertsByLevel:     make(map[AlertLevel]int64),
		AlertsLastHour:    m.stats.AlertsLastHour,
		AlertsLast24Hours: m.stats.AlertsLast24Hours,
		RulesTriggered:    make(map[string]int64),
	}

	for k, v := range m.stats.AlertsByLevel {
		stats.AlertsByLevel[k] = v
	}
	for k, v := range m.stats.RulesTriggered {
		stats.RulesTriggered[k] = v
	}

	return stats
}

// Shutdown stops the alert manager and closes database
func (m *Manager) Shutdown() {
	close(m.stopChan)
	if m.db != nil {
		m.db.Close()
	}
}

// Helper functions
func toFloat64(v interface{}) float64 {
	switch val := v.(type) {
	case float64:
		return val
	case int:
		return float64(val)
	case int64:
		return float64(val)
	case string:
		var f float64
		fmt.Sscanf(val, "%f", &f)
		return f
	default:
		return 0
	}
}

func contains(haystack, needle interface{}) bool {
	h, ok1 := haystack.(string)
	n, ok2 := needle.(string)
	if ok1 && ok2 {
		return strings.Contains(h, n)
	}
	return false
}
