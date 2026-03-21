// Package misp implements MISP (Malware Information Sharing Platform) integration
package misp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// MISPEvent represents a MISP event
type MISPEvent struct {
	ID          string            `json:"id"`
	UUID        string            `json:"uuid"`
	Date        string            `json:"date"`
	ThreatLevel string            `json:"threat_level_id"`
	Analysis    string            `json:"analysis"`
	Info        string            `json:"info"`
	Orgc        MISOrg            `json:"Orgc"`
	Attributes  []MISPAttribute   `json:"Attribute"`
	Objects     []MISPObject      `json:"Object"`
	Tags        []MISPTag         `json:"Tag"`
	Galaxy      []MISPGalaxy      `json:"Galaxy"`
	Created     time.Time         `json:"timestamp"`
	Published   bool              `json:"published"`
}

// MISPAttribute represents a MISP attribute
type MISPAttribute struct {
	ID          string      `json:"id"`
	UUID        string      `json:"uuid"`
	EventID     string      `json:"event_id"`
	ObjectID    string      `json:"object_id"`
	ObjectRef   string      `json:"object_relation"`
	Category    string      `json:"category"`
	Type        string      `json:"type"`
	Value       string      `json:"value"`
	ToIDS       bool        `json:"to_ids"`
	Distribution string     `json:"distribution"`
	Tags        []MISPTag   `json:"Tag"`
	Sighting    []MISPSighting `json:"Sighting"`
	Comment     string      `json:"comment"`
	Timestamp   time.Time   `json:"timestamp"`
}

// MISPObject represents a MISP object
type MISPObject struct {
	ID          string          `json:"id"`
	UUID        string          `json:"uuid"`
	Name        string          `json:"name"`
	MetaCategory string         `json:"meta-category"`
	Description string          `json:"description"`
	TemplateID  string          `json:"template_id"`
	Attributes  []MISPAttribute `json:"Attribute"`
	Timestamp   time.Time       `json:"timestamp"`
}

// MISOrg represents a MISP organization
type MISOrg struct {
	ID   string `json:"id"`
	UUID string `json:"uuid"`
	Name string `json:"name"`
}

// MISPTag represents a MISP tag
type MISPTag struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Color string `json:"colour"`
}

// MISPGalaxy represents a MISP galaxy cluster
type MISPGalaxy struct {
	ID       string         `json:"id"`
	UUID     string         `json:"uuid"`
	Name     string         `json:"name"`
	Type     string         `json:"type"`
	Clusters []MISPCluster  `json:"GalaxyCluster"`
}

// MISPCluster represents a galaxy cluster
type MISPCluster struct {
	ID        string   `json:"id"`
	UUID      string   `json:"uuid"`
	Type      string   `json:"type"`
	Value     string   `json:"value"`
	Tags      []MISPTag `json:"Tag"`
	Meta      map[string]interface{} `json:"meta"`
}

// MISPSighting represents a sighting
type MISPSighting struct {
	ID        string    `json:"id"`
	UUID      string    `json:"uuid"`
	Value     string    `json:"value"`
	DateSighting time.Time `json:"date_sighting"`
	OrgUUID   string    `json:"org_uuid"`
}

// MISPConfig holds MISP connection configuration
type MISPConfig struct {
	BaseURL     string `json:"base_url"`
	APIKey      string `json:"api_key"`
	VerifySSL   bool   `json:"verify_ssl"`
	Timeout     time.Duration `json:"timeout"`
}

// Client provides MISP API access
type Client struct {
	config     MISPConfig
	httpClient *http.Client
}

// NewClient creates a new MISP client
func NewClient(config MISPConfig) *Client {
	if config.Timeout == 0 {
		config.Timeout = 30 * time.Second
	}

	return &Client{
		config: config,
		httpClient: &http.Client{
			Timeout: config.Timeout,
		},
	}
}

// TestConnection tests connectivity to the MISP instance
func (c *Client) TestConnection(ctx context.Context) error {
	req, err := c.newRequest(ctx, "GET", "/servers/getVersion", nil)
	if err != nil {
		return err
	}

	var resp map[string]interface{}
	if err := c.doRequest(req, &resp); err != nil {
		return fmt.Errorf("connection test failed: %w", err)
	}

	return nil
}

// GetEvent retrieves a MISP event by ID
func (c *Client) GetEvent(ctx context.Context, eventID string) (*MISPEvent, error) {
	req, err := c.newRequest(ctx, "GET", fmt.Sprintf("/events/view/%s", eventID), nil)
	if err != nil {
		return nil, err
	}

	var result map[string]interface{}
	if err := c.doRequest(req, &result); err != nil {
		return nil, err
	}

	eventData, ok := result["Event"].(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("invalid event format")
	}

	return c.mapToEvent(eventData)
}

// SearchEvents searches for MISP events
func (c *Client) SearchEvents(ctx context.Context, params SearchParams) ([]MISPEvent, error) {
	req, err := c.newRequest(ctx, "POST", "/events/restSearch", params)
	if err != nil {
		return nil, err
	}

	var result map[string]interface{}
	if err := c.doRequest(req, &result); err != nil {
		return nil, err
	}

	events := make([]MISPEvent, 0)
	// MISP returns: {"response": [{"Event": {...}}, {"Event": {...}}, ...]}
	resp, ok := result["response"]
	if !ok {
		return events, nil
	}
	switch v := resp.(type) {
	case []interface{}:
		for _, e := range v {
			if item, ok := e.(map[string]interface{}); ok {
				eventData, ok := item["Event"].(map[string]interface{})
				if !ok {
					continue
				}
				if event, err := c.mapToEvent(eventData); err == nil {
					events = append(events, *event)
				}
			}
		}
	case map[string]interface{}:
		// Single event: {"response": {"Event": {...}}}
		if eventData, ok := v["Event"].(map[string]interface{}); ok {
			if event, err := c.mapToEvent(eventData); err == nil {
				events = append(events, *event)
			}
		}
	}

	return events, nil
}

// AddEvent creates a new MISP event
func (c *Client) AddEvent(ctx context.Context, event MISPEvent) (*MISPEvent, error) {
	req, err := c.newRequest(ctx, "POST", "/events/add", event)
	if err != nil {
		return nil, err
	}

	var result map[string]interface{}
	if err := c.doRequest(req, &result); err != nil {
		return nil, err
	}

	eventData, ok := result["Event"].(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("invalid event format in response")
	}

	return c.mapToEvent(eventData)
}

// AddAttribute adds an attribute to an existing event
func (c *Client) AddAttribute(ctx context.Context, eventID string, attr MISPAttribute) (*MISPAttribute, error) {
	req, err := c.newRequest(ctx, "POST", fmt.Sprintf("/attributes/add/%s", eventID), attr)
	if err != nil {
		return nil, err
	}

	var result map[string]interface{}
	if err := c.doRequest(req, &result); err != nil {
		return nil, err
	}

	attrData, ok := result["Attribute"].(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("invalid attribute format in response")
	}

	return c.mapToAttribute(attrData)
}

// PushIOC pushes an indicator to MISP
func (c *Client) PushIOC(ctx context.Context, eventID string, iocType string, value string, category string) (*MISPAttribute, error) {
	attr := MISPAttribute{
		Category: category,
		Type:     iocType,
		Value:    value,
		ToIDS:    true,
		Tags:     []MISPTag{{Name: "bonehound-import"}},
	}

	return c.AddAttribute(ctx, eventID, attr)
}

// GetAttributesByType retrieves attributes of a specific type from an event
func (c *Client) GetAttributesByType(ctx context.Context, eventID string, attrType string) ([]MISPAttribute, error) {
	event, err := c.GetEvent(ctx, eventID)
	if err != nil {
		return nil, err
	}

	attrs := make([]MISPAttribute, 0)
	for _, attr := range event.Attributes {
		if attr.Type == attrType {
			attrs = append(attrs, attr)
		}
	}

	return attrs, nil
}

// SearchParams holds search parameters for MISP
type SearchParams struct {
	Value       string   `json:"value,omitempty"`
	Type        string   `json:"type,omitempty"`
	Category    string   `json:"category,omitempty"`
	Org         string   `json:"org,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	From        string   `json:"from,omitempty"`
	To          string   `json:"to,omitempty"`
	Last        string   `json:"last,omitempty"`
	EventID     string   `json:"eventid,omitempty"`
	IncludeTags bool     `json:"includeTags,omitempty"`
}

// SyncConfig holds synchronization configuration
type SyncConfig struct {
	Direction     string   `json:"direction"` // pull, push, bidirectional
	EventFilters  []string `json:"event_filters"`
	AttributeTypes []string `json:"attribute_types"`
	Schedule      string   `json:"schedule"`
}

// SyncResult holds synchronization results
type SyncResult struct {
	Pulled    int      `json:"pulled"`
	Pushed    int      `json:"pushed"`
	Errors    []string `json:"errors"`
	SyncedAt  time.Time `json:"synced_at"`
}

// Sync performs synchronization with MISP
func (c *Client) Sync(ctx context.Context, config SyncConfig, localIOCs []LocalIOC) (*SyncResult, error) {
	result := &SyncResult{
		SyncedAt: time.Now(),
		Errors:   make([]string, 0),
	}

	if config.Direction == "pull" || config.Direction == "bidirectional" {
		// Pull from MISP
		params := SearchParams{
			Last: "24h",
		}
		events, err := c.SearchEvents(ctx, params)
		if err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("pull error: %v", err))
		} else {
			result.Pulled = len(events)
		}
	}

	if config.Direction == "push" || config.Direction == "bidirectional" && len(localIOCs) > 0 {
		event, err := c.AddEvent(ctx, MISPEvent{
			Info:        "BONEHOUND sync " + time.Now().Format(time.RFC3339),
			ThreatLevel: "2",
		})
		if err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("create event: %v", err))
		} else {
			for _, ioc := range localIOCs {
				if _, err := c.PushIOC(ctx, event.ID, ioc.Type, ioc.Value, ioc.Category); err != nil {
					result.Errors = append(result.Errors, fmt.Sprintf("push %s: %v", ioc.Value, err))
				} else {
					result.Pushed++
				}
			}
		}
	}

	return result, nil
}

// LocalIOC represents a local IOC for synchronization
type LocalIOC struct {
	Type     string `json:"type"`
	Value    string `json:"value"`
	Category string `json:"category"`
	Tags     []string `json:"tags"`
}

// Helper functions
func (c *Client) newRequest(ctx context.Context, method, path string, body interface{}) (*http.Request, error) {
	url := fmt.Sprintf("%s%s", c.config.BaseURL, path)

	var bodyReader io.Reader
	if body != nil {
		jsonData, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		bodyReader = bytes.NewReader(jsonData)
	}

	req, err := http.NewRequestWithContext(ctx, method, url, bodyReader)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Authorization", c.config.APIKey)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")

	return req, nil
}

func (c *Client) doRequest(req *http.Request, result interface{}) error {
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("API error: %d - %s", resp.StatusCode, string(body))
	}

	return json.NewDecoder(resp.Body).Decode(result)
}

func (c *Client) mapToEvent(data map[string]interface{}) (*MISPEvent, error) {
	jsonData, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}

	var event MISPEvent
	if err := json.Unmarshal(jsonData, &event); err != nil {
		return nil, err
	}

	return &event, nil
}

func (c *Client) mapToAttribute(data map[string]interface{}) (*MISPAttribute, error) {
	jsonData, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}

	var attr MISPAttribute
	if err := json.Unmarshal(jsonData, &attr); err != nil {
		return nil, err
	}

	return &attr, nil
}

// GalaxyQuery represents a galaxy search query
type GalaxyQuery struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// SearchGalaxy searches MISP galaxies
func (c *Client) SearchGalaxy(ctx context.Context, query GalaxyQuery) ([]MISPCluster, error) {
	req, err := c.newRequest(ctx, "POST", "/galaxies/restSearch", query)
	if err != nil {
		return nil, err
	}
	var result map[string]interface{}
	if err := c.doRequest(req, &result); err != nil {
		return nil, err
	}
	clusters := make([]MISPCluster, 0)
	if resp, ok := result["response"].([]interface{}); ok {
		for _, item := range resp {
			if m, ok := item.(map[string]interface{}); ok {
				if gc, ok := m["GalaxyCluster"].(map[string]interface{}); ok {
					jsonData, _ := json.Marshal(gc)
					var cluster MISPCluster
					if json.Unmarshal(jsonData, &cluster) == nil {
						clusters = append(clusters, cluster)
					}
				}
			}
		}
	}
	return clusters, nil
}
