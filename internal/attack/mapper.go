// Package attack implements MITRE ATT&CK mapping functionality
package attack

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Technique represents a MITRE ATT&CK technique
type Technique struct {
	ID            string       `json:"id"`
	Name          string       `json:"name"`
	Description   string       `json:"description"`
	Tactic        string       `json:"tactic"`
	TacticID      string       `json:"tactic_id"`
	Platform      []string     `json:"platform"`
	Permissions   []string     `json:"permissions"`
	DataSources   []string     `json:"data_sources"`
	Detection     string       `json:"detection"`
	Mitigation    []string     `json:"mitigation"`
	Subtechniques []*Technique `json:"subtechniques,omitempty"`
}

// Tactic represents an ATT&CK tactic
type Tactic struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Techniques  []string `json:"techniques"`
}

// Matrix represents the ATT&CK matrix
type Matrix struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	Version     string       `json:"version"`
	Tactics     []*Tactic    `json:"tactics"`
	Techniques  []*Technique `json:"techniques"`
	LastUpdated time.Time    `json:"last_updated"`
}

// Mapping represents a TTP mapping result
type Mapping struct {
	TechniqueID   string    `json:"technique_id"`
	TechniqueName string    `json:"technique_name"`
	Tactic        string    `json:"tactic"`
	Confidence    float64   `json:"confidence"`
	Evidence      []string  `json:"evidence"`
	Source        string    `json:"source"`
	MappedAt      time.Time `json:"mapped_at"`
}

// MappingResult represents the result of mapping intelligence to ATT&CK
type MappingResult struct {
	ObjectID      string         `json:"object_id"`
	ObjectType    string         `json:"object_type"`
	QueryValue    string         `json:"query_value"`
	Mappings      []Mapping      `json:"mappings"`
	TacticSummary map[string]int `json:"tactic_summary"`
	ThreatScore   float64        `json:"threat_score"`
	GeneratedAt   time.Time      `json:"generated_at"`
}

// Mapper provides ATT&CK mapping capabilities
type Mapper struct {
	matrix      *Matrix
	techIndex   map[string]*Technique
	tacticIndex map[string]*Tactic
}

// NewMapper creates a new ATT&CK mapper
func NewMapper() *Mapper {
	m := &Mapper{
		techIndex:   make(map[string]*Technique),
		tacticIndex: make(map[string]*Tactic),
	}
	m.loadDefaultMatrix()
	return m
}

// loadDefaultMatrix loads the default ATT&CK matrix data
func (m *Mapper) loadDefaultMatrix() {
	m.matrix = &Matrix{
		ID:      "attack-enterprise",
		Name:    "MITRE ATT&CK Enterprise",
		Version: "14.0",
		Tactics: []*Tactic{
			{ID: "TA0001", Name: "Initial Access", Description: "Techniques used to get into the network"},
			{ID: "TA0002", Name: "Execution", Description: "Techniques used to run adversary code"},
			{ID: "TA0003", Name: "Persistence", Description: "Techniques to keep access"},
			{ID: "TA0004", Name: "Privilege Escalation", Description: "Techniques to gain higher permissions"},
			{ID: "TA0005", Name: "Defense Evasion", Description: "Techniques to avoid detection"},
			{ID: "TA0006", Name: "Credential Access", Description: "Techniques to steal credentials"},
			{ID: "TA0007", Name: "Discovery", Description: "Techniques to explore the environment"},
			{ID: "TA0008", Name: "Lateral Movement", Description: "Techniques to move through the network"},
			{ID: "TA0009", Name: "Collection", Description: "Techniques to gather data"},
			{ID: "TA0010", Name: "Exfiltration", Description: "Techniques to steal data"},
			{ID: "TA0011", Name: "Command and Control", Description: "Techniques to communicate with compromised systems"},
			{ID: "TA0040", Name: "Impact", Description: "Techniques to manipulate or destroy data"},
		},
		Techniques: []*Technique{
			{ID: "T1566", Name: "Phishing", Tactic: "Initial Access", TacticID: "TA0001", Description: "Adversaries send malicious communications"},
			{ID: "T1566.001", Name: "Spearphishing Attachment", Tactic: "Initial Access", TacticID: "TA0001", Description: "Adversaries send spearphishing emails with malicious attachments"},
			{ID: "T1566.002", Name: "Spearphishing Link", Tactic: "Initial Access", TacticID: "TA0001", Description: "Adversaries send spearphishing emails with malicious links"},
			{ID: "T1059", Name: "Command and Scripting Interpreter", Tactic: "Execution", TacticID: "TA0002", Description: "Adversaries use command and script interpreters"},
			{ID: "T1059.001", Name: "PowerShell", Tactic: "Execution", TacticID: "TA0002", Description: "Adversaries use PowerShell"},
			{ID: "T1059.003", Name: "Windows Command Shell", Tactic: "Execution", TacticID: "TA0002", Description: "Adversaries use Windows command shell"},
			{ID: "T1053", Name: "Scheduled Task/Job", Tactic: "Persistence", TacticID: "TA0003", Description: "Adversaries use scheduled tasks for persistence"},
			{ID: "T1547", Name: "Boot or Logon Autostart Execution", Tactic: "Persistence", TacticID: "TA0003", Description: "Adversaries configure autostart programs"},
			{ID: "T1078", Name: "Valid Accounts", Tactic: "Persistence", TacticID: "TA0003", Description: "Adversaries use valid accounts"},
			{ID: "T1548", Name: "Abuse Elevation Control Mechanism", Tactic: "Privilege Escalation", TacticID: "TA0004", Description: "Adversaries abuse elevation mechanisms"},
			{ID: "T1055", Name: "Process Injection", Tactic: "Defense Evasion", TacticID: "TA0005", Description: "Adversaries inject code into processes"},
			{ID: "T1027", Name: "Obfuscated Files or Information", Tactic: "Defense Evasion", TacticID: "TA0005", Description: "Adversaries obfuscate files"},
			{ID: "T1070", Name: "Indicator Removal", Tactic: "Defense Evasion", TacticID: "TA0005", Description: "Adversaries delete or alter artifacts"},
			{ID: "T1003", Name: "OS Credential Dumping", Tactic: "Credential Access", TacticID: "TA0006", Description: "Adversaries steal credentials"},
			{ID: "T1110", Name: "Brute Force", Tactic: "Credential Access", TacticID: "TA0006", Description: "Adversaries use brute force techniques"},
			{ID: "T1082", Name: "System Information Discovery", Tactic: "Discovery", TacticID: "TA0007", Description: "Adversaries gather system information"},
			{ID: "T1083", Name: "File and Directory Discovery", Tactic: "Discovery", TacticID: "TA0007", Description: "Adversaries enumerate files"},
			{ID: "T1046", Name: "Network Service Scanning", Tactic: "Discovery", TacticID: "TA0007", Description: "Adversaries scan network services"},
			{ID: "T1021", Name: "Remote Services", Tactic: "Lateral Movement", TacticID: "TA0008", Description: "Adversaries use remote services"},
			{ID: "T1021.001", Name: "Remote Desktop Protocol", Tactic: "Lateral Movement", TacticID: "TA0008", Description: "Adversaries use RDP"},
			{ID: "T1005", Name: "Data from Local System", Tactic: "Collection", TacticID: "TA0009", Description: "Adversaries collect data from local system"},
			{ID: "T1041", Name: "Exfiltration Over C2 Channel", Tactic: "Exfiltration", TacticID: "TA0010", Description: "Adversaries exfiltrate over C2"},
			{ID: "T1071", Name: "Application Layer Protocol", Tactic: "Command and Control", TacticID: "TA0011", Description: "Adversaries use application layer protocols"},
			{ID: "T1071.001", Name: "Web Protocols", Tactic: "Command and Control", TacticID: "TA0011", Description: "Adversaries use web protocols for C2"},
			{ID: "T1486", Name: "Data Encrypted for Impact", Tactic: "Impact", TacticID: "TA0040", Description: "Adversaries encrypt data for ransomware"},
			{ID: "T1489", Name: "Service Stop", Tactic: "Impact", TacticID: "TA0040", Description: "Adversaries stop services"},
			{ID: "T1490", Name: "Inhibit System Recovery", Tactic: "Impact", TacticID: "TA0040", Description: "Adversaries delete shadow copies"},
		},
		LastUpdated: time.Now(),
	}

	// Build indexes
	for _, tech := range m.matrix.Techniques {
		m.techIndex[tech.ID] = tech
	}
	for _, tactic := range m.matrix.Tactics {
		m.tacticIndex[tactic.ID] = tactic
	}
}

// GetTechnique returns a technique by ID
func (m *Mapper) GetTechnique(id string) (*Technique, error) {
	tech, exists := m.techIndex[id]
	if !exists {
		return nil, fmt.Errorf("technique %s not found", id)
	}
	return tech, nil
}

// GetTactic returns a tactic by ID
func (m *Mapper) GetTactic(id string) (*Tactic, error) {
	tactic, exists := m.tacticIndex[id]
	if !exists {
		return nil, fmt.Errorf("tactic %s not found", id)
	}
	return tactic, nil
}

// ListTechniques returns all techniques
func (m *Mapper) ListTechniques() []*Technique {
	return m.matrix.Techniques
}

// ListTactics returns all tactics
func (m *Mapper) ListTactics() []*Tactic {
	return m.matrix.Tactics
}

// MapBehavior maps behavioral indicators to ATT&CK techniques
func (m *Mapper) MapBehavior(indicators []string, source string) *MappingResult {
	result := &MappingResult{
		Mappings:      make([]Mapping, 0),
		TacticSummary: make(map[string]int),
		GeneratedAt:   time.Now(),
	}

	// Keyword to technique mapping
	keywordMap := map[string][]string{
		"powerShell": {"T1059.001"},
		"cmd":        {"T1059.003"},
		"scheduled":  {"T1053"},
		"autostart":  {"T1547"},
		"registry":   {"T1547"},
		"inject":     {"T1055"},
		"obfuscate":  {"T1027"},
		"packed":     {"T1027"},
		"credential": {"T1003"},
		"dump":       {"T1003"},
		"lsass":      {"T1003"},
		"brute":      {"T1110"},
		"password":   {"T1110"},
		"scan":       {"T1046"},
		"enumerate":  {"T1082", "T1083"},
		"discovery":  {"T1082"},
		"rdp":        {"T1021.001"},
		"remote":     {"T1021"},
		"exfil":      {"T1041"},
		"c2":         {"T1071"},
		"command":    {"T1071"},
		"encrypt":    {"T1486"},
		"ransom":     {"T1486"},
		"shadow":     {"T1490"},
		"vss":        {"T1490"},
		"delete":     {"T1070"},
		"phishing":   {"T1566"},
		"spearphish": {"T1566.001"},
	}

	for _, indicator := range indicators {
		indicatorLower := strings.ToLower(indicator)

		for keyword, techIDs := range keywordMap {
			if strings.Contains(indicatorLower, keyword) {
				for _, techID := range techIDs {
					tech, err := m.GetTechnique(techID)
					if err != nil {
						continue
					}

					mapping := Mapping{
						TechniqueID:   tech.ID,
						TechniqueName: tech.Name,
						Tactic:        tech.Tactic,
						Confidence:    70,
						Evidence:      []string{indicator},
						Source:        source,
						MappedAt:      time.Now(),
					}

					// Check for duplicate
					exists := false
					for _, existing := range result.Mappings {
						if existing.TechniqueID == mapping.TechniqueID {
							exists = true
							break
						}
					}
					if !exists {
						result.Mappings = append(result.Mappings, mapping)
						result.TacticSummary[tech.Tactic]++
					}
				}
			}
		}
	}

	// Calculate threat score based on technique coverage
	result.ThreatScore = m.calculateThreatScore(result)

	return result
}

// MapMalwareFamily maps known malware families to ATT&CK techniques
func (m *Mapper) MapMalwareFamily(family string) *MappingResult {
	result := &MappingResult{
		ObjectType:    "malware_family",
		QueryValue:    family,
		Mappings:      make([]Mapping, 0),
		TacticSummary: make(map[string]int),
		GeneratedAt:   time.Now(),
	}

	// Known malware family mappings based on public threat research
	// Source: MITRE ATT&CK, malware analysis reports
	familyMappings := map[string][]string{
		"emotet":       {"T1566.001", "T1059.001", "T1053", "T1071.001", "T1027"},
		"trickbot":     {"T1566.001", "T1059.001", "T1003", "T1021", "T1486"},
		"ryuk":         {"T1566.001", "T1059", "T1003", "T1021", "T1486", "T1490"},
		"conti":        {"T1566", "T1059", "T1003", "T1021", "T1486", "T1490"},
		"lockbit":      {"T1566", "T1059", "T1003", "T1486", "T1490"},
		"qakbot":       {"T1566.001", "T1059", "T1053", "T1003", "T1021"},
		"apt29":        {"T1566.002", "T1059.001", "T1078", "T1027", "T1071"},
		"apt28":        {"T1566.001", "T1059", "T1055", "T1003", "T1071"},
		"lazarus":      {"T1566", "T1059", "T1003", "T1021", "T1041"},
		"lumma":        {"T1059", "T1003", "T1071", "T1027"},
		"lummastealer": {"T1059", "T1003", "T1071", "T1027"},
	}

	techIDs, exists := familyMappings[strings.ToLower(family)]
	if !exists {
		// No mapping found - return empty result with clear message
		return result
	}

	for _, techID := range techIDs {
		tech, err := m.GetTechnique(techID)
		if err != nil {
			continue
		}

		mapping := Mapping{
			TechniqueID:   tech.ID,
			TechniqueName: tech.Name,
			Tactic:        tech.Tactic,
			Confidence:    85,
			Evidence:      []string{fmt.Sprintf("Known %s behavior", family)},
			Source:        "malware_family",
			MappedAt:      time.Now(),
		}
		result.Mappings = append(result.Mappings, mapping)
		result.TacticSummary[tech.Tactic]++
	}

	result.ThreatScore = m.calculateThreatScore(result)
	return result
}

// MapSignature maps YARA/signature tags to ATT&CK techniques
func (m *Mapper) MapSignature(tags []string, source string) *MappingResult {
	result := &MappingResult{
		Mappings:      make([]Mapping, 0),
		TacticSummary: make(map[string]int),
		GeneratedAt:   time.Now(),
	}

	// Tag to technique mapping
	tagMap := map[string][]string{
		"ransomware":  {"T1486", "T1490"},
		"trojan":      {"T1059", "T1053", "T1071"},
		"backdoor":    {"T1059", "T1053", "T1071"},
		"rootkit":     {"T1014", "T1055"},
		"infostealer": {"T1003", "T1005", "T1041"},
		"downloader":  {"T1566", "T1059"},
		"dropper":     {"T1566", "T1059"},
		"keylogger":   {"T1056", "T1041"},
		"rat":         {"T1059", "T1071", "T1021"},
		"worm":        {"T1021", "T1053"},
	}

	for _, tag := range tags {
		tagLower := strings.ToLower(tag)

		for keyword, techIDs := range tagMap {
			if strings.Contains(tagLower, keyword) {
				for _, techID := range techIDs {
					tech, err := m.GetTechnique(techID)
					if err != nil {
						continue
					}

					mapping := Mapping{
						TechniqueID:   tech.ID,
						TechniqueName: tech.Name,
						Tactic:        tech.Tactic,
						Confidence:    75,
						Evidence:      []string{fmt.Sprintf("Tag: %s", tag)},
						Source:        source,
						MappedAt:      time.Now(),
					}

					// Check for duplicate
					exists := false
					for _, existing := range result.Mappings {
						if existing.TechniqueID == mapping.TechniqueID {
							exists = true
							break
						}
					}
					if !exists {
						result.Mappings = append(result.Mappings, mapping)
						result.TacticSummary[tech.Tactic]++
					}
				}
			}
		}
	}

	result.ThreatScore = m.calculateThreatScore(result)
	return result
}

// calculateThreatScore calculates a threat score based on technique coverage
func (m *Mapper) calculateThreatScore(result *MappingResult) float64 {
	if len(result.Mappings) == 0 {
		return 0
	}

	// Base score from number of techniques
	baseScore := float64(len(result.Mappings)) * 5

	// Bonus for tactic diversity
	tacticBonus := float64(len(result.TacticSummary)) * 10

	// Average confidence
	var totalConf float64
	for _, mapping := range result.Mappings {
		totalConf += mapping.Confidence
	}
	confFactor := totalConf / float64(len(result.Mappings)) / 100

	score := (baseScore + tacticBonus) * confFactor
	if score > 100 {
		score = 100
	}

	return score
}

// GetMatrix returns the ATT&CK matrix
func (m *Mapper) GetMatrix() *Matrix {
	return m.matrix
}

// MarshalJSON implements json.Marshaler for MappingResult
func (r *MappingResult) MarshalJSON() ([]byte, error) {
	type Alias MappingResult
	return json.Marshal(&Alias{
		ObjectID:      r.ObjectID,
		ObjectType:    r.ObjectType,
		QueryValue:    r.QueryValue,
		Mappings:      r.Mappings,
		TacticSummary: r.TacticSummary,
		ThreatScore:   r.ThreatScore,
		GeneratedAt:   r.GeneratedAt,
	})
}
