# Changelog

All notable changes to BONEHOUND will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Planned
- TUI dashboard enhancements with real-time query monitoring
- PDF report generation with custom templates
- STIX/TAXII 2.1 export format
- Splunk app for SIEM integration
- Elasticsearch output plugin
- Threat actor profiling module
- Campaign tracking functionality
- Intelligence correlation engine
- Scheduled task automation
- GraphQL API endpoint
- Webhook-based alert routing
- Custom rule engine for automated response

## [1.0.0] - 2026-03-14

### Added

#### Core Engine
- Worker pool for concurrent provider queries (20 workers default)
- Universal Threat Schema (UTS) for normalized data representation
- Heuristic confidence scoring engine with consensus detection
- SQLite caching layer with TTL management
- Intelligent rate limiting with adaptive backoff and jitter

#### Intelligence Providers (13)
- **VirusTotal** - Hash, domain, IP, URL queries with full report parsing
- **Hybrid Analysis** - Sandbox telemetry and behavioral analysis
- **AlienVault OTX** - Threat feed integration with pulse mapping
- **URLhaus** - Malicious URL database and payload download
- **MalShare** - Malware sample repository integration
- **PolySwarm** - Decentralized threat detection network
- **Malpedia** - Malware encyclopedia and family intelligence
- **Triage** - Automated sandbox analysis
- **Malware Bazaar** - Sample repository with imphash/tag search
- **ThreatFox** - IOC repository by Abuse.ch
- **NIST NVD** - National Vulnerability Database integration
- **VulnCheck** - Vulnerability intelligence with KEV data

#### CLI Commands (17)
- `query` - Query intelligence providers (hash, domain, IP, URL, file, CVE, family)
- `vault` - Encrypted credential management (init, set, list, export, import)
- `provider` - Provider management (list, info, enable, disable, test)
- `report` - Report generation (JSON, Markdown, STIX formats)
- `playbook` - Automation playbook execution
- `cache` - Cache management (status, stats, clear, prune)
- `yara` - YARA rule scanning and management
- `attack` - MITRE ATT&CK mapping and analysis
- `enrich` - IOC enrichment and relationship chaining
- `misp` - MISP integration (connect, search, push, pull, sync)
- `alert` - Alert management and notifications
- `bulk` - Bulk operations (query, compare, dedup)
- `server` - REST API server
- `tui` - Terminal user interface
- `version` - Version information

#### Security Features
- Argon2id key derivation for vault encryption
- AES-256-GCM encrypted credential storage
- Automatic vault locking with configurable timeout
- API key authentication for REST API
- TLS support for API server
- Credential redaction in logs

#### REST API
- 12+ RESTful endpoints
- CORS support with configurable origins
- JSON request/response format
- Health check and version endpoints
- Batch query support
- OpenAPI-compatible responses

#### TUI Dashboard
- Interactive terminal interface using tview
- Provider status dashboard
- Query form with results display
- Keyboard navigation
- Real-time status updates

#### YARA Integration
- Rule loading from directory
- Pattern matching for strings, hex, and regex
- Rule management (add, remove, list)
- Threat level classification
- Repository synchronization

#### ATT&CK Mapping
- 100+ MITRE ATT&CK techniques
- Malware family to TTP mapping
- Behavioral indicator correlation
- Signature tag mapping
- Technique search and lookup
- Matrix visualization

#### IOC Enrichment
- Relationship graph building
- Multi-depth enrichment chains
- Graph statistics and visualization
- Threat score calculation
- Actionable recommendations
- GraphML export format

#### MISP Integration
- Event search and retrieval
- IOC push/pull operations
- Bidirectional synchronization
- Galaxy cluster queries
- Attribute type filtering

#### Alert System
- Configurable alert rules with conditions
- Multiple notification channels (webhook, Slack, Teams, syslog)
- Alert throttling and deduplication
- Alert acknowledgment workflow
- Statistics and metrics

#### Bulk Operations
- Parallel processing with configurable workers
- Progress tracking and display
- Multiple input formats (TXT, CSV, JSON)
- Multiple output formats
- List comparison and deduplication

#### Docker Support
- Multi-stage Dockerfile for minimal image size
- docker-compose.yml for orchestration
- Non-root user for security
- Persistent volume configuration
- Health checks

### Documentation
- Comprehensive README with examples
- CONTRIBUTING.md with contribution guidelines
- CODE_OF_CONDUCT.md for community standards
- SECURITY.md for vulnerability reporting
- THREAT_LIFECYCLE.md for operational guidance
- Example configurations and playbooks

### Testing
- Unit tests for core packages (engine, providers, vault)
- 25+ passing tests
- Race detector enabled in CI
- Code coverage reporting

### Changed
- None (initial release)

### Deprecated
- None (initial release)

### Removed
- None (initial release)

### Fixed
- None (initial release)

### Security
- Encrypted credential storage with Argon2 + AES-256-GCM
- No credentials logged or displayed in plaintext
- TLS support for API communications
- Secure file permissions (0600) for sensitive files
- Automatic vault locking

---

## Version History

| Version | Release Date | Key Features |
|---------|--------------|--------------|
| 1.0.0 | 2026-03-14 | Initial release with 13 providers, 17 commands |

---

<div align="center">

**BONEHOUND** — Continuous improvement through community feedback

[Compare Changes](https://github.com/c4spr0x1a/bonehound/compare/v1.0.0...HEAD)

</div>
