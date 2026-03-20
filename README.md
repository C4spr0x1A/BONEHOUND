<div align="center">

![BONEHOUND Logo](docs/assets/logo.png)

# BONEHOUND

**Behavioral Object Network for Heuristic Observation and Unified Neutralization Detection**

[![Version](https://img.shields.io/badge/version-1.0.0--beta-blue)](https://github.com/c4spr0x1a/bonehound/releases)
[![Go](https://img.shields.io/badge/go-1.21+-blue)](https://golang.org)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Status](https://img.shields.io/badge/status-beta-yellow)]()

> ⚠️ **Beta Software** - Some features are under active development. See [Provider Status](#intelligence-providers) for details.

</div>

---

## Screenshots

### Provider Intelligence Dashboard
![Providers](docs/screenshots/01-providers.png)

### MITRE ATT&CK Mapping
![ATT&CK Mapping](docs/screenshots/02-attack-mapping.png)

### IOC Enrichment & Relationship Graph
![Enrichment](docs/screenshots/03-enrichment.png)

### REST API Server
![REST API](docs/screenshots/04-rest-api.png)

### Terminal User Interface
![TUI Dashboard](docs/screenshots/05-tui-dashboard.png)

---

> **Threat Intelligence Consolidation Platform (Beta)**
>
> BONEHOUND orchestrates parallel queries across multiple intelligence providers, normalizes responses into a unified schema, and applies heuristic scoring to deliver actionable threat assessments. Built in Go for performance, security, and reliability.
>
> **Current Status**: 4 providers fully functional (VirusTotal, Malware Bazaar, URLhaus, AlienVault OTX). Additional providers and features under active development.

---

## Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Quick Start](#quick-start)
- [Installation](#installation)
- [Command Reference](#command-reference)
- [Intelligence Providers](#intelligence-providers)
- [REST API](#rest-api)
- [Configuration](#configuration)
- [Use Cases](#use-cases)
- [Architecture](#architecture)
- [Development](#development)
- [Contributing](#contributing)
- [License](#license)

---

## Overview

BONEHOUND is a threat intelligence consolidation platform written in Go. It helps security teams gather, correlate, and act on threat intelligence by:

- Querying multiple intelligence providers simultaneously via an async worker pool
- Normalizing all responses into the Universal Threat Schema (UTS)
- Applying heuristic confidence scoring with consensus detection
- Caching results to reduce API costs and improve response times
- Providing multiple interfaces: CLI, REST API, and TUI dashboard

### Provider Status

| Provider | Status | Notes |
|----------|--------|-------|
| **VirusTotal** | ✅ Working | Full integration, requires API key |
| **Malware Bazaar** | ✅ Working | Full integration, requires API key |
| **URLhaus** | ✅ Working | Full integration, requires API key |
| **AlienVault OTX** | ✅ Working | Full integration, requires API key |
| **Hybrid Analysis** | ⚠️ Setup Required | Requires API key with 'restricted' level access or higher |
| **Other Providers** | 🚧 In Development | Framework ready, implementation in progress |

### What Makes BONEHOUND Different

| Feature | BONEHOUND | Other Tools |
|---------|-----------|-------------|
| **Concurrency** | 20+ parallel workers | Sequential queries |
| **Schema** | Universal Threat Schema | Provider-specific formats |
| **Security** | Argon2 + AES-256-GCM vault | Plain text configs |
| **Scoring** | Heuristic confidence engine | Raw detection counts |
| **Caching** | SQLite with TTL | No caching |
| **Interfaces** | CLI + REST API + TUI | CLI only |

---

## Features

### Core Capabilities (Fully Implemented)

- **Multi-Provider Queries** - Query 4+ intelligence providers simultaneously
- **Encrypted Vault** - Argon2 key derivation + AES-256-GCM encryption
- **SQLite Caching** - Reduce API costs with intelligent caching
- **Async Orchestration** - Worker pool for parallel API calls
- **Rate Limiting** - Adaptive backoff with jitter per provider

### Advanced Features

- **YARA Scanning** - Local rule scanning with management ✅
- **ATT&CK Mapping** - Map malware families to MITRE ATT&CK techniques ✅
- **IOC Enrichment** - Build relationship graphs (shows "no data" when unavailable) ✅
- **TUI Dashboard** - Interactive terminal interface with REAL provider queries ✅
- **MISP Integration** - Push/pull threat intelligence 🚧 Client implemented, UX in progress
- **Alert System** - Real-time notifications via Slack/Teams/webhooks 🚧 In-memory, no persistence
- **Bulk Operations** - Deduplication works, batch queries in development 🚧
- **REST API** - API server with health endpoints 🚧 Query endpoints return demo data
- **Playbook Automation** - YAML-based automation 🚧 Stub implementation

### Feature Status Legend

| Symbol | Meaning |
|--------|---------|
| ✅ | Fully implemented and working |
| 🚧 | Under active development |
| ⚠️ | Requires additional setup |

---

## Quick Start

### 1. Install

```bash
# Clone and build
git clone https://github.com/c4spr0x1a/bonehound.git
cd bonehound
go build -o bonehound ./cmd/bonehound

# Or install directly
go install github.com/c4spr0x1a/bonehound/cmd/bonehound@latest
```

### 2. Setup Vault

```bash
# Initialize encrypted vault (prompts for master password)
./bonehound vault init

# Store API credentials
./bonehound vault set virustotal YOUR_VT_API_KEY
./bonehound vault set hybrid-analysis YOUR_HA_API_KEY
./bonehound vault set alienvault YOUR_OTX_API_KEY
```

### 3. Query Intelligence

```bash
# Query hash across all providers
./bonehound query hash 44d88612fea8a8f36de82e1278abb02f

# Query domain reputation
./bonehound query domain malicious-site.com

# Generate Markdown report
./bonehound report generate --query-type hash --query-value <sha256> --format markdown
```

---

## Installation

### Prerequisites

- Go 1.21 or later
- SQLite 3.x (for caching layer)
- API credentials for desired providers

### Build from Source

```bash
# Clone repository
git clone https://github.com/c4spr0x1a/bonehound.git
cd bonehound

# Download dependencies
go mod download

# Build binary
go build -o bonehound ./cmd/bonehound

# Install to PATH
go install ./cmd/bonehound
```

### Verify Installation

```bash
./bonehound version
./bonehound --help
```

### Docker Deployment

```bash
# Build Docker image
docker build -t bonehound:latest .

# Run container
docker run -it bonehound:latest version

# Or use docker-compose
docker-compose up -d
```

---

## Command Reference

### Query Commands

```bash
# Hash intelligence (MD5, SHA1, SHA256)
./bonehound query hash <HASH>

# Domain reputation
./bonehound query domain <DOMAIN>

# IP address intelligence
./bonehound query ip <IP_ADDRESS>

# URL analysis
./bonehound query url <URL>

# Local file analysis
./bonehound query file /path/to/suspicious.exe

# CVE vulnerability lookup
./bonehound query cve CVE-2024-1234

# Malware family intelligence
./bonehound query family emotet
```

### Vault Management

```bash
# Initialize vault
./bonehound vault init

# Store credential
./bonehound vault set <provider> <api-key>

# List providers
./bonehound vault list

# Export backup
./bonehound vault export backup.enc
```

### YARA Operations

```bash
# Scan file
./bonehound yara scan /path/to/sample.exe

# Scan directory
./bonehound yara scan-dir /malware/samples --recursive

# Add rule
./bonehound yara add custom-rule.yar

# List rules
./bonehound yara list
```

### ATT&CK Mapping

```bash
# Map malware family
./bonehound attack map --family <family_name>

# Map tags
./bonehound attack map --tags "ransomware,apt"

# Get technique details
./bonehound attack technique T1059

# Display matrix
./bonehound attack matrix
```

### IOC Enrichment

```bash
# Build enrichment chain
./bonehound enrich chain --hash <sha256> --depth 2
./bonehound enrich chain --domain malicious.com
./bonehound enrich chain --ip 192.168.1.1
```

### MISP Integration

```bash
# Connect to MISP
./bonehound misp connect --url https://misp.example.com --key <api-key>

# Search events
./bonehound misp search --type domain --value malicious.com

# Push IOC
./bonehound misp push --event <event-id> --hash <sha256>

# Sync
./bonehound misp sync --direction bidirectional
```

### Alert Management

```bash
# List alerts
./bonehound alert list

# Add rule
./bonehound alert rule add --name "High Score" --condition "score > 80"

# Test alert
./bonehound alert test --level critical
```

### Bulk Operations

```bash
# Batch query
./bonehound bulk query --file iocs.txt --type hash

# Compare lists
./bonehound bulk compare --file1 list1.txt --file2 list2.txt

# Deduplicate
./bonehound bulk dedup --file iocs.txt --output clean.txt
```

### REST API Server

```bash
# Start server
./bonehound server --port 8080

# With authentication
./bonehound server --port 8080 --api-key my-secret-key

# With TLS
./bonehound server --port 8080 --tls-cert cert.pem --tls-key key.pem
```

### TUI Dashboard

```bash
# Launch TUI
./bonehound tui
```

---

## Intelligence Providers

| Provider | Type | Capabilities | Free Tier | Status |
|----------|------|--------------|-----------|--------|
| **VirusTotal** | Sandbox/Aggregator | Hash, Domain, IP, URL, File | 4 req/min | Available |
| **Hybrid Analysis** | Sandbox | Hash, File, Behavioral | 10 req/min | Available |
| **AlienVault OTX** | Threat Feed | Hash, Domain, IP, URL | 20 req/min | Available |
| **URLhaus** | URL Database | URL, Hash, Payload | 30 req/min | Available |
| **MalShare** | Sample Repo | Hash, Download | 5 req/min | Available |
| **PolySwarm** | Decentralized | Hash, Domain, IP, URL | 10 req/min | Available |
| **Malpedia** | Encyclopedia | Family, Actor, Sample | 6 req/min | Available |
| **Triage** | Sandbox | Hash, File, URL | 30 req/min | Available |
| **Malware Bazaar** | Sample Repo | Hash, Download, Tag | 30 req/min | Available |
| **ThreatFox** | IOC Repository | IOC, Tag, Family | 30 req/min | Available |
| **NIST NVD** | Vulnerability | CVE, CPE, CWE | 5 req/sec | Available |
| **VulnCheck** | Vulnerability | CVE, KEV | 10 req/min | Available |

### API Credential Acquisition

| Provider | Registration URL |
|----------|------------------|
| VirusTotal | https://www.virustotal.com/gui/join-us |
| Hybrid Analysis | https://www.hybrid-analysis.com/signup |
| AlienVault OTX | https://otx.alienvault.com/api |
| URLhaus | https://urlhaus.abuse.ch/api/ |
| MalShare | https://malshare.com/doc.php |
| PolySwarm | https://docs.polyswarm.io/consumers |
| Malpedia | DM @malpedia on Twitter/X |
| Triage | https://tria.ge/signup |
| Malware Bazaar | https://bazaar.abuse.ch/api/ |
| ThreatFox | https://threatfox.abuse.ch/api/ |
| NIST NVD | https://nvd.nist.gov/developers |
| VulnCheck | https://vulncheck.com/signin |

---

## REST API

### Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/health` | Health check |
| GET | `/version` | Version information |
| POST | `/api/v1/query` | General query |
| GET | `/api/v1/query/hash` | Query by hash |
| GET | `/api/v1/query/domain` | Query by domain |
| GET | `/api/v1/query/ip` | Query by IP |
| GET | `/api/v1/query/url` | Query by URL |
| GET | `/api/v1/providers` | List providers |
| POST | `/api/v1/batch` | Batch queries |
| POST | `/api/v1/yara/scan` | YARA scan |
| GET | `/api/v1/attack/map` | ATT&CK mapping |
| GET | `/api/v1/enrich` | IOC enrichment |

### Example Requests

```bash
# Health check
curl http://localhost:8080/health

# Query hash
curl -X POST http://localhost:8080/api/v1/query \
  -H "Content-Type: application/json" \
  -d '{"type":"hash","value":"44d88612fea8a8f36de82e1278abb02f"}'

# List providers
curl http://localhost:8080/api/v1/providers

# With API key authentication
curl http://localhost:8080/api/v1/providers \
  -H "X-API-Key: your-api-key"
```

---

## Configuration

### File Locations

```
~/.bonehound/
├── vault.key         # Encryption key (0600 permissions)
├── vault.db          # Encrypted credentials
├── cache.db          # Query cache (SQLite)
├── config.yaml       # Configuration file
├── yara/
│   └── rules/        # YARA rules directory
└── playbooks/        # Automation playbooks
```

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `BONEHOUND_CONFIG` | Config file path | `~/.bonehound/config.yaml` |
| `BONEHOUND_VAULT` | Vault directory | `~/.bonehound` |
| `BONEHOUND_CACHE` | Enable caching | `true` |
| `BONEHOUND_WORKERS` | Worker count | `20` |
| `BONEHOUND_TIMEOUT` | Default timeout | `30s` |
| `MISP_URL` | MISP instance URL | - |
| `MISP_API_KEY` | MISP API key | - |

---

## Use Cases

### 1. SOC Triage Workflow

```bash
# 1. Hash comes from EDR alert
./bonehound query hash <malicious_hash> --format json

# 2. If suspicious, enrich with relationships
./bonehound enrich chain --hash <malicious_hash> --depth 2

# 3. Map to ATT&CK for context
./bonehound attack map --family <detected_family>

# 4. Generate report for ticket
./bonehound report generate --query-type hash --query-value <hash> --format markdown
```

### 2. Threat Hunting

```bash
# Bulk query list of IOCs
./bonehound bulk query --file ioc_list.txt --type domain

# Export results for SIEM
./bonehound bulk query --file ioc_list.txt --type hash --output results.json
```

### 3. Automated Monitoring

```bash
# Start server for API access
./bonehound server --port 8080 --api-key <key>

# Configure alerts
./bonehound alert rule add --name "High Threat" --condition "score > 80"
./bonehound alert webhook add slack https://hooks.slack.com/...
```

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                      BONEHOUND ENGINE                           │
├─────────────────────────────────────────────────────────────────┤
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────────┐  │
│  │   Cobra     │  │   TUI       │  │   REST API              │  │
│  │   CLI       │  │   Dashboard │  │   Server                │  │
│  └──────┬──────┘  └──────┬──────┘  └───────────┬─────────────┘  │
│         │                │                      │                │
│         └────────────────┼──────────────────────┘                │
│                          │                                       │
│              ┌───────────▼───────────┐                          │
│              │   Orchestrator Core   │                          │
│              │   (Worker Pool)       │                          │
│              └───────────┬───────────┘                          │
│                          │                                       │
│    ┌─────────────────────┼─────────────────────┐                │
│    │                     │                     │                │
│    ▼                     ▼                     ▼                │
│ ┌──────┐          ┌──────────┐          ┌──────────┐           │
│ │ Rate │          │  Cache   │          │ Scoring  │           │
│ │Limit │          │  (SQLite)│          │  Engine  │           │
│ └──────┘          └──────────┘          └──────────┘           │
│    │                     │                     │                │
│    └─────────────────────┼─────────────────────┘                │
│                          │                                       │
│              ┌───────────▼───────────┐                          │
│              │   Provider Registry   │                          │
│              │   (13 Providers)      │                          │
│              └───────────────────────┘                          │
└─────────────────────────────────────────────────────────────────┘
```

---

## Development

### Prerequisites

- Go 1.21+
- SQLite 3.x
- Git

### Build Commands

```bash
# Download dependencies
go mod download

# Build binary
go build -o bonehound ./cmd/bonehound

# Run tests
go test ./...

# Run with race detector
go build -race ./cmd/bonehound
```

### Project Structure

```
BONEHOUND/
├── cmd/bonehound/              # CLI entry point
│   ├── main.go                 # Application bootstrap
│   └── commands/               # Command handlers
├── internal/
│   ├── providers/              # Intelligence providers (13)
│   ├── engine/                 # Core orchestration
│   ├── vault/                  # Encrypted credential store
│   ├── schema/                 # Universal Threat Schema
│   ├── cache/                  # SQLite caching
│   ├── ratelimit/              # Rate limiting
│   ├── yara/                   # YARA scanning
│   ├── attack/                 # ATT&CK mapping
│   ├── enrich/                 # IOC enrichment
│   ├── misp/                   # MISP integration
│   ├── alert/                  # Alert management
│   ├── api/                    # REST API server
│   └── tui/                    # Terminal UI
├── configs/                    # Example configurations
├── docs/                       # Documentation
├── Dockerfile                  # Container build
├── docker-compose.yml          # Container orchestration
└── go.mod                      # Go module definition
```

---

## Testing

```bash
# Run all tests
go test ./...

# Run with coverage
go test -cover ./...

# Run specific package
go test ./internal/providers -v
go test ./internal/vault -v
go test ./internal/engine -v
```

---

## Contributing

We welcome contributions. Please see [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

### Quick Start for Contributors

```bash
# Fork and clone
git clone https://github.com/YOUR_USERNAME/bonehound.git
cd bonehound

# Create branch
git checkout -b feature/your-feature

# Make changes and test
go test ./...

# Commit and push
git commit -m "feat: add your feature"
git push origin feature/your-feature
```

---

## License

MIT License - See [LICENSE](LICENSE) file for details.

---

## Contact

- **Repository**: https://github.com/c4spr0x1a/bonehound
- **Issues**: https://github.com/c4spr0x1a/bonehound/issues
- **Discussions**: https://github.com/c4spr0x1a/bonehound/discussions

---

## Disclaimer

BONEHOUND is a tool for legitimate security operations. Users are responsible for:

- Complying with API provider terms of service
- Proper handling of downloaded malware samples
- Appropriate use of intelligence data
- Maintaining required API credentials

The authors assume no liability for misuse or operational impact.

---

<div align="center">

**BONEHOUND** — Enterprise-Grade Threat Intelligence Consolidation

[Report Bug](https://github.com/c4spr0x1a/bonehound/issues) · [Request Feature](https://github.com/c4spr0x1a/bonehound/issues)

</div>
