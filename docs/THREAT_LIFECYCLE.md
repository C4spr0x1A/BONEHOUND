# BONEHOUND Threat Lifecycle Management Guide

## Executive Summary

This document describes the operational methodology for integrating BONEHOUND into enterprise threat intelligence workflows. It focuses on threat lifecycle management rather than tool-specific operations.

---

## Phase 1: Indicator Acquisition

### 1.1 Collection Sources

Indicators enter the intelligence pipeline through:

| Source Type | Examples | Confidence Baseline |
|-------------|----------|---------------------|
| Internal Detection | EDR alerts, SIEM correlations | High |
| External Feeds | OTX pulses, vendor feeds | Medium |
| Community Reports | MalwareBazaar, URLhaus | Medium-High |
| Sandbox Analysis | Hybrid Analysis, Triage | High |
| Manual Submission | Analyst-identified samples | Variable |

### 1.2 Identity Fingerprint Classification

All artifacts receive normalized identity fingerprints:

```
Primary Identifiers:
├── Cryptographic Hashes (MD5, SHA1, SHA256)
├── Fuzzy Hashes (SSDeep, TLSH)
├── Import Hashes (Imphash)
└── Certificate Hashes (Authhash)

Secondary Identifiers:
├── Network Indicators (IP, Domain, URL)
├── Behavioral Signatures (YARA, Sigma)
└── Campaign Attributions (MITRE ATT&CK)
```

---

## Phase 2: Telemetry Synthesis

### 2.1 Multi-Source Correlation

BONEHOUND orchestrates queries across intelligence providers to build comprehensive telemetry profiles:

```
                    ┌─────────────────┐
                    │  Query Input    │
                    │  (Hash/Domain)  │
                    └────────┬────────┘
                             │
              ┌──────────────┼──────────────┐
              │              │              │
        ┌─────▼─────┐  ┌─────▼─────┐  ┌─────▼─────┐
        │ Provider A│  │ Provider B│  │ Provider C│
        │ VirusTotal│  │ HA        │  │ OTX       │
        └─────┬─────┘  └─────┬─────┘  └─────┬─────┘
              │              │              │
              └──────────────┼──────────────┘
                             │
                    ┌────────▼────────┐
                    │ Normalization   │
                    │ (UTS Schema)    │
                    └────────┬────────┘
                             │
                    ┌────────▼────────┐
                    │ Scoring Engine  │
                    │ (Confidence)    │
                    └────────┬────────┘
                             │
                    ┌────────▼────────┐
                    │ Unified Verdict │
                    └─────────────────┘
```

### 2.2 Confidence Scoring Methodology

The heuristic scoring engine applies:

1. **Provider Reputation Weights** - Established providers receive higher weight
2. **Detection Ratio Analysis** - Raw detection counts normalized by engine total
3. **Consensus Detection** - Agreement across providers increases confidence
4. **Temporal Decay** - Older intelligence receives reduced weight
5. **Disagreement Penalty** - Conflicting verdicts reduce overall confidence

**Score Interpretation:**

| Score Range | Verdict | Recommended Action |
|-------------|---------|-------------------|
| 70-100 | Malicious | Block, isolate, investigate |
| 40-69 | Suspicious | Monitor, sandbox, enrich |
| 0-39 | Benign/Unknown | Allow with monitoring |

---

## Phase 3: Object Acquisition

### 3.1 Sample Retrieval Protocols

When sample acquisition is authorized:

1. Verify legal/compliance authorization for download
2. Use password-protected archives (password: `infected`)
3. Store in isolated, monitored repository
4. Calculate and verify all hash types
5. Update local cache with acquisition metadata

### 3.2 Chain of Custody

All acquired objects receive:

- Unique object ID
- Acquisition timestamp
- Source attribution
- Hash verification
- Storage location reference

---

## Phase 4: Automated Triage Flows

### 4.1 Playbook Execution Model

Playbooks implement conditional logic for automated investigation:

```yaml
Trigger: New hash indicator
│
├─► Query intelligence providers (parallel)
│
├─► Evaluate aggregated score
│   │
│   ├─► Score ≥ 70: Generate threat report, notify SOC
│   │
│   ├─► Score 40-69: Submit to sandbox, await analysis
│   │
│   └─► Score < 40: Log and monitor
│
└─► Update cache with results
```

### 4.2 Conditional Branch Examples

**High-Confidence Malicious:**
- Generate executive report
- Export IOCs in STIX format
- Trigger blocking rules
- Notify incident response team

**Suspicious/Uncertain:**
- Submit to multiple sandboxes
- Request YARA rule matches
- Search for related campaigns
- Escalate to senior analyst

**Benign:**
- Add to allowlist (pending review)
- Document decision rationale
- Set review reminder (90 days)

---

## Phase 5: Intelligence Persistence

### 5.1 Caching Strategy

Local caching serves multiple purposes:

| Purpose | TTL | Rationale |
|---------|-----|-----------|
| Recent queries | 1 hour | Active investigation support |
| Standard intelligence | 24 hours | API credit conservation |
| Stable indicators | 7 days | Known benign/malicious |
| Campaign data | 30 days | Attribution context |

### 5.2 Cache Invalidation

Cache entries are invalidated when:

- TTL expires (automatic)
- Provider indicates data refresh
- Manual cache clear command
- Verdict changes significantly (>20% score delta)

---

## Phase 6: Report Generation

### 6.1 Output Formats

| Format | Use Case | Audience |
|--------|----------|----------|
| JSON | SIEM integration, automation | Systems |
| Markdown | Human analysis, tickets | Analysts |
| PDF | Executive briefings | Management |
| STIX 2.1 | Threat sharing, MISP | Partners |
| TAXII 2.1 | Automated feed consumption | Platforms |

### 6.2 Report Sections

Standard threat reports include:

1. **Executive Summary** - Verdict, confidence, business impact
2. **Indicator Details** - All observed identifiers
3. **Telemetry Synthesis** - Provider-by-provider breakdown
4. **Behavioral Analysis** - Sandbox observations (if available)
5. **Attribution** - Campaign, actor, TTPs (if known)
6. **Recommendations** - Containment, detection, remediation
7. **Appendix** - Raw data, YARA rules, IOCs

---

## Phase 7: Integration Patterns

### 7.1 SIEM Integration

```
SIEM Alert ──► BONEHOUND gRPC ──► Enrichment ──► Return Context
```

### 7.2 SOAR Integration

```
Playbook Trigger ──► BONEHOUND CLI ──► Results ──► Decision Logic
```

### 7.3 MISP Integration

```
MISP Event ──► BONEHOUND STIX Export ──► Attribute Update
```

---

## Operational Security Guidelines

### Credential Management

- Master password: Minimum 16 characters, stored in password manager
- API keys: Rotate quarterly or upon personnel changes
- Vault backups: Encrypted, offline storage

### Sample Handling

- Never execute samples outside controlled environment
- Use dedicated analysis networks
- Password-protect all archived samples
- Document chain of custody

### API Usage

- Monitor rate limits to avoid service disruption
- Use caching to minimize API calls
- Implement exponential backoff on errors
- Log all API interactions for audit

---

## Compliance Considerations

### Data Retention

- Query logs: 90 days minimum
- Generated reports: 1 year
- Acquired samples: Per organizational policy
- API credentials: Until rotation

### Privacy Requirements

- Redact PII from shared reports
- Verify legal authority for sample acquisition
- Comply with API provider terms of service
- Document data sharing agreements

---

## Appendix A: MITRE ATT&CK Mapping

BONEHOUND supports TTP tagging using MITRE ATT&CK framework:

| TTP ID | Name | Detection Source |
|--------|------|------------------|
| T1059 | Command and Scripting Interpreter | Sandbox |
| T1486 | Data Encrypted for Impact | Static Analysis |
| T1055 | Process Injection | Behavioral |
| T1027 | Obfuscated Files or Information | YARA |

---

## Appendix B: Glossary

| Term | Definition |
|------|------------|
| Identity Fingerprint | Normalized hash/identifier set |
| Telemetry Synthesis | Aggregated sandbox analysis |
| Object Acquisition | Sample download and storage |
| Universal Threat Schema | Normalized data structure |
| Confidence Score | Heuristic threat assessment |
| Playbook | Automated triage workflow |

---

## Document Control

| Version | Date | Author | Changes |
|---------|------|--------|---------|
| 1.0 | 2024-01 | Security Engineering | Initial release |
