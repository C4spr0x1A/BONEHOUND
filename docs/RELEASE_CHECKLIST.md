# GitHub Release Checklist

## Pre-Release Verification

### Code Quality
- [ ] All tests pass: `go test ./...`
- [ ] No race conditions: `go test -race ./...`
- [ ] Code is formatted: `gofmt -d .`
- [ ] Linter passes: `golangci-lint run`
- [ ] No TODO/FIXME comments in production code
- [ ] All error messages are clear and helpful

### Documentation
- [ ] README.md is complete and accurate
- [ ] CHANGELOG.md is updated with release notes
- [ ] CONTRIBUTING.md is in place
- [ ] CODE_OF_CONDUCT.md is in place
- [ ] SECURITY.md is in place
- [ ] All commands have help text
- [ ] API endpoints are documented
- [ ] Configuration options are documented

### Build Verification
- [ ] Linux AMD64 build works
- [ ] Linux ARM64 build works
- [ ] macOS AMD64 build works
- [ ] macOS ARM64 build works
- [ ] Windows AMD64 build works
- [ ] Docker image builds successfully
- [ ] docker-compose works

### Feature Verification
- [ ] Query operations work with API keys
- [ ] Vault encryption/decryption works
- [ ] All 13 providers are registered
- [ ] YARA scanning works
- [ ] ATT&CK mapping works
- [ ] IOC enrichment works
- [ ] MISP integration works
- [ ] Alert system works
- [ ] Bulk operations work
- [ ] REST API responds correctly
- [ ] TUI launches without errors

### Security Verification
- [ ] No hardcoded credentials
- [ ] API keys are properly encrypted
- [ ] Sensitive data is redacted in logs
- [ ] TLS configuration works
- [ ] File permissions are correct (0600 for sensitive files)
- [ ] Security scan passes (gosec, govulncheck)

## Release Steps

### 1. Update Version
```bash
# Update version in cmd/bonehound/main.go
version = "1.0.0"
```

### 2. Update CHANGELOG
```bash
# Edit CHANGELOG.md
# Change [Unreleased] to [1.0.0] - YYYY-MM-DD
# Add new [Unreleased] section at top
```

### 3. Commit Changes
```bash
git add .
git commit -m "chore: prepare release v1.0.0"
git push origin main
```

### 4. Create Tag
```bash
git tag -a v1.0.0 -m "Release v1.0.0 - Initial release"
git push origin v1.0.0
```

### 5. GitHub Actions
- [ ] CI/CD pipeline runs successfully
- [ ] All tests pass in CI
- [ ] Build artifacts are created
- [ ] Docker image is built
- [ ] Release is created on GitHub

### 6. Verify Release
- [ ] Release page shows correct version
- [ ] All binaries are attached
- [ ] Release notes are correct
- [ ] Installation instructions work

### 7. Post-Release
- [ ] Update website/documentation
- [ ] Announce on social media
- [ ] Notify community
- [ ] Monitor for issues

## Release Notes Template

```markdown
## BONEHOUND v1.0.0

### 🎯 What's New

BONEHOUND v1.0.0 is the initial release of the enterprise-grade threat intelligence consolidation platform.

### ✨ Key Features

- **13 Intelligence Providers** - VirusTotal, Hybrid Analysis, AlienVault OTX, and more
- **17 CLI Commands** - Complete toolset for threat intelligence operations
- **REST API** - Full API for SIEM/SOAR integration
- **TUI Dashboard** - Interactive terminal interface
- **Encrypted Vault** - Argon2 + AES-256-GCM credential storage
- **Heuristic Scoring** - Confidence scoring with consensus detection
- **YARA Scanning** - Local rule scanning and management
- **ATT&CK Mapping** - MITRE ATT&CK technique mapping
- **IOC Enrichment** - Relationship graph building
- **MISP Integration** - Threat sharing platform support

### 📦 Installation

```bash
# Build from source
git clone https://github.com/c4spr0x1a/bonehound.git
cd bonehound
go build -o bonehound ./cmd/bonehound

# Or download binary
# See Assets below for platform-specific binaries
```

### 🚀 Quick Start

```bash
# Initialize vault
./bonehound vault init

# Add API credentials
./bonehound vault set virustotal YOUR_API_KEY

# Query intelligence
./bonehound query hash 44d88612fea8a8f36de82e1278abb02f
```

### 📊 Statistics

- **Lines of Code**: 15,509
- **Source Files**: 40
- **Test Coverage**: Core packages tested
- **Providers**: 13 integrated
- **Commands**: 17 available

### 🔧 Bug Fixes

- Initial release

### 📝 Documentation

- [README.md](README.md) - Complete usage guide
- [CONTRIBUTING.md](CONTRIBUTING.md) - Contribution guidelines
- [SECURITY.md](SECURITY.md) - Security policy
- [CHANGELOG.md](CHANGELOG.md) - Version history

### 🙏 Thanks

Thank you to everyone who contributed to this release!

### 📞 Support

- **Issues**: https://github.com/c4spr0x1a/bonehound/issues
- **Discussions**: https://github.com/c4spr0x1a/bonehound/discussions
```

## Post-Release Monitoring

### First 24 Hours
- [ ] Monitor GitHub issues
- [ ] Monitor GitHub discussions
- [ ] Check download statistics
- [ ] Respond to user questions

### First Week
- [ ] Collect user feedback
- [ ] Identify common issues
- [ ] Plan bugfix release if needed
- [ ] Update documentation based on questions

### First Month
- [ ] Analyze usage patterns
- [ ] Plan next release features
- [ ] Community engagement
- [ ] Blog post or announcement

---

<div align="center">

**BONEHOUND** — Ready for release!

</div>
