# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 1.0.x   | :white_check_mark: |
| < 1.0   | :x:                |

## Reporting a Vulnerability

We take the security of BONEHOUND seriously. If you believe you have found a security vulnerability, please report it to us as described below.

### How to Report

**Please do NOT report security vulnerabilities through public GitHub issues.**

Instead, please report them via email to **mohamed_armaoui@proton.me** with the following information:

- Description of the vulnerability
- Steps to reproduce the issue
- Potential impact of the vulnerability
- Any suggested fixes (if applicable)
- Your contact information for follow-up

### What to Expect

- **Initial Response**: Within 48 hours
- **Status Update**: Within 5 business days
- **Resolution Timeline**: Depends on severity, typically 7-30 days

### Process

1. **Submit Report** - Send detailed vulnerability report to security email
2. **Acknowledgment** - We will acknowledge receipt within 48 hours
3. **Assessment** - Security team evaluates the report
4. **Resolution** - We develop and test a fix
5. **Release** - Patch is released with appropriate disclosure
6. **Credit** - Reporter is credited (unless anonymity requested)

### Disclosure Policy

- We will notify the reporter when the vulnerability is fixed
- Public disclosure will be coordinated with the reporter
- We request 30 days between fix release and public disclosure

## Security Best Practices for Users

### Credential Management

- **Use the vault** - Store API keys in the encrypted vault, not environment variables
- **Strong passwords** - Use strong master passwords for vault encryption
- **Rotate keys** - Regularly rotate API credentials
- **Limit access** - Use minimum required permissions for API keys

### Operational Security

- **Review downloads** - Scan downloaded samples in isolated environments
- **Monitor logs** - Regularly review BONEHOUND logs for anomalies
- **Update regularly** - Keep BONEHOUND updated with latest security patches
- **Network segmentation** - Run BONEHOUND in appropriate network zones

### API Security

- **Use HTTPS** - Always use HTTPS for API communications
- **Validate certificates** - Don't disable SSL verification
- **Rate limiting** - Respect provider

## Security Features

### Encryption

- **Vault Encryption**: AES-256-GCM for credential storage
- **Key Derivation**: Argon2id for password hashing
- **Transport Security**: TLS 1.3 for API communications

### Access Control

- **API Authentication**: Optional API key authentication for REST API
- **Vault Lock**: Automatic vault locking after timeout
- **File Permissions**: Restrictive file permissions (0600) for sensitive files

### Audit

- **Logging**: Comprehensive logging of operations
- **No Credential Logging**: API keys and passwords never logged
- **Audit Trail**: Query history for compliance

## Known Limitations

- Downloaded samples should be handled with appropriate caution
- API rate limits depend on provider tier
- Local cache should be protected with appropriate file permissions

## Security Updates

Security updates are announced via:

- GitHub Security Advisories
- Release notes
- Direct notification for critical issues

## Acknowledgments

We would like to thank the following for their contributions to our security:

- All security researchers who responsibly disclose vulnerabilities
- The Go security team for their excellent guidance
- Our community members who help improve our security posture

---

<div align="center">

**BONEHOUND** — Security-first threat intelligence platform

</div>
