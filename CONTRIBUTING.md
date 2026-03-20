# Contributing to BONEHOUND

Thank you for your interest in contributing to BONEHOUND! This document provides guidelines and instructions for contributing.

## 🎯 Code of Conduct

Please read and follow our [Code of Conduct](CODE_OF_CONDUCT.md) to keep our community welcoming and inclusive.

## 📋 How to Contribute

### Reporting Bugs

Before creating bug reports, please check existing issues. When creating a bug report, include:

- **Clear title and description**
- **Steps to reproduce** the issue
- **Expected behavior** vs **actual behavior**
- **Environment details** (OS, Go version, BONEHOUND version)
- **Any relevant logs or screenshots**

**Example:**
```markdown
**Bug**: Query fails with timeout for VirusTotal provider

**Steps to Reproduce:**
1. Run `bonehound query hash <hash>`
2. Wait for timeout

**Expected:** Query completes within 30 seconds
**Actual:** Request times out after 60 seconds

**Environment:**
- OS: Ubuntu 22.04
- Go: 1.21
- BONEHOUND: 1.0.0
```

### Suggesting Features

Feature suggestions are welcome! Please provide:

- **Use case** - Why is this feature needed?
- **Proposed solution** - How should it work?
- **Alternatives considered** - What other approaches were considered?
- **Additional context** - Any relevant information

### Pull Requests

1. **Fork** the repository
2. **Create a branch** from `main`:
   ```bash
   git checkout -b feat/your-feature-name
   ```
3. **Make your changes** following our coding standards
4. **Write tests** for new functionality
5. **Run tests** to ensure everything passes:
   ```bash
   go test ./...
   ```
6. **Commit** with clear, descriptive messages:
   ```bash
   git commit -m "feat: add new provider integration"
   ```
7. **Push** to your fork:
   ```bash
   git push origin feat/your-feature-name
   ```
8. **Open a Pull Request** on GitHub

## 📝 Coding Standards

### Go Code Style

- Follow [Effective Go](https://golang.org/doc/effective_go) guidelines
- Use `gofmt` or `goimports` for formatting
- Keep functions small and focused
- Use meaningful variable and function names
- Add comments for complex logic (not obvious code)

### Commit Message Convention

We follow a modified Conventional Commits format:

- `feat:` - New features
- `fix:` - Bug fixes
- `docs:` - Documentation changes
- `style:` - Code style changes (formatting, etc.)
- `refactor:` - Code refactoring
- `test:` - Test additions or changes
- `chore:` - Maintenance tasks

**Examples:**
```bash
feat: add PolySwarm provider implementation
fix: resolve race condition in worker pool
docs: update README with API examples
refactor: simplify scoring engine logic
test: add unit tests for vault encryption
```

### Testing Requirements

- **New features** must include unit tests
- **Bug fixes** should include regression tests
- **Aim for >80% coverage** on new code
- **Run tests with race detector:**
  ```bash
  go test -race ./...
  ```

## 🏗️ Architecture Guidelines

### Provider Implementation

When adding a new intelligence provider:

1. **Create provider file** in `internal/providers/`:
   ```bash
   internal/providers/newprovider.go
   ```

2. **Implement Provider interface:**
   ```go
   type NewProviderProvider struct {
       BaseProvider
       client *resty.Client
   }

   func (p *NewProviderProvider) Initialize(config ProviderConfig) error
   func (p *NewProviderProvider) HealthCheck(ctx context.Context) error
   func (p *NewProviderProvider) Query(ctx context.Context, req *QueryRequest) (*QueryResult, error)
   ```

3. **Add provider to registry** in `cmd/bonehound/commands/provider.go`

4. **Write tests** in `internal/providers/newprovider_test.go`

### Command Implementation

When adding a new CLI command:

1. **Create command file** in `cmd/bonehound/commands/`:
   ```bash
   cmd/bonehound/commands/newcmd.go
   ```

2. **Follow Cobra patterns:**
   ```go
   func NewNewCmd() *cobra.Command {
       cmd := &cobra.Command{
           Use:   "newcmd",
           Short: "Description",
           Long:  "Detailed description",
           RunE: func(cmd *cobra.Command, args []string) error {
               // Implementation
           },
       }
       // Add flags
       cmd.Flags().StringP("flag", "f", "", "description")
       return cmd
   }
   ```

3. **Register command** in `cmd/bonehound/main.go`

## 🔒 Security Guidelines

### Handling Sensitive Data

- **Never commit** API keys, passwords, or credentials
- **Use the vault** for credential storage
- **Redact sensitive data** in logs and error messages
- **Review code** for potential security issues

### Security Vulnerabilities

If you discover a security vulnerability:

1. **Do NOT** create a public issue
2. **Email** mohamed_armaoui@proton.me
3. **Include** detailed description and reproduction steps
4. **Allow** 48 hours for initial response

## 📚 Documentation

### Code Comments

- **Exported functions** should have doc comments
- **Complex algorithms** need explanation
- **API endpoints** should include examples
- **Configuration options** should be documented

### README Updates

When adding features, update:

- **Features section** - List new capability
- **Command reference** - Add command documentation
- **Examples** - Include usage examples
- **Configuration** - Document new options

## 🧪 Testing Checklist

Before submitting a PR, ensure:

- [ ] All tests pass: `go test ./...`
- [ ] No race conditions: `go test -race ./...`
- [ ] Code is formatted: `gofmt -d .`
- [ ] Linter passes: `golangci-lint run`
- [ ] Documentation is updated
- [ ] Examples work as documented

## 🚀 Release Process

Releases follow semantic versioning (MAJOR.MINOR.PATCH):

- **MAJOR** - Breaking changes
- **MINOR** - New features (backward compatible)
- **PATCH** - Bug fixes (backward compatible)

### Release Checklist

- [ ] Update version in `cmd/bonehound/main.go`
- [ ] Update CHANGELOG.md
- [ ] Tag release: `git tag -a v1.0.0 -m "Release v1.0.0"`
- [ ] Push tag: `git push origin v1.0.0`
- [ ] GitHub Actions creates release automatically

## 💬 Getting Help

- **GitHub Discussions** - General questions and discussions
- **GitHub Issues** - Bug reports and feature requests
- **Email** - For sensitive matters

## 🙏 Thank You!

Your contributions make BONEHOUND better for everyone. We appreciate your time and effort!

---

<div align="center">

**BONEHOUND** — Built with ❤️ for the security community

</div>
