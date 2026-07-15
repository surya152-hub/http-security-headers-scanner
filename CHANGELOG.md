# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2025-07-15

### Added

#### Core Features
- URL validation and normalization with scheme detection
- HTTP GET requests with configurable timeout
- Redirect following with chain tracking
- SSL certificate verification (disabled by default for scanner compatibility)
- Security header checking for 9 critical headers:
  - Strict-Transport-Security (HSTS)
  - Content-Security-Policy (CSP)
  - X-Frame-Options
  - X-Content-Type-Options
  - Referrer-Policy
  - Permissions-Policy
  - Cross-Origin-Resource-Policy
  - Cross-Origin-Opener-Policy
  - Cross-Origin-Embedder-Policy
- Case-insensitive header matching (RFC 7230 compliant)
- Weighted security score calculation (0-100)
- Letter grade assignment (A-F)
- Risk level assessment (Low, Medium, High, Critical)
- Prioritized recommendations for missing headers

#### Reporting
- TXT report generation with full metadata
- JSON report generation with structured data
- Timestamped report filenames
- Scan metadata: scanner version, Python version, scan duration, timestamp

#### CLI Interface
- argparse-based CLI with comprehensive options
- Verbose mode (-v) for detailed output
- Quiet mode (-q) for silent operation
- Color output with --no-color flag
- Configurable timeout (-t)
- Redirect control (--no-follow-redirects)
- Report format selection (-f txt/json)
- Custom output directory (-o)

#### Terminal Output
- ANSI color-coded output
- Risk level color mapping
- Header presence/absence indicators
- Numbered recommendation list

#### Error Handling
- Custom exception hierarchy (ScannerError base)
- InvalidURL detection and rejection
- Connection error handling
- DNS resolution failure detection
- SSL certificate error handling
- Timeout handling with configurable duration
- Too many redirects detection

#### Testing
- 136 unit tests with 100% pass rate
- Mocked HTTP requests (no network dependency)
- URL validation edge case coverage
- Error condition testing
- Report content verification

#### Project Structure
- Modular Python architecture
- PEP 8 compliant code
- Type hints on all functions
- Comprehensive docstrings
- Professional GitHub-ready structure

### Dependencies
- requests>=2.31.0 (HTTP library)
- colorama>=0.4.6 (terminal colors)

---

## Release Notes

### v1.0.0 - Initial Release

This is the first stable release of the HTTP Security Headers Scanner.

**What's New:**
- Complete scanning pipeline from URL input to report generation
- Professional CLI interface with multiple output options
- Comprehensive error handling for all failure modes
- Weighted scoring system with grades and risk levels
- Both TXT and JSON report formats
- 136 unit tests ensuring reliability

**Breaking Changes:**
- None (initial release)

**Known Issues:**
- SSL verification disabled by default (some sites have cert issues)
- No batch scanning support (single URL per scan)

**Upgrade Path:**
- N/A (initial release)

---

## Version History

| Version | Date | Status |
|---------|------|--------|
| 1.0.0 | 2025-07-15 | Stable |
