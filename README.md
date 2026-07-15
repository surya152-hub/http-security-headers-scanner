# HTTP Security Headers Scanner

A professional command-line tool that analyzes a website's HTTP security headers, calculates a security score, and generates detailed reports in TXT and JSON formats.

![Python](https://img.shields.io/badge/Python-3.12+-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Version](https://img.shields.io/badge/Version-1.0.0-brightgreen)

---

## Features

- Accept a URL from the user via CLI
- Validate URL format and scheme
- Send HTTP GET requests with safe redirect following
- Retrieve and analyze all HTTP response headers
- Check for 9 critical security headers:
  - `Strict-Transport-Security` (HSTS)
  - `Content-Security-Policy` (CSP)
  - `X-Frame-Options`
  - `X-Content-Type-Options`
  - `Referrer-Policy`
  - `Permissions-Policy`
  - `Cross-Origin-Resource-Policy`
  - `Cross-Origin-Opener-Policy`
  - `Cross-Origin-Embedder-Policy`
- Display Present, Missing, and Header Value for each check
- Explain why each header is important
- Calculate a security score out of 100
- Assign a grade (A-F) and risk level (Low-Critical)
- Generate reports in TXT and JSON formats
- Display clean, colored terminal output
- Handle invalid URLs, SSL errors, redirects, connection errors, DNS failures, and timeouts gracefully

---

## Project Architecture

```
                    main.py (CLI Entry Point)
                         │
         ┌───────────────┼───────────────┐
         ▼               ▼               ▼
    validator.py     scanner.py      display.py
    (URL validation) (HTTP requests)  (terminal output)
                         │
                         ▼
                    checker.py
                    (header analysis)
                         │
                         ▼
                    scorer.py
                    (score + grade + risk)
                         │
                         ▼
                    reporter.py
                    (TXT + JSON reports)
```

### Module Responsibilities

| Module | Purpose |
|--------|---------|
| `main.py` | CLI entry point, argparse, orchestration |
| `validator.py` | URL validation and normalization |
| `scanner.py` | HTTP requests, redirect handling, error mapping |
| `checker.py` | Security header detection and analysis |
| `scorer.py` | Score calculation, grade, risk level, recommendations |
| `reporter.py` | TXT and JSON report generation |
| `display.py` | Colored terminal output formatting |
| `constants.py` | Header definitions, weights, color codes |
| `exceptions.py` | Custom exception hierarchy |

---

## Installation

### Prerequisites

- Python 3.12 or higher
- pip package manager

### Steps

1. Clone the repository:

```bash
git clone https://github.com/yourusername/http-security-headers-scanner.git
cd http-security-headers-scanner
```

2. Create a virtual environment:

```bash
python -m venv venv
source venv/bin/activate  # Linux/macOS
venv\Scripts\activate     # Windows
```

3. Install dependencies:

```bash
pip install -r requirements.txt
```

---

## Usage

### Basic Scan

```bash
python -m src.main https://example.com
```

### Verbose Output

```bash
python -m src.main https://example.com -v
```

### JSON Report

```bash
python -m src.main https://example.com -f json
```

### Custom Output Directory

```bash
python -m src.main https://example.com -o ./my-reports
```

### All Options

```bash
python -m src.main --help
```

```
usage: header-scanner [-h] [-V] [-o DIR] [-f {txt,json}] [-v] [-q]
                      [--no-color] [-t SECONDS] [--no-follow-redirects]
                      url

HTTP Security Headers Scanner - Analyze websites for missing or
misconfigured security headers.

positional arguments:
  url                   Target URL to scan (e.g., https://example.com)

options:
  -h, --help            show this help message and exit
  -V, --version         show program's version number and exit
  -o DIR, --output-dir DIR
                        Directory to save reports (default: reports/)
  -f {txt,json}, --format {txt,json}
                        Report format: txt or json (default: txt)
  -v, --verbose         Enable verbose output with detailed information
  -q, --quiet           Suppress all output except errors
  --no-color            Disable colored terminal output
  -t SECONDS, --timeout SECONDS
                        Request timeout in seconds (default: 10)
  --no-follow-redirects
                        Do not follow HTTP redirects
```

---

## Example Scan

```bash
$ python -m src.main https://example.com -v
```

### Terminal Output

```
=======================================================
  HTTP Security Headers Scanner v1.0.0
=======================================================

Target: https://example.com

-------------------------------------------------------
  Header Analysis
-------------------------------------------------------

  [+] PRESENT  Strict-Transport-Security
             Value: max-age=31536000; includeSubDomains
             Why: Forces browsers to use HTTPS connections.

  [-] MISSING  Content-Security-Policy
             Why: Defines allowed content sources for the browser.

  [+] PRESENT  X-Frame-Options
             Value: DENY
             Why: Controls whether the page can be embedded in frames.

  [+] PRESENT  X-Content-Type-Options
             Value: nosniff
             Why: Prevents MIME-type sniffing.

  [-] MISSING  Referrer-Policy
             Why: Controls how much referrer information is sent.

  [-] MISSING  Permissions-Policy
             Why: Controls which browser features and APIs can be used.

  [-] MISSING  Cross-Origin-Resource-Policy
             Why: Prevents other origins from reading your resources.

  [-] MISSING  Cross-Origin-Opener-Policy
             Why: Isolates browsing context from cross-origin openers.

  [-] MISSING  Cross-Origin-Embedder-Policy
             Why: Enables cross-origin isolation for sensitive APIs.

-------------------------------------------------------
  Security Score
-------------------------------------------------------

  Score:    35/100
  Grade:    F
  Risk:     Critical

-------------------------------------------------------
  Recommendations
-------------------------------------------------------

  1. Add Content-Security-Policy - Defines allowed content sources...
  2. Add Strict-Transport-Security - Forces browsers to use HTTPS...
  3. Add X-Frame-Options - Controls whether the page can be embedded...

  Report saved to: reports/report_20250715_184500.txt
```

---

## Example Report (TXT)

```
=======================================================
  HTTP Security Headers Scanner v1.0.0
=======================================================

  Target:          https://example.com
  Scan Date:       2025-07-15 18:45:00 UTC
  Scan Duration:   182 ms
  Python:          3.13.5

-------------------------------------------------------
  Header Analysis
-------------------------------------------------------

  [+] PRESENT  Strict-Transport-Security
             Value: max-age=31536000; includeSubDomains
             Why: Forces browsers to use HTTPS connections...

  [-] MISSING  Content-Security-Policy
             Why: Defines allowed content sources for the browser...

-------------------------------------------------------
  Summary
-------------------------------------------------------

  Total Headers Checked:  9
  Headers Found:          4
  Headers Missing:        5

-------------------------------------------------------
  Security Score
-------------------------------------------------------

  Score:    44/100
  Grade:    F
  Risk:     Critical

-------------------------------------------------------
  Recommendations
-------------------------------------------------------

  1. Add Content-Security-Policy - Defines allowed content sources...
  2. Add Referrer-Policy - Controls how much referrer information...
  3. Add Permissions-Policy - Controls which browser features...

=======================================================
  Report generated by HTTP Security Headers Scanner
  Version 1.0.0
=======================================================
```

---

## Example Report (JSON)

```json
{
  "metadata": {
    "scanner_version": "1.0.0",
    "python_version": "3.13.5",
    "scan_date": "2025-07-15 18:45:00 UTC",
    "scan_duration_ms": 182.45,
    "url": "https://example.com"
  },
  "summary": {
    "total_headers_checked": 9,
    "headers_found": 4,
    "headers_missing": 5
  },
  "score": {
    "score": 44,
    "grade": "F",
    "risk_level": "Critical"
  },
  "headers": {
    "found": [
      {"name": "Strict-Transport-Security", "value": "max-age=31536000"},
      {"name": "X-Frame-Options", "value": "DENY"}
    ],
    "missing": [
      {"name": "Content-Security-Policy", "description": "Defines allowed content sources"}
    ]
  },
  "recommendations": [
    "Add Content-Security-Policy - Defines allowed content sources",
    "Add Referrer-Policy - Controls how much referrer information"
  ]
}
```

---

## Testing

### Run All Tests

```bash
python -m pytest tests/ -v
```

### Run Tests with Coverage

```bash
python -m pytest tests/ -v --cov=src --cov-report=term-missing
```

### Test Structure

| Test File | Tests | Coverage |
|-----------|-------|----------|
| `test_validator.py` | 35 | URL validation, normalization |
| `test_scanner.py` | 22 | HTTP requests, error handling |
| `test_checker.py` | 16 | Header detection, case-insensitive matching |
| `test_scorer.py` | 25 | Score calculation, grades, risk levels |
| `test_reporter.py` | 26 | TXT/JSON reports, metadata |
| `test_display.py` | 12 | Terminal output formatting |
| **Total** | **136** | **100% pass rate** |

---

## Scoring System

### Header Weights

| Header | Weight |
|--------|--------|
| Content-Security-Policy | 20 |
| Strict-Transport-Security | 15 |
| X-Frame-Options | 10 |
| X-Content-Type-Options | 10 |
| Referrer-Policy | 10 |
| Permissions-Policy | 10 |
| Cross-Origin-Resource-Policy | 10 |
| Cross-Origin-Embedder-Policy | 8 |
| Cross-Origin-Opener-Policy | 7 |
| **Total** | **100** |

### Grades

| Grade | Score Range |
|-------|-------------|
| A | 90-100 |
| B | 80-89 |
| C | 70-79 |
| D | 60-69 |
| F | Below 60 |

### Risk Levels

| Risk Level | Score Range |
|------------|-------------|
| Low | 80-100 |
| Medium | 60-79 |
| High | 40-59 |
| Critical | Below 40 |

---

## Future Improvements

- [ ] HTML report with charts and visualizations
- [ ] Batch scanning from URL file
- [ ] Async scanning with aiohttp
- [ ] Scan history with SQLite storage
- [ ] Web dashboard with Flask/FastAPI
- [ ] Docker support
- [ ] CI/CD integration
- [ ] Compliance mapping (OWASP, NIST, PCI-DSS)
- [ ] Custom header definitions via config file

---

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---

## Author

**Your Name** - [your.email@example.com](mailto:your.email@example.com)

GitHub: [yourusername](https://github.com/yourusername)
