# Architecture

## System Overview

The HTTP Security Headers Scanner follows a modular pipeline architecture where each module handles a specific responsibility.

## Data Flow

```
User Input (URL)
      │
      ▼
┌─────────────┐
│  validator   │──► InvalidURLError
│    .py       │
└──────┬──────┘
       │ Valid URL
       ▼
┌─────────────┐
│  scanner     │──► ConnectionError / SSLError / TimeoutError
│    .py       │
└──────┬──────┘
       │ Response Headers
       ▼
┌─────────────┐
│  checker     │──► List[HeaderResult]
│    .py       │
└──────┬──────┘
       │ Header Analysis
       ▼
┌─────────────┐
│  scorer      │──► (score: int, risk_level: str)
│    .py       │
└──────┬──────┘
       │ Score + Recommendations
       ▼
┌─────────────┐     ┌─────────────┐
│  display     │     │  reporter   │
│    .py       │     │    .py      │
└─────────────┘     └─────────────┘
  Terminal Output      Report File
```

## Module Responsibilities

### constants.py
- Central configuration store
- Header definitions and weights
- Color codes and display settings

### exceptions.py
- Custom exception hierarchy
- Error message templates

### validator.py
- URL format validation
- Scheme normalization (http/https)
- Domain validation

### scanner.py
- HTTP request execution
- Session management
- Error translation (requests errors → custom exceptions)

### checker.py
- Header presence detection
- Value extraction
- Metadata enrichment

### scorer.py
- Score calculation using weighted system
- Risk level mapping
- Recommendation generation

### reporter.py
- File generation (TXT, future: JSON, HTML)
- Timestamp management
- Output directory handling

### display.py
- ANSI color output
- Table formatting
- Progress indication

### main.py
- CLI argument parsing (argparse)
- Workflow orchestration
- Top-level error handling

## Scoring Algorithm

```
Score = sum(weight for each present header)

Where:
- Each header has a weight (5-20 points)
- Total possible = 100 points
- Risk levels:
  - 80-100: Excellent
  - 60-79:  Good
  - 40-59:  Fair
  - 0-39:   Poor
```

## Error Handling Strategy

The application uses a custom exception hierarchy:

```
ScannerError (base)
├── InvalidURLError
├── ConnectionError
├── SSLError
├── TimeoutError
├── RedirectError
└── DNSResolutionError
```

Each exception maps to a specific failure mode and provides user-friendly messages.
