# Contributing to HTTP Security Headers Scanner

Thank you for considering contributing to this project! This document provides guidelines and instructions for contributing.

## How to Contribute

### Reporting Bugs

1. Check existing issues to avoid duplicates
2. Open a new issue with a clear title and description
3. Include steps to reproduce the bug
4. Provide your Python version and operating system

### Suggesting Features

1. Open an issue with the "enhancement" label
2. Describe the feature and its use case
3. Explain why it would benefit the project

### Pull Requests

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Make your changes
4. Add or update tests
5. Ensure all tests pass
6. Update documentation if needed
7. Commit with a clear message
8. Push to your fork and submit a Pull Request

## Development Setup

```bash
# Clone the repository
git clone https://github.com/yourusername/http-security-headers-scanner.git
cd http-security-headers-scanner

# Create virtual environment
python -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Install dev dependencies
pip install pytest pytest-cov flake8 mypy
```

## Code Style

### PEP 8

- Use 4 spaces for indentation
- Maximum line length of 88 characters
- Use meaningful variable and function names
- Add docstrings to all public functions and classes

### Type Hints

- Use type hints on all function signatures
- Use `Optional` for values that can be `None`
- Use `Union` for values that can be multiple types

### Example

```python
def validate_url(url: str) -> str:
    """Validate and normalize a URL.

    Args:
        url: The URL string to validate.

    Returns:
        The normalized URL string.

    Raises:
        InvalidURLError: If the URL is not valid.
    """
    pass
```

## Running Tests

```bash
# Run all tests
pytest

# Run with coverage
pytest --cov=src --cov-report=term-missing

# Run specific test file
pytest tests/test_validator.py
```

## Linting

```bash
# Check code style
flake8 src/ tests/

# Type checking
mypy src/
```

## Commit Messages

Use clear, descriptive commit messages:

```
feat: add JSON report export format
fix: handle SSL certificate errors gracefully
docs: update README with new usage examples
test: add unit tests for scorer module
```

## Questions?

Open an issue if you have questions about contributing.
