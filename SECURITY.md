# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 1.0.x   | :white_check_mark: |
| < 1.0   | :x:                |

## Reporting a Vulnerability

If you discover a security vulnerability within this project, please send an email to [your.email@example.com]. All security vulnerabilities will be promptly addressed.

### What to include

- Description of the vulnerability
- Steps to reproduce
- Potential impact
- Suggested fix (if any)

### Response timeline

- **Acknowledgment**: Within 48 hours
- **Initial assessment**: Within 1 week
- **Fix or mitigation**: Within 2 weeks for critical issues

## Security Best Practices for Users

When using this tool, follow these security practices:

1. **Run in a controlled environment**: This tool makes HTTP requests to external URLs
2. **Review reports**: Generated reports contain website metadata
3. **Secure storage**: Store reports securely as they may contain sensitive information
4. **Network permissions**: Ensure you have authorization to scan target URLs
5. **Rate limiting**: Be respectful of target servers; do not overwhelm them

## Responsible Disclosure

We follow responsible disclosure practices:

1. Report vulnerabilities privately first
2. Allow reasonable time for fixes before public disclosure
3. Work collaboratively to understand and resolve issues

## Scope

This security policy applies to:

- The scanner tool itself
- Dependencies listed in `requirements.txt`
- Project configuration files

Out of scope:

- Security of target websites being scanned
- Third-party services or tools

## Contact

For security concerns, contact: [your.email@example.com]
