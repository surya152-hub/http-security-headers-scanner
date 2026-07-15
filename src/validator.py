"""
Validator Module

This module handles URL validation and sanitization for the scanner.
It ensures that user-provided URLs are properly formatted and safe
to use before making HTTP requests.

Functions:
    validate_url: Main validation function that checks URL format.
    normalize_url: Ensures URL has proper scheme and formatting.
"""

import re
from urllib.parse import urlparse, urlunparse

from src.exceptions import InvalidURLError


def validate_url(url: str) -> str:
    """Validate and normalize a URL string.

    Checks that the URL is properly formatted, has a valid scheme
    (http or https), and contains a valid domain.

    Args:
        url: The raw URL string to validate.

    Returns:
        The normalized URL string.

    Raises:
        InvalidURLError: If the URL is not valid or cannot be normalized.
    """
    # Reject empty or whitespace-only input
    if not url or not url.strip():
        raise InvalidURLError("URL cannot be empty.")

    # Normalize first (add scheme, clean up)
    normalized = normalize_url(url)

    # Parse the normalized URL
    parsed = urlparse(normalized)

    # Validate scheme is http or https
    if parsed.scheme not in ("http", "https"):
        raise InvalidURLError(
            f"Invalid scheme '{parsed.scheme}'. Only http and https are allowed."
        )

    # Validate that a domain is present
    if not parsed.hostname:
        raise InvalidURLError("URL must contain a valid domain name.")

    # Validate hostname format (basic check)
    # Allows alphanumeric, hyphens, dots, and port numbers
    hostname_pattern = re.compile(
        r"^[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?"
        r"(\.[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?)*$"
    )
    if not hostname_pattern.match(parsed.hostname):
        raise InvalidURLError(f"Invalid domain name: '{parsed.hostname}'")

    return normalized


def normalize_url(url: str) -> str:
    """Ensure URL has a proper scheme and formatting.

    Adds https:// if no scheme is present and cleans up
    any formatting issues like extra whitespace.

    Args:
        url: The URL string to normalize.

    Returns:
        The normalized URL string.

    Raises:
        InvalidURLError: If the URL cannot be normalized.
    """
    # Strip leading/trailing whitespace
    url = url.strip()

    if not url:
        raise InvalidURLError("URL cannot be empty.")

    # Check if URL already has a scheme using urlparse
    # A scheme like "http" or "ftp" appears before ":" in the URL
    # We detect this by checking if "://" exists OR if a scheme-like
    # pattern appears at the start (e.g., "javascript:", "mailto:")
    # Note: scheme pattern excludes dots to avoid matching "example.com:" as a scheme
    has_scheme = "://" in url or re.match(r"^[a-zA-Z][a-zA-Z0-9+\-]*:", url)
    if not has_scheme:
        url = "https://" + url

    # Parse and rebuild to clean up formatting
    try:
        parsed = urlparse(url)
    except ValueError as e:
        raise InvalidURLError(f"Malformed URL: {e}")

    # Rebuild the URL with clean formatting
    # This removes double slashes, normalizes ports, etc.
    normalized = urlunparse((
        parsed.scheme,
        parsed.netloc.lower(),
        parsed.path,
        parsed.params,
        parsed.query,
        "",  # Remove fragment for cleaner URLs
    ))

    return normalized
