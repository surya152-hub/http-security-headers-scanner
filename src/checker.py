"""
Checker Module

This module analyzes HTTP response headers to determine which
security headers are present, missing, or misconfigured.

Functions:
    check_headers: Main function that analyzes all security headers.
    check_single_header: Checks a single header for presence and value.
"""

from typing import Dict, List, Optional

from src.constants import SECURITY_HEADERS


def check_headers(headers: Dict[str, str]) -> List[Dict[str, Optional[str]]]:
    """Check all security headers in the response.

    Iterates through the defined security headers and checks
    each one against the response headers. Returns a list of
    results showing which headers are present or missing.

    HTTP headers are case-insensitive, so this function performs
    case-insensitive matching against the response headers.

    Args:
        headers: Response headers dictionary from the HTTP request.

    Returns:
        List of dictionaries, each containing:
            - name: Header name (str)
            - present: Whether the header is present (bool)
            - value: Header value if present, None otherwise (Optional[str])
            - description: What the header does (str)
            - importance: Why the header matters for security (str)
    """
    results: List[Dict[str, Optional[str]]] = []

    for header_name, description, importance in SECURITY_HEADERS:
        result = check_single_header(header_name, headers)
        results.append(result)

    return results


def check_single_header(
    header_name: str,
    response_headers: Dict[str, str],
) -> Dict[str, Optional[str]]:
    """Check a single security header in the response.

    Looks up the header by name (case-insensitive) and extracts
    its value if present. Includes metadata about what the header
    does and why it matters for security.

    Args:
        header_name: The header name to check (e.g., "X-Frame-Options").
        response_headers: Response headers dictionary from HTTP request.

    Returns:
        Dictionary containing:
            - name: Header name (str)
            - present: Whether the header is present (bool)
            - value: Header value if present, None otherwise (Optional[str])
            - description: What the header does (str)
            - importance: Why the header matters (str)
    """
    # Find the header metadata from our definitions
    description = ""
    importance = ""
    for name, desc, imp in SECURITY_HEADERS:
        if name == header_name:
            description = desc
            importance = imp
            break

    # Perform case-insensitive lookup in response headers
    # HTTP headers are case-insensitive per RFC 7230
    value = _get_header_value(header_name, response_headers)

    return {
        "name": header_name,
        "present": value is not None,
        "value": value,
        "description": description,
        "importance": importance,
    }


def _get_header_value(
    header_name: str,
    response_headers: Dict[str, str],
) -> Optional[str]:
    """Perform case-insensitive header lookup.

    HTTP headers are case-insensitive, so "X-Frame-Options",
    "x-frame-options", and "X-FRAME-OPTIONS" should all match.

    Args:
        header_name: The header name to look up.
        response_headers: Response headers dictionary.

    Returns:
        The header value if found, None otherwise.
    """
    # First try exact match (most common case)
    if header_name in response_headers:
        return response_headers[header_name]

    # Fall back to case-insensitive search
    # Build a lowercase lookup map
    header_map = {k.lower(): v for k, v in response_headers.items()}
    return header_map.get(header_name.lower())
