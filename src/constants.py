"""
Constants Module

This module contains all hardcoded values, header definitions,
scoring weights, and configuration constants used throughout the scanner.

All security headers checked by the scanner are defined here along with
their descriptions, importance explanations, and scoring weights.
This centralized approach makes it easy to add or modify headers
without changing application logic.
"""

from typing import Dict, List, Tuple

# Scanner version
VERSION = "1.0.0"
APP_NAME = "HTTP Security Headers Scanner"

# Default request settings
DEFAULT_TIMEOUT = 10  # seconds
MAX_REDIRECTS = 5
USER_AGENT = f"{APP_NAME}/{VERSION}"

# Score configuration
SCORE_PERFECT = 100
HEADER_WEIGHTS: Dict[str, int] = {
    "Strict-Transport-Security": 15,
    "Content-Security-Policy": 20,
    "X-Frame-Options": 10,
    "X-Content-Type-Options": 10,
    "Referrer-Policy": 10,
    "Permissions-Policy": 10,
    "Cross-Origin-Resource-Policy": 10,
    "Cross-Origin-Opener-Policy": 7,
    "Cross-Origin-Embedder-Policy": 8,
}

# Risk level thresholds
RISK_LEVELS: List[Tuple[str, int, int]] = [
    ("Excellent", 80, 100),
    ("Good", 60, 79),
    ("Fair", 40, 59),
    ("Poor", 0, 39),
]

# Security header definitions
# Format: (header_name, description, importance)
SECURITY_HEADERS: List[Tuple[str, str, str]] = [
    (
        "Strict-Transport-Security",
        "Forces browsers to use HTTPS connections",
        "Prevents protocol downgrade attacks and cookie hijacking by "
        "ensuring all communication is encrypted. Without HSTS, users "
        "who type URLs without https:// or follow HTTP links are vulnerable.",
    ),
    (
        "Content-Security-Policy",
        "Defines allowed content sources for the browser",
        "Prevents XSS, clickjacking, and other code injection attacks by "
        "specifying which domains, scripts, and resources are trusted. "
        "A strong CSP is one of the most effective defenses against XSS.",
    ),
    (
        "X-Frame-Options",
        "Controls whether the page can be embedded in frames",
        "Prevents clickjacking attacks where malicious sites embed your "
        "page in an invisible iframe to trick users into clicking unintended "
        "elements. Use DENY or SAMEORIGIN for maximum protection.",
    ),
    (
        "X-Content-Type-Options",
        "Prevents MIME-type sniffing",
        "Stops browsers from MIME-sniffing a response away from the "
        "declared content type. This prevents attacks where a malicious "
        "file is disguised as a safe type like an image.",
    ),
    (
        "Referrer-Policy",
        "Controls how much referrer information is sent",
        "Protects user privacy by limiting how much information is sent "
        "in the Referer header. This prevents leaking sensitive URLs and "
        "query parameters to third-party sites.",
    ),
    (
        "Permissions-Policy",
        "Controls which browser features and APIs can be used",
        "Restricts access to powerful browser features like camera, "
        "microphone, geolocation, and payment APIs. Without this header, "
        "any embedded content could potentially access these features.",
    ),
    (
        "Cross-Origin-Resource-Policy",
        "Prevents other origins from reading your resources",
        "Protects your resources from being loaded by cross-origin sites "
        "which could leak sensitive data. Use SAMEORIGIN or SAME-SITE "
        "to restrict access.",
    ),
    (
        "Cross-Origin-Opener-Policy",
        "Isolates browsing context from cross-origin openers",
        "Prevents cross-origin attacks by isolating your browsing context. "
        "This blocks side-channel attacks like Spectre that exploit "
        "cross-origin interactions between windows.",
    ),
    (
        "Cross-Origin-Embedder-Policy",
        "Enables cross-origin isolation for sensitive APIs",
        "Required to use high-precision timers and other sensitive APIs "
        "that could be exploited for timing attacks. Ensures all "
        "cross-origin resources are explicitly loaded with CORS.",
    ),
]

# Color codes for terminal output
class Colors:
    """ANSI color codes for terminal output."""

    RESET = "\033[0m"
    BOLD = "\033[1m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"
    GRAY = "\033[90m"
