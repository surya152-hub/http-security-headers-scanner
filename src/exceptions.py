"""
Exceptions Module

This module defines custom exception classes used throughout the
HTTP Security Headers Scanner. These exceptions provide meaningful
error messages and help with consistent error handling.

Classes:
    ScannerError: Base exception for all scanner-related errors.
    InvalidURLError: Raised when a URL fails validation.
    ConnectionError: Raised when HTTP connection fails.
    SSLError: Raised when SSL certificate verification fails.
    TimeoutError: Raised when a request times out.
    RedirectError: Raised when redirect limit is exceeded.
    DNSResolutionError: Raised when DNS lookup fails.
"""

from typing import Optional


class ScannerError(Exception):
    """Base exception for all scanner-related errors.

    This is the parent class for all custom exceptions in the scanner.
    It provides a consistent interface for error handling.

    Attributes:
        message: Human-readable error description.
        url: The URL that caused the error (optional).
    """

    def __init__(self, message: str, url: Optional[str] = None) -> None:
        """Initialize ScannerError.

        Args:
            message: Description of the error.
            url: URL associated with the error, if applicable.
        """
        self.message = message
        self.url = url
        super().__init__(self.message)


class InvalidURLError(ScannerError):
    """Raised when a URL fails validation.

    This exception is raised when the provided URL does not meet
    the required format or scheme (must be http or https).
    """

    pass


class ConnectionError(ScannerError):
    """Raised when HTTP connection fails.

    This exception is raised when the scanner cannot establish
    a connection to the target server.
    """

    pass


class SSLError(ScannerError):
    """Raised when SSL certificate verification fails.

    This exception is raised when the target server's SSL certificate
    cannot be verified or is invalid.
    """

    pass


class TimeoutError(ScannerError):
    """Raised when a request times out.

    This exception is raised when the server does not respond
    within the configured timeout period.
    """

    pass


class RedirectError(ScannerError):
    """Raised when redirect limit is exceeded.

    This exception is raised when the number of redirects exceeds
    the configured maximum limit.
    """

    pass


class DNSResolutionError(ScannerError):
    """Raised when DNS lookup fails.

    This exception is raised when the domain name cannot be
    resolved to an IP address.
    """

    pass
