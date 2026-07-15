"""
Scanner Module

This module handles all HTTP communication with target servers.
It sends GET requests, manages redirects, handles errors,
and returns response data for analysis.

Functions:
    scan_url: Main function that sends HTTP request and returns response.
    create_session: Creates a requests session with proper configuration.
"""

import logging
from typing import Any, Dict, List

import requests
import urllib3

from src.constants import DEFAULT_TIMEOUT, MAX_REDIRECTS, USER_AGENT
from src.exceptions import (
    ConnectionError,
    DNSResolutionError,
    RedirectError,
    SSLError,
    TimeoutError,
)

# Suppress InsecureRequestWarning when SSL verification is disabled
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Module-level logger
logger = logging.getLogger(__name__)


def create_session(follow_redirects: bool = True) -> requests.Session:
    """Create a requests session with proper configuration.

    Sets up a requests session with appropriate headers, timeout,
    and redirect settings. The session reuses the underlying TCP
    connection for better performance when scanning multiple URLs.

    Args:
        follow_redirects: Whether to follow HTTP redirects (301, 302, etc.).

    Returns:
        Configured requests.Session object with custom User-Agent
        and connection settings.
    """
    session = requests.Session()

    # Set custom User-Agent to identify our scanner
    session.headers.update({"User-Agent": USER_AGENT})

    # Configure redirect behavior
    # We handle redirects manually in scan_url to track the chain
    session.max_redirects = MAX_REDIRECTS

    # Don't verify SSL by default (some sites have cert issues)
    # This is safe for a read-only scanner
    session.verify = False

    return session


def scan_url(
    url: str,
    timeout: int = DEFAULT_TIMEOUT,
    follow_redirects: bool = True,
) -> Dict[str, Any]:
    """Send HTTP GET request and retrieve response headers.

    Performs the actual HTTP request to the target URL, follows
    redirects safely, and returns the response data including
    headers, status code, and final URL.

    Args:
        url: The validated URL to scan.
        timeout: Request timeout in seconds.
        follow_redirects: Whether to follow HTTP redirects.

    Returns:
        Dictionary containing:
            - headers: Response headers dict (case-insensitive)
            - status_code: HTTP status code (e.g., 200, 404)
            - final_url: URL after all redirects
            - redirect_chain: List of redirect URLs encountered
            - server: Server header value, or None

    Raises:
        ConnectionError: If connection fails (refused, unreachable).
        SSLError: If SSL certificate verification fails.
        TimeoutError: If request times out.
        DNSResolutionError: If DNS lookup fails.
        RedirectError: If too many redirects encountered.
    """
    session = create_session(follow_redirects=follow_redirects)

    try:
        logger.info("Scanning URL: %s (timeout=%ds)", url, timeout)

        response = session.get(
            url,
            timeout=timeout,
            allow_redirects=follow_redirects,
            stream=False,
        )

        # Build redirect chain from response history
        redirect_chain: List[str] = [
            resp.url for resp in response.history
        ]

        result: Dict[str, Any] = {
            "headers": dict(response.headers),
            "status_code": response.status_code,
            "final_url": response.url,
            "redirect_chain": redirect_chain,
            "server": response.headers.get("Server"),
        }

        logger.info(
            "Scan complete: status=%d, redirects=%d",
            result["status_code"],
            len(result["redirect_chain"]),
        )

        return result

    except requests.exceptions.TooManyRedirects:
        raise RedirectError(
            f"Too many redirects (exceeded {MAX_REDIRECTS} limit).",
            url=url,
        )

    except requests.exceptions.SSLError as e:
        raise SSLError(
            f"SSL certificate verification failed: {e}",
            url=url,
        )

    except requests.exceptions.ConnectionError as e:
        # DNS resolution failures appear as ConnectionError
        # Check if the error message indicates DNS failure
        error_msg = str(e).lower()
        if "name or service not known" in error_msg or "getaddrinfo" in error_msg:
            raise DNSResolutionError(
                f"DNS resolution failed for domain in URL.",
                url=url,
            )
        raise ConnectionError(
            f"Connection failed: {e}",
            url=url,
        )

    except requests.exceptions.Timeout:
        raise TimeoutError(
            f"Request timed out after {timeout} seconds.",
            url=url,
        )

    except requests.exceptions.RequestException as e:
        # Catch-all for any other requests exceptions
        raise ConnectionError(
            f"Request failed: {e}",
            url=url,
        )

    finally:
        session.close()
