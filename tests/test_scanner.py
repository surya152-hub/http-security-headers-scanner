"""
Unit Tests for Scanner Module

This module contains tests for HTTP request handling, error mapping,
and response parsing. All tests mock the requests library to avoid
network dependencies.
"""

import pytest
from unittest.mock import Mock, patch, MagicMock
import requests

from src.scanner import create_session, scan_url
from src.constants import DEFAULT_TIMEOUT, MAX_REDIRECTS, USER_AGENT
from src.exceptions import (
    ConnectionError,
    DNSResolutionError,
    RedirectError,
    SSLError,
    TimeoutError,
)


def _mock_response(
    status_code: int = 200,
    url: str = "https://example.com",
    headers: dict | None = None,
    history: list | None = None,
) -> Mock:
    """Create a mock requests.Response object.

    Helper function to build realistic mock responses for testing
    without making actual HTTP requests.

    Args:
        status_code: HTTP status code to return.
        url: Final URL of the response.
        headers: Response headers dict.
        history: List of previous responses in redirect chain.

    Returns:
        Mock Response object with all required attributes.
    """
    response = Mock(spec=requests.Response)
    response.status_code = status_code
    response.url = url
    response.headers = headers or {}
    response.history = history or []
    return response


class TestCreateSession:
    """Tests for the create_session function."""

    def test_returns_session(self) -> None:
        """Returns a requests.Session instance."""
        session = create_session()
        assert isinstance(session, requests.Session)
        session.close()

    def test_sets_user_agent(self) -> None:
        """Session headers include custom User-Agent."""
        session = create_session()
        assert session.headers["User-Agent"] == USER_AGENT
        session.close()

    def test_ssl_verification_disabled(self) -> None:
        """Session SSL verification is disabled."""
        session = create_session()
        assert session.verify is False
        session.close()

    def test_max_redirects_set(self) -> None:
        """Session max_redirects matches constant."""
        session = create_session()
        assert session.max_redirects == MAX_REDIRECTS
        session.close()


class TestScanUrlSuccess:
    """Tests for successful HTTP responses."""

    @patch("src.scanner.create_session")
    def test_successful_200_response(self, mock_create: Mock) -> None:
        """Returns headers, status_code, and final_url on 200 OK."""
        mock_session = Mock()
        mock_create.return_value = mock_session

        mock_response = _mock_response(
            status_code=200,
            url="https://example.com",
            headers={"Content-Type": "text/html", "Server": "nginx"},
        )
        mock_session.get.return_value = mock_response

        result = scan_url("https://example.com")

        assert result["status_code"] == 200
        assert result["final_url"] == "https://example.com"
        assert result["headers"]["Content-Type"] == "text/html"
        assert result["server"] == "nginx"
        assert result["redirect_chain"] == []

    @patch("src.scanner.create_session")
    def test_returns_all_headers(self, mock_create: Mock) -> None:
        """All response headers are included in result."""
        mock_session = Mock()
        mock_create.return_value = mock_session

        headers = {
            "Content-Type": "text/html",
            "X-Frame-Options": "DENY",
            "Cache-Control": "no-cache",
        }
        mock_response = _mock_response(headers=headers)
        mock_session.get.return_value = mock_response

        result = scan_url("https://example.com")

        assert result["headers"] == headers
        assert "Content-Type" in result["headers"]
        assert "X-Frame-Options" in result["headers"]
        assert "Cache-Control" in result["headers"]

    @patch("src.scanner.create_session")
    def test_server_header_none_when_missing(self, mock_create: Mock) -> None:
        """Server is None when not present in response headers."""
        mock_session = Mock()
        mock_create.return_value = mock_session

        mock_response = _mock_response(headers={"Content-Type": "text/html"})
        mock_session.get.return_value = mock_response

        result = scan_url("https://example.com")

        assert result["server"] is None

    @patch("src.scanner.create_session")
    def test_404_response_returned(self, mock_create: Mock) -> None:
        """404 responses are returned without raising error."""
        mock_session = Mock()
        mock_create.return_value = mock_session

        mock_response = _mock_response(status_code=404)
        mock_session.get.return_value = mock_response

        result = scan_url("https://example.com/missing")

        assert result["status_code"] == 404

    @patch("src.scanner.create_session")
    def test_500_response_returned(self, mock_create: Mock) -> None:
        """500 responses are returned without raising error."""
        mock_session = Mock()
        mock_create.return_value = mock_session

        mock_response = _mock_response(status_code=500)
        mock_session.get.return_value = mock_response

        result = scan_url("https://example.com/error")

        assert result["status_code"] == 500


class TestScanUrlRedirects:
    """Tests for redirect handling."""

    @patch("src.scanner.create_session")
    def test_single_redirect(self, mock_create: Mock) -> None:
        """Tracks single redirect in chain."""
        mock_session = Mock()
        mock_create.return_value = mock_session

        # First response is the redirect
        history_response = _mock_response(
            status_code=301,
            url="http://example.com",
        )
        # Final response after redirect
        final_response = _mock_response(
            status_code=200,
            url="https://example.com",
            history=[history_response],
        )
        mock_session.get.return_value = final_response

        result = scan_url("http://example.com")

        assert result["redirect_chain"] == ["http://example.com"]
        assert result["final_url"] == "https://example.com"

    @patch("src.scanner.create_session")
    def test_multiple_redirects(self, mock_create: Mock) -> None:
        """Tracks full chain of multiple redirects."""
        mock_session = Mock()
        mock_create.return_value = mock_session

        # Build redirect chain: http → www → https
        resp1 = _mock_response(status_code=301, url="http://example.com")
        resp2 = _mock_response(status_code=301, url="http://www.example.com")
        final = _mock_response(
            status_code=200,
            url="https://www.example.com",
            history=[resp1, resp2],
        )
        mock_session.get.return_value = final

        result = scan_url("http://example.com")

        assert len(result["redirect_chain"]) == 2
        assert result["redirect_chain"] == [
            "http://example.com",
            "http://www.example.com",
        ]

    @patch("src.scanner.create_session")
    def test_no_redirects_empty_chain(self, mock_create: Mock) -> None:
        """No redirects results in empty chain list."""
        mock_session = Mock()
        mock_create.return_value = mock_session

        mock_response = _mock_response(status_code=200, history=[])
        mock_session.get.return_value = mock_response

        result = scan_url("https://example.com")

        assert result["redirect_chain"] == []


class TestScanUrlErrors:
    """Tests for error handling and exception mapping."""

    @patch("src.scanner.create_session")
    def test_timeout_raises_timeout_error(self, mock_create: Mock) -> None:
        """requests.Timeout maps to our TimeoutError."""
        mock_session = Mock()
        mock_create.return_value = mock_session
        mock_session.get.side_effect = requests.exceptions.Timeout

        with pytest.raises(TimeoutError) as exc_info:
            scan_url("https://example.com", timeout=5)

        assert "5 seconds" in str(exc_info.value.message)
        assert exc_info.value.url == "https://example.com"

    @patch("src.scanner.create_session")
    def test_ssl_error_raises_ssl_error(self, mock_create: Mock) -> None:
        """requests.SSLError maps to our SSLError."""
        mock_session = Mock()
        mock_create.return_value = mock_session
        mock_session.get.side_effect = requests.exceptions.SSLError(
            "certificate verify failed"
        )

        with pytest.raises(SSLError) as exc_info:
            scan_url("https://badssl.com")

        assert "SSL" in str(exc_info.value.message)
        assert exc_info.value.url == "https://badssl.com"

    @patch("src.scanner.create_session")
    def test_too_many_redirects(self, mock_create: Mock) -> None:
        """requests.TooManyRedirects maps to our RedirectError."""
        mock_session = Mock()
        mock_create.return_value = mock_session
        mock_session.get.side_effect = requests.exceptions.TooManyRedirects

        with pytest.raises(RedirectError) as exc_info:
            scan_url("https://redirect-loop.com")

        assert "Too many redirects" in str(exc_info.value.message)
        assert exc_info.value.url == "https://redirect-loop.com"

    @patch("src.scanner.create_session")
    def test_dns_failure_raises_dns_error(self, mock_create: Mock) -> None:
        """DNS resolution failure maps to our DNSResolutionError."""
        mock_session = Mock()
        mock_create.return_value = mock_session
        mock_session.get.side_effect = requests.exceptions.ConnectionError(
            "getaddrinfo failed for nonexistent.example.com"
        )

        with pytest.raises(DNSResolutionError) as exc_info:
            scan_url("https://nonexistent.example.com")

        assert "DNS" in str(exc_info.value.message)
        assert exc_info.value.url == "https://nonexistent.example.com"

    @patch("src.scanner.create_session")
    def test_connection_refused(self, mock_create: Mock) -> None:
        """Connection refused maps to our ConnectionError."""
        mock_session = Mock()
        mock_create.return_value = mock_session
        mock_session.get.side_effect = requests.exceptions.ConnectionError(
            "Connection refused"
        )

        with pytest.raises(ConnectionError) as exc_info:
            scan_url("https://localhost:9999")

        assert "Connection failed" in str(exc_info.value.message)
        assert exc_info.value.url == "https://localhost:9999"

    @patch("src.scanner.create_session")
    def test_generic_request_exception(self, mock_create: Mock) -> None:
        """Other RequestException maps to our ConnectionError."""
        mock_session = Mock()
        mock_create.return_value = mock_session
        mock_session.get.side_effect = requests.exceptions.RequestException(
            "Something went wrong"
        )

        with pytest.raises(ConnectionError):
            scan_url("https://example.com")


class TestScanUrlSessionManagement:
    """Tests for proper session lifecycle."""

    @patch("src.scanner.create_session")
    def test_session_closed_on_success(self, mock_create: Mock) -> None:
        """Session is closed after successful scan."""
        mock_session = Mock()
        mock_create.return_value = mock_session
        mock_session.get.return_value = _mock_response()

        scan_url("https://example.com")

        mock_session.close.assert_called_once()

    @patch("src.scanner.create_session")
    def test_session_closed_on_error(self, mock_create: Mock) -> None:
        """Session is closed even when scan raises exception."""
        mock_session = Mock()
        mock_create.return_value = mock_session
        mock_session.get.side_effect = requests.exceptions.Timeout

        with pytest.raises(TimeoutError):
            scan_url("https://example.com")

        mock_session.close.assert_called_once()

    @patch("src.scanner.create_session")
    def test_passes_timeout_to_request(self, mock_create: Mock) -> None:
        """Custom timeout value is passed to requests.get."""
        mock_session = Mock()
        mock_create.return_value = mock_session
        mock_session.get.return_value = _mock_response()

        scan_url("https://example.com", timeout=30)

        mock_session.get.assert_called_once_with(
            "https://example.com",
            timeout=30,
            allow_redirects=True,
            stream=False,
        )

    @patch("src.scanner.create_session")
    def test_follow_redirects_disabled(self, mock_create: Mock) -> None:
        """allow_redirects=False when follow_redirects is False."""
        mock_session = Mock()
        mock_create.return_value = mock_session
        mock_session.get.return_value = _mock_response()

        scan_url("https://example.com", follow_redirects=False)

        mock_session.get.assert_called_once_with(
            "https://example.com",
            timeout=DEFAULT_TIMEOUT,
            allow_redirects=False,
            stream=False,
        )
