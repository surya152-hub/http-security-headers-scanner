"""
Unit Tests for Validator Module

This module contains tests for URL validation and normalization.
Tests cover valid URLs, invalid URLs, edge cases, and error handling.
"""

import pytest
from src.validator import validate_url, normalize_url
from src.exceptions import InvalidURLError


class TestValidateUrl:
    """Tests for the validate_url function."""

    # --- Valid URLs ---

    def test_valid_https_url(self) -> None:
        """HTTPS URL with standard format is accepted."""
        result = validate_url("https://example.com")
        assert result == "https://example.com"

    def test_valid_https_url_with_path(self) -> None:
        """HTTPS URL with a path is accepted."""
        result = validate_url("https://example.com/page")
        assert result == "https://example.com/page"

    def test_valid_https_url_with_port(self) -> None:
        """HTTPS URL with a port number is accepted."""
        result = validate_url("https://example.com:8443")
        assert result == "https://example.com:8443"

    def test_valid_http_url(self) -> None:
        """HTTP URL with standard format is accepted."""
        result = validate_url("http://example.com")
        assert result == "http://example.com"

    def test_valid_http_url_with_path(self) -> None:
        """HTTP URL with a path is accepted."""
        result = validate_url("http://example.com/path/to/page")
        assert result == "http://example.com/path/to/page"

    def test_valid_http_url_with_query(self) -> None:
        """HTTP URL with query parameters is accepted."""
        result = validate_url("http://example.com/search?q=test&page=1")
        assert result == "http://example.com/search?q=test&page=1"

    def test_valid_url_with_subdomain(self) -> None:
        """URL with subdomain is accepted."""
        result = validate_url("https://www.example.com")
        assert result == "https://www.example.com"

    def test_valid_url_with_deep_subdomain(self) -> None:
        """URL with multiple subdomain levels is accepted."""
        result = validate_url("https://api.v2.example.com")
        assert result == "https://api.v2.example.com"

    # --- URLs Without Scheme ---

    def test_url_without_scheme(self) -> None:
        """URL without scheme gets https:// prepended."""
        result = validate_url("example.com")
        assert result == "https://example.com"

    def test_url_without_scheme_with_path(self) -> None:
        """URL without scheme but with path is handled."""
        result = validate_url("example.com/page")
        assert result == "https://example.com/page"

    def test_url_without_scheme_with_port(self) -> None:
        """URL without scheme but with port is handled."""
        result = validate_url("example.com:8080")
        assert result == "https://example.com:8080"

    # --- Invalid Schemes ---

    def test_invalid_scheme_ftp(self) -> None:
        """FTP URL is rejected."""
        with pytest.raises(InvalidURLError) as exc_info:
            validate_url("ftp://example.com")
        assert "Invalid scheme 'ftp'" in str(exc_info.value.message)

    def test_invalid_scheme_file(self) -> None:
        """File URL is rejected."""
        with pytest.raises(InvalidURLError) as exc_info:
            validate_url("file:///etc/passwd")
        assert "Invalid scheme 'file'" in str(exc_info.value.message)

    def test_invalid_scheme_sftp(self) -> None:
        """SFTP URL is rejected."""
        with pytest.raises(InvalidURLError) as exc_info:
            validate_url("sftp://example.com")
        assert "Invalid scheme 'sftp'" in str(exc_info.value.message)

    def test_invalid_scheme_javascript(self) -> None:
        """JavaScript URL is rejected."""
        with pytest.raises(InvalidURLError) as exc_info:
            validate_url("javascript:alert(1)")
        assert "Invalid scheme" in str(exc_info.value.message)

    # --- Empty Input ---

    def test_empty_url(self) -> None:
        """Empty string raises InvalidURLError."""
        with pytest.raises(InvalidURLError) as exc_info:
            validate_url("")
        assert "URL cannot be empty" in str(exc_info.value.message)

    def test_whitespace_only_url(self) -> None:
        """Whitespace-only string raises InvalidURLError."""
        with pytest.raises(InvalidURLError) as exc_info:
            validate_url("   ")
        assert "URL cannot be empty" in str(exc_info.value.message)

    def test_tab_only_url(self) -> None:
        """Tab-only string raises InvalidURLError."""
        with pytest.raises(InvalidURLError) as exc_info:
            validate_url("\t\t")
        assert "URL cannot be empty" in str(exc_info.value.message)

    # --- Invalid Hostnames ---

    def test_invalid_hostname_empty(self) -> None:
        """URL with empty hostname is rejected."""
        with pytest.raises(InvalidURLError) as exc_info:
            validate_url("https://")
        assert "valid domain" in str(exc_info.value.message)

    def test_invalid_hostname_with_underscores(self) -> None:
        """Hostname with underscores is rejected."""
        with pytest.raises(InvalidURLError) as exc_info:
            validate_url("https://my_invalid.com")
        assert "Invalid domain name" in str(exc_info.value.message)

    def test_invalid_hostname_with_spaces(self) -> None:
        """Hostname with spaces is rejected."""
        with pytest.raises(InvalidURLError) as exc_info:
            validate_url("https://my invalid.com")
        assert "Invalid domain name" in str(exc_info.value.message)

    def test_invalid_hostname_starts_with_hyphen(self) -> None:
        """Hostname starting with hyphen is rejected."""
        with pytest.raises(InvalidURLError) as exc_info:
            validate_url("https://-example.com")
        assert "Invalid domain name" in str(exc_info.value.message)

    def test_invalid_hostname_ends_with_hyphen(self) -> None:
        """Hostname ending with hyphen is rejected."""
        with pytest.raises(InvalidURLError) as exc_info:
            validate_url("https://example-.com")
        assert "Invalid domain name" in str(exc_info.value.message)


class TestNormalizeUrl:
    """Tests for the normalize_url function."""

    def test_adds_https_scheme(self) -> None:
        """https:// is prepended when no scheme is present."""
        result = normalize_url("example.com")
        assert result.startswith("https://")

    def test_preserves_http_scheme(self) -> None:
        """Existing http:// scheme is preserved."""
        result = normalize_url("http://example.com")
        assert result.startswith("http://")

    def test_preserves_https_scheme(self) -> None:
        """Existing https:// scheme is preserved."""
        result = normalize_url("https://example.com")
        assert result.startswith("https://")

    def test_strips_leading_whitespace(self) -> None:
        """Leading whitespace is removed."""
        result = normalize_url("  https://example.com")
        assert result == "https://example.com"

    def test_strips_trailing_whitespace(self) -> None:
        """Trailing whitespace is removed."""
        result = normalize_url("https://example.com  ")
        assert result == "https://example.com"

    def test_removes_fragment(self) -> None:
        """URL fragment (#section) is removed."""
        result = normalize_url("https://example.com/page#section")
        assert "#" not in result
        assert result == "https://example.com/page"

    def test_lowercases_domain(self) -> None:
        """Domain name is lowercased."""
        result = normalize_url("https://EXAMPLE.COM")
        assert result == "https://example.com"

    def test_lowercases_mixed_case_domain(self) -> None:
        """Mixed-case domain is fully lowercased."""
        result = normalize_url("https://ExAmPlE.CoM")
        assert result == "https://example.com"

    def test_preserves_path(self) -> None:
        """URL path is preserved correctly."""
        result = normalize_url("https://example.com/path/to/page")
        assert result == "https://example.com/path/to/page"

    def test_preserves_query_string(self) -> None:
        """Query string is preserved correctly."""
        result = normalize_url("https://example.com?q=test")
        assert result == "https://example.com?q=test"

    def test_empty_url_raises_error(self) -> None:
        """Empty string raises InvalidURLError."""
        with pytest.raises(InvalidURLError):
            normalize_url("")

    def test_whitespace_only_raises_error(self) -> None:
        """Whitespace-only string raises InvalidURLError."""
        with pytest.raises(InvalidURLError):
            normalize_url("   ")
