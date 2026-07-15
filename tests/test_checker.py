"""
Unit Tests for Checker Module

This module contains tests for security header detection and
case-insensitive matching.
"""

import pytest
from src.checker import check_headers, check_single_header, _get_header_value
from src.constants import SECURITY_HEADERS


class TestCheckHeaders:
    """Tests for the check_headers function."""

    def test_all_headers_present(self) -> None:
        """Returns all 9 headers as present when all are in response."""
        headers = {
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "geolocation=()",
            "Cross-Origin-Resource-Policy": "same-origin",
            "Cross-Origin-Opener-Policy": "same-origin",
            "Cross-Origin-Embedder-Policy": "require-corp",
        }
        results = check_headers(headers)

        assert len(results) == 9
        assert all(r["present"] for r in results)

    def test_no_headers_present(self) -> None:
        """Returns all 9 headers as missing when none are in response."""
        results = check_headers({})

        assert len(results) == 9
        assert all(not r["present"] for r in results)
        assert all(r["value"] is None for r in results)

    def test_partial_headers_present(self) -> None:
        """Correctly identifies mix of present and missing headers."""
        headers = {
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
        }
        results = check_headers(headers)

        present = [r for r in results if r["present"]]
        missing = [r for r in results if not r["present"]]

        assert len(present) == 2
        assert len(missing) == 7

    def test_returns_correct_structure(self) -> None:
        """Each result contains all required fields."""
        results = check_headers({"X-Frame-Options": "DENY"})

        for result in results:
            assert "name" in result
            assert "present" in result
            assert "value" in result
            assert "description" in result
            assert "importance" in result
            assert isinstance(result["present"], bool)

    def test_result_count_matches_definitions(self) -> None:
        """Returns exactly as many results as defined security headers."""
        results = check_headers({})
        assert len(results) == len(SECURITY_HEADERS)

    def test_header_order_preserved(self) -> None:
        """Results appear in the same order as SECURITY_HEADERS."""
        results = check_headers({})
        for i, (name, _, _) in enumerate(SECURITY_HEADERS):
            assert results[i]["name"] == name


class TestCheckSingleHeader:
    """Tests for the check_single_header function."""

    def test_header_present(self) -> None:
        """Returns present=True and the value when header exists."""
        headers = {"X-Frame-Options": "DENY"}
        result = check_single_header("X-Frame-Options", headers)

        assert result["present"] is True
        assert result["value"] == "DENY"
        assert result["name"] == "X-Frame-Options"

    def test_header_missing(self) -> None:
        """Returns present=False and value=None when header absent."""
        result = check_single_header("X-Frame-Options", {})

        assert result["present"] is False
        assert result["value"] is None

    def test_header_with_empty_value(self) -> None:
        """Empty string value is treated as present."""
        headers = {"X-Frame-Options": ""}
        result = check_single_header("X-Frame-Options", headers)

        assert result["present"] is True
        assert result["value"] == ""

    def test_includes_description(self) -> None:
        """Result includes the header description from constants."""
        result = check_single_header("X-Frame-Options", {})

        assert result["description"] != ""
        assert "frame" in result["description"].lower()

    def test_includes_importance(self) -> None:
        """Result includes the importance explanation from constants."""
        result = check_single_header("X-Frame-Options", {})

        assert result["importance"] != ""
        assert "clickjacking" in result["importance"].lower()


class TestGetHeaderValue:
    """Tests for the _get_header_value helper function."""

    def test_exact_match(self) -> None:
        """Exact header name match returns the value."""
        headers = {"X-Frame-Options": "DENY"}
        value = _get_header_value("X-Frame-Options", headers)
        assert value == "DENY"

    def test_case_insensitive_match_lowercase(self) -> None:
        """Lowercase lookup against mixed-case header returns value."""
        headers = {"X-Frame-Options": "DENY"}
        value = _get_header_value("x-frame-options", headers)
        assert value == "DENY"

    def test_case_insensitive_match_uppercase(self) -> None:
        """Uppercase lookup against mixed-case header returns value."""
        headers = {"x-frame-options": "DENY"}
        value = _get_header_value("X-FRAME-OPTIONS", headers)
        assert value == "DENY"

    def test_not_found_returns_none(self) -> None:
        """Missing header returns None."""
        value = _get_header_value("X-Frame-Options", {})
        assert value is None

    def test_similar_name_not_matched(self) -> None:
        """Partial or similar header names do not match."""
        headers = {"X-Frame": "something"}
        value = _get_header_value("X-Frame-Options", headers)
        assert value is None
