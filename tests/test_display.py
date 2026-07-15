"""
Unit Tests for Display Module

This module contains tests for terminal output formatting.
Tests mock print() to capture output without requiring a real terminal.
"""

import pytest
from io import StringIO
from unittest.mock import patch

from src.display import (
    display_banner,
    display_header_result,
    display_score,
    display_recommendations,
    display_results,
    USE_COLOR,
)


def _sample_header_results() -> list:
    """Create sample header results for testing."""
    return [
        {
            "name": "X-Frame-Options",
            "present": True,
            "value": "DENY",
            "description": "Controls frame embedding",
            "importance": "Prevents clickjacking attacks",
        },
        {
            "name": "Content-Security-Policy",
            "present": False,
            "value": None,
            "description": "Defines allowed content sources",
            "importance": "Prevents XSS attacks",
        },
    ]


def _sample_score_result() -> dict:
    """Create sample score result for testing."""
    return {
        "score": 10,
        "grade": "F",
        "risk_level": "Critical",
        "missing_headers": ["Content-Security-Policy"],
        "recommendations": [
            "Add Content-Security-Policy - Defines allowed content sources",
        ],
    }


class TestDisplayBanner:
    """Tests for display_banner function."""

    def test_banner_contains_version(self) -> None:
        """Banner displays scanner version."""
        with patch("builtins.print") as mock_print:
            display_banner()
            # Check any call contains "v1.0.0"
            all_output = " ".join(
                str(call) for call in mock_print.call_args_list
            )
            assert "v1.0.0" in all_output

    def test_banner_contains_name(self) -> None:
        """Banner displays scanner name."""
        with patch("builtins.print") as mock_print:
            display_banner()
            all_output = " ".join(
                str(call) for call in mock_print.call_args_list
            )
            assert "HTTP Security Headers Scanner" in all_output


class TestDisplayHeaderResult:
    """Tests for display_header_result function."""

    def test_present_header_shows_value(self) -> None:
        """Present header displays its value."""
        result = {
            "name": "X-Frame-Options",
            "present": True,
            "value": "DENY",
            "description": "Controls frames",
            "importance": "Prevents clickjacking",
        }
        with patch("builtins.print") as mock_print:
            display_header_result(result)
            all_output = " ".join(
                str(call) for call in mock_print.call_args_list
            )
            assert "PRESENT" in all_output
            assert "DENY" in all_output

    def test_missing_header_shows_missing(self) -> None:
        """Missing header displays MISSING status."""
        result = {
            "name": "X-Frame-Options",
            "present": False,
            "value": None,
            "description": "Controls frames",
            "importance": "Prevents clickjacking",
        }
        with patch("builtins.print") as mock_print:
            display_header_result(result)
            all_output = " ".join(
                str(call) for call in mock_print.call_args_list
            )
            assert "MISSING" in all_output

    def test_displays_importance(self) -> None:
        """Displays the importance explanation."""
        result = {
            "name": "X-Frame-Options",
            "present": True,
            "value": "DENY",
            "description": "Controls frames",
            "importance": "Prevents clickjacking",
        }
        with patch("builtins.print") as mock_print:
            display_header_result(result)
            all_output = " ".join(
                str(call) for call in mock_print.call_args_list
            )
            assert "Prevents clickjacking" in all_output


class TestDisplayScore:
    """Tests for display_score function."""

    def test_displays_score(self) -> None:
        """Displays the numerical score."""
        with patch("builtins.print") as mock_print:
            display_score(85, "B", "Low")
            all_output = " ".join(
                str(call) for call in mock_print.call_args_list
            )
            assert "85/100" in all_output

    def test_displays_grade(self) -> None:
        """Displays the letter grade."""
        with patch("builtins.print") as mock_print:
            display_score(85, "B", "Low")
            all_output = " ".join(
                str(call) for call in mock_print.call_args_list
            )
            assert "B" in all_output

    def test_displays_risk_level(self) -> None:
        """Displays the risk level."""
        with patch("builtins.print") as mock_print:
            display_score(85, "B", "Low")
            all_output = " ".join(
                str(call) for call in mock_print.call_args_list
            )
            assert "Low" in all_output


class TestDisplayRecommendations:
    """Tests for display_recommendations function."""

    def test_displays_numbered_list(self) -> None:
        """Recommendations are numbered."""
        recs = ["Add CSP", "Add HSTS"]
        with patch("builtins.print") as mock_print:
            display_recommendations(recs)
            all_output = " ".join(
                str(call) for call in mock_print.call_args_list
            )
            assert "1." in all_output
            assert "2." in all_output

    def test_displays_recommendation_text(self) -> None:
        """Displays the recommendation text."""
        recs = ["Add CSP - Prevents XSS"]
        with patch("builtins.print") as mock_print:
            display_recommendations(recs)
            all_output = " ".join(
                str(call) for call in mock_print.call_args_list
            )
            assert "Add CSP" in all_output


class TestDisplayResults:
    """Tests for display_results function."""

    def test_displays_all_sections(self) -> None:
        """Shows banner, headers, score, and recommendations."""
        with patch("builtins.print") as mock_print:
            display_results(
                url="https://example.com",
                header_results=_sample_header_results(),
                score_result=_sample_score_result(),
            )
            all_output = " ".join(
                str(call) for call in mock_print.call_args_list
            )
            # Banner
            assert "v1.0.0" in all_output
            # URL
            assert "https://example.com" in all_output
            # Headers
            assert "X-Frame-Options" in all_output
            assert "Content-Security-Policy" in all_output
            # Score
            assert "10/100" in all_output
            assert "Critical" in all_output
            # Recommendations
            assert "Add Content-Security-Policy" in all_output

    def test_displays_report_path(self) -> None:
        """Shows report path when provided."""
        with patch("builtins.print") as mock_print:
            display_results(
                url="https://example.com",
                header_results=_sample_header_results(),
                score_result=_sample_score_result(),
                report_path="reports/report_20250115.txt",
            )
            all_output = " ".join(
                str(call) for call in mock_print.call_args_list
            )
            assert "reports/report_20250115.txt" in all_output
