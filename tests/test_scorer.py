"""
Unit Tests for Scorer Module

This module contains tests for security score calculation,
grade assignment, risk level mapping, and recommendation generation.
"""

import pytest
from src.scorer import calculate_score, get_grade, get_risk_level, get_recommendations
from src.constants import HEADER_WEIGHTS


def _make_header_result(name: str, present: bool) -> dict:
    """Create a mock header result dict for testing.

    Args:
        name: Header name.
        present: Whether the header is present.

    Returns:
        Dict matching checker module output format.
    """
    return {
        "name": name,
        "present": present,
        "value": "test-value" if present else None,
        "description": f"Description for {name}",
        "importance": f"Importance for {name}",
    }


def _all_present() -> list:
    """Create header results where all headers are present."""
    return [_make_header_result(name, True) for name in HEADER_WEIGHTS]


def _all_missing() -> list:
    """Create header results where all headers are missing."""
    return [_make_header_result(name, False) for name in HEADER_WEIGHTS]


class TestCalculateScore:
    """Tests for the calculate_score function."""

    def test_perfect_score(self) -> None:
        """All headers present yields score 100."""
        results = _all_present()
        score_result = calculate_score(results)
        assert score_result["score"] == 100

    def test_zero_score(self) -> None:
        """No headers present yields score 0."""
        results = _all_missing()
        score_result = calculate_score(results)
        assert score_result["score"] == 0

    def test_partial_score(self) -> None:
        """Mix of present/missing yields correct sum."""
        # Only CSP (20) and HSTS (15) present = 35
        results = [
            _make_header_result("Content-Security-Policy", True),
            _make_header_result("Strict-Transport-Security", True),
            _make_header_result("X-Frame-Options", False),
            _make_header_result("X-Content-Type-Options", False),
            _make_header_result("Referrer-Policy", False),
            _make_header_result("Permissions-Policy", False),
            _make_header_result("Cross-Origin-Resource-Policy", False),
            _make_header_result("Cross-Origin-Opener-Policy", False),
            _make_header_result("Cross-Origin-Embedder-Policy", False),
        ]
        score_result = calculate_score(results)
        assert score_result["score"] == 35

    def test_score_always_in_range(self) -> None:
        """Score is always between 0 and 100."""
        for _ in range(10):
            import random
            random.shuffle(
                results := _all_present()[:5] + _all_missing()[:4]
            )
            score_result = calculate_score(results)
            assert 0 <= score_result["score"] <= 100

    def test_returns_grade(self) -> None:
        """Result includes a grade."""
        score_result = calculate_score(_all_present())
        assert "grade" in score_result
        assert score_result["grade"] == "A"

    def test_returns_risk_level(self) -> None:
        """Result includes a risk_level."""
        score_result = calculate_score(_all_present())
        assert "risk_level" in score_result
        assert score_result["risk_level"] == "Low"

    def test_returns_missing_headers(self) -> None:
        """Result includes list of missing header names."""
        results = [
            _make_header_result("Content-Security-Policy", True),
            _make_header_result("X-Frame-Options", False),
            _make_header_result("Strict-Transport-Security", False),
        ]
        score_result = calculate_score(results)
        assert "missing_headers" in score_result
        assert "X-Frame-Options" in score_result["missing_headers"]
        assert "Strict-Transport-Security" in score_result["missing_headers"]
        assert "Content-Security-Policy" not in score_result["missing_headers"]

    def test_returns_recommendations(self) -> None:
        """Result includes recommendations list."""
        score_result = calculate_score(_all_missing())
        assert "recommendations" in score_result
        assert len(score_result["recommendations"]) == 9


class TestGetGrade:
    """Tests for the get_grade function."""

    def test_grade_a(self) -> None:
        """Score 90-100 returns A."""
        assert get_grade(100) == "A"
        assert get_grade(95) == "A"
        assert get_grade(90) == "A"

    def test_grade_b(self) -> None:
        """Score 80-89 returns B."""
        assert get_grade(89) == "B"
        assert get_grade(85) == "B"
        assert get_grade(80) == "B"

    def test_grade_c(self) -> None:
        """Score 70-79 returns C."""
        assert get_grade(79) == "C"
        assert get_grade(75) == "C"
        assert get_grade(70) == "C"

    def test_grade_d(self) -> None:
        """Score 60-69 returns D."""
        assert get_grade(69) == "D"
        assert get_grade(65) == "D"
        assert get_grade(60) == "D"

    def test_grade_f(self) -> None:
        """Score below 60 returns F."""
        assert get_grade(59) == "F"
        assert get_grade(30) == "F"
        assert get_grade(0) == "F"

    def test_boundary_89_is_b(self) -> None:
        """Score 89 is B (not A)."""
        assert get_grade(89) == "B"

    def test_boundary_60_is_d(self) -> None:
        """Score 60 is D (not F)."""
        assert get_grade(60) == "D"


class TestGetRiskLevel:
    """Tests for the get_risk_level function."""

    def test_low_risk(self) -> None:
        """Score 80-100 returns Low."""
        assert get_risk_level(100) == "Low"
        assert get_risk_level(80) == "Low"

    def test_medium_risk(self) -> None:
        """Score 60-79 returns Medium."""
        assert get_risk_level(79) == "Medium"
        assert get_risk_level(60) == "Medium"

    def test_high_risk(self) -> None:
        """Score 40-59 returns High."""
        assert get_risk_level(59) == "High"
        assert get_risk_level(40) == "High"

    def test_critical_risk(self) -> None:
        """Score below 40 returns Critical."""
        assert get_risk_level(39) == "Critical"
        assert get_risk_level(0) == "Critical"

    def test_boundary_79_is_medium(self) -> None:
        """Score 79 is Medium (not Low)."""
        assert get_risk_level(79) == "Medium"

    def test_boundary_40_is_high(self) -> None:
        """Score 40 is High (not Critical)."""
        assert get_risk_level(40) == "High"


class TestGetRecommendations:
    """Tests for the get_recommendations function."""

    def test_all_headers_missing(self) -> None:
        """Returns one recommendation per missing header."""
        results = _all_missing()
        recs = get_recommendations(results)
        assert len(recs) == 9

    def test_no_recommendations_needed(self) -> None:
        """Returns empty list when all headers present."""
        results = _all_present()
        recs = get_recommendations(results)
        assert len(recs) == 0

    def test_recommendations_prioritized(self) -> None:
        """CSP (weight 20) appears before X-Frame-Options (weight 10)."""
        results = _all_missing()
        recs = get_recommendations(results)
        # CSP should be first (highest weight)
        assert "Content-Security-Policy" in recs[0]
        # X-Frame-Options should appear after CSP
        xfo_index = next(
            i for i, r in enumerate(recs) if "X-Frame-Options" in r
        )
        csp_index = next(
            i for i, r in enumerate(recs) if "Content-Security-Policy" in r
        )
        assert csp_index < xfo_index

    def test_recommendations_contain_header_name(self) -> None:
        """Each recommendation mentions a header name."""
        results = _all_missing()
        recs = get_recommendations(results)
        for rec in recs:
            # Each recommendation should start with "Add "
            assert rec.startswith("Add ")
