"""
Unit Tests for Reporter Module

This module contains tests for TXT and JSON report generation,
metadata inclusion, and file handling.
"""

import json
import os
import tempfile
import pytest
from unittest.mock import patch

from src.reporter import (
    generate_report,
    _generate_txt_content,
    _generate_json_content,
    _build_metadata,
)


def _sample_header_results() -> list:
    """Create sample header results for testing."""
    return [
        {
            "name": "Content-Security-Policy",
            "present": True,
            "value": "default-src 'self'",
            "description": "Defines allowed content sources",
            "importance": "Prevents XSS attacks",
        },
        {
            "name": "X-Frame-Options",
            "present": False,
            "value": None,
            "description": "Controls frame embedding",
            "importance": "Prevents clickjacking",
        },
        {
            "name": "Strict-Transport-Security",
            "present": True,
            "value": "max-age=31536000",
            "description": "Forces HTTPS",
            "importance": "Prevents downgrade attacks",
        },
    ]


def _sample_score_result() -> dict:
    """Create sample score result for testing."""
    return {
        "score": 35,
        "grade": "F",
        "risk_level": "Critical",
        "missing_headers": ["X-Frame-Options"],
        "recommendations": [
            "Add X-Frame-Options - Controls frame embedding",
        ],
    }


class TestGenerateReport:
    """Tests for the generate_report function."""

    def test_creates_txt_report(self) -> None:
        """Generates a TXT report file."""
        with tempfile.TemporaryDirectory() as tmpdir:
            path = generate_report(
                url="https://example.com",
                header_results=_sample_header_results(),
                score_result=_sample_score_result(),
                scan_duration_ms=150.0,
                output_dir=tmpdir,
                fmt="txt",
            )
            assert os.path.exists(path)
            assert path.endswith(".txt")

    def test_creates_json_report(self) -> None:
        """Generates a JSON report file."""
        with tempfile.TemporaryDirectory() as tmpdir:
            path = generate_report(
                url="https://example.com",
                header_results=_sample_header_results(),
                score_result=_sample_score_result(),
                scan_duration_ms=150.0,
                output_dir=tmpdir,
                fmt="json",
            )
            assert os.path.exists(path)
            assert path.endswith(".json")

    def test_returns_valid_path(self) -> None:
        """Returned path exists and is readable."""
        with tempfile.TemporaryDirectory() as tmpdir:
            path = generate_report(
                url="https://example.com",
                header_results=_sample_header_results(),
                score_result=_sample_score_result(),
                scan_duration_ms=150.0,
                output_dir=tmpdir,
                fmt="txt",
            )
            assert os.path.isfile(path)

    def test_filename_contains_timestamp(self) -> None:
        """Report filename includes timestamp format."""
        with tempfile.TemporaryDirectory() as tmpdir:
            path = generate_report(
                url="https://example.com",
                header_results=_sample_header_results(),
                score_result=_sample_score_result(),
                scan_duration_ms=150.0,
                output_dir=tmpdir,
                fmt="txt",
            )
            filename = os.path.basename(path)
            assert filename.startswith("report_")
            assert filename.endswith(".txt")

    def test_creates_output_directory(self) -> None:
        """Creates output directory if it doesn't exist."""
        with tempfile.TemporaryDirectory() as tmpdir:
            nested = os.path.join(tmpdir, "sub", "reports")
            path = generate_report(
                url="https://example.com",
                header_results=_sample_header_results(),
                score_result=_sample_score_result(),
                scan_duration_ms=150.0,
                output_dir=nested,
                fmt="txt",
            )
            assert os.path.exists(path)


class TestTxtContent:
    """Tests for _generate_txt_content function."""

    def test_contains_url(self) -> None:
        """Report contains the scanned URL."""
        metadata = _build_metadata("https://example.com", 150.0)
        content = _generate_txt_content(
            metadata, _sample_header_results(), _sample_score_result()
        )
        assert "https://example.com" in content

    def test_contains_score(self) -> None:
        """Report contains the security score."""
        metadata = _build_metadata("https://example.com", 150.0)
        content = _generate_txt_content(
            metadata, _sample_header_results(), _sample_score_result()
        )
        assert "35/100" in content

    def test_contains_grade(self) -> None:
        """Report contains the letter grade."""
        metadata = _build_metadata("https://example.com", 150.0)
        content = _generate_txt_content(
            metadata, _sample_header_results(), _sample_score_result()
        )
        assert "Grade:" in content
        assert "F" in content

    def test_contains_risk_level(self) -> None:
        """Report contains the risk level."""
        metadata = _build_metadata("https://example.com", 150.0)
        content = _generate_txt_content(
            metadata, _sample_header_results(), _sample_score_result()
        )
        assert "Critical" in content

    def test_contains_scanner_version(self) -> None:
        """Report contains scanner version."""
        metadata = _build_metadata("https://example.com", 150.0)
        content = _generate_txt_content(
            metadata, _sample_header_results(), _sample_score_result()
        )
        assert "v1.0.0" in content

    def test_contains_python_version(self) -> None:
        """Report contains Python version."""
        metadata = _build_metadata("https://example.com", 150.0)
        content = _generate_txt_content(
            metadata, _sample_header_results(), _sample_score_result()
        )
        assert "Python:" in content

    def test_contains_scan_duration(self) -> None:
        """Report contains scan duration."""
        metadata = _build_metadata("https://example.com", 150.0)
        content = _generate_txt_content(
            metadata, _sample_header_results(), _sample_score_result()
        )
        assert "150 ms" in content

    def test_contains_header_analysis(self) -> None:
        """Report contains header analysis section."""
        metadata = _build_metadata("https://example.com", 150.0)
        content = _generate_txt_content(
            metadata, _sample_header_results(), _sample_score_result()
        )
        assert "Header Analysis" in content
        assert "Content-Security-Policy" in content
        assert "PRESENT" in content
        assert "MISSING" in content

    def test_contains_recommendations(self) -> None:
        """Report contains recommendations."""
        metadata = _build_metadata("https://example.com", 150.0)
        content = _generate_txt_content(
            metadata, _sample_header_results(), _sample_score_result()
        )
        assert "Recommendations" in content
        assert "X-Frame-Options" in content

    def test_contains_summary_counts(self) -> None:
        """Report contains header counts."""
        metadata = _build_metadata("https://example.com", 150.0)
        content = _generate_txt_content(
            metadata, _sample_header_results(), _sample_score_result()
        )
        assert "Total Headers Checked:  3" in content
        assert "Headers Found:          2" in content
        assert "Headers Missing:        1" in content


class TestJsonContent:
    """Tests for _generate_json_content function."""

    def test_valid_json_structure(self) -> None:
        """JSON content has correct top-level keys."""
        metadata = _build_metadata("https://example.com", 150.0)
        content = _generate_json_content(
            metadata, _sample_header_results(), _sample_score_result()
        )
        assert "metadata" in content
        assert "summary" in content
        assert "score" in content
        assert "headers" in content
        assert "recommendations" in content

    def test_metadata_fields(self) -> None:
        """Metadata contains all required fields."""
        metadata = _build_metadata("https://example.com", 150.0)
        content = _generate_json_content(
            metadata, _sample_header_results(), _sample_score_result()
        )
        assert content["metadata"]["url"] == "https://example.com"
        assert content["metadata"]["scanner_version"] == "1.0.0"
        assert "python_version" in content["metadata"]
        assert "scan_date" in content["metadata"]
        assert content["metadata"]["scan_duration_ms"] == 150.0

    def test_summary_counts(self) -> None:
        """Summary contains correct header counts."""
        metadata = _build_metadata("https://example.com", 150.0)
        content = _generate_json_content(
            metadata, _sample_header_results(), _sample_score_result()
        )
        assert content["summary"]["total_headers_checked"] == 3
        assert content["summary"]["headers_found"] == 2
        assert content["summary"]["headers_missing"] == 1

    def test_score_fields(self) -> None:
        """Score section contains score, grade, risk_level."""
        metadata = _build_metadata("https://example.com", 150.0)
        content = _generate_json_content(
            metadata, _sample_header_results(), _sample_score_result()
        )
        assert content["score"]["score"] == 35
        assert content["score"]["grade"] == "F"
        assert content["score"]["risk_level"] == "Critical"

    def test_headers_split(self) -> None:
        """Headers split into found and missing lists."""
        metadata = _build_metadata("https://example.com", 150.0)
        content = _generate_json_content(
            metadata, _sample_header_results(), _sample_score_result()
        )
        assert len(content["headers"]["found"]) == 2
        assert len(content["headers"]["missing"]) == 1

    def test_json_serializable(self) -> None:
        """Content can be serialized to JSON without errors."""
        metadata = _build_metadata("https://example.com", 150.0)
        content = _generate_json_content(
            metadata, _sample_header_results(), _sample_score_result()
        )
        # Should not raise
        json_str = json.dumps(content)
        assert isinstance(json_str, str)


class TestBuildMetadata:
    """Tests for _build_metadata function."""

    def test_contains_url(self) -> None:
        """Metadata contains the URL."""
        meta = _build_metadata("https://example.com", 100.0)
        assert meta["url"] == "https://example.com"

    def test_contains_scanner_version(self) -> None:
        """Metadata contains scanner version."""
        meta = _build_metadata("https://example.com", 100.0)
        assert meta["scanner_version"] == "1.0.0"

    def test_contains_python_version(self) -> None:
        """Metadata contains Python version string."""
        meta = _build_metadata("https://example.com", 100.0)
        assert isinstance(meta["python_version"], str)
        assert "." in meta["python_version"]

    def test_contains_scan_date(self) -> None:
        """Metadata contains UTC scan date."""
        meta = _build_metadata("https://example.com", 100.0)
        assert "UTC" in meta["scan_date"]

    def test_contains_duration(self) -> None:
        """Metadata contains scan duration in ms."""
        meta = _build_metadata("https://example.com", 123.456)
        assert meta["scan_duration_ms"] == 123.46
