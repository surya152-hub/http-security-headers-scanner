"""
Reporter Module

This module generates scan reports in various formats (TXT, JSON).
Reports are saved to the reports/ directory with timestamped filenames.

Functions:
    generate_report: Main function that selects format and generates report.
    generate_txt_report: Creates a formatted text report.
    generate_json_report: Creates a structured JSON report.
"""

import json
import os
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src import __version__


def generate_report(
    url: str,
    header_results: List[Dict[str, Optional[str]]],
    score_result: Dict[str, Any],
    scan_duration_ms: float,
    output_dir: str = "reports",
    fmt: str = "txt",
) -> str:
    """Generate a scan report in the specified format.

    Main entry point for report generation. Selects the appropriate
    format handler and saves the report to disk.

    Args:
        url: The scanned URL.
        header_results: Results from header analysis.
        score_result: Full score result dict from scorer module.
        scan_duration_ms: Scan duration in milliseconds.
        output_dir: Directory to save the report.
        fmt: Report format ("txt" or "json").

    Returns:
        Path to the generated report file.
    """
    # Build metadata dict
    metadata = _build_metadata(url, scan_duration_ms)

    # Generate timestamp for filename
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"report_{timestamp}.{fmt}"
    output_path = os.path.join(output_dir, filename)

    # Ensure output directory exists
    os.makedirs(output_dir, exist_ok=True)

    # Generate the report in the requested format
    if fmt == "json":
        content = _generate_json_content(
            metadata, header_results, score_result
        )
        _write_json_report(content, output_path)
    else:
        content = _generate_txt_content(
            metadata, header_results, score_result
        )
        _write_txt_report(content, output_path)

    return output_path


def _build_metadata(url: str, scan_duration_ms: float) -> Dict[str, Any]:
    """Build the metadata dictionary for the report.

    Args:
        url: The scanned URL.
        scan_duration_ms: Scan duration in milliseconds.

    Returns:
        Dict containing all report metadata.
    """
    return {
        "scanner_version": __version__,
        "python_version": sys.version.split()[0],
        "scan_date": datetime.now(timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        ),
        "scan_duration_ms": round(scan_duration_ms, 2),
        "url": url,
    }


def _generate_txt_content(
    metadata: Dict[str, Any],
    header_results: List[Dict[str, Optional[str]]],
    score_result: Dict[str, Any],
) -> str:
    """Generate the TXT report content as a string.

    Args:
        metadata: Report metadata dict.
        header_results: Header analysis results.
        score_result: Score calculation results.

    Returns:
        Formatted report string.
    """
    lines = []

    # Header section
    lines.append("=" * 55)
    lines.append(
        f"  HTTP Security Headers Scanner v{metadata['scanner_version']}"
    )
    lines.append("=" * 55)
    lines.append("")

    # Metadata section
    lines.append(f"  Target:          {metadata['url']}")
    lines.append(f"  Scan Date:       {metadata['scan_date']}")
    lines.append(f"  Scan Duration:   {metadata['scan_duration_ms']:.0f} ms")
    lines.append(f"  Python:          {metadata['python_version']}")
    lines.append("")

    # Header analysis section
    lines.append("-" * 55)
    lines.append("  Header Analysis")
    lines.append("-" * 55)
    lines.append("")

    total = len(header_results)
    found = sum(1 for r in header_results if r["present"])
    missing = total - found

    for result in header_results:
        if result["present"]:
            status = "[+] PRESENT"
            value = result["value"] or "(empty)"
            lines.append(f"  {status}  {result['name']}")
            lines.append(f"             Value: {value}")
        else:
            status = "[-] MISSING"
            lines.append(f"  {status}  {result['name']}")
        lines.append(f"             Why: {result['importance']}")
        lines.append("")

    # Summary section
    lines.append("-" * 55)
    lines.append("  Summary")
    lines.append("-" * 55)
    lines.append("")
    lines.append(f"  Total Headers Checked:  {total}")
    lines.append(f"  Headers Found:          {found}")
    lines.append(f"  Headers Missing:        {missing}")
    lines.append("")

    # Score section
    lines.append("-" * 55)
    lines.append("  Security Score")
    lines.append("-" * 55)
    lines.append("")
    lines.append(f"  Score:    {score_result['score']}/100")
    lines.append(f"  Grade:    {score_result['grade']}")
    lines.append(f"  Risk:     {score_result['risk_level']}")
    lines.append("")

    # Recommendations section
    if score_result["recommendations"]:
        lines.append("-" * 55)
        lines.append("  Recommendations")
        lines.append("-" * 55)
        lines.append("")
        for i, rec in enumerate(score_result["recommendations"], 1):
            lines.append(f"  {i}. {rec}")
        lines.append("")

    lines.append("=" * 55)
    lines.append(f"  Report generated by HTTP Security Headers Scanner")
    lines.append(f"  Version {metadata['scanner_version']}")
    lines.append("=" * 55)

    return "\n".join(lines)


def _generate_json_content(
    metadata: Dict[str, Any],
    header_results: List[Dict[str, Optional[str]]],
    score_result: Dict[str, Any],
) -> Dict[str, Any]:
    """Generate the JSON report content as a dict.

    Args:
        metadata: Report metadata dict.
        header_results: Header analysis results.
        score_result: Score calculation results.

    Returns:
        Structured dict ready for JSON serialization.
    """
    # Split headers into found and missing
    found = [r for r in header_results if r["present"]]
    missing = [r for r in header_results if not r["present"]]

    return {
        "metadata": metadata,
        "summary": {
            "total_headers_checked": len(header_results),
            "headers_found": len(found),
            "headers_missing": len(missing),
        },
        "score": {
            "score": score_result["score"],
            "grade": score_result["grade"],
            "risk_level": score_result["risk_level"],
        },
        "headers": {
            "found": [
                {"name": r["name"], "value": r["value"]} for r in found
            ],
            "missing": [
                {"name": r["name"], "description": r["description"]}
                for r in missing
            ],
        },
        "recommendations": score_result["recommendations"],
    }


def _write_txt_report(content: str, output_path: str) -> None:
    """Write TXT report content to a file.

    Args:
        content: Report content string.
        output_path: Full path for the output file.
    """
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(content)


def _write_json_report(content: Dict[str, Any], output_path: str) -> None:
    """Write JSON report content to a file.

    Args:
        content: Report content dict.
        output_path: Full path for the output file.
    """
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(content, f, indent=2, ensure_ascii=False)
