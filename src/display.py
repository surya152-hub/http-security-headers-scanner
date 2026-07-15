"""
Display Module

This module handles all terminal output formatting with colors.
It provides functions for displaying scan results, scores,
and risk levels in a clean, readable format.

Functions:
    display_results: Shows the complete scan results.
    display_header_result: Shows a single header check result.
    display_score: Shows the security score and risk level.
    display_recommendations: Shows improvement recommendations.
    display_banner: Shows the application banner.
"""

import sys
from typing import Any, Dict, List, Optional

from src import __version__
from src.constants import Colors


def _supports_color() -> bool:
    """Check if the terminal supports color output.

    Returns:
        True if terminal supports ANSI colors, False otherwise.
    """
    # Windows terminals need special handling
    if sys.platform == "win32":
        return False
    # Check if stdout is connected to a terminal
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


# Enable/disable colors based on terminal support
USE_COLOR = _supports_color()


def _c(text: str, color: str) -> str:
    """Wrap text with ANSI color codes if colors are enabled.

    Args:
        text: Text to colorize.
        color: ANSI color code from Colors class.

    Returns:
        Colorized text if colors enabled, plain text otherwise.
    """
    if USE_COLOR:
        return f"{color}{text}{Colors.RESET}"
    return text


def display_banner() -> None:
    """Display the application banner with version info."""
    banner = _c("=" * 55, Colors.CYAN)
    print(banner)
    print(
        _c(
            f"  HTTP Security Headers Scanner v{__version__}",
            Colors.CYAN + Colors.BOLD,
        )
    )
    print(banner)
    print()


def display_results(
    url: str,
    header_results: List[Dict[str, Optional[str]]],
    score_result: Dict[str, Any],
    report_path: Optional[str] = None,
) -> None:
    """Display complete scan results in the terminal.

    Shows all header analysis results, the security score,
    and recommendations in a formatted output.

    Args:
        url: The scanned URL.
        header_results: Results from header analysis.
        score_result: Full score result dict from scorer.
        report_path: Path to saved report file (optional).
    """
    display_banner()

    # Target info
    print(f"  {_c('Target:', Colors.BOLD)} {url}")
    print()

    # Header analysis
    print(_c("-" * 55, Colors.WHITE))
    print(_c("  Header Analysis", Colors.BOLD + Colors.WHITE))
    print(_c("-" * 55, Colors.WHITE))
    print()

    for result in header_results:
        display_header_result(result)

    # Score
    print(_c("-" * 55, Colors.WHITE))
    print(_c("  Security Score", Colors.BOLD + Colors.WHITE))
    print(_c("-" * 55, Colors.WHITE))
    print()

    display_score(
        score_result["score"],
        score_result["grade"],
        score_result["risk_level"],
    )

    # Recommendations
    if score_result["recommendations"]:
        print()
        print(_c("-" * 55, Colors.WHITE))
        print(
            _c("  Recommendations", Colors.BOLD + Colors.WHITE)
        )
        print(_c("-" * 55, Colors.WHITE))
        print()

        display_recommendations(score_result["recommendations"])

    # Report path
    if report_path:
        print()
        print(
            _c(f"  Report saved to: {report_path}", Colors.GRAY)
        )


def display_header_result(result: Dict[str, Optional[str]]) -> None:
    """Display a single header check result.

    Shows the header name, presence status, value, and
    importance with appropriate colors.

    Args:
        result: Dictionary containing header check result.
    """
    name = result["name"]

    if result["present"]:
        status = _c("[+] PRESENT", Colors.GREEN + Colors.BOLD)
        value = result["value"] or "(empty)"
        print(f"  {status}  {_c(name, Colors.WHITE)}")
        print(f"             Value: {value}")
    else:
        status = _c("[-] MISSING", Colors.RED + Colors.BOLD)
        print(f"  {status}  {_c(name, Colors.WHITE)}")

    # Truncate long importance text for display
    importance = result["importance"]
    if len(importance) > 70:
        importance = importance[:67] + "..."
    print(f"             Why: {importance}")
    print()


def display_score(score: int, grade: str, risk_level: str) -> None:
    """Display the security score and risk level.

    Shows the numerical score, grade, and color-coded risk level.

    Args:
        score: Security score (0-100).
        grade: Letter grade (A-F).
        risk_level: Risk level string.
    """
    # Color the score based on value
    if score >= 80:
        score_color = Colors.GREEN
    elif score >= 60:
        score_color = Colors.YELLOW
    else:
        score_color = Colors.RED

    # Color the risk level
    risk_colors = {
        "Low": Colors.GREEN,
        "Medium": Colors.YELLOW,
        "High": Colors.RED,
        "Critical": Colors.RED + Colors.BOLD,
    }
    risk_color = risk_colors.get(risk_level, Colors.WHITE)

    print(f"  Score:    {_c(f'{score}/100', score_color + Colors.BOLD)}")
    print(f"  Grade:    {_c(grade, score_color + Colors.BOLD)}")
    print(
        f"  Risk:     {_c(risk_level, risk_color + Colors.BOLD)}"
    )


def display_recommendations(recommendations: List[str]) -> None:
    """Display the list of recommendations.

    Shows numbered recommendations for improving security.

    Args:
        recommendations: List of recommendation strings.
    """
    for i, rec in enumerate(recommendations, 1):
        print(
            f"  {_c(str(i) + '.', Colors.CYAN + Colors.BOLD)} {rec}"
        )
