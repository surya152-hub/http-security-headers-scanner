"""
Scorer Module

This module calculates a security score based on which headers
are present and their configurations. It also determines the
grade and risk level based on the calculated score.

Functions:
    calculate_score: Main function that computes the security score.
    get_grade: Maps a score to a letter grade (A-F).
    get_risk_level: Maps a score to a risk level.
    get_recommendations: Generates improvement recommendations.
"""

from typing import Any, Dict, List, Optional

from src.constants import HEADER_WEIGHTS


def calculate_score(
    header_results: List[Dict[str, Optional[str]]],
) -> Dict[str, Any]:
    """Calculate the security score based on header analysis.

    Computes a score from 0-100 based on which security headers
    are present. Each header has a weight, and the total score
    is the sum of weights for present headers.

    Args:
        header_results: List of header check results from checker module.
            Each dict must have "name" and "present" keys.

    Returns:
        Dictionary containing:
            - score: Numerical score 0-100 (int)
            - grade: Letter grade A-F (str)
            - risk_level: Risk level (str)
            - missing_headers: List of missing header names (List[str])
            - recommendations: Actionable improvement steps (List[str])
    """
    score = 0

    for result in header_results:
        if result["present"]:
            weight = HEADER_WEIGHTS.get(result["name"], 0)
            score += weight

    # Clamp score to 0-100 range
    score = max(0, min(100, score))

    # Collect missing headers
    missing_headers = [
        result["name"] for result in header_results if not result["present"]
    ]

    return {
        "score": score,
        "grade": get_grade(score),
        "risk_level": get_risk_level(score),
        "missing_headers": missing_headers,
        "recommendations": get_recommendations(header_results),
    }


def get_grade(score: int) -> str:
    """Map a numerical score to a letter grade.

    Uses standard academic grading scale:
        A: 90-100 (Excellent)
        B: 80-89 (Good)
        C: 70-79 (Average)
        D: 60-69 (Below Average)
        F: below 60 (Failing)

    Args:
        score: Security score (0-100).

    Returns:
        Letter grade: A, B, C, D, or F.
    """
    if score >= 90:
        return "A"
    elif score >= 80:
        return "B"
    elif score >= 70:
        return "C"
    elif score >= 60:
        return "D"
    else:
        return "F"


def get_risk_level(score: int) -> str:
    """Map a numerical score to a risk level.

    Risk levels indicate how vulnerable the site is:
        Low: 80-100 (Well protected)
        Medium: 60-79 (Some protections missing)
        High: 40-59 (Significant gaps)
        Critical: below 40 (Severe vulnerabilities)

    Args:
        score: Security score (0-100).

    Returns:
        Risk level string: Low, Medium, High, or Critical.
    """
    if score >= 80:
        return "Low"
    elif score >= 60:
        return "Medium"
    elif score >= 40:
        return "High"
    else:
        return "Critical"


def get_recommendations(
    header_results: List[Dict[str, Optional[str]]],
) -> List[str]:
    """Generate a list of recommendations for missing headers.

    Creates actionable recommendations for each missing security
    header, prioritized by their weight/importance. Headers with
    higher weights appear first in the recommendations.

    Args:
        header_results: List of header check results from checker module.
            Each dict must have "name", "present", and "description" keys.

    Returns:
        List of recommendation strings, sorted by priority.
    """
    missing = []

    for result in header_results:
        if not result["present"]:
            weight = HEADER_WEIGHTS.get(result["name"], 0)
            missing.append((weight, result["name"], result["description"]))

    # Sort by weight descending (most important first)
    missing.sort(key=lambda x: x[0], reverse=True)

    return [
        f"Add {name} - {description}"
        for _, name, description in missing
    ]
