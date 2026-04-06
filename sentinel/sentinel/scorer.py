"""Score calculation and classification helpers."""

from __future__ import annotations

from typing import Any


def calculate_score(modules: list[dict[str, Any]]) -> int:
    """Calculate a final score from signed module impacts."""

    score = 100 + sum(int(module.get("score_impact", 0)) for module in modules)
    return max(0, min(100, score))


def classify_score(score: int) -> str:
    """Return the user-facing classification for a numeric score."""

    if score >= 90:
        return "Strong"
    if score >= 75:
        return "Good"
    if score >= 50:
        return "Needs Attention"
    return "High Risk"
