"""Explainable risk priority score (not a probability). Weights configurable here."""
SEVERITY_BASE = {"low": 10, "medium": 30, "high": 60, "critical": 85}
SENSITIVE_BONUS = 15
PERMISSION_BONUS = 15
REPEAT_BONUS = 10


def band(score: int) -> str:
    if score <= 24:
        return "Low"
    if score <= 49:
        return "Medium"
    if score <= 74:
        return "High"
    return "Critical"


def compute_risk(max_severity="low", has_sensitive=False, permission_violation=False,
                 repeat_violations=False):
    factors = []
    score = SEVERITY_BASE.get(max_severity, 10)
    factors.append(f"severity {max_severity}: +{score}")
    if has_sensitive:
        score += SENSITIVE_BONUS
        factors.append(f"sensitive data present: +{SENSITIVE_BONUS}")
    if permission_violation:
        score += PERMISSION_BONUS
        factors.append(f"permission violation: +{PERMISSION_BONUS}")
    if repeat_violations:
        score += REPEAT_BONUS
        factors.append(f"3+ violations in 10 minutes: +{REPEAT_BONUS}")
    score = min(score, 100)
    return score, band(score), factors
