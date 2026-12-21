"""Security scoring for manifest audits (0-100, grade A-F)."""
from checks import CATEGORIES, SEVERITIES

WEIGHTS = {"critical": 8.0, "high": 4.0, "medium": 2.0, "low": 0.75,
           "info": 0.25}


def grade_for(score):
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def score_findings(findings):
    """100 minus severity-weighted deductions, floored at 0."""
    deduction = sum(WEIGHTS[f["severity"]] for f in findings)
    return round(max(0.0, 100.0 - deduction), 1)


def severity_counts(findings):
    counts = {sev: 0 for sev in SEVERITIES}
    for finding in findings:
        counts[finding["severity"]] += 1
    return counts


def category_scores(findings):
    """Per-category score (same weighting, category findings only)."""
    result = {}
    for category in CATEGORIES:
        subset = [f for f in findings if f["category"] == category]
        result[category] = {"score": score_findings(subset),
                            "findings": len(subset),
                            "grade": grade_for(score_findings(subset))}
    return result


def summarise_scan(findings):
    score = score_findings(findings)
    return {"score": score, "grade": grade_for(score),
            "severity_counts": severity_counts(findings),
            "category_scores": category_scores(findings),
            "total_findings": len(findings)}
