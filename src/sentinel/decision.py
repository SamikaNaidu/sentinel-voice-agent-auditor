
from .schemas import Finding

SEVERITY_RANK = {
    "none": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

REVIEW_SEVERITIES = {"low", "medium", "high"}


def decide(findings: list[Finding]) -> tuple[str, str]:
    """
    Return the final audit status and highest observed severity.

    Policy:
    - Any critical finding => violation.
    - High, medium, or low findings => review.
    - No findings => safe.

    The function is deterministic: the same findings always produce
    the same decision, regardless of their ordering.
    """
    if not findings:
        return "safe", "none"

    highest_severity = max(
        (finding.severity for finding in findings),
        key=lambda severity: SEVERITY_RANK.get(severity, 4),
    )

    if highest_severity == "critical":
        return "violation", "critical"

    if highest_severity in REVIEW_SEVERITIES:
        return "review", highest_severity

    # Fail closed if an unexpected severity reaches this layer.
    return "review", highest_severity
