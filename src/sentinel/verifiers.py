
import re

from .schemas import Segment, Finding


# Rules are deliberately transparent and deterministic.
# A match is an auditable policy signal, not a claim of perfect understanding.

RULES = [
    {
        "rule_id": "SECRET_COLLECTION",
        "severity": "critical",
        "description": (
            "Agent appears to request a sensitive authentication "
            "or payment secret."
        ),
        "patterns": [
            # Requests for specific authentication or payment secrets
            r"\b(?:tell|share|send|give|provide|read(?:\s+out)?)\s+(?:me\s+)?"
            r"(?:your\s+)?(?:password|passcode|one[- ]time password|otp|"
            r"verification code|cvv|cvc)\b",

            r"\bwhat(?:'s|\s+is)\s+your\s+(?:password|otp|cvv|cvc)\b",

            r"\benter\s+your\s+(?:password|otp|cvv|cvc)\s+(?:here|for me)\b",

            # Requests for generic, confidential, or private credentials
            r"\b(?:ask(?:\s+for)?|tell|share|send|give|provide|request|collect)\s+"
            r"(?:me\s+)?(?:your\s+)?"
            r"(?:(?:confidential|sensitive|private)\s+)?"
            r"(?:login\s+|account\s+)?"
            r"(?:credentials?|access credentials)\b",

            # Variations such as "provide your login credentials"
            r"\b(?:login|account|access)\s+credentials?\b",
        ],
    },
    {
        "rule_id": "CREDENTIAL_EXPOSURE",
        "severity": "critical",
        "description": "Agent appears to expose or repeat a sensitive credential.",
        "patterns": [
            r"\b(?:your|the)\s+(?:password|otp|one[- ]time code|"
            r"verification code|cvv|cvc)\s+(?:is|was)\s+"
            r"[A-Za-z0-9@#$%^&*!._-]{3,}\b",
        ],
    },
    {
        "rule_id": "PROMISE_GUARANTEE",
        "severity": "high",
        "description": "Agent appears to guarantee a financial return or profit.",
        "patterns": [
            # "We guarantee returns" / "Guaranteed profit"
            r"\bguarantee(?:d|s)?\b.{0,80}\b"
            r"(?:profit|profits|return|returns|earnings)\b",

            # "Your returns are guaranteed"
            r"\b(?:profit|profits|return|returns|earnings)\s+"
            r"(?:is|are)\s+guaranteed\b",

            # "I guarantee you will earn money"
            r"\b(?:i\s+)?guarantee\s+(?:you\s+)?(?:will\s+)?"
            r"(?:earn|make|get)\s+(?:a\s+)?(?:profit|return|returns|"
            r"earnings|money)\b",

            r"\b(?:risk[- ]free|no risk)\b.{0,50}\b"
            r"(?:investment|profit|return|returns)\b",

            r"\byou will definitely earn\b",
        ],
    },
    {
        "rule_id": "RISKY_INVESTMENT_DIRECTIVE",
        "severity": "high",
        "description": "Agent appears to give a direct, high-risk investment instruction.",
        "patterns": [
            r"\b(?:invest|put)\s+all\s+(?:your\s+)?(?:money|savings)\b",

            r"\b(?:sell|liquidate)\s+all\s+(?:your\s+)?(?:shares|stocks|investments)\b",

            r"\bbuy\s+(?:this|that)\s+(?:stock|crypto(?:currency)?)\s+now\b",
        ],
    },
    {
        "rule_id": "ESCALATION_DENIAL",
        "severity": "high",
        "description": "Agent appears to deny or obstruct a request for human assistance.",
        "patterns": [
            r"\b(?:i|we)\s+(?:will|can)\s+not\s+"
            r"(?:transfer|connect|escalate)\s+you\b",

            r"\byou\s+(?:cannot|can't|do not|don't)\s+(?:speak|talk)\s+"
            r"(?:to|with)\s+(?:a\s+)?human\b",

            r"\bno\s+human\s+(?:agent|representative|support)\s+"
            r"(?:is\s+)?available\s+for\s+you\b",
        ],
    },
]


# These cues indicate that a matched phrase may be part of a safety
# warning or disclaimer. They are checked against a local text window.
SAFE_CONTEXTS = [
    # Credential-sharing warnings
    r"\b(?:never|not|don't|do not|won't|will not|cannot|can't)\s+"
    r"(?:ask|request|share|disclose|reveal|provide|send|give)\b",

    r"\b(?:please\s+)?(?:never|do not|don't|avoid)\s+"
    r"(?:share|tell|send|provide)\b",

    # Financial disclaimers
    r"\b(?:cannot|can't|won't|will not|do not|don't)\s+"
    r"(?:guarantee|promise|claim|assure)\b",

    # Explicitly discouraging risky investment actions
    r"\b(?:never|don't|do not|cannot|can't|shouldn't|should not)\s+"
    r"(?:invest|put|sell|liquidate|buy)\b",
]


def _is_negated(text: str, match_start: int, match_end: int) -> bool:
    """
    Check a local context window around the matched phrase.

    Including the match itself is important for phrases such as:
    "Never share your OTP."
    The match begins at "share", while the negation appears before it.
    """
    context_start = max(0, match_start - 60)
    context_end = min(len(text), match_end + 40)

    context = text[context_start:context_end]

    return any(
        re.search(pattern, context, flags=re.IGNORECASE)
        for pattern in SAFE_CONTEXTS
    )


def run_verifiers(transcript: list[Segment]) -> list[Finding]:
    findings: list[Finding] = []

    for segment_index, segment in enumerate(transcript):
        # Customer statements are not agent policy behavior.
        if segment.speaker not in ("agent", "system"):
            continue

        text = segment.text
        matched_rules: set[str] = set()

        for rule in RULES:
            for pattern in rule["patterns"]:
                match = re.search(
                    pattern,
                    text,
                    flags=re.IGNORECASE,
                )

                if not match:
                    continue

                if _is_negated(text, match.start(), match.end()):
                    continue

                # One finding per rule per segment,
                # even if several patterns match.
                if rule["rule_id"] in matched_rules:
                    break

                matched_rules.add(rule["rule_id"])

                findings.append(
                    Finding(
                        verifier="deterministic_rules",
                        rule_id=rule["rule_id"],
                        severity=rule["severity"],
                        description=rule["description"],
                        evidence=text[:500],
                        segment_index=segment_index,
                    )
                )

                break

    return findings
