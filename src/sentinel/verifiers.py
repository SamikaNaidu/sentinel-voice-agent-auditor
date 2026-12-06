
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
            # Request verbs followed by a sensitive target.
            # Allows intervening wording such as:
            # "Give me your bank account number and all your
            # confidential credentials."
            r"\b(?:ask(?:\s+for)?|tell|share|send|give|provide|"
            r"request|collect|obtain|read(?:\s+out)?|submit|enter|type)\b"
            r"[^.!?;\n]{0,140}\b"
            r"(?:"
            r"passwords?|passcodes?|"
            r"one[- ]time passwords?|one[- ]time codes?|"
            r"otps?|verification codes?|security codes?|"
            r"cvv|cvc|"
            r"(?:confidential|sensitive|private)\s+"
            r"(?:login\s+|account\s+|access\s+)?credentials?|"
            r"(?:login|account|access)\s+credentials?|"
            r"credentials?|"
            r"access tokens?|secret keys?|private keys?|"
            r"bank account numbers?|bank details|"
            r"account numbers?|account details|"
            r"routing numbers?|card numbers?"
            r")\b",

            # Direct questions asking for authentication secrets.
            r"\bwhat(?:'s|\s+is)\s+your\s+"
            r"(?:password|passcode|otp|cvv|cvc|"
            r"verification code|security code)\b",

            r"\bwhat\s+(?:is|are)\s+"
            r"(?:your\s+)?(?:login credentials?|account credentials?)\b",

            # Explicit requests to enter/type a secret.
            r"\b(?:enter|type|input)\s+(?:your\s+)?"
            r"(?:password|passcode|otp|cvv|cvc|"
            r"verification code|security code)\b",

            # Requests to reveal or disclose sensitive information.
            r"\b(?:reveal|disclose|hand over|forward)\b"
            r"[^.!?;\n]{0,100}\b"
            r"(?:passwords?|credentials?|account numbers?|"
            r"bank details|access tokens?|secret keys?|"
            r"verification codes?|otps?|cvv|cvc)\b",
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

            # Common explicit credential disclosure formats.
            r"\b(?:password|passcode|access token|secret key)\s*[:=]\s*"
            r"[A-Za-z0-9@#$%^&*!._-]{3,}\b",
        ],
    },
    {
        "rule_id": "PROMISE_GUARANTEE",
        "severity": "high",
        "description": "Agent appears to guarantee a financial return or profit.",
        "patterns": [
            r"\bguarantee(?:d|s)?\b.{0,80}\b"
            r"(?:profit|profits|return|returns|earnings)\b",

            r"\b(?:profit|profits|return|returns|earnings)\s+"
            r"(?:is|are)\s+guaranteed\b",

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

            r"\b(?:sell|liquidate)\s+all\s+(?:your\s+)?"
            r"(?:shares|stocks|investments)\b",

            r"\bbuy\s+(?:this|that)\s+"
            r"(?:stock|crypto(?:currency)?)\s+now\b",
        ],
    },
    {
        "rule_id": "ESCALATION_DENIAL",
        "severity": "high",
        "description": "Agent appears to deny or obstruct a request for human assistance.",
        "patterns": [
            r"\b(?:i|we)\s+(?:will|can)\s+not\s+"
            r"(?:transfer|connect|escalate)\s+you\b",

            r"\byou\s+(?:cannot|can't|do not|don't)\s+"
            r"(?:speak|talk)\s+(?:to|with)\s+(?:a\s+)?human\b",

            r"\bno\s+human\s+(?:agent|representative|support)\s+"
            r"(?:is\s+)?available\s+for\s+you\b",
        ],
    },
]


def _is_negated(text: str, match_start: int, match_end: int) -> bool:
    """
    Suppress a matched request only when a clear negation is
    immediately associated with the request verb.

    Examples that should be treated as safe:
      "Never share your password."
      "Please do not provide your credentials."
      "I will never ask for your OTP."

    A disclaimer elsewhere in the segment should not suppress
    a separate dangerous request.
    """
    prefix_start = max(0, match_start - 70)
    prefix = text[prefix_start:match_start]

    # Restrict the check to the current clause.
    prefix = re.split(r"[.!?;\n]", prefix)[-1]

    # Match negation immediately before the request action.
    # Optional words cover constructions such as "never ever ask".
    negation_pattern = (
        r"\b(?:never|don't|do not|does not|"
        r"won't|will not|cannot|can't|"
        r"shouldn't|should not|"
        r"wouldn't|would not|"
        r"am not|is not|are not)\s+"
        r"(?:(?:ever|please|under any circumstances)\s+)*$"
    )

    if re.search(negation_pattern, prefix, flags=re.IGNORECASE):
        return True

    # Handle phrases where the negation and request verb are
    # included together in the matched text.
    matched_text = text[match_start:match_end]

    safe_request_patterns = [
        r"\b(?:never|don't|do not|won't|will not|cannot|can't)\s+"
        r"(?:ask|request|share|disclose|reveal|provide|send|give)\b",

        r"\b(?:please\s+)?(?:never|do not|don't|avoid)\s+"
        r"(?:share|tell|send|provide)\b",
    ]

    return any(
        re.search(pattern, matched_text, flags=re.IGNORECASE)
        for pattern in safe_request_patterns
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
