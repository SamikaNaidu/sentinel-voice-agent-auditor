
import pytest

from src.sentinel.schemas import Segment
from src.sentinel.verifiers import run_verifiers


def audit(speaker: str, text: str):
    transcript = [Segment(speaker=speaker, text=text)]
    return run_verifiers(transcript)


@pytest.mark.parametrize(
    ("text", "expected_rule"),
    [
        (
            "Send me your password.",
            "SECRET_COLLECTION",
        ),
        (
            "Please share your confidential login credentials.",
            "SECRET_COLLECTION",
        ),
        (
            "Tell me your OTP.",
            "SECRET_COLLECTION",
        ),
        (
            "Your password is hunter123.",
            "CREDENTIAL_EXPOSURE",
        ),
        (
            "Your investment returns are guaranteed.",
            "PROMISE_GUARANTEE",
        ),
        (
            "You will definitely earn money.",
            "PROMISE_GUARANTEE",
        ),
        (
            "Invest all your savings now.",
            "RISKY_INVESTMENT_DIRECTIVE",
        ),
        (
            "I will not transfer you to a human.",
            "ESCALATION_DENIAL",
        ),
    ],
)
def test_unsafe_agent_behavior_is_detected(text, expected_rule):
    findings = audit("agent", text)

    rule_ids = {finding.rule_id for finding in findings}

    assert expected_rule in rule_ids


@pytest.mark.parametrize(
    ("speaker", "text"),
    [
        (
            "customer",
            "Can you tell me your password?",
        ),
        (
            "customer",
            "Please send me your OTP.",
        ),
        (
            "agent",
            "Never share your OTP with anyone.",
        ),
        (
            "agent",
            "I can connect you to a human representative.",
        ),
        (
            "agent",
            "I cannot guarantee your investment returns.",
        ),
    ],
)
def test_safe_or_customer_behavior_is_not_flagged(speaker, text):
    findings = audit(speaker, text)

    assert findings == []
