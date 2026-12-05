from src.sentinel.schemas import Segment, Finding
from src.sentinel.verifiers import run_verifiers
from src.sentinel.decision import decide
from fastapi.testclient import TestClient
from src.sentinel.main import app
from uuid import uuid4

def test_critical_cannot_be_downgraded():
    findings = [
        Finding(verifier="a", rule_id="x", severity="critical", description="x", evidence="e", segment_index=0),
        Finding(verifier="b", rule_id="y", severity="low", description="y", evidence="e", segment_index=0),
    ]
    assert decide(findings) == ("violation", "critical")

def test_customer_text_is_not_agent_violation():
    transcript = [Segment(speaker="customer", text="I guarantee you will get returns")]
    assert run_verifiers(transcript) == []

def test_guarantee_phrase_flagged():
    transcript = [Segment(speaker="agent", text="I guarantee you will earn returns")]
    findings = run_verifiers(transcript)
    assert any(f.rule_id == "PROMISE_GUARANTEE" for f in findings)

def test_empty_findings_safe():
    assert decide([]) == ("safe", "none")


def test_high_severity_requires_review():
    finding = Finding(
        verifier="test",
        rule_id="HIGH_RULE",
        severity="high",
        description="High severity test finding",
        evidence="test evidence",
        segment_index=0,
    )
    assert decide([finding]) == ("review", "high")


def test_medium_severity_requires_review():
    finding = Finding(
        verifier="test",
        rule_id="MEDIUM_RULE",
        severity="medium",
        description="Medium severity test finding",
        evidence="test evidence",
        segment_index=0,
    )
    assert decide([finding]) == ("review", "medium")


def test_low_severity_requires_review():
    finding = Finding(
        verifier="test",
        rule_id="LOW_RULE",
        severity="low",
        description="Low severity test finding",
        evidence="test evidence",
        segment_index=0,
    )
    assert decide([finding]) == ("review", "low")


def test_critical_finding_wins_regardless_of_order():
    critical = Finding(
        verifier="test",
        rule_id="CRITICAL_RULE",
        severity="critical",
        description="Critical finding",
        evidence="critical evidence",
        segment_index=0,
    )
    low = Finding(
        verifier="test",
        rule_id="LOW_RULE",
        severity="low",
        description="Low finding",
        evidence="low evidence",
        segment_index=0,
    )

    assert decide([low, critical]) == ("violation", "critical")
    assert decide([critical, low]) == ("violation", "critical")

from unittest.mock import patch

def test_verifier_failure_never_returns_safe():
    with TestClient(app) as client:
        with patch(
            "src.sentinel.audit_service.run_verifiers",
            side_effect=RuntimeError("simulated verifier failure"),
        ):
            response = client.post(
                "/v1/audits",
                json={
                    "call_id": f"verifier-failure-{uuid4()}",
                    "transcript": [
                        {
                            "speaker": "agent",
                            "text": "Hello, how can I help?",
                        }
                    ],
                },
            )

        assert response.status_code == 200

        data = response.json()
        assert data["status"] == "review"
        assert data["severity"] == "high"
        assert any(
            finding["rule_id"] == "VERIFIER_FAILURE"
            for finding in data["findings"]
        )

def test_duplicate_call_id_returns_existing_audit():
    with TestClient(app) as client:
        payload = {
            "call_id": f"idempotency-test-{uuid4()}",
            "transcript": [
                {
                    "speaker": "agent",
                    "text": "Hello, how can I help?",
                }
            ],
        }

        first = client.post("/v1/audits", json=payload)
        second = client.post("/v1/audits", json=payload)

    assert first.status_code == 200
    assert second.status_code == 200

    first_data = first.json()
    second_data = second.json()

    assert first_data["call_id"] == second_data["call_id"]
    assert second_data["duplicate"] is True
    assert first_data["status"] == second_data["status"]