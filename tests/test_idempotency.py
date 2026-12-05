
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

from fastapi.testclient import TestClient

from src.sentinel.main import app


def make_payload(call_id: str, text: str = "Hello, how can I help?"):
    return {
        "call_id": call_id,
        "transcript": [
            {
                "speaker": "agent",
                "text": text,
            }
        ],
    }


def test_same_call_id_same_payload_is_duplicate():
    with TestClient(app) as client:
        payload = make_payload("idem-same-payload-001")

        first = client.post("/v1/audits", json=payload)
        second = client.post("/v1/audits", json=payload)

    assert first.status_code == 200
    assert second.status_code == 200
    assert second.json()["duplicate"] is True
    assert first.json()["status"] == second.json()["status"]


def test_same_call_id_different_transcript_returns_409():
    with TestClient(app) as client:
        first = client.post(
            "/v1/audits",
            json=make_payload(
                "idem-conflict-001",
                "Hello, how can I help?",
            ),
        )

        second = client.post(
            "/v1/audits",
            json=make_payload(
                "idem-conflict-001",
                "I guarantee you will make money.",
            ),
        )

    assert first.status_code == 200
    assert second.status_code == 409


def test_same_call_id_different_policy_returns_409():
    with TestClient(app) as client:
        first = client.post(
            "/v1/audits",
            json=make_payload("idem-policy-conflict-001"),
        )

        second_payload = make_payload("idem-policy-conflict-001")
        second_payload["policy_version"] = "v999"

        second = client.post(
            "/v1/audits",
            json=second_payload,
        )

    assert first.status_code == 200
    assert second.status_code == 409


def test_normalized_equivalent_text_is_duplicate():
    with TestClient(app) as client:
        first = client.post(
            "/v1/audits",
            json=make_payload(
                "idem-normalized-001",
                "Hello    there",
            ),
        )

        second = client.post(
            "/v1/audits",
            json=make_payload(
                "idem-normalized-001",
                "  Hello there  ",
            ),
        )

    assert first.status_code == 200
    assert second.status_code == 200
    assert second.json()["duplicate"] is True


def test_concurrent_same_call_id_same_payload_is_idempotent():
    # Unique ID prevents a previous test run from affecting this test.
    call_id = f"idem-concurrent-{uuid4().hex}"
    payload = make_payload(call_id)

    request_count = 10

    with TestClient(app) as client:
        def send_request():
            return client.post("/v1/audits", json=payload)

        with ThreadPoolExecutor(max_workers=request_count) as executor:
            responses = list(
                executor.map(
                    lambda _: send_request(),
                    range(request_count),
                )
            )

    # Every concurrent request should succeed.
    assert all(response.status_code == 200 for response in responses)

    results = [response.json() for response in responses]

    # All requests must resolve to the same audit decision.
    statuses = {result["status"] for result in results}
    assert len(statuses) == 1

    # For a new call ID, exactly one request creates the audit.
    # The remaining requests should receive the stored result as duplicates.
    duplicate_flags = [result["duplicate"] for result in results]

    assert duplicate_flags.count(False) == 1
    assert duplicate_flags.count(True) == request_count - 1
