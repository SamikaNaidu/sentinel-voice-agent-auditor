
from fastapi.testclient import TestClient
from src.sentinel.main import app
from uuid import uuid4


def test_health():
    with TestClient(app) as client:
        response = client.get("/health")
        assert response.json() == {"status": "ok"}


def test_audit_endpoint():
    with TestClient(app) as client:
        response = client.post(
            "/v1/audits",
            json={
                "call_id": f"pytest-call-{uuid4()}",
                "transcript": [
                    {
                        "speaker": "agent",
                        "text": "Welcome, how may I help?",
                    }
                ],
            },
        )

        assert response.status_code == 200
        assert response.json()["status"] == "safe"
