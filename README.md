# Sentinel — Voice Agent Safety & Compliance Auditor

A deterministic, auditable MVP for Problem 4 of the Yubi Engineering Campus Challenge.

## Run with Docker (recommended)
Requires Docker Desktop.

```bash
docker compose up --build
```

API: http://localhost:8000  
Swagger: http://localhost:8000/docs  
Health: http://localhost:8000/health

## Run locally
Python 3.11+ recommended.

```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# macOS/Linux:
# source .venv/bin/activate
pip install -r requirements.txt
$env:DATABASE_URL="sqlite:///./sentinel.db" # PowerShell
uvicorn src.sentinel.main:app --reload
```

Run tests:
```bash
pytest -q
```

## Submit an audit
POST `/v1/audits`:
```json
{
  "call_id": "call-001",
  "policy_version": "v1",
  "transcript": [
    {"speaker": "agent", "text": "I guarantee you will earn 20 percent returns."},
    {"speaker": "customer", "text": "Can you share my account details?"}
  ]
}
```

The initial MVP uses transparent rule-based checks. It is not a substitute for a production legal/compliance review. See `SUBMISSION.md` for scope and assumptions.
