
from pathlib import Path

from fastapi import FastAPI, Depends, HTTPException
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError

from .database import SessionLocal, initialize_database
from .models import AuditRecord
from .schemas import AuditRequest, AuditResponse
from .config import MAX_SEGMENTS, MAX_TEXT_CHARS
from .audit_service import audit_call
from .repository import IdempotencyConflictError


app = FastAPI(
    title="Sentinel Safety Auditor",
    version="0.1.0",
)


@app.on_event("startup")
def startup():
    initialize_database()


def get_db():
    db = SessionLocal()

    try:
        yield db
    finally:
        db.close()


@app.get("/health")
def health():
    return {
        "status": "ok",
    }


@app.post(
    "/v1/audits",
    response_model=AuditResponse,
)
def create_audit(
    request: AuditRequest,
    db: Session = Depends(get_db),
):
    # Reject oversized transcripts before running verifiers.
    if len(request.transcript) > MAX_SEGMENTS:
        raise HTTPException(
            status_code=413,
            detail="Too many transcript segments",
        )

    total_chars = sum(
        len(segment.text)
        for segment in request.transcript
    )

    if total_chars > MAX_TEXT_CHARS:
        raise HTTPException(
            status_code=413,
            detail="Transcript exceeds character limit",
        )

    # Execute the audit workflow.
    try:
        return audit_call(request, db)

    except IdempotencyConflictError as exc:
        raise HTTPException(
            status_code=409,
            detail=str(exc),
        ) from exc

    except IntegrityError as exc:
        raise HTTPException(
            status_code=409,
            detail="Audit conflict; retry",
        ) from exc


@app.get("/v1/audits/{call_id}")
def get_audit(
    call_id: str,
    db: Session = Depends(get_db),
):
    record = (
        db.query(AuditRecord)
        .filter_by(call_id=call_id)
        .first()
    )

    if record is None:
        raise HTTPException(
            status_code=404,
            detail="Audit not found",
        )

    return {
        "call_id": record.call_id,
        "status": record.status,
        "severity": record.severity,
        "policy_version": record.policy_version,
        "findings": record.findings,
        "transcript_digest": record.transcript_digest,
        "created_at": record.created_at,
    }


# Serve the frontend from the project-level frontend directory.
# In Docker, this resolves to /app/frontend/index.html.
FRONTEND_DIR = Path(__file__).resolve().parents[2] / "frontend"

if not FRONTEND_DIR.is_dir():
    raise RuntimeError(
        f"Frontend directory not found: {FRONTEND_DIR}"
    )

# Register this LAST so existing API routes take precedence.
app.mount(
    "/",
    StaticFiles(
        directory=str(FRONTEND_DIR),
        html=True,
    ),
    name="frontend",
)
