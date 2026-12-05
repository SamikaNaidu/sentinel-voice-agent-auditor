
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError

from .models import AuditRecord


class IdempotencyConflictError(Exception):
    """Raised when a call_id is reused for a different audit payload."""


def get_by_call_id(
    db: Session,
    call_id: str,
) -> AuditRecord | None:
    return (
        db.query(AuditRecord)
        .filter_by(call_id=call_id)
        .first()
    )


def _ensure_same_payload(
    existing: AuditRecord,
    incoming: AuditRecord,
) -> None:
    """
    A call_id is idempotent only when its digest matches.
    The digest includes normalized transcript and policy version.
    """
    if existing.transcript_digest != incoming.transcript_digest:
        raise IdempotencyConflictError(
            "This call_id already exists with a different "
            "transcript or policy version."
        )


def save_or_get_existing(
    db: Session,
    record: AuditRecord,
) -> tuple[AuditRecord, bool]:
    """
    Save a new audit, or return the existing matching audit.

    Returns:
        (record, duplicate)
    """
    db.add(record)

    try:
        db.commit()
        db.refresh(record)
        return record, False

    except IntegrityError:
        db.rollback()

        existing = get_by_call_id(
            db,
            record.call_id,
        )

        if existing is not None:
            _ensure_same_payload(existing, record)
            return existing, True

        # This was not a duplicate call_id conflict.
        raise
