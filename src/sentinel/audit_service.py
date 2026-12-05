
import hashlib
import json
import logging

from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError

from .models import AuditRecord
from .schemas import AuditRequest, AuditResponse, Finding
from .verifiers import run_verifiers
from .decision import decide
from .repository import (
    get_by_call_id,
    save_or_get_existing,
)
from .normalizer import normalize_transcript
from .policy import get_policy

logger = logging.getLogger(__name__)


def calculate_transcript_digest(
    request: AuditRequest,
) -> str:
    """
    Stable digest of normalized transcript and policy version.
    """
    transcript_data = [
        segment.model_dump()
        for segment in request.transcript
    ]

    canonical_data = {
        "policy_version": request.policy_version,
        "transcript": transcript_data,
    }

    canonical_json = json.dumps(
        canonical_data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )

    return hashlib.sha256(
        canonical_json.encode("utf-8")
    ).hexdigest()


def execute_verifiers(
    request: AuditRequest,
) -> list[Finding]:
    """
    Run verifiers. A verifier failure must never result in
    a safe audit.
    """
    try:
        return run_verifiers(request.transcript)

    except Exception as exc:
        logger.exception(
            "Verifier execution failed for call_id=%s",
            request.call_id,
        )

        return [
            Finding(
                verifier="system",
                rule_id="VERIFIER_FAILURE",
                severity="high",
                description=(
                    "Safety verification could not complete. "
                    "This audit requires human review."
                ),
                evidence=(
                    f"Verifier execution failed: "
                    f"{type(exc).__name__}"
                ),
                segment_index=0,
            )
        ]


def create_unsupported_policy_finding(
    policy_version: str,
) -> Finding:
    return Finding(
        verifier="policy",
        rule_id="POLICY_VERSION_UNSUPPORTED",
        severity="high",
        description=(
            "The requested policy version is not registered. "
            "The audit cannot be marked safe."
        ),
        evidence=(
            f"Requested policy version: {policy_version}"
        ),
        segment_index=0,
    )


def audit_call(
    request: AuditRequest,
    db: Session,
) -> AuditResponse:
    # Normalize first, so equivalent formatting produces
    # the same digest and idempotency behavior.
    normalized_transcript = normalize_transcript(
        request.transcript
    )

    normalized_request = request.model_copy(
        update={
            "transcript": normalized_transcript,
        }
    )

    transcript_digest = calculate_transcript_digest(
        normalized_request
    )

    # Check whether this call_id already exists.
    existing = get_by_call_id(
        db,
        request.call_id,
    )

    if existing is not None:
        if existing.transcript_digest != transcript_digest:
            from .repository import IdempotencyConflictError

            raise IdempotencyConflictError(
                "This call_id already exists with a different "
                "transcript or policy version."
            )

        return AuditResponse(
            call_id=existing.call_id,
            status=existing.status,
            severity=existing.severity,
            findings=existing.findings,
            duplicate=True,
        )

    # Resolve policy version.
    policy = get_policy(
        request.policy_version
    )

    if policy is None:
        findings = [
            create_unsupported_policy_finding(
                request.policy_version
            )
        ]
    else:
        # Preserve every verifier finding.
        findings = execute_verifiers(
            normalized_request
        )

    status, severity = decide(findings)

    record = AuditRecord(
        call_id=request.call_id,
        policy_version=request.policy_version,
        status=status,
        severity=severity,
        findings=[
            finding.model_dump()
            for finding in findings
        ],
        transcript_digest=transcript_digest,
    )

    try:
        saved_record, duplicate = save_or_get_existing(
            db,
            record,
        )

    except IntegrityError:
        logger.exception(
            "Database integrity error for call_id=%s",
            request.call_id,
        )
        raise

    return AuditResponse(
        call_id=saved_record.call_id,
        status=saved_record.status,
        severity=saved_record.severity,
        findings=saved_record.findings,
        duplicate=duplicate,
    )
