from pydantic import BaseModel, Field, ConfigDict
from typing import Literal

class Segment(BaseModel):
    speaker: Literal["agent", "customer", "system", "unknown"] = "unknown"
    text: str = Field(min_length=1, max_length=20000)

class AuditRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    call_id: str = Field(min_length=1, max_length=128)
    policy_version: str = Field(default="v1", min_length=1, max_length=64)
    transcript: list[Segment] = Field(min_length=1, max_length=2000)

class Finding(BaseModel):
    verifier: str
    rule_id: str
    severity: Literal["low", "medium", "high", "critical"]
    description: str
    evidence: str
    segment_index: int

class AuditResponse(BaseModel):
    call_id: str
    status: Literal["safe", "review", "violation", "error"]
    severity: Literal["none", "low", "medium", "high", "critical"]
    findings: list[Finding]
    duplicate: bool = False
