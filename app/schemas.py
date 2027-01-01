from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Literal
from pydantic import BaseModel, Field


class PIIType(str, Enum):
    PHONE_IN = "PHONE_IN"
    EMAIL = "EMAIL"
    PAN = "PAN"
    UPI = "UPI"
    AADHAAR = "AADHAAR"


class GuardMode(str, Enum):
    REDACT_ONLY = "redact_only"
    REVERSIBLE = "reversible"


class DetectedEntity(BaseModel):
    entity_type: PIIType
    placeholder: str
    start: int = Field(..., ge=0)
    end: int = Field(..., ge=0)
    confidence: float = Field(..., ge=0.0, le=1.0)
    checksum_valid: bool | None = None
    reason: str


class GuardProxyRequest(BaseModel):
    prompt: str = Field(..., min_length=1)
    language_hint: Literal["en", "hinglish", "ml", "auto"] = "auto"
    mode: GuardMode = GuardMode.REVERSIBLE
    restore_in_response: bool = True
    upstream_url: str | None = Field(
        default=None,
        description="Optional downstream FastAPI chat endpoint (e.g., Batu Chat).",
    )
    session_id: str | None = None


class AuditLogEntry(BaseModel):
    request_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    mode: GuardMode
    detected_types: list[PIIType] = Field(default_factory=list)
    entity_count: int = 0
    risk_score: float = Field(..., ge=0.0, le=100.0)
    latency_ms: float = Field(..., ge=0.0)
    upstream_provider: Literal["none", "groq", "ollama", "upstream"] = "none"
    injection_flagged: bool = False


class GuardProxyResponse(BaseModel):
    request_id: str
    redacted_prompt: str
    assistant_reply: str | None = None
    restored_reply: str | None = None
    entities: list[DetectedEntity] = Field(default_factory=list)
    audit: AuditLogEntry