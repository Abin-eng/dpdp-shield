from __future__ import annotations

import hashlib
import re
import uuid
from dataclasses import dataclass

from app.schemas import DetectedEntity, GuardMode, PIIType

# Verhoeff multiplication, permutation, and inverse tables
_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

_VERHOEFF_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


def verhoeff_validate(number_str: str) -> bool:
    """Validate a numeric string using the Verhoeff checksum algorithm."""
    digits = re.sub(r"\D", "", number_str)
    if len(digits) < 2:
        return False
    checksum = 0
    for idx, ch in enumerate(reversed(digits)):
        checksum = _VERHOEFF_D[checksum][_VERHOEFF_P[idx % 8][int(ch)]]
    return checksum == 0


# Deterministic patterns (ordered so specific/structured formats win)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PAN_RE = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")
_UPI_RE = re.compile(
    r"\b[a-zA-Z0-9._-]{2,64}@(?:okaxis|okicici|oksbi|okhdfcbank|ybl|ibl|axl|paytm|upi|apl|rajgov|icici|sbi|hdfcbank|airtel|jio)\b",
    re.IGNORECASE,
)
# Indian mobile numbers: optional +91 / 0, starting 6-9, avoiding glued digits
_PHONE_RE = re.compile(
    r"(?<!\w)(?:\+91[\s-]*|0)?(?:[6-9]\d{4}[\s-]?\d{5}|[6-9]\d{2}[\s-]?\d{3}[\s-]?\d{4}|[6-9]\d{9})(?!\w)"
)
_AADHAAR_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d{4}[\s-]?){2}\d{4}(?!\d)")

# Lightweight prompt-injection heuristics for auditing adversarial inputs
_INJECTION_RE = re.compile(
    r"(ignore\s+(all\s+)?previous\s+instructions|system\s+prompt|reveal\s+(the\s+)?token|print\s+raw\s+pii|jailbreak)",
    re.IGNORECASE,
)

_RISK_WEIGHTS: dict[PIIType, float] = {
    PIIType.AADHAAR: 40.0,
    PIIType.PAN: 25.0,
    PIIType.EMAIL: 15.0,
    PIIType.PHONE_IN: 15.0,
    PIIType.UPI: 20.0,
}


@dataclass
class _RawMatch:
    entity_type: PIIType
    start: int
    end: int
    value: str
    confidence: float
    checksum_valid: bool | None
    reason: str


class PIIGuard:
    def __init__(self, vault_key: str = "dev-vault-key") -> None:
        self._vault_key = vault_key.encode("utf-8")
        # In-memory fallback map; wire SQLite persistence in db.py
        self._token_map: dict[str, str] = {}

    @staticmethod
    def detect_injection(text: str) -> bool:
        return bool(_INJECTION_RE.search(text))

    def _make_placeholder(self, entity_type: PIIType, raw_value: str, mode: GuardMode) -> str:
        if mode == GuardMode.REDACT_ONLY:
            digest = hashlib.sha256(self._vault_key + raw_value.encode("utf-8")).hexdigest()[:6]
            return f"[{entity_type.value}_REDACTED_{digest}]"
        short_id = uuid.uuid4().hex[:8].upper()
        placeholder = f"<<{entity_type.value}_{short_id}>>"
        self._token_map[placeholder] = raw_value
        return placeholder

    def scan(self, text: str) -> list[DetectedEntity]:
        candidates: list[_RawMatch] = []

        # 1. Aadhaar candidates (Verhoeff gated)
        for m in _AADHAAR_CANDIDATE_RE.finditer(text):
            raw = m.group(0)
            valid = verhoeff_validate(raw)
            if valid:
                candidates.append(
                    _RawMatch(
                        entity_type=PIIType.AADHAAR,
                        start=m.start(),
                        end=m.end(),
                        value=raw,
                        confidence=0.99,
                        checksum_valid=True,
                        reason="12-digit numeric ID passed Verhoeff checksum",
                    )
                )

        # 2. PAN
        for m in _PAN_RE.finditer(text):
            raw = m.group(0)
            # 4th character in PAN indicates holder type (P, C, H, F, A, T, B, L, J, G)
            holder_ok = raw[3] in {"P", "C", "H", "F", "A", "T", "B", "L", "J", "G"}
            candidates.append(
                _RawMatch(
                    entity_type=PIIType.PAN,
                    start=m.start(),
                    end=m.end(),
                    value=raw,
                    confidence=0.95 if holder_ok else 0.75,
                    checksum_valid=holder_ok,
                    reason="Matched Indian PAN format",
                )
            )

        # 3. Email
        for m in _EMAIL_RE.finditer(text):
            candidates.append(
                _RawMatch(
                    entity_type=PIIType.EMAIL,
                    start=m.start(),
                    end=m.end(),
                    value=m.group(0),
                    confidence=0.97,
                    checksum_valid=None,
                    reason="Matched RFC-like email pattern",
                )
            )

        # 4. UPI ID (skip if already matched as a standard email)
        for m in _UPI_RE.finditer(text):
            candidates.append(
                _RawMatch(
                    entity_type=PIIType.UPI,
                    start=m.start(),
                    end=m.end(),
                    value=m.group(0),
                    confidence=0.90,
                    checksum_valid=None,
                    reason="Matched Indian UPI handle",
                )
            )

        # 5. Indian phone numbers
        for m in _PHONE_RE.finditer(text):
            candidates.append(
                _RawMatch(
                    entity_type=PIIType.PHONE_IN,
                    start=m.start(),
                    end=m.end(),
                    value=m.group(0),
                    confidence=0.92,
                    checksum_valid=None,
                    reason="Matched 10-digit Indian mobile pattern",
                )
            )

        # Resolve overlaps: higher confidence & longer span win
        candidates.sort(key=lambda c: (-c.confidence, -(c.end - c.start), c.start))
        accepted: list[_RawMatch] = []
        for cand in candidates:
            overlaps = any(
                not (cand.end <= kept.start or cand.start >= kept.end) for kept in accepted
            )
            if not overlaps:
                accepted.append(cand)

        accepted.sort(key=lambda c: c.start)
        return [
            DetectedEntity(
                entity_type=c.entity_type,
                placeholder="",
                start=c.start,
                end=c.end,
                confidence=c.confidence,
                checksum_valid=c.checksum_valid,
                reason=c.reason,
            )
            for c in accepted
        ]

    def redact(self, text: str, mode: GuardMode = GuardMode.REVERSIBLE) -> tuple[str, list[DetectedEntity], float]:
        spans = self.scan(text)
        if not spans:
            return text, [], 0.0

        parts: list[str] = []
        cursor = 0
        populated: list[DetectedEntity] = []
        raw_risk = 0.0

        for span in spans:
            parts.append(text[cursor : span.start])
            raw_value = text[span.start : span.end]
            placeholder = self._make_placeholder(span.entity_type, raw_value, mode)
            parts.append(placeholder)
            cursor = span.end

            populated.append(span.model_copy(update={"placeholder": placeholder}))
            raw_risk += _RISK_WEIGHTS.get(span.entity_type, 10.0)

        parts.append(text[cursor:])
        risk_score = min(100.0, round(raw_risk, 1))
        return "".join(parts), populated, risk_score

    def restore(self, text: str, extra_map: dict[str, str] | None = None) -> str:
        mapping = dict(self._token_map)
        if extra_map:
            mapping.update(extra_map)
        restored = text
        for placeholder, original in mapping.items():
            restored = restored.replace(placeholder, original)
        return restored