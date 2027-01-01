from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from app.schemas import AuditLogEntry, GuardMode, PIIType


def _derive_key(secret: str) -> bytes:
    return hashlib.sha256(secret.encode("utf-8")).digest()


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hmac.new(
            key,
            nonce + counter.to_bytes(4, "big"),
            hashlib.sha256,
        ).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def encrypt_value(plaintext: str, secret: str) -> str:
    key = _derive_key(secret)
    nonce = os.urandom(16)
    data = plaintext.encode("utf-8")
    stream = _keystream(key, nonce, len(data))
    cipher = bytes(a ^ b for a, b in zip(data, stream))
    tag = hmac.new(key, nonce + cipher, hashlib.sha256).digest()[:16]
    return base64.urlsafe_b64encode(nonce + tag + cipher).decode("ascii")


def decrypt_value(token: str, secret: str) -> str:
    key = _derive_key(secret)
    raw = base64.urlsafe_b64decode(token.encode("ascii"))
    nonce, tag, cipher = raw[:16], raw[16:32], raw[32:]
    expected_tag = hmac.new(key, nonce + cipher, hashlib.sha256).digest()[:16]
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("Vault token integrity check failed")
    stream = _keystream(key, nonce, len(cipher))
    plain = bytes(a ^ b for a, b in zip(cipher, stream))
    return plain.decode("utf-8")


class DPDPDatabase:
    def __init__(self, db_path: str, vault_key: str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.vault_key = vault_key
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_logs (
                    request_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    detected_types TEXT NOT NULL,
                    entity_count INTEGER NOT NULL,
                    risk_score REAL NOT NULL,
                    latency_ms REAL NOT NULL,
                    upstream_provider TEXT NOT NULL,
                    injection_flagged INTEGER NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_logs(timestamp DESC)"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS token_vault (
                    request_id TEXT NOT NULL,
                    placeholder TEXT NOT NULL,
                    encrypted_value TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    PRIMARY KEY (request_id, placeholder)
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_vault_exp ON token_vault(expires_at)"
            )

    def save_audit(self, entry: AuditLogEntry) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO audit_logs (
                    request_id, timestamp, mode, detected_types, entity_count,
                    risk_score, latency_ms, upstream_provider, injection_flagged
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.request_id,
                    entry.timestamp.isoformat(),
                    entry.mode.value,
                    json.dumps([t.value for t in entry.detected_types]),
                    entry.entity_count,
                    entry.risk_score,
                    entry.latency_ms,
                    entry.upstream_provider,
                    int(entry.injection_flagged),
                ),
            )

    def save_tokens(
        self,
        request_id: str,
        token_map: dict[str, str],
        ttl_seconds: int = 900,
    ) -> None:
        if not token_map:
            return
        expires_at = (datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)).isoformat()
        rows = [
            (request_id, placeholder, encrypt_value(value, self.vault_key), expires_at)
            for placeholder, value in token_map.items()
        ]
        with self._connect() as conn:
            conn.executemany(
                """
                INSERT OR REPLACE INTO token_vault (
                    request_id, placeholder, encrypted_value, expires_at
                ) VALUES (?, ?, ?, ?)
                """,
                rows,
            )

    def load_tokens(self, request_id: str) -> dict[str, str]:
        now_iso = datetime.now(timezone.utc).isoformat()
        restored: dict[str, str] = {}
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT placeholder, encrypted_value
                FROM token_vault
                WHERE request_id = ? AND expires_at > ?
                """,
                (request_id, now_iso),
            ).fetchall()
        for row in rows:
            restored[row["placeholder"]] = decrypt_value(
                row["encrypted_value"], self.vault_key
            )
        return restored

    def purge_expired_tokens(self) -> int:
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM token_vault WHERE expires_at <= ?",
                (now_iso,),
            )
            return cur.rowcount

    def list_audits(self, limit: int = 50) -> list[AuditLogEntry]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM audit_logs
                ORDER BY timestamp DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [self._row_to_audit(r) for r in rows]

    def get_audit(self, request_id: str) -> AuditLogEntry | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM audit_logs WHERE request_id = ?",
                (request_id,),
            ).fetchone()
        return self._row_to_audit(row) if row else None

    @staticmethod
    def _row_to_audit(row: sqlite3.Row) -> AuditLogEntry:
        raw_types: list[str] = json.loads(row["detected_types"])
        return AuditLogEntry(
            request_id=row["request_id"],
            timestamp=datetime.fromisoformat(row["timestamp"]),
            mode=GuardMode(row["mode"]),
            detected_types=[PIIType(t) for t in raw_types],
            entity_count=row["entity_count"],
            risk_score=row["risk_score"],
            latency_ms=row["latency_ms"],
            upstream_provider=row["upstream_provider"],
            injection_flagged=bool(row["injection_flagged"]),
        )