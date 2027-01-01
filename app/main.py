from __future__ import annotations

import os
import time
import uuid
from contextlib import asynccontextmanager
from typing import AsyncIterator

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query

from app.db import DPDPDatabase
from app.llm_client import GuardLLMClient, LLMConfig
from app.pii_guard import PIIGuard
from app.schemas import AuditLogEntry, GuardMode, GuardProxyRequest, GuardProxyResponse

load_dotenv()


def _build_services() -> tuple[PIIGuard, DPDPDatabase, GuardLLMClient]:
    vault_key = os.getenv("DPDP_VAULT_KEY", "change-this-dev-secret")
    db_path = os.getenv("DPDP_DB_PATH", "data/dpdp_shield.db")

    guard = PIIGuard(vault_key=vault_key)
    db = DPDPDatabase(db_path=db_path, vault_key=vault_key)
    llm = GuardLLMClient(
        LLMConfig(
            groq_api_key=os.getenv("GROQ_API_KEY", ""),
            groq_model=os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile"),
            ollama_base_url=os.getenv("OLLAMA_BASE_URL", "http://localhost:11434"),
            ollama_model=os.getenv("OLLAMA_MODEL", "llama3.2:3b"),
        )
    )
    return guard, db, llm


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    guard, db, llm = _build_services()
    app.state.guard = guard
    app.state.db = db
    app.state.llm = llm
    db.purge_expired_tokens()
    yield


app = FastAPI(
    title="DPDP Shield",
    version="0.1.0",
    description="Privacy guardrail proxy for DPDP-compliant PII redaction, vaulting, and audit logging.",
    lifespan=lifespan,
)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/v1/guard/chat", response_model=GuardProxyResponse)
async def guard_chat(payload: GuardProxyRequest) -> GuardProxyResponse:
    started = time.perf_counter()
    request_id = str(uuid.uuid4())

    guard: PIIGuard = app.state.guard
    db: DPDPDatabase = app.state.db
    llm: GuardLLMClient = app.state.llm

    injection_flagged = guard.detect_injection(payload.prompt)
    redacted_prompt, entities, risk_score = guard.redact(payload.prompt, mode=payload.mode)

    # Pull tokens created in this turn and persist encrypted in SQLite for reversible mode
    token_map: dict[str, str] = {}
    if payload.mode == GuardMode.REVERSIBLE and entities:
        placeholders = {e.placeholder for e in entities if e.placeholder}
        token_map = {
            k: v for k, v in guard._token_map.items() if k in placeholders
        }
        db.save_tokens(request_id=request_id, token_map=token_map, ttl_seconds=900)

    llm_result = await llm.generate(
        redacted_prompt=redacted_prompt,
        upstream_url=payload.upstream_url,
        session_id=payload.session_id,
    )

    restored_reply: str | None = None
    if payload.mode == GuardMode.REVERSIBLE and payload.restore_in_response:
        stored_map = db.load_tokens(request_id)
        restored_reply = guard.restore(llm_result.reply, extra_map=stored_map)

    latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
    detected_types = list(dict.fromkeys(e.entity_type for e in entities))

    audit = AuditLogEntry(
        request_id=request_id,
        mode=payload.mode,
        detected_types=detected_types,
        entity_count=len(entities),
        risk_score=risk_score,
        latency_ms=latency_ms,
        upstream_provider=llm_result.provider,
        injection_flagged=injection_flagged,
    )
    db.save_audit(audit)

    return GuardProxyResponse(
        request_id=request_id,
        redacted_prompt=redacted_prompt,
        assistant_reply=llm_result.reply,
        restored_reply=restored_reply,
        entities=entities,
        audit=audit,
    )


@app.get("/v1/audit", response_model=list[AuditLogEntry])
async def list_audits(limit: int = Query(default=50, ge=1, le=500)) -> list[AuditLogEntry]:
    db: DPDPDatabase = app.state.db
    return db.list_audits(limit=limit)


@app.get("/v1/audit/{request_id}", response_model=AuditLogEntry)
async def get_audit(request_id: str) -> AuditLogEntry:
    db: DPDPDatabase = app.state.db
    entry = db.get_audit(request_id)
    if entry is None:
        raise HTTPException(status_code=404, detail="Audit record not found")
    return entry