# DPDP Shield

![CI](https://github.com/Abin-eng/dpdp-shield/actions/workflows/ci.yml/badge.svg)

A privacy-compliant LLM middleware proxy built with **FastAPI**, **SQLite**, and **`httpx`** that intercepts, redacts, and audit-logs Indian Personally Identifiable Information (PII) in alignment with India's Digital Personal Data Protection (DPDP) principles.

## Architecture Flow

```text
Client / App
  │
  ▼
POST /v1/guard/chat
  │
  ├──► app/pii_guard.py   (Verhoeff-gated Aadhaar, PAN, UPI, Indian phone/email, injection heuristics)
  ├──► app/db.py          (HMAC-keyed SQLite token vault + audit log)
  ├──► app/llm_client.py  (Upstream URL -> Groq -> Ollama fallback via httpx)
  └──► Restores <<TOKEN>> placeholders in reversible mode
```

## Key Features

- **Indian PII Detection & Disambiguation**: Deterministic regex patterns with Verhoeff checksum gating for Aadhaar candidates, PAN formatting, UPI handles, email vs. UPI disambiguation, and `+91` / `0`-prefixed Indian mobile numbers (supporting both `5+5` and `3+3+4` groupings).
- **Multilingual Prompt Readiness**: Tested against Malayalam/transliterated and Hinglish prompts alongside English.
- **Reversible Vault & Redaction Modes**: Supports `reversible` token restoration (`<<TYPE_HASH>>`) and irreversible redaction modes.
- **Audit Logging & Risk Scoring**: Persists request metadata, detected entity types, risk scores, injection flags, and latency in SQLite (`GET /v1/audit`).