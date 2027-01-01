from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

import httpx


@dataclass
class LLMConfig:
    groq_api_key: str = ""
    groq_model: str = "llama-3.3-70b-versatile"
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.2:3b"
    timeout_s: float = 15.0
    upstream_timeout_s: float = 30.0


@dataclass
class LLMResult:
    reply: str
    provider: Literal["none", "groq", "ollama", "upstream"]


class GuardLLMClient:
    def __init__(self, config: LLMConfig) -> None:
        self.config = config

    async def generate(
        self,
        redacted_prompt: str,
        upstream_url: str | None = None,
        session_id: str | None = None,
    ) -> LLMResult:
        if upstream_url:
            try:
                async with httpx.AsyncClient(timeout=self.config.upstream_timeout_s) as client:
                    resp = await client.post(
                        upstream_url,
                        json={"message": redacted_prompt, "session_id": session_id},
                    )
                    resp.raise_for_status()
                    data = resp.json()
                    reply = (
                        data.get("reply")
                        or data.get("response")
                        or data.get("message")
                        or str(data)
                    )
                    return LLMResult(reply=reply, provider="upstream")
            except httpx.HTTPError:
                pass

        if self.config.groq_api_key:
            try:
                async with httpx.AsyncClient(timeout=self.config.timeout_s) as client:
                    resp = await client.post(
                        "https://api.groq.com/openai/v1/chat/completions",
                        headers={
                            "Authorization": f"Bearer {self.config.groq_api_key}",
                            "Content-Type": "application/json",
                        },
                        json={
                            "model": self.config.groq_model,
                            "messages": [
                                {
                                    "role": "system",
                                    "content": (
                                        "You are a helpful assistant. Preserve any <<TOKEN>> "
                                        "placeholders verbatim when referencing masked entities."
                                    ),
                                },
                                {"role": "user", "content": redacted_prompt},
                            ],
                            "temperature": 0.2,
                        },
                    )
                    resp.raise_for_status()
                    data = resp.json()
                    reply = data["choices"][0]["message"]["content"]
                    return LLMResult(reply=reply, provider="groq")
            except (httpx.HTTPError, KeyError, IndexError):
                pass

        try:
            async with httpx.AsyncClient(timeout=self.config.timeout_s) as client:
                resp = await client.post(
                    f"{self.config.ollama_base_url.rstrip('/')}/api/chat",
                    json={
                        "model": self.config.ollama_model,
                        "messages": [{"role": "user", "content": redacted_prompt}],
                        "stream": False,
                    },
                )
                resp.raise_for_status()
                data = resp.json()
                reply = data.get("message", {}).get("content", "")
                if reply:
                    return LLMResult(reply=reply, provider="ollama")
        except httpx.HTTPError:
            pass

        return LLMResult(
            reply="[Redaction completed; no upstream LLM reachable]",
            provider="none",
        )