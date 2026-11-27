"""OpenAI-compatible LLM client (OpenAI, OpenRouter, local Ollama, vLLM, LM Studio).

Design rules:
* Nothing here is ever called when ``offline_mode`` is on, or when no API key/base URL is set.
* Every failure raises ``LLMUnavailable`` so the synthesizer can fall back deterministically.
* Responses are parsed as JSON only; no tool output is ever invented.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

import httpx

from ..config import Settings


class LLMUnavailable(RuntimeError):
    """Raised when the provider is not configured, unreachable, or returned junk."""


@dataclass
class LLMResponse:
    text: str
    model: str
    prompt_tokens: int | None = None
    completion_tokens: int | None = None


class LLMProvider:
    """Minimal async chat-completions client with strict JSON extraction."""

    def __init__(self, settings: Settings, client: httpx.AsyncClient | None = None) -> None:
        self.settings = settings
        self._client = client

    # ------------------------------------------------------------------ config
    @property
    def enabled(self) -> bool:
        return self.settings.llm_enabled

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.settings.llm_api_key:
            headers["Authorization"] = f"Bearer {self.settings.llm_api_key}"
            # OpenRouter attribution headers are harmless elsewhere.
            headers.setdefault("HTTP-Referer", "https://github.com/reposcore")
            headers.setdefault("X-Title", "RepoScore")
        return headers

    def _endpoint(self) -> str:
        base = self.settings.llm_base_url.rstrip("/")
        if base.endswith("/chat/completions"):
            return base
        return f"{base}/chat/completions"

    # -------------------------------------------------------------------- call
    async def complete(
        self,
        system: str,
        user: str,
        *,
        temperature: float = 0.1,
        max_tokens: int = 1400,
    ) -> LLMResponse:
        if self.settings.offline:
            raise LLMUnavailable("offline mode: LLM synthesis disabled")
        if not self.settings.llm_api_key:
            raise LLMUnavailable("no LLM API key configured")

        payload: dict[str, Any] = {
            "model": self.settings.llm_model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "temperature": temperature,
            "max_tokens": max_tokens,
            "stream": False,
        }

        timeout = httpx.Timeout(self.settings.llm_timeout)
        try:
            if self._client is not None:
                response = await self._client.post(
                    self._endpoint(), headers=self._headers(), json=payload, timeout=timeout
                )
            else:
                async with httpx.AsyncClient(timeout=timeout) as client:
                    response = await client.post(
                        self._endpoint(), headers=self._headers(), json=payload
                    )
        except httpx.HTTPError as exc:
            raise LLMUnavailable(f"provider request failed: {type(exc).__name__}") from exc

        if response.status_code >= 400:
            raise LLMUnavailable(f"provider returned HTTP {response.status_code}")

        try:
            data = response.json()
            choice = data["choices"][0]
            text = choice.get("message", {}).get("content") or ""
        except (KeyError, IndexError, TypeError, json.JSONDecodeError) as exc:
            raise LLMUnavailable("malformed provider response") from exc

        if not text.strip():
            raise LLMUnavailable("empty completion")

        usage = data.get("usage") or {}
        return LLMResponse(
            text=text,
            model=str(data.get("model") or self.settings.llm_model),
            prompt_tokens=usage.get("prompt_tokens"),
            completion_tokens=usage.get("completion_tokens"),
        )

    async def complete_json(self, system: str, user: str, **kwargs) -> dict:
        """Call the model and return a parsed JSON object (tolerating fenced code blocks)."""
        response = await self.complete(system, user, **kwargs)
        return extract_json(response.text)


def extract_json(text: str) -> dict:
    """Pull the first JSON object out of a completion, tolerating ``` fences."""
    cleaned = text.strip()
    fenced = re.search(r"```(?:json)?\s*([\s\S]*?)```", cleaned)
    if fenced:
        cleaned = fenced.group(1).strip()
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start >= 0 and end > start:
        try:
            parsed = json.loads(cleaned[start : end + 1])
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass
    raise LLMUnavailable("completion did not contain a JSON object")
