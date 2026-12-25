"""OpenAI compatible chat client with an ordered provider chain.

Why a chain: the first provider is the local Qwen3 on the workstation. If it is off,
asleep or the RPC backend died, the next provider (a free hosted model, or none) takes
over. Whichever path ran is recorded, never hidden.

Stdlib only on purpose: one less dependency to install on a 1 GB free tier box.
"""

from __future__ import annotations

import contextlib
import json
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field

from .config import Provider

THINK_RE = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)
MAX_ERROR_BODY = 2048
MAX_DETAIL = 300
BEARER_RE = re.compile(r"Bearer\s+[^\s'\"\\]+")
# timeout_seconds limits one read. Hosted models send keep-alive blanks while they queue,
# so a reply also gets a limit as a whole (one took 295 s with a 45 s timeout).
TOTAL_TIMEOUT_FACTOR = 3


@dataclass(frozen=True)
class Attempt:
    """What one provider did. Outcomes: ok, http_error, unreachable, empty, rejected,
    unavailable (never called, its API key is missing)."""

    provider: str
    model: str
    outcome: str
    detail: str = ""

    def __str__(self) -> str:
        return f"{self.provider} ({self.model}) {self.outcome}: {self.detail}".rstrip(": ")


class LlmError(RuntimeError):
    def __init__(self, message: str, attempts: list[Attempt] | None = None) -> None:
        super().__init__(message)
        self.attempts = attempts or []


class EmptyReply(LlmError):
    """The server answered, but without any usable text."""

    def __init__(self, message: str, finish_reason: str | None = None) -> None:
        super().__init__(message)
        self.finish_reason = finish_reason


class ErrorReply(LlmError):
    """The server answered with an error object, sometimes inside an HTTP 200."""


@dataclass
class LlmResult:
    text: str
    provider: str
    model: str
    latency_ms: int
    attempts: list[Attempt] = field(default_factory=list)


def strip_thinking(text: str) -> str:
    """Qwen3 emits <think> blocks unless told not to. Never ship them to Telegram."""
    cleaned = THINK_RE.sub("", text or "")
    if "</think>" in cleaned:
        cleaned = cleaned.split("</think>", 1)[1]
    return cleaned.strip()


def default_transport(url: str, payload: dict, headers: dict, timeout: float) -> dict:
    body = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    deadline = time.monotonic() + timeout * TOTAL_TIMEOUT_FACTOR
    chunks = []
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
        while chunk := response.read1(65536):
            chunks.append(chunk)
            if time.monotonic() > deadline:
                raise TimeoutError(f"no complete reply within {timeout * TOTAL_TIMEOUT_FACTOR} s")
    return json.loads(b"".join(chunks).decode("utf-8", "replace"))


def fetch_openrouter_models(timeout: float = 20) -> list[dict]:
    """The public model list. Needs no key."""
    request = urllib.request.Request(
        "https://openrouter.ai/api/v1/models", headers={"User-Agent": "logkompass/0.1"}
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
        return json.loads(response.read().decode("utf-8", "replace"))["data"]


def missing_openrouter_models(providers: list[Provider], listing: list[dict]) -> list[str]:
    """Configured OpenRouter models that the public list does not know (any more)."""
    known = {entry["id"] for entry in listing}
    wanted = [p.model for p in providers if "openrouter.ai" in p.base_url]
    # ":free" is a model of its own, ":nitro" and friends are only routing hints.
    return [
        model
        for model in wanted
        if model not in known and (model.endswith(":free") or model.split(":")[0] not in known)
    ]


def _error_message(payload) -> str | None:
    error = payload.get("error") if isinstance(payload, dict) else None
    if isinstance(error, dict):
        parts = [error.get("code"), error.get("message")]
        # OpenRouter hides the upstream reason here behind "Provider returned error".
        if isinstance(error.get("metadata"), dict):
            parts.append(error["metadata"].get("raw"))
        return " ".join(str(part) for part in parts if part) or None
    return str(error) if error else None


def describe_http_error(error: urllib.error.HTTPError) -> str:
    """Status plus the provider's own explanation, which is what makes a 400 fixable."""
    try:
        body = error.read(MAX_ERROR_BODY).decode("utf-8", "replace")
    except Exception:  # noqa: BLE001 - the body is a bonus, the status is enough
        body = ""
    with contextlib.suppress(ValueError):
        body = _error_message(json.loads(body)) or body
    return f"HTTP {error.code} {error.reason}: {body}".rstrip(": ")


def classify(error: Exception) -> tuple[str, str]:
    """Map an exception from one provider call to (outcome, detail)."""
    if isinstance(error, urllib.error.HTTPError):
        return "http_error", describe_http_error(error)
    if isinstance(error, ErrorReply):
        return "http_error", str(error)
    if isinstance(error, EmptyReply):
        return "empty", str(error)
    if isinstance(error, json.JSONDecodeError):
        return "empty", "the reply was not JSON"
    return "unreachable", f"{type(error).__name__}: {error}"


def clean_detail(detail: str, secret: str | None) -> str:
    """One short line without the API key. Redact first: a cut could leave half a key."""
    if secret and secret.strip():
        detail = detail.replace(secret.strip(), "[redacted]")
    detail = BEARER_RE.sub("Bearer [redacted]", detail)
    return " ".join(detail.split())[:MAX_DETAIL]


def extract_text(response: dict) -> str:
    choices = response.get("choices") or []
    if not choices:
        message = _error_message(response)
        if message:
            raise ErrorReply(f"error in the reply: {message}")
        raise EmptyReply("response contained no choices")
    message = choices[0].get("message") or {}
    content = message.get("content")
    if isinstance(content, list):  # some servers return content parts
        content = "".join(part.get("text", "") for part in content if isinstance(part, dict))
    text = strip_thinking(content or "")
    if not text:
        # "length" here usually means a reasoning model spent max_tokens on thinking.
        reason = choices[0].get("finish_reason") or "unknown"
        raise EmptyReply(f"response contained no text, finish_reason {reason}", reason)
    return text


class LlmClient:
    def __init__(self, providers: list[Provider], transport=None, retries: int = 1) -> None:
        self.providers = [p for p in providers if p.available]
        self.unavailable = [p for p in providers if not p.available]
        self.transport = transport or default_transport
        self.retries = max(0, retries)
        self.attempts: list[Attempt] = []

    def _payload(self, provider: Provider, system: str, user: str) -> dict:
        payload = {
            "model": provider.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "temperature": provider.temperature,
            "max_tokens": provider.max_tokens,
            "stream": False,
        }
        payload.update(provider.extra_body or {})
        return payload

    def _ask(self, provider: Provider, system: str, user: str) -> tuple[dict, str]:
        """One reply and its text.

        Thinking counts against max_tokens. A model that spent them all on it returns
        nothing, so OpenRouter models get a second chance with thinking switched off.
        """
        url = provider.base_url.rstrip("/") + "/chat/completions"
        payload = self._payload(provider, system, user)
        headers = self._headers(provider)
        response = self.transport(url, payload, headers, provider.timeout_seconds)
        try:
            return response, extract_text(response)
        except EmptyReply as error:
            if (
                error.finish_reason != "length"
                or "reasoning" in payload
                or "openrouter.ai" not in provider.base_url
            ):
                raise
            self._note(provider, *classify(error))
        payload["reasoning"] = {"enabled": False}
        response = self.transport(url, payload, headers, provider.timeout_seconds)
        return response, extract_text(response)

    def _headers(self, provider: Provider) -> dict:
        headers = {"Content-Type": "application/json", "User-Agent": "logkompass/0.1"}
        if provider.api_key:
            headers["Authorization"] = f"Bearer {provider.api_key}"
        headers.update(provider.headers or {})
        return headers

    def _note(self, provider: Provider, outcome: str, detail: str = "") -> None:
        self.attempts.append(
            Attempt(provider.name, provider.model, outcome, clean_detail(detail, provider.api_key))
        )

    def complete(self, system: str, user: str, accept=None) -> LlmResult:
        """Return the first provider whose output is usable.

        ``accept`` is an optional ``str -> (ok, reason)`` guard. When given, a
        provider that answers but whose text fails the guard (e.g. a reasoning leak
        or an ungrounded briefing) is treated like a failure, so the chain moves on
        to the next model instead of returning garbage.
        """
        self.attempts = []
        for provider in self.providers:
            for _ in range(self.retries + 1):
                started = time.monotonic()
                try:
                    response, text = self._ask(provider, system, user)
                except Exception as error:  # noqa: BLE001 - any failure means: next provider
                    self._note(provider, *classify(error))
                    continue
                if accept is not None:
                    ok, reason = accept(text)
                    if not ok:
                        self._note(provider, "rejected", reason)
                        continue
                latency = int((time.monotonic() - started) * 1000)
                self._note(provider, "ok")
                return LlmResult(
                    text=text,
                    provider=provider.name,
                    model=response.get("model") or provider.model,
                    latency_ms=latency,
                    attempts=list(self.attempts),
                )
        for provider in self.unavailable:
            self._note(provider, "unavailable", provider.unavailable_reason or "")
        what = "all providers failed" if self.providers else "no usable LLM provider configured"
        details = " | ".join(str(attempt) for attempt in self.attempts)
        raise LlmError(f"{what}: {details}".rstrip(": "), list(self.attempts))
