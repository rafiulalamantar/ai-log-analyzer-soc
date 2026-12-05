"""Shared test plumbing: drive app.llm's HTTP calls without a server."""
import asyncio
import json
from pathlib import Path

import httpx

from app import llm

FIXTURES = Path(__file__).parent / "fixtures"


def load(name: str) -> dict:
    """A recorded Ollama /api/generate response body."""
    return json.loads((FIXTURES / name).read_text())


def transport_for(monkeypatch, handler) -> None:
    """Route llm's HTTP calls through a MockTransport running `handler`."""
    def factory(**kwargs):
        kwargs.pop("timeout", None)
        return httpx.AsyncClient(transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr(llm, "_http_client", factory)


def respond(payload: dict, status: int = 200):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, json=payload)

    return handler


def fails_with(exc_type, message: str = "boom"):
    def handler(request: httpx.Request) -> httpx.Response:
        raise exc_type(message, request=request)

    return handler


def run(coro):
    return asyncio.run(coro)


def fake_call(analysis, latency_ms: int = 100, raw: str | None = None) -> "llm.LLMCall":
    """An LLMCall as llm.generate would build it from a clean Ollama reply."""
    from app.config import settings
    from app.models import LLMReceipt

    raw = raw if raw is not None else analysis.model_dump_json()
    receipt = LLMReceipt(
        model_requested=settings.ollama_model, model_reported=settings.ollama_model,
        model_digest="sha256:" + "ab" * 32, created_at="2026-12-05T10:00:00Z",
        prompt_tokens=1500, output_tokens=200, total_duration_ms=latency_ms,
        load_duration_ms=0, num_ctx=settings.llm_num_ctx, temperature=0.1,
        seed=settings.llm_seed, prompt_sha256="0" * 64, output_sha256=llm.sha256(raw))
    return llm.LLMCall(analysis, latency_ms, receipt, raw)


def stub_generate(monkeypatch, fake) -> None:
    """Replace the model call. `fake(log, source)` returns (Analysis, latency_ms)
    or raises, as the route tests have always written it."""
    async def generate(log, source=None):
        analysis, latency_ms = await fake(log, source)
        return fake_call(analysis, latency_ms)

    monkeypatch.setattr(llm, "generate", generate)
