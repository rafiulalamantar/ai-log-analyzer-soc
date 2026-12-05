"""Ollama client: builds the prompt, calls the local model, validates the JSON."""
import hashlib
import json
import time
from dataclasses import dataclass

import httpx
from pydantic import ValidationError

from . import mitre
from .config import settings
from .models import Analysis, LLMReceipt


def _http_client(**kwargs) -> httpx.AsyncClient:
    """Build the HTTP client used for Ollama calls.

    Factored out as a seam: tests substitute an httpx.MockTransport here to
    drive the real parse/validate/normalize chain with recorded Ollama
    response bodies, with no server running.
    """
    return httpx.AsyncClient(**kwargs)


class LLMUnavailable(RuntimeError):
    """Ollama could not be reached or did not answer in time."""


class LLMBadOutput(RuntimeError):
    """Ollama answered, but not with the schema we asked for."""


@dataclass
class LLMCall:
    """One model call: the validated answer plus Ollama's receipt for it."""

    analysis: Analysis
    latency_ms: int
    receipt: LLMReceipt
    raw_output: str


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sent_text(log: str) -> str:
    """The part of the log that is placed in the prompt. The single definition,
    so the fingerprint and the grounding check see exactly what the model saw."""
    return log[: settings.max_log_chars]


def build_prompt(log: str, source: str | None) -> str:
    # str.replace, not str.format: the prompt contains literal JSON braces.
    template = settings.prompt_path.read_text(encoding="utf-8")
    return (
        template.replace("{log}", sent_text(log))
        .replace("{source}", source or "unspecified")
        .replace("{mitre_catalog}", mitre.catalog_for_prompt())
    )


# Model name -> weights digest, filled by ping() and on first use.
_digests: dict[str, str] = {}


def _remember_digests(models: list[dict]) -> None:
    for m in models:
        if m.get("name") and m.get("digest"):
            _digests[m["name"]] = m["digest"]


def _digest_for(model: str) -> str | None:
    return _digests.get(model) or _digests.get(f"{model}:latest")


async def _fetch_digest(client: httpx.AsyncClient, model: str) -> str | None:
    """Best effort: the receipt is still useful without the digest."""
    if _digest_for(model) is None:
        try:
            tags = await client.get(f"{settings.ollama_host}/api/tags")
            tags.raise_for_status()
            _remember_digests(tags.json().get("models", []))
        except (httpx.HTTPError, ValueError, AttributeError):
            return None
    return _digest_for(model)


def _ms(nanoseconds) -> int | None:
    return nanoseconds // 1_000_000 if isinstance(nanoseconds, int) else None


async def analyze(log: str, source: str | None = None) -> tuple[Analysis, int]:
    """Return the validated analysis and the round-trip latency in ms."""
    call = await generate(log, source)
    return call.analysis, call.latency_ms


async def generate(log: str, source: str | None = None) -> LLMCall:
    """Call the model and keep the evidence of the call alongside the answer."""
    prompt = build_prompt(log, source)
    options = {"temperature": 0.1, "seed": settings.llm_seed, "num_ctx": settings.llm_num_ctx}
    payload = {
        "model": settings.ollama_model,
        "prompt": prompt,
        "stream": False,
        # Ollama constrains decoding to valid JSON; it does not enforce our
        # schema, so we still validate below.
        "format": "json",
        "options": options,
    }

    try:
        async with _http_client(timeout=settings.llm_timeout_seconds) as client:
            digest = await _fetch_digest(client, settings.ollama_model)
            # Timed from here so the digest lookup is not counted as inference.
            started = time.perf_counter()
            reply = await client.post(
                f"{settings.ollama_host}/api/generate", json=payload
            )
            reply.raise_for_status()
    except httpx.TransportError as exc:
        # Refused, timed out, or dropped mid-generation (a runner killed while
        # the request was in flight): all mean the engine is unavailable.
        raise LLMUnavailable(str(exc)) from exc
    except httpx.HTTPStatusError as exc:
        raise LLMUnavailable(
            f"ollama returned {exc.response.status_code}: {exc.response.text[:200]}"
        ) from exc
    latency_ms = int((time.perf_counter() - started) * 1000)

    body = reply.json()
    raw = body.get("response", "")
    try:
        analysis = Analysis.model_validate(json.loads(raw))
    except (json.JSONDecodeError, ValidationError) as exc:
        raise LLMBadOutput(f"{exc}\n--- model said ---\n{raw[:500]}") from exc

    # The technique name comes from the catalogue, never from the model; an
    # ID outside the catalogue is dropped rather than shown to an analyst.
    tid, name = mitre.normalize(analysis.mitre.technique_id)
    analysis.mitre.technique_id = tid
    analysis.mitre.technique_name = name

    receipt = LLMReceipt(
        model_requested=settings.ollama_model,
        model_reported=body.get("model"),
        model_digest=digest,
        created_at=body.get("created_at"),
        prompt_tokens=body.get("prompt_eval_count"),
        output_tokens=body.get("eval_count"),
        total_duration_ms=_ms(body.get("total_duration")),
        load_duration_ms=_ms(body.get("load_duration")),
        num_ctx=options["num_ctx"],
        temperature=options["temperature"],
        seed=options["seed"],
        prompt_sha256=sha256(prompt),
        output_sha256=sha256(raw),
    )
    return LLMCall(analysis, latency_ms, receipt, raw)


async def ping() -> list[str]:
    """Names of the models Ollama currently has loaded. Raises if unreachable."""
    try:
        async with _http_client(timeout=5.0) as client:
            reply = await client.get(f"{settings.ollama_host}/api/tags")
            reply.raise_for_status()
    except (httpx.HTTPError, httpx.TimeoutException) as exc:
        raise LLMUnavailable(str(exc)) from exc
    models = reply.json().get("models", [])
    _remember_digests(models)
    return [m.get("name", "") for m in models]
