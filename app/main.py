"""FastAPI service for AI-powered security log analysis."""
import logging
import sqlite3
import uuid

from fastapi import FastAPI, HTTPException

from . import audit, grounding, llm, prefilter, verify
from .config import settings
from .models import (AnalyzeRequest, AnalyzeResponse, ChainReport, LogLookup,
                     PrefilterReport, Verification)

log = logging.getLogger("soc")

app = FastAPI(
    title="AI-Powered Incident Response and Security Log Analysis System",
    version="0.1.0",
)


@app.get("/")
async def root() -> dict:
    """Health check, as documented in the project report."""
    return {"status": "running"}


@app.get("/healthz")
async def healthz() -> dict:
    """Readiness: is Ollama up, and is the configured model actually pulled?"""
    try:
        available = await llm.ping()
    except llm.LLMUnavailable as exc:
        raise HTTPException(
            status_code=503, detail=f"ollama unreachable at {settings.ollama_host}: {exc}"
        ) from exc

    model_ready = any(m.startswith(settings.ollama_model.split(":")[0]) for m in available)
    return {
        "status": "ready" if model_ready else "model_missing",
        "configured_model": settings.ollama_model,
        "available_models": available,
        "prompt_version": settings.prompt_version,
        "model_digest": llm._digest_for(settings.ollama_model),
    }


@app.post("/prefilter", response_model=PrefilterReport)
async def prefilter_only(request: AnalyzeRequest) -> PrefilterReport:
    """Run the deterministic rules alone: no model, microseconds, no GPU.

    Useful for triaging volume before deciding what deserves an LLM call.
    """
    return prefilter.run(request.log)


@app.post("/analyze", response_model=AnalyzeResponse)
async def analyze(request: AnalyzeRequest) -> AnalyzeResponse:
    """Analyze raw log text: deterministic rules first, then the model, then
    the checks that tie the model's answer to this log (see app/verify.py)."""
    request_id = uuid.uuid4().hex
    report = prefilter.run(request.log)
    try:
        call = await llm.generate(request.log, request.source)
    except llm.LLMUnavailable as exc:
        raise HTTPException(status_code=503, detail=f"AI engine unavailable: {exc}") from exc
    except llm.LLMBadOutput as exc:
        log.warning("schema violation from model: %s", exc)
        raise HTTPException(
            status_code=502, detail="AI engine returned malformed analysis"
        ) from exc

    analysis = call.analysis
    # Judge the model's own answer, before the rules adjust it.
    model_answer = analysis.model_copy(deep=True)
    grounded = grounding.check(model_answer, llm.sent_text(request.log))

    # Rules override the model upward, never downward.
    report.applied_floor = prefilter.apply_floor(analysis, report)

    verification = verify.build(request.log, call, grounded,
                                verify.cross_check(model_answer, report))
    verification.audit = _audit(request_id, request.source, call, analysis, report,
                                verification)

    return AnalyzeResponse(
        response=analysis.summary,
        analysis=analysis,
        prefilter=report,
        model=settings.ollama_model,
        prompt_version=settings.prompt_version,
        latency_ms=call.latency_ms,
        request_id=request_id,
        verification=verification,
    )


def _audit(request_id, source, call, analysis, report, v: Verification):
    """Write the audit record. A failed write is reported, not hidden, but it
    does not withhold an analysis the analyst may need now."""
    record = {
        "request_id": request_id,
        "log_sha256": v.fingerprint.log_sha256,
        "source": source,
        "fingerprint": v.fingerprint.model_dump(),
        "prompt_version": settings.prompt_version,
        "receipt": v.receipt.model_dump(),
        "raw_output": call.raw_output,
        "rules": {"floor": report.severity_floor.value,
                  "signals": [s.rule_id for s in report.signals],
                  "raised_model": report.applied_floor},
        "final": {"verdict": analysis.verdict.value, "severity": analysis.severity.value,
                  "technique_id": analysis.mitre.technique_id},
        "grounding": {"status": v.grounding.status, "score": v.grounding.score},
        "verification_status": v.status,
        "warnings": v.warnings,
    }
    try:
        return audit.append(record)
    except (sqlite3.Error, OSError) as exc:
        log.error("audit write failed for %s: %s", request_id, exc)
        v.warnings.append(f"The audit record could not be written ({exc}).")
        v.status = "check"
        return None


# --- audit trail -------------------------------------------------------------

@app.get("/audit/chain", response_model=ChainReport)
async def audit_chain() -> ChainReport:
    """Recompute the hash chain: has any stored record been altered?"""
    return audit.verify_chain()


@app.post("/audit/lookup")
async def audit_lookup(request: LogLookup) -> dict:
    """Which stored analyses were run on exactly this log? Hashes it and looks
    the hash up; the log itself is never stored."""
    digest = llm.sha256(request.log)
    return {"log_sha256": digest, "records": audit.find_by_log(digest)}


@app.get("/audit/{request_id}")
async def audit_record(request_id: str) -> dict:
    found = audit.get(request_id)
    if found is None:
        raise HTTPException(status_code=404, detail="no audit record with that request_id")
    return found
