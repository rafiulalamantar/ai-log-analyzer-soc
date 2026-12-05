"""Request and response schemas.

The LLM is instructed to emit `Analysis` as JSON; validating it here is what
turns a prose answer into data the dashboard, n8n and the eval harness can all
consume.
"""
import json
from enum import Enum
from typing import Literal, Optional

from pydantic import BaseModel, Field, field_validator


def _as_lines(value):
    """Coerce list items back to strings.

    Asked to quote lines verbatim from a JSON log (CloudTrail, Zeek, any
    structured source), the model returns them as objects rather than strings.
    Rejecting that discards an otherwise correct assessment over formatting, so
    re-serialize instead.
    """
    if not isinstance(value, list):
        return value
    return [
        item if isinstance(item, str) else json.dumps(item, separators=(",", ":"))
        for item in value
    ]


class Severity(str, Enum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class Verdict(str, Enum):
    benign = "benign"
    suspicious = "suspicious"
    malicious = "malicious"


class Mitre(BaseModel):
    technique_id: Optional[str] = Field(None, description="e.g. T1110")
    technique_name: Optional[str] = None


class Indicators(BaseModel):
    ips: list[str] = []
    users: list[str] = []
    hosts: list[str] = []
    processes: list[str] = []
    files: list[str] = []

    _coerce = field_validator("ips", "users", "hosts", "processes", "files", mode="before")(
        _as_lines
    )


class Signal(BaseModel):
    """One deterministic rule hit. No model involved."""

    rule_id: str
    name: str
    severity: Severity
    technique_id: Optional[str] = None
    detail: str
    lines: list[str] = []


class PrefilterReport(BaseModel):
    """What the rule layer concluded before the model was consulted."""

    events_parsed: int
    signals: list[Signal] = []
    severity_floor: Severity = Severity.info
    clean: bool = True
    applied_floor: bool = Field(
        False, description="True if the rules raised the model's own assessment"
    )


class Analysis(BaseModel):
    """The structured verdict the model must return."""

    verdict: Verdict
    severity: Severity
    attack_type: str = Field(..., description="Short label, e.g. 'SSH brute force'")
    confidence: float = Field(..., ge=0.0, le=1.0)
    mitre: Mitre = Mitre()
    indicators: Indicators = Indicators()
    summary: str
    recommendations: list[str] = []
    supporting_lines: list[str] = Field(
        default=[], description="Verbatim log lines that justify the verdict"
    )

    _coerce_lines = field_validator("supporting_lines", mode="before")(_as_lines)


class AnalyzeRequest(BaseModel):
    log: str = Field(..., min_length=1, description="Raw log text, one or more lines")
    source: Optional[str] = Field(
        None, description="Optional hint, e.g. 'auth.log', 'cloudtrail'"
    )


# --- verification: evidence that this log reached the model, and that the
# answer is about this log. Built by app/verify.py, app/grounding.py, app/audit.py.

class InputFingerprint(BaseModel):
    """What was received, and how much of it the model was actually given."""

    log_sha256: str
    sent_sha256: str = Field(..., description="Hash of the text placed in the prompt")
    chars_total: int
    chars_sent: int
    lines_total: int
    lines_sent: int
    truncated: bool


class LLMReceipt(BaseModel):
    """Ollama's own account of the call, not our configuration."""

    model_requested: str
    model_reported: Optional[str] = Field(None, description="The model Ollama says answered")
    model_digest: Optional[str] = Field(None, description="Hash of the model weights")
    created_at: Optional[str] = None
    prompt_tokens: Optional[int] = Field(None, description="Tokens the model read")
    output_tokens: Optional[int] = None
    total_duration_ms: Optional[int] = None
    load_duration_ms: Optional[int] = None
    num_ctx: int
    temperature: float
    seed: int
    prompt_sha256: str
    output_sha256: str = Field(..., description="Hash of the model's raw reply")


class QuoteCheck(BaseModel):
    text: str
    status: Literal["exact", "partial", "not_found"]


class IndicatorCheck(BaseModel):
    type: str
    value: str
    found: bool


class Grounding(BaseModel):
    """Every quoted line and indicator, checked against the text the model saw."""

    status: Literal["grounded", "partial", "ungrounded", "no_evidence"]
    score: Optional[float] = Field(None, description="Share of items found; None if none given")
    quotes_found: int
    quotes_total: int
    indicators_found: int
    indicators_total: int
    quotes: list[QuoteCheck] = []
    indicators: list[IndicatorCheck] = []


class CrossCheck(BaseModel):
    """The model's own answer, before the rules touched it, against the rules."""

    model_verdict: Verdict
    model_severity: Severity
    model_technique: Optional[str] = None
    rule_techniques: list[str] = []
    technique_agreement: Literal["agree", "differ", "no_rule_technique", "model_named_none"]
    rules_raised: bool


class AuditRef(BaseModel):
    request_id: str
    seq: int
    hash: str


class Verification(BaseModel):
    status: Literal["verified", "check"] = Field(
        ..., description="'verified' only when no warning was raised")
    warnings: list[str] = []
    fingerprint: InputFingerprint
    receipt: LLMReceipt
    grounding: Grounding
    cross_check: CrossCheck
    audit: Optional[AuditRef] = None


class AnalyzeResponse(BaseModel):
    # Kept so the contract documented in the report (§4.1) still holds.
    response: str
    analysis: Analysis
    prefilter: PrefilterReport
    model: str
    prompt_version: str
    latency_ms: int
    request_id: Optional[str] = None
    verification: Optional[Verification] = None


class LogLookup(BaseModel):
    log: str = Field(..., min_length=1)


class ChainReport(BaseModel):
    records: int
    ok: bool
    first_broken_seq: Optional[int] = None
    reason: Optional[str] = None
