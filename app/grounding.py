"""Grounding: is the model's evidence actually in the log it was given?

The prompt tells the model to copy `supporting_lines` verbatim and to list only
indicators that appear in the input. Nothing enforced that. This module checks
every quoted line and every indicator against the text the model saw (after
truncation), so an invented line or IP is flagged instead of being shown to an
analyst as evidence.

It is deterministic string matching, no model involved, so the check itself
cannot hallucinate.
"""
import re

from .models import Analysis, Grounding, IndicatorCheck, QuoteCheck

_WS = re.compile(r"\s+")
_ELLIPSIS = re.compile(r"\s*(?:\.\.\.|…)\s*")
_IPV4 = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

# A shorter "quote" would match almost any log and prove nothing.
MIN_FRAGMENT = 8


def _norm(text: str) -> str:
    return _WS.sub(" ", text).strip()


def _squash(text: str) -> str:
    """Whitespace removed: tolerates re-spaced JSON and lines quoted across a wrap."""
    return _WS.sub("", text)


class _Log:
    def __init__(self, text: str):
        self.lines = {_norm(line) for line in text.splitlines() if line.strip()}
        self.joined = "\n".join(_norm(line) for line in text.splitlines())
        self.squashed = _squash(text)
        self.lower = text.lower()
        self.text = text

    def contains(self, fragment: str) -> bool:
        return len(fragment) >= MIN_FRAGMENT and (
            fragment in self.joined or _squash(fragment) in self.squashed)


def check_quote(quote: str, log: _Log) -> str:
    q = _norm(quote)
    if q in log.lines:
        return "exact"
    if log.contains(q):
        return "partial"
    # "Failed password ... from 1.2.3.4": every elided piece must be present.
    pieces = [p for p in _ELLIPSIS.split(q) if p]
    if len(pieces) > 1 and all(log.contains(p) for p in pieces):
        return "partial"
    return "not_found"


def check_indicator(kind: str, value: str, log: _Log) -> bool:
    v = value.strip()
    if not v:
        return False
    if kind == "ips" and _IPV4.match(v):
        # 10.0.0.1 must not be "found" inside 10.0.0.15.
        return re.search(rf"(?<![\d.]){re.escape(v)}(?!\d|\.\d)", log.text) is not None
    return v.lower() in log.lower


def check(analysis: Analysis, text: str) -> Grounding:
    """Check the model's quoted lines and indicators against `text`, the part
    of the log that was placed in the prompt."""
    log = _Log(text)
    quotes = [QuoteCheck(text=q, status=check_quote(q, log))
              for q in analysis.supporting_lines if q.strip()]
    indicators = [
        IndicatorCheck(type=kind, value=v, found=check_indicator(kind, v, log))
        for kind, values in analysis.indicators.model_dump().items()
        for v in values if v.strip()
    ]

    q_found = sum(q.status != "not_found" for q in quotes)
    i_found = sum(i.found for i in indicators)
    total = len(quotes) + len(indicators)

    if total == 0:
        status = "no_evidence"
    elif q_found + i_found == total:
        status = "grounded"
    elif (quotes and q_found == 0) or (not quotes and i_found == 0):
        # Evidence was offered and none of the quoted lines are in the log.
        status = "ungrounded"
    else:
        status = "partial"

    return Grounding(
        status=status,
        score=round((q_found + i_found) / total, 2) if total else None,
        quotes_found=q_found, quotes_total=len(quotes),
        indicators_found=i_found, indicators_total=len(indicators),
        quotes=quotes, indicators=indicators,
    )
