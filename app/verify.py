"""Verification: put the evidence for one /analyze result in one place.

Answers three questions an analyst or reviewer can ask of any result:

1. Did this exact log reach the model?  -> fingerprint (hash of what was
   received and of what was sent) and receipt (Ollama's own token counts,
   model name and weights digest).
2. Is the answer about this log?        -> grounding (app/grounding.py).
3. Do the two layers agree?             -> cross_check (model before the rule
   floor, against the rules).

Every problem found becomes a plain-language warning; the result is "verified"
only when there are none. Nothing here changes the verdict: it is evidence for
the analyst, not another opinion.
"""
from .llm import LLMCall, sha256, sent_text
from .models import (Analysis, CrossCheck, Grounding, InputFingerprint, LLMReceipt,
                     PrefilterReport, Verification)


def fingerprint(log: str) -> InputFingerprint:
    sent = sent_text(log)
    return InputFingerprint(
        log_sha256=sha256(log),
        sent_sha256=sha256(sent),
        chars_total=len(log),
        chars_sent=len(sent),
        lines_total=len(log.splitlines()),
        lines_sent=len(sent.splitlines()),
        truncated=len(sent) < len(log),
    )


def _parent(technique: str) -> str:
    return technique.split(".")[0]


def cross_check(model_answer: Analysis, report: PrefilterReport) -> CrossCheck:
    """`model_answer` must be the model's own answer, taken before apply_floor."""
    rule_techniques = sorted({s.technique_id for s in report.signals if s.technique_id})
    tid = model_answer.mitre.technique_id
    if not rule_techniques:
        agreement = "no_rule_technique"
    elif tid is None:
        agreement = "model_named_none"
    elif _parent(tid) in {_parent(t) for t in rule_techniques}:
        agreement = "agree"
    else:
        agreement = "differ"
    return CrossCheck(
        model_verdict=model_answer.verdict,
        model_severity=model_answer.severity,
        model_technique=tid,
        rule_techniques=rule_techniques,
        technique_agreement=agreement,
        rules_raised=report.applied_floor,
    )


def _same_model(requested: str, reported: str) -> bool:
    return reported == requested or (":" not in requested and reported == f"{requested}:latest")


def warnings_for(fp: InputFingerprint, receipt: LLMReceipt, grounding: Grounding,
                 cross: CrossCheck) -> list[str]:
    w = []
    if fp.truncated:
        w.append(f"Only the first {fp.chars_sent:,} of {fp.chars_total:,} characters "
                 f"({fp.lines_sent} of {fp.lines_total} lines) were sent to the model; "
                 "the rest was not analysed by it.")
    if receipt.model_reported is None:
        w.append("Ollama did not report which model answered.")
    elif not _same_model(receipt.model_requested, receipt.model_reported):
        w.append(f"Asked for {receipt.model_requested} but {receipt.model_reported} answered.")
    if not receipt.prompt_tokens:
        w.append("Ollama reported no prompt tokens read, so there is no evidence the "
                 "model read the log.")
    elif receipt.prompt_tokens >= receipt.num_ctx:
        w.append(f"The prompt filled the model's {receipt.num_ctx:,}-token context window; "
                 "Ollama may have cut part of it. Send a shorter log.")

    missing_q = grounding.quotes_total - grounding.quotes_found
    missing_i = grounding.indicators_total - grounding.indicators_found
    if missing_q:
        w.append(f"{missing_q} of {grounding.quotes_total} quoted evidence lines are not in "
                 "the log the model was given.")
    if missing_i:
        names = ", ".join(i.value for i in grounding.indicators if not i.found)
        w.append(f"{missing_i} of {grounding.indicators_total} indicators are not in the log: "
                 f"{names}.")
    if grounding.status == "no_evidence" and cross.model_verdict.value != "benign":
        w.append(f"The model called this {cross.model_verdict.value} but quoted no evidence.")

    if cross.technique_agreement == "differ":
        w.append(f"The model named {cross.model_technique}; the rules point to "
                 f"{', '.join(cross.rule_techniques)}.")
    return w


def build(log: str, call: LLMCall, grounding: Grounding, cross: CrossCheck) -> Verification:
    fp = fingerprint(log)
    w = warnings_for(fp, call.receipt, grounding, cross)
    return Verification(
        status="check" if w else "verified",
        warnings=w,
        fingerprint=fp,
        receipt=call.receipt,
        grounding=grounding,
        cross_check=cross,
    )
