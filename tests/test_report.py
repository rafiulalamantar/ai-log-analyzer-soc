"""Incident report. Driven by the real /analyze response shape (model stubbed),
so a field rename in the API breaks the report here first. Content is checked
on the blocks; the PDF is checked to render, including awkward input."""
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from app import llm
from app.main import app
from app.report import build_pdf, report_blocks

from .helpers import stub_generate
from .test_api import STUB

LOG = ("Oct  9 10:01:02 web01 sshd[811]: Failed password for invalid user admin "
       "from 102.54.12.21 port 51122 ssh2\n") * 6
WHEN = datetime(2026, 12, 1, 9, 30, tzinfo=timezone.utc)


@pytest.fixture
def result(monkeypatch):
    async def fake(log, source=None):
        return STUB.model_copy(deep=True), 1234

    stub_generate(monkeypatch, fake)
    r = TestClient(app).post("/analyze", json={"log": LOG, "source": "auth.log"})
    assert r.status_code == 200
    return r.json()


def by_kind(blocks, kind):
    return [b for b in blocks if b[0] == kind]


def test_report_has_every_section(result):
    blocks = report_blocks(result, LOG, "auth.log", generated=WHEN)
    assert [b[1] for b in by_kind(blocks, "h2")] == [
        "Assessment", "Summary", "Indicators of compromise", "Evidence",
        "Rule layer", "Recommended actions", "Verification", "Appendix: analysed log"]
    meta = dict(by_kind(blocks, "meta")[0][1])
    assert meta["Generated"] == "2026-12-01 09:30:00 UTC"
    assert meta["Log source"] == "auth.log"
    assert meta["Analysis time"] == "1.2 s"


def test_report_carries_the_assessment(result):
    blocks = report_blocks(result, LOG, generated=WHEN)
    tables = by_kind(blocks, "table")
    assert tables[0][2] == [["malicious", "high", "90%", "SSH brute force"]]
    assert ("link", "MITRE ATT&CK: T1110 Brute Force",
            "https://attack.mitre.org/techniques/T1110/") in blocks
    assert ("p", STUB.summary) in blocks
    assert ["IP addresses", "102.54.12.21"] in tables[1][2]
    assert ("checklist", ["Block 102.54.12.21 at the perimeter."]) in blocks
    assert ("code", LOG.rstrip()) in blocks


def test_report_includes_fired_rules(result):
    assert not result["prefilter"]["clean"]
    rules = next(t for t in by_kind(report_blocks(result, LOG, generated=WHEN), "table")
                 if t[1][0] == "Rule")[2]
    assert {r[0].split()[0] for r in rules} == {s["rule_id"] for s in result["prefilter"]["signals"]}


def test_report_does_not_call_silent_rules_benign(result):
    result["prefilter"].update(clean=True, signals=[])
    text = " ".join(b[1] for b in report_blocks(result, LOG, generated=WHEN) if b[0] == "p")
    assert "No rule fired" in text and "not a benign verdict" in text


def test_pdf_renders(result):
    pdf = build_pdf(result, LOG, "auth.log", generated=WHEN)
    assert pdf.startswith(b"%PDF-") and pdf.rstrip().endswith(b"%%EOF")


def test_pdf_survives_awkward_input(result):
    """Non-Latin text, a 2,000-character unbroken line and a long log must not
    crash the export: an analyst cannot download a report that throws."""
    result["analysis"]["summary"] = "Brute force — “admin” আক্রমণ \U0001f6a8"
    result["prefilter"]["applied_floor"] = True
    log = "x" * 2000 + "\n" + "| ` \t é\n" * 400
    pdf = build_pdf(result, log, generated=WHEN)
    assert pdf.startswith(b"%PDF-")


# --- verification section ----------------------------------------------------

def verification(result):
    blocks = report_blocks(result, LOG, generated=WHEN)
    start = blocks.index(("h2", "Verification"))
    return blocks[start:blocks.index(("h2", "Appendix: analysed log"))]


def test_report_shows_what_was_checked_against_the_log(result):
    section = verification(result)
    evidence = next(b for b in section if b[0] == "table" and b[1][0] == "Evidence item")[2]
    checks = dict(next(b for b in section if b[0] == "table" and b[1][0] == "Check")[2])

    assert ["Failed password for invalid user admin", "quoted line", "yes, part of a line"] in evidence
    assert ["102.54.12.21", "IP addresses", "yes"] in evidence
    # STUB names "root", which this log does not contain.
    assert ["root", "Users", "NOT FOUND"] in evidence
    assert checks["Request ID"] == result["request_id"]
    assert checks["Audit record"].startswith("#1, hash ")
    assert any(b[0] == "note" and "root" in b[1] for b in section)


def test_report_without_verification_still_renders(result):
    result.pop("verification")
    assert ("h2", "Verification") not in report_blocks(result, LOG, generated=WHEN)
    assert build_pdf(result, LOG).startswith(b"%PDF-")
