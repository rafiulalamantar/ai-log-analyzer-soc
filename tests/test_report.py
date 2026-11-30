"""Incident report rendering. Driven by the real /analyze response shape (model
stubbed), so a field rename in the API breaks the report here first."""
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from app import llm
from app.main import app
from app.report import build_report

from .test_api import STUB

LOG = ("Oct  9 10:01:02 web01 sshd[811]: Failed password for invalid user admin "
       "from 102.54.12.21 port 51122 ssh2\n") * 6
WHEN = datetime(2026, 12, 1, 9, 30, tzinfo=timezone.utc)


@pytest.fixture
def result(monkeypatch):
    async def fake(log, source=None):
        return STUB.model_copy(deep=True), 1234

    monkeypatch.setattr(llm, "analyze", fake)
    r = TestClient(app).post("/analyze", json={"log": LOG, "source": "auth.log"})
    assert r.status_code == 200
    return r.json()


def test_report_has_every_section(result):
    md = build_report(result, LOG, "auth.log", generated=WHEN)
    for heading in ("# Incident Report", "## Assessment", "## Summary",
                    "## Indicators of compromise", "## Evidence", "## Rule layer",
                    "## Recommended actions", "## Appendix: analysed log"):
        assert heading in md
    assert "2026-12-01 09:30:00 UTC" in md
    assert "auth.log" in md
    assert "1.2 s" in md


def test_report_carries_the_assessment(result):
    md = build_report(result, LOG, generated=WHEN)
    assert "| malicious | high | 90% | SSH brute force |" in md
    assert "[T1110 Brute Force](https://attack.mitre.org/techniques/T1110/)" in md
    assert STUB.summary in md
    assert "| IP addresses | 102.54.12.21 |" in md
    assert "- [ ] Block 102.54.12.21 at the perimeter." in md
    assert "Failed password for invalid user admin" in md


def test_report_includes_fired_rules(result):
    assert not result["prefilter"]["clean"]
    md = build_report(result, LOG, generated=WHEN)
    for s in result["prefilter"]["signals"]:
        assert s["rule_id"] in md


def test_report_does_not_call_silent_rules_benign(result):
    result["prefilter"].update(clean=True, signals=[])
    md = build_report(result, LOG, generated=WHEN)
    assert "No rule fired" in md
    assert "not a benign verdict" in md


def test_backticks_in_the_log_cannot_break_the_appendix(result):
    log = "evil ``` line\nnext"
    md = build_report(result, log, generated=WHEN)
    assert "````log\nevil ``` line\nnext\n````" in md


def test_pipes_cannot_break_tables(result):
    result["analysis"]["attack_type"] = "a|b"
    md = build_report(result, LOG, generated=WHEN)
    assert "a\\|b" in md
