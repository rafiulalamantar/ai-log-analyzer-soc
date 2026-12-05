"""Verification layer: does the result prove this log reached the model, and
is the model's evidence really in this log?

Grounding and cross-check are tested directly; the receipt through the real
llm.generate path with recorded Ollama replies; the audit trail through the
API, including tampering with the stored records.
"""
import dataclasses
import hashlib
import json
import sqlite3

import httpx
import pytest
from fastapi.testclient import TestClient

from app import audit, grounding, llm, verify
from app.config import settings as base_settings
from app.main import app
from app.models import Analysis, PrefilterReport, Severity, Signal

from .helpers import fake_call, load, run, stub_generate, transport_for

client = TestClient(app)

LOG = (
    "Oct  9 10:01:02 web01 sshd[811]: Failed password for invalid user admin from 102.54.12.21 port 51122 ssh2\n"
    "Oct  9 10:01:04 web01 sshd[811]: Failed password for invalid user admin from 102.54.12.21 port 51130 ssh2\n"
    "Oct  9 10:01:09 web01 sshd[811]: Accepted password for root from 102.54.12.21 port 51144 ssh2\n"
)


def answer(**overrides) -> Analysis:
    base = {
        "verdict": "malicious", "severity": "critical", "attack_type": "SSH brute force",
        "confidence": 0.9, "mitre": {"technique_id": "T1110", "technique_name": "Brute Force"},
        "indicators": {"ips": ["102.54.12.21"], "users": ["admin", "root"]},
        "summary": "s", "recommendations": ["r"],
        "supporting_lines": [LOG.splitlines()[2]],
    }
    base.update(overrides)
    return Analysis.model_validate(base)


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


# --- grounding: every quote and indicator checked against the log -----------

def test_verbatim_evidence_is_grounded():
    g = grounding.check(answer(), LOG)
    assert g.status == "grounded"
    assert g.score == 1.0
    assert [q.status for q in g.quotes] == ["exact"]
    assert g.indicators_found == g.indicators_total == 3


def test_invented_line_is_caught():
    g = grounding.check(answer(supporting_lines=[
        "Oct  9 10:02:00 web01 sshd[811]: Accepted password for backup from 102.54.12.21 port 51200 ssh2"]), LOG)
    assert g.quotes[0].status == "not_found"
    assert g.status == "ungrounded"


def test_invented_indicator_is_caught():
    # 203.0.113.9 is the IP in the prompt's own example, a realistic thing to copy.
    g = grounding.check(answer(indicators={"ips": ["102.54.12.21", "203.0.113.9"]}), LOG)
    assert [i.found for i in g.indicators] == [True, False]
    assert g.status == "partial"


def test_part_of_a_line_counts_as_partial():
    g = grounding.check(answer(supporting_lines=["Accepted password for root from 102.54.12.21"]), LOG)
    assert g.quotes[0].status == "partial"


def test_quote_with_ellipsis_needs_every_piece():
    ok = grounding.check(answer(supporting_lines=["Accepted password for root ... port 51144 ssh2"]), LOG)
    bad = grounding.check(answer(supporting_lines=["Accepted password for root ... port 99999 ssh2"]), LOG)
    assert ok.quotes[0].status == "partial"
    assert bad.quotes[0].status == "not_found"


def test_respaced_json_quote_is_found():
    log = '{"eventName": "StopLogging", "sourceIPAddress": "91.219.236.18"}\n'
    g = grounding.check(answer(supporting_lines=['{"eventName":"StopLogging","sourceIPAddress":"91.219.236.18"}'],
                               indicators={}), log)
    assert g.quotes[0].status == "partial"


def test_a_tiny_quote_proves_nothing():
    g = grounding.check(answer(supporting_lines=["root"], indicators={}), LOG)
    assert g.quotes[0].status == "not_found"


def test_ip_must_match_whole_address():
    log = "Accepted password for root from 10.0.0.15 port 22\n"
    g = grounding.check(answer(indicators={"ips": ["10.0.0.1", "10.0.0.15"]}, supporting_lines=[]), log)
    assert [i.found for i in g.indicators] == [False, True]


def test_ip_followed_by_port_or_full_stop_is_found():
    log = "connect from 10.0.0.1:22 and later 10.0.0.2.\n"
    g = grounding.check(answer(indicators={"ips": ["10.0.0.1", "10.0.0.2"]}, supporting_lines=[]), log)
    assert all(i.found for i in g.indicators)


def test_usernames_match_case_insensitively():
    g = grounding.check(answer(indicators={"users": ["ROOT"]}, supporting_lines=[]), LOG)
    assert g.indicators[0].found


def test_no_evidence_at_all():
    g = grounding.check(answer(indicators={}, supporting_lines=[]), LOG)
    assert g.status == "no_evidence"
    assert g.score is None


# --- fingerprint: what was received vs what was sent -------------------------

def test_fingerprint_hashes_the_exact_input():
    fp = verify.fingerprint(LOG)
    assert fp.log_sha256 == fp.sent_sha256 == sha(LOG)
    assert (fp.chars_total, fp.lines_total, fp.truncated) == (len(LOG), 3, False)


def test_truncation_is_measured(monkeypatch):
    monkeypatch.setattr(llm, "settings", dataclasses.replace(base_settings, max_log_chars=120))
    fp = verify.fingerprint(LOG)
    assert fp.truncated
    assert fp.chars_sent == 120
    assert fp.sent_sha256 == sha(LOG[:120])
    assert fp.log_sha256 == sha(LOG)


# --- receipt: Ollama's own account, through the real llm.generate ------------

def router(tags: dict | None = None, generate: dict | None = None, seen: dict | None = None):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            if tags is None:
                raise httpx.ConnectError("tags unavailable", request=request)
            return httpx.Response(200, json=tags)
        if seen is not None:
            seen["body"] = json.loads(request.content)
        return httpx.Response(200, json=generate or load("ollama_brute_force.json"))
    return handler


def test_receipt_comes_from_ollamas_reply(monkeypatch):
    seen = {}
    digest = "sha256:" + "cd" * 32
    transport_for(monkeypatch, router(tags={"models": [{"name": "llama3.1:8b", "digest": digest}]},
                                      seen=seen))
    call = run(llm.generate(LOG, "auth.log"))
    recorded = load("ollama_brute_force.json")
    r = call.receipt

    assert r.model_reported == recorded["model"]
    assert r.model_digest == digest
    assert r.prompt_tokens == recorded["prompt_eval_count"]
    assert r.output_tokens == recorded["eval_count"]
    assert r.total_duration_ms == recorded["total_duration"] // 1_000_000
    assert r.created_at == recorded["created_at"]
    # The hashes are of what actually crossed the wire.
    assert r.prompt_sha256 == sha(seen["body"]["prompt"])
    assert r.output_sha256 == sha(recorded["response"])
    assert call.raw_output == recorded["response"]


def test_seed_and_context_window_are_sent(monkeypatch):
    seen = {}
    transport_for(monkeypatch, router(tags={"models": []}, seen=seen))
    call = run(llm.generate(LOG, None))
    options = seen["body"]["options"]
    assert options["seed"] == base_settings.llm_seed == call.receipt.seed
    assert options["num_ctx"] == base_settings.llm_num_ctx == call.receipt.num_ctx


def test_missing_digest_does_not_block_analysis(monkeypatch):
    transport_for(monkeypatch, router(tags=None))
    call = run(llm.generate(LOG, None))
    assert call.receipt.model_digest is None
    assert call.analysis.verdict.value == "malicious"


def test_ping_fills_the_digest_cache(monkeypatch):
    transport_for(monkeypatch, router(tags={"models": [{"name": "llama3.1:8b", "digest": "sha256:ee"}]}))
    run(llm.ping())
    assert llm._digest_for("llama3.1:8b") == "sha256:ee"
    assert llm._digest_for("llama3.1") is None


# --- warnings ----------------------------------------------------------------

def warnings(call, log=LOG, report=None):
    report = report or PrefilterReport(events_parsed=3)
    g = grounding.check(call.analysis, llm.sent_text(log))
    return verify.build(log, call, g, verify.cross_check(call.analysis, report))


def test_clean_result_is_verified():
    v = warnings(fake_call(answer()))
    assert v.status == "verified"
    assert v.warnings == []


def test_wrong_model_is_flagged():
    call = fake_call(answer())
    call.receipt.model_reported = "phi3:mini"
    assert any("phi3:mini answered" in w for w in warnings(call).warnings)


def test_untagged_model_name_matches_latest():
    assert verify._same_model("llama3.1", "llama3.1:latest")
    assert not verify._same_model("llama3.1:8b", "llama3.1:70b")


def test_no_prompt_tokens_is_flagged():
    call = fake_call(answer())
    call.receipt.prompt_tokens = 0
    assert any("no evidence the model read the log" in w for w in warnings(call).warnings)


def test_full_context_window_is_flagged():
    call = fake_call(answer())
    call.receipt.prompt_tokens = call.receipt.num_ctx
    assert any("context window" in w for w in warnings(call).warnings)


def test_truncation_is_a_warning(monkeypatch):
    monkeypatch.setattr(llm, "settings", dataclasses.replace(base_settings, max_log_chars=120))
    v = warnings(fake_call(answer(supporting_lines=[LOG.splitlines()[0]],
                                  indicators={"ips": ["102.54.12.21"]})))
    assert v.status == "check"
    assert any("Only the first 120" in w for w in v.warnings)


def test_quote_from_the_cut_off_part_is_not_found(monkeypatch):
    # The model never saw line 3, so it cannot have read it there.
    monkeypatch.setattr(llm, "settings", dataclasses.replace(base_settings, max_log_chars=120))
    v = warnings(fake_call(answer()))
    assert v.grounding.quotes[0].status == "not_found"


def test_malicious_without_evidence_is_flagged_benign_is_not():
    bad = warnings(fake_call(answer(indicators={}, supporting_lines=[])))
    ok = warnings(fake_call(answer(verdict="benign", severity="info", indicators={},
                                   supporting_lines=[], mitre={})))
    assert any("quoted no evidence" in w for w in bad.warnings)
    assert ok.status == "verified"


# --- cross-check: the model before the floor, against the rules -------------

def rules(*techniques):
    return PrefilterReport(events_parsed=1, clean=False, signals=[
        Signal(rule_id=f"R00{i}", name="n", severity=Severity.high, technique_id=t, detail="d")
        for i, t in enumerate(techniques)])


@pytest.mark.parametrize("model_tid, rule_tids, expected", [
    ("T1110", ["T1110"], "agree"),
    ("T1110.001", ["T1110"], "agree"),
    ("T1078", ["T1110"], "differ"),
    (None, ["T1110"], "model_named_none"),
    ("T1110", [], "no_rule_technique"),
])
def test_technique_agreement(model_tid, rule_tids, expected):
    a = answer(mitre={"technique_id": model_tid})
    assert verify.cross_check(a, rules(*rule_tids)).technique_agreement == expected


# --- through the API, with the audit trail ----------------------------------

@pytest.fixture
def model(monkeypatch):
    async def fake(log, source=None):
        return answer(), 1500
    stub_generate(monkeypatch, fake)


def test_analyze_returns_verification_and_request_id(model):
    body = client.post("/analyze", json={"log": LOG, "source": "auth.log"}).json()
    v = body["verification"]

    assert len(body["request_id"]) == 32
    assert v["status"] == "verified", v["warnings"]
    assert v["fingerprint"]["log_sha256"] == sha(LOG)
    assert v["grounding"]["status"] == "grounded"
    assert v["receipt"]["prompt_tokens"] == 1500
    assert v["audit"]["request_id"] == body["request_id"]
    assert v["audit"]["seq"] == 1


def test_grounding_judges_the_model_not_the_floor(monkeypatch):
    """The rule floor may fill in a technique; that must not count as the model's."""
    async def fake(log, source=None):
        return answer(mitre={}, verdict="suspicious", severity="medium"), 100
    stub_generate(monkeypatch, fake)
    log = "Oct  9 16:40:13 db02 useradd[7721]: new user: name=svc, UID=0, GID=0, home=/home/svc"
    body = client.post("/analyze", json={"log": log}).json()
    cross = body["verification"]["cross_check"]

    assert body["analysis"]["severity"] == "critical"
    assert cross["model_severity"] == "medium"
    assert cross["model_technique"] is None
    assert cross["technique_agreement"] == "model_named_none"
    assert cross["rules_raised"] is True


def test_audit_record_holds_hashes_receipt_and_raw_reply_but_not_the_log(model):
    body = client.post("/analyze", json={"log": LOG}).json()
    stored = client.get(f"/audit/{body['request_id']}").json()
    rec = stored["record"]

    assert rec["log_sha256"] == sha(LOG)
    assert rec["receipt"]["model_reported"] == base_settings.ollama_model
    assert json.loads(rec["raw_output"])["verdict"] == "malicious"
    assert rec["final"]["verdict"] == "malicious"
    assert "Accepted password" not in json.dumps({k: v for k, v in rec.items() if k != "raw_output"})


def test_unknown_request_id_is_404():
    assert client.get("/audit/nope").status_code == 404


def test_lookup_by_log_finds_every_run_of_it(model):
    ids = {client.post("/analyze", json={"log": LOG}).json()["request_id"] for _ in range(2)}
    client.post("/analyze", json={"log": LOG + "one more line\n"})
    found = client.post("/audit/lookup", json={"log": LOG}).json()

    assert found["log_sha256"] == sha(LOG)
    assert {r["record"]["request_id"] for r in found["records"]} == ids


def test_chain_is_intact_after_normal_use(model):
    for _ in range(3):
        client.post("/analyze", json={"log": LOG})
    assert client.get("/audit/chain").json() == {
        "records": 3, "ok": True, "first_broken_seq": None, "reason": None}


def test_editing_a_stored_record_breaks_the_chain(model, isolated_audit):
    for _ in range(3):
        client.post("/analyze", json={"log": LOG})
    with sqlite3.connect(isolated_audit) as db:
        rec = json.loads(db.execute("SELECT record FROM audit WHERE seq = 2").fetchone()[0])
        rec["final"]["verdict"] = "benign"
        db.execute("UPDATE audit SET record = ? WHERE seq = 2", (audit.canonical(rec),))

    chain = client.get("/audit/chain").json()
    assert chain["ok"] is False
    assert chain["first_broken_seq"] == 2


def test_rehashing_an_edited_record_still_breaks_the_next_link(model, isolated_audit):
    for _ in range(3):
        client.post("/analyze", json={"log": LOG})
    with sqlite3.connect(isolated_audit) as db:
        prev, rec = db.execute("SELECT prev_hash, record FROM audit WHERE seq = 2").fetchone()
        rec = rec.replace('"malicious"', '"benign"')
        db.execute("UPDATE audit SET record = ?, hash = ? WHERE seq = 2",
                   (rec, audit.chain_hash(prev, rec)))

    chain = client.get("/audit/chain").json()
    assert chain["ok"] is False
    assert chain["first_broken_seq"] == 3


def test_deleting_a_record_breaks_the_chain(model, isolated_audit):
    for _ in range(3):
        client.post("/analyze", json={"log": LOG})
    with sqlite3.connect(isolated_audit) as db:
        db.execute("DELETE FROM audit WHERE seq = 2")
    assert client.get("/audit/chain").json()["first_broken_seq"] == 3


def test_failed_audit_write_is_reported_not_hidden(model, monkeypatch):
    def broken(record):
        raise sqlite3.OperationalError("disk I/O error")
    monkeypatch.setattr(audit, "append", broken)
    r = client.post("/analyze", json={"log": LOG})

    assert r.status_code == 200
    v = r.json()["verification"]
    assert v["audit"] is None
    assert v["status"] == "check"
    assert any("audit record could not be written" in w for w in v["warnings"])
