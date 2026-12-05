# AI-Powered Incident Response and Security Log Analysis System

[![tests](https://github.com/rafiulalamantar/ai-log-analyzer-soc/actions/workflows/tests.yml/badge.svg)](https://github.com/rafiulalamantar/ai-log-analyzer-soc/actions/workflows/tests.yml)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.23331565.svg)](https://doi.org/10.5281/zenodo.23331565)

Local-first SOC log analysis: raw log text in, a structured threat assessment out.
Inference runs on your own machine via Ollama, so log data never leaves the host.

Implements the full build plan: the FastAPI + Ollama core with structured output,
the deterministic pre-filter, the Streamlit dashboard, the evaluation harness and
the n8n triage workflow. Every model answer is then checked against the log it
was given and recorded in a tamper-evident audit log (see
[Verification](#verification-did-this-log-reach-the-model)).

To cite it, use the archived release on Zenodo: Antar, R. A., & Islam, M. Z. (2026). *AI-Powered
Incident Response and Security Log Analysis System*. Zenodo.
https://doi.org/10.5281/zenodo.23331565 (this DOI always resolves to the latest
version; each release also has its own version DOI on that page).

See the project report (`1791647043721_AI.docx`) for the full design.

## Architecture

![System architecture: three clients call one FastAPI backend, which runs the rules, then a local Llama 3.1 model through Ollama, then checks the answer against the log and records it in a hash-chained audit log](docs/architecture.svg)

The dashboard, n8n and the shell scripts all call the same API, so they get
identical results. The evaluation harness (`scripts/evaluate.py`) imports the
same rule and model code directly instead of going over HTTP.

| Step | What happens | Code |
|---|---|---|
| 1 | Rule layer: 8 deterministic rules set a severity floor | `app/prefilter.py` |
| 2 | Build the prompt: the log (up to `MAX_LOG_CHARS`) and the 39-technique ATT&CK list | `app/llm.py`, `app/mitre.py` |
| 3 | Call the model through Ollama, with a fixed seed and context window | `app/llm.py` |
| 4 | Validate the JSON against the schema; repair or drop unknown technique IDs | `app/models.py`, `app/mitre.py` |
| 5 | Apply the severity floor: the rules raise the model's verdict, never lower it | `app/prefilter.py` |
| 6 | Verify and record: check the model's evidence against the log, keep Ollama's receipt, write a hash-chained audit record | `app/grounding.py`, `app/verify.py`, `app/audit.py` |

`/prefilter` stops after step 1; `/analyze` runs all six. Only step 3 needs
Ollama, and it runs on the same machine.

## Status

| Component | State |
|---|---|
| FastAPI backend (`/`, `/healthz`, `/prefilter`, `/analyze`, `/audit/*`) | done |
| Ollama / Llama 3.1 integration | done |
| Structured JSON assessment (severity, MITRE, IOCs) | done |
| MITRE catalogue (constrains prompt, repairs output) | done |
| Deterministic pre-filter (8 rules, severity floor) | done |
| Log corpus | 6 dev + 29 held-out samples, labelled |
| Evaluation harness | done (`scripts/evaluate.py`) |
| Test suite | 159 tests, runs without Ollama |
| Streamlit dashboard | done |
| Incident report (PDF download) | done |
| Verification layer (grounding, Ollama receipt, hash-chained audit) | done |
| n8n triage workflow | done |

## Setup

Install Ollama and pull the model (one time). No Homebrew or sudo needed —
this installs into your own `~/Applications`:

```bash
curl -L -o /tmp/Ollama-darwin.zip https://ollama.com/download/Ollama-darwin.zip
unzip -q /tmp/Ollama-darwin.zip -d ~/Applications/
ln -sf ~/Applications/Ollama.app/Contents/Resources/ollama ~/.local/bin/ollama
```

Then start the server and pull the model:

```bash
ollama serve &          # leave running
ollama pull llama3.1:8b
```

> Homebrew is not a usable route on this machine: `/opt/homebrew` is owned by a
> different user account, and brew does not support macOS 27. The zip above is
> the official signed build (Developer ID: Infra Technologies, Inc, 3MU9H2V9Y9).

Install Python dependencies:

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp .env.example .env    # adjust if your Ollama host or model differs
```

## Run

```bash
.venv/bin/uvicorn app.main:app --reload
```

- Interactive API docs: http://localhost:8000/docs
- Readiness (checks Ollama *and* that the model is pulled): http://localhost:8000/healthz

### Endpoints

| Method | Path | What it does | Needs Ollama |
|---|---|---|---|
| GET | `/` | Liveness: `{"status": "running"}` | no |
| GET | `/healthz` | Is Ollama up and the model pulled; prompt version and model weights digest | yes |
| POST | `/prefilter` | The 8 deterministic rules alone, under a millisecond | no |
| POST | `/analyze` | Rules, then the model, then verification; writes one audit record | yes |
| GET | `/audit/{request_id}` | The stored audit record for one analysis | no |
| GET | `/audit/chain` | Recomputes the hash chain: has any stored record been changed? | no |
| POST | `/audit/lookup` | Every analysis of exactly this log, found by its hash (`{"log": "..."}`) | no |

`/prefilter` and `/analyze` take `{"log": "...", "source": "optional hint"}`.
`/analyze` returns 503 when Ollama is unreachable and 502 when the model's reply
fails schema validation.

## Analyze a log

```bash
curl -X POST http://localhost:8000/analyze \
  -H 'Content-Type: application/json' \
  -d '{"log": "Failed password for invalid user admin from 102.54.12.21", "source": "auth.log"}'
```

Or run a whole sample file through it:

```bash
scripts/smoke.sh data/samples/auth_brute_force.log
```

Response shape:

```json
{
  "response": "Repeated failed SSH logins from a single source IP...",
  "analysis": {
    "verdict": "malicious",
    "severity": "high",
    "attack_type": "SSH brute force",
    "confidence": 0.9,
    "mitre": {"technique_id": "T1110", "technique_name": "Brute Force"},
    "indicators": {"ips": ["102.54.12.21"], "users": ["admin", "root"], "hosts": [], "processes": [], "files": []},
    "summary": "...",
    "recommendations": ["Block 102.54.12.21 at the perimeter."],
    "supporting_lines": ["Failed password for invalid user admin..."]
  },
  "prefilter": {"events_parsed": 1, "signals": [], "severity_floor": "info", "clean": true, "applied_floor": false},
  "model": "llama3.1:8b",
  "prompt_version": "analyze_v2",
  "latency_ms": 4120,
  "request_id": "260203a4f62c4a2c919fe3f4df902dbc",
  "verification": {"status": "verified", "warnings": [], "...": "see Verification below"}
}
```

`response` is kept as a plain-text field so the API contract documented in the
report (§4.1) still holds; `analysis` is the structured form that the dashboard,
n8n and the evaluation harness all consume.

## Verification: did this log reach the model?

Every `/analyze` result carries a `verification` block that answers three
questions about that one result. Nothing in it changes the verdict; it is
evidence for the analyst and for review.

| Question | Evidence | Where |
|---|---|---|
| Did this exact log reach the model? | SHA-256 of the log as received and of the part placed in the prompt; `truncated` if `MAX_LOG_CHARS` cut it | `app/verify.py` |
| | Ollama's own receipt: the model that answered and its weights digest, tokens read and written, timings, seed, and hashes of the prompt and the raw reply | `app/llm.py` |
| Is the answer about this log? | Every quoted line and every indicator is matched against the text the model saw: `exact`, `partial` or `not_found` | `app/grounding.py` |
| Do the two layers agree? | The model's own verdict, severity and technique (taken before the rule floor) against the techniques the rules found | `app/verify.py` |

A real `verification` block, from a live run on
`data/holdout/imap_brute_success.log` (hashes shortened, and only the first
quote and indicator of each list shown):

```json
{
  "status": "verified",
  "warnings": [],
  "fingerprint": {
    "log_sha256": "5b3a5849ab5f...", "sent_sha256": "5b3a5849ab5f...",
    "chars_total": 687, "chars_sent": 687, "lines_total": 5, "lines_sent": 5,
    "truncated": false
  },
  "receipt": {
    "model_requested": "llama3.1:8b", "model_reported": "llama3.1:8b",
    "model_digest": "46e0c10c039e...", "created_at": "2026-12-05T13:40:42.817903Z",
    "prompt_tokens": 2009, "output_tokens": 502,
    "total_duration_ms": 38917, "load_duration_ms": 3075,
    "num_ctx": 8192, "temperature": 0.1, "seed": 42,
    "prompt_sha256": "73b9f07ea8f6...", "output_sha256": "c237003c1d3c..."
  },
  "grounding": {
    "status": "grounded", "score": 1.0,
    "quotes_found": 5, "quotes_total": 5, "indicators_found": 4, "indicators_total": 4,
    "quotes": [{"text": "Oct  9 02:11:04 mail01 dovecot: imap-login: Disconnected (au...", "status": "exact"}],
    "indicators": [{"type": "ips", "value": "45.83.91.12", "found": true}]
  },
  "cross_check": {
    "model_verdict": "suspicious", "model_severity": "medium", "model_technique": "T1110",
    "rule_techniques": ["T1110"], "technique_agreement": "agree", "rules_raised": true
  },
  "audit": {"request_id": "260203a4f62c4a2c919fe3f4df902dbc", "seq": 1, "hash": "f689f962834b..."}
}
```

Any problem becomes a plain-language warning, and the result is `verified` only
when there are none. Warnings cover: a truncated log, a different model
answering, no prompt tokens reported, a prompt that filled the context window
(`LLM_NUM_CTX`, where Ollama would silently cut the prompt), quoted lines or
indicators not in the log, an attack verdict with no evidence quoted, and the
model naming a different technique from the rules.

**What it does not prove.** Grounding shows the model's evidence exists in the
log, not that the model read it correctly. In a live run on
`holdout/imap_brute_success.log` the model quoted all five lines exactly (so
the result is `verified`) yet summarised a successful login as "has not yet
succeeded"; rule R001 caught it and raised the result to critical. That is the
division of labour: verification ties the answer to the log, the rules and the
labelled evaluation measure whether it is right.

### Audit trail

Each analysis is stored as one record in `data/audit/audit.db` (SQLite, set by
`AUDIT_DB`): the log's hash, the receipt, the model's raw reply, the rule
signals and the final verdict. **The log itself is not stored**; its hash is
enough to find every analysis of it. Each record's hash covers the previous
one, so editing or deleting a stored record breaks the chain from that point.

```bash
curl http://localhost:8000/audit/<request_id>            # one record
curl http://localhost:8000/audit/chain                   # {"records": n, "ok": true, ...}
curl -X POST http://localhost:8000/audit/lookup \
  -H 'Content-Type: application/json' -d '{"log": "..."}'  # every analysis of this exact log
```

The chain makes tampering evident; it does not stop someone with write access
from rebuilding the whole chain. Publishing the latest hash somewhere external
would close that gap and is not done here.

### Repeatable runs

Requests are sent with `temperature 0.1` and a fixed `seed` (`LLM_SEED`, default
42), so the same log, prompt and model give the same reply: two live runs of
the sample above returned byte-identical output (same reply hash). The
evaluation results in `data/eval/` were measured before the seed was set.

## Dashboard

With the API running (see **Run**), in a second terminal:

```bash
.venv/bin/streamlit run dashboard/app.py
```

Opens at http://localhost:8501. Point it at another API with `SOC_API=http://host:8000`.

- **Input:** pick any dev or held-out corpus sample, upload a file, or paste lines.
- **Rules only** calls `/prefilter`: under a millisecond, no model. When no rule
  fires it says so rather than calling the log benign, since 8 narrow rules
  cannot vouch for a log.
- **Full analysis** calls `/analyze` (~15–40s): verdict, severity, MITRE link,
  evidence lines, indicators, recommendations, and the rule signals beside them.
  A banner shows when the rules raised the model's severity.
- **Verification panel:** under the indicators, "✅ Verified against the log"
  or "⚠️ Verification: n to check". It lists each quoted line and indicator
  with ✅ or ❌, the log's hash, how much of it was sent, the model and tokens
  Ollama reported, and the audit record number. It opens by itself when there
  is something to check.
- **Download incident report:** after a full analysis, saves the result as a
  PDF (`incident-<date>-<time>.pdf`), described below.
- **Against the label:** for corpus samples, the result is scored the same way
  `scripts/evaluate.py` scores it. On `samples/` that is agreement with the dev
  set the detector was written against, not accuracy; the page says so.

The sidebar shows engine state from `/healthz`; with Ollama down, rules-only
still works and full analysis is disabled.

The dashboard gets every result from the API over HTTP, so it shows exactly what
any other client gets. The only code it imports from `app` is the report
renderer, which formats a response it already has and makes no model call. `tests/test_dashboard.py` routes those calls
into the in-process API (model stubbed), so a mismatch between the API's
response shape and what the dashboard reads fails the suite.

### Incident report

`app/report.py` turns one `/analyze` response into a PDF report (A4, built with
[fpdf2](https://py-pdf.github.io/fpdf2/)):

| Section | Contents |
|---|---|
| Header | time generated, log source, request ID, model, prompt version, analysis time; the rule under the title takes the severity's colour |
| Assessment | verdict, severity, confidence, attack type, MITRE ATT&CK link; a note if the rules raised the severity |
| Summary | the model's explanation |
| Indicators of compromise | IPs, users, hosts, processes, files |
| Evidence | the log lines the verdict rests on |
| Rule layer | each rule that fired, with severity, technique and detail; or a note that no rule fired, which is not a benign verdict |
| Recommended actions | a checklist |
| Verification | verified or the warnings; each quoted line and indicator marked found or NOT FOUND; log hash, model and digest, tokens, seed, prompt and reply hashes, rules-vs-model, audit record |
| Appendix | the full analysed log |

Other clients can produce the same report from a saved response:

```python
from app.report import build_pdf
Path("incident.pdf").write_bytes(build_pdf(response_json, log_text, source="auth.log"))
```

The PDF uses the built-in PDF fonts, which cover Latin-1 only. Common
typography (dashes, curly quotes) is converted; any other character outside
Latin-1, such as Bengali text or emoji in a log, prints as `?` instead of
failing the export.

## Run with Docker

One command starts the API, the dashboard and n8n. Ollama stays on the host:
Docker on macOS cannot use the Apple GPU, so a containerised model would run on
the CPU and be much slower.

```bash
ollama list                     # Ollama running on the host, llama3.1:8b pulled
docker compose up --build       # API :8000, dashboard :8501, n8n :5678
docker compose down             # stop (n8n's data and the audit log survive in volumes)
```

| Service | URL | Notes |
|---|---|---|
| `api` | http://localhost:8000/docs | reaches host Ollama at `host.docker.internal:11434`; audit log in the `audit_data` volume |
| `dashboard` | http://localhost:8501 | talks to the API at `http://api:8000` |
| `n8n` | http://localhost:5678 | official `n8nio/n8n:2.42.7` image; workflow imported and published on start |

Logs sent with `scripts/ship_logs.py` land in `data/incidents/` on the host, as
in the native setup. The workflow file addresses the API as `127.0.0.1:8000`
for a native install; the n8n container rewrites that one address to
`http://api:8000` on import, so the file needs no Docker-specific copy (a test
checks the address appears exactly once).

On a Linux machine with a GPU, Ollama can run as a fourth container:
`OLLAMA_HOST=http://ollama:11434 docker compose --profile ollama up --build`,
then `docker compose exec ollama ollama pull llama3.1:8b`.

CI builds the image and checks that the API container answers on every push
and pull request.

## Automation (n8n)

`n8n/soc_triage.json` turns the API into an alerting pipeline. Each log posted
to its webhook goes through it like this:

```
webhook ─► Prepare ─┬─► /prefilter ─► high/critical? ─► rule alert ─────────┐
                    │                                                        ├─► alerts.jsonl
                    └─► /analyze ─► incident record ─┬─► high/critical? ─► model alert
                          │                          ├─► incidents.jsonl
                          │ (fails)                  └─► reply to caller
                          └─► error record ─► incidents.jsonl, reply 502
```

Each incident record carries the `request_id`, so it can be traced to its
audit record (`GET /audit/<request_id>`), plus the verification status and
any warnings.

**Every log goes to the model, not only the ones the rules flag.** On the
held-out set the rules catch a third of the attacks, so screening with them
would hide two-thirds from the model. The rules are a fast path instead: a high
or critical hit is written to `alerts.jsonl` within milliseconds, while the
model takes about 15 seconds to produce its own record.

Setup: n8n 2.x needs Node 24, and its `isolated-vm` dependency does not build on
Node 25. On this machine it is installed with the official Node 24 build in
`~/.local/opt/node24`, n8n in `~/.local/share/n8n`, and a wrapper at
`~/.local/bin/n8n`. Elsewhere, `npm install -g n8n` under Node 24 does the same.

```bash
.venv/bin/uvicorn app.main:app            # terminal 1: the API
n8n/start.sh                              # terminal 2: imports, publishes, starts n8n
.venv/bin/python scripts/ship_logs.py data/holdout/*.log   # terminal 3
```

`start.sh` re-imports the workflow on every start, so edits made in the n8n
editor (http://localhost:5678) are overwritten. To keep them, export them to
`n8n/soc_triage.json` first. n8n may only read and write under `data/incidents/`
(`N8N_RESTRICT_FILE_ACCESS_TO`). The webhook replies once the model has
finished, which is what paces the shipper.

## Test

```bash
.venv/bin/python -m pytest tests/ -q
```

159 tests, no Ollama and no network required — verify that claim with:

```bash
OLLAMA_HOST=http://localhost:9 .venv/bin/python -m pytest tests/ -q
```

Two layers of coverage:

- The `/analyze` route tests replace `llm.generate` outright (see
  `tests/helpers.py`), covering request validation, the 503/502 error paths,
  verification and the audit trail. Each test gets its own empty audit log
  (`tests/conftest.py`).
- `tests/test_llm.py` and `tests/test_verification.py` drive the **real**
  Ollama client (`llm.generate`, and `llm.analyze` which wraps it) through
  `httpx.MockTransport` with recorded Ollama response bodies in
  `tests/fixtures/`, so the parse -> validate -> `mitre.normalize` chain and
  the receipt are covered without a server. That includes the observed failure
  modes: prose instead of JSON, a schema violation, an invented technique ID,
  and a technique name the catalogue has to correct.
- `tests/test_verification.py` also feeds the grounding check invented lines
  and IPs, and edits and deletes stored audit records to show the hash chain
  catches it.

What the suite does *not* measure is model accuracy — it never consults the
model. That is what `scripts/evaluate.py` is for.

## Layout

```
app/
  main.py              FastAPI routes
  llm.py               Ollama client; validates the model's JSON
  models.py            request/response + Analysis schema
  config.py            environment-driven settings
  mitre.py             curated ATT&CK catalogue for log analysis
  prefilter.py         deterministic rules + severity floor
  report.py            renders an /analyze result as a PDF incident report
  grounding.py         checks the model's quoted lines and indicators against the log
  verify.py            fingerprint, rules-vs-model cross-check, verification warnings
  audit.py             hash-chained audit log of every analysis
  prompts/
    analyze_v1.txt     v1: plain instructions (kept for comparison)
    analyze_v2.txt     v2: escalation rules + few-shot (default)
    analyze_v3.txt     v3: v2 plus a failure threshold; measured worse, kept as evidence
dashboard/
  app.py               Streamlit UI; talks to the API over HTTP, offers the report
  client.py            API calls, corpus, label scoring (no Streamlit)
data/samples/          dev corpus (detector written against these)
data/holdout/          held-out corpus, 29 labelled samples
data/eval/             evaluation output, per dataset
data/audit/            audit.db, written by the API (not in git)
docs/architecture.svg  the diagram above
scripts/evaluate.py    scores rules / model / combined against the labels
scripts/smoke.sh       end-to-end check against a running API
scripts/ship_logs.py   sends log files to the n8n workflow (stands in for a collector)
Dockerfile             one image for the API and the dashboard
docker-compose.yml     API, dashboard and n8n (+ optional Ollama)
n8n/
  soc_triage.json      the triage workflow
  start.sh             imports, publishes and starts it
tests/
  conftest.py          gives every test its own empty audit log
  helpers.py           MockTransport plumbing and model stubs shared by the test modules
  fixtures/            recorded Ollama response bodies
  test_api.py          routes, including /healthz
  test_llm.py          the real Ollama call path
  test_mitre.py        catalogue lookup and repair; prompt examples vs the rules
  test_prefilter.py    every rule, both directions
  test_corpus.py       label integrity: unscoreable labels fail the build
  test_dashboard.py    dashboard client and AppTest runs against the in-process API
  test_report.py       incident report sections; the PDF renders, even for awkward logs
  test_n8n.py          workflow wiring, and API fields it reads vs the response models
  test_verification.py grounding, receipt, warnings, audit trail and tampering
```

## Evaluation

Two datasets, because a score on logs you wrote the detector against means
something different from a score on logs you did not:

| dataset | what it is |
|---|---|
| `data/samples/` | 6 samples. The rules and prompts were written against these. A high score here measures agreement, not skill. |
| `data/holdout/` | 29 samples (18 attack / 11 benign). Web, cloud, Windows, DNS, firewall and container logs the rules were never written for, plus 11 benign samples — 5 of them built as traps for specific rules. |

```bash
.venv/bin/python scripts/evaluate.py                                    # dev set
.venv/bin/python scripts/evaluate.py --dataset holdout --versions ""    # rules only, instant
.venv/bin/python scripts/evaluate.py --dataset holdout --versions analyze_v2,analyze_v3
```

Precision and recall below are over attack-vs-benign — the decision an analyst
acts on. FP counts benign samples reported as an attack.

When a prompt version runs, the output file also gets a **Grounding** table:
how many of the model's quoted lines and indicators were found in the logs, how
many samples were fully grounded or ungrounded, and every quoted line that was
not found. The tables below predate it, and were measured before the fixed seed
and explicit context window; re-run before comparing new figures with them.

**Dev set** (6 samples):

| configuration | fields | precision | recall | FP | mean latency |
|---|---|---|---|---|---|
| rules | 18/18 | 1.00 | 1.00 | 0 | <1ms |
| analyze_v1 | 9/18 | 1.00 | 1.00 | 0 | 14.5s |
| analyze_v2 | 15/18 | 0.80 | 1.00 | 1 | 15.0s |
| analyze_v3 | 12/18 | 0.80 | 1.00 | 1 | 15.8s |
| analyze_v3 + rules | 12/18 | 0.80 | 1.00 | 1 | 15.8s |

**Held-out set** (29 samples):

| configuration | fields | precision | recall | FP | mean latency |
|---|---|---|---|---|---|
| rules | 48/87 | 1.00 | 0.33 | 0 | <1ms |
| analyze_v2 | 62/87 | 0.93 | 0.78 | 1 | 14.8s |
| analyze_v3 | 57/87 | 0.87 | 0.72 | 2 | 15.1s |
| analyze_v3 + rules | 60/87 | 0.88 | 0.78 | 2 | 15.1s |

All rows come from one run (12 Oct 2026). That run scored `+rules` only for
the last prompt version, so there is no `analyze_v2 + rules` row; the harness
now scores it for every version. Run-to-run variation is real: the same v2
prompt scored 64/87 on the held-out set in the previous run (10 Oct) and 62/87
in this one, at temperature 0.1. Differences of two or three fields are noise.

### What the held-out set showed

**Detection and grading are different axes.** On the dev set `analyze_v1`
separates attack from benign perfectly (precision 1.00, recall 1.00) while
scoring only 9/18 on fields: it noticed every attack and graded all of them
wrong, calling a live breach `suspicious/medium`. Recall alone would have
called v1 finished.

**The dev-set result was overfitting, and the holdout measures how much.** The
rules score 18/18 with recall 1.00 on the files they were written against, and
recall 0.28 on files they were not. Any evaluation run only against
`data/samples/` should be read as a regression check, not as accuracy.

**The rules are a strict subset of the model.** Every attack the rules caught,
`analyze_v2` also caught: union recall is 0.78, identical to the model alone.
That held in both runs, including after the Dovecot fix (every attack the rules
flag in the 12 Oct run, v2 flagged too). Against `analyze_v2`, the rule layer
adds no detection coverage on unseen data. It still
earns its place for cost (sub-millisecond versus ~15 seconds), for precision
(1.00 with zero false positives, against the model's 0.93), and because a rule
hit is auditable in a way a model verdict is not — but "rules catch what the
model misses" is not supported by this corpus, and the earlier dev-set claim
that they beat the model does not survive contact with held-out data.

**Four attacks evaded both layers:** cron persistence, cryptomining, container
escape via a mounted `docker.sock`, and a port scan. All four are outside the
rules' scope, and all four are cases where the log line looks mundane unless
you know the context (a hidden path under `/tmp`, a miner named `kworkerd`).

**One false positive, reproduced across both datasets.** `analyze_v2` pages on
`benign_failed_su.log` (holdout) and `user_typo.log` (dev) — in both, a user
fails authentication once or twice and then succeeds. Escalation rule 1 taught
the model "failures then success = breach" with no threshold, while the rules
layer uses a threshold of 3. Two independent samples with the same cause makes
this systematic, not noise. The likely root cause was in the prompt itself: v2's
own worked example graded *two* failures then a success as critical, while R001
needs three. `test_v3_worked_examples_agree_with_the_rule_layer` now runs every
example in the prompt through the rules and fails on any disagreement; v2 fails
it. What happened when the prompt was fixed is below.

**The rule layer has a brittleness defect, separate from its coverage gaps.**
`imap_brute_success.log` is the same attack as the dev corpus — repeated
failures then a success from one address — and R001 misses it because Dovecot
writes `auth failed ... rip=` where OpenSSH writes `Failed password for ... from`.
A rule that covers one vendor's phrasing while appearing to cover the behaviour
is worse than no rule, because the tests stay green. R001–R003 now read Dovecot's
format too, correlating on the client address (`rip=`, not the server's own
`lip=`) and counting `auth failed, 4 attempts` as four failures. Rules-only
held-out recall moved 0.28 → 0.33, still with no false positives. That sample is
no longer held out for the rules: it is the one they were fixed against.

**The corpus also found a bug in this code, not the model.** Asked to quote
lines verbatim from CloudTrail, the model returns `supporting_lines` as JSON
objects rather than strings, and `list[str]` rejected the whole response —
discarding an assessment that was correct (`malicious/critical`, correct IPs and
users). `app/models.py` now re-serializes non-string list items instead of
rejecting them. No structured-log source would have survived the previous
behaviour.

### analyze_v3: a targeted prompt fix that measured worse

v3 is v2 with the brute-force rule given the rules' threshold (three or more
failures then a success is a breach; one or two is a mistyped password, benign)
and the worked examples corrected to match. It was written against two
held-out failures, so for v3 `benign_failed_su.log` and
`imap_brute_success.log` are no longer held out.

It did what it was aimed at on one sample and made everything around it worse:

- **Fixed:** `benign_failed_su.log` (holdout) is now benign/info.
- **Not fixed:** `user_typo.log` (dev) is still malicious/critical — with a
  near-identical benign example sitting in the prompt.
- **New false positives:** `benign_devops_curl.log` and
  `benign_new_employee.log`, both benign under v2, are now malicious/critical.
- **New miss:** `imap_brute_success.log` — four failures then a login — is now
  called *benign*. The "one or two failures is a typo" clause swallowed a real
  breach. Only the rules catch it, so for v3 the rule layer is no longer a
  subset of the model: v3+rules recall is 0.78 against v3's 0.72.
- **Severity inflation:** `password_spray.log` (six failures, no success)
  went from suspicious/medium to malicious/critical; `log_tampering.log`,
  `nginx_sqli.log` and `authorized_keys_backdoor.log` went from high to
  critical.

Net: held-out fields 62 → 57, precision 0.93 → 0.87, recall 0.78 → 0.72; dev
fields 15 → 12. The shift is larger than the run-to-run noise above, and in one
direction. The reading that fits is that the 8B model does not apply a numeric
threshold as a condition; the emphasised "THREE OR MORE failed attempts"
raised its alarm level in general rather than drawing a line. Thresholds belong
in code, which is an argument for the rules layer even where it adds no
coverage. `analyze_v2` remains the default; v3 stays on disk as evidence.

### Still not an accuracy claim

29 held-out samples is enough to expose the failures above and not enough to
put a number in a report. The samples are synthetic and written by the same
person who wrote the detector, so they probe the failure modes that person
thought of. Real labelled logs from a running environment are what would make
these figures defensible.

## Notes

- The prompt is versioned on disk and echoed in every response, so results stay
  traceable to the prompt that produced them — needed for the Phase 5 evaluation.
  The audit record goes further: it keeps the hash of the exact prompt sent.
- Technique *names* are looked up in `app/mitre.py`, never taken from the model,
  and an ID outside the catalogue is dropped rather than shown: a wrong
  technique misleads an analyst more than a missing one does.
- Ollama is asked for `format: "json"`, which constrains decoding to valid JSON
  but does not enforce our schema; `app/llm.py` validates against `Analysis` and
  returns HTTP 502 on a mismatch rather than passing junk downstream.
- First request after startup is slow (model load). Subsequent ones are faster.
- Every log line still reaches the model: the pre-filter scores the log and sets
  a severity floor, but does not yet skip the model call for clean input. On
  the held-out set the rules catch a third of attacks, so gating on them would
  drop the rest; that trade-off needs real volume data before it is made.
