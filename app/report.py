"""Incident report: one /analyze result rendered as a Markdown document.

Pure function over the JSON the API already returns, so the dashboard (and any
other client) can produce the same report without another model call.
"""
from datetime import datetime, timezone

INDICATOR_LABELS = {
    "ips": "IP addresses",
    "users": "Users",
    "hosts": "Hosts",
    "processes": "Processes",
    "files": "Files",
}


def _attack_url(technique_id: str) -> str:
    return "https://attack.mitre.org/techniques/" + technique_id.replace(".", "/") + "/"


def _fence(text: str) -> str:
    """A code fence longer than any backtick run inside the text."""
    longest, run = 0, 0
    for ch in text:
        run = run + 1 if ch == "`" else 0
        longest = max(longest, run)
    return "`" * max(3, longest + 1)


def _code(text: str, lang: str = "log") -> str:
    f = _fence(text)
    return f"{f}{lang}\n{text.rstrip()}\n{f}"


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def build_report(result: dict, log: str, source: str | None = None,
                 generated: datetime | None = None) -> str:
    """Render an AnalyzeResponse (as JSON) plus the analysed log as Markdown."""
    a, pre = result["analysis"], result["prefilter"]
    when = (generated or datetime.now(timezone.utc).astimezone()).strftime("%Y-%m-%d %H:%M:%S %Z")
    out: list[str] = []
    add = out.append

    add("# Incident Report")
    add("")
    add(f"- **Generated:** {when}")
    if source:
        add(f"- **Log source:** {source}")
    add(f"- **Model:** `{result['model']}` · prompt `{result['prompt_version']}`")
    add(f"- **Analysis time:** {result['latency_ms'] / 1000:.1f} s")
    add("")

    add("## Assessment")
    add("")
    add("| Verdict | Severity | Confidence | Attack type |")
    add("|---|---|---|---|")
    add(f"| {a['verdict']} | {a['severity']} | {a['confidence']:.0%} | {_cell(a['attack_type'])} |")
    add("")
    tid = a["mitre"].get("technique_id")
    if tid:
        name = a["mitre"].get("technique_name") or ""
        add(f"**MITRE ATT&CK:** [{tid} {name}".rstrip() + f"]({_attack_url(tid)})")
        add("")
    if pre.get("applied_floor"):
        add("> The rule layer raised the model's assessment. The model on its own "
            "rated this lower; the rules are never lowered to match it.")
        add("")

    add("## Summary")
    add("")
    add(a["summary"])
    add("")

    ind = {k: v for k, v in a["indicators"].items() if v}
    if ind:
        add("## Indicators of compromise")
        add("")
        add("| Type | Values |")
        add("|---|---|")
        for k, v in ind.items():
            add(f"| {INDICATOR_LABELS.get(k, k)} | {_cell(', '.join(v))} |")
        add("")

    if a["supporting_lines"]:
        add("## Evidence")
        add("")
        add(_code("\n".join(a["supporting_lines"])))
        add("")

    add("## Rule layer")
    add("")
    add(f"{pre['events_parsed']} events parsed · severity floor **{pre['severity_floor']}**")
    add("")
    if pre["clean"]:
        add("No rule fired. The rules are narrow, so this is not a benign verdict on its own.")
    else:
        add("| Rule | Severity | Technique | Detail |")
        add("|---|---|---|---|")
        for s in pre["signals"]:
            add(f"| {_cell(s['rule_id'])} {_cell(s['name'])} | {s['severity']} | "
                f"{s.get('technique_id') or ''} | {_cell(s['detail'])} |")
    add("")

    add("## Recommended actions")
    add("")
    if a["recommendations"]:
        out.extend(f"- [ ] {r}" for r in a["recommendations"])
    else:
        add("None given.")
    add("")

    add("## Appendix: analysed log")
    add("")
    add(_code(log))
    add("")
    return "\n".join(out)
