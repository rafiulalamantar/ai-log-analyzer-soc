"""Incident report: one /analyze result rendered as a PDF.

`report_blocks` turns the JSON the API already returns into an ordered list of
blocks (headings, paragraphs, tables, code); `build_pdf` lays those out with
fpdf2. Splitting the two keeps the content testable without parsing a PDF, and
the report never needs another model call.
"""
from datetime import datetime, timezone

from fpdf import FPDF
from fpdf.enums import XPos, YPos
from fpdf.fonts import FontFace

INDICATOR_LABELS = {
    "ips": "IP addresses",
    "users": "Users",
    "hosts": "Hosts",
    "processes": "Processes",
    "files": "Files",
}

SEVERITY_RGB = {
    "info": (107, 114, 128),
    "low": (37, 99, 235),
    "medium": (202, 138, 4),
    "high": (234, 88, 12),
    "critical": (220, 38, 38),
}

# The built-in PDF fonts are Latin-1 only; map common typography first so it
# survives, and anything else becomes "?" rather than crashing the export.
_ASCII = str.maketrans({"—": "-", "–": "-", "‘": "'", "’": "'",
                        "“": '"', "”": '"', "…": "...", " ": " ",
                        "•": "-", "\t": "    "})


def _t(text: str) -> str:
    return str(text).translate(_ASCII).encode("latin-1", "replace").decode("latin-1")


def attack_url(technique_id: str) -> str:
    return "https://attack.mitre.org/techniques/" + technique_id.replace(".", "/") + "/"


def report_blocks(result: dict, log: str, source: str | None = None,
                  generated: datetime | None = None) -> list[tuple]:
    """The report's content, in order, as (kind, ...) tuples."""
    a, pre = result["analysis"], result["prefilter"]
    when = (generated or datetime.now(timezone.utc).astimezone()).strftime("%Y-%m-%d %H:%M:%S %Z")
    b: list[tuple] = []

    meta = [("Generated", when)]
    if source:
        meta.append(("Log source", source))
    if result.get("request_id"):
        meta.append(("Request ID", result["request_id"]))
    meta += [("Model", f"{result['model']} (prompt {result['prompt_version']})"),
             ("Analysis time", f"{result['latency_ms'] / 1000:.1f} s")]
    b.append(("title", "Incident Report"))
    b.append(("meta", meta))

    b.append(("h2", "Assessment"))
    b.append(("table", ["Verdict", "Severity", "Confidence", "Attack type"],
              [[a["verdict"], a["severity"], f"{a['confidence']:.0%}", a["attack_type"]]]))
    tid = a["mitre"].get("technique_id")
    if tid:
        name = a["mitre"].get("technique_name") or ""
        b.append(("link", f"MITRE ATT&CK: {tid} {name}".rstrip(), attack_url(tid)))
    if pre.get("applied_floor"):
        b.append(("note", "The rule layer raised the model's assessment. The model on its own "
                          "rated this lower; the rules are never lowered to match it."))

    b.append(("h2", "Summary"))
    b.append(("p", a["summary"]))

    ind = {k: v for k, v in a["indicators"].items() if v}
    if ind:
        b.append(("h2", "Indicators of compromise"))
        b.append(("table", ["Type", "Values"],
                  [[INDICATOR_LABELS.get(k, k), ", ".join(v)] for k, v in ind.items()]))

    if a["supporting_lines"]:
        b.append(("h2", "Evidence"))
        b.append(("code", "\n".join(a["supporting_lines"])))

    b.append(("h2", "Rule layer"))
    b.append(("p", f"{pre['events_parsed']} events parsed, severity floor: {pre['severity_floor']}"))
    if pre["clean"]:
        b.append(("p", "No rule fired. The rules are narrow, so this is not a benign verdict on its own."))
    else:
        b.append(("table", ["Rule", "Severity", "Technique", "Detail"],
                  [[f"{s['rule_id']} {s['name']}", s["severity"], s.get("technique_id") or "",
                    s["detail"]] for s in pre["signals"]]))

    b.append(("h2", "Recommended actions"))
    if a["recommendations"]:
        b.append(("checklist", list(a["recommendations"])))
    else:
        b.append(("p", "None given."))

    b += verification_blocks(result)

    b.append(("h2", "Appendix: analysed log"))
    b.append(("code", log.rstrip()))
    return b


QUOTE_STATUS = {"exact": "yes, exact line", "partial": "yes, part of a line",
                "not_found": "NOT FOUND"}
AGREEMENT = {"agree": "agree", "differ": "DIFFER", "no_rule_technique": "no rule named one",
             "model_named_none": "model named none"}


def verification_blocks(result: dict) -> list[tuple]:
    """How this result is tied to this log. Empty for results from before the
    verification layer existed."""
    v = result.get("verification")
    if not v:
        return []
    fp, r, g, x = v["fingerprint"], v["receipt"], v["grounding"], v["cross_check"]
    b: list[tuple] = [("h2", "Verification")]
    if v["status"] == "verified":
        b.append(("p", "Verified: the log reached the model, and every quoted line and "
                       "indicator was found in it."))
    else:
        b.append(("p", f"Check needed: {len(v['warnings'])} problem(s) found."))
        b.append(("note", "\n".join(f"- {w}" for w in v["warnings"])))

    rows = [[q["text"], "quoted line", QUOTE_STATUS[q["status"]]] for q in g["quotes"]]
    rows += [[i["value"], INDICATOR_LABELS.get(i["type"], i["type"]),
              "yes" if i["found"] else "NOT FOUND"] for i in g["indicators"]]
    if rows:
        b.append(("table", ["Evidence item", "Kind", "In the log"], rows))

    model = r["model_reported"] or "not reported"
    if r.get("model_digest"):
        model += f" ({r['model_digest'][:19]})"
    sent = f"{fp['chars_sent']:,} of {fp['chars_total']:,} characters, {fp['lines_sent']} of {fp['lines_total']} lines"
    checks = [
        ["Request ID", result.get("request_id") or "-"],
        ["Log SHA-256", fp["log_sha256"]],
        ["Sent to model", sent + (" (TRUNCATED)" if fp["truncated"] else "")],
        ["Model that answered", model],
        ["Tokens read / written", f"{r['prompt_tokens'] if r['prompt_tokens'] is not None else '-'} / "
                                  f"{r['output_tokens'] if r['output_tokens'] is not None else '-'}"
                                  f" (context window {r['num_ctx']:,})"],
        ["Settings", f"temperature {r['temperature']}, seed {r['seed']}"],
        ["Prompt SHA-256", r["prompt_sha256"]],
        ["Reply SHA-256", r["output_sha256"]],
        ["Rules vs model", f"technique {AGREEMENT[x['technique_agreement']]}; model said "
                           f"{x['model_verdict']}/{x['model_severity']}"
                           + ("; rules raised it" if x["rules_raised"] else "")],
    ]
    a = v.get("audit")
    checks.append(["Audit record", f"#{a['seq']}, hash {a['hash']}" if a else "NOT WRITTEN"])
    b.append(("table", ["Check", "Value"], checks))
    return b


class _PDF(FPDF):
    def footer(self):
        self.set_y(-12)
        self.set_font("Helvetica", size=8)
        self.set_text_color(120, 120, 120)
        self.cell(0, 6, f"Security Log Analyzer - incident report - page {self.page_no()}/{{nb}}",
                  align="C")


_COL_WIDTHS = {"Verdict": (1.2, 1, 1, 3), "Type": (1, 3), "Rule": (3, 1.2, 1.3, 4),
               "Evidence item": (5, 1.2, 1.3), "Check": (1.3, 4)}


def build_pdf(result: dict, log: str, source: str | None = None,
              generated: datetime | None = None) -> bytes:
    """Render an AnalyzeResponse (as JSON) plus the analysed log as PDF bytes."""
    pdf = _PDF(format="A4")
    pdf.set_title("Incident Report")
    pdf.set_creator("ai-log-analyzer-soc")
    pdf.set_auto_page_break(True, margin=18)
    pdf.add_page()
    nl = {"new_x": XPos.LMARGIN, "new_y": YPos.NEXT}
    severity = result["analysis"]["severity"]

    for block in report_blocks(result, log, source, generated):
        kind = block[0]
        pdf.set_text_color(20, 20, 20)
        if kind == "title":
            pdf.set_font("Helvetica", "B", 20)
            pdf.cell(0, 11, _t(block[1]), **nl)
            r, g, bl = SEVERITY_RGB.get(severity, (0, 0, 0))
            pdf.set_draw_color(r, g, bl)
            pdf.set_line_width(1.2)
            pdf.line(pdf.l_margin, pdf.get_y() + 1, pdf.w - pdf.r_margin, pdf.get_y() + 1)
            pdf.set_line_width(0.2)
            pdf.ln(4)
        elif kind == "meta":
            for k, v in block[1]:
                pdf.set_font("Helvetica", "B", 9)
                pdf.cell(32, 5, _t(k))
                pdf.set_font("Helvetica", size=9)
                pdf.multi_cell(0, 5, _t(v), align="L", **nl)
        elif kind == "h2":
            pdf.ln(4)
            pdf.set_font("Helvetica", "B", 13)
            pdf.cell(0, 8, _t(block[1]), **nl)
        elif kind == "p":
            pdf.set_font("Helvetica", size=10)
            pdf.multi_cell(0, 5.5, _t(block[1]), align="L", **nl)
        elif kind == "note":
            pdf.set_font("Helvetica", "I", 9.5)
            pdf.set_fill_color(254, 243, 199)
            pdf.multi_cell(0, 5.5, _t(block[1]), fill=True, padding=2, align="L", **nl)
        elif kind == "link":
            pdf.ln(1)
            pdf.set_font("Helvetica", "U", 10)
            pdf.set_text_color(29, 78, 216)
            pdf.cell(0, 6, _t(block[1]), link=block[2], **nl)
        elif kind == "table":
            headers, rows = block[1], block[2]
            pdf.set_font("Helvetica", size=9)
            pdf.set_draw_color(200, 200, 200)
            with pdf.table(col_widths=_COL_WIDTHS.get(headers[0]), text_align="LEFT", line_height=5.5,
                           headings_style=FontFace(emphasis="BOLD", fill_color=(243, 244, 246)),
                           padding=1.5) as table:
                head = table.row()
                for h in headers:
                    head.cell(_t(h))
                for cells in rows:
                    row = table.row()
                    for c in cells:
                        row.cell(_t(c))
        elif kind == "code":
            pdf.set_font("Courier", size=8)
            pdf.set_fill_color(243, 244, 246)
            pdf.multi_cell(0, 4.2, _t(block[1]), fill=True, padding=2, wrapmode="CHAR", **nl)
        elif kind == "checklist":
            pdf.set_font("Helvetica", size=10)
            for item in block[1]:
                pdf.set_x(pdf.l_margin)
                y = pdf.get_y()
                pdf.rect(pdf.l_margin + 1, y + 1.3, 3, 3)
                pdf.set_x(pdf.l_margin + 7)
                pdf.multi_cell(0, 5.5, _t(item), align="L", **nl)
                pdf.ln(0.5)

    return bytes(pdf.output())
