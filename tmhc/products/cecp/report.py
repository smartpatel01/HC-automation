"""Cloud Email and Collaboration Protection: Word report parts - executive summary, the
service tables kept for the client, and the detection charts."""
from __future__ import annotations

import re

import copy

from docx.oxml.ns import qn
from docx.shared import Emu

from tmhc.models import Gap, HealthCheck
from tmhc.render.docx_report import _headline, _pretty_date, _replace_picture_after

CECP_EXEC_SKIP = ("asp.act_unusual", "asp.pass_ok", "ms.unscannable_ok", "wrs.exception")


# token in the heading of each CECP policy block (heading -> table -> caption) of the template
CECP_BLOCK_MARKERS = {"exo": "{{m.exo_policy_name}}", "exin": "{{m.exin_policy_name}}",
                      "exout": "{{m.exout_policy_name}}", "spo": "{{m.spo_policy_name}}",
                      "odb": "{{m.odb_policy_name}}", "teams": "{{m.teams_policy_name}}",
                      "tchat": "{{m.tchat_policy_name}}",
                      "gm": "{{m.gm_policy_name}}", "gmi": "{{m.gmi_policy_name}}",
                      "gmo": "{{m.gmo_policy_name}}", "gdr": "{{m.gdr_policy_name}}"}


def drop_unselected_services(doc, keep: list[str]) -> list[str]:
    """Remove the policy blocks (heading, table, caption) of the services that
    are not reviewed for this client, then renumber the table captions."""
    body = doc.element.body

    def text(el) -> str:
        return "".join(t.text or "" for t in el.iter(qn("w:t")))

    def style(el) -> str:
        st = el.find(qn("w:pPr") + "/" + qn("w:pStyle"))
        return st.get(qn("w:val")) if st is not None else ""

    dropped = []
    for sid, marker in CECP_BLOCK_MARKERS.items():
        if sid in keep:
            continue
        els = list(body)
        head = next((e for e in els if e.tag == qn("w:p") and style(e).startswith("TMH") and marker in text(e)),
                    None)
        if head is None:
            continue
        i = els.index(head)
        end = i
        for j in range(i + 1, len(els)):          # through the table to its caption
            end = j
            if els[j].tag == qn("w:p") and style(els[j]) == "Caption":
                break
            if els[j].tag == qn("w:p") and style(els[j]).startswith("TMH"):
                end = j - 1                      # no caption: stop before the next heading
                break
        for el in els[i:end + 1]:
            body.remove(el)
        dropped.append(sid)
    if dropped:
        _renumber_captions(doc)
    return dropped


def _renumber_captions(doc) -> None:
    """Cached numbers of the SEQ Table fields, in document order (Word also
    recomputes them when it updates fields on opening)."""
    n = 0
    for fld in doc.element.body.iter(qn("w:fldSimple")):
        if "SEQ Table" not in (fld.get(qn("w:instr")) or ""):
            continue
        n += 1
        ts = list(fld.iter(qn("w:t")))
        if ts:
            ts[0].text = str(n)
            for t in ts[1:]:
                t.text = ""


# Advanced Spam Protection findings summed up in one line (as in the analysts' summaries)
ASP_GROUP = {"asp.susp_sender": "Suspicious Senders", "asp.other_signals": "Other Unusual Signals",
             "asp.dns": "Display Name Spoofing Detection", "asp.graymail": "Graymail Detection",
             "asp.bec": "Writing Style Analysis for BEC", "asp.inactive_sender": "Sender inactivity (30 days) detection"}


def _join_and(items: list[str]) -> str:
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def _cecp_subs(gaps: list[Gap], m: dict) -> list[str]:
    """Short sub-bullets for one policy block of the CECP executive summary."""
    out: list[str] = []
    base = {g.key.split(".", 1)[1] if g.key and "." in g.key else (g.key or ""): g for g in gaps}
    done: set[str] = set()
    for g in gaps:
        k = g.key.split(".", 1)[1] if g.key and "." in g.key else (g.key or "")
        exo = (g.key or "").startswith("exo.")
        if k in done or k.endswith(CECP_EXEC_SKIP):
            continue
        if k == "apply_all":
            out.append(f"{m.get('exo_incoming_modules_bold') or 'Some modules'} are currently applied only to "
                       f"**incoming messages.**")
        elif k in ASP_GROUP:                    # "In Advanced Spam Protection A, B and C are disabled."
            names = [n for kk, n in ASP_GROUP.items() if kk in base]
            done.update(ASP_GROUP)
            out.append("In Advanced Spam Protection " + _join_and([f"**{n}**" for n in names]) +
                       (" are disabled." if len(names) > 1 else " is disabled."))
            continue
        elif k in ("ms.ac_office", "ms.ac_other"):
            done.update(("ms.ac_office", "ms.ac_other"))
            which = ("" if "ms.ac_office" in base and "ms.ac_other" in base else
                     " in Microsoft Office files" if "ms.ac_office" in base else " in other file format")
            out.append(f"In Malware Scanning **Active Content{which}** detection is disabled.")
            continue
        elif k == "fb":
            out.append("**File Blocking** is disabled." if exo else "File Blocking is disabled.")
        elif k in ("asp.retro", "wrs.retro"):
            mods = [n for kk, n in (("asp.retro", "Advanced Spam Protection"), ("wrs.retro", "Web Reputation"))
                    if kk in base]
            done.update(("asp.retro", "wrs.retro"))
            out.append("**Retro Scan & Auto Remediate** is disabled in " + " and ".join(mods) + ".")
            continue
        elif k == "ci":
            out.append("**Correlated Intelligence** is disabled.")
        elif k == "target":
            if "+" in (g.group or ""):              # SharePoint, OneDrive and Teams together
                out.append("The policy is applied only to selected sites, users, or groups.")
            elif (g.key or "").startswith("spo."):
                out.append("The Targets are configured as **Selected Sites** only.")
            else:
                out.append(f"Policy is configured for selected "
                           f"{'domains' if (g.key or '').startswith('ex') and not exo else 'users'} only.")
        elif k == "wrs.toc":
            out.append("In Web Reputation **Time Of Click** is disabled.")
        elif k == "monitor_only":
            out.append("Policy is in Monitor Only Mode.")
        else:
            out.append(_headline(g.text))
        done.add(k)
    return out


def findings(hc: HealthCheck) -> list[str]:
    """Executive-summary bullets for CECP; lines starting with a tab are sub-bullets."""
    m, f = hc.metrics, hc.get
    out: list[str] = []
    exp, seats = f("license.expiry"), f("license.seats")
    if exp and len(m.get("license_entries") or []) > 1:     # several licences, latest first
        prod = m.get("license_product") or "Email and Collaboration Security"
        parts = []
        for i, (when, u) in enumerate(reversed(m["license_entries"])):
            units = f" with **{u}** units" if u else ""
            parts.append(f"**TrendAI {prod}** License{units} valid till  **{when}**" if i == 0 else
                         f"license{units} is valid till **{when}**")
        out.append(" and ".join(parts) + ".")
    elif exp:
        prod = m.get("license_product") or "Email and Collaboration Security"
        units = f" with **{seats.display}** units" if seats else ""
        when = m.get("license_valid_long") or _pretty_date(exp.value)
        out.append(f"**TrendAI {prod}** License{units} valid till  **{when}**.")
    if m.get("services_sentence"):
        verb = "are" if len(m.get("services_list") or []) > 1 else "is"
        out.append(f"{m['services_sentence']} {verb} configured in TrendAI Cloud Email and Collaboration Protection.")
    blocks: list[tuple[Gap, list[Gap]]] = []
    for g in hc.gaps_policy:
        if g.heading:
            blocks.append((g, []))
        elif blocks:
            blocks[-1][1].append(g)
    dlp = f("cecp.dlp_any")
    dlp_off = dlp is not None and not dlp.value
    dlp_under = dlp_off and len(blocks) == 1 and len(m.get("services_list") or []) <= 1
    if dlp_off and not dlp_under:
        out.append("DLP Policies are disabled for all of the services.")
    out.extend(x for x in hc.summaries if x not in out)
    for head, gaps in blocks:
        subs = _cecp_subs(gaps, m)
        if dlp_under:
            subs.append("DLP Policy is disabled.")
        if not subs:
            continue
        title = head.text.rstrip(" :")
        if title.startswith("In Exchange Online - "):
            title = "Exchange Online \u2013 " + title[len("In Exchange Online - "):]
        out.append(f"**{title}:**")
        out.extend("\t" + x for x in subs)
    return out


CHART_WIDTH = Emu(3852000)          # the analysts' chart size


THREAT_ORDER = ["Ransomware", "Malicious files", "Malicious URLs", "Phishing", "Spam/Graymail", "BEC",
                "Scam", "Anomalies", "Data Loss Prevention"]
# in the overall chart, but no section of their own (as in the analysts' reports)
NO_SECTION = ("active content", "blocked object", "anomal", "unusual signal", "suspicious object")


def section_order(threats: dict) -> list[str]:
    """Threat sections in report order: alphabetical, without the summary-only types."""
    return sorted((t for t in threats if not t.lower().startswith(NO_SECTION)), key=str.lower)


def _titled(base: str, items: list) -> str:
    return f"Top {len(items)} {base}" if len(items) >= 8 else base


GAP_HEADER = "Gap Description and Remediation"


def single_policy_gaps(gaps: list[Gap]) -> tuple[str | None, list[Gap]]:
    """With one policy reviewed the analysts name it in the gap table's header
    ("Gap Description and Remediation: In <policy>:") instead of a sub-heading row."""
    heads = [g for g in gaps if g.heading]
    if len(heads) != 1:
        return None, gaps
    text = heads[0].text.strip().rstrip(":").strip()
    mt = re.match(r"^In (?:.+?) [-\u2013] (.+)$", text)
    label = f"In {mt[1].strip()}:" if mt else (text if text.startswith("In ") else f"In {text}") + ":"
    return label, [g for g in gaps if not g.heading]


def threat_chart_title(m: dict) -> str:
    return f"Threat Detection in {m.get('month_name', '')}".strip()


def threat_charts(ttype: str, info: dict) -> list[tuple[str, list, bool]]:
    """(title, items, vertical) for each chart of a threat block, as in the analysts' reports:
    top senders and recipients as horizontal bars, then the "Action" pie."""
    charts: list[tuple[str, list, bool]] = []
    low = ttype.lower()
    senders, recips = info.get("senders") or [], info.get("recipients") or []
    if low in ("malicious files", "ransomware"):
        if senders:
            charts.append((f"Sender/Scan Source in {ttype}", senders, False))
        if recips:
            charts.append((f"Recipient/Source in {ttype}", recips, False))
    else:                                       # Malicious URLs, Phishing, Spam/Graymail, BEC, Scam ...
        if senders:
            charts.append((_titled(f"Sender in {ttype}", senders), senders, False))
        if recips:
            charts.append((_titled(f"Recipient in {ttype}", recips), recips, False))
    if info.get("actions"):
        charts.append(("Action", info["actions"], None))
    return charts


def _para_text(p) -> str:
    return "".join(t.text or "" for t in p.iter(qn("w:t")))


def fill_detections(doc, hc: HealthCheck) -> None:
    from . import exports as cecp_exports
    m = hc.metrics
    write_detections(doc, hc, overall_marker="Over-all Threat Detection summary",
                     overall_title=threat_chart_title(m), order=section_order(m.get("threats") or {}),
                     charts=threat_charts, count_line=lambda t, i: cecp_exports.count_sentence(t, i, m),
                     action_lines=cecp_exports.action_lines)


def write_detections(doc, hc: HealthCheck, overall_marker: str, overall_title: str, order: list[str],
                     charts, count_line, action_lines, heading=lambda t: f"{t} Detections") -> None:
    """The overall chart after `overall_marker`, then one block per threat type from the
    template's prototypes ({{THREAT_HEADING}} / {{THREAT_COUNT}} / {{THREAT_PIC}} /
    {{THREAT_ACTION}}): heading, count sentence, charts, closing line(s)."""
    import io

    from docx.text.paragraph import Paragraph

    from ...render.charts import dark_bar_png, dark_pie_png
    from ...render.docx_utils import _fill_paragraph

    m = hc.metrics
    counts = sorted((m.get("threat_counts") or {}).items(), key=lambda kv: -kv[1])
    if counts:
        png = dark_bar_png(overall_title, counts)
        if png:
            _replace_picture_after(doc, overall_marker, png)

    body = doc.element.body
    protos = {}
    for p in body.iter(qn("w:p")):
        t = _para_text(p).strip()
        if t in ("{{THREAT_HEADING}}", "{{THREAT_COUNT}}", "{{THREAT_PIC}}", "{{THREAT_ACTION}}"):
            protos[t] = p
    if len(protos) < 4:
        return
    head, count, pic, action = (protos[k] for k in ("{{THREAT_HEADING}}", "{{THREAT_COUNT}}",
                                                    "{{THREAT_PIC}}", "{{THREAT_ACTION}}"))
    anchor = head.getprevious()

    def put(proto, text):
        nonlocal anchor
        el = copy.deepcopy(proto)
        _fill_paragraph(el, text, None)
        anchor.addnext(el)
        anchor = el
        return el

    threats = m.get("threats") or {}
    if not order:
        put(count, f"No threats were detected from {m.get('period_from', 'N/A')} to {m.get('period_to', 'N/A')}."
            if m.get("period_from") else "No detection log was provided.")
    for ttype in order:
        info = threats[ttype]
        put(head, heading(ttype))
        put(count, count_line(ttype, info))
        for title, items, vertical in charts(ttype, info):
            png = dark_pie_png(title, items) if vertical is None else dark_bar_png(title, items, vertical=vertical)
            if not png:
                continue
            el = copy.deepcopy(pic)
            for r in el.findall(qn("w:r")):
                el.remove(r)
            anchor.addnext(el)
            anchor = el
            Paragraph(el, doc._body).add_run().add_picture(io.BytesIO(png), width=CHART_WIDTH)
        for line in action_lines(ttype, info):
            put(action, line)
    for p in (head, count, pic, action):
        body.remove(p)
