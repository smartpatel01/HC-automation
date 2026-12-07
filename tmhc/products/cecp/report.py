"""Cloud Email and Collaboration Protection: Word report parts - executive summary, the
service tables kept for the client, and the detection charts."""
from __future__ import annotations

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
        elif k in ("asp.susp_sender", "asp.other_signals"):
            names = [n for kk, n in (("asp.susp_sender", "Suspicious Senders"),
                                     ("asp.other_signals", "Other Unusual Signals")) if kk in base]
            done.update(("asp.susp_sender", "asp.other_signals"))
            out.append("In Advanced Spam Protection " + " and ".join(f"**{n}**" for n in names) +
                       (" are disabled." if len(names) > 1 else " is disabled."))
            continue
        elif k in ("ms.ac_office", "ms.ac_other"):
            done.update(("ms.ac_office", "ms.ac_other"))
            out.append("In Malware Scanning **Active Content** detection is disabled.")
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
            out.append(f"Policy is configured for selected {'domains' if (g.key or '').startswith('ex') and not exo else 'users'} only.")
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
    dlp = f("cecp.dlp_any")
    if dlp is not None and not dlp.value:
        out.append("DLP Policies are disabled for all of the services.")
    out.extend(x for x in hc.summaries if x not in out)
    blocks: list[tuple[Gap, list[Gap]]] = []
    for g in hc.gaps_policy:
        if g.heading:
            blocks.append((g, []))
        elif blocks:
            blocks[-1][1].append(g)
    for head, gaps in blocks:
        subs = _cecp_subs(gaps, m)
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


def threat_charts(ttype: str, info: dict) -> list[tuple[str, list, bool]]:
    """(title, items, vertical) for each chart of a threat block, as in the analysts' reports."""
    charts: list[tuple[str, list, bool]] = []
    low = ttype.lower()
    if "url" in low and info.get("urls"):
        charts.append((f"URL Detected in {ttype}", info["urls"][:5], True))
    elif low.startswith("spam"):
        if info.get("senders"):
            charts.append((f"Top {len(info['senders'])} Sender in {ttype}", info["senders"], False))
        if info.get("recipients"):
            charts.append((f"Top {len(info['recipients'])} Recipient in {ttype}", info["recipients"], False))
    else:
        if info.get("senders") and low in ("phishing", "bec", "scam"):
            charts.append((f"Sender/Source of {ttype} Detection", info["senders"], False))
        if info.get("users"):
            charts.append((f"Affected User in {ttype}", info["users"], False))
    if info.get("actions"):
        charts.append(("Action", info["actions"], None))
    return charts


def _para_text(p) -> str:
    return "".join(t.text or "" for t in p.iter(qn("w:t")))


def fill_detections(doc, hc: HealthCheck) -> None:
    import io

    from docx.text.paragraph import Paragraph

    from ...render.charts import dark_bar_png, dark_pie_png
    from . import exports as cecp_exports

    m = hc.metrics
    panel = m.get("_total_panel_png")
    if panel:
        _replace_picture_after(doc, "The total number of Items scanned", panel)
    counts = sorted((m.get("threat_counts") or {}).items(), key=lambda kv: -kv[1])
    if counts:
        png = dark_bar_png(f"Threat Detected in {m.get('month_name', '')}".strip(), counts)
        if png:
            _replace_picture_after(doc, "Over-all Threat Detection summary", png)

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
    from ...render.docx_utils import _fill_paragraph

    def put(proto, text):
        nonlocal anchor
        el = copy.deepcopy(proto)
        _fill_paragraph(el, text, None)
        anchor.addnext(el)
        anchor = el
        return el

    threats = m.get("threats") or {}
    order = [t for t in THREAT_ORDER if t in threats] + [t for t in threats if t not in THREAT_ORDER]
    if not order:
        put(count, f"No threats were detected from {m.get('period_from', 'N/A')} to {m.get('period_to', 'N/A')}."
            if m.get("period_from") else "No detection log was provided.")
    for ttype in order:
        info = threats[ttype]
        put(head, f"{ttype} Detections")
        put(count, cecp_exports.count_sentence(ttype, info, m))
        for title, items, vertical in threat_charts(ttype, info):
            png = dark_pie_png(title, items) if vertical is None else dark_bar_png(title, items, vertical=vertical)
            if not png:
                continue
            el = copy.deepcopy(pic)
            for r in el.findall(qn("w:r")):
                el.remove(r)
            anchor.addnext(el)
            anchor = el
            Paragraph(el, doc._body).add_run().add_picture(io.BytesIO(png), width=CHART_WIDTH)
        line = cecp_exports.action_sentence(ttype, info)
        if line:
            put(action, line)
    for p in (head, count, pic, action):
        body.remove(p)
