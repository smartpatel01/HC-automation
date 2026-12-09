"""Cloud Email Gateway Protection: executive summary, gap table and detections,
written as in the analysts' Nov 2026 reports."""
from __future__ import annotations

import re

from tmhc.models import Gap, HealthCheck
from tmhc.render.docx_report import _headline, fill_gap_table

from . import exports as cegp_exports

GROUPS = (("ib", "Inbound Protection:"), ("ob", "Outbound Protection:"))
EXEC_SKIP = ("cegp.adm.continuity",)        # in the gap table, not in the summary (as the analysts do)
DBA = {"cegp.ib.spf": "SPF", "cegp.ib.dkim": "DKIM Verification", "cegp.ib.dmarc": "DMARC"}


def _group(key: str | None) -> str:
    m = re.match(r"^cegp\.(ib|ob)\.", key or "")
    return m.group(1) if m else ""


def grouped_gaps(hc: HealthCheck) -> list[Gap]:
    """General gaps, then "Inbound Protection:" and "Outbound Protection:" blocks."""
    gaps = [g for g in hc.gaps_server + hc.gaps_policy if not g.heading]
    order = {id(g): i for i, g in enumerate(gaps)}

    def ranked(items):
        return sorted(items, key=lambda g: (g.rank, order[id(g)]))
    out = ranked([g for g in gaps if not _group(g.key)])
    for gid, title in GROUPS:
        part = ranked([g for g in gaps if _group(g.key) == gid])
        if part:
            out.append(Gap(text=title, heading=True))
            out.extend(part)
    return out


def _join(names: list[str]) -> str:
    bold = [f"**{n}**" for n in names]
    return bold[0] if len(bold) == 1 else ", ".join(bold[:-1]) + " and " + bold[-1]


def _dba_lines(hc: HealthCheck) -> list[str]:
    """SPF / DKIM / DMARC with "Do not intercept" actions, in one or two lines."""
    full, some, default = [], [], []
    for key, name in DBA.items():
        f = hc.get(key)
        d = (f.display if f is not None else "").lower()
        if "do not intercept" in d:
            (some if "quarantine" in d else full).append(name)
        if d.startswith("default"):
            default.append(name)
    lines = []
    if full:
        lines.append(f"{_join(full)} is configured with action **Do not intercept messages**.")
    if some:
        lines.append(f"{_join(some)} some actions are configured with **Do not intercept messages**.")
    dflt_dni = [n for n in default if n in full]
    if dflt_dni:
        lines.append(f"{_join(dflt_dni)} having default configuration with action **Do not intercept messages**.")
    elif default:
        lines.append(f"{_join(default)} having default configuration.")
    return lines


SHORT_LINES = {
    "cegp.ib.spam.hpd": "**High Profile Domains** are not configured.",
    "cegp.ob.dkim": "**DKIM** is not configured.",
    "cegp.ob.cf": "**Content Filtering** Policy is disabled.",
}


def findings(hc: HealthCheck) -> list[str]:
    """Executive summary: licence, then the gaps per group ("## " = group heading, "\\t" = sub-bullet)."""
    m, f = hc.metrics, hc.get
    out: list[str] = []
    exp, seats, prod = f("license.expiry"), f("license.seats"), f("license.product")
    name = (prod.display if prod is not None else "") or "Email and Collaboration Security"
    units = f" with **{seats.display}** units" if seats is not None and seats.display else ""
    if exp is not None:
        expired = any(r.key == "license.expiry" and r.status.value in ("concern", "critical")
                      for r in hc.rows_server)
        out.append(f"**TrendAI {name}** license{units} expired on **{m.get('license_long') or exp.display}**."
                   if expired else
                   f"**TrendAI {name}** License{units} and is valid till **{m.get('license_short') or exp.display}**.")
    credits = f("cegp.credits")
    if credits is not None and str(credits.display).strip():
        pct = str(credits.display).strip().rstrip("%")
        out.append(f"Email Security is currently using TrendAI Flex Credits, of which only **{pct}%** credits "
                   f"remain. It is recommended to contact your account manager to ensure license compliance.")
    blocks: dict[str, list[str]] = {}
    current = None
    for g in grouped_gaps(hc):
        if g.heading:
            current = g.text
            continue
        if g.key in EXEC_SKIP or g.key in DBA:      # domain authentication: summed up once below
            continue
        line = SHORT_LINES.get(g.key) or _headline(g.text)
        if current is None:
            out.append(line)
        else:
            blocks.setdefault(current, []).append(line)
    dba = _dba_lines(hc)
    if dba:
        blocks["Inbound Protection:"] = dba + blocks.get("Inbound Protection:", [])
    for _, title in GROUPS:
        if blocks.get(title):
            out.append(f"## **{title}**")
            out.extend("\t" + x for x in blocks[title])
    return out


def fill_gaps(doc, hc: HealthCheck) -> None:
    from ..cecp.report import write_detections
    fill_gap_table(doc, "{{SERVER_GAPS}}", grouped_gaps(hc))
    m = hc.metrics
    write_detections(doc, hc, overall_marker="Email Threat Detection",
                     overall_title=f"Threat Detection in {m.get('month_year', '')}".strip(),
                     order=cegp_exports.section_order(m.get("threats") or {}),
                     charts=cegp_exports.threat_charts,
                     count_line=lambda t, i: cegp_exports.count_sentence(t, i, m),
                     action_lines=cegp_exports.action_lines)
