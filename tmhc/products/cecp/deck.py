"""Cloud Email and Collaboration Protection: slides of the Product Efficacy presentation."""
from __future__ import annotations

import copy
from pathlib import Path
from typing import Optional

from pptx.oxml.ns import qn

from tmhc.models import HealthCheck
from tmhc.render.pptx_report import (
    Deck, _cell_text, _fill_para, _gap_cost, _paginate, _replace_picture, _shape, _table_rows, _text, _title,
    _title_slide, bar_chart, pie_chart
)


def _centre(slide, name: str, deck: Deck) -> None:
    """Move a picture placeholder to the middle of the slide."""
    sh = _shape(slide, name)
    if sh is not None:
        sh.left = int((deck.prs.slide_width - sh.width) / 2)


def _exec_slide_levels(deck: Deck, label: str, findings: list[str]) -> None:
    """Executive summary whose cell has a main ("Ø") and a sub ("o") bullet prototype;
    lines starting with a tab use the sub bullet."""
    s = deck.new("exec")
    for sh in s.shapes:
        if not sh.has_table:
            continue
        t = sh.table
        _cell_text(t.cell(1, 0), label)
        tf = t.cell(1, 1).text_frame
        paras = [p._p for p in tf.paragraphs]
        sub = next((p for p in paras if "{{EXEC_SUB}}" in "".join(x.text or "" for x in p.iter(qn("a:t")))), None)
        main = paras[0]
        protos = (copy.deepcopy(main), copy.deepcopy(sub if sub is not None else main))
        body = main.getparent()
        for p in paras:
            body.remove(p)
        for line in findings or ["No findings."]:
            line = line[3:] if line.startswith("## ") else line         # group heading: a main bullet
            p = copy.deepcopy(protos[1] if line.startswith("\t") else protos[0])
            _fill_para(p, line.lstrip("\t"))
            body.append(p)


def _picture_at(slide, placeholder: str, png: bytes) -> bool:
    import io
    geom = _replace_picture(slide, placeholder)
    if geom is None:
        return False
    slide.shapes.add_picture(io.BytesIO(png), *geom)
    return True


def _chart(slide, placeholder: str, title: str, items, vertical) -> None:
    if vertical is None:
        pie_chart(slide, placeholder, title, items)
    else:
        bar_chart(slide, placeholder, title, items)


def _grouped_findings_slides(deck: Deck, gaps, name_single_policy: bool = True) -> None:
    """One table: gap rows with sub-heading rows; a heading is repeated when its
    gaps continue on the next slide."""
    from .report import GAP_HEADER, single_policy_gaps
    label, gaps = single_policy_gaps(list(gaps)) if name_single_policy else (None, list(gaps))
    items = [("heading" if g.heading else "findings", g.text) for g in gaps]
    if not items:
        return
    if label:                                     # one policy: named once, on top
        items.insert(0, ("heading", f"{GAP_HEADER}: {label}"))
    pages = _paginate(items, 20, lambda it: 1 if it[0] == "heading" else _gap_cost(it[1]))
    for i in range(len(pages) - 1):               # never end a slide with a lone sub-heading
        while pages[i] and pages[i][-1][0] == "heading":
            pages[i + 1].insert(0, pages[i].pop())
    current = None
    for page in [p for p in pages if p]:
        if page[0][0] != "heading" and current:
            page = [("heading", current)] + page
        for k, t in page:
            if k == "heading":
                current = t
        s = deck.new("grouped_findings")
        _title(s, "Findings & Recommendations")
        for sh in s.shapes:
            if sh.has_table:
                _table_rows(sh.table, [(k, [t]) for k, t in page])


def build_deck(deck: Deck, hc: HealthCheck, logs: Optional[Path], product: str) -> None:
    from . import exports as cecp_exports
    from .report import section_order
    from .report import findings as cecp_findings
    from .report import threat_chart_title, threat_charts
    m = hc.metrics
    _title_slide(deck, product)
    if "static" in deck.protos:
        deck.new("static")
    _exec_slide_levels(deck, "TrendAI Cloud Email and Collaboration Protection", cecp_findings(hc))

    s = deck.new("totals")
    _title(s, "Total Scans and Detections")
    # only the overall threat chart, centred (the analysts leave the PDF's scan panel out)
    _replace_picture(s, "CHART_1")
    counts = sorted((m.get("threat_counts") or {}).items(), key=lambda kv: -kv[1])
    if counts:
        _centre(s, "CHART_2", deck)
        bar_chart(s, "CHART_2", threat_chart_title(m), counts)
    else:
        _replace_picture(s, "CHART_2")
    lines = []
    if m.get("period_from"):
        lines.append(f"We collected logs from {m['period_from']} to {m['period_to']}.")
    if m.get("total_scans"):
        lines.append(f"The total number of Items scanned (Files/Chats/Records/Emails) in the "
                     f"**{m.get('month_name', '')}** Month is **{m['total_scans_text']}** and "
                     f"**{m.get('threats_total_text', '0')}** threats were detected.")
    _text(s, lines or ["No detection logs were provided."])

    threats = m.get("threats") or {}
    for ttype in section_order(threats):
        info = threats[ttype]
        charts = threat_charts(ttype, info)
        count = cecp_exports.count_sentence(ttype, info, m)
        action = cecp_exports.action_sentence(ttype, info)
        if not charts:
            continue
        first, rest = (charts[:2], charts[2:]) if len(charts) != 2 else (charts, [])
        kind = "two_charts" if len(first) == 2 else "one_chart"
        s = deck.new(kind)
        _title(s, f"{ttype} Detections:")
        for i, (title, items, vertical) in enumerate(first, 1):
            _chart(s, f"CHART_{i}", title, items, vertical)
        _text(s, [count] + ([action] if action and not rest else []))
        for title, items, vertical in rest:
            s = deck.new("one_chart")
            _title(s, f"{ttype} Detections:")
            _chart(s, "CHART_1", title, items, vertical)
            _text(s, [action] if action else [count])

    _grouped_findings_slides(deck, list(hc.gaps_server) + list(hc.gaps_policy))
    deck.new("end")
