"""Product Efficacy slides for Cloud Email Gateway Protection - the same slides as
CECP: title, executive summary, the overall detection chart, two slides per
threat type (senders and recipients, then the action pie) and the findings."""
from __future__ import annotations

from pathlib import Path
from typing import Optional

from tmhc.models import HealthCheck
from tmhc.render.pptx_report import Deck, _replace_picture, _text, _title, _title_slide, bar_chart

from ..cecp.deck import _centre, _chart, _exec_slide_levels, _grouped_findings_slides
from . import exports as cegp_exports


def build_deck(deck: Deck, hc: HealthCheck, logs: Optional[Path], product: str) -> None:
    from .report import findings, grouped_gaps
    m = hc.metrics
    _title_slide(deck, product)
    if "static" in deck.protos:
        deck.new("static")
    _exec_slide_levels(deck, "TrendAI Cloud Email Gateway Protection", findings(hc))

    s = deck.new("totals")
    _title(s, "Total Scans and Detections")
    _replace_picture(s, "CHART_1")
    counts = sorted((m.get("threat_counts") or {}).items(), key=lambda kv: -kv[1])
    if counts:
        _centre(s, "CHART_2", deck)
        bar_chart(s, "CHART_2", f"Threat Detection in {m.get('month_year', '')}".strip(), counts)
    else:
        _replace_picture(s, "CHART_2")
    lines = []
    if m.get("period_from"):
        lines.append(f"We collected logs from {m['period_from']} to {m['period_to']}.")
        lines.append(f"The total number of detections in the **{m.get('month_abbr', '')}** Month was "
                     f"**{m.get('total_detections_text', '0')}**.")
    _text(s, lines or ["No detection logs were provided."])

    threats = m.get("threats") or {}
    for ttype in cegp_exports.section_order(threats):
        info = threats[ttype]
        charts = cegp_exports.threat_charts(ttype, info)
        if not charts:
            continue
        title = f"{cegp_exports.short_name(ttype) if 'BEC' in ttype else ttype} Detections:"
        count = cegp_exports.count_sentence(ttype, info, m)
        action = " ".join(cegp_exports.action_lines(ttype, info))
        first, rest = (charts[:2], charts[2:]) if len(charts) != 2 else (charts, [])
        s = deck.new("two_charts" if len(first) == 2 else "one_chart")
        _title(s, title)
        for i, (ctitle, items, vertical) in enumerate(first, 1):
            _chart(s, f"CHART_{i}", ctitle, items, vertical)
        _text(s, [count] + ([action] if action and not rest else []))
        for ctitle, items, vertical in rest:
            s = deck.new("one_chart")
            _title(s, title)
            _chart(s, "CHART_1", ctitle, items, vertical)
            _text(s, [action] if action else [count])

    _grouped_findings_slides(deck, grouped_gaps(hc), name_single_policy=False)
    deck.new("end")
