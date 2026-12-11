"""Cloud Email Gateway Protection (formerly Trend Micro Email Security): this product's
part of the pipeline.

Rule pack "cegp" (rules.yaml): one overview table, read from the screenshots
(ocr.yaml) and completed on the website checklist. Logs zip: the detection log exports (CSV, often zipped again) -
exports.py. Templates in this folder (tools/make_template.py makes the report
template from an analyst's finished report).
"""
from __future__ import annotations

from pathlib import Path

from .deck import build_deck  # noqa: F401  - Product Efficacy slides
from .exports import load_exports  # noqa: F401  - detection log exports
from .report import fill_gaps, findings  # noqa: F401

__all__ = ["build_deck", "check_logs", "derive", "fill_gaps", "findings", "load_exports", "report_mapping"]


def derive(hc, rules) -> None:
    from tmhc.engine.evaluate import _to_date
    exp = hc.get("license.expiry")
    when = _to_date(exp.value) or _to_date(exp.display) if exp is not None else None
    if when:                       # summary: "expired on 05 September 2026" / "valid till 18 Jan 2029"
        hc.metrics["license_long"] = when.strftime("%d %B %Y")
        hc.metrics["license_short"] = when.strftime("%d %b %Y")


def report_mapping(doc, hc, mapping: dict) -> None:
    for k in ("period_from", "period_to", "month_name", "total_detections_text", "domain"):   # no logs
        mapping["{{m." + k + "}}"] = "N/A"


def check_logs(names: list[str]) -> list[str]:
    """Website: what the uploaded logs zip will give."""
    logs = [n for n in names if n.lower().endswith((".csv", ".csv.zip"))]
    if not logs:
        return ["warning: no detection log export (.csv or .csv.zip) in the zip - the detections section will be empty"]
    found = ", ".join(Path(n).name for n in logs[:4]) + (" ..." if len(logs) > 4 else "")
    return [f"ok: detection log{'s' if len(logs) > 1 else ''} found ({found})"]
