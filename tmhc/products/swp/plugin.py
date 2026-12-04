"""Server & Workload Protection (Vision One SWP / Deep Security): this product's part of the pipeline.

Rule pack "swp" (rules.yaml), screenshot reading (ocr.yaml), templates in this folder.
"""
from __future__ import annotations

from pathlib import Path

from . import derive as _derive
from .deck import build_deck  # noqa: F401  - Product Efficacy slides
from .exports import load_exports  # noqa: F401  - Computers.csv, policy XML, common objects
from .report import findings, report_mapping  # noqa: F401  - summary bullets, licence / chart tokens

__all__ = ["build_deck", "check_logs", "derive", "findings", "load_exports", "report_mapping"]


def derive(hc, rules) -> None:
    _derive.derive(hc)
    _derive.check_console_versions(hc)


def check_logs(names: list[str]) -> list[str]:
    """Website: what the uploaded logs zip will give."""
    base = [Path(n).name.lower() for n in names]
    xml = [n for n in names if n.lower().endswith(".xml")]
    notes = ["ok: Computers.csv found" if any(b.startswith("computers") and b.endswith(".csv") for b in base) else
             "warning: no Computers.csv - agent counts and module states will be missing",
             f"ok: {len(xml)} policy .xml export(s) found" if xml else
             "warning: no policy .xml export - only screenshots will be used for policy rows"]
    for label, key in (("Intrusion Prevention events", "intrusion_prevention"),
                       ("Log Inspection events", "log_inspection")):
        notes.append(f"ok: {label} found" if any(key in b for b in base) else
                     f"note: no {label} CSV - that presentation slide is left out")
    return notes
