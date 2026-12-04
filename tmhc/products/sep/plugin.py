"""Standard Endpoint Protection (Apex One SaaS): this product's part of the pipeline.

Rule pack "apexone_sep" (rules.yaml), screenshot reading (ocr.yaml), templates in this folder.
"""
from __future__ import annotations

from pathlib import Path

from .deck import build_deck  # noqa: F401  - Product Efficacy slides
from .exports import load_exports  # noqa: F401  - policy export, agent list, log exports
from .report import findings  # noqa: F401  - executive-summary bullets

__all__ = ["build_deck", "check_logs", "findings", "load_exports"]


def check_logs(names: list[str]) -> list[str]:
    """Website: what the uploaded logs zip will give."""
    pol = [n for n in names if n.lower().endswith(".cmpolicy")]
    agents = [n for n in names if "agent list" in n.lower()]
    return [f"ok: policy export found ({Path(pol[0]).stem[:70]})" if pol else
            "warning: no .cmpolicy policy export in the zip - policy rows will be 'Not captured'",
            "ok: Apex One agent list found" if agents else
            "warning: no 'Apex One Security Agent List' CSV - agent counts will be missing"]
