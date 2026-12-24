"""Cloud Email and Collaboration Protection (formerly Cloud App Security): this product's part of the pipeline.

Rule pack "cecp" (rules.yaml) - one policy table per service the client has (services.py,
picked with the service buttons on the website) - screenshot reading (ocr.yaml),
templates in this folder (tools/add_service_tables.py makes the extra service tables).
"""
from __future__ import annotations

from pathlib import Path

from . import derive as _derive
from .deck import build_deck  # noqa: F401  - Product Efficacy slides
from .exports import load_exports  # noqa: F401  - detection log, monthly report PDF
from .report import GAP_HEADER, drop_unselected_services, fill_detections, findings, single_policy_gaps  # noqa: F401
from ...models import Status
from ...render.docx_report import fill_gap_table
from docx.oxml.ns import qn

from ...render.docx_utils import find_table_with

__all__ = ["build_deck", "check_logs", "derive", "fill_gaps", "findings", "load_exports", "prepare_report", "report_mapping"]


def derive(hc, rules) -> None:
    hc.metrics["scope_ids"] = [sc["id"] for sc in (rules.get("policy") or {}).get("scopes", [])]
    _derive.derive(hc)


def prepare_report(doc, hc) -> None:
    """Keep the selected service tables and show Email Reporting when reviewed."""
    if hc.metrics.get("policy_scope_ids"):
        drop_unselected_services(doc, hc.metrics["policy_scope_ids"])
    if any(row.key == "cecp.email_reporting" and row.status != Status.UNKNOWN
           for row in hc.rows_server):
        return
    token = "{{=cecp.email_reporting}}"
    overview = find_table_with(doc, token)
    if overview is not None:
        for row in overview.rows:
            if any(cell.text.strip() == token for cell in row.cells):
                overview._tbl.remove(row._tr)
                break


def fill_gaps(doc, hc) -> None:
    """One gap table: global gaps, then per policy - and the detection charts."""
    label, gaps = single_policy_gaps(hc.gaps_server + hc.gaps_policy)
    if label:
        table = find_table_with(doc, "{{SERVER_GAPS}}")
        if table is not None:
            for t in table.rows[0].cells[-1]._tc.iter(qn("w:t")):
                if GAP_HEADER in (t.text or ""):
                    t.text = t.text.replace(GAP_HEADER, f"{GAP_HEADER}: {label}", 1)
                    break
    fill_gap_table(doc, "{{SERVER_GAPS}}", gaps)
    fill_detections(doc, hc)


def report_mapping(doc, hc, mapping: dict) -> None:
    for k in ("period_from", "period_to", "month_abbr", "month_name", "total_scans_text",
              "threats_total_text"):                                                # no logs: "N/A"
        mapping["{{m." + k + "}}"] = "N/A"


def check_logs(names: list[str]) -> list[str]:
    """Website: what the uploaded logs zip will give."""
    csvs = [n for n in names if n.lower().endswith(".csv")]
    pdfs = [n for n in names if n.lower().endswith(".pdf")]
    found = ", ".join(Path(n).name for n in csvs[:4]) + (" ..." if len(csvs) > 4 else "")
    return [f"ok: detection log{'s' if len(csvs) > 1 else ''} found ({found})" if csvs else
            "warning: no detection log CSV (result.csv) - the detection charts will be missing",
            f"ok: monthly report PDF found ({Path(pdfs[0]).name[:60]})" if pdfs else
            "note: no monthly report PDF - total items scanned and the scan panel will be missing"]
