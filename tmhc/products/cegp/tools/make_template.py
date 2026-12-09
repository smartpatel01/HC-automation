"""Build the CEGP report template from an analyst's finished CEGP report.

    python tmhc/products/cegp/tools/make_template.py FINISHED_CEGP_REPORT.docx \
        tmhc/products/cegp/report_template.docx \
        --client "Acme Corporation Limited" --owner "Account Owner Name" --by "Analyst" \
        --approved "Approver" --quarter "Q4 2026" --report-date 02/12/2026 --check-date "16 Nov 2026" \
        --domain acme.com --forbid acme

On top of tools/make_template.py (row-for-row overview table, gap table with
"Inbound Protection:" heading rows, client strings -> placeholders) this:

* keeps three paragraph styles in the executive summary cell: plain bullet
  ({{EXEC_FINDING}}), group heading ({{EXEC_HEAD}}, "Inbound Protection:")
  and sub-bullet ({{EXEC_SUB}});
* rewrites the detections intro and turns the first "<threat> Detections"
  block into prototypes ({{THREAT_HEADING}} / {{THREAT_COUNT}} / {{THREAT_PIC}}
  / {{THREAT_ACTION}}); the other blocks are removed;
* swaps the overall detection chart for a neutral placeholder;
* refuses to save if any --forbid word is still present anywhere.
"""
from __future__ import annotations

import argparse
import copy
import sys
import tempfile
from pathlib import Path

import docx
from docx.oxml.ns import qn

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))                    # tools/make_template.py
import make_template  # noqa: E402
from tmhc.render.docx_utils import _fill_paragraph  # noqa: E402

import importlib.util  # noqa: E402

_spec = importlib.util.spec_from_file_location("cecp_make_template",
                                               ROOT / "tmhc" / "products" / "cecp" / "tools" / "make_template.py")
cecp_tool = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cecp_tool)


def _ptext(p) -> str:
    return "".join(t.text or "" for t in p.iter(qn("w:t"))).strip()


def post_process(src: Path, tmpl: Path) -> None:
    orig = docx.Document(str(src))
    doc = docx.Document(str(tmpl))

    # ---- executive summary: plain / heading / sub-bullet prototypes ---------------
    exec_tbl = next((t for t in doc.tables if "{{EXEC_FINDING}}" in t._tbl.xml), None)
    o_tbl = next((t for t in orig.tables
                  if make_template.header_text(t).startswith(("Product | Findings", "Products | Findings"))), None)
    if exec_tbl is not None and o_tbl is not None:
        paras = o_tbl._tbl.findall(qn("w:tr"))[1].findall(qn("w:tc"))[-1].findall(qn("w:p"))

        def num(p):
            el = p.find(".//" + qn("w:numPr"))
            if el is None:
                return None, None
            ni, il = el.find(qn("w:numId")), el.find(qn("w:ilvl"))
            return (ni.get(qn("w:val")) if ni is not None else None, il.get(qn("w:val")) if il is not None else "0")
        first = num(paras[0])[0]
        head = next((p for p in paras if num(p)[0] not in (None, first) and num(p)[1] == "0"), None)
        sub = next((p for p in paras if num(p)[0] not in (None, first) and num(p)[1] != "0"), None)
        cell = exec_tbl._tbl.findall(qn("w:tr"))[1].findall(qn("w:tc"))[-1]
        last = cell.findall(qn("w:p"))[-1]
        for proto, token in ((head, "{{EXEC_HEAD}}"), (sub, "{{EXEC_SUB}}")):
            if proto is not None:
                el = copy.deepcopy(proto)
                _fill_paragraph(el, token, None)
                last.addnext(el)
                last = el

    # ---- detections section ------------------------------------------------------
    body = doc.element.body
    paras = [el for el in body.iterchildren() if el.tag == qn("w:p")]
    texts = [_ptext(p) for p in paras]

    def idx(pred, start=0):
        for i in range(start, len(paras)):
            if pred(texts[i]):
                return i
        return None

    i_logs = idx(lambda t: t.startswith("We have Generated the Logs"))
    if i_logs is not None:
        _fill_paragraph(paras[i_logs], "We have Generated the Logs from {{m.period_from}} to {{m.period_to}}.", None)
    i_tot = idx(lambda t: t.startswith("We exported the logs for the month"))
    if i_tot is not None:
        _fill_paragraph(paras[i_tot], "We exported the logs for the month of {{m.month_name}}, and there was a "
                                      "total of **{{m.total_detections_text}}** detections.", None)
    i_end = idx(lambda t: t == "Trend Vision One", (i_tot or 0))
    if i_tot is not None and i_end is not None:
        i_head = idx(lambda t: t.endswith("Detections"), i_tot + 1)
        block = paras[i_head:i_end]
        count_p = block[1]
        pics = [p for p in block[2:] if p.find(".//" + qn("w:drawing")) is not None]
        # the closing line as a bullet (the analysts mostly use the bulleted style)
        actions = [p for p in block[2:] if p.find(".//" + qn("w:drawing")) is None
                   and _ptext(p).startswith(("All the detections", "The detections"))]
        def style(p):
            el = p.find(qn("w:pPr") + "/" + qn("w:pStyle"))
            return el.get(qn("w:val")) if el is not None else ""
        bullet = [p for p in actions if style(p) == "ListParagraph" or p.find(".//" + qn("w:numPr")) is not None]
        action_p = (bullet or actions)[0]
        _fill_paragraph(block[0], "{{THREAT_HEADING}}", None)
        _fill_paragraph(count_p, "{{THREAT_COUNT}}", None)
        pic = pics[0]
        for r in pic.findall(qn("w:r")):
            pic.remove(r)
        _fill_paragraph(pic, "{{THREAT_PIC}}", None)
        _fill_paragraph(action_p, "{{THREAT_ACTION}}", None)
        keep = {id(block[0]), id(count_p), id(pic), id(action_p)}
        for p in block:
            if id(p) not in keep and not (p is block[-1] and not _ptext(p)):
                body.remove(p)                      # (a trailing blank paragraph stays)

    # ---- the overall chart: neutral placeholder (it shows the client's numbers) ----
    blank = cecp_tool._placeholder_png()
    for el in body.iter(qn("a:blip")):
        p = el
        while p is not None and p.tag != qn("w:p"):
            p = p.getparent()
        prev = p.getprevious() if p is not None else None
        if prev is not None and _ptext(prev).startswith("Email Threat Detection"):
            part = doc.part.related_parts.get(el.get(qn("r:embed")))
            if part is not None:
                part._blob = blank
    from tmhc.render.docx_utils import drop_unused_media
    drop_unused_media(doc)              # charts of the removed blocks
    doc.save(str(tmpl))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("report", type=Path)
    ap.add_argument("out", type=Path)
    for opt in ("--client", "--owner", "--by", "--approved", "--quarter", "--report-date", "--check-date", "--domain"):
        ap.add_argument(opt, required=True)
    ap.add_argument("--forbid", action="append", default=[], help="word that must not survive (repeatable)")
    a = ap.parse_args()
    rep = {a.client: "client_name", a.owner: "account_owner", a.by: "prepared_by", a.approved: "approved_by",
           a.quarter: "quarter", a.report_date: "report_date", a.check_date: "check_date_short",
           a.domain: "m.domain"}
    rep = dict(sorted(rep.items(), key=lambda kv: -len(kv[0])))
    import yaml
    row_map = yaml.safe_load((Path(__file__).parent / "row_map.yaml").read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory() as tmp:
        mid = Path(tmp) / "t.docx"
        make_template.build(a.report, mid, rep, row_map)
        post_process(a.report, mid)
        words = a.forbid + [a.client.split()[0], a.owner.split()[0], a.by.split()[0], a.approved.split()[0],
                            a.domain.split(".")[0]]
        hits = cecp_tool.forbid_scan(mid, words)
        if hits:
            raise SystemExit(f"client strings still present, template not saved: {sorted(set(hits))}")
        a.out.parent.mkdir(parents=True, exist_ok=True)
        a.out.write_bytes(mid.read_bytes())
    print(f"template written: {a.out}")


if __name__ == "__main__":
    main()
