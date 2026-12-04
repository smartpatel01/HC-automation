"""Add the Exchange inline and Gmail / Google Workspace policy tables to the CECP report template.

    python tmhc/products/cecp/tools/add_service_tables.py tmhc/products/cecp/report_template.docx

The template made from an analyst's report (tools/make_template.py in this folder) has
the four Microsoft policy tables. This adds one table per extra service of
the rule pack - Exchange Online Inline Inbound / Outbound right after the
Exchange table; Teams Chat, Gmail, Gmail Inline Inbound / Outbound and Google Drive after
the Microsoft Teams table - in the same house style: every row is cloned
from the Teams table (header, red section row, setting row, DLP row), so the
look matches exactly, and the rows / recommended values come from
tmhc/products/cecp/rules.yaml (the "CECP All Service Table" reference).

Each block is "heading -> table -> caption"; when a report is built, the
renderer removes the blocks of services not selected for that client and
renumbers the table captions.

Run it again after changing those rows in the rule pack: blocks added by an
earlier run are replaced.
"""
from __future__ import annotations

import argparse
import copy
import sys
from pathlib import Path

import docx
from docx.oxml.ns import qn

sys.path.insert(0, str(Path(__file__).resolve().parents[4]))
from tmhc.engine.evaluate import load_rules  # noqa: E402
from tmhc.products.cecp.report import CECP_BLOCK_MARKERS, _renumber_captions  # noqa: E402
from tmhc.render.docx_utils import paragraph_text, set_cell_text  # noqa: E402

# Tables added to the template, in report order:
# id -> (heading label, heading end, caption, placed after the block of, DLP line).
# Heading = label + bold policy-name token + end, formatted like the Exchange / Teams headings.
EXTRA = {
    "exin": ("Exchange Online (Inline Mode) Inbound Policy: ", "", "Exchange Online Inline - Inbound Policy",
             "exo", "{{m.dlp_exo_line}}"),
    "exout": ("Exchange Online (Inline Mode) Outbound Policy: ", "", "Exchange Online Inline - Outbound Policy",
              "exo", "{{m.dlp_exo_line}}"),
    "tchat": ("Teams Chat \u2013 ", " :", "Teams Chat Policy", "teams", "{{m.dlp_collab_line}}"),
    "gm": ("Gmail Policy ATP: ", "", "Gmail Policy", "teams", "{{m.dlp_google_line}}"),
    "gmi": ("Gmail (Inline Mode) \u2013 Inbound Protection Policy: ", "", "Gmail Inline Inbound Policy",
            "teams", "{{m.dlp_google_line}}"),
    "gmo": ("Gmail (Inline Mode) \u2013 Outbound Protection Policy: ", "", "Gmail Inline Outbound Policy",
            "teams", "{{m.dlp_google_line}}"),
    "gdr": ("Google Drive \u2013 ", " :", "Google Drive Policy", "teams", "{{m.dlp_google_line}}"),
}
MARKERS = CECP_BLOCK_MARKERS


def _text(el) -> str:
    return "".join(t.text or "" for t in el.iter(qn("w:t")))


def _style(el) -> str:
    st = el.find(qn("w:pPr") + "/" + qn("w:pStyle"))
    return st.get(qn("w:val")) if st is not None else ""


def _block(body, marker: str):
    """(heading, table, caption) of the policy block whose heading holds `marker`."""
    els = list(body)
    for i, el in enumerate(els):
        if el.tag == qn("w:p") and marker in _text(el):
            tbl = next(e for e in els[i + 1:] if e.tag == qn("w:tbl"))
            j = els.index(tbl)
            cap = next(e for e in els[j + 1:] if e.tag == qn("w:p") and _style(e) == "Caption")
            return el, tbl, cap
    return None


def _rows(rules: dict, sid: str) -> list[tuple]:
    """('section', heading) / ('row', component, recommended, key) in report order."""
    out = []
    for g in rules["policy"]["groups"]:
        if g.get("only") and sid not in g["only"]:
            continue
        rows = [r for r in g.get("rows", []) if r.get("show", True) is not False
                and not (r.get("only") and sid not in r["only"])]
        if not rows:
            continue
        out.append(("section", g["heading"]))
        for r in rows:
            out.append(("row", r["component"], r.get("recommended", ""), r["key"].replace("{p}", sid)))
    return out


def _drop_runs_props_bookmarks(p) -> None:
    for tag in ("w:bookmarkStart", "w:bookmarkEnd"):
        for b in p.findall(".//" + qn(tag)):
            b.getparent().remove(b)


def build(template: Path, out: Path) -> list[str]:
    doc = docx.Document(str(template))
    body = doc.element.body
    rules = load_rules("cecp", scopes=list(EXTRA))

    # remove the blocks of an earlier run
    for sid in EXTRA:
        blk = _block(body, MARKERS[sid])
        if blk:
            for el in blk:
                body.remove(el)

    teams = _block(body, "{{m.teams_policy_name}}")
    if teams is None:
        raise SystemExit("no Microsoft Teams table ({{m.teams_policy_name}}) in the template")
    head_p, tbl, cap_p = teams
    trs = tbl.findall(qn("w:tr"))
    proto_head, proto_sec, proto_row, proto_dlp = trs[0], trs[1], trs[2], trs[-1]
    if "DLP" not in _text(proto_dlp):
        raise SystemExit("last row of the Teams table is not the DLP row")

    anchors = {}
    made = []
    head_runs = head_p.findall(qn("w:r"))
    plain_run = head_runs[0]
    bold_run = next(r for r in head_runs if "{{m.teams_policy_name}}" in _text(r))
    for sid, (label, end, caption, after, dlp_line) in EXTRA.items():
        if after not in anchors:
            blk = _block(body, MARKERS[after])
            if blk is None:
                raise SystemExit(f"no {after} table ({MARKERS[after]}) in the template")
            anchors[after] = blk[2]
        anchor = anchors[after]
        h = copy.deepcopy(head_p)
        _drop_runs_props_bookmarks(h)
        for r in h.findall(qn("w:r")):
            h.remove(r)
        for proto, txt in ((plain_run, label), (bold_run, "{{m.%s_policy_name}}" % sid), (bold_run, end)):
            if not txt:
                continue
            r = copy.deepcopy(proto)
            for t in r.findall(qn("w:t"))[1:]:
                r.remove(t)
            t = r.find(qn("w:t"))
            t.text = txt
            t.set("{http://www.w3.org/XML/1998/namespace}space", "preserve")
            h.append(r)

        t = copy.deepcopy(tbl)
        for tr in t.findall(qn("w:tr")):
            t.remove(tr)
        t.append(copy.deepcopy(proto_head))
        n = 0
        for item in _rows(rules, sid):
            if item[0] == "section":
                tr = copy.deepcopy(proto_sec)
                set_cell_text(tr.findall(qn("w:tc"))[0], item[1])
            else:
                _, comp, rec, key = item
                tr = copy.deepcopy(proto_row)
                tcs = tr.findall(qn("w:tc"))
                for tc, txt in zip(tcs, (comp, rec, "{{=" + key + "}}", "{{?" + key + "}}")):
                    set_cell_text(tc, txt)
                n += 1
            t.append(tr)
        dlp = copy.deepcopy(proto_dlp)
        for tnode in dlp.iter(qn("w:t")):
            if tnode.text and "{{m.dlp_" in tnode.text:
                tnode.text = dlp_line
        t.append(dlp)

        c = copy.deepcopy(cap_p)
        _drop_runs_props_bookmarks(c)
        for tnode in c.iter(qn("w:t")):
            if tnode.text and "Microsoft Teams Policy" in tnode.text:
                tnode.text = tnode.text.replace("Microsoft Teams Policy", caption)
        if caption not in paragraph_text(c) and caption not in _text(c):
            raise SystemExit("could not set the caption text")

        for el in (h, t, c):
            anchor.addnext(el)
            anchor = el
        anchors[after] = anchor
        made.append(f"{sid}: {n} rows")
    _renumber_captions(doc)
    doc.save(str(out))
    return made


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("template", type=Path)
    ap.add_argument("--out", type=Path, help="default: overwrite the template")
    a = ap.parse_args()
    for line in build(a.template, a.out or a.template):
        print(line)


if __name__ == "__main__":
    main()
