"""The settings tables of a product's report template, in report order.

The website's settings page is laid out like the report: one card per settings
table of report_template.docx (title, section rows, Component | Trend
Recommended | Deployed), so filling it in follows the report row for row.
Rows are found by their ``{{=key}}`` token.
"""
from __future__ import annotations

import functools
import re
from pathlib import Path

TOKEN = re.compile(r"\{\{=([\w.]+)\}\}")
ANY_TOKEN = re.compile(r"\{\{[^}]*\}\}")


def _text(el) -> str:
    from docx.oxml.ns import qn
    paras = []
    for p in el.iter(qn("w:p")):
        t = "".join(x.text or "" for x in p.iter(qn("w:t"))).strip()
        if t:
            paras.append(t)
    return "\n".join(paras)


@functools.lru_cache(maxsize=16)
def _load(path: str, mtime: float) -> list[dict]:
    import docx
    from docx.oxml.ns import qn
    doc = docx.Document(path)
    out: list[dict] = []
    before = ""
    for el in doc.element.body.iterchildren():
        if el.tag == qn("w:p"):
            t = _text(el)
            if t:
                before = t
            continue
        if el.tag != qn("w:tbl") or not TOKEN.search(el.xml):
            continue
        nxt = el.getnext()
        caption = _text(nxt) if nxt is not None and nxt.tag == qn("w:p") else ""
        rows: list[dict] = []
        last_comp = ""
        for tr in el.findall(qn("w:tr"))[1:]:                 # [0] = header row
            tcs = tr.findall(qn("w:tc"))
            texts = [_text(tc) for tc in tcs]
            key_cell = next((i for i, tc in enumerate(tcs) if TOKEN.search(tc.xml)), None)
            if key_cell is None:
                label = " / ".join(dict.fromkeys(ANY_TOKEN.sub("", t).strip() for t in texts if t.strip()))
                if label:
                    raw = " / ".join(dict.fromkeys(t.strip() for t in texts if t.strip()))
                    rows.append({"kind": "head", "text": label, "raw": raw})
                    last_comp = ""
                continue
            key = TOKEN.search(tcs[key_cell].xml).group(1)
            comp = ANY_TOKEN.sub("", texts[0]).strip() if key_cell > 0 else ""
            merged = not comp and key_cell > 1
            if comp:
                last_comp = comp
            rec_raw = texts[key_cell - 1].strip() if key_cell >= 2 else ""
            rec = ANY_TOKEN.sub("", rec_raw).strip()
            rows.append({"kind": "row", "key": key, "component": comp or last_comp, "sub": merged,
                         "recommended": rec, "rec_raw": rec_raw})
        out.append({"title": before, "caption": caption, "rows": rows})
    return out


def tables(template: Path, services: list[str] | None = None) -> list[dict]:
    """[{title, caption, svc, rows: [{kind: head, text} | {kind: row, key, component, sub,
    recommended}]}] - ``svc``: the service a table belongs to (CECP), from its keys."""
    template = Path(template)
    if not template.exists():
        return []
    out = []
    for t in _load(str(template), template.stat().st_mtime):
        keys = [r["key"] for r in t["rows"] if r["kind"] == "row"]
        prefixes = {k.split(".", 1)[0] for k in keys}
        svc = next(iter(prefixes)) if services and len(prefixes) == 1 and next(iter(prefixes)) in services else None
        out.append({**t, "svc": svc})
    return out
