"""Product Efficacy presentation (PowerPoint), built from the same data as the Word report.

The deck follows the analysts' Product Efficacy decks slide for slide:

    SEP  title, executive summary, agent version & platform, one or two
         slides per detection type (Virus/Malware, Spyware/Grayware, Web
         Reputation, Device Control, C&C Callback, Behaviour Monitoring),
         findings & recommendations, policy findings, thank you.
    SWP  title, executive summary, agent version & platform, security update
         status, Log Inspection (charts + rule table), Intrusion Prevention
         (charts + top CVE rule), findings & recommendations, policy findings
         (In Both / <policy> only), thank you.

Charts are native PowerPoint charts (editable, in the analysts' dark style);
detection slides are left out when the export for them is missing or empty.
The client logo uploaded on the website (logo.png / .jpg in the client's
folder) goes on the title slide; without one the grey placeholder stays.
"""
from __future__ import annotations

import copy
import datetime as dt
import re
from collections import Counter
from pathlib import Path
from typing import Optional

from lxml import etree
from pptx import Presentation
from pptx.chart.data import CategoryChartData
from pptx.dml.color import RGBColor
from pptx.enum.chart import XL_CHART_TYPE, XL_LABEL_POSITION, XL_LEGEND_POSITION
from pptx.oxml.ns import qn
from pptx.table import _Cell
from pptx.util import Pt

from ..models import HealthCheck

BG = "404040"
BAR = "146182"
PIE_CYCLE = ["146182", "ED7D31", "808080", "FFC000", "5B9BD5", "70AD47", "A5A5A5", "9E480E"]
WHITE = RGBColor(0xFF, 0xFF, 0xFF)


# --------------------------------------------------------------------------
# small helpers
# --------------------------------------------------------------------------
def _short_date(hc: HealthCheck) -> str:
    try:
        d = dt.date.fromisoformat(hc.check_date)
    except (TypeError, ValueError):
        return hc.check_date_display or ""
    n = d.day
    suf = "th" if 11 <= n % 100 <= 13 else {1: "st", 2: "nd", 3: "rd"}.get(n % 10, "th")
    return f"{n}{suf} {d.strftime('%b %Y')}"


def _join(items: list[str], bold: bool = True) -> str:
    items = [f"**{x}**" if bold else x for x in items]
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + " and " + items[-1]


def _trunc(s: str, n: int = 34) -> str:
    s = str(s)
    return s if len(s) <= n else s[: n - 3] + "..."


def _read_rows(path: Optional[Path]) -> list[dict]:
    if not path:
        return []
    from ..sources.v1logs import read_table
    try:
        return read_table(path)
    except Exception:
        return []


def _find(folder: Optional[Path], *patterns: str) -> Optional[Path]:
    if not folder or not folder.exists():
        return None
    for pat in patterns:
        hits = sorted(p for p in folder.rglob("*") if p.is_file() and re.search(pat, p.name, re.I))
        if hits:
            return hits[0]
    return None


# --------------------------------------------------------------------------
# slide cloning
# --------------------------------------------------------------------------
class Deck:
    def __init__(self, template: Path):
        self.prs = Presentation(str(template))
        kw = self.prs.core_properties.keywords or ""
        kinds = kw.split(":")[-1].split(",") if kw.startswith("tmhc-efficacy") else []
        self.protos = {k: s for k, s in zip(kinds, list(self.prs.slides))}
        self.proto_ids = [s.slide_id for s in self.prs.slides]
        self.out: list = []

    def new(self, kind: str):
        src = self.protos[kind]
        slide = self.prs.slides.add_slide(src.slide_layout)
        for ph in list(slide.placeholders):
            ph._element.getparent().remove(ph._element)
        for el in src.shapes._spTree.iterchildren():
            if el.tag in (qn("p:nvGrpSpPr"), qn("p:grpSpPr")):
                continue
            new_el = copy.deepcopy(el)
            # every relationship reference (pictures, SVG "graphics", links) must point at
            # a relationship of the new slide
            for node in new_el.iter():
                for attr in (qn("r:embed"), qn("r:link"), qn("r:id")):
                    rid = node.get(attr)
                    if rid and rid in src.part.rels:
                        rel = src.part.rels[rid]
                        if rel.is_external:
                            node.set(attr, slide.part.relate_to(rel.target_ref, rel.reltype, is_external=True))
                        else:
                            node.set(attr, slide.part.relate_to(rel._target, rel.reltype))
            slide.shapes._spTree.append(new_el)
        self.out.append(slide)
        return slide

    def finish(self, path: Path) -> Path:
        lst = self.prs.slides._sldIdLst
        for sld in list(lst):
            if int(sld.get("id")) in self.proto_ids:
                self.prs.part.drop_rel(sld.rId)
                lst.remove(sld)
        path.parent.mkdir(parents=True, exist_ok=True)
        self.prs.save(str(path))
        return path


def _shape(slide, name: str):
    return next((s for s in slide.shapes if s.name == name), None)


def _title(slide, text: str) -> None:
    """Set the slide title; a vertical tab (\v) is a line break, as in the decks."""
    for s in slide.shapes:
        if s.is_placeholder and s.has_text_frame:
            p = s.text_frame.paragraphs[0]
            if not p.runs:
                p.add_run()
            first = p.runs[0]._r
            for r in list(p._p):
                if r is not first and r.tag in (qn("a:r"), qn("a:br")):
                    p._p.remove(r)
            parts = text.split("\v")
            first.find(qn("a:t")).text = parts[0]
            prev = first
            for part in parts[1:]:
                br = etree.SubElement(p._p, qn("a:br"))
                rpr = first.find(qn("a:rPr"))
                if rpr is not None:
                    br.append(copy.deepcopy(rpr))
                prev.addnext(br)
                prev = br
                if part:
                    r = copy.deepcopy(first)
                    r.find(qn("a:t")).text = part
                    prev.addnext(r)
                    prev = r
            for extra in list(s.text_frame.paragraphs)[1:]:
                extra._p.getparent().remove(extra._p)
            return


def _fill_para(p_el, text: str) -> None:
    """Write `text` (with **bold**) into an a:p, cloning its first run's look."""
    runs = p_el.findall(qn("a:r"))
    proto = copy.deepcopy(runs[0]) if runs else None
    for r in runs:
        p_el.remove(r)
    for fld in p_el.findall(qn("a:fld")):
        p_el.remove(fld)
    end = p_el.find(qn("a:endParaRPr"))
    parts = text.split("**")
    for i, seg in enumerate(parts):
        if not seg:
            continue
        r = copy.deepcopy(proto) if proto is not None else etree.SubElement(p_el, qn("a:r"))
        rpr = r.find(qn("a:rPr"))
        if rpr is None:
            rpr = etree.SubElement(r, qn("a:rPr"))
            r.insert(0, rpr)
        if i % 2:
            rpr.set("b", "1")
        elif "b" in rpr.attrib:
            del rpr.attrib["b"]
        t = r.find(qn("a:t"))
        if t is None:
            t = etree.SubElement(r, qn("a:t"))
        t.text = seg
        if end is not None:
            end.addprevious(r)
        else:
            p_el.append(r)


def _fill_box(shape, lines: list[str]) -> None:
    """Bullets: plain lines use the main bullet, lines starting with '- ' the sub bullet."""
    tf = shape.text_frame
    paras = [p._p for p in tf.paragraphs]
    main = next((p for p in paras if "{{MAIN}}" in "".join(t.text or "" for t in p.iter(qn("a:t")))), paras[0])
    sub = next((p for p in paras if "{{SUB}}" in "".join(t.text or "" for t in p.iter(qn("a:t")))), None)
    if sub is None:                       # derive the "o" sub-bullet from the main bullet
        sub = copy.deepcopy(main)
        ppr = sub.find(qn("a:pPr"))
        if ppr is not None:
            for el in ppr:
                if el.tag == qn("a:buFont"):
                    el.set("typeface", "Courier New")
                    for a in ("panose", "pitchFamily", "charset"):
                        el.attrib.pop(a, None)
                elif el.tag == qn("a:buChar"):
                    el.set("char", "o")
    protos = (copy.deepcopy(main), copy.deepcopy(sub))
    body = main.getparent()
    for p in paras:
        body.remove(p)
    for line in lines or [""]:
        is_sub = line.startswith("- ")
        p = copy.deepcopy(protos[1] if is_sub else protos[0])
        _fill_para(p, line[2:] if is_sub else line)
        body.append(p)


def _cell_text(cell, text: str) -> None:
    tf = cell.text_frame
    for p in list(tf.paragraphs)[1:]:
        p._p.getparent().remove(p._p)
    _fill_para(tf.paragraphs[0]._p, text)


def _cell_lines(cell, lines: list[str]) -> None:
    tf = cell.text_frame
    first = tf.paragraphs[0]._p
    for p in list(tf.paragraphs)[1:]:
        p._p.getparent().remove(p._p)
    proto = copy.deepcopy(first)
    _fill_para(first, lines[0] if lines else "")
    prev = first
    for line in lines[1:]:
        p = copy.deepcopy(proto)
        _fill_para(p, line)
        prev.addnext(p)
        prev = p


def _row_token(tr) -> str:
    txt = "".join(t.text or "" for t in tr.iter(qn("a:t")))
    m = re.search(r"\{\{ROW:(\w+)\}\}", txt)
    return m.group(1) if m else ""


def _table_rows(table, rows: list[tuple[str, list[str]]]) -> None:
    """Rebuild a table from its prototype rows: rows = [(style, [cell texts])]."""
    tbl = table._tbl
    protos = {}
    for tr in list(tbl.tr_lst):
        tok = _row_token(tr)
        if tok:
            protos[tok] = tr
    anchor = None
    for tr in tbl.tr_lst:
        if _row_token(tr):
            anchor = tr
            break
    if anchor is None:
        return
    anchor = anchor.getprevious()
    for style, cells in rows:
        proto = protos.get(style)
        if proto is None:
            proto = next(iter(protos.values()))
        tr = copy.deepcopy(proto)
        tcs = tr.findall(qn("a:tc"))
        for i, tc in enumerate(tcs):
            if tc.get("hMerge") or tc.get("vMerge"):
                continue
            c = _Cell(tc, table)
            if style.startswith("findings") and i == 0 and len(tcs) > 1:
                continue                                 # arrow bullet column
            idx = i - 1 if style.startswith("findings") and len(tcs) > 1 else i
            _cell_text(c, cells[idx] if idx < len(cells) else "")
        if anchor is None:
            tbl.insert(tbl.index(tbl.tr_lst[0]), tr)
        else:
            anchor.addnext(tr)
        anchor = tr
    for tr in protos.values():
        tbl.remove(tr)


# --------------------------------------------------------------------------
# charts
# --------------------------------------------------------------------------
def _dark(chart, title: str) -> None:
    cs = chart._chartSpace
    spPr = cs.find(qn("c:spPr"))
    if spPr is None:
        spPr = etree.SubElement(cs, qn("c:spPr"))
        cs.find(qn("c:chart")).addnext(spPr)
    for ch in list(spPr):
        spPr.remove(ch)
    fill = etree.SubElement(spPr, qn("a:solidFill"))
    etree.SubElement(fill, qn("a:srgbClr")).set("val", BG)
    ln = etree.SubElement(spPr, qn("a:ln"))
    etree.SubElement(ln, qn("a:noFill"))
    chart.font.color.rgb = WHITE
    chart.font.size = Pt(9)
    chart.has_title = True
    tf = chart.chart_title.text_frame
    tf.text = title
    r = tf.paragraphs[0].runs[0]
    r.font.bold, r.font.size, r.font.color.rgb = True, Pt(12), WHITE


def _replace_picture(slide, name: str):
    pic = _shape(slide, name)
    if pic is None:
        return None
    geom = (pic.left, pic.top, pic.width, pic.height)
    pic._element.getparent().remove(pic._element)
    return geom


def bar_chart(slide, placeholder: str, title: str, items: list[tuple[str, int]], n: int = 10):
    geom = _replace_picture(slide, placeholder)
    if geom is None or not items:
        return None
    items = items[:n]
    data = CategoryChartData()
    data.categories = [_trunc(k) for k, _ in reversed(items)]
    data.add_series("Count", [v for _, v in reversed(items)])
    gf = slide.shapes.add_chart(XL_CHART_TYPE.BAR_CLUSTERED, *geom, data)
    ch = gf.chart
    _dark(ch, title)
    ch.has_legend = False
    plot = ch.plots[0]
    plot.gap_width = 40
    plot.has_data_labels = True
    dl = plot.data_labels
    dl.font.bold, dl.font.size, dl.font.color.rgb = True, Pt(9), WHITE
    dl.position = XL_LABEL_POSITION.OUTSIDE_END
    ser = plot.series[0]
    ser.format.fill.solid()
    ser.format.fill.fore_color.rgb = RGBColor.from_string(BAR)
    va = ch.value_axis
    va.has_major_gridlines = True
    va.major_gridlines.format.line.color.rgb = RGBColor.from_string("595959")
    va.format.line.fill.background()
    va.tick_labels.font.color.rgb = WHITE
    ca = ch.category_axis
    ca.tick_labels.font.color.rgb = WHITE
    ca.format.line.color.rgb = RGBColor.from_string("595959")
    return ch


def pie_chart(slide, placeholder: str, title: str, items: list[tuple[str, int]], colors: dict | None = None):
    geom = _replace_picture(slide, placeholder)
    if geom is None or not items:
        return None
    data = CategoryChartData()
    data.categories = [k for k, _ in items]
    data.add_series(title, [v for _, v in items])
    gf = slide.shapes.add_chart(XL_CHART_TYPE.PIE, *geom, data)
    ch = gf.chart
    _dark(ch, title)
    ch.has_legend = True
    ch.legend.position = XL_LEGEND_POSITION.BOTTOM
    ch.legend.include_in_layout = False
    ch.legend.font.color.rgb = WHITE
    plot = ch.plots[0]
    plot.has_data_labels = True
    dl = plot.data_labels
    dl.show_percentage, dl.show_value, dl.number_format, dl.number_format_is_linked = True, False, "0%", False
    dl.font.color.rgb = WHITE
    dl.font.size = Pt(10)
    dl.position = XL_LABEL_POSITION.OUTSIDE_END
    for i, (k, _) in enumerate(items):
        pt = plot.series[0].points[i]
        pt.format.fill.solid()
        pt.format.fill.fore_color.rgb = RGBColor.from_string((colors or {}).get(k, PIE_CYCLE[i % len(PIE_CYCLE)]))
    return ch


# --------------------------------------------------------------------------
# shared slides
# --------------------------------------------------------------------------
def _title_slide(deck: Deck, product: str) -> None:
    s = deck.new("title")
    _title(s, f" Product Efficacy Check – \v{product}")


def _exec_slide(deck: Deck, label: str, findings: list[str]) -> None:
    s = deck.new("exec")
    for sh in s.shapes:
        if sh.has_table:
            t = sh.table
            _cell_text(t.cell(1, 0), label)
            _cell_lines(t.cell(1, 1), findings or ["No findings."])


def _paginate(items: list, budget: int, cost) -> list[list]:
    pages, cur, used = [], [], 0
    for it in items:
        c = cost(it)
        if cur and used + c > budget:
            pages.append(cur)
            cur, used = [], 0
        cur.append(it)
        used += c
    if cur:
        pages.append(cur)
    return pages


def _gap_cost(text: str) -> int:
    return 1 + len(text) // 105


def _findings_slides(deck: Deck, gaps) -> None:
    rows = [g.text for g in gaps if not g.heading]
    for page in _paginate(rows, 18, _gap_cost):
        s = deck.new("findings")
        _title(s, "Findings & Recommendations")
        for sh in s.shapes:
            if sh.has_table:
                _table_rows(sh.table, [("findings", [t]) for t in page])


def _policy_slides(deck: Deck, gaps, header: str, grouped: bool) -> None:
    items = [("heading" if g.heading else "findings", g.text) for g in gaps]
    if not items:
        return
    both = next((t for k, t in items if k == "heading" and t.startswith("In Both")), "")
    pages = _paginate(items, 16, lambda it: 1 if it[0] == "heading" else _gap_cost(it[1]))
    for i in range(len(pages) - 1):              # never end a slide with a lone sub-heading
        while pages[i] and pages[i][-1][0] == "heading":
            pages[i + 1].insert(0, pages[i].pop())
    for page in [p for p in pages if p]:
        s = deck.new("policy_findings")
        _title(s, "Findings & Recommendations")
        head = header
        if grouped and page[0][0] == "heading" and page[0][1].startswith("In Both"):
            head, page = f"{header} {page[0][1]}", page[1:]
        elif grouped and both:
            head = f"{header} {both}"
        rows = [("header", [head])] + [(k, [t]) for k, t in page]
        for sh in s.shapes:
            if sh.has_table:
                _table_rows(sh.table, rows)


def _text(slide, lines: list[str]) -> None:
    boxes = [sh for sh in slide.shapes if sh.has_text_frame and "{{MAIN}}" in sh.text_frame.text]
    if boxes:
        _fill_box(boxes[0], lines)


# --------------------------------------------------------------------------
# Server & Workload Protection
# --------------------------------------------------------------------------
def _top(rows: list[dict], col: str, n: int = 10) -> list[tuple[str, int]]:
    return Counter((r.get(col) or "").strip() for r in rows if (r.get(col) or "").strip()).most_common(n)


# --------------------------------------------------------------------------
# Standard Endpoint Protection
# --------------------------------------------------------------------------


# --------------------------------------------------------------------------
# Cloud Email and Collaboration Protection
# --------------------------------------------------------------------------


# --------------------------------------------------------------------------
def place_logo(deck: Deck, logo: Path) -> bool:
    """Put the client's logo in the CLIENT_LOGO box of the title slide, keeping its
    proportions and centred in the box."""
    from PIL import Image
    for slide in deck.prs.slides:
        if slide.slide_id in deck.proto_ids:            # template prototypes are dropped at the end
            continue
        box = _shape(slide, "CLIENT_LOGO")
        if box is None:
            continue
        left, top, width, height = box.left, box.top, box.width, box.height
        with Image.open(logo) as im:
            w, h = im.size
        scale = min(width / w, height / h)
        pw, ph = int(w * scale), int(h * scale)
        pic = slide.shapes.add_picture(str(logo), left + (width - pw) // 2, top + (height - ph) // 2, pw, ph)
        pic.name = "CLIENT_LOGO"
        box._element.getparent().remove(box._element)
        return True
    return False


def render_presentation(hc: HealthCheck, out_path: str | Path, short: str = "SEP",
                        logs_dir: Optional[Path] = None, product: str = "") -> Path:
    from ..products import get
    prod = get(short)
    template = prod.efficacy_template
    build = prod.hook("build_deck")
    if not template.exists() or build is None:
        raise FileNotFoundError(f"no presentation for {short}")
    deck = Deck(template)
    logs = Path(logs_dir) if logs_dir else None
    build(deck, hc, logs, product or prod.name)       # products/<product>/deck.py
    if hc.metrics.get("_logo_path"):
        try:
            place_logo(deck, Path(hc.metrics["_logo_path"]))
        except Exception as exc:                       # a bad image must not stop the deck
            hc.warnings.append(f"client logo not placed: {exc}")
    cp = deck.prs.core_properties
    cp.title = f"Product Efficacy Report - {product} - {hc.client_name}"
    cp.author = hc.prepared_by
    cp.keywords = ""
    return deck.finish(Path(out_path))
