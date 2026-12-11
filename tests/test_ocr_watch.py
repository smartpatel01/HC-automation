"""OCR control detection on synthetic drawings, and the watch-folder plumbing."""
import shutil

import cv2
import numpy as np
import pytest

from tmhc import watch
from tmhc.sources import ocr

needs_tesseract = pytest.mark.skipif(shutil.which("tesseract") is None, reason="tesseract not installed")


def _page_from(img) -> ocr.Page:
    ok, buf = cv2.imencode(".png", img)
    p = ocr.Page.__new__(ocr.Page)          # skip OCR: we only test pixel analysis here
    p.img, p.name, p.words, p.lines, p.text = img, "synthetic", [], [], ""
    return p


def _canvas(dark: bool):
    bg = (21, 21, 21) if dark else (255, 255, 255)
    return np.full((60, 300, 3), bg, np.uint8)


def _label(x=60, y=24):
    return ocr.Match("label", x, y, 10, x + 120, 100, [])


@pytest.mark.parametrize("dark", [True, False])
def test_unticked_box_reads_off(dark):
    img = _canvas(dark)
    ring = (110, 110, 110) if dark else (160, 160, 160)
    cv2.rectangle(img, (40, 23), (50, 33), ring, 1)
    assert _page_from(img).control_left_of(_label())["on"] is False


def test_blue_filled_box_reads_on():
    img = _canvas(dark=True)
    cv2.rectangle(img, (40, 23), (50, 33), (215, 120, 30), -1)          # BGR blue fill
    cv2.line(img, (42, 28), (45, 31), (255, 255, 255), 1)
    assert _page_from(img).control_left_of(_label())["on"] is True


def test_classic_selected_radio_reads_on():
    img = _canvas(dark=False)
    cv2.circle(img, (45, 28), 5, (170, 170, 170), 1)
    cv2.circle(img, (45, 28), 2, (90, 90, 90), -1)
    assert _page_from(img).control_left_of(_label())["on"] is True


def test_no_control_returns_none():
    assert _page_from(_canvas(dark=False)).control_left_of(_label()) is None


def test_toggles_aggregate_to_partial():
    specs = {"fields": {}}
    per_page = [[{"key": "admin.event_notifications", "partial": {"on": 6, "off": 0, "page": "a"}}],
                [{"key": "admin.event_notifications", "partial": {"on": 4, "off": 2, "page": "b"}}]]
    res = {r["key"]: r for r in ocr.aggregate(per_page, specs)}
    assert res["admin.event_notifications"]["display"] == "Partially Enabled"


def test_derive_rule_sets_na_when_firewall_off():
    specs = {"fields": {"global.firewall_enabled": {"kind": "checkbox", "derive": [
        {"when": "False", "set": {"global.firewall_log_count": [False, "N/A"]}}]}}}
    per_page = [[{"key": "global.firewall_enabled", "value": False, "display": "Disabled", "confidence": 0.9,
                  "quote": ""},
                 {"key": "global.firewall_log_count", "value": True, "display": "Enabled", "confidence": 0.9,
                  "quote": ""}]]
    res = {r["key"]: r for r in ocr.aggregate(per_page, specs)}
    assert res["global.firewall_log_count"]["display"] == "N/A"


def test_page_dates_prefers_real_dates():
    assert ocr.page_dates("ENG 11:23 07-10-2026 and 2026-10-07, bad 31-02-2026") == ["2026-10-07", "2026-10-07"]


def test_specs_have_only_string_keys():
    # unquoted on:/off: in YAML become booleans - guard against it coming back
    specs = ocr.load_specs()
    for key, spec in specs["fields"].items():
        assert all(isinstance(k, str) for k in spec), key


@needs_tesseract
def test_real_ocr_finds_label():
    img = np.full((60, 420, 3), 255, np.uint8)
    cv2.putText(img, "Enable syslog forwarding", (60, 35), cv2.FONT_HERSHEY_SIMPLEX, 0.55, (0, 0, 0), 1, cv2.LINE_AA)
    ok, buf = cv2.imencode(".png", img)
    page = ocr.Page(buf.tobytes(), "t")
    assert page.find_all("Enable syslog forwarding", 75)


# --------------------------------------------------------------------------- watch
def test_watch_creates_profile_and_waits_for_evidence(tmp_path):
    cfg = watch.load_config(tmp_path / "config.yaml")
    folder = cfg["inbox"] / "Acme_Industries"
    folder.mkdir()
    assert watch.find_evidence(folder) == {}
    (folder / "Acme SS.docx").write_bytes(b"x")
    (folder / "logs.zip").write_bytes(b"x")
    (folder / "~$Acme SS.docx").write_bytes(b"lock")      # Word lock file must be ignored
    ev = watch.find_evidence(folder)
    assert ev == {"screenshots_docx": "Acme SS.docx", "logs": "logs.zip"}
    prof = watch.ensure_profile(folder, cfg)
    import yaml
    data = yaml.safe_load(prof.read_text())
    assert data["client_name"] == "Acme Industries"
    assert data["check_date"] == "auto" and data["options"]["reader"] == "ocr"


def test_fingerprint_ignores_status_and_lock_files(tmp_path):
    (tmp_path / "a.docx").write_bytes(b"1")
    fp1 = watch.fingerprint(tmp_path)
    (tmp_path / "STATUS.txt").write_text("x")
    (tmp_path / "~$a.docx").write_text("x")
    assert watch.fingerprint(tmp_path) == fp1


def test_resolve_auto_uses_screenshot_date(tmp_path):
    import json
    import yaml
    (tmp_path / "profile.yaml").write_text("# hdr\nclient_name: X\ncheck_date: auto\nquarter: auto\n")
    (tmp_path / "screenshot_cache.json").write_text(json.dumps({"check_date_guess": "2026-10-07"}))
    watch.resolve_auto_fields(tmp_path / "profile.yaml")
    d = yaml.safe_load((tmp_path / "profile.yaml").read_text())
    assert d["check_date"] == "2026-10-07" and d["quarter"] == "Q4 2026"
    assert (tmp_path / "profile.yaml").read_text().startswith("# hdr")


def _r(key, value, conf=0.9):
    return {"key": key, "value": value, "display": str(value), "confidence": conf, "quote": ""}


def test_only_the_enabled_highest_priority_policy_counts():
    """Screenshots of two Exchange policies: the default (Monitor Only, disabled) and the
    client's own one - only the enabled policy with the highest priority is reported."""
    per_page = [
        [_r("cecp.policy_list", [{"priority": 1, "name": "Acme O365", "enabled": True},
                                 {"priority": 2, "name": "Default Exchange Policy ATP (Monitor Only)",
                                  "enabled": False}])],
        [_r("exo.name", "Default Exchange Policy ATP (Monitor Only)"), _r("exo.target", "All Users")],
        [_r("exo.asp.level", "Low", 0.95)],
        [_r("exo.name", "Acme 0365", 0.7)],                    # OCR noise of the same name later on
        [_r("exo.name", "Acme O365"), _r("exo.target", "Specific targets", 0.8)],
        [_r("exo.asp.level", "High", 0.8)],
    ]
    res = {r["key"]: r for r in ocr.aggregate(ocr.tag_policies(per_page), {"fields": {}})}
    assert res["exo.name"]["value"] == "Acme O365"
    assert res["exo.asp.level"]["value"] == "High" and res["exo.target"]["value"] == "Specific targets"
    assert "highest priority (1)" in res["exo.name"]["quote"]


def test_policy_choice_without_list_and_with_one_policy():
    two = [[_r("exo.name", "Policy A")], [_r("exo.asp", True)],
           [_r("exo.name", "Policy B")], [_r("exo.asp", False)], [_r("exo.wrs", True)]]
    res = {r["key"]: r for r in ocr.aggregate(ocr.tag_policies(two), {"fields": {}})}
    assert res["exo.name"]["value"] == "Policy B" and res["exo.asp"]["value"] is False
    one = [[_r("exo.name", "Policy A")], [_r("exo.asp", True)], [_r("spo.name", "S")], [_r("spo.va", True)]]
    res = {r["key"]: r for r in ocr.aggregate(ocr.tag_policies(one), {"fields": {}})}
    assert res["exo.asp"]["value"] is True and res["spo.va"]["value"] is True


# ---------------- CEGP OCR helpers (dark console, sparse layout) -----------------------

def _text_page(text: str) -> ocr.Page:
    p = ocr.Page.__new__(ocr.Page)
    p.img, p.name, p.words, p.lines, p.text = np.zeros((10, 10, 3), np.uint8), "t", [], [], text
    return p


def test_dark_area_crops_the_browser_chrome():
    g = np.full((300, 400), 240, np.uint8)            # light browser window
    g[40:280, 10:390] = 20                            # dark console inside it
    assert ocr._dark_area(g) == (10, 40, 390, 280)


def test_sparse_words_are_regrouped_into_rows():
    # text, x, y, w, h, block, par, line - sparse mode gives every word its own block
    words = [["Malformed", 100, 50, 60, 10, 1, 1, 1], ["messages.", 165, 51, 55, 10, 2, 1, 1],
             ["Quarantine", 600, 52, 60, 10, 3, 1, 1], ["Next", 100, 80, 30, 10, 4, 1, 1]]
    rows = ocr._rows(words)
    line = {w[0]: tuple(w[5:]) for w in rows}
    assert line["Malformed"] == line["messages."]            # same row, close together
    assert line["Quarantine"] != line["Malformed"]           # same row but far right: own line
    assert line["Next"] != line["Malformed"]


def test_count_reads_the_pager_or_counts_rows():
    spec = {"records": True, "re": r"\d\d/\d\d/20\d\d \d\d:\d\d:\d\d(?!\s*by)"}
    assert ocr._count(_text_page("Rules\nRecords: 1-9/9 | per page"), spec, "k")["value"] == 9
    rows = "a 11/27/2026 13:23:55\nb 11/27/2026 12:13:18\nc 12/02/2022 14:51:52 by admin"
    assert ocr._count(_text_page(rows), spec, "k")["value"] == 2
    yes_no = dict(spec, map=[{"min": 1, "display": "Configured"}, {"max": 0, "display": "Not Configured"}])
    assert ocr._count(_text_page("Records: @-0/0"), yes_no, "k")["display"] == "Not Configured"


def test_latest_date_takes_the_longest_licence_and_the_next_line():
    text = ("Vision One Email and Collaboration Security - Essentials\n85,168 @ 2029-01-18\n"
            "Vision One Email and Collaboration Security - Essentials\n42,584 @ 2027-01-18\n"
            "Other product 2031-01-01")
    r = ocr._latest_date(_text_page(text), {"row_re": "Email and Collaboration"}, "license.expiry")
    assert (r["value"], r["display"]) == ("2029-01-18", "18 Jan 2029")


def test_collect_joins_distinct_actions():
    text = "Security Risks\nBypass Yes 06/10/2026\nAnomalies\nQuarantine Yes\nBypass"
    r = ocr._collect(_text_page(text), {"re": r"^\W*(Bypass|Quarantine)\b"}, "k")
    assert r["display"] == "Bypass, Quarantine"


def test_prefer_makes_any_enabled_rule_win():
    specs = {"fields": {"k": {"prefer": True}, "d": {"prefer": "max"}}}
    pages = [[ocr._result("k", False, "Disabled", 0.95, ""), ocr._result("d", "2027-01-18", "x", 0.9, "")],
             [ocr._result("k", True, "Enabled", 0.6, ""), ocr._result("d", "2029-01-18", "y", 0.5, "")]]
    got = {r["key"]: r["display"] for r in ocr.aggregate(pages, specs)}
    assert got == {"k": "Enabled", "d": "y"}


def test_product_without_fields_skips_ocr(tmp_path, monkeypatch):
    from tmhc.sources import screenshots
    monkeypatch.setattr(ocr, "load_specs", lambda pack: {"fields": {}})
    monkeypatch.setattr(screenshots, "extract_images", lambda p: [object()] * 3)
    monkeypatch.setattr(ocr, "prefetch_words", lambda *a, **k: pytest.fail("OCR should not run"))
    assert ocr.run(tmp_path / "x.docx", tmp_path / "cache.json", "none", progress=lambda m: None) == []


def test_words_are_reused_between_builds(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(ocr, "ocr_words", lambda data, scale, stretch, mode="": calls.append(1) or [])
    img = np.full((40, 40, 3), 20, np.uint8)
    data = cv2.imencode(".png", img)[1].tobytes()
    ocr.WORDS_CACHE.clear()
    ocr.Page(data, "a", stretch=(20, 90), scale=2)
    ocr.Page(data, "a", stretch=(20, 90), scale=2)            # same image: no second OCR pass
    assert calls == [1]
    ocr.prefetch_words([(data, 2, (20, 90), "")], workers=1)  # already cached: nothing to do
    assert calls == [1]
