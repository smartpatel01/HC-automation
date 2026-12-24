"""Cloud Email and Collaboration Protection (CECP) report."""
import csv
import io
import zipfile
from pathlib import Path

import docx
import pytest
import yaml

from tmhc.cli import build
from tmhc.products.cecp import derive as derive_cecp
from tmhc.engine.evaluate import evaluate, load_rules
from tmhc.models import Fact, HealthCheck, Source
from tmhc.products.cecp import exports as cecp_exports

ROOT = Path(__file__).resolve().parent.parent
COLS = ["Detected", "Organization", "Scan source", "Security filter", "Threat type", "Security risk / Anomaly name",
        "Detected by", "Affected user", "Triggered policy", "Action", "Subject", "Sender", "Recipient"]


def _result_csv() -> str:
    rows = [
        ["Sep 01, 2026 16:32:51", "Default organization", "OneDrive", "Web Reputation", "Malicious URLs",
         "Disease Vector: [https]:[/][/]bad[.]example[/]x", "Web Reputation", "user1@example.com",
         "Default OneDrive Policy ATP (Monitor Only)", "Pass", "", "", ""],
        ["Sep 07, 2026 11:31:05", "Default organization", "Exchange Online", "Correlated Intelligence", "Phishing",
         "Quishing in PDF", "Correlation rule", "user2@example.com", "Default Exchange Policy ATP", "Pass",
         "Invoice", '"Sender A"<a@sender.example>', '"User Two"<user2@example.com>'],
        ["Sep 29, 2026 14:03:37", "Default organization", "OneDrive", "Web Reputation", "Phishing",
         "Credential Phishing: [http]:[/][/]phish[.]example", "Web Reputation", "user1@example.com",
         "Default OneDrive Policy ATP (Monitor Only)", "Pass", "", "", ""],
        ["Sep 30, 2026 13:58:59", "Default organization", "OneDrive", "Malware Scanning", "Unscannable files/URLs",
         "", "", "user3@example.com", "Default OneDrive Policy ATP (Monitor Only)", "Pass", "", "", ""],
    ]
    for i in range(5):
        rows.append([f"Sep {10 + i:02d}, 2026 09:00:00", "Default organization", "Exchange Online",
                     "Advanced Spam Protection", "Spam/Graymail", "Spam", "Antispam engine", "user4@example.com",
                     "Default Exchange Policy ATP", "Move to Junk Email folder", "Offer",
                     f'"News {i % 2}"<news{i % 2}@shop.example>', '"User Four"<user4@example.com>'])
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(COLS)
    w.writerows(rows)
    return buf.getvalue()


def _plain(text: str) -> str:
    """Report text without the ** bold markers."""
    return text.replace("**", "")


def _logs_zip(path: Path) -> Path:
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("result.csv", "﻿" + _result_csv())
    return path


def test_detection_metrics_and_sentences(tmp_path):
    (tmp_path / "result.csv").write_text(_result_csv(), encoding="utf-8")
    rows = cecp_exports.read_detections(cecp_exports.find_detection_log(tmp_path))
    m = cecp_exports.detection_metrics(rows)
    # unscannable files are not threats; the period covers the whole month
    assert m["threat_counts"] == {"Malicious URLs": 1, "Phishing": 2, "Spam/Graymail": 5}
    assert m["period_from"] == "01 Sept 2026" and m["period_to"] == "30 Sept 2026"
    ph = m["threats"]["Phishing"]
    assert ph["senders"][0] == ("Blank (OneDrive Detection)", 1) or ("Blank (OneDrive Detection)", 1) in ph["senders"]
    assert _plain(cecp_exports.count_sentence("Malicious URLs", m["threats"]["Malicious URLs"], m)) == \
        "There was only 1 detection of Malicious URLs detected from 01 Sept 2026 to 30 Sept 2026."
    assert _plain(cecp_exports.action_sentence("Spam/Graymail", m["threats"]["Spam/Graymail"])) == \
        "All the detections have been Move to Junk Email Folder."
    assert "currently being passed" in _plain(cecp_exports.action_sentence("Phishing", ph))


def test_report_pdf_totals(monkeypatch):
    text = """Reporting period: Sep 01, 2026 00:00:00 - Sep 30, 2026 23:59:59(UTC+07:00)
  Services: Exchange Online, OneDrive, SharePoint Online, Microsoft Teams
                                           Total Items Scanned
        Files/Chats/Records                                                          Emails
                                                 214,909
                                                    Total scans
 187520                 3                                                     27389                  40
 Total scans     | Threats detected                                           Total scans     | Threats detected
                                            Threat Detections
                 0                                      0                                        1
           Ransomware                              Malicious files                          Malicious URLs
                 3                                     39                                        0
               Phishing                                 Spam                                      BEC
Business Email Compromise (BEC)
"""
    monkeypatch.setattr(cecp_exports, "pdf_text", lambda *a, **k: text)
    info = cecp_exports.parse_report_pdf(Path("x.pdf"))
    assert info["total_scans"] == 214909 and info["email_threats"] == 40 and info["files_scans"] == 187520
    assert info["threat_counts"]["Spam/Graymail"] == 39 and info["threat_counts"]["Malicious URLs"] == 1


def _facts(hc: HealthCheck, values: dict) -> None:
    for k, (v, d) in values.items():
        hc.add_fact(Fact(key=k, value=v, display=d, source=Source.SCREENSHOT, confidence=0.9))


def _policy_facts() -> dict:
    vals = {"license.expiry": ("2027-05-01", "01 May 2027"), "license.seats": (200, "200"),
            "license.product": ("Email and Collaboration Security - Core", "Email and Collaboration Security - Core"),
            "cecp.dlp.exo": ("Disabled", "Disabled"), "cecp.dlp.collab": ("Disabled", "Disabled"),
            "exo.name": ("Default Exchange Policy ATP", "Default Exchange Policy ATP"),
            "exo.asp": (True, "Enabled"), "exo.asp.apply": ("Incoming", "Incoming Messages"),
            "exo.wrs": (True, "Enabled"), "exo.wrs.apply": ("Incoming", "Incoming Messages"),
            "exo.va": (True, "Enabled"), "exo.va.apply": ("All", "All Messages"),
            "exo.asp.susp_sender": (False, "Disabled"), "exo.asp.other_signals": (False, "Disabled"),
            "exo.fb": (False, "Disabled"), "exo.fb.type": ("Block Specific Files", "Block Specific Files")}
    for sid, svc in (("exo", "Exchange Online"), ("odb", "OneDrive"), ("spo", "SharePoint Online"),
                     ("teams", "Microsoft Teams")):
        vals[f"cecp.svc.{sid}"] = (True, "Configured")
    for p, svc in (("spo", "SharePoint Online"), ("odb", "OneDrive"), ("teams", "Microsoft Teams")):
        vals[f"{p}.name"] = (f"Default {svc} Policy ATP (Monitor Only", f"Default {svc} Policy ATP (Monitor Only")
        vals[f"{p}.description"] = (True, "Monitor only")
        vals[f"{p}.fb"] = (False, "Disabled")
        vals[f"{p}.va"] = (True, "Enabled")
    vals["teams.ms.pml"] = (False, "Disabled")              # only in one collaboration policy
    return vals


def test_gaps_grouped_exchange_then_collaboration():
    hc = HealthCheck(client_name="Acme", check_date="2026-10-27")
    _facts(hc, _policy_facts())
    derive_cecp.derive(hc)
    assert hc.get("spo.name").display.endswith("(Monitor Only)")         # bracket restored
    assert hc.get("exo.fb.type").display == "N/A"                         # option of a module that is off
    assert hc.get("spo.va.monitor").display == "Enabled"                  # monitor-only policy
    evaluate(hc, load_rules("cecp"))
    srv = [g.text for g in hc.gaps_server]
    assert srv and _plain(srv[0]).startswith("DLP Policy is not configured")
    texts = [(g.heading, g.text) for g in hc.gaps_policy]
    heads = [t for h, t in texts if h]
    assert heads[0] == "In Exchange Online - Default Exchange Policy ATP:"
    assert heads[1].startswith("In Default SharePoint Online Policy ATP (Monitor Only), Default OneDrive")
    assert heads[2] == "In Default Microsoft Teams Policy ATP (Monitor Only):"
    body = [_plain(t) for h, t in texts if not h]
    assert body[0].startswith("Advanced Spam Protection and Web Reputation are currently applied only")
    from tmhc.products.cecp.report import findings as cecp_findings
    lines = cecp_findings(hc)
    assert lines[0] == ("**TrendAI Email and Collaboration Security - Core** License with **200** units valid "
                        "till  **01 May 2027**.")
    assert "\tPolicy is in Monitor Only Mode." in lines
    assert "\tIn Advanced Spam Protection **Suspicious Senders** and **Other Unusual Signals** are disabled." in lines


def test_cecp_end_to_end_word_and_presentation(tmp_path):
    ev = tmp_path / "evidence"
    ev.mkdir()
    _logs_zip(ev / "logs.zip")
    prof = {"client_name": "Acme Industries Private Limited", "product": "Cloud Email and Collaboration Protection",
            "quarter": "Q4 2026", "check_date": "2026-10-27", "report_date": "2026-11-18",
            "prepared_by": "Analyst", "approved_by": "Boss", "account_owner": "Owner",
            "evidence": {"logs": "evidence/logs.zip"}, "options": {"rules": "cecp", "reader": "none"},
            "manual_facts": {"exo.wrs.toc": {"value": False, "display": "Disabled"}}}
    (tmp_path / "profile.yaml").write_text(yaml.safe_dump(prof))
    hc = build(tmp_path / "profile.yaml")
    out = tmp_path / "output"
    report = out / "Acme_Industries_Private_Limited_CECP_CAS_-_Health_Check_Report_Nov_2026.docx"
    deck = out / "Acme_Industries_Private_Limited_CECP_CAS_Product_Efficacy_Report_Nov_2026.pptx"
    assert report.exists() and deck.exists(), hc.warnings
    d = docx.Document(str(report))
    text = "\n".join(p.text for p in d.paragraphs)
    assert "We collected logs from 01 Sept 2026 to 30 Sept 2026." in text
    assert "Phishing Detections" in text and "Spam/Graymail Detections" in text
    assert "{{" not in d.element.xml.replace("{{m.", "")                # every placeholder filled
    assert "Health Check on 27 Oct 2026 for Acme Industries Private Limited" in text
    gaps = d.tables[-1]
    assert any("Time of Click is disabled" in c.text for r in gaps.rows for c in r.cells)
    from pptx import Presentation
    prs = Presentation(str(deck))
    titles = [s.shapes.title.text if s.shapes.title else "" for s in prs.slides]
    assert "Phishing Detections:" in titles and "Findings & Recommendations" in titles
    alltext = " ".join(sh.text_frame.text for s in prs.slides for sh in s.shapes if sh.has_text_frame)
    assert "{{" not in alltext


# sha1 (first 16 hex) of client / user / analyst names from the engagements the
# templates were made from - stored hashed so the names never enter the repository
_FORBIDDEN = {"05c9fd6469af424b", "38bdbaa21b372d0c", "39ec20baaeb8cf62", "5e3d95446ca61367",
              "a4e625ecc14b89f9", "a60469a9a1a6110b", "baa6b2d49dee66fe", "c72a5701da7eaf6e",
              "d0cf36281988a7a7", "f2966c061ac0aee2", "fb57bff0c1bde385"}


@pytest.mark.parametrize("name", ["cecp/report_template.docx", "cecp/efficacy_template.pptx",
                                  "swp/report_template.docx", "sep/report_template.docx"])
def test_templates_are_scrubbed(name):
    import hashlib
    import re
    path = ROOT / "tmhc" / "products" / name
    with zipfile.ZipFile(path) as z:
        xml = " ".join(z.read(n).decode("utf-8", "ignore") for n in z.namelist() if n.endswith((".xml", ".rels")))
    words = set(re.findall(r"[a-z]{4,}", xml.lower()))
    leaked = [w for w in words if hashlib.sha1(w.encode()).hexdigest()[:16] in _FORBIDDEN]
    assert not leaked


def test_ocr_toggle_switch():
    """A blue pill left of a label reads as on, a grey one as off."""
    pytest.importorskip("cv2")
    import shutil
    if not shutil.which("tesseract"):
        pytest.skip("tesseract not installed")
    from PIL import Image, ImageDraw, ImageFont
    from tmhc.sources import ocr
    im = Image.new("RGB", (700, 160), (27, 27, 27))
    d = ImageDraw.Draw(im)
    try:
        font = ImageFont.truetype("DejaVuSans.ttf", 16)
    except OSError:
        font = ImageFont.load_default()
    d.rounded_rectangle((20, 30, 56, 48), 9, fill=(45, 100, 220))
    d.ellipse((40, 32, 54, 46), fill=(255, 255, 255))
    d.text((70, 29), "Graymail Detection", fill=(225, 225, 225), font=font)
    d.rounded_rectangle((20, 100, 56, 118), 9, fill=(120, 120, 120))
    d.ellipse((22, 102, 36, 116), fill=(235, 235, 235))
    d.text((70, 99), "File Blocking", fill=(225, 225, 225), font=font)
    buf = io.BytesIO()
    im.save(buf, "PNG")
    page = ocr.Page(buf.getvalue(), "t.png", scale=2)
    assert ocr._toggle(page, {"label": "Graymail Detection"}, "k")["value"] is True
    assert ocr._toggle(page, {"label": "File Blocking"}, "k")["value"] is False


# ---------------------------------------------------------------- website
pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from tmhc.web import app as webapp  # noqa: E402


@pytest.fixture
def site(tmp_path):
    cfg_path = tmp_path / "config.yaml"
    webapp.load_config(cfg_path)
    cfg = yaml.safe_load(cfg_path.read_text())
    cfg["defaults"].update(prepared_by="Analyst", zip_password="")
    cfg_path.write_text(yaml.safe_dump(cfg))
    webapp.set_password(cfg_path, "akshay", "correct-horse")
    client = TestClient(webapp.create_app(cfg_path), base_url="http://testserver")
    client.post("/login", data={"username": "akshay", "password": "correct-horse"})
    return client, cfg_path, tmp_path / "inbox"


def test_cecp_tab_and_upload(site, tmp_path):
    client, _, inbox = site
    assert webapp.product_short("Cloud App Security") == "CECP"
    page = client.get("/new?product=CECP").text
    assert "Cloud Email and Collaboration Protection" in page
    zp = _logs_zip(tmp_path / "l.zip")
    r = client.post("/new", data={"client_name": "Acme Mail", "product": "Cloud Email and Collaboration Protection"},
                    files={"logs_zip": ("logs.zip", zp.read_bytes())}, follow_redirects=False)
    assert r.status_code == 303
    prof = yaml.safe_load(next((inbox / "Acme Mail").glob("CECP Q* */profile.yaml")).read_text())
    assert prof["options"]["rules"] == "cecp"
    assert "detection log found" in client.get(r.headers["location"]).text
    table = lambda t: client.get(f"/?tab={t}").text.split('class="card flush"')[1]       # noqa: E731
    assert "Acme Mail" in table("CECP") and "Acme Mail" not in table("SEP")


# ---------------------------------------------------------------- Gmail / Google Drive (opt-in services)
def _fact(hc, key, value, display=None):
    hc.add_fact(Fact(key=key, value=value, display=display or str(value), source=Source.MANUAL,
                     confidence=1.0, evidence="test"))


def test_google_services_are_opt_in():
    default = load_rules("cecp")
    assert [s["id"] for s in default["policy"]["scopes"]] == ["exo", "spo", "odb", "teams"]
    full = load_rules("cecp", ["gm", "gmi", "gmo", "gdr"])
    assert [s["id"] for s in full["policy"]["scopes"]][-4:] == ["gm", "gmi", "gmo", "gdr"]
    hc = HealthCheck(client_name="Acme")
    derive_cecp.derive(hc)
    evaluate(hc, default)
    assert not any(r.key and r.key.startswith(("gm.", "gmi.", "gmo.", "gdr.")) for r in hc.rows_policy)


def test_gmail_and_drive_rows_are_evaluated():
    hc = HealthCheck(client_name="Acme")
    _fact(hc, "gm.asp", True, "Enabled")
    _fact(hc, "gm.fb", False, "Disabled")
    _fact(hc, "gmi.asp", False, "Disabled")
    _fact(hc, "gdr.name", "Default Google Drive Policy ATP(Monitor Only)")
    _fact(hc, "gdr.va", True, "Enabled")
    derive_cecp.derive(hc)
    evaluate(hc, load_rules("cecp", ["gm", "gmi", "gmo", "gdr"]))
    rows = {r.key: r for r in hc.rows_policy if r.key}
    assert rows["gm.asp"].deployed == "Enabled"
    assert rows["gm.fb.type"].deployed == "N/A"                    # File Blocking off -> options N/A
    assert "gm.asp.apply" in rows and "gmi.asp.apply" not in rows  # Apply to: Gmail only, not inline
    assert "gmo.asp.graymail" not in rows                          # outbound has no graymail row
    assert rows["gdr.va.action_state"].deployed == "Pass (Monitor Only Policy)"
    texts = " ".join(g.text for g in hc.gaps_policy)
    assert "File Blocking" in texts and "Advanced Spam Protection is disabled" in texts


def test_checklist_catalogue_follows_selected_services():
    from tmhc.sources import screenshots
    base = screenshots.field_catalogue(load_rules("cecp"))
    full = screenshots.field_catalogue(load_rules("cecp", ["gm", "gdr"]))
    assert not [k for k in base if k.startswith(("gm.", "gdr."))]
    assert "gm.asp" in full and "gdr.fb" in full and not [k for k in full if k.startswith("gmi.")]


# ---------------------------------------------------------------- service buttons: exact selection
def test_exact_service_selection_and_rows_follow_the_service_table_doc():
    r = load_rules("cecp", scopes=["gdr", "exo", "nonsense"])
    assert [s["id"] for s in r["policy"]["scopes"]] == ["exo", "gdr"]          # report order
    assert [s["id"] for s in load_rules("cecp", scopes=[])["policy"]["scopes"]] == ["exo", "spo", "odb", "teams"]
    hc = HealthCheck(client_name="Acme")
    derive_cecp.derive(hc)
    evaluate(hc, load_rules("cecp", scopes=["gm", "gmi", "gmo"]))
    keys = {r.key for r in hc.rows_policy if r.key}
    assert not any(k.startswith(("exo.", "spo.", "gdr.")) for k in keys)
    assert not any(k.endswith(".wrs.toc") for k in keys)                       # Time of click: Exchange only
    assert "gmo.ci" not in keys and "gm.ci" in keys and "gmi.ci" in keys
    gmo_heads = [r.component for r in hc.rows_policy if r.group == "__heading__" and r.section.startswith("Gmail (Inline Mode) - Out")]
    assert "Correlated Intelligence" not in gmo_heads
    acts = {r.key: r.recommended for r in hc.rows_policy if r.key and r.key.endswith(".asp.actions")}
    assert "Graymail" in acts["gmi.asp.actions"] and "Graymail" not in acts["gmo.asp.actions"]
    assert hc.metrics["policy_scope_ids"] == ["gm", "gmi", "gmo"]


def test_template_has_a_table_per_service():
    d = docx.Document(str(ROOT / "tmhc" / "products" / "cecp" / "report_template.docx"))
    xml = d.element.xml
    for marker in ("{{m.exo_policy_name}}", "{{m.exin_policy_name}}", "{{m.exout_policy_name}}", "{{=exin.asp.bec}}",
                   "{{m.gm_policy_name}}", "{{m.gmi_policy_name}}",
                   "{{m.gmo_policy_name}}", "{{m.gdr_policy_name}}", "{{m.tchat_policy_name}}", "{{=tchat.wrs.dynamic}}", "{{=gm.asp.bec}}", "{{=gdr.va.action_state}}",
                   "{{m.dlp_gmi_line}}", "{{m.dlp_gdr_line}}"):
        assert marker in xml
    # every Google rule row has a cell in the template and vice versa
    from tmhc.sources import screenshots
    extra = ["exin", "exout", "tchat", "gm", "gmi", "gmo", "gdr"]
    cat = screenshots.field_catalogue(load_rules("cecp", scopes=extra))
    import re
    tokens = set(re.findall(r"\{\{=((?:exin|exout|tchat|gm|gmi|gmo|gdr)\.[a-z_.]+)\}\}", xml))
    shown = set()
    for sc in load_rules("cecp", scopes=extra)["policy"]["scopes"]:
        for g in load_rules("cecp", scopes=extra)["policy"]["groups"]:
            if g.get("only") and sc["id"] not in g["only"]:
                continue
            for r in g["rows"]:
                if r.get("show", True) and not (r.get("only") and sc["id"] not in r["only"]):
                    shown.add(r["key"].replace("{p}", sc["id"]))
    asked_for = {v["in_place_of"] for v in cat.values() if v.get("in_place_of")}   # e.g. the action lists
    assert tokens == shown and all(k in cat or k in asked_for for k in shown)


def test_report_has_only_the_selected_service_tables(tmp_path):
    ev = tmp_path / "evidence"
    ev.mkdir()
    _logs_zip(ev / "logs.zip")
    prof = {"client_name": "Acme Industries Private Limited", "product": "Cloud Email and Collaboration Protection",
            "quarter": "Q4 2026", "check_date": "2026-10-27", "report_date": "2026-11-18",
            "prepared_by": "Analyst", "approved_by": "Boss", "account_owner": "Owner",
            "evidence": {"logs": "evidence/logs.zip"},
            "options": {"rules": "cecp", "reader": "none", "scopes": ["exo", "gm", "gdr"]},
            "manual_facts": {"gm.name": "Corp Gmail Policy", "gm.fb": {"value": False, "display": "Disabled"}}}
    (tmp_path / "profile.yaml").write_text(yaml.safe_dump(prof))
    hc = build(tmp_path / "profile.yaml")
    d = docx.Document(str(tmp_path / "output" / "Acme_Industries_Private_Limited_CECP_CAS_-_Health_Check_Report_Nov_2026.docx"))
    heads = [p.text for p in d.paragraphs if p.style.name.startswith("TM") and "Polic" in p.text]
    assert any(h.startswith("Exchange Online Policy ATP:") for h in heads)
    assert "Gmail Policy ATP: Corp Gmail Policy" in heads
    assert any(h.startswith("Google Drive \u2013") for h in heads)
    assert not any(h.startswith(("SharePoint", "OneDrive", "Microsoft Teams", "Gmail (Inline")) for h in heads)
    from docx.oxml.ns import qn
    caps = ["".join(t.text or "" for t in p._p.iter(qn("w:t"))) for p in d.paragraphs if p.style.name == "Caption"]
    assert caps[3:7] == ["Table 4: Exchange Policy", "Table 5: Gmail Policy", "Table 6: Google Drive Policy",
                         "Table 7: CECP Configuration  Gaps and Remediation"]
    assert "{{" not in d.element.xml.replace("{{m.", "")
    assert not [w for w in hc.warnings if "template row" in w]
    services = [r.deployed for r in hc.rows_server if r.key == "cecp.services"]
    assert services == ["Exchange Online, Gmail, Google Drive"]                # from the selection
    gaps = " ".join(c.text for r in d.tables[-1].rows for c in r.cells)
    assert "In Corp Gmail Policy:" in gaps and "File Blocking is currently disabled" in gaps


@pytest.mark.parametrize(("scopes", "policy_rows", "reviewed"), [
    (["exo"], [50], False),
    (["gm", "gmi", "gmo", "gdr"], [45, 37, 32, 23], False),
    (["exo"], [50], True),
])
def test_service_selection_and_email_reporting_layout(scopes, policy_rows, reviewed):
    from tmhc.products.cecp.plugin import prepare_report

    hc = HealthCheck(client_name="Example")
    if reviewed:
        hc.facts["cecp.email_reporting"] = Fact("cecp.email_reporting", False, "Disabled", Source.MANUAL)
    evaluate(hc, load_rules("cecp", scopes=scopes))
    doc = docx.Document(ROOT / "tmhc/products/cecp/report_template.docx")
    prepare_report(doc, hc)

    assert [len(table.rows) for table in doc.tables[3:-1]] == policy_rows
    assert len(doc.tables[2].rows) == 11 + reviewed
    assert ("Email Reporting" in [row.cells[0].text for row in doc.tables[2].rows]) == reviewed


def test_exchange_inline_policies():
    hc = HealthCheck(client_name="Acme")
    _fact(hc, "exin.name", "Inbound Inline Policy")
    _fact(hc, "exin.asp", False, "Disabled")
    _fact(hc, "exout.fb", False, "Disabled")
    hc.metrics["scope_ids"] = ["exo", "exin", "exout"]
    derive_cecp.derive(hc)
    evaluate(hc, load_rules("cecp", scopes=["exo", "exin", "exout"]))
    rows = {r.key: r for r in hc.rows_policy if r.key}
    assert "exin.asp.graymail" in rows and "exout.asp.graymail" not in rows       # same rows as Gmail inline
    assert "Junk Email folder" in rows["exin.asp.actions"].recommended
    assert rows["exout.fb.type"].deployed == "N/A"
    heads = [g.text for g in hc.gaps_policy if g.heading]
    assert "In Inbound Inline Policy:" in heads
    assert hc.get("cecp.services").display == "Exchange Online, Exchange Online (Inline Mode)"


def test_learned_from_the_nov_2026_engagement_reports():
    """Exchange policy in Monitor Only mode, Exchange inline, Teams Chat, newer gap wording."""
    hc = HealthCheck(client_name="Acme")
    vals = {"exo.name": ("Default Exchange Policy ATP(Monitor Only)",) * 2, "exo.wrs.toc": (False, "Disabled"),
            "exo.asp.retro": (False, "Disabled"), "exo.wrs.retro": (False, "Disabled"),
            "exo.ms.actions": ("Quarantine", "Custom action: Virus: Quarantine"),
            "exout.asp": (False, "Disabled"), "exout.wrs.attach": (False, "Disabled"),
            "tchat.name": ("Default Microsoft Teams chat Policy ATP(Monitor Only)",) * 2, "tchat.fb": (False, "Disabled"),
            "gm.target": ("Test User", "Test User"), "gmi.asp.level": ("Low", "Low"),
            "gmi.asp.actions": ("Spam : Pass", "Spam : Pass\nMalicious content : Quarantine")}
    for sid in ("exo", "odb", "spo", "teams"):
        vals[f"cecp.svc.{sid}"] = (True, "Configured")
    _facts(hc, vals)
    ids = ["exo", "exin", "exout", "spo", "odb", "teams", "tchat", "gm", "gmi"]
    hc.metrics["scope_ids"] = ids
    derive_cecp.derive(hc)
    evaluate(hc, load_rules("cecp", scopes=ids))
    rows = {r.key: r for r in hc.rows_policy if r.key}
    assert rows["exo.ms.actions"].deployed == "Pass (Monitor only Policy)"
    assert rows["exo.wrs.toc"].deployed == "Disabled(monitor only)"
    assert rows["tchat.ms.action_state"].deployed == "Pass (Monitor Only Policy)" and "tchat.wrs.dynamic" in rows
    assert rows["exin.target"].recommended == "Target Domain" and "exout.asp.actions" not in rows
    assert "exin.ms.ac_other" in rows and "exin.wrs.toc" in rows and "exout.wrs.toc" not in rows
    assert hc.get("cecp.services").display == ("Exchange Online, Exchange Online (Inline Mode), OneDrive, SharePoint "
                                               "Online, Microsoft Teams, Teams Chat, Gmail (Inline Mode)")   # status page: no Gmail
    gaps = [(g.heading, g.text) for g in hc.gaps_policy]
    heads = [t for h, t in gaps if h]
    assert heads[0] == "In Exchange Online - Default Exchange Policy ATP(Monitor Only):"
    body = [t for h, t in gaps if not h]
    assert body[0].startswith("Exchange Online policy is currently configured in Monitor Only mode")
    assert not any(t.startswith("In Web Reputation, the action is not configured") for t in body)   # monitor-only
    assert any(t.startswith("Advanced Spam Protection is currently disabled; it is recommended") for t in body)
    assert any(t.startswith("The policy is currently applied to Test User only") for t in body)
    assert any(t.startswith("The Advanced Spam Protection detection level is set to Low") for t in body)
    assert any(t.startswith("In Advanced Spam Protection, the action for Spam is configured as Pass") for t in body)
    assert any("Teams chat" in h for h in heads)
    from tmhc.products.cecp.report import findings as cecp_findings
    lines = cecp_findings(hc)
    assert "\t**Retro Scan & Auto Remediate** is disabled in Advanced Spam Protection and Web Reputation." in lines
    assert "\tAdvanced Spam Protection is currently disabled." in lines
    assert "\tPolicy is configured for selected users only." in lines


def test_pass_actions_and_several_licences(tmp_path):
    hc = HealthCheck(client_name="Acme", check_date="2026-11-01")
    _facts(hc, {"exin.va.actions": ("x", "High Risk: Quarantine\nMedium Risk: Quarantine\nLow Risk: Pass\nUnrated: Pass"),
                "gm.va.actions": ("x", "High Risk: Quarantine\nMedium Risk: Quarantine\nLow Risk: Tag Subject\nUnrated: Pass"),
                "exout.ms.actions": ("x", "Custom action: Active content: Pass Virus: Quarantine Worms / Trojans: Pass "
                                          "Ransomware: Quarantine Unscannable compressed files: Pass"),
                "gmo.ms.actions": ("x", "Virus: Quarantine\nRansomware: Quarantine")})
    hc.add_fact(Fact(key="license.expiry", value="2027-10-06 (500 units); 2027-12-03 (250 units)",
                     display="2027-10-06 (500 units); 2027-12-03 (250 units)", source=Source.MANUAL))
    ids = ["exin", "exout", "gm", "gmo"]
    hc.metrics["scope_ids"] = ids
    derive_cecp.derive(hc)
    evaluate(hc, load_rules("cecp", scopes=ids))
    texts = [g.text for g in hc.gaps_policy if not g.heading]
    assert "Virtual Analyzer action for Low Risk & Unrated is set to Pass. Recommended to configure it as Tag " \
           "Subject so users are aware of potential risks in emails." in texts
    assert any(t.startswith("Virtual Analyzer action for Unrated is set to Pass") for t in texts)
    assert any(t.startswith("In Malware Scanning, some detection actions are configured as Pass. It is "
                            "recommended") for t in texts)
    assert [r for r in hc.rows_policy if r.key == "exout.ms.actions"]
    assert sum("some detection actions are configured as Pass" in t for t in texts) == 1    # gmo has none
    lic = [r for r in hc.rows_server if r.key == "license.expiry"][0]
    assert lic.deployed == "06 Oct 2027 (500 units)\n03 Dec 2027 (250 units)" and lic.status.value == "good"
    from tmhc.products.cecp.report import findings as cecp_findings
    assert cecp_findings(hc)[0] == ("**TrendAI Email and Collaboration Security** License with **250** units valid "
                                    "till  **03 Dec 2027** and license with **500** units is valid till **06 Oct 2027**.")
    from tmhc.sources import screenshots
    cat = screenshots.field_catalogue(load_rules("cecp", scopes=ids))
    assert not [k for k in cat if k.endswith("pass_ok")]                      # worked out, never asked
    # a checklist answer with several licences is kept as typed
    from tmhc import checklist
    import openpyxl
    path = tmp_path / "cl.xlsx"
    checklist.write(path, {"license.expiry": {"type": "date", "section": "x", "setting": "License"}}, [])
    wb = openpyxl.load_workbook(path)
    wb["Checklist"].cell(row=2, column=checklist.COL_DEPLOYED).value = "2027-10-06 (500 units); 2027-12-03 (250 units)"
    wb.save(path)
    facts = checklist.read(path, {"license.expiry": {"type": "date"}})
    assert facts[0].display == "2027-10-06 (500 units); 2027-12-03 (250 units)"


# ------------------------------------------------ fill-in dropdowns, Apply to, recommendations
def test_fill_in_dropdowns_and_action_lists():
    from tmhc.sources import screenshots
    cat = screenshots.field_catalogue(load_rules("cecp", scopes=["exo", "spo", "gm"]))
    assert cat["exo.monitor_only"]["choices"] == ["Enforced", "Monitor only"]
    assert cat["exo.target"]["choices"] == ["All users", "Selected users"]
    assert cat["spo.target"]["choices"] == ["All sites", "Selected sites"]
    assert cat["cecp.hp_user"]["choices"] == ["Configured", "Not configured"]
    assert cat["exo.asp.level"]["choices"] == ["Low", "Medium", "High"]
    assert cat["exo.asp.apply"]["choices"] == ["All Messages", "Incoming messages"]
    assert cat["exo.asp.actions"]["type"] == "actions"
    assert cat["exo.asp.actions"]["actions"]["per_type"]["Unusual signal"][0] == "Add Disclaimer"
    assert cat["gm.asp.actions"]["actions"]["options"][3] == "Move to Spam"
    assert cat["exo.ms.actions"]["actions"]["modes"] == ["TrendAI recommended action", "Custom action"]
    for k in ("exo.apply_all", "cecp.services", "exo.asp.pass_ok", "cecp.api_mode"):
        assert k not in cat                                   # worked out by the tool, never asked


def test_checklist_dropdown_answers_map_to_values(tmp_path):
    from tmhc import checklist
    import openpyxl
    from tmhc.sources import screenshots
    cat = screenshots.field_catalogue(load_rules("cecp", scopes=["exo"]))
    path = tmp_path / "cl.xlsx"
    keys = {"exo.monitor_only": "Monitor only", "cecp.hp_user": "Not configured", "cecp.hp_domain": "Configured",
            "exo.asp.level": "High"}
    checklist.write(path, {k: cat[k] for k in keys}, [])
    wb = openpyxl.load_workbook(path)
    ws = wb["Checklist"]
    for row in range(2, ws.max_row + 1):
        ws.cell(row=row, column=checklist.COL_DEPLOYED).value = keys[ws.cell(row=row, column=1).value]
    wb.save(path)
    got = {f.key: f.value for f in checklist.read(path, cat)}
    assert got == {"exo.monitor_only": True, "cecp.hp_user": False, "cecp.hp_domain": True, "exo.asp.level": "High"}


def _exo_hc(vals):
    hc = HealthCheck(client_name="Acme")
    for k, v in vals.items():
        hc.add_fact(Fact(key=k, value=v[0], display=v[1], source=Source.MANUAL))
    hc.metrics["scope_ids"] = ["exo"]
    derive_cecp.derive(hc)
    evaluate(hc, load_rules("cecp", scopes=["exo"]))
    return hc


def test_apply_to_incoming_messages():
    on = {"exo.asp": (True, "Enabled"), "exo.wrs": (True, "Enabled"), "exo.va": (True, "Enabled"),
          "exo.fb": (True, "Enabled")}
    one = _exo_hc({**on, "exo.asp.apply": ("Incoming messages", "Incoming messages"),
                   "exo.wrs.apply": ("All Messages", "All Messages")})
    rows = {r.key: r for r in one.rows_policy if r.key}
    assert rows["exo.asp.apply"].status.value == "concern" and rows["exo.wrs.apply"].status.value == "good"
    texts = [g.text for g in one.gaps_policy if not g.heading]
    assert any(t.startswith("Advanced Spam Protection is currently applied only to incoming messages") for t in texts)
    two = _exo_hc({**on, "exo.asp.apply": ("Incoming messages", "Incoming messages"),
                   "exo.fb.apply": ("Incoming messages", "Incoming messages"),
                   "exo.va.apply": ("Incoming messages", "Incoming messages")})
    texts = [_plain(g.text) for g in two.gaps_policy if not g.heading]
    # Virtual Analyzer on incoming messages only is Info and not part of the finding
    assert ("Advanced Spam Protection and File Blocking are currently applied only to incoming "
            "messages. It is recommended to apply them to all messages to detect threats") in " ".join(texts)
    rows = {r.key: r for r in two.rows_policy if r.key}
    assert rows["exo.va.apply"].status.value == "info"
    assert not any(t.startswith(("Advanced Spam Protection is currently applied", "File blocking is currently"))
                   for t in texts)                                    # one combined finding


def test_level_and_action_findings():
    hc = _exo_hc({"exo.asp": (True, "Enabled"), "exo.asp.level": ("Low", "Low"),
                  "exo.asp.actions": ("x", "Spam: Move to Junk Email folder\nGraymail: Pass\nUnusual signal: Pass")})
    rows = {r.key: r for r in hc.rows_policy if r.key}
    assert rows["exo.asp.level"].status.value == "concern" and rows["exo.asp.actions"].status.value == "concern"
    texts = [g.text for g in hc.gaps_policy if not g.heading]
    assert any(t.startswith("The Advanced Spam Protection detection level is set to Low") for t in texts)
    high = _exo_hc({"exo.asp": (True, "Enabled"), "exo.asp.level": ("High", "High")})
    row = next(r for r in high.rows_policy if r.key == "exo.asp.level")
    assert row.status.value == "info"                                  # High: Info, no gap
    assert not any("detection level" in g.text for g in high.gaps_policy)
    assert any(t.startswith("Graymail and Unusual Signal actions in Advanced Spam Protection are configured as Pass")
               for t in texts)


def test_missing_and_saved_recommendations():
    from tmhc.engine.evaluate import apply_saved_recommendations
    vals = {"exo.asp": (True, "Enabled"), "exo.asp.collect": (False, "Disabled")}
    hc = _exo_hc(vals)
    miss = {m["key"]: m for m in hc.metrics.get("missing_recs", [])}
    assert "exo.asp.collect" in miss and miss["exo.asp.collect"]["component"] == "Collect Suspicious email"
    rules = load_rules("cecp", scopes=["exo"])
    assert apply_saved_recommendations(rules, {"exo.asp.collect": "Collect suspicious email is disabled. Enable it."}) == 1
    hc = HealthCheck(client_name="Acme")
    for k, v in vals.items():
        hc.add_fact(Fact(key=k, value=v[0], display=v[1], source=Source.MANUAL))
    derive_cecp.derive(hc)
    evaluate(hc, rules)
    assert "Collect suspicious email is disabled. Enable it." in [g.text for g in hc.gaps_policy]
    assert "exo.asp.collect" not in {m["key"] for m in hc.metrics.get("missing_recs", [])}


def test_api_mode_and_policy_off():
    hc = HealthCheck(client_name="Acme")
    hc.add_fact(Fact(key="teams.policy_on", value=False, display="Disabled", source=Source.MANUAL))
    hc.metrics["scope_ids"] = ["exin", "teams"]
    derive_cecp.derive(hc)
    evaluate(hc, load_rules("cecp", scopes=["exin", "teams"]))
    texts = [g.text for g in hc.gaps_server + hc.gaps_policy]
    assert any(t.startswith("API-based protection policy is not enabled") for t in texts)
    assert any(t.startswith("Microsoft Teams Policy is disabled") for t in texts)


# ---------------------------------------------------------------- several log files and the 10,000 export cap
def _rows_csv(rows: list[list[str]]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(COLS)
    w.writerows(rows)
    return buf.getvalue()


def _spam_rows(n: int, day: int = 10) -> list[list[str]]:
    return [[f"Sep {day:02d}, 2026 09:{i // 60 % 60:02d}:{i % 60:02d}", "Default organization", "Exchange Online",
             "Advanced Spam Protection", "Spam/Graymail", "Spam", "Antispam engine", f"u{i % 7}@example.com",
             "Default Exchange Policy ATP", "Move to Junk Email folder", f"Offer {i}",
             f'"News"<news{i % 3}@shop.example>', f'"U"<u{i % 7}@example.com>'] for i in range(n)]


def test_several_detection_logs_are_merged_without_double_counting(tmp_path):
    first = list(csv.reader(io.StringIO(_result_csv())))[1:]
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    (tmp_path / "a" / "result.csv").write_text(_rows_csv(first), encoding="utf-8")
    # the second export overlaps the first by two rows and adds three phishing rows
    extra = [r[:] for r in first[:2]]
    for i in range(3):
        extra.append(["Sep 20, 2026 10:00:0%d" % i, "Default organization", "Exchange Online", "Correlated Intelligence",
                      "Phishing", "Credential Phishing", "Correlation rule", "user5@example.com",
                      "Default Exchange Policy ATP", "Quarantine", "Login", f'"X"<x{i}@bad.example>', "user5@example.com"])
    (tmp_path / "b" / "result.csv").write_text(_rows_csv(extra), encoding="utf-8")
    hc = HealthCheck(client_name="Acme")
    cecp_exports.load_exports(hc, tmp_path, {}, {}, say=lambda *_: None)
    assert hc.metrics["detection_rows"] == len(first) + 3
    assert hc.metrics["threat_counts"]["Phishing"] == 2 + 3


def test_export_cap_reads_more_than(tmp_path):
    (tmp_path / "result.csv").write_text(_rows_csv(_spam_rows(cecp_exports.EXPORT_CAP)), encoding="utf-8")
    hc = HealthCheck(client_name="Acme")
    cecp_exports.load_exports(hc, tmp_path, {}, {}, say=lambda *_: None)
    m = hc.metrics
    info = m["threats"]["Spam/Graymail"]
    assert info.get("more_than")
    assert _plain(cecp_exports.count_sentence("Spam/Graymail", info, m)) == \
        "There were more than 10,000 detections of Spam/Graymail triggered from 01 Sept 2026 to 30 Sept 2026."
    assert any("export limit" in w for w in hc.warnings)
    # the counts come from the detection log as the analysts count them, even with the PDF
    m2 = cecp_exports.detection_metrics(cecp_exports.read_detections(tmp_path / "result.csv"),
                                        {"threat_counts": {"Spam/Graymail": 23456, "BEC": 1}},
                                        capped={"Spam/Graymail"})
    info2 = m2["threats"]["Spam/Graymail"]
    assert info2.get("more_than") and m2["threat_counts"] == {"Spam/Graymail": 10_000}
    assert "more than **10,000** detections of **Spam/Graymail**" in cecp_exports.count_sentence(
        "Spam/Graymail", info2, m2)


def test_build_reads_every_logs_zip_and_email_reporting_row(tmp_path):
    ev = tmp_path / "evidence"
    ev.mkdir()
    _logs_zip(ev / "logs part 1.zip")
    with zipfile.ZipFile(ev / "logs part 2.zip", "w") as z:      # same file name inside both zips
        z.writestr("result.csv", _rows_csv(_spam_rows(4, day=21)))
    prof = {"client_name": "Acme", "product": "Cloud Email and Collaboration Protection",
            "quarter": "Q4 2026", "check_date": "2026-10-27", "report_date": "2026-11-18",
            "prepared_by": "Analyst", "approved_by": "Boss", "account_owner": "Owner",
            "evidence": {"logs": ["evidence/logs part 1.zip", "evidence/logs part 2.zip"]},
            "options": {"rules": "cecp", "reader": "none"},
            "manual_facts": {"cecp.email_reporting": {"value": True, "display": "Enabled"}}}
    (tmp_path / "profile.yaml").write_text(yaml.safe_dump(prof))
    hc = build(tmp_path / "profile.yaml")
    assert hc.metrics["threat_counts"]["Spam/Graymail"] == 5 + 4
    d = docx.Document(str(next((tmp_path / "output").glob("*Health_Check_Report*.docx"))))
    rows = [[c.text for c in r.cells] for t in d.tables for r in t.rows]
    er = next(r for r in rows if r and r[0] == "Email Reporting")
    assert er[1:3] == ["Enabled", "Enabled"]


def test_email_reporting_disabled_asks_for_a_recommendation():
    rules = load_rules(ROOT / "tmhc/products/cecp/rules.yaml")
    hc = HealthCheck(client_name="Acme")
    _fact(hc, "cecp.email_reporting", False, "Disabled")
    evaluate(hc, rules)
    assert any(m["key"] == "cecp.email_reporting" for m in hc.metrics.get("missing_recs", []))


def test_website_takes_several_logs_zips(site, tmp_path):
    client, _, inbox = site
    z1 = _logs_zip(tmp_path / "a.zip").read_bytes()
    with zipfile.ZipFile(tmp_path / "b.zip", "w") as z:
        z.writestr("result.csv", _rows_csv(_spam_rows(3)))
    r = client.post("/new", data={"client_name": "Acme Mail", "product": "Cloud Email and Collaboration Protection"},
                    files=[("logs_zip", ("logs 1.zip", z1)), ("logs_zip", ("logs 2.zip", (tmp_path / "b.zip").read_bytes()))],
                    follow_redirects=False)
    assert r.status_code == 303
    folder = next((inbox / "Acme Mail").glob("CECP Q* *"))
    prof = yaml.safe_load((folder / "profile.yaml").read_text())
    assert prof["evidence"]["logs"] == ["logs 1.zip", "logs 2.zip"]
    page = client.get(r.headers["location"]).text
    assert "ok: logs 2.zip opened" in page and "Remove" in page
    # a third part is added next to them; a plain upload replaces them
    url = r.headers["location"]
    client.post(f"{url}/evidence", data={"logs_mode": "add"}, files={"files": ("logs 3.zip", z1)})
    assert len(yaml.safe_load((folder / "profile.yaml").read_text())["evidence"]["logs"]) == 3
    client.post(f"{url}/evidence/remove", data={"name": "logs 3.zip"})
    assert yaml.safe_load((folder / "profile.yaml").read_text())["evidence"]["logs"] == ["logs 1.zip", "logs 2.zip"]
    client.post(f"{url}/evidence", files={"files": ("new.zip", z1)})
    assert yaml.safe_load((folder / "profile.yaml").read_text())["evidence"]["logs"] == "new.zip"


def test_learned_from_the_analysts_final_report(tmp_path):
    """Exchange-only report as the analysts finish it: policy named in the gap table's
    header, DLP under the policy in the summary, counts from the detection log, no
    sections for summary-only types, bold numbers, cover date "18 Nov 2026"."""
    ev = tmp_path / "evidence"
    ev.mkdir()
    rows = _spam_rows(5)
    for ttype, n in (("Unusual signal", 4), ("Suspicious objects", 2), ("Malicious URLs", 3)):
        for i in range(n):
            r = _spam_rows(1)[0][:]
            r[4], r[5], r[9] = ttype, ttype, "Quarantine"
            r[2] = f"Sep 1{i}, 2026 10:00:00"
            rows.append(r)
    with zipfile.ZipFile(ev / "logs.zip", "w") as z:
        z.writestr("result.csv", _rows_csv(rows))
    F = lambda v, d: {"value": v, "display": d}                       # noqa: E731
    prof = {"client_name": "Acme Mail Limited", "product": "Cloud Email and Collaboration Protection",
            "quarter": "Q4 2026", "check_date": "2026-10-27", "report_date": "2026-11-18",
            "prepared_by": "Analyst", "approved_by": "Boss", "account_owner": "Owner",
            "evidence": {"logs": "evidence/logs.zip"},
            "options": {"rules": "cecp", "reader": "none", "scopes": ["exo"], "fill": "manual"},
            "manual_facts": {"cecp.svc.exo": F(True, "Configured"), "cecp.dlp.exo": F(False, "Disabled"),
                             "exo.name": "Acme O365", "exo.asp": F(True, "Enabled"),
                             "exo.asp.apply": F("Incoming", "Incoming Messages"),
                             "exo.asp.level": F("High", "High"), "exo.wrs": F(True, "Enabled"),
                             "exo.wrs.apply": F("Incoming", "Incoming Messages"), "exo.va": F(True, "Enabled"),
                             "exo.va.apply": F("Incoming", "Incoming Messages")}}
    (tmp_path / "profile.yaml").write_text(yaml.safe_dump(prof))
    hc = build(tmp_path / "profile.yaml")
    assert hc.metrics["threat_counts"] == {"Spam/Graymail": 5, "Unusual signal": 4, "Malicious URLs": 3,
                                           "Suspicious objects": 2}
    out = tmp_path / "output"
    d = docx.Document(str(out / "Acme_Mail_Limited_CECP_CAS_-_Health_Check_Report_Nov_2026.docx"))
    assert (out / "Acme_Mail_Limited_CECP_CAS_Product_Efficacy_Report_Nov_2026.pptx").exists()
    paras = [p.text for p in d.paragraphs]
    assert any("Date: 18 Nov 2026" in t for t in paras)
    heads = [p.text for p in d.paragraphs if p.style.name.startswith("TM H")]
    assert "Malicious URLs Detections" in heads and "Spam/Graymail Detections" in heads
    assert not any(h.startswith(("Unusual signal", "Suspicious objects")) for h in heads)
    sent = next(p for p in d.paragraphs if p.text.startswith("There were 3 detections of Malicious URLs"))
    assert [r.text for r in sent.runs if r.bold] == ["3", "Malicious URLs"]
    assert any(p.text == "All the detections have been Quarantined; no further action is required." for p in d.paragraphs)
    gap = find_table_with_text(d, "Gap Description and Remediation")
    assert gap.rows[0].cells[-1].text.strip() == "Gap Description and Remediation: In Acme O365:"
    body = [r.cells[-1].text for r in gap.rows[1:]]
    assert body[0].startswith("DLP Policy is not configured for Exchange Online")
    assert body[1].startswith("Advanced Spam Protection and Web Reputation are currently applied only to incoming")
    assert not any("detection level" in t or t.startswith("In ") and t.endswith(":") for t in body)
    summary = find_table_with_text(d, "Findings").rows[1].cells[-1].text
    assert "DLP Policies are disabled" not in summary and summary.rstrip().endswith("DLP Policy is disabled.")


def find_table_with_text(d, text):
    return next(t for t in d.tables if any(text in c.text for c in t.rows[0].cells))


def _png(path: Path, size=(400, 100)) -> Path:
    from PIL import Image
    Image.new("RGB", size, (200, 30, 30)).save(path)
    return path


def test_client_logo_on_the_title_slide(tmp_path):
    ev = tmp_path / "evidence"
    ev.mkdir()
    _logs_zip(ev / "logs.zip")
    _png(tmp_path / "logo.png")
    prof = {"client_name": "Acme", "product": "Cloud Email and Collaboration Protection", "quarter": "Q4 2026",
            "check_date": "2026-10-27", "report_date": "2026-11-18", "prepared_by": "Analyst",
            "evidence": {"logs": "evidence/logs.zip"}, "options": {"rules": "cecp", "reader": "none"}}
    (tmp_path / "profile.yaml").write_text(yaml.safe_dump(prof))
    build(tmp_path / "profile.yaml")
    from pptx import Presentation
    deck = Presentation(str(next((tmp_path / "output").glob("*.pptx"))))
    logo = next(sh for sh in deck.slides[0].shapes if sh.name == "CLIENT_LOGO")
    assert logo.image.content_type == "image/png"
    assert abs(logo.width / logo.height - 4.0) < 0.05             # proportions kept


def test_website_logo_upload(site, tmp_path):
    client, _, inbox = site
    r = client.post("/new", data={"client_name": "Acme Mail", "product": "Cloud Email and Collaboration Protection"},
                    files=[("logs_zip", ("logs.zip", _logs_zip(tmp_path / "l.zip").read_bytes())),
                           ("logo", ("brand.png", _png(tmp_path / "b.png").read_bytes()))],
                    follow_redirects=False)
    assert r.status_code == 303
    url = r.headers["location"]
    assert (inbox / "Acme Mail" / "logo.png").exists()           # kept for the client's later reports
    page = client.get(url).text
    assert "client logo saved" in page and f"{url}/logo" in page
    assert client.get(f"{url}/logo").headers["content-type"] == "image/png"
    bad = client.post(f"{url}/logo", files={"logo": ("x.png", b"not an image")})
    assert bad.status_code == 400
    client.post(f"{url}/logo", data={"remove": "1"})
    assert not (inbox / "Acme Mail" / "logo.png").exists()


def test_file_services_share_gaps_and_report_their_actions(tmp_path):
    """SharePoint, OneDrive and Teams with the same findings: one block in the gap table
    with the combined target sentence; the console's action lists are shown and their
    Pass actions (unscannable files, Low Risk / Unrated) become gaps."""
    F = lambda v, d: {"value": v, "display": d}                       # noqa: E731
    ms = ("Custom action:\nVirus: Quarantine\nWorms / Trojans: Quarantine\nPacked files: Quarantine\n"
          "Other malicious code: Quarantine\nSpyware / Grayware: Quarantine\nRansomware: Quarantine\n"
          "Unscannable compressed files: Pass\nSize of file attachments: Pass")
    va = "High Risk: Quarantine\nMedium Risk: Quarantine\nLow Risk: Pass\nUnrated: Pass"
    facts = {"cecp.svc.exo": F(True, "Configured")}
    for p, target in (("spo", "Selected sites"), ("odb", "Selected users"), ("teams", "Selected teams")):
        facts.update({f"{p}.name": f"Acme {p} Policy", f"{p}.description": F(False, "Enforced"),
                      f"{p}.target": F(target, target), f"{p}.ms.actions": F(ms, ms),
                      f"{p}.va": F(True, "Enabled"), f"{p}.va.actions": F(va, va)})
    prof = {"client_name": "Acme Files", "product": "Cloud Email and Collaboration Protection",
            "quarter": "Q4 2026", "check_date": "2026-12-10", "report_date": "2026-12-16",
            "options": {"rules": "cecp", "reader": "none", "scopes": ["spo", "odb", "teams"], "fill": "manual"},
            "manual_facts": facts}
    (tmp_path / "profile.yaml").write_text(yaml.safe_dump(prof))
    hc = build(tmp_path / "profile.yaml")
    assert hc.get("spo.ms.action_shown").display.startswith("Custom action:")
    texts = [g.text for g in hc.gaps_policy]
    heads = [g.text for g in hc.gaps_policy if g.heading]
    assert len(heads) == 1 and heads[0].startswith("In Acme spo Policy, Acme odb Policy and Acme teams Policy")
    assert any(t.startswith("The policy is currently applied only to selected sites, users, or groups") and
               "SharePoint, OneDrive and Microsoft Teams services" in t for t in texts)
    assert any("Unscannable compressed files" in t for t in texts)
    assert any(t.startswith("Virtual Analyzer action for Low Risk & Unrated is set to Pass") and t.endswith("in files.")
               for t in texts)


def test_dlp_coverage_is_independent_for_each_selected_policy():
    from tmhc.products.cecp.plugin import derive

    hc = HealthCheck(client_name="Example")
    hc.add_facts([
        Fact("gm.dlp", "Enabled", "Enabled", Source.MANUAL),
        Fact("gmi.dlp", "Partially enabled", "Partially enabled", Source.MANUAL),
        Fact("gdr.dlp", "Disabled", "Disabled", Source.MANUAL),
    ])
    derive(hc, load_rules("cecp", scopes=["gm", "gmi", "gmo", "gdr"]))
    assert hc.metrics["dlp_gm_line"] == "Policy is enabled for Data Loss Prevention."
    assert hc.metrics["dlp_gmi_line"] == "Policy is not enabled for all users of Data Loss Prevention."
    assert hc.metrics["dlp_gmo_line"] == "Policy status was not captured."
    assert hc.metrics["dlp_gdr_line"] == "Policy is not enabled for Data Loss Prevention."
    assert hc.get("cecp.dlp_any").value is True
