"""Cloud Email Gateway Protection (CEGP): detection logs, rules, report, deck, website.
Synthetic data only."""
import csv
import hashlib
import io
import re
import zipfile
from pathlib import Path

import docx
import pytest
import yaml
from fastapi.testclient import TestClient

from tmhc.cli import build
from tmhc.models import HealthCheck
from tmhc.products.cegp import exports as cegp_exports
from tmhc.web import app as webapp

ROOT = Path(__file__).resolve().parents[1]
COLS = ["Timestamp", "Sender", "Email Header (From)", "Recipients", "Threat Type", "Subtype", "Detected By",
        "Threat Name", "Action", "Subject", "Message ID", "Message Size", "Direction", "Rule Name", "Domain Name",
        "Violating Files"]


def _csv(rows) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(COLS)
    for i, (ttype, action, sender, rcpt) in enumerate(rows):
        w.writerow([f"10/{1 + i % 28:02d}/2026 08:{i % 60:02d}:00", sender, sender, rcpt, ttype, "-", "-", "-",
                    action, f"subject {i}", f"<id{i}@x>", "10 KB", "Incoming", "acme.example: rule", "acme.example",
                    "-"])
    return buf.getvalue()


SPAM = [("Spam", "Quarantined", f"news{i % 3}@shop.example", f"user{i % 4}@acme.example") for i in range(12)]
THREATS = ([("Phishing", "Quarantined", "bad@evil.example", "user1@acme.example")] * 5
           + [("Phishing", "Bypassed", "bad2@evil.example", "user2@acme.example,user3@acme.example")] * 2
           + [("Advanced Persistent Threat", "Quarantined,Notification sent", "", "user1@acme.example")] * 3
           + [("Content", "Bypassed,Notification sent", "x@y.example", "user1@acme.example")] * 4
           + [("Anomaly", "Quarantined", "z@y.example", "user2@acme.example")] * 2)


def _logs_zip(path: Path) -> Path:
    """As the console gives them: the Spam export and the threats export, each zipped again."""
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as z:
        z.writestr("1111-spam.csv", _csv(SPAM))
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("CEGP Logs/1111-spam.csv.zip", inner.getvalue())
        z.writestr("CEGP Logs/2222-threats.csv", _csv(THREATS))
    return path


def test_logs_are_unzipped_merged_and_counted(tmp_path):
    with zipfile.ZipFile(_logs_zip(tmp_path / "l.zip")) as z:
        z.extractall(tmp_path / "logs")
    (tmp_path / "logs" / "copy").mkdir()                     # the same threats exported twice
    (tmp_path / "logs" / "copy" / "again.csv").write_text(_csv(THREATS), encoding="utf-8")
    hc = HealthCheck(client_name="Acme")
    cegp_exports.load_exports(hc, tmp_path / "logs", {}, {}, say=lambda *_: None)
    m = hc.metrics
    assert m["total_detections"] == len(SPAM) + len(THREATS) and m["total_detections_text"] == "28"
    assert m["threat_counts"] == {"Spam": 12, "Phishing": 7, "Content": 4, "Advanced Persistent Threat": 3,
                                  "Anomaly": 2}
    assert m["period_from"] == "01 Oct 2026" and m["period_to"] == "31 Oct 2026" and m["domain"] == "acme.example"
    assert cegp_exports.section_order(m["threats"]) == ["Advanced Persistent Threat", "Phishing", "Spam"]
    apt, ph = m["threats"]["Advanced Persistent Threat"], m["threats"]["Phishing"]
    assert ("[blank]", 3) in apt["senders"]
    assert dict(ph["recipients"]) == {"user1@acme.example": 5, "user2@acme.example": 2, "user3@acme.example": 2}
    assert cegp_exports.count_sentence("Phishing", ph, m).replace("**", "") == \
        "There was a total of 7 detections of Phishing triggered from 01 Oct to 31 Oct 2026."
    assert [x.replace("**", "") for x in cegp_exports.action_lines("Advanced Persistent Threat", apt)] == \
        ["All the detections have been Quarantined; No further action required."]
    assert [x.replace("**", "") for x in cegp_exports.action_lines("Phishing", ph)] == \
        ["All the detections have been Quarantined and Bypassed.",
         "Kindly check the Bypassed email and take necessary action accordingly."]
    titles = [t for t, _, _ in cegp_exports.threat_charts("Advanced Persistent Threat", apt)]
    assert titles == ["Sender in APT", "Recipient in APT", "Action"]


def _facts():
    F = lambda v, d: {"value": v, "display": d}                       # noqa: E731
    return {"license.expiry": F("2026-09-05", "05 Sept 2026"), "license.seats": F(2500, "2,500"),
            "license.product": "Email and Collaboration Security - Essentials", "cegp.credits": "6",
            "cegp.ib.spf": "Configured (Do not intercept)", "cegp.ib.dkim": "Default Configured (Do not intercept)",
            "cegp.ib.dmarc": "Configured (Quarantine)", "cegp.ib.spam.hpd": "Not Configured",
            "cegp.ob.dkim": F(False, "Disabled"), "cegp.adm.continuity": F(False, "Disabled"),
            "cegp.ib.virus.pwd": F(True, "Enabled without password")}


def test_end_to_end_report_and_presentation(tmp_path):
    ev = tmp_path / "evidence"
    ev.mkdir()
    _logs_zip(ev / "logs.zip")
    prof = {"client_name": "Acme Mail Limited", "product": "Cloud Email Gateway Protection", "quarter": "Q4 2026",
            "check_date": "2026-11-16", "report_date": "2026-12-02", "prepared_by": "Analyst",
            "approved_by": "Boss", "account_owner": "Owner", "evidence": {"logs": "evidence/logs.zip"},
            "options": {"rules": "cegp", "reader": "none", "fill": "manual"}, "manual_facts": _facts()}
    (tmp_path / "profile.yaml").write_text(yaml.safe_dump(prof))
    hc = build(tmp_path / "profile.yaml")
    out = tmp_path / "output"
    report = out / "Acme_Mail_Limited_CEGP_Health_Check_Report_Dec_2026.docx"
    assert report.exists() and (out / "Acme_Mail_Limited_CEGP_Product_Efficacy_Report_Dec_2026.pptx").exists()
    rows = {r.key: r.status.value for r in hc.rows_server if r.key}
    assert rows["license.expiry"] == "concern" and rows["cegp.ib.dkim"] == "concern"
    assert rows["cegp.ib.virus.pwd"] == "good" and rows["cegp.adm.continuity"] == "info"
    assert not hc.metrics.get("missing_recs")
    d = docx.Document(str(report))
    text = "\n".join(p.text for p in d.paragraphs)
    assert "Date: 02/12/2026" in text                                   # the analysts' cover date
    assert "Advanced Persistent Threat Detections" in text and "Content Detections" not in text
    assert "We exported the logs for the month of October, and there was a total of 28 detections." in text
    summary = [p.text for p in d.tables[1].rows[1].cells[-1].paragraphs]
    assert summary[0] == ("TrendAI Email and Collaboration Security - Essentials license with 2,500 units "
                          "expired on 05 September 2026.")
    assert summary[1].startswith("Email Security is currently using TrendAI Flex Credits, of which only 6%")
    assert summary[2:] == ["Inbound Protection:", "SPF and DKIM Verification is configured with action Do not "
                           "intercept messages.", "DKIM Verification having default configuration with action Do "
                           "not intercept messages.", "High Profile Domains are not configured.",
                           "Outbound Protection:", "DKIM is not configured."]
    gaps = [r.cells[-1].text for r in d.tables[3].rows]
    assert gaps[1].startswith("Email Continuity is disabled")              # general gaps first
    assert gaps[2] == "Inbound Protection:" and gaps[3].startswith("SPF in Domain-Based Authentication")
    assert "the acme.example domain is currently using the default DKIM configuration" in gaps[4]
    assert gaps[5].startswith("High Profile Domains") and gaps[6] == "Outbound Protection:"
    status = {r.cells[0].text.strip(): r.cells[2].text.strip() for r in d.tables[2].rows if len(r.cells) == 4}
    assert status["Enable File password Analysis"] == "Enabled without password"


# sha1 (first 16 hex) of the client / user / analyst names of the engagements the CEGP
# templates were made from - stored hashed so the names never enter the repository
_FORBIDDEN = {"0dfeea7b600d83fd", "3417eae433593e30", "48d65179501a143d", "54b3de64fc399208", "66a54b7979ddb5a9",
              "6fe82e54125a6fb1", "8bf92c8d84a06d26", "b7bc4359dcf473ed", "baa6b2d49dee66fe", "c11896edbc57b9c4",
              "cee9d9482816b5f7", "e77c8a07780f42b7"}


@pytest.mark.parametrize("name", ["cegp/report_template.docx", "cegp/efficacy_template.pptx"])
def test_templates_are_scrubbed(name):
    with zipfile.ZipFile(ROOT / "tmhc" / "products" / name) as z:
        xml = " ".join(z.read(n).decode("utf-8", "ignore") for n in z.namelist() if n.endswith((".xml", ".rels")))
    words = set(re.findall(r"[a-z]{4,}", xml.lower()))
    assert not [w for w in words if hashlib.sha1(w.encode()).hexdigest()[:16] in _FORBIDDEN]


def test_template_rows_match_the_rules():
    rules = yaml.safe_load((ROOT / "tmhc/products/cegp/rules.yaml").read_text(encoding="utf-8"))
    keys = {r["key"] for g in rules["server"]["groups"] for r in g["rows"] if r.get("show", True)}
    xml = zipfile.ZipFile(ROOT / "tmhc/products/cegp/report_template.docx").read("word/document.xml").decode()
    tokens = set(re.findall(r"\{\{=([\w.]+)\}\}", xml))
    assert tokens == keys


@pytest.fixture
def site(tmp_path):
    cfg_path = tmp_path / "config.yaml"
    webapp.load_config(cfg_path)
    webapp.set_password(cfg_path, "akshay", "correct-horse")
    client = TestClient(webapp.create_app(cfg_path), base_url="http://testserver")
    client.post("/login", data={"username": "akshay", "password": "correct-horse"})
    return client, tmp_path / "inbox"


def test_website_cegp_report_is_filled_in_manually(site, tmp_path):
    client, inbox = site
    page = client.get("/new?product=CEGP").text
    assert "Cloud Email Gateway Protection" in page and "Spam and the other threats" in page
    assert re.search(r'name="fill_mode" value="ocr" checked', page)      # screenshots by default
    r = client.post("/new", data={"client_name": "Acme Mail", "product": "Cloud Email Gateway Protection",
                                  "fill_mode": "manual"},
                    files={"logs_zip": ("logs.zip", _logs_zip(tmp_path / "l.zip").read_bytes())},
                    follow_redirects=False)
    assert r.status_code == 303
    folder = next((inbox / "Acme Mail").glob("CEGP *"))
    prof = yaml.safe_load((folder / "profile.yaml").read_text())
    assert prof["options"]["rules"] == "cegp" and prof["options"]["reader"] == "none"
    page = client.get(r.headers["location"]).text
    assert "detection logs found" in page
    sheet = client.get(r.headers["location"] + "/checklist").text
    assert "DKIM Verification" in sheet and "Default Configured (Do not intercept)" in sheet
    assert "Flex credits remaining" in sheet and "CEGP &gt; Inbound Protection &gt; Domain-based Authentication" in sheet
