"""Upload website: login, uploads into the inbox, safety checks."""
import io
import re
import zipfile

import pytest
import yaml

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from tmhc.web import app as webapp  # noqa: E402


@pytest.fixture
def site(tmp_path):
    cfg_path = tmp_path / "config.yaml"
    webapp.load_config(cfg_path)
    cfg = yaml.safe_load(cfg_path.read_text())
    cfg["defaults"].update(prepared_by="Analyst", zip_password="secret-pw")
    cfg_path.write_text(yaml.safe_dump(cfg))
    webapp.set_password(cfg_path, "akshay", "correct-horse")
    client = TestClient(webapp.create_app(cfg_path), base_url="http://testserver")
    return client, cfg_path, tmp_path / "inbox"


def _login(client):
    r = client.post("/login", data={"username": "akshay", "password": "correct-horse"}, follow_redirects=False)
    assert r.status_code == 303


def _docx() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("word/document.xml", "<w:document/>")
        z.writestr("word/media/image1.png", b"png")
    return buf.getvalue()


def _logs_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("Logs/Policy_x.cmpolicy", "{}")
        z.writestr("Logs/Apex One Security Agent List.csv", "a,b\n")
    return buf.getvalue()


def test_requires_login(site):
    client, _, _ = site
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"
    r = client.post("/login", data={"username": "akshay", "password": "nope"})
    assert "Wrong user name or password" in r.text


def test_upload_creates_client_folder_with_profile(site):
    client, _, inbox = site
    _login(client)
    r = client.post("/new", data={"client_name": "Acme Industries Pvt Ltd", "prepared_by": "Analyst",
                                  "approved_by": "Boss", "report_date": "2026-11-23",
                                  "latest_agent_build": "14.0.20958"},
                    files={"screenshots_docx": ("acme SS.docx", _docx()), "logs_zip": ("logs.zip", _logs_zip())},
                    follow_redirects=False)
    assert r.status_code == 303
    folder = inbox / "Acme Industries Pvt Ltd" / "SEP Q4 2026"     # client folder / product + quarter
    assert r.headers["location"] == "/r/Acme%20Industries%20Pvt%20Ltd/SEP%20Q4%202026"
    assert (folder / ".go").exists()                              # the watcher starts at once
    assert (folder / "acme SS.docx").exists() and (folder / "logs.zip").exists()
    prof = yaml.safe_load((folder / "profile.yaml").read_text())
    assert prof["client_name"] == "Acme Industries Pvt Ltd"
    assert prof["evidence"]["zip_password"] == "secret-pw"      # from server settings, not the form
    assert prof["check_date"] == "auto"
    assert not list(inbox.glob(".incoming-*"))                    # staging folder renamed away
    page = client.get(r.headers["location"]).text
    assert "policy export found" in page and "agent list found" in page


def test_rejects_bad_names_and_types(site):
    client, _, inbox = site
    _login(client)
    r = client.post("/new", data={"client_name": "../../etc", "latest_agent_build": "14.0.1"},
                    files={"logs_zip": ("l.zip", _logs_zip())},
                    follow_redirects=False)
    assert r.status_code == 303
    assert (inbox / "etc").exists() and not (inbox.parent / "etc").exists()
    r = client.post("/new", data={"client_name": "X", "latest_agent_build": "14.0.1"},
                    files={"extra": ("run.sh", b"#!/bin/sh")})
    assert "only .docx" in r.text
    assert client.get("/client/..%2F..").status_code == 404


def test_cross_site_post_blocked(site):
    client, _, _ = site
    _login(client)
    r = client.post("/settings", data={"prepared_by": "x"}, headers={"origin": "http://evil.example"})
    assert r.status_code == 403


def test_settings_keep_zip_password_when_blank(site):
    client, cfg_path, _ = site
    _login(client)
    client.post("/settings", data={"prepared_by": "New Name", "zip_password": ""})
    d = yaml.safe_load(cfg_path.read_text())["defaults"]
    assert d["prepared_by"] == "New Name" and d["zip_password"] == "secret-pw"


def test_safe_name():
    assert webapp.safe_name("  Acme / Industries: <Pvt> Ltd. ") == "Acme Industries Pvt Ltd"
    assert webapp.safe_name("..") == ""


def test_new_check_requires_latest_build(site):
    client, _, inbox = site
    _login(client)
    r = client.post("/new", data={"client_name": "Acme"}, files={"logs_zip": ("l.zip", _logs_zip())})
    assert "latest Apex One agent build" in r.text and not (inbox / "Acme").exists()


def test_settings_latest_build_prefills_form(site):
    client, cfg_path, _ = site
    _login(client)
    client.post("/settings", data={"latest_agent_build": "14.0.20958"})
    assert yaml.safe_load(cfg_path.read_text())["defaults"]["latest_agent_build"] == "14.0.20958"
    assert 'value="14.0.20958"' in client.get("/new?product=SEP").text


def test_new_report_starts_with_the_report_type(site):
    client, _, _ = site
    _login(client)
    pick = client.get("/new").text
    for short in ("SEP", "SWP", "CECP", "CEGP"):
        assert f'href="/new?product={short}"' in pick
    assert "Which report do you want to make?" in pick and 'name="client_name"' not in pick
    form = client.get("/new?product=CEGP").text
    assert "New CEGP report" in form and "Change report type" in form
    assert "Save and continue" in form and 'name="client_name"' in form
    assert client.get("/new?client=Acme").text.count("client=Acme") >= 4


# --------------------------------------------------------------------------- clients, progress
def _new(client, name, **extra):
    data = {"client_name": name, "prepared_by": "Analyst", "approved_by": "Boss",
            "account_owner": "Owner A", "latest_agent_build": "14.0.20958", **extra}
    return client.post("/new", data=data, files={"logs_zip": ("logs.zip", _logs_zip())}, follow_redirects=False)


def test_clients_page_groups_reports_by_quarter(site):
    client, _, inbox = site
    _login(client)
    assert _new(client, "Acme Ltd", quarter="Q3 2026").status_code == 303
    assert _new(client, "Acme Ltd", quarter="Q4 2026", account_owner="Owner B").status_code == 303
    assert sorted(p.name for p in (inbox / "Acme Ltd").iterdir()) == ["SEP Q3 2026", "SEP Q4 2026"]
    r = _new(client, "Acme Ltd", quarter="Q4 2026")
    assert "already has a SEP Q4 2026 report" in r.text            # one report per product and quarter
    page = client.get("/clients").text
    assert "Acme Ltd" in page and "2 reports" in page
    detail = client.get("/clients/Acme%20Ltd").text
    assert detail.index("Q4 2026") < detail.index("Q3 2026")       # newest quarter first
    # next quarter's form starts from the client's last report
    form = client.get("/new?product=SEP&client=Acme%20Ltd").text
    assert 'value="Owner B"' in form and 'value="Acme Ltd"' in form
    assert client.get("/client/Acme%20Ltd", follow_redirects=False).headers["location"] == "/clients/Acme%20Ltd"


def test_progress_api_and_activity(site):
    client, _, inbox = site
    _login(client)
    r = _new(client, "Beta Corp", quarter="Q4 2026")
    folder = inbox / "Beta Corp" / "SEP Q4 2026"
    assert client.get("/api/r/Beta%20Corp/SEP%20Q4%202026").json()["status"] == "queued"
    from tmhc import watch
    (folder / ".building").write_text("x")
    watch.Progress(folder)(42, "Reading screenshots (21 of 50)")
    st = client.get("/api/r/Beta%20Corp/SEP%20Q4%202026").json()
    assert st == {"status": "building", "pct": 42, "detail": "Reading screenshots (21 of 50)"}
    act = client.get("/api/activity").json()["active"]
    assert act[0]["client"] == "Beta Corp" and act[0]["pct"] == 42 and act[0]["url"] == r.headers["location"]
    page = client.get(r.headers["location"]).text
    assert 'id="job-progress"' in page and "42%" in page
    assert client.get("/api/r/Beta%20Corp/..%2F..").status_code == 404


def test_api_requires_login(site):
    client, _, _ = site
    assert client.get("/api/activity").status_code == 401


def test_watch_moves_old_single_folder_reports_into_client_folders(tmp_path):
    from tmhc import watch
    cfg = watch.load_config(tmp_path / "config.yaml")
    inbox = cfg["inbox"]
    old = inbox / "Gamma Industries"                              # the old layout: one folder per client
    old.mkdir()
    (old / "shots.docx").write_bytes(b"x")
    (old / "profile.yaml").write_text(yaml.safe_dump({"client_name": "Gamma Industries", "quarter": "Q3 2026",
                                                      "options": {"rules": "swp"}}))
    (old / "output").mkdir()
    (old / "output" / "r.docx").write_bytes(b"x")
    state = {"Gamma Industries": {"fp": {}, "result": "done"}}
    moved = watch.migrate_loose(cfg, state)
    assert moved == [("Gamma Industries", "Gamma Industries/SWP Q3 2026")]
    job = inbox / "Gamma Industries" / "SWP Q3 2026"
    assert (job / "shots.docx").exists() and (job / "output" / "r.docx").exists()
    assert "Gamma Industries/SWP Q3 2026" in state and watch.iter_jobs(inbox) == [job]
    # evidence dropped straight into the client folder becomes another report
    (inbox / "Gamma Industries" / "new.zip").write_bytes(b"x")
    moved = watch.migrate_loose(cfg, state)
    assert len(moved) == 1 and len(watch.iter_jobs(inbox)) == 2
    assert not (inbox / "Gamma Industries" / "new.zip").exists()


def test_delete_report_and_client(site):
    client, _, inbox = site
    _login(client)
    _new(client, "Delta Ltd", quarter="Q3 2026")
    _new(client, "Delta Ltd", quarter="Q4 2026")
    r = client.post("/r/Delta%20Ltd/SEP%20Q3%202026/delete", follow_redirects=False)
    assert r.headers["location"] == "/clients/Delta%20Ltd"
    assert [p.name for p in (inbox / "Delta Ltd").iterdir() if not p.name.startswith(".")] == ["SEP Q4 2026"]
    (inbox / "Delta Ltd" / "SEP Q4 2026" / ".building").write_text("x")       # never while it builds
    assert client.post("/clients/Delta%20Ltd/delete").status_code == 409
    (inbox / "Delta Ltd" / "SEP Q4 2026" / ".building").unlink()
    r = client.post("/clients/Delta%20Ltd/delete", follow_redirects=False)
    assert r.headers["location"] == "/clients" and not (inbox / "Delta Ltd").exists()
    assert client.post("/clients/..%2F..%2Fetc/delete").status_code == 404
    # deleting a client's only report removes the empty client folder too
    _new(client, "Echo Ltd", quarter="Q4 2026")
    r = client.post("/r/Echo%20Ltd/SEP%20Q4%202026/delete", follow_redirects=False)
    assert r.headers["location"] == "/clients" and not (inbox / "Echo Ltd").exists()


def test_cecp_service_tables_page_and_service_buttons(site):
    client, cfg_path, inbox = site
    _login(client)
    r = client.get("/cecp/services")
    assert r.status_code == 200
    for label in ("Exchange Online", "Exchange Inline", "Teams Chat", "SharePoint Online", "OneDrive", "Microsoft Teams", "Gmail",
                  "Gmail Inline", "Google Drive"):
        assert label in r.text
    assert 'id="svc-gm"' in r.text and "Trend recommended" in r.text
    page = client.get("/new?product=CECP").text
    assert "Services the client has" in page
    for sid in ("exo", "exin", "exout", "spo", "odb", "teams", "tchat", "gm", "gmi", "gmo", "gdr"):
        assert f'name="scope_{sid}"' in page                       # a button per service
    import re
    on = re.findall(r'name="scope_(\w+)" value="1" data-svc-id="\w+" checked', page)
    assert on == ["exo", "spo", "odb", "teams"]                    # new client: Microsoft services


def test_profile_keeps_exact_service_selection():
    form = {"client_name": "Acme", "product": "CECP", "_svc_form": "1", "scope_exo": "1", "scope_gm": "1",
            "scope_gdr": "1"}
    prof = webapp._profile_from_form(form, {"defaults": {}}, {})
    assert prof["options"]["scopes"] == ["exo", "gm", "gdr"] and "services" not in prof["options"]
    assert webapp._check_services(form, "CECP") is None
    assert "at least one service" in webapp._check_services({"_svc_form": "1"}, "CECP")
    # a form without the buttons (API / older page): the default Microsoft services
    prof = webapp._profile_from_form({"client_name": "Acme", "product": "CECP"}, {"defaults": {}}, {})
    assert prof["options"]["scopes"] == ["exo", "spo", "odb", "teams"]
    # older profile with Google opt-ins keeps reviewing the same services
    assert webapp.chosen_services({"options": {"rules": "cecp", "services": ["gm"]}}) == [
        "exo", "spo", "odb", "teams", "gm"]
    sep = webapp._profile_from_form({"client_name": "Acme", "product": "SEP", "latest_agent_build": "14.0.1"},
                                    {"defaults": {}}, {})
    assert "services" not in sep["options"] and "scopes" not in sep["options"]


def test_cecp_service_buttons_on_new_report_and_checklist(site):
    client, cfg_path, inbox = site
    _login(client)
    data = {"client_name": "Gmail Co", "product": "Cloud Email and Collaboration Protection", "_svc_form": "1"}
    r = client.post("/new", data=data, files={"logs_zip": ("logs.zip", _logs_zip())})
    assert "Select at least one service" in r.text                # nothing selected: refused
    data.update({"scope_exo": "1", "scope_gm": "1"})
    r = client.post("/new", data=data, files={"logs_zip": ("logs.zip", _logs_zip())}, follow_redirects=False)
    assert r.status_code == 303
    folder = next((inbox / "Gmail Co").glob("CECP Q* *"))
    prof = yaml.safe_load((folder / "profile.yaml").read_text())
    assert prof["options"]["scopes"] == ["exo", "gm"]
    url = r.headers["location"]
    assert (folder / "checklist.xlsx").exists()
    from tmhc import checklist as cl
    keys = set(cl.read_values(folder / "checklist.xlsx"))
    assert "gm.asp" in keys and "gm.name" in keys and not any(k.startswith(("spo.", "gdr.")) for k in keys)
    page = client.get(url + "/checklist").text
    # screenshots mode, nothing uploaded yet: only the upload, no tables to fill
    assert 'name="slot" value="screenshots"' in page and "cl-report" not in page
    client.post(url + "/fill-mode", data={"mode": "manual"})
    page = client.get(url + "/checklist").text
    import re
    cards = re.findall(r'class="card cl-report svc-table-card" style="padding:0" data-svc="(\w+)"', page)
    assert cards == ["exo", "gm"] and 'name="slot" value="screenshots"' not in page   # the client's services only
    assert "Exchange Online, Gmail" in page and "?step=1" in page             # changed in step 1
    # switch Google Drive on (and Gmail off) while filling in: profile, checklist rows and a rebuild
    form = {"_svc_form": "1", "scope_exo": "1", "scope_gdr": "1", "v::gm.asp": "Enabled",
            "v::gdr.fb": "Disabled", "v::gdr.name": "Drive Policy"}
    r = client.post(url + "/checklist", data=form, follow_redirects=False)
    assert r.status_code == 303 and "services=1" in r.headers["location"]
    prof = yaml.safe_load((folder / "profile.yaml").read_text())
    assert prof["options"]["scopes"] == ["exo", "gdr"]
    vals = cl.read_values(folder / "checklist.xlsx")
    assert vals["gdr.fb"]["deployed"] == "Disabled" and vals["gdr.name"]["deployed"] == "Drive Policy"
    # Gmail answer typed earlier is kept although Gmail is off now
    client.post(url + "/checklist", data={"_svc_form": "1", "scope_exo": "1", "scope_gm": "1", "scope_gdr": "1",
                                          "v::gm.asp": "Enabled"})
    client.post(url + "/checklist", data={"_svc_form": "1", "scope_exo": "1", "scope_gdr": "1"})
    assert cl.read_values(folder / "checklist.xlsx")["gm.asp"]["deployed"] == "Enabled"
    assert client.post(url + "/checklist", data={"_svc_form": "1"}).status_code == 400
    # next quarter for this client starts with the same services
    nxt = client.get("/new?product=CECP&client=Gmail%20Co").text
    import re
    assert re.findall(r'name="scope_(\w+)" value="1" data-svc-id="\w+" checked', nxt) == ["exo", "gdr"]


def test_fill_in_page_widgets_and_recommendations(site):
    import json
    client, cfg_path, inbox = site
    _login(client)
    data = {"client_name": "Widget Co", "product": "Cloud Email and Collaboration Protection", "_svc_form": "1",
            "scope_exo": "1", "fill_mode": "manual"}
    r = client.post("/new", data=data, files={"logs_zip": ("logs.zip", _logs_zip())}, follow_redirects=False)
    url = r.headers["location"]
    folder = next((inbox / "Widget Co").glob("CECP Q* *"))
    page = client.get(url + "/checklist").text
    assert 'data-actions-type="Unusual signal"' in page and "Add Disclaimer" in page     # action per threat type
    assert "data-lic-add" in page and 'type="date"' in page                              # licence date picker
    assert ">Monitor only</option>" in page and ">Incoming messages</option>" in page
    hp = page.split("High Profile User")[1].split("</tr>")[0]
    assert ">Not configured</option>" in hp and ">Not Configured</option>" not in hp and ">Enabled<" not in hp
    # the report page asks for a recommendation the rule pack does not have
    (folder / ".missing_recs.json").write_text(json.dumps([{"key": "exo.asp.collect", "component": "Collect Suspicious email",
                                                            "section": "Advanced Spam Protection", "deployed": "Disabled",
                                                            "policies": ["Default Exchange Policy ATP"]}]))
    page = client.get(url).text
    assert "Recommendation needed (1)" in page and 'name="rec::exo.asp.collect"' in page
    r = client.post(url + "/recommendations", data={"rec::exo.asp.collect": "Collect  suspicious email is off.\nEnable it."},
                    follow_redirects=False)
    assert r.status_code == 303 and "recs=1" in r.headers["location"]
    saved = yaml.safe_load((inbox / ".recommendations.yaml").read_text())
    assert saved == {"CECP": {"exo.asp.collect": "Collect suspicious email is off. Enable it."}}
    assert "Recommendation needed" not in client.get(url).text                        # saved: not asked again
    from tmhc.cli import saved_recommendations
    assert saved_recommendations(folder, "CECP") == {"exo.asp.collect": "Collect suspicious email is off. Enable it."}


def test_fill_mode_ocr_or_manual(site):
    client, cfg_path, inbox = site
    _login(client)
    page = client.get("/new?product=CECP").text
    assert 'name="fill_mode" value="ocr" checked' in page and 'name="fill_mode" value="manual"' in page
    assert "Save and continue" in page and 'name="screenshots_docx"' not in page   # step 1: details only
    prof = webapp._profile_from_form({"client_name": "Acme", "product": "CECP", "fill_mode": "manual"},
                                     {"defaults": {}, "options": {"reader": "ocr"}}, {})
    assert prof["options"]["fill"] == "manual" and prof["options"]["reader"] == "none"
    back = webapp._profile_from_form({"client_name": "Acme", "product": "CECP", "fill_mode": "ocr"},
                                     {"defaults": {}, "options": {"reader": "ocr"}}, {}, prof)
    assert back["options"]["fill"] == "ocr" and back["options"]["reader"] == "ocr"
    data = {"client_name": "Manual Co", "product": "Cloud Email and Collaboration Protection", "_svc_form": "1",
            "scope_exo": "1", "scope_teams": "1", "fill_mode": "manual"}
    r = client.post("/new", data=data, files={"logs_zip": ("logs.zip", _logs_zip())}, follow_redirects=False)
    url = r.headers["location"]
    page = client.get(url + "/checklist").text
    assert '<button name="mode" value="manual" class="on"' in page and "svc-card-pick" not in page
    assert 'name="slot" value="screenshots"' not in page and 'data-autosave' in page
    cards = re.findall(r'class="card cl-report svc-table-card" style="padding:0" data-svc="(\w+)"', page)
    assert cards == ["exo", "teams"]                                     # only the client's services
    assert 'data-svc="spo"' not in page and "Not captured in the last report" not in page   # each row once


def test_three_steps_details_settings_detections(site, tmp_path):
    """1 details (saved on their own) -> 2 settings table (+ settings exports) -> 3 logs."""
    from tmhc import watch
    client, cfg_path, inbox = site
    _login(client)
    r = client.post("/new", data={"client_name": "Acme Servers", "product": "Server & Workload Protection",
                                  "fill_mode": "manual", "latest_dsa_windows": "20.0.3.29020",
                                  "latest_dsa_linux": "20.0.3.28120"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].endswith("/checklist")      # step 1 saved -> step 2
    folder = next((inbox / "Acme Servers").glob("SWP *"))
    assert (folder / "profile.yaml").exists() and not (folder / watch.GO_FILE).exists()
    url = r.headers["location"][:-len("/checklist")]
    page = client.get(url + "/checklist").text
    assert "Step 2" in page and "Computers.csv export" in page
    assert 'name="screenshots_docx"' not in page and 'value="settings"' in page        # manual: no screenshots box
    # settings export first (loose Computers.csv), back to the table
    up = client.post(url + "/evidence", data={"next": "settings", "logs_mode": "add"},
                     files={"files": ("Computers.csv", b"Name,Platform\nsrv1,Windows\n")}, follow_redirects=False)
    assert up.headers["location"].endswith("/checklist?uploaded=1")
    # step 3: the logs zip goes next to it; both are read
    client.post(url + "/evidence", data={"logs_mode": "add"}, files={"files": ("events.zip", _logs_zip())})
    assert watch.find_evidence(folder)["logs"] == ["events.zip", "."]
    report = client.get(url).text
    assert "Step 3 &middot; Detections and presentation" in report and "Intrusion Prevention" in report
    details = client.get(url + "?step=1").text                                    # step 1 on its own page
    assert "Client and report details" in details and 'action="' + url + '/details"' in details


def test_saved_settings_build_without_uploads(tmp_path):
    """A manual report with no files yet still builds when its settings are saved (.go)."""
    from tmhc import watch
    folder = tmp_path / "inbox" / "Acme" / "CEGP Q4 2026"
    folder.mkdir(parents=True)
    (folder / "profile.yaml").write_text(yaml.safe_dump({
        "client_name": "Acme", "product": "Cloud Email Gateway Protection", "quarter": "Q4 2026",
        "check_date": "2026-11-16", "report_date": "2026-12-02", "evidence": {},
        "options": {"rules": "cegp", "reader": "none", "fill": "manual"},
        "manual_facts": {"cegp.ob.dkim": {"value": False, "display": "Disabled"}}}))
    cfg = watch.load_config(tmp_path / "config.yaml")
    cfg["inbox"] = tmp_path / "inbox"
    state: dict = {}
    assert not watch.scan_once(cfg, state, force_settle=True)                # nothing saved yet: no build
    (folder / watch.GO_FILE).write_text("now")
    assert watch.scan_once(cfg, state, force_settle=True)
    assert list((folder / "output").glob("*CEGP_Health_Check_Report*.docx"))


def _encrypted_zip(tmp_path, password: str) -> bytes:
    import shutil
    import subprocess
    if not shutil.which("zip"):
        pytest.skip("zip command not installed")
    src = tmp_path / "zsrc"
    src.mkdir(exist_ok=True)
    (src / "Policy_x.cmpolicy").write_text("{}")
    (src / "Apex One Security Agent List.csv").write_text("a,b\n")
    out = tmp_path / f"enc-{password}.zip"
    subprocess.run(["zip", "-q", "-P", password, "-r", str(out), "."], cwd=src, check=True)
    return out.read_bytes()


def test_zip_password_default_then_asked(site, tmp_path):
    from tmhc.cli import zip_password_for, zip_passwords
    client, cfg_path, inbox = site                     # the server's password is "secret-pw"
    _login(client)
    # 1) the usual password opens it without asking, and is kept for the report
    r = client.post("/new", data={"client_name": "Zip Co", "product": "Standard Endpoint Protection",
                                  "latest_agent_build": "14.0.20958"},
                    files={"logs_zip": ("logs.zip", _encrypted_zip(tmp_path, "novirus"))}, follow_redirects=False)
    assert r.status_code == 303, r.text[-600:]
    folder = next((inbox / "Zip Co").iterdir())
    assert yaml.safe_load((folder / "profile.yaml").read_text())["evidence"]["zip_password"] == "novirus"
    page = client.get(r.headers["location"]).text
    assert "logs zip opened" in page and "Zip password needed" not in page
    # 2) another password: the page asks, a wrong one is refused, the right one kept
    url = r.headers["location"]
    client.post(url + "/evidence", data={"logs_mode": "replace"},
                files={"files": ("other.zip", _encrypted_zip(tmp_path, "S3cret!"))})
    page = client.get(url).text
    assert "Zip password needed" in page and "other.zip" in page
    bad = client.post(url + "/zip-password", data={"zip_password": "nope"}, follow_redirects=False)
    assert bad.headers["location"].endswith("?zippw=wrong")
    ok = client.post(url + "/zip-password", data={"zip_password": "S3cret!"}, follow_redirects=False)
    assert ok.headers["location"].endswith("?zippw=ok")
    assert yaml.safe_load((folder / "profile.yaml").read_text())["evidence"]["zip_password"] == "S3cret!"
    assert "Zip password needed" not in client.get(url).text
    assert zip_password_for(folder / "other.zip", zip_passwords("x")) is None
    assert zip_password_for(folder / "other.zip", zip_passwords("S3cret!")) == "S3cret!"


def test_upload_with_an_empty_file_box_and_the_same_report_again(site):
    """A form with an input left empty used to fail the whole upload (422); making a report
    that already exists offers to open it or make a second one."""
    client, _, inbox = site
    _login(client)
    details = {"client_name": "Again Co", "product": "Server & Workload Protection",
               "latest_dsa_windows": "20.0.3.29020", "latest_dsa_linux": "20.0.3.28120"}
    r = client.post("/new", data=details, follow_redirects=False)
    url = r.headers["location"][:-len("/checklist")]
    empty = ("files", ("", b"", "application/octet-stream"))
    for _ in range(2):                                            # and uploading the same file again
        up = client.post(url + "/evidence", data={"next": "settings", "logs_mode": "add"},
                         files=[empty, ("files", ("Computers.csv", b"Name\nsrv1\n", "text/csv"))],
                         follow_redirects=False)
        assert up.status_code == 303 and up.headers["location"].endswith("/checklist?uploaded=1")
    none = client.post(url + "/evidence", data={"logs_mode": "add"}, files=[empty], follow_redirects=False)
    assert none.headers["location"].endswith("?upload=none")
    page = client.post("/new", data=details).text
    assert "already has a SWP" in page and "Open the existing report" in page and 'name="another"' in page
    r2 = client.post("/new", data={**details, "another": "1"}, follow_redirects=False)
    assert r2.status_code == 303 and len(list((inbox / "Again Co").iterdir())) == 2


def test_settings_autosave_and_mode_switch(site):
    """Step 2 saves each change without a Save button (JSON answer), and the page shows
    either the screenshots way or the manual way - never both."""
    client, cfg_path, inbox = site
    _login(client)
    r = client.post("/new", data={"client_name": "Auto Co", "product": "Cloud Email and Collaboration Protection",
                                  "_svc_form": "1", "scope_exo": "1"}, follow_redirects=False)
    url = r.headers["location"][:-len("/checklist")]
    folder = next((inbox / "Auto Co").glob("CECP *"))
    page = client.get(url + "/checklist").text
    assert 'name="slot" value="screenshots"' in page and "data-autosave" not in page        # OCR: upload first
    # screenshots uploaded but not read yet: a waiting card that reloads itself, still no tables
    client.post(url + "/evidence", data={"next": "settings", "logs_mode": "add"},
                files={"files": ("shots.docx", b"PK\x03\x04")})
    page = client.get(url + "/checklist").text
    assert "Reading the screenshots" in page and "data-reload-when-done" in page and "data-autosave" not in page
    # switch to manual: every table, no screenshots box; the profile stops reading screenshots
    r = client.post(url + "/fill-mode", data={"mode": "manual"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].endswith("/checklist")
    prof = yaml.safe_load((folder / "profile.yaml").read_text())
    assert prof["options"]["fill"] == "manual" and prof["options"]["reader"] == "none"
    page = client.get(url + "/checklist").text
    assert "data-autosave" in page and 'name="slot" value="screenshots"' not in page and "Reading the screenshots" not in page
    # autosave: JSON back, value stored, report queued
    r = client.post(url + "/checklist", data={"v::exo.asp": "Enabled"}, headers={"X-Autosave": "1"})
    assert r.status_code == 200 and r.json()["saved"] == 1
    from tmhc import checklist as cl
    assert cl.read_values(folder / "checklist.xlsx")["exo.asp"]["deployed"] == "Enabled"
    assert client.post(url + "/checklist", data={"v::exo.asp": "Enabled"}, headers={"X-Autosave": "1"}).json()["saved"] == 0
    # and back to screenshots
    client.post(url + "/fill-mode", data={"mode": "ocr"})
    prof = yaml.safe_load((folder / "profile.yaml").read_text())
    assert prof["options"]["fill"] == "ocr" and prof["options"]["reader"] == "ocr"


def test_settings_upload_boxes(site, tmp_path):
    """Step 2 has one upload box per kind of file: screenshots, the policy exports (a zip is
    unpacked to its exports, password tried) and the optional computer list."""
    import io
    import subprocess
    client, cfg_path, inbox = site
    _login(client)
    r = client.post("/new", data={"client_name": "Box Co", "product": "Server & Workload Protection",
                                  "latest_dsa_windows": "20.0.3.1", "latest_dsa_linux": "20.0.3.1"},
                    follow_redirects=False)
    url = r.headers["location"][:-len("/checklist")]
    folder = next((inbox / "Box Co").glob("SWP *"))
    page = client.get(url + "/checklist").text
    for slot in ("screenshots", "exports", "computers"):
        assert f'name="slot" value="{slot}"' in page
    assert "?v=" in page                                          # static files carry a version stamp

    def up(slot, name, data, **extra):
        return client.post(url + "/evidence", data={"next": "settings", "slot": slot, **extra},
                           files={"files": (name, data)}, follow_redirects=False)

    r = up("screenshots", "shots.zip", b"PK")                     # wrong kind for the box
    assert "uperr=" in r.headers["location"] and not list(folder.glob("*.zip"))
    assert up("screenshots", "Shots.docx", b"PK\x03\x04").headers["location"].endswith("uploaded=screenshots")
    import shutil
    if not shutil.which("zip"):                               # making a password zip needs the zip tool
        client.post(url + "/evidence", data={"next": "settings", "slot": "computers"},
                    files={"files": ("export (3).csv", b"Name\nA\n")})
        assert (folder / "Computers.csv").exists()
        pytest.skip("zip not installed - the password-zip part of this test needs it")
    # a zip with the policy exports, protected with the usual password
    src = tmp_path / "src"
    src.mkdir()
    (src / "Win.xml").write_text("<Export/>")
    (src / "notes.txt").write_text("x")
    subprocess.run(["zip", "-q", "-j", "-P", "novirus", str(tmp_path / "p.zip"), str(src / "Win.xml"),
                    str(src / "notes.txt")], check=True)
    assert up("exports", "policies.zip", (tmp_path / "p.zip").read_bytes()).headers["location"].endswith("uploaded=exports")
    assert (folder / "Win.xml").exists() and not list(folder.glob("*.zip")) and not (folder / "notes.txt").exists()
    # another password: asked for, then accepted
    subprocess.run(["zip", "-q", "-j", "-P", "s3cret", str(tmp_path / "q.zip"), str(src / "Win.xml")], check=True)
    r = up("exports", "q.zip", (tmp_path / "q.zip").read_bytes())
    assert "password" in r.headers["location"]
    assert 'name="zip_password"' in client.get(r.headers["location"]).text
    assert up("exports", "q.zip", (tmp_path / "q.zip").read_bytes(), zip_password="s3cret").headers["location"].endswith("uploaded=exports")
    # the computer list keeps the name the reader looks for
    up("computers", "export (3).csv", b"Name\nA\n")
    assert (folder / "Computers.csv").exists()
    from tmhc import watch
    assert sorted(watch.find_evidence(folder)) == ["logs", "screenshots_docx"]
    # remove a whole box
    client.post(url + "/evidence/remove", data={"next": "settings", "slot": "exports"})
    assert not list(folder.glob("*.xml"))


def test_version_is_public_and_shown(site):
    client, cfg_path, inbox = site
    r = client.get("/version")
    assert r.status_code == 200 and r.text.strip()
    _login(client)
    assert f"v {r.text.strip()}" in client.get("/").text


def test_dashboard_and_polling_skip_unneeded_outputs(site, monkeypatch):
    client, _, _ = site
    _login(client)
    assert _new(client, "Alpha", quarter="Q1 2026").status_code == 303
    assert 'id="report-search"' in client.get("/").text

    def unexpected(folder):
        pytest.fail(f"Unnecessary report read for {folder}")

    monkeypatch.setattr(webapp, "_outputs", unexpected)
    monkeypatch.setattr(webapp, "_pending_count", unexpected)
    page = client.get("/?tab=cecp").text
    assert "No CECP reports yet" in page and "Alpha" not in page
    assert "1 report" in page and "Service tables" in page
    assert client.get("/api/activity").json()["active"][0]["client"] == "Alpha"
