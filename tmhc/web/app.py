"""Upload website for health-check evidence.

    python -m tmhc web                      # uses ~/healthcheck/config.yaml
    python -m tmhc web --set-password NAME  # create/change a login

The site writes each report into the watcher's inbox as
inbox/<client>/<product> <quarter>/ (same layout as copying by hand), and the
background watcher builds it - the build keeps running whatever page you are
on; every page shows its progress. It never
talks to the internet; the zip password lives in config.yaml on the server.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import os
import re
from collections import OrderedDict
import secrets
import shutil
import time
import zipfile
from urllib.parse import quote
from pathlib import Path
from typing import Optional

import yaml
from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .. import checklist as cl
from .. import products
from ..cli import (LOGO_EXT, RECS_FILE, client_logo, log_entries, saved_recommendations, zip_password_for,
                   zip_passwords)
from ..engine.evaluate import load_rules, rules_for, selected_services, service_choices
from ..products.cecp.services import chosen_services, service_of, service_tables
from ..sources import screenshots
from ..cli import make_checklist
from ..watch import (DEFAULT_CONFIG, GO_FILE, _load_state, _save_state, client_status, find_evidence, iter_clients, iter_jobs,
                     job_key, load_config, quarter_of, unique_dir)
from ..watch import safe_name as watch_safe_name

HERE = Path(__file__).resolve().parent
MAX_UPLOAD = 1024 * 1024 * 1024        # 1 GB per file
SESSION_HOURS = 12
COOKIE = "tmhc_session"
EVIDENCE_EXT = {".docx", ".zip", ".csv", ".cmpolicy", ".xml"}
# products with a rule pack: tab id -> (product name, rule pack). More as packs are added.
# the products (tabs) of the console - each one is a folder in tmhc/products
def _build_id() -> str:
    """The installed version (deploy/install.sh writes tmhc/BUILD): footer and /version."""
    try:
        return (HERE.parent / "BUILD").read_text(encoding="utf-8").strip() or "dev"
    except OSError:
        return "dev"


BUILD_ID = _build_id()

PRODUCT_INFO = OrderedDict((p.short, {"name": p.name, "rules": p.rules, "fill": p.fill, "evidence": p.evidence,
                                     "settings_how": p.settings_how, "settings_exports": p.settings_exports,
                                     "detections": p.detections, "uploads": p.uploads})
                           for p in products.PRODUCTS.values())


def report_sections(short: str) -> list[tuple[str, int]]:
    """What a product's report covers: the settings sections of its rule pack and how
    many rows each has (shown on the New report page)."""
    try:
        rules = yaml.safe_load(products.get(short).rules_file.read_text(encoding="utf-8")) or {}
    except OSError:
        return []
    out: "OrderedDict[str, int]" = OrderedDict()
    for part in ("server", "policy"):
        for g in (rules.get(part) or {}).get("groups") or []:
            head = re.sub(r"\s*[-\u2013]?\s*\{[^}]*\}.*$", "", str(g.get("heading") or "")).strip(" :>-") or "Settings"
            n = sum(1 for r in g.get("rows") or [] if r.get("show", True) is not False)
            if n:
                out[head] = out.get(head, 0) + n
    return list(out.items())
PRODUCTS = [v["name"] for v in PRODUCT_INFO.values()]
BUILD_RE = re.compile(r"\d+\.\d+\.\d+(\.\d+)?")
# latest-build settings per product: (form/profile key, label, example)
BUILD_FIELDS = {p.short: list(p.build_fields) for p in products.PRODUCTS.values() if p.build_fields}


def product_short(prof_or_name) -> str:
    """'SEP' / 'SWP' / 'CECP' from a profile dict or a product name."""
    if isinstance(prof_or_name, dict):
        p = products.by_rules((prof_or_name.get("options") or {}).get("rules"))
        if p:
            return p.short
        prof_or_name = prof_or_name.get("product", "")
    return products.by_name(prof_or_name).short


def _check_builds(form: dict, short: str) -> Optional[str]:
    for key, label, ex in BUILD_FIELDS.get(short, []):
        if not BUILD_RE.fullmatch(form.get(key, "").strip()):
            return (f"Enter {label[0].lower() + label[1:]} (e.g. {ex}). Save it in Settings so it is filled in "
                    "for every client.")
    return None


# --------------------------------------------------------------------------
# config + auth
# --------------------------------------------------------------------------
def _hash(password: str, salt: Optional[str] = None) -> str:
    salt = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 200_000)
    return f"pbkdf2${salt}${dk.hex()}"


def _check(password: str, stored: str) -> bool:
    try:
        _, salt, _ = stored.split("$")
    except ValueError:
        return False
    return hmac.compare_digest(_hash(password, salt), stored)


def _save_config(path: Path, cfg: dict) -> None:
    data = dict(cfg)
    data["inbox"] = str(data["inbox"])
    text = path.read_text(encoding="utf-8") if path.exists() else ""
    header = "".join(l for l in text.splitlines(True) if l.startswith("#")) or "# Health-check settings\n"
    tmp = path.with_suffix(".tmp")
    tmp.write_text(header + yaml.safe_dump(data, sort_keys=False, allow_unicode=True), encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(path)


def set_password(config_path: Path, user: str, password: str) -> None:
    cfg = load_config(config_path)
    web = cfg.setdefault("web", {})
    web.setdefault("secret", secrets.token_hex(32))
    web.setdefault("users", {})[user] = _hash(password)
    _save_config(config_path, cfg)


def _sign(secret: str, payload: str) -> str:
    return hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()


def _make_cookie(secret: str, user: str) -> str:
    exp = int(time.time()) + SESSION_HOURS * 3600
    payload = f"{user}|{exp}"
    return f"{payload}|{_sign(secret, payload)}"


def _read_cookie(secret: str, value: str) -> Optional[str]:
    try:
        user, exp, sig = value.rsplit("|", 2)
    except (ValueError, AttributeError):
        return None
    if not hmac.compare_digest(sig, _sign(secret, f"{user}|{exp}")) or int(exp) < time.time():
        return None
    return user


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
safe_name = watch_safe_name


def _client_folder(cfg: dict, client: str) -> Path:
    inbox: Path = cfg["inbox"]
    folder = (inbox / client).resolve()
    if folder.parent != inbox.resolve() or not folder.is_dir() or client.startswith((".", "_")):
        raise HTTPException(404, "client not found")
    return folder


def _job_dir(cfg: dict, client: str, job: str) -> Path:
    parent = _client_folder(cfg, client)
    folder = (parent / job).resolve()
    if folder.parent != parent or not folder.is_dir() or job.startswith((".", "_")) or job == "output":
        raise HTTPException(404, "report not found")
    return folder


MAX_LOGO = 5 * 1024 * 1024


async def _save_logo(up: UploadFile, client_dir: Path) -> Optional[str]:
    """Keep the client's logo (title slide of the presentation) in the client's folder.
    Returns an error message, or None when saved."""
    ext = Path(up.filename or "").suffix.lower()
    if ext not in LOGO_EXT:
        return "The logo must be a .png or .jpg image."
    data = await up.read(MAX_LOGO + 1)
    if len(data) > MAX_LOGO:
        return "The logo is larger than 5 MB."
    try:
        import io

        from PIL import Image
        with Image.open(io.BytesIO(data)) as im:
            im.verify()
    except Exception:
        return "The logo file is not a readable image."
    client_dir.mkdir(parents=True, exist_ok=True)
    for old in client_dir.glob("logo.*"):
        if old.suffix.lower() in LOGO_EXT:
            old.unlink()
    (client_dir / f"logo{'.jpg' if ext == '.jpeg' else ext}").write_bytes(data)
    return None


def _files(form, name: str) -> list:
    """The files chosen in the form's `name` inputs. An input left empty arrives as an empty
    string - skipped here (FastAPI's list[UploadFile] would refuse the whole upload)."""
    return [u for u in form.getlist(name) if hasattr(u, "filename") and u.filename]


def _file(form, name: str):
    got = _files(form, name)
    return got[0] if got else None


async def _save_upload(up: UploadFile, dest: Path) -> int:
    size = 0
    with dest.open("wb") as fh:
        while chunk := await up.read(1024 * 1024):
            size += len(chunk)
            if size > MAX_UPLOAD:
                fh.close()
                dest.unlink(missing_ok=True)
                raise HTTPException(413, f"{up.filename} is larger than 1 GB")
            fh.write(chunk)
    return size


def _go(folder: Path) -> None:
    """Ask the watcher to build this report now (no waiting for the copy to settle)."""
    (folder / GO_FILE).write_text(dt.datetime.now().isoformat(), encoding="utf-8")


# --------------------------------------------------------------------------
ZIP_PW_NEEDED = ".zip_password_needed.json"     # zips no known password opens - the report page asks


def _check_evidence(folder: Path, zip_password: str, short: str = "SEP") -> list[str]:
    """Quick look at what was uploaded, so problems show up immediately. A protected zip is
    tried with the report's password, the server's, then the usual one; the one that opens
    it is kept for the report, and if none does the report page asks for it."""
    notes: list[str] = []
    ev = find_evidence(folder)
    if ev.get("screenshots_docx"):
        try:
            with zipfile.ZipFile(folder / ev["screenshots_docx"]) as z:
                n = sum(1 for m in z.namelist() if m.startswith("word/media/"))
            notes.append(f"ok: screenshots file has {n} pictures")
        except zipfile.BadZipFile:
            notes.append("problem: the screenshots file is not a valid Word .docx")
    prof = _read_profile(folder) if (folder / "profile.yaml").exists() else {}
    saved = str((prof.get("evidence") or {}).get("zip_password") or "")
    candidates = zip_passwords(saved, zip_password)
    zips = [n for n in log_entries(ev.get("logs")) if n != "."]
    all_names: list[str] = []
    needed: list[str] = []
    found = saved
    for zname in zips:
        label = zname if len(zips) > 1 else "logs zip"
        try:
            pw = zip_password_for(folder / zname, candidates)
            if pw is None:
                needed.append(zname)
                notes.append(f"problem: {zname} is password-protected and none of the saved passwords opens it "
                             "- enter its password below")
                continue
            if pw:
                found = pw
                candidates = zip_passwords(pw, *candidates)
            with zipfile.ZipFile(folder / zname) as z:
                names = z.namelist()
            notes.append(f"ok: {label} opened ({len(names)} files)")
            all_names += names
        except zipfile.BadZipFile:
            notes.append(f"problem: {zname if len(zips) > 1 else 'the logs file'} is not a valid zip")
    if prof and found != saved:                         # the password that worked, for this report's builds
        prof.setdefault("evidence", {})["zip_password"] = found
        _write_profile(folder, prof)
    if needed:
        (folder / ZIP_PW_NEEDED).write_text(json.dumps(needed), encoding="utf-8")
    else:
        (folder / ZIP_PW_NEEDED).unlink(missing_ok=True)
    if all_names:
        check = products.get(short).hook("check_logs")      # products/<product>/plugin.py
        notes.extend(check(all_names) if check else [])
    return notes


def _zip_needed(folder: Path) -> list[str]:
    try:
        return [z for z in json.loads((folder / ZIP_PW_NEEDED).read_text(encoding="utf-8")) if (folder / z).exists()]
    except (OSError, ValueError):
        return []


def _profile_from_form(form: dict, cfg: dict, ev: dict, old: Optional[dict] = None) -> dict:
    d = cfg.get("defaults") or {}
    prof = dict(old or {})
    short = product_short(form.get("product") or (old or {}).get("product") or "SEP")
    prof.update({
        "client_name": form["client_name"].strip(),
        "product": PRODUCT_INFO[short]["name"],
        "quarter": form.get("quarter", "").strip() or "auto",
        "check_date": form.get("check_date", "").strip() or "auto",
        "report_date": form.get("report_date", "").strip() or dt.date.today().isoformat(),
        "prepared_by": form.get("prepared_by", "").strip(),
        "approved_by": form.get("approved_by", "").strip(),
        "account_owner": form.get("account_owner", "").strip(),
        "location": form.get("location", "").strip() or "Remotely",
        "customer_attendance": form.get("customer_attendance", "").strip() or "Console Access",
        "trend_attendance": form.get("trend_attendance", "").strip() or form.get("prepared_by", "").strip(),
    })
    for key, _, _ in BUILD_FIELDS.get(short, []):
        prof[key] = form.get(key, "").strip() or d.get(key, "")
    evidence = dict(prof.get("evidence") or {})
    evidence.update(ev)
    # a password found for this report's zips stays; otherwise the server's default
    evidence["zip_password"] = evidence.get("zip_password") or d.get("zip_password", "")
    evidence.setdefault("checklist", "checklist.xlsx")
    prof["evidence"] = evidence
    prof["options"] = dict(old.get("options") if old and old.get("options") else (cfg.get("options") or {"reader": "ocr"}))
    prof["options"]["rules"] = PRODUCT_INFO[short]["rules"]
    # how the settings are filled: from the screenshots (OCR) or by hand on "Fill in settings"
    fill = str(form.get("fill_mode") or prof["options"].get("fill") or PRODUCT_INFO[short]["fill"]).lower()
    fill = "manual" if fill == "manual" else "ocr"
    prof["options"]["fill"] = fill
    if fill == "manual":
        prof["options"]["reader"] = "none"                    # no screenshot reading
    elif str(prof["options"].get("reader", "")).lower() in ("", "none"):
        prof["options"]["reader"] = (cfg.get("options") or {}).get("reader") or "ocr"
    if service_choices(PRODUCT_INFO[short]["rules"]):
        prof["options"]["scopes"] = chosen_services(form, PRODUCT_INFO[short]["rules"])
    else:
        prof["options"].pop("scopes", None)
    prof["options"].pop("services", None)          # older opt-in list, replaced by scopes
    return prof


def _action_widget(spec: Optional[dict], deployed: str) -> Optional[dict]:
    """One dropdown per threat type of an action list ("Spam: Quarantine" ...), pre-set from the answer."""
    if not spec:
        return None
    import re as _re
    text = str(deployed or "")
    mode = ""
    for md in spec.get("modes") or []:
        if md.lower() in text.lower():
            mode = md
    types = []
    for t in spec.get("types", []):
        opts = (spec.get("per_type") or {}).get(t) or spec.get("options", [])
        found = ""
        m = _re.search(r"\s*/\s*".join(_re.escape(x.strip()) for x in t.split("/")) + r"\s*:\s*", text, _re.I)
        if m:
            rest = text[m.end():]
            for o in sorted(opts, key=len, reverse=True):          # longest option first ("Move to Spam")
                if rest.lower().startswith(o.lower()):
                    found = o
                    break
        types.append({"name": t, "options": opts, "selected": found})
    if not mode and spec.get("modes") and any(t["selected"] for t in types):
        mode = spec["modes"][-1]                    # a per-type list is a custom action
    return {"modes": spec.get("modes") or [], "mode": mode, "types": types}


def _licence_widget(deployed: str) -> list[dict]:
    """Licence rows (date picker + units) from the License field."""
    from ..products.cecp.derive import license_entries
    entries = license_entries(deployed) if deployed else []
    if not entries and deployed:
        from ..engine.evaluate import _to_date
        d = _to_date(deployed)
        entries = [(d, "")] if d else []
    return [{"date": d.isoformat(), "units": u} for d, u in entries] or [{"date": "", "units": ""}]


def _check_services(form: dict, short: str) -> Optional[str]:
    rules = PRODUCT_INFO[short]["rules"]
    if service_choices(rules) and not chosen_services(form, rules):
        return "Select at least one service the client has (the service buttons under Services)."
    return None


def _write_profile(folder: Path, prof: dict) -> None:
    header = "# Written by the health-check website. Editing on the website rebuilds the report.\n"
    (folder / "profile.yaml").write_text(header + yaml.safe_dump(prof, sort_keys=False, allow_unicode=True),
                                         encoding="utf-8")


def _read_profile(folder: Path) -> dict:
    p = folder / "profile.yaml"
    return (yaml.safe_load(p.read_text(encoding="utf-8")) or {}) if p.exists() else {}


def _outputs(folder: Path) -> dict:
    out = folder / "output"
    reports = sorted(out.glob("*.docx"), key=lambda p: p.stat().st_mtime) if out.is_dir() else []
    report = reports[-1] if reports else None
    review = report.with_name(report.stem + "_review.xlsx") if report else None
    decks = sorted(out.glob("*.pptx"), key=lambda p: p.stat().st_mtime) if out.is_dir() else []
    return {"report": report, "review": review if review and review.exists() else None,
            "presentation": decks[-1] if decks else None,
            "checklist": folder / "checklist.xlsx" if (folder / "checklist.xlsx").exists() else None}


def _fmt_time(ts: float) -> str:
    return dt.datetime.fromtimestamp(ts).strftime("%d %b %Y %H:%M")


# --------------------------------------------------------------------------
# reports and clients
# --------------------------------------------------------------------------
def _job_url(folder: Path) -> str:
    from urllib.parse import quote
    return f"/r/{quote(folder.parent.name)}/{quote(folder.name)}"


def _quarter_key(q: str) -> tuple:
    m = re.match(r"Q([1-4])\s+(\d{4})", q or "")
    return (int(m.group(2)), int(m.group(1))) if m else (0, 0)


def _pending_count(folder: Path) -> int:
    try:
        return len(json.loads((folder / ".not_captured.json").read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return 0


SETTINGS_EXT = (".docx", ".csv", ".xml", ".cmpolicy")      # step 2 uploads (screenshots, settings exports)


def _job_row(folder: Path, state: dict) -> dict:
    prof = _read_profile(folder)
    st = client_status(folder, state)
    short = product_short(prof)
    return {"folder": folder, "job": folder.name, "client_dir": folder.parent.name,
            "client": prof.get("client_name", folder.parent.name), "short": short,
            "product": PRODUCT_INFO[short]["name"], "quarter": quarter_of(prof),
            "prepared_by": prof.get("prepared_by", ""),
            "check_date": prof.get("check_date", "") if prof.get("check_date") != "auto" else "",
            "status": st["status"], "detail": st["detail"], "pct": st.get("pct", 0),
            "updated": _fmt_time(folder.stat().st_mtime), "mtime": folder.stat().st_mtime,
            "outputs": _outputs(folder), "url": _job_url(folder), "pending": _pending_count(folder)}


def _all_jobs(inbox: Path) -> list[dict]:
    state = _load_state(inbox)
    return [_job_row(j, state) for j in iter_jobs(inbox)]


def _clients(inbox: Path, jobs: list[dict]) -> list[dict]:
    by: dict[str, list[dict]] = {}
    for j in jobs:
        by.setdefault(j["client_dir"], []).append(j)
    out = []
    for c in iter_clients(inbox):
        js = sorted(by.get(c.name, []), key=lambda j: (_quarter_key(j["quarter"]), j["mtime"]), reverse=True)
        name = js[0]["client"] if js else c.name
        out.append({"dir": c.name, "name": name, "reports": js, "count": len(js),
                    "products": sorted({j["short"] for j in js}, key=list(PRODUCT_INFO).index),
                    "last_quarter": js[0]["quarter"] if js else "",
                    "busy": any(j["status"] in ("building", "queued") for j in js),
                    "mtime": max([j["mtime"] for j in js] + [c.stat().st_mtime])})
    return sorted(out, key=lambda c: c["name"].lower())


def _latest_profile(cfg: dict, client_dir: str, short: str) -> dict:
    """The most recent report of this client (same product first) - to start next quarter's."""
    folder = cfg["inbox"] / client_dir
    if not client_dir or not folder.is_dir() or client_dir.startswith((".", "_")):
        return {}
    best, best_any = None, None
    for job in iter_jobs(cfg["inbox"]):
        if job.parent.name != client_dir:
            continue
        prof = _read_profile(job)
        k = (_quarter_key(quarter_of(prof)), job.stat().st_mtime)
        if best_any is None or k > best_any[0]:
            best_any = (k, prof)
        if product_short(prof) == short and (best is None or k > best[0]):
            best = (k, prof)
    return (best or best_any or (None, {}))[1]


# --------------------------------------------------------------------------
# app
# --------------------------------------------------------------------------
def create_app(config_path: Path = DEFAULT_CONFIG) -> FastAPI:
    app = FastAPI(title="Health Check Reports", docs_url=None, redoc_url=None, openapi_url=None)
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
    templates = Jinja2Templates(directory=HERE / "templates")
    templates.env.globals["service_choices"] = service_choices
    templates.env.globals["chosen_services"] = chosen_services
    templates.env.globals["now_year"] = dt.date.today().year
    templates.env.globals["products_info"] = PRODUCT_INFO
    templates.env.globals["build_id"] = BUILD_ID
    # stamp on /static links: a deploy is picked up at once, not after the browser's cache runs out
    templates.env.globals["static_v"] = lambda: str(int(max(
        (HERE / "static" / n).stat().st_mtime for n in ("app.js", "style.css"))))

    def cfg() -> dict:
        return load_config(config_path)

    def user_of(request: Request) -> Optional[str]:
        c = cfg()
        web = c.get("web") or {}
        if not web.get("secret") or not web.get("users"):
            return None
        u = _read_cookie(web["secret"], request.cookies.get(COOKIE, ""))
        return u if u in web["users"] else None

    def render(request: Request, template: str, **ctx):
        ctx.setdefault("user", user_of(request))
        return templates.TemplateResponse(request, template, ctx)

    @app.middleware("http")
    async def guard(request: Request, call_next):
        path = request.url.path
        if request.method == "POST":
            # same-origin check (cookie is SameSite=Strict as well)
            origin = request.headers.get("origin") or request.headers.get("referer") or ""
            host = request.headers.get("host", "")
            if origin and re.sub(r"^https?://", "", origin).split("/")[0] != host:
                return HTMLResponse("Cross-site request refused", status_code=403)
        if path.startswith("/static") or path in ("/login", "/favicon.ico", "/version"):
            return await call_next(request)
        if not user_of(request):
            if path.startswith("/api/"):
                return JSONResponse({"error": "signed out"}, status_code=401)
            return RedirectResponse("/login", status_code=303)
        resp = await call_next(request)
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    # ---------------- login ------------------------------------------------
    @app.get("/version", response_class=PlainTextResponse)
    def version():
        """The version this server runs (checked by deploy/install.sh after a restart)."""
        return BUILD_ID

    @app.get("/login", response_class=HTMLResponse)
    def login_page(request: Request):
        configured = bool((cfg().get("web") or {}).get("users"))
        return render(request, "login.html", configured=configured, error=None)

    @app.post("/login")
    def login(request: Request, username: str = Form(...), password: str = Form(...)):
        c = cfg()
        web = c.get("web") or {}
        stored = (web.get("users") or {}).get(username.strip())
        if not stored or not _check(password, stored):
            time.sleep(1.0)                            # slow down guessing
            return render(request, "login.html", configured=True, error="Wrong user name or password")
        resp = RedirectResponse("/", status_code=303)
        resp.set_cookie(COOKIE, _make_cookie(web["secret"], username.strip()), httponly=True,
                        samesite="strict", max_age=SESSION_HOURS * 3600)
        return resp

    @app.post("/logout")
    def logout():
        resp = RedirectResponse("/login", status_code=303)
        resp.delete_cookie(COOKIE)
        return resp

    # ---------------- dashboard ----------------------------------------------
    @app.get("/", response_class=HTMLResponse)
    def index(request: Request, tab: str = "SEP"):
        c = cfg()
        tab = tab.upper() if tab.upper() in PRODUCT_INFO else "SEP"
        jobs = _all_jobs(c["inbox"])
        counts = {k: sum(1 for j in jobs if j["short"] == k) for k in PRODUCT_INFO}
        rows = sorted((j for j in jobs if j["short"] == tab), key=lambda j: j["mtime"], reverse=True)
        this_q = f"Q{(dt.date.today().month - 1) // 3 + 1} {dt.date.today().year}"
        stats = {"clients": len(list(iter_clients(c["inbox"]))), "reports": len(jobs),
                 "quarter": this_q, "this_quarter": sum(1 for j in jobs if j["quarter"] == this_q),
                 "active": sum(1 for j in jobs if j["status"] in ("building", "queued")),
                 "attention": sum(1 for j in jobs if j["status"] == "error" or
                                  (j["status"] == "done" and j["pending"]))}
        prod = {}
        for k in PRODUCT_INFO:
            mine = sorted((j for j in jobs if j["short"] == k), key=lambda j: j["mtime"], reverse=True)
            prod[k] = {"count": len(mine), "done": sum(1 for j in mine if j["status"] == "done"),
                       "building": sum(1 for j in mine if j["status"] in ("building", "queued")),
                       "attention": sum(1 for j in mine if j["status"] == "error" or
                                        (j["status"] == "done" and j["pending"])),
                       "latest": mine[0] if mine else None}
        hour = dt.datetime.now().hour
        greeting = "Good morning" if hour < 12 else "Good afternoon" if hour < 17 else "Good evening"
        return render(request, "index.html", rows=rows, tab=tab, tabs=PRODUCT_INFO, counts=counts, prod=prod,
                      greeting=greeting,
                      stats=stats, active="dashboard")

    # ---------------- clients -----------------------------------------------
    @app.get("/clients", response_class=HTMLResponse)
    def clients_page(request: Request, q: str = ""):
        c = cfg()
        clients = _clients(c["inbox"], _all_jobs(c["inbox"]))
        if q.strip():
            clients = [x for x in clients if q.strip().lower() in x["name"].lower()]
        return render(request, "clients.html", clients=clients, q=q, active="clients")

    @app.get("/clients/{client}", response_class=HTMLResponse)
    def client_page(request: Request, client: str):
        c = cfg()
        folder = _client_folder(c, client)
        jobs = [j for j in _all_jobs(c["inbox"]) if j["client_dir"] == folder.name]
        info = next((x for x in _clients(c["inbox"], jobs) if x["dir"] == folder.name), None)
        quarters: "OrderedDict[str, list]" = OrderedDict()
        for j in info["reports"] if info else []:
            quarters.setdefault(j["quarter"], []).append(j)
        loose = bool(find_evidence(folder))
        return render(request, "client_detail.html", client=info, quarters=quarters, loose=loose,
                      active="clients")

    @app.get("/client/{name}")
    def legacy_client(name: str):
        c = cfg()
        _client_folder(c, name)
        from urllib.parse import quote
        return RedirectResponse(f"/clients/{quote(name)}", status_code=303)

    # ---------------- new report --------------------------------------------
    def _new_form(c: dict, short: str, client: str = "") -> dict:
        d = c.get("defaults") or {}
        form = {"product": PRODUCT_INFO[short]["name"], "prepared_by": d.get("prepared_by", ""),
                "approved_by": d.get("approved_by", ""), "account_owner": d.get("account_owner", ""),
                "location": d.get("location", "Remotely"),
                "customer_attendance": d.get("customer_attendance", "Console Access"),
                "trend_attendance": d.get("trend_attendance", d.get("prepared_by", "")),
                "report_date": dt.date.today().isoformat(), "fill_mode": PRODUCT_INFO[short]["fill"]}
        for fields in BUILD_FIELDS.values():
            for key, _, _ in fields:
                form[key] = d.get(key, "")
        last = _latest_profile(c, client, short) if client else {}
        if last:                                   # next quarter for a known client: same people and names
            for k in ("client_name", "prepared_by", "approved_by", "account_owner", "location",
                      "customer_attendance", "trend_attendance"):
                if last.get(k):
                    form[k] = last[k]
            if product_short(last) == short and service_choices(PRODUCT_INFO[short]["rules"]):
                form["scopes"] = selected_services(last.get("options"))
        return form

    def _new_ctx(c: dict, form: dict, short: str, error: Optional[str], client: str = "") -> dict:
        d = c.get("defaults") or {}
        names = sorted({x["name"] for x in _clients(c["inbox"], _all_jobs(c["inbox"]))}, key=str.lower)
        return dict(form=form, products=PRODUCTS, error=error, build_fields=BUILD_FIELDS, short=short,
                    info=PRODUCT_INFO, has_zip_password=bool(d.get("zip_password")), client_names=names,
                    client=client, active="new", fixed_product=True, sections=report_sections(short))

    @app.get("/new", response_class=HTMLResponse)
    def new_page(request: Request, product: str = "", client: str = ""):
        c = cfg()
        if not product:                    # first: which report to make
            return render(request, "new_pick.html", info=PRODUCT_INFO, client=client, active="new",
                          sections={k: report_sections(k) for k in PRODUCT_INFO})
        short = product_short(product)
        return render(request, "new.html", **_new_ctx(c, _new_form(c, short, client), short, None, client))

    @app.post("/new")
    async def new_client(request: Request):
        c = cfg()
        raw = await request.form()
        form = {k: v for k, v in raw.items() if isinstance(v, str)}
        screenshots_docx, logo = _file(raw, "screenshots_docx"), _file(raw, "logo")
        logs_zip, extra = _files(raw, "logs_zip"), _files(raw, "extra")
        name = safe_name(form.get("client_name", ""))
        d = c.get("defaults") or {}
        short = product_short(form.get("product", "SEP"))

        def fail(msg: str):
            return render(request, "new.html", **_new_ctx(c, form, short, msg))

        if not name:
            return fail("Enter the client name.")
        err = _check_builds(form, short) or _check_services(form, short)
        if err:
            return fail(err)
        uploads = [u for u in [screenshots_docx, *logs_zip, *extra] if u is not None and u.filename]
        for u in uploads:
            if Path(u.filename).suffix.lower() not in EVIDENCE_EXT:
                return fail(f"{u.filename}: only .docx, .zip, .csv, .cmpolicy and .xml files are accepted.")
        if screenshots_docx and screenshots_docx.filename and not screenshots_docx.filename.lower().endswith(".docx"):
            return fail("The screenshots file must be a Word .docx file.")
        if any(u.filename and not u.filename.lower().endswith(".zip") for u in logs_zip):
            return fail("The logs files must be .zip files.")
        if logo is not None and logo.filename and Path(logo.filename).suffix.lower() not in LOGO_EXT:
            return fail("The logo must be a .png or .jpg image.")
        names = [Path(u.filename).name.lower() for u in uploads]
        if len(set(names)) < len(names):
            return fail("Two uploaded files have the same name - rename one and upload again.")

        client_dir = c["inbox"] / name
        prof_preview = _profile_from_form(form, c, {})
        job_name = safe_name(f"{short} {quarter_of(prof_preview)}")
        if (client_dir / job_name).exists() and not form.get("another"):
            ctx = _new_ctx(c, form, short, f"{name} already has a {job_name} report.")
            ctx["existing_url"] = _job_url(client_dir / job_name)
            return render(request, "new.html", **ctx)
        staging = c["inbox"] / f".incoming-{secrets.token_hex(4)}"
        staging.mkdir()
        try:
            for u in uploads:
                await _save_upload(u, staging / Path(u.filename).name)
            ev = find_evidence(staging)
            _write_profile(staging, _profile_from_form(form, c, ev))
            notes = _check_evidence(staging, d.get("zip_password", ""), short) if uploads else []
            try:            # checklist straight away, so blanks can be filled while it builds
                make_checklist(staging / "profile.yaml", sync=True, quiet=True)
            except (SystemExit, Exception) as exc:
                notes.append(f"note: checklist will be created after the first build ({str(exc).strip()[:120]})")
            client_dir.mkdir(exist_ok=True)
            if logo is not None and logo.filename:
                err = await _save_logo(logo, client_dir)
                notes.append(f"problem: {err}" if err else "ok: client logo saved - used on the presentation's title "
                             "slide of this and later reports")
            (staging / ".upload_check.json").write_text(json.dumps(notes), encoding="utf-8")
            if uploads:
                _go(staging)
            dest = unique_dir(client_dir, job_name)
            staging.rename(dest)                       # appears to the watcher all at once
        except Exception:
            shutil.rmtree(staging, ignore_errors=True)
            raise
        # step 1 saved: on to step 2 (settings table) - or straight to the report when evidence came along
        return RedirectResponse(_job_url(dest) if uploads else f"{_job_url(dest)}/checklist", status_code=303)

    # ---------------- one report --------------------------------------------
    @app.get("/r/{client}/{job}", response_class=HTMLResponse)
    def report_page(request: Request, client: str, job: str):
        c = cfg()
        folder = _job_dir(c, client, job)
        prof = _read_profile(folder)
        st = client_status(folder)
        status_txt = (folder / "STATUS.txt").read_text(encoding="utf-8") if (folder / "STATUS.txt").exists() else ""
        checks = json.loads((folder / ".upload_check.json").read_text()) if (folder / ".upload_check.json").exists() else []
        files = [{"name": p.name, "size": f"{p.stat().st_size / 1048576:.1f} MB", "at": _fmt_time(p.stat().st_mtime)}
                 for p in sorted(folder.iterdir())
                 if p.is_file() and p.suffix.lower() == ".zip" and not p.name.startswith(("~$", "."))]
        others = [j for j in _all_jobs(c["inbox"]) if j["client_dir"] == folder.parent.name and j["job"] != job]
        saved = saved_recommendations(c["inbox"], product_short(prof))
        missing = [m for m in (json.loads((folder / ".missing_recs.json").read_text(encoding="utf-8"))
                               if (folder / ".missing_recs.json").exists() else []) if m.get("key") not in saved]
        if request.query_params.get("step") == "1":
            return render(request, "details.html", client=client, url=_job_url(folder), prof=prof, step=1,
                          steps=_step_state(folder, prof), products=PRODUCTS, build_fields=BUILD_FIELDS,
                          short=product_short(prof), info=PRODUCT_INFO, quarter=quarter_of(prof),
                          saved=request.query_params.get("saved"), active="clients")
        return render(request, "client.html", client=client, job=job, url=_job_url(folder), prof=prof, st=st,
                      missing_recs=missing, logo=client_logo(folder), steps=_step_state(folder, prof),
                      zip_needed=_zip_needed(folder),
                      step=1 if request.query_params.get("step") == "1" else 3,
                      status_txt=status_txt, pending=_pending_count(folder), checks=checks, files=files,
                      outputs=_outputs(folder), products=PRODUCTS, build_fields=BUILD_FIELDS,
                      short=product_short(prof), info=PRODUCT_INFO, quarter=quarter_of(prof), others=others,
                      has_zip_password=bool((c.get("defaults") or {}).get("zip_password")), active="clients")

    @app.post("/r/{client}/{job}/logo")
    async def upload_logo(request: Request, client: str, job: str, logo: Optional[UploadFile] = File(None)):
        """Upload (or remove) the client's logo and rebuild so the deck shows it."""
        c = cfg()
        folder = _job_dir(c, client, job)
        form = await request.form()
        if form.get("remove"):
            for p in (folder, folder.parent):
                for old in p.glob("logo.*"):
                    if old.suffix.lower() in LOGO_EXT:
                        old.unlink()
        elif logo is not None and logo.filename:
            err = await _save_logo(logo, folder.parent)
            if err:
                raise HTTPException(400, err)
            for old in folder.glob("logo.*"):          # a report-only logo would hide the new one
                if old.suffix.lower() in LOGO_EXT:
                    old.unlink()
        _go(folder)
        return RedirectResponse(_job_url(folder), status_code=303)

    @app.get("/r/{client}/{job}/logo")
    def show_logo(client: str, job: str):
        logo = client_logo(_job_dir(cfg(), client, job))
        if logo is None:
            raise HTTPException(404, "no logo")
        return FileResponse(logo, media_type="image/png" if logo.suffix == ".png" else "image/jpeg")

    @app.post("/r/{client}/{job}/recommendations")
    async def save_recommendations(request: Request, client: str, job: str):
        """Recommendations for findings the rule pack has no wording for - saved in the inbox
        (inbox/.recommendations.yaml) and used for every later report of this product."""
        c = cfg()
        folder = _job_dir(c, client, job)
        short = product_short(_read_profile(folder))
        form = await request.form()
        new = {k[len("rec::"):]: " ".join(str(v).split()) for k, v in form.items()
               if k.startswith("rec::") and str(v).strip()}
        if new:
            path = c["inbox"] / RECS_FILE
            data = (yaml.safe_load(path.read_text(encoding="utf-8")) or {}) if path.exists() else {}
            data.setdefault(short, {}).update(new)
            tmp = path.with_suffix(".tmp")
            tmp.write_text(yaml.safe_dump(data, sort_keys=True, allow_unicode=True, width=1000), encoding="utf-8")
            tmp.replace(path)
            _go(folder)
        return RedirectResponse(f"{_job_url(folder)}?recs={len(new)}", status_code=303)

    @app.post("/r/{client}/{job}/details")
    async def save_details(request: Request, client: str, job: str):
        c = cfg()
        folder = _job_dir(c, client, job)
        form = {k: v for k, v in (await request.form()).items() if isinstance(v, str)}
        if not form.get("client_name", "").strip():
            raise HTTPException(400, "client name is required")
        old = _read_profile(folder)
        err = _check_services(form, product_short(form.get("product") or old.get("product") or "SEP"))
        if err:
            raise HTTPException(400, err)
        prof = _profile_from_form(form, c, find_evidence(folder), old)
        _write_profile(folder, prof)
        if find_evidence(folder) or (folder / ".not_captured.json").exists():
            _go(folder)
        if old.get("options", {}).get("scopes") != prof["options"].get("scopes"):
            try:                                     # rows of newly picked services, answers kept
                make_checklist(folder / "profile.yaml", sync=True, quiet=True)
            except (SystemExit, Exception):
                pass
        return RedirectResponse(f"{_job_url(folder)}/checklist", status_code=303)

    @app.post("/r/{client}/{job}/evidence")
    async def replace_evidence(request: Request, client: str, job: str):
        c = cfg()
        folder = _job_dir(c, client, job)
        form = await request.form()
        files = _files(form, "files")
        if not files:
            back = f"{_job_url(folder)}/checklist" if form.get("next") == "settings" else _job_url(folder)
            return RedirectResponse(f"{back}?upload=none", status_code=303)
        keep_zips = form.get("logs_mode") == "add"          # another part of the logs
        back_to_settings = form.get("next") == "settings"
        ups = [u for u in files if u.filename]
        slot = str(form.get("slot") or "")
        if slot:                                              # step 2: one file kind per upload box
            err = await _upload_slot(folder, slot, ups, str(form.get("zip_password") or ""), c)
            if err:
                return RedirectResponse(f"{_job_url(folder)}/checklist?uperr={quote(err)}", status_code=303)
            prof = _read_profile(folder)
            prof.setdefault("evidence", {}).update(find_evidence(folder))
            _write_profile(folder, prof)
            notes = _check_evidence(folder, (c.get("defaults") or {}).get("zip_password", ""), product_short(prof))
            (folder / ".upload_check.json").write_text(json.dumps(notes), encoding="utf-8")
            _go(folder)
            return RedirectResponse(f"{_job_url(folder)}/checklist?uploaded={slot}", status_code=303)
        for u in ups:
            ext = Path(u.filename).suffix.lower()
            if ext not in EVIDENCE_EXT:
                raise HTTPException(400, f"{u.filename}: only .docx, .zip, .csv, .cmpolicy, .xml")
        for u in ups:
            ext = Path(u.filename).suffix.lower()
            if ext == ".docx" or (ext == ".zip" and not keep_zips):   # replaces the old file(s)
                for old in folder.glob(f"*{ext}"):
                    if not old.name.startswith(("~$", ".")):
                        old.unlink()
        for u in ups:
            ext = Path(u.filename).suffix.lower()
            tmp = folder / f".upload-{secrets.token_hex(4)}{ext}"
            await _save_upload(u, tmp)
            tmp.replace(folder / Path(u.filename).name)
        prof = _read_profile(folder)
        prof.setdefault("evidence", {}).update(find_evidence(folder))
        _write_profile(folder, prof)
        notes = _check_evidence(folder, (c.get("defaults") or {}).get("zip_password", ""), product_short(prof))
        (folder / ".upload_check.json").write_text(json.dumps(notes), encoding="utf-8")
        _go(folder)
        return RedirectResponse(f"{_job_url(folder)}/checklist?uploaded=1" if back_to_settings else _job_url(folder),
                                status_code=303)

    async def _upload_slot(folder: Path, slot: str, ups: list, zip_pw: str, c: dict) -> str:
        """Store one step-2 upload: the screenshots, the policy export(s) or the computer list.
        Returns an error message, or "" when stored."""
        if len(ups) != 1 and slot != "exports":
            return "Choose one file."
        ext = {Path(u.filename).suffix.lower() for u in ups}
        if slot == "screenshots":
            if ext != {".docx"}:
                return "The screenshots must be a Word file (.docx)."
            for old in folder.glob("*.docx"):
                if not old.name.startswith(("~$", ".")):
                    old.unlink()
            tmp = folder / f".upload-{secrets.token_hex(4)}.docx"
            await _save_upload(ups[0], tmp)
            tmp.replace(folder / Path(ups[0].filename).name)
            return ""
        if slot == "computers":
            if ext != {".csv"}:
                return "The computer list must be a .csv file."
            short = product_short(_read_profile(folder))
            name = "Computers.csv" if short == "SWP" else (
                Path(ups[0].filename).name if "agent list" in ups[0].filename.lower() else "Security Agent List.csv")
            for old in folder.glob("*.csv"):
                old.unlink()
            tmp = folder / f".upload-{secrets.token_hex(4)}.csv"
            await _save_upload(ups[0], tmp)
            tmp.replace(folder / name)
            return ""
        if slot == "exports":
            keep = (".xml", ".cmpolicy")
            if not ext <= {".zip", *keep}:
                return "The policy export must be a .zip or the export files (.xml / .cmpolicy)."
            staged: list[tuple[str, bytes]] = []
            for u in ups:
                tmp = folder / f".upload-{secrets.token_hex(4)}{Path(u.filename).suffix.lower()}"
                await _save_upload(u, tmp)
                try:
                    if tmp.suffix == ".zip":
                        tries = zip_passwords(zip_pw, str((_read_profile(folder).get("evidence") or {})
                                                          .get("zip_password") or ""),
                                              (c.get("defaults") or {}).get("zip_password", ""))
                        try:
                            pw = zip_password_for(tmp, tries)
                        except zipfile.BadZipFile:
                            return f"{u.filename} is not a valid zip."
                        if pw is None:
                            return (f"{u.filename} is password protected and the usual passwords did not open it - "
                                    f"type its password in the box next to Replace / Choose file, then choose the file again.")
                        with zipfile.ZipFile(tmp) as z:
                            for i in z.infolist():
                                base = Path(i.filename).name
                                if i.is_dir() or not base.lower().endswith(keep) or base.startswith("."):
                                    continue
                                if i.file_size > 200 * 1024 * 1024:
                                    return f"{base} in the zip is too big."
                                staged.append((base, z.read(i, pwd=pw.encode() if pw else None)))
                    else:
                        staged.append((Path(u.filename).name, tmp.read_bytes()))
                finally:
                    tmp.unlink(missing_ok=True)
            if not staged:
                return "No .xml or .cmpolicy policy export was found in the zip."
            for old in [*folder.glob("*.xml"), *folder.glob("*.cmpolicy")]:
                old.unlink()
            for name, data in staged:
                (folder / name).write_bytes(data)
            return ""
        return "Unknown upload."

    @app.post("/r/{client}/{job}/zip-password")
    async def set_zip_password(request: Request, client: str, job: str):
        """The password of a logs zip no saved password opened: tried, kept for this report, rebuilt."""
        c = cfg()
        folder = _job_dir(c, client, job)
        form = await request.form()
        pw = str(form.get("zip_password") or "")
        prof = _read_profile(folder)
        ev = find_evidence(folder)
        zips = [n for n in log_entries(ev.get("logs")) if n != "."]
        tries = zip_passwords(pw, str((prof.get("evidence") or {}).get("zip_password") or ""),
                              (c.get("defaults") or {}).get("zip_password", ""))
        if not pw or any(zip_password_for(folder / z, tries) is None for z in zips):
            back = f"{_job_url(folder)}/checklist" if form.get("next") == "settings" else _job_url(folder)
            return RedirectResponse(f"{back}?zippw=wrong", status_code=303)
        prof.setdefault("evidence", {})["zip_password"] = pw
        _write_profile(folder, prof)
        notes = _check_evidence(folder, (c.get("defaults") or {}).get("zip_password", ""), product_short(prof))
        (folder / ".upload_check.json").write_text(json.dumps(notes), encoding="utf-8")
        _go(folder)
        nxt = str(form.get("next") or "")
        return RedirectResponse(f"{_job_url(folder)}/checklist?uploaded=1" if nxt == "settings"
                                else f"{_job_url(folder)}?zippw=ok", status_code=303)

    @app.post("/r/{client}/{job}/evidence/remove")
    async def remove_evidence(request: Request, client: str, job: str):
        c = cfg()
        folder = _job_dir(c, client, job)
        form = await request.form()
        slot = str(form.get("slot") or "")
        if slot in ("exports", "computers"):           # every file of a step-2 upload box
            for old in [*folder.glob("*.xml"), *folder.glob("*.cmpolicy")] if slot == "exports" else folder.glob("*.csv"):
                old.unlink()
        else:
            name = Path(str(form.get("name") or "")).name
            target = folder / name
            if not name or name.startswith(".") or Path(name).suffix.lower() not in EVIDENCE_EXT or not target.is_file():
                raise HTTPException(400, "no such evidence file")
            target.unlink()
        prof = _read_profile(folder)
        evidence = prof.setdefault("evidence", {})
        evidence.pop("logs", None)
        evidence.pop("screenshots_docx", None)
        evidence.update(find_evidence(folder))
        _write_profile(folder, prof)
        notes = _check_evidence(folder, (c.get("defaults") or {}).get("zip_password", ""), product_short(prof))
        (folder / ".upload_check.json").write_text(json.dumps(notes), encoding="utf-8")
        _go(folder)
        back = (await request.form()).get("next") == "settings"
        return RedirectResponse(f"{_job_url(folder)}/checklist" if back else _job_url(folder), status_code=303)

    @app.post("/r/{client}/{job}/rebuild")
    def rebuild(client: str, job: str):
        folder = _job_dir(cfg(), client, job)
        _go(folder)                                    # the watcher builds it within a second or two
        return RedirectResponse(_job_url(folder), status_code=303)

    @app.post("/r/{client}/{job}/archive")
    def archive(client: str, job: str):
        c = cfg()
        folder = _job_dir(c, client, job)
        dest_root = c["inbox"] / "_archive" / folder.parent.name
        dest_root.mkdir(parents=True, exist_ok=True)
        folder.rename(dest_root / f"{job} {dt.datetime.now():%Y%m%d-%H%M%S}")
        from urllib.parse import quote
        return RedirectResponse(f"/clients/{quote(client)}", status_code=303)

    def _forget(inbox: Path, keys: list[str]) -> None:
        state = _load_state(inbox)
        if any(k in state for k in keys):
            for k in keys:
                state.pop(k, None)
            _save_state(inbox, state)

    def _busy(folder: Path) -> bool:
        return (folder / ".building").exists() or any(folder.glob("*/.building"))

    @app.post("/r/{client}/{job}/delete")
    def delete_report(request: Request, client: str, job: str):
        c = cfg()
        folder = _job_dir(c, client, job)
        if _busy(folder):
            raise HTTPException(409, "This report is being generated - delete it when the build has finished.")
        parent = folder.parent
        shutil.rmtree(folder)
        _forget(c["inbox"], [f"{parent.name}/{job}"])
        from urllib.parse import quote
        if not any(p for p in parent.iterdir() if not p.name.startswith(".")):
            shutil.rmtree(parent, ignore_errors=True)  # the client's last report: remove the empty folder too
            return RedirectResponse("/clients", status_code=303)
        return RedirectResponse(f"/clients/{quote(client)}", status_code=303)

    @app.post("/clients/{client}/delete")
    def delete_client(client: str):
        c = cfg()
        folder = _client_folder(c, client)
        if _busy(folder):
            raise HTTPException(409, "A report of this client is being generated - delete it when the build has finished.")
        keys = [f"{folder.name}/{p.name}" for p in folder.iterdir() if p.is_dir()]
        shutil.rmtree(folder)
        _forget(c["inbox"], keys)
        return RedirectResponse("/clients", status_code=303)

    @app.get("/r/{client}/{job}/download/{kind}")
    def download(client: str, job: str, kind: str):
        folder = _job_dir(cfg(), client, job)
        path = _outputs(folder).get(kind)
        if kind not in ("report", "review", "checklist", "presentation") or path is None or not path.exists():
            raise HTTPException(404, "not available yet")
        media = {".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                 ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation"}.get(
            path.suffix, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
        return FileResponse(path, media_type=media, filename=path.name)

    # ---------------- live progress (polled by every page) --------------------
    @app.get("/api/activity")
    def activity():
        c = cfg()
        jobs = _all_jobs(c["inbox"])
        active = [j for j in jobs if j["status"] in ("building", "queued")]
        active.sort(key=lambda j: (j["status"] != "building", j["mtime"]))
        recent = []
        now = dt.datetime.now()
        state = _load_state(c["inbox"])
        for j in jobs:
            at = (state.get(job_key(j["folder"])) or {}).get("at", "")
            try:
                age = (now - dt.datetime.fromisoformat(at)).total_seconds()
            except ValueError:
                continue
            if j["status"] in ("done", "error") and age < 120:
                recent.append({"key": job_key(j["folder"]), "client": j["client"], "short": j["short"],
                               "quarter": j["quarter"], "status": j["status"], "url": j["url"]})
        return {"active": [{"key": job_key(j["folder"]), "client": j["client"], "short": j["short"],
                            "quarter": j["quarter"], "status": j["status"], "pct": j["pct"],
                            "detail": j["detail"], "url": j["url"]} for j in active],
                "recent": recent}

    @app.get("/api/r/{client}/{job}")
    def job_status(client: str, job: str):
        folder = _job_dir(cfg(), client, job)
        st = client_status(folder)
        return {"status": st["status"], "pct": st.get("pct", 0), "detail": st["detail"]}

    # ---------------- checklist in the browser ------------------------------
    def _checklist_rows(folder: Path) -> list[dict]:
        from openpyxl import load_workbook
        path = folder / "checklist.xlsx"
        if not path.exists():
            return []
        prof = _read_profile(folder)
        opts_ = prof.get("options") or {}
        choices_ = service_choices(opts_.get("rules", "apexone_sep"))
        ids = [x["id"] for x in choices_]
        # products with services: the catalogue of every service, so any of them can be switched on here
        rules = (load_rules(opts_.get("rules"), scopes=ids) if ids else rules_for(opts_))
        cat = screenshots.field_catalogue(rules)

        labels = {c["id"]: c["label"] for c in choices_}

        def row(key, section, setting, recommended, deployed="", notes="", where="", prefilled=""):
            spec = cat.get(key, {})
            typ = spec.get("type", "text")
            choices = (spec.get("choices") or None) if typ == "choice" else \
                cl.BOOL_CHOICES if typ == "bool" else (cl.DESKTOP_SERVER_CHOICES if typ == "desktop_server" else None)
            suggest = [x for x in dict.fromkeys([*spec.get("suggest", []), "Enabled", "Disabled",
                                                  "Not Configured", "N/A"]) if x]
            if key.endswith(".name") or typ in ("date", "int"):
                suggest = []                                    # a policy name / date / number: no suggestions
            svc = service_of(key, ids)
            if svc and key in cat:                           # the rule pack's wording, also for kept rows
                section, setting, recommended = cat[key]["section"], cat[key]["setting"], cat[key]["recommended"]
            if svc and " - " in section:
                section = section.split(" - ", 1)[1]            # inside the service's own card
            # which service / module a row is about - shown where rows of several services are listed
            context = " \u203a ".join(x for x in (labels.get(svc, ""), section) if x)
            current = next((c for c in (choices or []) if c.lower() == deployed.strip().lower()), deployed)
            return {"key": key, "section": section, "setting": setting, "recommended": recommended,
                    "deployed": current, "notes": notes, "where": where, "prefilled": prefilled, "type": typ,
                    "choices": choices, "suggest": suggest, "svc": svc, "context": context,
                    "actions": _action_widget(spec.get("actions"), deployed) if typ == "actions" else None,
                    "in_place_of": spec.get("in_place_of"),
                    "always": bool(spec.get("always")),        # worked out from an export, editable
                    "licences": _licence_widget(deployed) if key == "license.expiry" else None}

        ws = load_workbook(path)[cl.SHEET]
        rows = []
        for r in ws.iter_rows(min_row=2, values_only=True):
            if not r[0]:
                continue
            if cat and r[0] not in cat:                 # no longer asked (worked out by the tool now)
                continue
            dep = r[4].strftime("%Y-%m-%d") if hasattr(r[4], "strftime") else ("" if r[4] is None else str(r[4]))
            rows.append(row(r[0], r[1] or "", r[2] or "", r[3] or "", dep,
                            r[5] or "", r[6] or "", (r[7] if len(r) > 7 else None) or ""))
        if ids:
            have = {r["key"] for r in rows}
            for key, spec in cat.items():               # services not reviewed yet: blank rows
                if key not in have and service_of(key, ids):
                    rows.append(row(key, spec.get("section", ""), spec.get("setting", ""),
                                    spec.get("recommended", "")))
            order = {k: i for i, k in enumerate(cat)}
            rows.sort(key=lambda r: (ids.index(r["svc"]) + 1 if r["svc"] else 0, order.get(r["key"], 1e9)))
        return rows

    def _not_captured(folder: Path) -> list[str]:
        p = folder / ".not_captured.json"
        try:
            return [x["key"] for x in json.loads(p.read_text(encoding="utf-8"))]
        except (OSError, ValueError, KeyError, TypeError):
            return []

    def _step_state(folder: Path, prof: dict) -> dict:
        """Which of the three steps of a report are done: 1 details (the report exists),
        2 settings (built, nothing "Not captured"), 3 detections (logs uploaded, deck built)."""
        rows = _visible_rows(folder, prof, _checklist_rows(folder))
        filled = sum(1 for r in rows if r["deployed"])
        built = (folder / ".not_captured.json").exists()
        ev = find_evidence(folder)
        logs = [n for n in log_entries(ev.get("logs")) if n != "."]
        manual = _is_manual(prof)
        if not rows:
            fill = ""
        elif manual:
            fill = f"{filled} of {len(rows)} filled"
        elif not ev.get("screenshots_docx"):
            fill = "screenshots not uploaded"
        elif not built:
            fill = "reading screenshots"
        else:
            fill = f"{len(rows) - filled} need input" if filled < len(rows) else "all filled"
        return {1: True, 2: built and _pending_count(folder) == 0,
                3: bool(logs) and _outputs(folder).get("presentation") is not None, "fill": fill}

    def _is_manual(prof: dict) -> bool:
        return str((prof.get("options") or {}).get("fill", "")).lower() == "manual"

    def _chosen(prof: dict) -> list[str]:
        rules_name = (prof.get("options") or {}).get("rules", "apexone_sep")
        if not service_choices(rules_name):
            return []
        return chosen_services({"options": prof.get("options")}, rules_name)

    def _visible_rows(folder: Path, prof: dict, rows: list[dict]) -> list[dict]:
        """The rows of this report: general ones and those of the client's services."""
        chosen = _chosen(prof)
        return [r for r in rows if not r["svc"] or r["svc"] in chosen]

    def _report_layout(folder: Path, prof: dict, rows: list[dict], services: list[str]):
        """The settings page as the report: the template's tables in order, each row either
        an input (asked) or the value the last build read from the exports."""
        from .. import template_layout
        opts_ = prof.get("options") or {}
        ids = [x["id"] for x in service_choices(opts_.get("rules", "apexone_sep"))]
        by_key = {r["key"]: r for r in rows}
        in_place = {r["in_place_of"]: r for r in rows if r.get("in_place_of")}   # asked in place of that row
        try:
            values = json.loads((folder / ".values.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            values = {}
        metrics = values.pop("_m", {}) if isinstance(values.get("_m"), dict) else {}

        def fill_m(text: str) -> str:
            """{{m.latest_dsa_windows}} in the template's Recommended text: the build value
            (from step 1 or the last build), blank when not known yet."""
            def one(mt):
                k = mt.group(1)
                v = prof.get(k) or metrics.get(k)
                return "" if v in (None, "", "N/A") else str(v)
            return re.sub(r"\{\{[^}]*\}\}", "", re.sub(r"\{\{m\.(\w+)\}\}", one, text)).strip()
        template = products.get(product_short(prof)).report_template
        placed: set[str] = set()
        out = []
        for t in template_layout.tables(template, ids):
            if t["svc"] and t["svc"] not in services:
                continue
            name_row = by_key.get(f"{t['svc']}.name") if t["svc"] else None
            if name_row:
                placed.add(name_row["key"])
            title = re.sub(r"\{\{m\.\w+_policy_name\}\}", (name_row or {}).get("deployed") or "<policy name>",
                           t["title"])
            title = re.sub(r"\{\{[^}]*\}\}", "", title).strip(" :")
            items = []
            for r in t["rows"]:
                if r["kind"] == "head":
                    pm = re.search(r"\{\{m\.(\w+)_policy_name\}\}", r.get("raw", ""))
                    nr = by_key.get(f"{pm.group(1)}.name") if pm else None
                    if nr:                              # a policy section: its name is typed in the heading
                        placed.add(nr["key"])
                        shown = nr.get("deployed") or values.get(f"_name_{pm.group(1)}") or metrics.get(
                            f"{pm.group(1)}_policy_name") or "<policy name>"
                        text = re.sub(r"\{\{m\.\w+_policy_name\}\}", str(shown), r["raw"])
                        items.append({**r, "text": re.sub(r"\{\{[^}]*\}\}", "", text).strip(), "name_row": nr,
                                      "name_value": metrics.get(f"{pm.group(1)}_policy_name", "")})
                    else:
                        items.append(r)
                    continue
                edit = by_key.get(r["key"]) or in_place.get(r["key"])
                if edit:
                    placed.add(edit["key"])
                val = values.get(r["key"]) or ["", ""]
                rec = fill_m(r.get("rec_raw") or "") if r.get("rec_raw") else ""
                items.append({**r, "edit": edit, "value": val[0], "status": val[1],
                              # the report's own wording ("Malware scanning"), the rule's when it has none
                              "recommended": rec or fill_m((edit or {}).get("recommended") or r["recommended"])})
            if any(i["kind"] == "row" for i in items):
                out.append({"title": title, "caption": t["caption"], "svc": t["svc"], "rows": items,
                            "name_row": name_row})
        extra = [r for r in rows if r["key"] not in placed and (not r["svc"] or r["svc"] in services)]
        return out, extra

    @app.get("/r/{client}/{job}/checklist", response_class=HTMLResponse)
    def checklist_page(request: Request, client: str, job: str):
        """Step 2. Two ways, never mixed on one page:
        - from screenshots (OCR): upload the screenshots; once read, the page lists what
          OCR could not read (the rest is there under "All settings" to check)
        - manually: the report's tables, every row to fill in, no screenshots.
        Every change is saved as it is made (autosave) and the report rebuilds by itself."""
        folder = _job_dir(cfg(), client, job)
        prof = _read_profile(folder)
        rows = _checklist_rows(folder)
        missing = set(_not_captured(folder))
        choices_ = service_choices((prof.get("options") or {}).get("rules", "apexone_sep"))
        chosen = _chosen(prof)
        manual = _is_manual(prof)
        short = product_short(prof)
        layout, extra = _report_layout(folder, prof, rows, chosen)
        visible = _visible_rows(folder, prof, rows)
        ev = find_evidence(folder)
        st = client_status(folder)
        built = (folder / ".not_captured.json").exists()
        try:
            built_vals = json.loads((folder / ".values.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            built_vals = {}
        bm = built_vals.get("_m") if isinstance(built_vals.get("_m"), dict) else {}

        def from_tool(r):           # filled by the tool (computer list, policy export) - nothing to type
            if r.get("always") and (built_vals.get(r["key"]) or [""])[0] not in ("", "Not captured"):
                return True
            return r["key"].endswith(".name") and bool(bm.get(r["key"].split(".")[0] + "_policy_name"))
        counts = {"total": len(visible), "need": sum(1 for r in visible if not r["deployed"] and not from_tool(r)),
                  "read": sum(1 for r in visible if r["deployed"] and str(r["deployed"]) == str(r["prefilled"]))}
        settings_files = [{"name": p.name, "at": _fmt_time(p.stat().st_mtime), "docx": p.suffix.lower() == ".docx",
                           "size": f"{p.stat().st_size / 1048576:.1f} MB"} for p in sorted(folder.iterdir())
                          if p.is_file() and p.suffix.lower() in SETTINGS_EXT and not p.name.startswith(("~$", "."))
                          and p.name != "checklist.xlsx" and not (manual and p.suffix.lower() == ".docx")]
        checks = (json.loads((folder / ".upload_check.json").read_text()) if (folder / ".upload_check.json").exists()
                  else [])
        shots = ev.get("screenshots_docx")
        # the upload boxes of this step: screenshots (OCR only), then the product's exports
        def info_of(paths):
            return [{"name": q.name, "size": f"{q.stat().st_size / 1048576:.1f} MB", "at": _fmt_time(q.stat().st_mtime)}
                    for q in sorted(paths)]
        slots = []
        if not manual:
            slots.append({"slot": "screenshots", "label": "Screenshots", "accept": ".docx", "optional": False,
                          "hint": "Word file (.docx) with the console screenshots",
                          "files": info_of(q for q in folder.glob("*.docx") if not q.name.startswith(("~$", ".")))})
        for sl, label, accept, hint, optional in PRODUCT_INFO[short].get("uploads", ()):
            found = ([*folder.glob("*.xml"), *folder.glob("*.cmpolicy")] if sl == "exports" else
                     list(folder.glob("*.csv")))
            slots.append({"slot": sl, "label": label, "accept": accept, "hint": hint, "optional": optional,
                          "files": info_of(found)})
        # OCR mode: nothing to fill until the screenshots have been read once
        # (a rebuild after a saved answer is not "reading": the page must not reload while typing)
        reread = bool(shots and built and (folder / shots).stat().st_mtime > (folder / ".not_captured.json").stat().st_mtime)
        reading = not manual and shots and (not built or reread)
        return render(request, "checklist.html", url=_job_url(folder), step=2, steps=_step_state(folder, prof),
                      info=PRODUCT_INFO, settings_files=settings_files, layout=layout, extra=extra,
                      missing=missing, zip_needed=_zip_needed(folder), checks=checks, services=choices_,
                      slots=slots, uperr=request.query_params.get("uperr"),
                      chosen=chosen, manual=manual, built=built, st=st, counts=counts, shots=shots,
                      reading=reading, show_tables=manual or (shots and built),
                      prof=prof, quarter=quarter_of(prof), short=short, active="clients")

    @app.post("/r/{client}/{job}/checklist")
    async def checklist_save(request: Request, client: str, job: str):
        from openpyxl import load_workbook
        folder = _job_dir(cfg(), client, job)
        path = folder / "checklist.xlsx"
        if not path.exists():
            raise HTTPException(404, "checklist not created yet")
        form = await request.form()
        prof = _read_profile(folder)
        rules_name = (prof.get("options") or {}).get("rules", "apexone_sep")
        picked = None
        if service_choices(rules_name) and form.get("_svc_form"):
            picked = chosen_services(dict(form), rules_name)
            if not picked:
                raise HTTPException(400, "Select at least one service the client has.")
        services_changed = picked is not None and picked != chosen_services({"options": prof.get("options")},
                                                                            rules_name)
        if services_changed:
            prof.setdefault("options", {})["scopes"] = picked
            prof["options"].pop("services", None)
            _write_profile(folder, prof)
            try:                                     # rows of newly picked services, answers kept
                make_checklist(folder / "profile.yaml", sync=True, quiet=True)
            except (SystemExit, Exception):
                pass
        wb = load_workbook(path)
        ws = wb[cl.SHEET]
        changed = 0
        for row in ws.iter_rows(min_row=2):
            key = row[cl.COL_KEY - 1].value
            field = f"v::{key}"
            if key and field in form:
                new = str(form[field]).strip()
                cur = row[cl.COL_DEPLOYED - 1].value
                if (str(cur).strip() if cur is not None else "") != new:
                    row[cl.COL_DEPLOYED - 1].value = new or None
                    changed += 1
        if changed:
            tmp = folder / ".checklist-saving.xlsx"
            wb.save(tmp)
            tmp.replace(path)
        if changed or services_changed:
            _go(folder)
        if request.headers.get("x-autosave"):             # saved as you type: the page stays as it is
            return JSONResponse({"saved": changed, "services_changed": services_changed,
                                 "at": dt.datetime.now().strftime("%H:%M:%S")})
        return RedirectResponse(f"{_job_url(folder)}/checklist?saved={changed}"
                                f"{'&services=1' if services_changed else ''}", status_code=303)

    @app.post("/r/{client}/{job}/fill-mode")
    async def set_fill_mode(request: Request, client: str, job: str):
        """Switch step 2 between reading the screenshots and filling in by hand."""
        c = cfg()
        folder = _job_dir(c, client, job)
        form = await request.form()
        prof = _read_profile(folder)
        mode = "manual" if str(form.get("mode", "")).lower() == "manual" else "ocr"
        opts = prof.setdefault("options", {})
        if opts.get("fill") != mode:
            opts["fill"] = mode
            opts["reader"] = "none" if mode == "manual" else ((c.get("options") or {}).get("reader") or "ocr")
            if opts["reader"] == "none" and mode == "ocr":
                opts["reader"] = "ocr"
            _write_profile(folder, prof)
            if find_evidence(folder):
                _go(folder)
        return RedirectResponse(f"{_job_url(folder)}/checklist", status_code=303)

    # ---------------- CECP service tables -----------------------------------
    @app.get("/cecp/services", response_class=HTMLResponse)
    def cecp_services(request: Request):
        return render(request, "service_tables.html", tables=service_tables(), active="dashboard")

    # ---------------- settings ----------------------------------------------
    @app.get("/settings", response_class=HTMLResponse)
    def settings_page(request: Request, saved: int = 0, checked: int = 0):
        c = cfg()
        return render(request, "settings.html", d=c.get("defaults") or {}, o=c.get("options") or {},
                      products=PRODUCTS, saved=saved, checked=checked, build_fields=BUILD_FIELDS, info=PRODUCT_INFO,
                      lb=(c.get("defaults") or {}).get("latest_builds") or {}, active="settings",
                      users=sorted((c.get("web") or {}).get("users", {})))

    @app.post("/settings")
    async def settings_save(request: Request):
        c = cfg()
        form = {k: v for k, v in (await request.form()).items() if isinstance(v, str)}
        d = c.setdefault("defaults", {})
        for k in ("product", "prepared_by", "approved_by", "account_owner", "location",
                  "customer_attendance", "trend_attendance"):
            if k in form:
                d[k] = form[k].strip()
        recheck = False
        for fields in BUILD_FIELDS.values():
            for key, label, ex in fields:
                build = form.get(key, "").strip()
                if build and not BUILD_RE.fullmatch(build):
                    raise HTTPException(400, f"{label} must look like {ex}")
                if form.get(f"auto_{key}") == "1":         # follow Trend Micro again
                    if d.get(f"{key}_manual"):
                        d[f"{key}_manual"] = False
                        recheck = True
                elif key in form and build != d.get(key, ""):
                    d[key] = build
                    d[key + "_updated"] = dt.date.today().isoformat() if build else ""
                    d[f"{key}_manual"] = True                # typed by the analyst: keep it
        if form.get("zip_password"):                   # blank = keep the current one
            d["zip_password"] = form["zip_password"]
        if form.get("clear_zip_password") == "1":
            d["zip_password"] = ""
        if form.get("new_password"):
            if len(form["new_password"]) < 8:
                raise HTTPException(400, "password must be at least 8 characters")
            c["web"]["users"][user_of(request)] = _hash(form["new_password"])
        _save_config(config_path, c)
        if recheck:
            _refresh_builds()
        return RedirectResponse("/settings?saved=1", status_code=303)

    def _refresh_builds() -> None:
        from .. import latest_builds
        latest_builds.request_check(config_path)     # done by the tmhc-builds job (internet access)

    @app.post("/settings/check-builds")
    def check_builds():
        _refresh_builds()
        return RedirectResponse("/settings?checked=1", status_code=303)

    return app


def main(argv=None) -> None:
    import argparse
    import getpass

    ap = argparse.ArgumentParser(prog="tmhc web")
    ap.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    ap.add_argument("--host", default=None, help="default from config web.host, else 0.0.0.0")
    ap.add_argument("--port", type=int, default=None, help="default from config web.port, else 8090")
    ap.add_argument("--set-password", metavar="USER", help="create or change a login, then exit")
    a = ap.parse_args(argv)
    if a.set_password:
        pw = os.environ.get("TMHC_WEB_PASSWORD") or getpass.getpass(f"Password for {a.set_password}: ")
        if len(pw) < 8:
            raise SystemExit("password must be at least 8 characters")
        set_password(a.config, a.set_password, pw)
        print(f"login '{a.set_password}' saved")
        return
    cfg = load_config(a.config)
    web = cfg.get("web") or {}
    if not web.get("users"):
        raise SystemExit(f"no login yet - run: python -m tmhc web --set-password <name>")
    import uvicorn
    uvicorn.run(create_app(a.config), host=a.host or web.get("host", "0.0.0.0"),
                port=a.port or int(web.get("port", 8090)), log_level="info",
                proxy_headers=False, server_header=False)
