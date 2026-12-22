"""Command-line entry point.

    python -m tmhc init       clients/acme/profile.yaml   # write a starter profile
    python -m tmhc checklist  clients/acme/profile.yaml   # Excel checklist (no AI)
    python -m tmhc run        clients/acme/profile.yaml   # build the report
    python -m tmhc run        clients/acme/profile.yaml --dry-run    # what would be read
    python -m tmhc run        clients/acme/profile.yaml --offline    # cache/checklist only

Everything runs on this machine. Screenshots are read by a local model
(Ollama) or not at all; the cloud reader exists but is refused unless the
profile sets ``allow_cloud: true``.
"""
from __future__ import annotations

import argparse
import datetime as dt
import re
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path

import yaml

from . import checklist
from .engine.evaluate import apply_saved_recommendations, evaluate, rules_for, status_counts
from .models import Fact, HealthCheck, Source
from .render.docx_report import render
from .render.review import write_review
from .products import get as get_product
from .sources import ocr, screenshots

STARTER_PROFILE = """\
# Client profile for one health check. Paths are relative to this file.
client_name: Acme Industries Private Limited
product: Standard Endpoint Protection
quarter: Q4 2026
check_date: 2026-10-07        # day of the Teams session (YYYY-MM-DD)
report_date: 2026-10-28       # printed on the cover (YYYY-MM-DD)
prepared_by: Lakshit
approved_by: Approver Name
latest_agent_build: ""        # Trend's current Apex One agent build, e.g. 14.0.20958
account_owner: Account Owner
location: Remotely
customer_attendance: Console Access
trend_attendance: Your Name

evidence:
  screenshots_docx: evidence/Acme_SEP_SS.docx   # Word file of console screenshots
  logs: evidence/Acme_SEP_Logs.zip              # folder or zip of CSV / .cmpolicy exports
  zip_password: ""                              # if the zip is protected
  checklist: checklist.xlsx                     # created by `python -m tmhc checklist`

options:
  rules: apexone_sep
  stale_pattern_releases: 12       # ~7 days of smart-scan pattern releases
  min_confidence: 0.6              # ignore screenshot readings below this
  skip_covered: true               # don't read screenshots for settings the exports prove

  # How screenshots are read. Nothing leaves this machine unless you choose 'cloud'.
  #   ocr       - text recognition + checkbox detection (default; fast, no AI, no GPU)
  #   ocr+local - ocr first, then a local AI model (Ollama) for what ocr missed
  #   none      - don't read screenshots; use the checklist only
  #   local     - local AI model only
  #   cloud     - Anthropic API; ALSO needs allow_cloud: true
  reader: ocr
  local_model: qwen2.5vl:7b        # qwen2.5vl:3b for smaller GPUs
  ollama_host: http://127.0.0.1:11434
  allow_cloud: false

# Values you confirmed in the session but have no screenshot, export or
# checklist entry for. They override everything else.
manual_facts: {}
#  global.scan_cookies: {value: false, display: Disabled}
"""


def _date(value) -> dt.date | None:
    if isinstance(value, dt.date):
        return value
    try:
        return dt.date.fromisoformat(str(value))
    except ValueError:
        return None


def _require(path: Path, profile_key: str) -> None:
    if not path.exists():
        here = path.parent
        nearby = sorted(p.name for p in here.iterdir()) if here.is_dir() else []
        hint = f"\n  files in {here}: {', '.join(nearby) or '(none)'}" if here.is_dir() else \
               f"\n  folder {here} does not exist"
        raise SystemExit(f"\nFile not found: {path}\n  check `{profile_key}` in profile.yaml{hint}")


DEFAULT_ZIP_PASSWORD = "novirus"          # tried when the saved password does not open a zip


def zip_passwords(*given: str) -> list[str]:
    """Passwords to try, in order: the given ones (report, server default), then the usual one."""
    return list(dict.fromkeys(str(p) for p in (*given, DEFAULT_ZIP_PASSWORD) if p))


def zip_password_for(path: Path, candidates: list[str]) -> str | None:
    """The password that opens `path` ("" when nothing in it is encrypted), or None."""
    with zipfile.ZipFile(path) as z:
        enc = [i for i in z.infolist() if i.flag_bits & 0x1 and not i.is_dir()]
        if not enc:
            return ""
        probe = min(enc, key=lambda i: i.file_size)        # smallest member: a quick, full check (CRC)
        for pw in candidates:
            try:
                z.read(probe, pwd=pw.encode())
                return pw
            except (RuntimeError, zipfile.BadZipFile, ValueError, OSError):
                continue
    return None


def _unpack_logs(path: Path, password: str) -> tuple[Path, Path | None]:
    _require(path, "evidence: logs")
    if path.is_dir():
        return path, None
    pw = zip_password_for(path, zip_passwords(password))
    if pw is None:
        raise SystemExit(f"\nCannot open {path.name}: wrong password - enter the zip password on the report page "
                         "(or `evidence: zip_password` in profile.yaml)")
    tmp = Path(tempfile.mkdtemp(prefix="tmhc_logs_"))
    with zipfile.ZipFile(path) as z:
        for member in z.infolist():
            target = (tmp / member.filename).resolve()
            if not str(target).startswith(str(tmp.resolve())):
                raise SystemExit(f"refusing unsafe path in zip: {member.filename}")
        try:
            z.extractall(tmp, pwd=pw.encode() if pw else None)
        except RuntimeError as exc:
            shutil.rmtree(tmp, ignore_errors=True)
            raise SystemExit(f"\nCannot open {path.name}: {exc}\n  check `evidence: zip_password` "
                             "in profile.yaml") from None
    return tmp, tmp


LOGO_EXT = (".png", ".jpg", ".jpeg")


def client_logo(base: Path) -> Path | None:
    """The client's logo for the presentation's title slide: logo.png / .jpg in the
    report folder, else in the client's folder (uploaded once, kept for later reports)."""
    for folder in (base, base.parent):
        for ext in LOGO_EXT:
            if (folder / f"logo{ext}").is_file():
                return folder / f"logo{ext}"
    return None


def output_stems(client: str, short: str, when: dt.date) -> tuple[str, str]:
    """File names of the report and the deck. CECP as the analysts name it:
    "<Full Client Name>_CECP_CAS_-_Health_Check_Report_Nov_2026", CEGP likewise
    "<Full Client Name>_CEGP_Health_Check_Report_Nov_2026"; others "<First>_<SHORT>_..."."""
    month = when.strftime("%b_%Y")
    name = re.sub(r"[^\w.-]+", "_", (client or "Client").strip()).strip("_.") or "Client"
    if short == "CECP":
        return (f"{name}_CECP_CAS_-_Health_Check_Report_{month}",
                f"{name}_CECP_CAS_Product_Efficacy_Report_{month}")
    if short == "CEGP":
        return f"{name}_CEGP_Health_Check_Report_{month}", f"{name}_CEGP_Product_Efficacy_Report_{month}"
    first = client.split()[0] if client else "Client"
    return (f"{first}_{short}_Health_Check_Report_{month}", f"{first}_{short}_Product_Efficacy_Report_{month}")


def log_entries(logs) -> list[str]:
    """`evidence: logs` is one name (or ".") or a list of names - always a list here."""
    if not logs:
        return []
    return [str(x) for x in logs] if isinstance(logs, (list, tuple)) else [str(logs)]


def _unpack_all_logs(base: Path, logs, password: str) -> tuple[Path, Path | None]:
    """One logs zip as before; several (a big month exported in parts) each unpack into
    their own subfolder of one folder, so files with the same name do not clash."""
    names = log_entries(logs)
    if len(names) == 1:
        return _unpack_logs(base / names[0], password)
    root = Path(tempfile.mkdtemp(prefix="tmhc_logs_"))
    try:
        for i, name in enumerate(names, 1):
            src = base / name
            _require(src, "evidence: logs")
            dest = root / f"{i:02d}_{Path(name).stem[:60] or 'logs'}"
            if src.is_dir():                     # the loose exports only (the zips are listed on their own)
                dest.mkdir()
                for f in src.iterdir():
                    if f.is_file() and f.suffix.lower() in (".csv", ".xml", ".cmpolicy") \
                            and not f.name.startswith(("~$", ".")):
                        shutil.copy2(f, dest / f.name)
                continue
            part, tmp = _unpack_logs(src, password)
            shutil.move(str(part), str(dest))
            if tmp and tmp.exists():
                shutil.rmtree(tmp, ignore_errors=True)
    except BaseException:
        shutil.rmtree(root, ignore_errors=True)
        raise
    return root, root


def _load_profile(profile_path: Path) -> tuple[dict, Path, dict, dict]:
    prof = yaml.safe_load(profile_path.read_text(encoding="utf-8")) or {}
    return prof, profile_path.parent, prof.get("options", {}) or {}, prof.get("evidence", {}) or {}


def _new_healthcheck(prof: dict) -> tuple[HealthCheck, dt.date]:
    check = _date(prof.get("check_date"))
    report = _date(prof.get("report_date")) or dt.date.today()
    hc = HealthCheck(
        client_name=prof.get("client_name", ""),
        quarter=(f"Q{(check.month - 1) // 3 + 1} {check.year}" if check and str(prof.get("quarter")) in ("auto", "", "None")
                 else str(prof.get("quarter", ""))),
        prepared_by=prof.get("prepared_by", ""), approved_by=prof.get("approved_by", ""),
        account_owner=prof.get("account_owner", ""), location=prof.get("location", "Remotely"),
        attendees_customer=prof.get("customer_attendance", "Console Access"),
        attendees_trend=prof.get("trend_attendance", ""),
        check_date=check.isoformat() if check else "",
        check_date_display=check.strftime("%d-%m-%Y") if check else "",
        report_date=report.strftime("%d/%m/%Y"),
    )
    # the step-1 build fields (latest agent builds): known for the wording even without exports
    from .products import PRODUCTS
    for prod in PRODUCTS.values():
        for key, *_ in prod.build_fields:
            if str(prof.get(key) or "").strip():
                hc.metrics.setdefault(key, str(prof[key]).strip())
    return hc, report




def pack_short(rules: dict) -> str:
    return str((rules.get("meta") or {}).get("short", "SEP")).upper()


def _load_exports(hc: HealthCheck, base: Path, ev: dict, opts: dict, say=print,
                  prof_latest: str = "", prof: dict | None = None, short: str = "SEP",
                  keep_dir: Path | None = None) -> None:
    """Policy export, agent list and log exports - all local file parsing."""
    if not ev.get("logs"):
        say("no logs/exports configured - every setting will need a screenshot or checklist entry")
        return
    logs_dir, cleanup = _unpack_all_logs(base, ev["logs"], str(ev.get("zip_password") or ""))
    try:
        if keep_dir is not None:             # the presentation needs the event exports afterwards
            shutil.copytree(logs_dir, keep_dir, dirs_exist_ok=True)
        load = get_product(short).hook("load_exports")      # products/<product>/plugin.py
        if load:
            load(hc, logs_dir, prof or {}, dict(opts, latest_agent_build=prof_latest), say)
    finally:
        if cleanup:
            shutil.rmtree(cleanup, ignore_errors=True)


def make_checklist(profile_path: Path, force: bool = False, sync: bool = False, quiet: bool = False) -> Path:
    """Create the checklist, or with sync=True bring an existing one up to date."""
    prof, base, opts, ev = _load_profile(profile_path)
    rules = rules_for(opts)
    hc, _ = _new_healthcheck(prof)
    _load_exports(hc, base, ev, opts, say=(lambda *_: None) if quiet else print,
                  prof_latest=str(prof.get("latest_agent_build") or ""), prof=prof, short=pack_short(rules))
    out = base / ev.get("checklist", "checklist.xlsx")
    covered = {k for k, f in hc.facts.items() if f.source != Source.SCREENSHOT}
    # Pre-fill anything a screenshot reading already found, for confirmation.
    cache = screenshots.ShotCache(base / "screenshot_cache.json")
    prefill = {f.key: f for f in cache.facts(float(opts.get("min_confidence", 0.6)))}
    catalogue = screenshots.field_catalogue(rules)
    if out.exists() and sync:
        checklist.sync(out, catalogue, covered, client=hc.client_name, prefill=prefill,
                       keep_answers=bool((rules.get("policy") or {}).get("ask_names")))
        return out
    if out.exists() and not force:
        sys.exit(f"{out} already exists - it may hold your answers. Use --force to overwrite.")
    path = checklist.write(out, catalogue, covered, client=hc.client_name, prefill=prefill)
    if not quiet:
        print(f"checklist: {path}  - fill the yellow 'Deployed' column, then run the report")
    return path


RECS_FILE = ".recommendations.yaml"


def recommendations_file(start: Path) -> Path:
    """Recommendations added on the website live in the inbox (inbox/.recommendations.yaml):
    the first one found from the report folder upwards, else one next to the report."""
    start = Path(start).resolve()
    for d in [start, *list(start.parents)[:3]]:
        if (d / RECS_FILE).exists():
            return d / RECS_FILE
    return start / RECS_FILE


def saved_recommendations(base: Path, short: str) -> dict:
    """{rule key: recommendation} saved for this product."""
    p = recommendations_file(base)
    if not p.exists():
        return {}
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError:
        return {}
    return dict(data.get(short.upper()) or {})


def build(profile_path: Path, out_dir: Path | None = None, offline: bool = False,
          dry_run: bool = False, template: Path | None = None, progress=None) -> HealthCheck:
    """Build the report (and presentation). `progress(pct, stage)` gets the
    percentage done and the current step, for the website's progress bar."""
    tick = progress or (lambda pct, stage: None)
    tick(4, "Reading the logs and exports")
    prof, base, opts, ev = _load_profile(profile_path)
    rules = rules_for(opts)
    short = pack_short(rules)
    apply_saved_recommendations(rules, saved_recommendations(base, short))
    hc, report = _new_healthcheck(prof)
    say = print
    out_dir = out_dir or (base / "output")
    logs_copy = base / ".logs_cache"
    if logs_copy.exists():
        shutil.rmtree(logs_copy, ignore_errors=True)

    _load_exports(hc, base, ev, opts, say, prof_latest=str(prof.get("latest_agent_build") or ""),
                  prof=prof, short=short, keep_dir=logs_copy if not dry_run else None)

    # ---- screenshots -------------------------------------------------------
    cache_path = base / "screenshot_cache.json"
    reader_kind = str(opts.get("reader", "ocr")).lower()
    min_conf = float(opts.get("min_confidence", 0.6))
    shots_docx = base / ev["screenshots_docx"] if ev.get("screenshots_docx") else None
    if shots_docx and reader_kind != "none" and not offline:
        _require(shots_docx, "evidence: screenshots_docx")
        if reader_kind.startswith("ocr"):
            if dry_run:
                say(f"would OCR every screenshot in {shots_docx.name}")
            else:
                ocr.run(shots_docx, cache_path, opts.get("rules", "apexone_sep"), progress=say,
                        tick=lambda i, n: tick(10 + 60 * i / max(n, 1), f"Reading screenshots ({i} of {n})"))
        model_kind = reader_kind.split("+")[-1] if "+" in reader_kind else (
            reader_kind if reader_kind in ("local", "cloud") else None)
        if model_kind:
            covered = {k for k, f in hc.facts.items() if f.source != Source.SCREENSHOT}
            covered |= {f.key for f in screenshots.ShotCache(cache_path).facts(min_conf)}
            screenshots.run(shots_docx, rules, cache_path, covered_keys=covered,
                            reader=screenshots.make_reader(dict(opts, reader=model_kind)),
                            skip_covered=True, dry_run=dry_run, progress=say)
        if dry_run:
            return hc
    cache_facts = screenshots.ShotCache(cache_path).facts(min_conf)
    if cache_facts:
        hc.add_facts(cache_facts)
        say(f"screenshots: {len(cache_facts)} readings from cache")

    tick(72, "Combining screenshots, logs and checklist")
    # ---- checklist + analyst entries ---------------------------------------
    cl_path = base / ev.get("checklist", "checklist.xlsx")
    cl_facts = checklist.read(cl_path, screenshots.field_catalogue(rules))
    if cl_facts:
        hc.add_facts(cl_facts)
        say(f"checklist: {len(cl_facts)} values from {cl_path.name}")
    for key, spec in (prof.get("manual_facts") or {}).items():
        spec = spec if isinstance(spec, dict) else {"value": spec, "display": str(spec)}
        hc.add_fact(Fact(key=key, value=spec.get("value"),
                         display=str(spec.get("display", spec.get("value"))),
                         source=Source.MANUAL, evidence=spec.get("note", "entered in client profile")))

    # ---- evaluate + render --------------------------------------------------
    derive = get_product(short).hook("derive")      # products/<product>/plugin.py
    if derive:
        derive(hc, rules)
    tick(76, "Checking settings against Trend Micro recommendations")
    evaluate(hc, rules)
    stem, deck_stem = output_stems(hc.client_name, short, report)
    logo = client_logo(base)
    if logo:
        hc.metrics["_logo_path"] = str(logo)
    product = prof.get("product") or (rules.get("meta") or {}).get("product", "Standard Endpoint Protection")
    tick(80, "Writing the Word report")
    docx_out = render(hc, out_dir / f"{stem}.docx", template or get_product(short).report_template,
                      product=product, short=short)
    tick(87, "Writing the review workbook")
    review_out = write_review(hc, out_dir / f"{stem}_review.xlsx")
    if not opts.get("no_presentation"):
        tick(90, "Building the presentation")
        try:
            from .render.pptx_report import render_presentation
            ppt_out = render_presentation(hc, out_dir / f"{deck_stem}.pptx",
                                          short=short, logs_dir=logs_copy if logs_copy.exists() else None,
                                          product=product)
            say(f"presentation: {ppt_out}")
        except Exception as exc:                       # the Word report must not fail because of the deck
            hc.warnings.append(f"presentation not built: {exc}")
            say(f"presentation not built: {exc}")
    shutil.rmtree(logs_copy, ignore_errors=True)
    tick(96, "Report and presentation written")
    counts = status_counts(hc)
    say(f"\nrows: {counts}")
    if counts.get("unknown"):
        say(f"  {counts['unknown']} settings not captured - see the 'Not captured' sheet, "
            f"or run `python -m tmhc checklist {profile_path}` to fill them in")
    say(f"gaps: {len(hc.gaps_server)} server, {len(hc.gaps_policy)} policy")
    say(f"report: {docx_out}")
    say(f"review: {review_out}")
    return hc


def main(argv=None) -> None:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["watch"]:
        from .watch import main as watch_main
        return watch_main(argv[1:])
    if argv[:1] == ["web"]:
        from .web.app import main as web_main
        return web_main(argv[1:])
    if argv[:1] == ["builds"]:
        from .latest_builds import main as builds_main
        return builds_main(argv[1:])
    ap = argparse.ArgumentParser(prog="tmhc", description="Trend Micro health-check report generator")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_init = sub.add_parser("init", help="write a starter client profile")
    p_init.add_argument("profile", type=Path)
    p_cl = sub.add_parser("checklist", help="create the Excel checklist of settings to fill in")
    p_cl.add_argument("profile", type=Path)
    p_cl.add_argument("--force", action="store_true", help="overwrite an existing checklist")
    p_run = sub.add_parser("run", help="build the report for a client profile")
    p_run.add_argument("profile", type=Path)
    p_run.add_argument("--out", type=Path, help="output folder (default: <profile dir>/output)")
    p_run.add_argument("--offline", action="store_true",
                       help="don't read any new screenshots; use cache, checklist and exports only")
    p_run.add_argument("--dry-run", action="store_true", help="list screenshots that would be read, then stop")
    p_run.add_argument("--template", type=Path, help="alternative Word template")
    sub.add_parser("watch", help="watch an inbox folder and build reports automatically (see tmhc/watch.py)")
    sub.add_parser("web", help="upload website (see tmhc/web/app.py)")
    sub.add_parser("builds", help="update the latest agent builds from Trend Micro (tmhc/latest_builds.py)")
    a = ap.parse_args(argv)

    try:
        if a.cmd == "init":
            if a.profile.exists():
                sys.exit(f"{a.profile} already exists")
            a.profile.parent.mkdir(parents=True, exist_ok=True)
            (a.profile.parent / "evidence").mkdir(exist_ok=True)
            a.profile.write_text(STARTER_PROFILE, encoding="utf-8")
            print(f"wrote {a.profile} - put the screenshot .docx and logs zip in "
                  f"{a.profile.parent / 'evidence'}")
        elif a.cmd == "checklist":
            make_checklist(a.profile, force=a.force)
        elif a.cmd == "run":
            build(a.profile, a.out, offline=a.offline, dry_run=a.dry_run, template=a.template)
    except (screenshots.CloudNotAllowed, screenshots.LocalModelUnavailable) as exc:
        sys.exit(f"\n{exc}")


if __name__ == "__main__":
    main()
