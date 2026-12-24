"""Combined / derived values for the Cloud Email and Collaboration Protection
(CECP) report.

Run after every source (exports, screenshots, checklist) has been loaded and
before the rule pack is evaluated. Each derived fact restates observed facts
in the wording of the analysts' reports ("Enabled without password",
"Pass (Monitor Only Policy)", "N/A" for the options of a module that is off).
"""
from __future__ import annotations

import datetime as dt
import re

from ...models import Fact, HealthCheck, Source

SERVICES = [("exo", "Exchange Online"), ("odb", "OneDrive"), ("spo", "SharePoint Online"),
            ("teams", "Microsoft Teams"), ("gm", "Gmail"), ("gdr", "Google Drive")]
COLLAB = ("spo", "odb", "teams", "tchat", "gdr")                 # file-sharing policies (monitor-only logic)
GMAIL = ("gm", "gmi", "gmo")                            # Gmail, Gmail inline inbound / outbound
EXCHANGE_INLINE = ("exin", "exout")                     # Exchange Online inline inbound / outbound
POLICIES = ("exo",) + EXCHANGE_INLINE + GMAIL + COLLAB
DEFAULT_NAMES = {"exo": "Default Exchange Policy ATP",
                 "exin": "Exchange Online (Inline Mode) Policy ATP - Inbound",
                 "exout": "Exchange Online (Inline Mode) Policy ATP - Outbound",
                 "tchat": "Default Microsoft Teams chat Policy ATP (Monitor Only)",
                 "spo": "Default SharePoint Online Policy ATP (Monitor Only)",
                 "odb": "Default OneDrive Policy ATP (Monitor Only)",
                 "teams": "Default Microsoft Teams Policy ATP (Monitor Only)",
                 "gm": "Gmail Policy ATP",
                 "gmi": "Gmail (Inline Mode) - Inbound Protection Policy",
                 "gmo": "Gmail (Inline Mode) - Outbound Protection Policy",
                 "gdr": "Default Google Drive Policy ATP (Monitor Only)"}
MONITOR_PASS = "Pass (Monitor Only Policy)"
# service name per policy, for the Services row when no service page / PDF was captured
SERVICE_OF = {"exo": "Exchange Online", "exin": "Exchange Online (Inline Mode)", "exout": "Exchange Online (Inline Mode)",
              "spo": "SharePoint Online", "odb": "OneDrive", "teams": "Microsoft Teams", "tchat": "Teams Chat",
              "gm": "Gmail", "gmi": "Gmail (Inline Mode)", "gmo": "Gmail (Inline Mode)", "gdr": "Google Drive"}
# order of the Services row / executive summary, as in the analysts' reports
SERVICE_ORDER = ["Exchange Online", "Exchange Online (Inline Mode)", "OneDrive", "SharePoint Online", "Microsoft Teams",
                 "Teams Chat", "Gmail", "Gmail (Inline Mode)", "Google Drive"]
MONITOR_PASS_EXO = "Pass (Monitor only Policy)"
VA_RISKS = ["High Risk", "Medium Risk", "Low Risk", "Unrated"]
MS_THREATS = ["Active content", "Virus", "Worms / Trojans", "Packed files", "Other malicious code",
              "Spyware / Grayware", "Ransomware"]         # unscannable / oversize files have their own gap


def set_to_pass(text: str, names: list[str]) -> list[str]:
    """Which of `names` an action list sets to Pass ("Low Risk: Pass", "Worms / Trojans : Pass" ...)."""
    out = []
    for n in names:
        pat = r"\s*/\s*".join(re.escape(part.strip()) for part in n.split("/"))
        if re.search(pat + r"\s*:\s*pass\b", str(text), re.I):
            out.append(n)
    return out


def license_entries(text: str) -> list[tuple[dt.date, str]]:
    """Several licences in one field: "2027-10-06 (500 units); 2027-12-03 (250 units)" -> [(date, units)]."""
    from ...engine.evaluate import _to_date
    out = []
    for piece in re.split(r"[;\n]|\band\b", str(text)):
        m = re.search(r"\d{4}-\d{2}-\d{2}|\d{1,2}[ /-][A-Za-z]{3,9}[ /-]\d{4}|\d{1,2}/\d{1,2}/\d{4}", piece)
        d = _to_date(m.group(0).replace("-", " ") if m and not re.match(r"\d{4}-", m.group(0)) else
                     (m.group(0) if m else "")) if m else None
        if d is None:
            continue
        u = re.search(r"(\d[\d,]*)\s*(?:units?|seats?|users?)", piece, re.I)
        out.append((d, u.group(1) if u else ""))
    return out


def _add(hc: HealthCheck, key: str, value, display: str, like: Fact | None, note: str,
         force: bool = False) -> None:
    fact = Fact(key=key, value=value, display=display,
                source=like.source if like else Source.POLICY_INFERRED,
                confidence=like.confidence if like else 0.7, evidence=f"derived: {note}")
    cur = hc.get(key)
    if force and (cur is None or cur.source != Source.MANUAL):
        hc.facts[key] = fact
    else:
        hc.add_fact(fact)


def long_date(text: str) -> str:
    """"09/12/2026" -> "09 Dec 2026" (anything else unchanged)."""
    mt = re.fullmatch(r"(\d{1,2})/(\d{1,2})/(\d{4})", (text or "").strip())
    if not mt:
        return text
    import datetime as _dt
    try:
        return _dt.date(int(mt[3]), int(mt[2]), int(mt[1])).strftime("%d %b %Y")
    except ValueError:
        return text


def derive(hc: HealthCheck) -> None:
    f = hc.get
    m = hc.metrics
    hc.report_date = long_date(hc.report_date)          # cover: "09 Dec 2026", as in the analysts' reports

    exp = f("license.expiry")
    entries = license_entries(exp.value) if exp is not None else []
    if len(entries) > 1:                      # several licences: earliest expiry decides the status
        entries.sort()
        disp = "\n".join(f"{d:%d %b %Y}" + (f" ({u} units)" if u else "") for d, u in entries)
        hc.facts["license.expiry"] = exp = Fact(key="license.expiry", value=entries[0][0].isoformat(), display=disp,
                                                 source=exp.source, confidence=exp.confidence,
                                                 evidence=f"{exp.evidence or ''}; {len(entries)} licences")
        m["license_entries"] = [(f"{d:%d %b %Y}", u) for d, u in entries]
    if exp:
        try:
            d = dt.date.fromisoformat(str(exp.value))
            m["license_valid_long"] = d.strftime("%d %b %Y")          # 01 May 2027
        except ValueError:
            pass
    seats = f("license.seats")
    if seats:
        m["license_seats"] = seats.value
    prod = f("license.product")
    m["license_product"] = prod.display if prod else "Email and Collaboration Security"

    # ---- services ------------------------------------------------------------
    on = [(sid, name) for sid, name in SERVICES if f(f"cecp.svc.{sid}") is not None and f(f"cecp.svc.{sid}").value]
    seen = [f(f"cecp.svc.{sid}") for sid, _ in SERVICES if f(f"cecp.svc.{sid}") is not None]
    if seen:
        names = [n for _, n in on]
        _add(hc, "cecp.services", bool(names), ", ".join(names) if names else "None configured", seen[0],
             "service status page")
    elif m.get("services"):
        names = [n for _, n in SERVICES if n in m["services"]]
        _add(hc, "cecp.services", bool(names), ", ".join(names), None, "monthly report PDF")
        on = [(sid, n) for sid, n in SERVICES if n in names]
    elif m.get("scope_ids"):
        # nothing captured: the services picked for this report (the analyst's choice)
        names = sorted(dict.fromkeys(SERVICE_OF[s] for s in m["scope_ids"] if s in SERVICE_OF),
                       key=lambda n: SERVICE_ORDER.index(n))
        hc.add_fact(Fact(key="cecp.services", value=bool(names), display=", ".join(names), source=Source.MANUAL,
                         evidence="services selected for this report"))
        on = [(sid, n) for sid, n in SERVICES if n in names]
    names = [n for _, n in on]
    # inline-mode policies and Teams Chat are not on the service status page: add the selected ones
    extra = [SERVICE_OF[s] for s in m.get("scope_ids") or [] if s in ("exin", "exout", "tchat", "gmi", "gmo")]
    names = sorted(dict.fromkeys(names + extra), key=lambda n: SERVICE_ORDER.index(n) if n in SERVICE_ORDER else 99)
    cur = f("cecp.services")
    if extra and cur is not None and cur.source != Source.MANUAL:      # read from evidence: complete it
        _add(hc, "cecp.services", True, ", ".join(names), cur, "service status page + selected inline / chat "
             "policies", force=True)
    m["services_list"] = names
    m["services_sentence"] = _join_bold(names)
    # the DLP finding names the service when only one is protected
    m["dlp_scope"] = f"for {names[0]}" if len(names) == 1 else "for any of the services"

    # ---- global lists ----------------------------------------------------------
    lists = [x for x in (f("cecp.lists.approved_header"), f("cecp.lists.blocked")) if x is not None]
    if lists:
        any_on = any(bool(x.value) for x in lists)
        _add(hc, "cecp.lists", any_on, "Configured" if any_on else "Not configured", lists[0], "approved/blocked lists")
    pwd, rules = f("cecp.pwd_guess"), f("cecp.pwd_rules")
    if pwd is not None:
        if not pwd.value:
            txt = "Disabled"
        elif rules is not None and rules.value:
            txt = "Enabled with password rules"
        else:
            txt = "Enabled without password"
        _add(hc, "cecp.pwd_display", pwd.value, txt, pwd, "attachment password guessing")

    # ---- DLP ---------------------------------------------------------------------
    dlp = {k: f(f"cecp.dlp.{k}") for k in ("exo", "collab", "google")}
    for k, x in dlp.items():
        if x is not None:
            enabled = str(x.value).lower() in ("enabled", "partially enabled", "true")
            m[f"dlp_{k}_line"] = ("Policy is enabled for Data Loss Prevention." if enabled else
                                  ("Policy is not enabled for all users of Data Loss Prevention." if k == "exo"
                                   else "Policy is not enabled for Data Loss Prevention."))
    # Keep grouped facts from existing profiles and OCR as a fallback.
    scope_facts = {}
    for scope in m.get("scope_ids", POLICIES):
        family = ("exo" if scope in ("exo", *EXCHANGE_INLINE)
                  else "google" if scope in (*GMAIL, "gdr") else "collab")
        observed = f(f"{scope}.dlp")
        scope_facts[scope] = observed if observed is not None else dlp[family]
        if observed is None:
            line = m.get(f"dlp_{family}_line", "Policy status was not captured.")
        else:
            line = {
                "enabled": "Policy is enabled for Data Loss Prevention.",
                "partially enabled": "Policy is not enabled for all users of Data Loss Prevention.",
                "disabled": "Policy is not enabled for Data Loss Prevention.",
                "true": "Policy is enabled for Data Loss Prevention.",
                "false": "Policy is not enabled for Data Loss Prevention.",
            }.get(str(observed.value).lower(), "Policy status was not captured.")
        m[f"dlp_{scope}_line"] = line
    seen = [x for x in scope_facts.values() if x is not None]
    if seen:
        any_on = any(str(x.value).lower() in ("enabled", "partially enabled", "true") for x in seen)
        _add(hc, "cecp.dlp_any", any_on, "Enabled" if any_on else "Disabled", seen[0], "DLP policy lists")
    m.setdefault("dlp_exo_line", "Policy is not enabled for all users of Data Loss Prevention.")
    m.setdefault("dlp_collab_line", "Policy is not enabled for Data Loss Prevention.")
    m.setdefault("dlp_google_line", "Policy is not enabled for Data Loss Prevention.")

    # ---- per policy ------------------------------------------------------------------
    for p in POLICIES:
        name = f(f"{p}.name")
        if name is not None:
            txt = name.display.strip()
            if txt.count("(") > txt.count(")"):
                txt += ")"                                     # OCR clean-up drops the last bracket
            _add(hc, f"{p}.name", txt, txt, name, "policy name", force=True)
        m[f"{p}_policy_name"] = f(f"{p}.name").display if f(f"{p}.name") else DEFAULT_NAMES[p]

        # options of a module that is off do not apply
        fb = f(f"{p}.fb")
        if fb is not None and not fb.value:
            for k in ("fb.apply", "fb.type", "fb.action"):
                _add(hc, f"{p}.{k}", None, "N/A", fb, f"{p}.fb is off", force=True)
        wrs = f(f"{p}.wrs")
        if wrs is not None and not wrs.value:
            for k in ("wrs.apply", "wrs.level", "wrs.exception", "wrs.actions"):
                _add(hc, f"{p}.{k}", None, "N/A", wrs, f"{p}.wrs is off", force=True)
        va = f(f"{p}.va")
        if va is not None and not va.value:
            for k in ("va.monitor", "va.apply", "va.actions"):
                _add(hc, f"{p}.{k}", None, "N/A", va, f"{p}.va is off", force=True)

    exo_name, exo_mon = f("exo.name"), f("exo.monitor_only")
    if exo_mon is None and exo_name is not None:
        _add(hc, "exo.monitor_only", "monitor only" in exo_name.display.lower(),
             "Monitor only" if "monitor only" in exo_name.display.lower() else "Enforced", exo_name, "policy name")
        exo_mon = f("exo.monitor_only")
    if exo_mon is not None and exo_mon.value:
        for k in ("ms.actions", "wrs.actions", "va.actions"):
            _add(hc, f"exo.{k}", "Pass", MONITOR_PASS_EXO, exo_mon, "monitor-only policy: actions are Pass",
                 force=True)                           # configured actions are not taken in monitor-only mode
        toc = f("exo.wrs.toc")
        if toc is not None and not toc.value and "monitor" not in toc.display.lower():
            _add(hc, "exo.wrs.toc", False, "Disabled(monitor only)", toc, "monitor-only policy", force=True)

    for p in COLLAB:
        name, desc = f(f"{p}.name"), f(f"{p}.description")
        monitor = None
        if desc is not None:
            monitor = bool(desc.value)
        if name is not None and "monitor only" in name.display.lower():
            monitor = True
        if monitor is None:
            continue
        like = desc or name
        _add(hc, f"{p}.monitor_only", monitor, "Monitor only" if monitor else "Enforced", like, "policy mode")
        if monitor and f(f"{p}.va") is not None and f(f"{p}.va").value and f(f"{p}.va.monitor") is None:
            _add(hc, f"{p}.va.monitor", True, "Enabled", like, "monitor-only policy")
    # ---- SharePoint / OneDrive / Teams / Google Drive: the module actions ------------------------
    # Shown as the console's action list ("Custom action: Virus: Quarantine ...") when it was
    # read or filled in; a monitor-only policy passes everything whatever is configured.
    for p in COLLAB:
        mon = f(f"{p}.monitor_only")
        monitor = mon is not None and bool(mon.value)
        for mod, main in (("ms", ["Virus", "Worms / Trojans", "Packed files", "Other malicious code",
                                  "Spyware / Grayware", "Ransomware"]),
                          ("wrs", ["Risky URLs", "Blocked URL List"]),
                          ("va", ["High Risk", "Medium Risk"])):
            acts = f(f"{p}.{mod}.actions")
            if monitor:
                _add(hc, f"{p}.{mod}.action_state", "Pass", MONITOR_PASS, mon, "monitor-only policy: actions Pass")
                _add(hc, f"{p}.{mod}.action_shown", "Pass", MONITOR_PASS, mon, "monitor-only policy", force=True)
            elif acts is not None and str(acts.display).strip():
                passing = set_to_pass(acts.display, main)
                _add(hc, f"{p}.{mod}.action_state", "Pass" if passing else "Configured",
                     ", ".join(passing) + ": Pass" if passing else "Configured", acts, f"{mod} actions")
                _add(hc, f"{p}.{mod}.action_shown", acts.value, acts.display, acts, f"{mod} actions", force=True)
            elif mon is not None:
                _add(hc, f"{p}.{mod}.action_state", "Configured", "As per policy", mon, "enforced policy")
                _add(hc, f"{p}.{mod}.action_shown", "Configured", "As per policy", mon, "enforced policy", force=True)
            if acts is None or monitor:
                continue
            if mod == "ms":
                pas = set_to_pass(acts.display, ["Unscannable compressed files", "Size of file attachments"])
                if pas or "custom" in acts.display.lower():
                    _add(hc, f"{p}.ms.unscannable_ok", not pas, "Pass" if pas else "Configured", acts,
                         "unscannable / oversize actions")
            if mod == "va":
                risks = set_to_pass(acts.display, ["Low Risk", "Unrated"])
                _add(hc, f"{p}.va.pass_ok", not risks, " & ".join(risks) if risks else "Configured", acts,
                     "Virtual Analyzer actions", force=True)

    # ---- Exchange: modules applied to incoming messages only ---------------------------------
    partial = []
    # Virtual Analyzer on incoming messages only is fine (sandboxing inbound mail): Info, not a finding
    modules = (("exo.asp", "Advanced Spam Protection"), ("exo.ms", "Malware Scanning"), ("exo.fb", "File Blocking"),
               ("exo.wrs", "Web Reputation"))
    for key, label in modules:
        mod, apply = f(key), f(f"{key}.apply")
        on = mod is None or mod.value or key == "exo.ms"          # Malware Scanning has no on/off switch
        if on and apply is not None and "all" not in str(apply.value).lower():
            partial.append(label)
    any_apply = [f(f"{k}.apply") for k, _ in modules if f(f"{k}.apply") is not None]
    if any_apply:
        # two or more modules on incoming only: one combined finding instead of one per module
        _add(hc, "exo.apply_all", len(partial) < 2,
             "All messages" if not partial else "Incoming only: " + ", ".join(partial), any_apply[0],
             "Apply to of the modules", force=True)
        _add(hc, "exo.apply_multi", len(partial) >= 2, ", ".join(partial) or "-", any_apply[0],
             "modules on incoming messages only", force=True)
    m["exo_incoming_modules"] = _join_plain(partial)
    m["exo_incoming_modules_bold"] = _join_bold(partial, glue=" and ")
    for p in ("exo", "exin", "gm", "gmi"):       # inbound: Low Risk / Unrated should be Tag Subject
        va = f(f"{p}.va.actions")
        if va is not None:
            risks = set_to_pass(va.display, ["Low Risk", "Unrated"])
            _add(hc, f"{p}.va.pass_ok", not risks, " & ".join(risks) if risks else "Configured", va,
                 "Virtual Analyzer actions", force=True)
    # Exchange: Graymail / Unusual signal actions set to Pass
    acts, unusual = f("exo.asp.actions"), f("exo.asp.act_unusual")
    if acts is not None or unusual is not None:
        pas = set_to_pass(acts.display, ["Graymail", "Unusual signal"]) if acts is not None else []
        if unusual is not None and "pass" in str(unusual.value).lower() and "Unusual signal" not in pas:
            pas.append("Unusual signal")
        _add(hc, "exo.asp.pass_ok", not pas, " & ".join(pas) if pas else "Configured", acts or unusual,
             "Advanced Spam Protection actions", force=True)
    # Malware Scanning: unscannable / oversize files read from the action list when not on screen
    for p in ("exo",) + GMAIL:
        acts = f(f"{p}.ms.actions")
        if acts is not None and f(f"{p}.ms.act_unscannable") is None and f(f"{p}.ms.act_size") is None:
            pas = set_to_pass(acts.display, ["Unscannable compressed files", "Size of file attachments exceeds 150 MB",
                                             "Size of file attachments"])
            if pas or "custom" in acts.display.lower():
                _add(hc, f"{p}.ms.unscannable_ok", not pas, "Pass" if pas else "Configured", acts,
                     "unscannable / oversize actions")
    # Exchange inline outbound: both active-content options off -> one finding
    off = [f(f"exout.ms.{x}") for x in ("ac_office", "ac_other")]
    if all(x is not None for x in off):
        _add(hc, "exout.ms.ac_both_off", not off[0].value and not off[1].value,
             "Both disabled" if not off[0].value and not off[1].value else "-", off[0], "active content options")
    # inline-mode policy without the API-based one
    ids = set(m.get("scope_ids") or [])
    if ids:
        inline_only = (ids & {"exin", "exout"} and "exo" not in ids) or (ids & {"gmi", "gmo"} and "gm" not in ids)
        hc.add_fact(Fact(key="cecp.api_mode", value=not inline_only,
                         display="Inline mode only" if inline_only else "API-based", source=Source.MANUAL,
                         evidence="services selected for this report"))
    for p in ("exout", "gmo"):                  # outbound: no threat type left at Pass
        ms = f(f"{p}.ms.actions")
        if ms is not None:
            threats = set_to_pass(ms.display, MS_THREATS)
            _add(hc, f"{p}.ms.pass_ok", not threats, ", ".join(threats) if threats else "Configured", ms,
                 "Malware Scanning actions", force=True)
    for p in ("exo",) + GMAIL:
        unsc, size = f(f"{p}.ms.act_unscannable"), f(f"{p}.ms.act_size")
        passing = [x for x in (unsc, size) if x is not None and str(x.value).lower() == "pass"]
        if unsc is not None or size is not None:
            _add(hc, f"{p}.ms.unscannable_ok", not passing, "Pass" if passing else "Configured", unsc or size,
                 "unscannable / oversize actions")


def _join_plain(items: list[str]) -> str:
    if not items:
        return ""
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def _join_bold(items: list[str], glue: str = " and ") -> str:
    if not items:
        return ""
    if len(items) == 1:
        return f"**{items[0]}**"
    return "**" + ", ".join(items[:-1]) + "**" + glue + "**" + items[-1] + "**"
