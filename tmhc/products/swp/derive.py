"""Combined / derived values for the Server & Workload Protection report.

Run after every source (exports, screenshots, checklist) has been loaded and
before the rule pack is evaluated. Nothing here invents a setting: each
derived fact restates facts that were observed, in the wording of the
manual reports ("Enabled (Quarantine)", "Valid till 09-04-2028", "N/A" for
the options of a module that is switched off).
"""
from __future__ import annotations

import datetime as dt
import re

from ...models import Fact, HealthCheck, Source
from .exports import version_key


def _add(hc: HealthCheck, key: str, value, display: str, like: Fact, note: str) -> None:
    hc.add_fact(Fact(key=key, value=value, display=display, source=like.source,
                     confidence=like.confidence, evidence=f"derived: {note}"))


def _today(hc: HealthCheck) -> dt.date:
    """The day the report speaks for: its report date (a licence that ran out after the
    check but before the report is written up is reported as expired), else the check date."""
    from ...engine.evaluate import _to_date
    for d in (hc.report_date, hc.check_date):
        day = _to_date(d) if d else None
        if day:
            return day
    return dt.date.today()


def derive(hc: HealthCheck) -> None:
    f = hc.get
    m = hc.metrics
    _typed_inventory(hc)

    exp = f("license.expiry")
    if exp:
        try:
            d = dt.date.fromisoformat(str(exp.value))
            shown = (f"Valid till {d.strftime('%d-%m-%Y')}" if d >= _today(hc) else
                     f"Expired on {d.strftime('%d %b %Y')}")                  # as the analysts write it
            _add(hc, "swp.license_valid", exp.value, shown, exp, "license.expiry")
            m["license_expired"] = d < _today(hc)
            m["license_date_short"] = d.strftime("%d %b %Y")
            m["license_valid_long"] = d.strftime("%d %B %Y")         # 09 April 2028
            m["license_valid_us"] = d.strftime("%B %d, %Y")          # April 09, 2028
        except ValueError:
            pass
    seats = f("license.seats")
    if seats:
        m["license_seats"] = seats.value

    # executive-summary / gap wording
    total, outdated = m.get("deployed_agents"), m.get("outdated_agents")
    if total and outdated is not None:
        m["outdated_subject"] = "All agents are" if outdated == total else f"{outdated} agents are"
    lw, ll = m.get("latest_dsa_windows", ""), m.get("latest_dsa_linux", "")
    m["latest_versions_text"] = (f"{lw} for windows & Linux" if lw and lw == ll else
                                 f"{lw} for windows and {ll} for Linux")
    out, unk = m.get("out_of_date", 0) or 0, m.get("update_unknown", 0) or 0
    if total and out == total:
        m["component_gap_subject"] = "All computers are outdated"
    elif unk:
        m["component_gap_subject"] = f"{out} computers are outdated and {unk} computers are unknown"
    else:
        m["component_gap_subject"] = f"{out} computers are outdated"
    for p, default in (("win", "Windows_Server"), ("lin", "Linux_Servers")):
        name = f(f"{p}.name")
        if name is not None and str(name.display).strip():     # typed in / from the policy export
            m[f"{p}_policy_name"] = str(name.display).strip()
        m.setdefault(f"{p}_policy_name", default)
    from ..cecp.derive import long_date
    hc.report_date = long_date(hc.report_date)                     # cover: "11 Dec 2026"

    for p in ("win", "lin"):
        for c in ("rt", "sched", "manual"):
            excl = [f(f"{p}.{c}.excl_{k}") for k in ("dir", "file", "ext")]
            seen = [x for x in excl if x is not None]
            if seen:
                on = any(bool(x.value) for x in seen)
                _add(hc, f"{p}.{c}.exclusions", on, "Configured" if on else "Not Configured", seen[0],
                     f"{p}.{c}.excl_*")
            for what in ("pml", "bm"):
                st, act = f(f"{p}.{c}.{what}"), f(f"{p}.{c}.{what}_action")
                if st is not None:
                    txt = st.display if not (act and st.value) else f"{st.display} ({act.display})"
                    _add(hc, f"{p}.{c}.{what}_display", st.value, txt, st, f"{p}.{c}.{what}(+action)")
        _analyst_wording(hc, p)

    for p in ("win", "lin"):
        # options of a module that is off do not apply
        for mod, keys in (("dc", ("dc.protocols", "dc.exceptions")), ("ac", ("ac.enforcement", "ac.trust")),
                          ("fw", ("fw.custom",))):
            st = f(f"{p}.state.{mod}")
            if st is not None and not st.value:
                for k in keys:
                    if f(f"{p}.{k}") is None:
                        _add(hc, f"{p}.{k}", None, "N/A", st, f"{p}.state.{mod} is off")
        fw = f(f"{p}.fw.rules")
        st = f(f"{p}.state.fw")
        if fw is not None and st is not None and st.value and f(f"{p}.fw.custom") is None:
            _add(hc, f"{p}.fw.custom", fw.value, fw.display, fw, f"{p}.fw.rules")
        tin, tout = f(f"{p}.ips.tls_inbound"), f(f"{p}.ips.tls_outbound")
        if tin is not None or tout is not None:
            vals = [x for x in (tin, tout) if x is not None]
            on = any(bool(x.value) for x in vals)
            _add(hc, f"{p}.ips.tls", on, "Yes" if on else "No", vals[0], "inbound/outbound TLS inspection")
        for mod in ("im", "li"):
            rules = f(f"{p}.{mod}.rules")
            if rules is None:
                continue
            st = f(f"{p}.state.{mod}")
            if st is not None and not st.value:
                _add(hc, f"{p}.{mod}.rules", None, "N/A", st, f"{p}.state.{mod} is off")



def _typed_inventory(hc: HealthCheck) -> None:
    """DSA Version / Deployed Agents / Component status typed in on the website (no computer
    list, or a correction): the numbers the checks and the gap wording need, read from the text
    as the analysts write it ("... Agents outdated – 12", "23 Agents ... Critical: 6 Warning : 6
    Managed: 11", "Out-of-date: 23")."""
    m = hc.metrics

    def num(rx, text):
        mt = re.search(rx, text, re.I)
        return int(mt.group(1)) if mt else None
    ver = hc.get("swp.inventory.agent_versions")
    if ver is not None and ver.source == Source.MANUAL and isinstance(ver.value, str):
        n = num(r"outdated\D{0,6}(\d+)", ver.value)
        if n is None:
            n = 0 if re.search(r"up.to.date|latest|none outdated", ver.value, re.I) else None
        if n is not None:
            hc.facts[ver.key] = Fact(ver.key, n, ver.display, source=Source.MANUAL, evidence="typed in")
            m["outdated_agents"] = n
    dep = hc.get("swp.inventory.deployed")
    if dep is not None and dep.source == Source.MANUAL and isinstance(dep.value, str):
        total = num(r"(\d+)\s*agents?", dep.value) or num(r"^\s*(\d+)", dep.value)
        if total is not None:
            hc.facts[dep.key] = Fact(dep.key, total, dep.display, source=Source.MANUAL, evidence="typed in")
            m["deployed_agents"] = total
        for k in ("critical", "warning", "managed"):
            v = num(rf"{k}\s*:?\s*(\d+)", dep.value)
            if v is not None:
                m[k] = v
    comp = hc.get("swp.inventory.component_status")
    if comp is not None and comp.source == Source.MANUAL and isinstance(comp.value, str):
        out = num(r"out.of.date\s*[:\-–]?\s*(\d+)", comp.value) or 0
        unk = num(r"unknown\s*[:\-–]?\s*(\d+)", comp.value) or 0
        hc.facts[comp.key] = Fact(comp.key, out + unk, comp.display, source=Source.MANUAL, evidence="typed in")
        m["out_of_date"], m["update_unknown"] = out, unk


def _analyst_wording(hc: HealthCheck, p: str) -> None:
    """Values as the analysts write them in the policy tables, and the remediation-action finding."""
    f = hc.get
    reco = f(f"{p}.reco_scan")
    if reco is not None and isinstance(reco.value, bool):                 # "No" / "Yes", not Disabled
        hc.facts[f"{p}.reco_scan"] = Fact(f"{p}.reco_scan", reco.value, "Yes" if reco.value else "No",
                                          source=reco.source, confidence=reco.confidence, evidence=reco.evidence)
    cpu = f(f"{p}.cpu_control")
    if cpu is not None and str(cpu.display) in ("Low", "Medium", "High", "Unlimited"):
        hc.facts[f"{p}.cpu_control"] = Fact(f"{p}.cpu_control", cpu.value, f"Enabled ({cpu.display})",
                                            source=cpu.source, confidence=cpu.confidence, evidence=cpu.evidence)
    fwd = f(f"{p}.event_forwarding")
    if fwd is not None and ("none" in str(fwd.display).lower() or not fwd.value):
        hc.facts[f"{p}.event_forwarding"] = Fact(f"{p}.event_forwarding", False, "N/A", source=fwd.source,
                                                 confidence=fwd.confidence, evidence=fwd.evidence)
    # Remediation actions: not Custom in real-time / manual and scheduled scans -> one finding
    parts = []
    rt, sched = f(f"{p}.rt.actions"), f(f"{p}.sched.actions")

    def said(x):                                     # the gap sentence's wording of an action setting
        t = str(x.display).strip()
        low = t.lower()
        if "activeaction" in low:
            return "Use action recommended by ActiveAction"
        if "recommended default" in low:
            return "Use recommended defaults"
        return t
    if rt is not None and "custom" not in str(rt.display).lower():
        parts.append(f"Remediation Actions for Realtime and Manual is configured as {said(rt)}")
    if sched is not None and "custom" not in str(sched.display).lower():
        parts.append(f"{'Schedule Scan' if parts else 'Remediation Actions for Schedule Scan'} is configured as "
                     f"{said(sched)}")
    if rt is not None or sched is not None:
        like = rt or sched
        hc.add_fact(Fact(f"{p}.am.actions_custom", not parts, " and ".join(parts) or "Custom",
                         source=like.source, confidence=like.confidence, evidence="derived: remediation actions"))


def check_console_versions(hc: HealthCheck) -> None:
    """Warn when the console shows newer agent builds than the ones set in Settings."""
    seen = hc.get("swp.console.dsa_versions")
    if not seen or "|" not in str(seen.value):
        return
    win, lin = str(seen.value).split("|", 1)
    for label, console, configured in (("Windows", win, hc.metrics.get("latest_dsa_windows", "")),
                                       ("Linux", lin, hc.metrics.get("latest_dsa_linux", ""))):
        if configured and version_key(console) > version_key(configured):
            hc.warnings.append(f"The console offers {label} agent {console}, newer than the latest build set "
                               f"({configured}) - update it in Settings.")
