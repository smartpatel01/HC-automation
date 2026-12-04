"""Server & Workload Protection: executive-summary text and product tokens of the Word report."""
from __future__ import annotations

from tmhc.models import HealthCheck
from tmhc.render.docx_report import _replace_picture_after


def findings(hc: HealthCheck) -> list[str]:
    """Executive-summary bullets for Server & Workload Protection, in the manual reports' order."""
    m = hc.metrics
    f = hc.get
    out: list[str] = []
    name, seats = f("license.name"), f("license.seats")
    if m.get("license_valid_us"):
        lic = (name.display if name else "Server & Workload Protection").replace("™", "").replace(" - ", " \u2013 ")
        units = f" with **{seats.display}** units" if seats else ""
        out.append(f"**{lic}** license{units} is valid till **{m['license_valid_us']}.**")
    total, outdated = m.get("deployed_agents"), m.get("outdated_agents")
    if outdated:
        who = "**All** computers are" if outdated == total else f"**{outdated}** computers are"
        out.append(f"{who} running on the older software version.")
    if m.get("critical") or m.get("warning"):
        out.append(f"**{m.get('managed', 0)}** computers are in the managed state, **{m.get('warning', 0)}** computers "
                   f"are in the warning state, and **{m.get('critical', 0)}** computers are in the critical state.")
    if m.get("out_of_date") or m.get("update_unknown"):
        parts = []
        if m.get("out_of_date"):
            parts.append(f"**{m['out_of_date']}** computers are **out-of-date**")
        if m.get("update_unknown"):
            parts.append(f"**{m['update_unknown']}** computers are **unknown**")
        out.append("In component update, " + " and ".join(parts) + ".")
    missing = []
    t = f("swp.task.malware_scan")
    if t is not None and not t.value:
        missing.append("**Scan computers for malware**")
    t = f("swp.task.recommendation_scan")
    if t is not None and not t.value:
        missing.append("**Scan computer for recommendation**")
    if missing:
        out.append(f"In schedule task, {' and '.join(missing)} {'are' if len(missing) > 1 else 'is'} not configured.")
    siem = f("swp.siem")
    if siem is not None and not siem.value:
        out.append("**SIEM** is not configured")
    if m.get("without_policy"):
        out.append(f"**{m['without_policy']}** Computers are without policy.")
    out.extend(x for x in hc.summaries if x not in out)
    if hc.gaps_policy:
        names = m.get("policy_names") or []
        if names:
            joined = " and ".join(f"**{n}**" for n in names)
            out.append(f"{joined} Polic{'ies are' if len(names) > 1 else 'y is'} not configured as per Trend Micro "
                       f"Best Practices.")
    return out


def report_mapping(doc, hc, mapping: dict) -> None:
    """Exclusion advice, the computer-status chart and the licence line of the Word report."""
    risky = hc.metrics.get("risky_extensions") or []
    mapping["{{m.risky_ext_text}}"] = (
        "Kindly remove " + ", ".join("." + e for e in risky) + " extension from the exclusion."
        if risky else "No executable or archive file extensions were found in the scan exclusion lists.")
    try:
        from ...render.charts import computer_status_png
        png = computer_status_png(hc.metrics)
        if png:
            _replace_picture_after(doc, "current installed Server & Workload Protection Agents", png)
    except Exception as exc:                         # keep the template's picture
        hc.warnings.append(f"computer status chart not drawn: {exc}")
    lic_ok = hc.get("swp.inventory.deployed")
    seats = hc.metrics.get("license_seats")
    status = "Good"
    try:
        if lic_ok is not None and int(lic_ok.value) > int(seats):
            status = "Concern"
    except (TypeError, ValueError):
        status = "Unknown"
    mapping["{{m.license_status}}"] = status
    mapping["{{m.license_status_line}}"] = f"Status {status}"
    seats_txt = seats if seats not in (None, "", "N/A") else "N/A"
    mapping["{{m.license_sentence}}"] = (
        f"The license purchased is for {seats_txt} and is valid till {hc.metrics['license_valid_long']}."
        if hc.metrics.get("license_valid_long") else f"The license purchased is for {seats_txt}.")
