"""Standard Endpoint Protection: executive-summary text of the Word report."""
from __future__ import annotations

from tmhc.models import HealthCheck
from tmhc.render.docx_report import _pretty_date


def findings(hc: HealthCheck) -> list[str]:
    """Short bullets with bold key terms, in the order used in the manual reports."""
    m = hc.metrics
    out: list[str] = []
    lic_name = hc.get("license.name")
    expiry = hc.get("license.expiry")
    seats = hc.get("license.seats")
    if expiry:
        name = lic_name.display if lic_name else "Endpoint Security"
        seat_txt = f" with seat count of **{seats.display}**" if seats else ""
        out.append(f"Your **{name}** license is valid till **{_pretty_date(expiry.value)}**{seat_txt}.")
    if m.get("offline"):
        out.append(f"**{m['offline']}** agents are offline.")
    if m.get("outdated_agents"):
        out.append(f"**{m['outdated_agents']}** Agents have outdated Program versions. "
                   f"The Latest Version is **{m.get('latest_build')}**.")
    if m.get("restart_required"):
        out.append(f"**{m['restart_required']}** endpoint required restart for update.")
    if m.get("stale_pattern_agents"):
        out.append(f"**{m['stale_pattern_agents']}** Agents have outdated patterns older than 7 days.")
    out.extend(hc.summaries)
    if hc.gaps_policy:
        out.append(f"The **\u201c{hc.policy_name} Policy\u201d** policy is not configured as per Trend Micro "
                   f"Best Practices.")
    return out
