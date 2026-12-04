"""Server & Workload Protection: slides of the Product Efficacy presentation."""
from __future__ import annotations

import copy
import re
from collections import Counter, OrderedDict
from pathlib import Path
from typing import Optional

from tmhc.models import HealthCheck
from tmhc.render.pptx_report import (
    Deck, _exec_slide, _find, _findings_slides, _join, _policy_slides, _read_rows, _row_token, _short_date, _table_rows,
    _text, _title, _title_slide, _top, bar_chart, pie_chart
)

PIE = {"Out-of-Date": "146182", "Up-to-Date": "ED7D31", "Unknown": "808080"}


def build_deck(deck: Deck, hc: HealthCheck, logs: Optional[Path], product: str) -> None:
    from .report import findings as swp_findings
    m = hc.metrics
    when = _short_date(hc)
    _title_slide(deck, product)
    _exec_slide(deck, "Vision one Server and workload security", swp_findings(hc))

    # agent version & platform
    s = deck.new("two_charts")
    _title(s, "Agent Version & Platform\v")
    bar_chart(s, "CHART_1", "Agent Version", m.get("agent_versions") or [])
    bar_chart(s, "CHART_2", "Agent Platform", m.get("platform_counts") or [])
    ver_gap = next((g.text for g in hc.gaps_server if g.key == "swp.inventory.agent_versions"), "")
    _text(s, [_bold_numbers(ver_gap)] if ver_gap else
          [f"All computers are running the latest version ({m.get('latest_dsa_windows')} for Windows, "
           f"{m.get('latest_dsa_linux')} for Linux)."])

    # security update status
    if m.get("deployed_agents"):
        s = deck.new("one_chart")
        _title(s, "Agent Security Update Status")
        items = [(k, m.get(v, 0)) for k, v in (("Out-of-Date", "out_of_date"), ("Up-to-Date", "up_to_date"),
                                               ("Unknown", "update_unknown")) if m.get(v)]
        pie_chart(s, "CHART_1", "Security Update Status", items, PIE)
        if m.get("out_of_date") or m.get("update_unknown"):
            _text(s, [f"**{m.get('out_of_date', 0)}** computers are outdated, and **{m.get('update_unknown', 0)}** "
                      "computers are in an unknown state in Security Update Status, recommended to check the "
                      "communication and perform a security update again. Apply security updates"])
        else:
            _text(s, ["All computers have up-to-date security updates."])

    # Log Inspection
    li = _read_rows(_find(logs, r"Log_Inspection_Events.*\.csv$", r"^LI .*\.csv$"))
    if li:
        s = deck.new("two_charts")
        _title(s, "Log Inspection Detections ")
        reasons = _top(li, "Reason", 7)
        bar_chart(s, "CHART_1", "Log Inspection Reason Triggered", reasons, 7)
        bar_chart(s, "CHART_2", "Top 10 Computer With Log Inspection Detection", _top(li, "Computer", 10))
        n = len(li)
        lines = [f"There were {'more than ' if n >= 5000 else ''}**{n}** detections of Log Inspection from the "
                 f"last 30 days on {when}."]
        for reason, cnt in reasons[:2]:
            hosts = [h for h, _ in _top([r for r in li if r.get("Reason") == reason], "Computer", 4)]
            where = f"{_join(hosts[:3])} computers" if len(hosts) <= 3 else "multiple computers"
            lines.append(f"**{reason}** - This rule was triggered **{cnt}** times on {where}.")
        _text(s, lines)
        _li_table_slide(deck, li)

    # Intrusion Prevention
    ips = _read_rows(_find(logs, r"Intrusion_Prevention_Events.*\.csv$", r"^IPS .*\.csv$"))
    if ips:
        s = deck.new("two_charts")
        _title(s, "Intrusion Prevention Detection\v")
        reasons = _top(ips, "Reason", 7)
        bar_chart(s, "CHART_1", "IPS Reason Detection", reasons, 7)
        bar_chart(s, "CHART_2", "Top 10 Computer With IPS Detection", _top(ips, "Computer", 10))
        top_reason, cnt = reasons[0]
        sub = [r for r in ips if r.get("Reason") == top_reason]
        hosts = [h for h, _ in _top(sub, "Computer", 4)]
        where = f"{_join(hosts[:3])} computers" if len(hosts) <= 3 else "multiple computers"
        lines = [f"There were total of **{len(ips)}** detections of Intrusion Prevention for last 30 days on {when}.",
                 f"**{top_reason}** - This rule was triggered **{cnt}** times on {where}.",
                 f"- **Action:** {', '.join(k for k, _ in _top(sub, 'Action', 3))}",
                 f"- **Top 5 Source IP:** {', '.join(k for k, _ in _top(sub, 'Source IP', 5))}",
                 f"- **Top 5 Destination IP:** {', '.join(k for k, _ in _top(sub, 'Destination IP', 5))}",
                 f"- **Direction:** {', '.join(k for k, _ in _top(sub, 'Direction', 2))}"]
        _text(s, lines)
        cves = [(k, v) for k, v in Counter(r.get("Reason", "") for r in ips).most_common() if "CVE-" in k]
        if cves:
            reason, cnt = cves[0]
            sub = [r for r in ips if r.get("Reason") == reason]
            s = deck.new("cve")
            _title(s, "Intrusion Prevention Detection")
            hosts = [h for h, _ in _top(sub, "Computer", 4)]
            where = f"{_join(hosts[:3])} computers" if len(hosts) <= 3 else "multiple computers"
            _text(s, [f"**{reason}** - This rule was triggered **{cnt}** times on {where}.",
                      f"- **Action:** {', '.join(k for k, _ in _top(sub, 'Action', 3))}",
                      f"- **Source IP:** {', '.join(k for k, _ in _top(sub, 'Source IP', 5))}",
                      f"- **Destination IP:** {', '.join(k for k, _ in _top(sub, 'Destination IP', 5))}",
                      f"- **Direction:** {', '.join(k for k, _ in _top(sub, 'Direction', 2))}"])
            pie_chart(s, "CHART_1", "Action", _top(ips, "Action", 6),
                      {"Reset": "ED7D31", "Detect Only: Reset": "146182"})

    _findings_slides(deck, hc.gaps_server)
    _policy_slides(deck, hc.gaps_policy, "Gap Description and Remediation:", grouped=True)
    deck.new("end")


def _bold_numbers(text: str) -> str:
    """'All agents ... 20.0.3.29020 ...' -> bold the subject and version numbers, as in the decks."""
    text = re.sub(r"\b(\d+(?:\.\d+){2,})\b", r"**\1**", text)
    return re.sub(r"^(All|\d+)\b", r"**\1**", text)


def _li_table_slide(deck: Deck, li: list[dict]) -> None:
    by_reason = OrderedDict()
    for reason, cnt in Counter(r.get("Reason", "") for r in li).most_common():
        descs = Counter(r.get("Description", "") for r in li if r.get("Reason") == reason).most_common(12)
        by_reason[reason] = (cnt, descs)
    rows = []
    for reason, (cnt, descs) in by_reason.items():
        rows.append(("group", [reason, str(cnt)]))
        rows += [("item", [d or "(no description)", str(n)]) for d, n in descs]
    cap = 40
    if len(rows) > cap - 1:                     # keep the slide readable: trim the longest groups
        rows = rows[: cap - 1]
    left, right = rows[:21], rows[21:]
    s = deck.new("li_tables")
    _title(s, "Log Inspection Detections ")
    tables = sorted([sh for sh in s.shapes if sh.has_table], key=lambda sh: sh.left)
    # the right-hand table borrows the group-row style from the left one
    if len(tables) == 2:
        group_proto = next((tr for tr in tables[0].table._tbl.tr_lst if _row_token(tr) == "group"), None)
        if group_proto is not None:
            first = tables[1].table._tbl.tr_lst[0]
            first.addprevious(copy.deepcopy(group_proto))
    total = ("total", ["Total", str(len(li))])
    if len(tables) == 2:
        _table_rows(tables[0].table, left)
        _table_rows(tables[1].table, right + [total])
    elif tables:
        _table_rows(tables[0].table, rows + [total])
    cats = []
    for reason in by_reason:
        for key, label in (("windows", "Microsoft Windows"), ("syslog", "Syslog"), ("active directory", "Active Directory"),
                           ("nginx", "Nginx Server"), ("apache", "Apache Server"), ("ssh", "SSH"),
                           ("mysql", "MySQL"), ("sql server", "SQL Server"), ("iis", "IIS")):
            if key in reason.lower() and label not in cats:
                cats.append(label)
    lines = []
    if cats:
        lines.append(f"Work internally on {_join(cats)} events.")
    lines.append("Regularly review and analyze these logs for any access granted events, especially those "
                 "pertaining to privileged accounts.")
    _text(s, lines)
