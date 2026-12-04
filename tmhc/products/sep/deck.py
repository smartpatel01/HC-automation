"""Standard Endpoint Protection: slides of the Product Efficacy presentation."""
from __future__ import annotations

import copy
import re
from collections import Counter
from pathlib import Path
from typing import Optional

from pptx.oxml.ns import qn
from pptx.table import _Cell

from tmhc.models import HealthCheck
from tmhc.render.pptx_report import (
    Deck, _cell_text, _exec_slide, _find, _findings_slides, _join, _policy_slides, _read_rows, _short_date, _table_rows,
    _text, _title, _title_slide, _top, _trunc, bar_chart, pie_chart
)


def _hosts_phrase(hosts: list[str], noun: str = "endpoints") -> str:
    """'the X endpoint' / 'X and Y endpoints' / 'multiple endpoints'."""
    if len(hosts) == 1:
        return f"the **{hosts[0]}** {noun.rstrip('s')}"
    if len(hosts) <= 3:
        return f"{_join(hosts)} {noun}"
    return f"multiple {noun}"


def _times(n: int) -> str:
    return "1 time" if n == 1 else f"{n} times"


DETECTIONS = [
    # file prefix, title, item column, endpoint column, outcome column, noun
    ("VM ", "Virus/Malware Detection", "Virus/Malware", "Endpoint", "Action", "Virus/Malware"),
    ("SG ", "Spyware/Grayware Detection", "Spyware/Grayware", "Endpoint", "Action", "Spyware/Grayware"),
    ("WV ", "Web Reputation Detection", "URL", "Endpoint Host", "Action", "Web Violation"),
    ("DC ", "Device Control Detection", "Device Type", "Product Entity/Endpoint", "Permission", "Device Control"),
    ("C&C ", "C&C Calback Detection", "Callback Address", "Compromised Host", "Action", "C&C Callback"),
    ("BM ", "Behaviour Monitoring Detection", "Rule Name", "Endpoint", "Action", "Behaviour Monitoring"),
]


ACTION_WORDS = {"file cleaned": "Cleaned", "file quarantined": "Quarantined", "file passed": "Passed",
                "file deleted": "Deleted", "unable to upload file": "Unable to upload file",
                "block": "Blocked", "deny": "Denied", "terminate": "Terminated", "allow": "Allowed"}


def _outcome(word: str) -> str:
    w = (word or "").strip()
    if w.lower().startswith("action required"):
        return "Restart required"
    return ACTION_WORDS.get(w.lower(), w)


def build_deck(deck: Deck, hc: HealthCheck, logs: Optional[Path], product: str) -> None:
    from .report import findings
    m = hc.metrics
    when = _short_date(hc)
    _title_slide(deck, product)
    _exec_slide(deck, product, findings(hc))

    agents = _find(logs, r"Agent List.*\.csv$")
    if agents:
        import csv
        with agents.open(encoding="utf-8-sig", newline="") as fh:
            rows = [r for r in csv.DictReader(fh) if any(r.values())]
        s = deck.new("versions")
        _title(s, "Agent Version & Platform\v")
        bar_chart(s, "CHART_1", "Agent Program Version",
                  sorted(Counter(r.get("Agent Program", "") for r in rows if r.get("Agent Program")).items(),
                         key=lambda kv: [-int(x) for x in re.findall(r"\d+", kv[0])]), 10)
        plat = Counter((r.get("Platform") or "").strip() for r in rows if (r.get("Platform") or "").strip())
        for sh in s.shapes:
            if sh.has_table:
                _table_rows(sh.table, [("item", [_trunc(k, 32), str(v)]) for k, v in plat.most_common(10)]
                            + [("total", ["Total", str(len(rows))])])
        lines = [f"**{m.get('latest_build')}** is the latest agent Program versions recommended to upgrade all "
                 "the older agents to the latest version."]
        if m.get("server_agents"):
            lines.append(f"**{m['server_agents']}** Servers are using the Apex One Security agent, recommended to "
                         "use Server and Workload Security for better protection of the server.")
        _text(s, lines)

    for prefix, title, item_col, host_col, out_col, noun in DETECTIONS:
        path = _find(logs, "^" + re.escape(prefix))
        rows = _read_rows(path)
        if not rows:
            continue
        if prefix == "BM ":
            _bm_slides(deck, rows, when)
            continue
        s = deck.new("two_charts")
        _title(s, title)
        items = _top(rows, item_col, 10)
        bar_chart(s, "CHART_1", title, items, 8)
        bar_chart(s, "CHART_2", f"Endpoints in {title}" if prefix not in ("C&C ",) else "Endpoints Having C&C Detection",
                  _top(rows, host_col, 10))
        n = len(rows)
        verb = "There were" if prefix in ("VM ", "SG ", "WV ") else "There was a total of"
        period = "from the last 30 days" if prefix == "SG " else "from last 30 days" if prefix in ("VM ", "WV ") \
            else "for last 30 days"
        lines = [f"{verb} **{n}** detection{'s' if n != 1 else ''} of {noun} {period} on {when}."]
        outcomes_all = [k for k, _ in _top(rows, out_col, 6)]
        if prefix == "DC ":
            host, _ = _top(rows, host_col, 1)[0]
            perm = _top([r for r in rows if r.get(host_col) == host], out_col, 1)[0][0]
            lines.append(f"**{host}** was the endpoint that was triggered the most having Device control detection "
                         f"and was **{perm}** .")
        elif prefix == "C&C ":
            parts = [f"**{k}** callback address detected **{_times(v)}**" for k, v in items[:3]]
            acts = ", ".join(sorted({_outcome(x).lower() for x in outcomes_all}))
            lines.append(", and ".join(parts) + f" and connections were **{acts}**.")
            lines.append("Recommended to check these address, if it's a secure connection then add it to the "
                         "suspicious approve list otherwise block this address.")
        else:
            for name, cnt in items[:2]:
                sub = [r for r in rows if r.get(item_col) == name]
                hosts = [h for h, _ in _top(sub, host_col, 4)]
                acts = sorted({_outcome(r.get(out_col, "")) for r in sub} - {"Restart required"})
                acts_txt = " and ".join(a.lower() for a in acts) if acts else "detected"
                if prefix == "WV ":
                    lines.append(f"**{name}** This site is detected **{cnt}** times on {_hosts_phrase(hosts)}, "
                                 f"and the URLs were **{' and '.join(acts) or 'Blocked'}**.")
                else:
                    extra = " Action Required - Restart the endpoint to finish cleaning the security threat." if any(
                        _outcome(r.get(out_col, "")) == "Restart required" for r in sub) else ""
                    lines.append(f"**{name}** {noun} was detected **{cnt}** times on {_hosts_phrase(hosts)}, and "
                                 f"the files were **{acts_txt}**.{extra}")
        _text(s, lines)
        if prefix == "C&C ":
            continue
        # outcome slide
        s2 = deck.new("one_chart")
        _title(s2, title)
        pie_chart(s2, "CHART_1", "Action", _top(rows, out_col, 6))
        outs = []
        for o in outcomes_all:
            w = _outcome(o)
            if w not in outs and w != "Restart required":
                outs.append(w)
        lines = []
        if prefix in ("VM ", "SG "):
            lines.append(f"Files were **{_join(outs, bold=False)}** by Apex One.")
            restart = sorted({r.get(host_col, "") for r in rows
                              if _outcome(r.get(out_col, "")) == "Restart required" and r.get(host_col)})
            if restart:
                lines.append(f"{_join(restart)} endpoint{'s' if len(restart) > 1 else ''} require a restart to "
                             "complete the cleanup of detected security threats. It is recommended to restart "
                             f"{'those endpoints' if len(restart) > 1 else 'that endpoint'}.")
            worst = _top(rows, host_col, 1)[0][0]
            lines.append(f"Kindly check **{worst}** endpoint and remove infected files, as well as unwanted "
                         "malicious software if found any that may have been installed in your computer, run a "
                         "full-system scan with TrendAI apex one agent.")
            lines.append("Keep all agent Program versions & pattern versions up to Date.")
        elif prefix == "WV ":
            lines.append(f"All the web violation events were **{outs[0]}**." if len(outs) == 1 else
                         f"Web violation events were **{_join(outs, bold=False)}**.")
        elif prefix == "DC ":
            lines.append(f"All detections triggered have been **{outs[0]}**." if len(outs) == 1 else
                         f"Detections triggered have been **{_join(outs, bold=False)}**.")
        _text(s2, lines)

    _findings_slides(deck, hc.gaps_server)
    _policy_slides(deck, hc.gaps_policy,
                   f"Policy Gap Description and Remediation: {hc.policy_name or 'Endpoint'} Policy", grouped=False)
    deck.new("end")


def _bm_slides(deck: Deck, rows: list[dict], when: str) -> None:
    s = deck.new("two_charts")
    _title(s, "Behaviour Monitoring Detection")
    bar_chart(s, "CHART_1", "BM Detection By Policy", _top(rows, "Rule Name", 8), 8)
    bar_chart(s, "CHART_2", "BM Detection on Endpoints", _top(rows, "Endpoint", 10))
    lines = [f"There was a total of **{len(rows)}** detections of Behaviour Monitoring for last 30 days on {when}."]
    for name, cnt in _top(rows, "Rule Name", 2):
        sub = [r for r in rows if r.get("Rule Name") == name]
        hosts = [h for h, _ in _top(sub, "Endpoint", 4)]
        acts = sorted({_outcome(r.get("Action", "")) for r in sub})
        lines.append(f"**{cnt}** times **{name}** was triggered on {_hosts_phrase(hosts)}, and it was "
                     f"**{' and '.join(acts)}**.")
    _text(s, lines)

    actions = [a for a, _ in _top(rows, "Action", 6)]
    s2 = deck.new("bm_table")
    _title(s2, "Behaviour Monitoring Detection")
    table = next((sh.table for sh in s2.shapes if sh.has_table), None)
    if table is not None:
        _set_action_columns(table, actions)
        out = []
        groups = Counter((r.get("Rule Name", ""), r.get("Risk Level", "")) for r in rows)
        for (rule, risk), _ in groups.most_common():
            sub = [r for r in rows if r.get("Rule Name") == rule and r.get("Risk Level") == risk]
            cnt = Counter(r.get("Action", "") for r in sub)
            out.append(("group", [f"**{rule}** - {risk}"] + [str(cnt[a]) if cnt[a] else " " for a in actions]))
            for op, _ in _top(sub, "Operation", 6):
                c2 = Counter(r.get("Action", "") for r in sub if r.get("Operation") == op)
                out.append(("item", [op] + [str(c2[a]) if c2[a] else " " for a in actions]))
        tot = Counter(r.get("Action", "") for r in rows)
        out.append(("total", ["Total"] + [str(tot[a]) for a in actions]))
        _table_rows(table, out)
    ops = [o for o, _ in _top(rows, "Operation", 5)]
    acts = [_outcome(a) for a in actions]
    _text(s2, [f"The events which were triggered have been **{_join(acts, bold=False)}**.",
               f"The operations that were triggered such as **{_join(ops, bold=False)}** . Recommended  to check the "
               "process, if genuine then ignore it if not then take specific action accordingly."])


def _set_action_columns(table, actions: list[str]) -> None:
    """Grow / shrink the Action columns of the BM table to the actions seen."""
    tbl = table._tbl
    grid = tbl.tblGrid
    cols = grid.findall(qn("a:gridCol"))
    have = len(cols) - 1
    want = max(1, len(actions))
    total_w = sum(int(c.get("w")) for c in cols[1:])
    while have < want:
        grid.append(copy.deepcopy(cols[-1]))
        for tr in tbl.tr_lst:
            tr.append(copy.deepcopy(tr.findall(qn("a:tc"))[-1]))
        have += 1
    while have > want:
        grid.remove(grid.findall(qn("a:gridCol"))[-1])
        for tr in tbl.tr_lst:
            tr.remove(tr.findall(qn("a:tc"))[-1])
        have -= 1
    for c in grid.findall(qn("a:gridCol"))[1:]:
        c.set("w", str(total_w // want))
    trs = tbl.tr_lst
    head = trs[0].findall(qn("a:tc"))
    head[1].set("gridSpan", str(want))
    for tc in head[2:]:
        tc.set("hMerge", "1")
    for i, a in enumerate(actions):
        _cell_text(_Cell(trs[1].findall(qn("a:tc"))[i + 1], table), a)
