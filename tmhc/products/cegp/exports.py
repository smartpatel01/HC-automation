"""Cloud Email Gateway Protection logs: the detection log exports (CSV).

The console exports one CSV per log query - usually the Spam detections and the
other threats separately - often each zipped again (``<id>.csv.zip``, with the
same password as the logs zip). Every export found is read and merged; a record
exported twice counts once. Columns used: Timestamp, Sender, Recipients,
Threat Type, Action, Domain Name.

As in the analysts' reports: the overall chart has every threat type; each type
except the summary-only ones (Content, Attachment, Anomaly ...) gets its own
section with the top senders, top recipients and an Action pie.
"""
from __future__ import annotations

import collections
import csv
import datetime as dt
import re
import zipfile
from pathlib import Path
from typing import Optional

from ...cli import zip_passwords
from ...models import HealthCheck
from ..cecp.exports import MONTH_ABBR, _top, merge_detections

# no section of their own (in the overall chart only)
NO_SECTION = ("content", "attachment", "anomal", "data loss", "domain-based", "others")
# the analysts' short names in chart titles and slide titles
SHORT = {"advanced persistent threat": "APT", "business email compromise (bec)": "BEC"}


def unzip_nested(logs_dir: Path, password: str = "", say=print) -> list[str]:
    """Unpack the <id>.csv.zip files inside the logs (in place). Returns problems."""
    problems = []
    for z in sorted(logs_dir.rglob("*.zip")):
        try:
            with zipfile.ZipFile(z) as zf:
                for info in zf.infolist():
                    if info.is_dir() or not info.filename.lower().endswith(".csv"):
                        continue
                    dest = z.parent / Path(info.filename).name
                    if dest.exists():
                        continue
                    data = None
                    for pw in (zip_passwords(password) if info.flag_bits & 0x1 else [""]):
                        try:
                            data = zf.read(info, pwd=pw.encode() if pw else None)
                            break
                        except RuntimeError:
                            continue
                    if data is None:
                        raise RuntimeError("password")
                    dest.write_bytes(data)
                    say(f"unzipped {z.name} -> {dest.name}")
        except RuntimeError:
            problems.append(f"{z.name}: did not open with the zip password")
        except zipfile.BadZipFile:
            problems.append(f"{z.name}: not a valid zip")
    return problems


def _is_log(p: Path) -> bool:
    try:
        with open(p, encoding="utf-8-sig", errors="ignore") as fh:
            head = fh.readline()
    except OSError:
        return False
    return "Threat Type" in head and "Recipients" in head and "Timestamp" in head


def find_logs(logs_dir: Path) -> list[Path]:
    return [p for p in sorted(logs_dir.rglob("*.csv")) if _is_log(p)]


def read_log(path: Path) -> list[dict]:
    with open(path, encoding="utf-8-sig", errors="replace", newline="") as fh:
        return [{k: (v or "").strip() for k, v in r.items() if k} for r in csv.DictReader(fh)]


def _when(text: str) -> Optional[dt.date]:
    for fmt in ("%m/%d/%Y %H:%M:%S", "%m/%d/%Y %H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return dt.datetime.strptime(text[:19], fmt).date()
        except ValueError:
            continue
    return None


def base_action(action: str) -> str:
    """"Quarantined,Notification sent" -> "Quarantined" (what was done with the message)."""
    return (action or "Unknown").split(",")[0].strip() or "Unknown"


def short_name(ttype: str) -> str:
    return SHORT.get(ttype.lower(), ttype)


def detection_metrics(rows: list[dict]) -> dict:
    m: dict = {}
    dates = [d for d in (_when(r.get("Timestamp", "")) for r in rows) if d]
    if dates:
        start, end = min(dates).replace(day=1), max(dates)
        end = (end.replace(day=28) + dt.timedelta(days=4)).replace(day=1) - dt.timedelta(days=1)
        m["period_start"], m["period_end"] = start.isoformat(), end.isoformat()
        m["period_from"] = f"{start.day:02d} {MONTH_ABBR[start.month]} {start.year}"
        m["period_to"] = f"{end.day:02d} {MONTH_ABBR[end.month]} {end.year}"
        m["period_from_short"] = f"{start.day:02d} {MONTH_ABBR[start.month]}"
        m["period_to_short"] = m["period_to"]
        m["month_abbr"] = MONTH_ABBR[end.month]
        m["month_name"] = end.strftime("%B")
        m["month_year"] = end.strftime("%B %Y")
    by_type = collections.Counter(r.get("Threat Type", "") for r in rows)
    m["threat_counts"] = {t: n for t, n in by_type.most_common() if t and t != "-"}
    m["threats_total"] = m["total_detections"] = len(rows)
    m["total_detections_text"] = f"{len(rows):,}"
    domains = collections.Counter(r.get("Domain Name", "") for r in rows if r.get("Domain Name", "") not in ("", "-"))
    if domains:
        m["domain"] = domains.most_common(1)[0][0]
        m["domains_seen"] = [d for d, _ in domains.most_common()]
    per: dict[str, dict] = {}
    for ttype, n in m["threat_counts"].items():
        sel = [r for r in rows if r.get("Threat Type", "") == ttype]
        senders = collections.Counter((r.get("Sender") or "").strip() or "[blank]" for r in sel)
        recips: collections.Counter = collections.Counter()
        for r in sel:
            for addr in re.split(r"[,;]\s*", r.get("Recipients", "")):
                if addr.strip():
                    recips[addr.strip()] += 1
        actions = collections.Counter(", ".join(a.strip() for a in (r.get("Action") or "Unknown").split(","))
                                      for r in sel)
        per[ttype] = {"count": n, "rows": len(sel), "senders": _top(senders, 10), "recipients": _top(recips, 10),
                      "actions": _top(actions, 10),
                      "base_actions": [a for a, _ in collections.Counter(base_action(r.get("Action", ""))
                                                                         for r in sel).most_common()]}
    m["threats"] = per
    return m


def section_order(threats: dict) -> list[str]:
    """Threat sections: alphabetical, without the summary-only types."""
    return sorted((t for t in threats if not t.lower().startswith(NO_SECTION)), key=str.lower)


def threat_charts(ttype: str, info: dict) -> list[tuple[str, list, Optional[bool]]]:
    name = short_name(ttype)

    def titled(base: str, items: list) -> str:
        return f"Top {len(items)} {base}" if len(items) >= 5 else base
    charts: list = []
    if info.get("senders"):
        charts.append((titled(f"Sender in {name}", info["senders"]), info["senders"], False))
    if info.get("recipients"):
        charts.append((titled(f"Recipient in {name}", info["recipients"]), info["recipients"], False))
    if info.get("actions"):
        charts.append(("Action", info["actions"], None))
    return charts


def count_sentence(ttype: str, info: dict, m: dict) -> str:
    n, frm, to = info["count"], m.get("period_from_short", ""), m.get("period_to_short", "")
    if n == 1:
        return f"There was only **1** detection of **{ttype}** triggered from {frm} to {to}."
    return f"There was a total of **{n:,}** detections of **{ttype}** triggered from {frm} to {to}."


CHECK_BYPASSED = "Kindly check the Bypassed email and take necessary action accordingly."


def action_lines(ttype: str, info: dict) -> list[str]:
    acts = [a for a in info.get("base_actions", []) if a and a != "Unknown"]
    if not acts:
        return []
    done = {"quarantined", "deleted", "rejected", "blocked"}
    if all(a.lower() in done for a in acts):
        return [f"All the detections have been {' and '.join(f'**{a}**' for a in acts)}; No further action required."]
    lines = [f"All the detections have been {' and '.join(f'**{a}**' for a in acts)}."]
    if any(a.lower().startswith(("bypass", "pass", "deliver")) for a in acts):
        lines.append(CHECK_BYPASSED)
    return lines


def load_exports(hc: HealthCheck, logs_dir: Path, prof: dict, opts: dict, say=print) -> None:
    password = str(((prof or {}).get("evidence") or {}).get("zip_password") or "")
    for problem in unzip_nested(logs_dir, password, say):
        hc.warnings.append(problem)
    logs = find_logs(logs_dir)
    if not logs:
        hc.warnings.append("No CEGP detection log export (CSV with Timestamp / Threat Type / Recipients) in the logs")
        return
    parts = []
    for log in logs:
        part = read_log(log)
        parts.append(part)
        say(f"detection log: {log.name} ({len(part):,} rows)")
    rows = merge_detections(parts)
    if len(logs) > 1:
        say(f"detection logs merged: {len(rows):,} rows")
    hc.metrics.update(detection_metrics(rows))
