"""CECP services (Exchange Online, Gmail, Teams ...): which ones a report reviews, and the
service-tables page of the website. The services themselves are the scopes in rules.yaml."""
from __future__ import annotations

from typing import Optional

from tmhc.engine.evaluate import load_rules, selected_services, service_choices


def service_tables() -> list[dict]:
    """One table per CECP service - what Trend recommends - straight from the rule pack."""
    choices = service_choices("cecp")
    rules = load_rules("cecp", scopes=[c["id"] for c in choices])
    pol = rules["policy"]
    info = {c["id"]: c for c in choices}
    out = []
    for sc in pol["scopes"]:
        sid = sc["id"]
        sections = []
        for g in pol.get("groups", []):
            if g.get("only") and sid not in g["only"]:
                continue
            rows = [{"component": r["component"], "recommended": r.get("recommended", "")}
                    for r in g.get("rows", [])
                    if r.get("show", True) and not (r.get("only") and sid not in r["only"])]
            if rows:
                sections.append({"heading": g["heading"], "rows": rows})
        out.append({"id": sid, "label": info[sid]["label"], "group": info[sid]["group"],
                    "title": sc.get("default_name", sid), "optional": not info[sid]["default"],
                    "sections": sections})
    return out


def chosen_services(f: Optional[dict], rules_name: str = "cecp") -> list[str]:
    """Services ticked in a details form / profile: profile options, posted
    buttons (scope_<id>), a form's `scopes`, else the pack's defaults."""
    f = f or {}
    ids = [c["id"] for c in service_choices(rules_name)]
    posted = [i for i in ids if f.get(f"scope_{i}") or f.get(f"svc_{i}")]
    if posted or f.get("_svc_form"):
        return posted
    if f.get("scopes"):
        return [i for i in ids if i in f["scopes"]]
    opts = dict(f.get("options") or {})
    opts["rules"] = rules_name
    return selected_services(opts)


def service_of(key: str, ids: list[str]) -> str:
    """'gm' for 'gm.asp.level' when gm is a service id, else '' (general settings)."""
    head = str(key).split(".", 1)[0]
    return head if head in ids else ""
