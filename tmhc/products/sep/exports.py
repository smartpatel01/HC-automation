"""Apex One / Standard Endpoint Protection exports in the logs zip: policy export
(.cmpolicy), agent list and Vision One log exports."""
from tmhc.products.sep import agentlist, policy
from tmhc.sources import v1logs


def load_exports(hc, logs_dir, prof: dict, opts: dict, say=print) -> None:
    prof_latest = opts.get("latest_agent_build") or prof.get("latest_agent_build") or ""
    pols = sorted(logs_dir.rglob("*.cmpolicy"))
    for i, pf in enumerate(pols):
        facts, pol = policy.extract(pf)
        if i == 0:
            hc.add_facts(facts)
            hc.policy_name = pol.name
            say(f"policy export: {pol.name} ({len(facts)} settings)")
        else:
            hc.warnings.append(f"Additional policy export {pf.name} ignored - one policy per report")
    agents = next(iter(sorted(logs_dir.rglob("*Agent List*.csv"))), None)
    if agents:
        latest = str(prof_latest or "").strip()
        facts, metrics = agentlist.extract(agents, int(opts.get("stale_pattern_releases", 12)),
                                           latest_build=latest, build_rows=int(opts.get("build_rows", 5)))
        if not latest:
            hc.warnings.append("Latest agent build is not set - using the newest build seen in the agent "
                               f"list ({metrics['newest_seen_build']}). Set it on the website (Settings).")
        elif agentlist._version_key(metrics["newest_seen_build"]) > agentlist._version_key(latest):
            hc.warnings.append(f"Agents already run {metrics['newest_seen_build']}, newer than the latest "
                               f"build set ({latest}) - update it in Settings.")
        hc.add_facts(facts)
        hc.metrics.update(metrics)
        say(f"agent list: {metrics['deployed_agents']} agents "
            f"({metrics['online']} online / {metrics['offline']} offline)")
    facts, metrics = v1logs.extract_dir(logs_dir)
    hc.add_facts(facts)
    hc.metrics.update(metrics)
    say(f"log exports: {len(facts)} files read")
