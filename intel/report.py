"""A hand-over brief for one threat: what to do first, what to detect, and where it all came from."""
import datetime, re, sqlite3
from . import defend, detect, info

PREFIX = {"G": "groups/", "S": "software/", "M": "mitigations/", "C": "campaigns/"}

def url(attack_id):
    if re.fullmatch(r"DET\d{4}", attack_id):
        return f"https://attack.mitre.org/detectionstrategies/{attack_id}"
    if re.fullmatch(r"T\d{4}(\.\d{3})?", attack_id):
        return "https://attack.mitre.org/techniques/" + attack_id.replace(".", "/")
    if re.fullmatch(r"[GSMC]\d{4}", attack_id):
        return "https://attack.mitre.org/" + PREFIX[attack_id[0]] + attack_id
    return None

def link(attack_id, label=None):
    target = url(attack_id)
    return f"[{label or attack_id}]({target})" if target else (label or attack_id)

def brief(path, text, platforms=None):
    """Markdown text, or a dict describing why there is nothing to report."""
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        known = {r[0] for r in db.execute("SELECT DISTINCT platform FROM platform")}
        platforms = [p for p in (platforms or []) if p in known][:12]  # only real platform names reach the document
        plan = defend.plan(path, text, platforms=platforms)
        if plan["status"] != "ok":
            return plan
        ids = plan["unmitigated_ids"][:12]
        names = dict(db.execute(f"SELECT attack_id, name FROM entity WHERE attack_id IN ({','.join('?' * len(ids))})", ids)) if ids else {}
    finally:
        db.close()
    data = info.get(path)
    version = f"v{data['attack_version']}" if data.get("attack_version", "unknown") != "unknown" else "(version unknown)"
    out = [f"# Threat brief: {', '.join(plan['matched'])}", "",
           f"Prepared {datetime.date.today().isoformat()}. Data: MITRE ATT&CK Enterprise {version} "
           f"(loaded {data.get('loaded_at', 'unknown')[:10]}), CISA exploited-CVE list released {data.get('kev_released', 'unknown')[:10]}."]
    if platforms:
        out.append(f"Limited to platforms: {', '.join(platforms)}.")
    hidden = f" ({plan['filtered_out']} hidden because they do not apply to your platforms)" if plan["filtered_out"] else ""
    out += ["", "## Summary", "",
            *([f"- Directly reported techniques: none. This brief uses its software's techniques: {plan['techniques']}{hidden}"] if plan["basis"] == "software" else
              [f"- Directly reported techniques: {plan['techniques']}{hidden}", f"- Possible through its software, not counted: {plan['through_software']}"]),
            f"- With no mapped mitigation (plan detection): {plan['unmitigated']}", "",
            "## Do these first", "", "Mitigations that cover the most of its techniques:", ""]
    out += [f"{i}. {link(a, n if a == n else f'{a} {n}')}: covers {c} of {plan['techniques']}" for i, (a, n, c) in enumerate(plan["actions"], 1)]
    if ids:
        out += ["", "## No mapped mitigation: plan detection", ""]
        for tid in ids:
            out.append(f"- {link(tid, tid)} {names.get(tid, '')}".rstrip())
            guide = detect.guide(path, tid)
            rows = guide["techniques"][0]["rows"] if guide.get("status") == "ok" else []
            by_platform = {}
            for _det, _title, platform, source, channel in rows:
                by_platform.setdefault(platform, []).append(f"{source} ({channel})" if channel else source)
            shown = {p: s for p, s in by_platform.items() if not platforms or p in platforms}
            for platform, sources in list(shown.items())[:4]:
                out.append(f"  - {platform}: " + "; ".join(list(dict.fromkeys(sources))[:3]))
            if not rows:
                out.append("  - ATT&CK lists no detection strategy for this technique.")
            elif not shown:
                out.append(f"  - No detection guidance for your platforms. ATT&CK lists it for: {', '.join(by_platform)}.")
    out += ["", "## Sources and limits", "",
            "- Built from MITRE ATT&CK® Enterprise and CISA's Known Exploited Vulnerabilities list. Every ID above links to its MITRE page.",
            "- Coverage counts reflect MITRE's mappings of mitigations to techniques. They do not prove the risk is removed.",
            "- A lead, not proof: check your own systems. Not affiliated with or endorsed by MITRE or CISA.", ""]
    return "\n".join(out)
