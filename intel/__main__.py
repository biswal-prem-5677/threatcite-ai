import datetime, json, os, sys
from . import cve, defend, detect, info, match
from .ingest import build_file
from .query import ask

DB = "data/attack.db"
SOURCES = {"attack": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
           "kev": "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"}

def show_cve(cve_id):
    r = cve.lookup(DB, cve_id)
    if r == "not_loaded":
        print("CVE data not loaded. Download data/kev.json (see README) and run ingest.")
    elif r is None:
        print(f"{cve_id.upper()}: not in CISA's known-exploited list. That does not mean it is safe.")
    else:
        print(f"{r['cveID']}: KNOWN EXPLOITED ({r['vendorProject']} {r['product']}), listed {r['dateAdded']}")
        print(f"  Action: {r['requiredAction']}")
        print(f"  Ransomware use: {r['knownRansomwareCampaignUse']}")
        print("  Source: CISA KEV. It does not say which group exploits this.")

def show_plan(text):
    p = defend.plan(DB, text)
    if p["status"] != "ok":
        return print(p["status"])
    if p["basis"] == "software":
        print(f"{', '.join(p['matched'])}: no directly reported techniques; using the {p['techniques']} techniques of its software")
    else:
        print(f"{', '.join(p['matched'])}: {p['techniques']} directly reported techniques "
              f"(+{p['through_software']} possible through software, not counted)")
    for attack_id, name, n in p["actions"]:
        print(f"  {attack_id} {name}: mapped to {n} of them")
    print(f"  {p['unmitigated']} have no mapped mitigation: plan detection for them.")
    if p["unmitigated_ids"]:
        print("  Detect first: " + ", ".join(p["unmitigated_ids"][:8]) + '  (run: python -m intel detect "T...")')
    print("Coverage shows MITRE's mappings, not proof that the risk is removed.")

def show_match(text):
    r = match.match(DB, text)
    if r["status"] == "need_more":
        return print(f"Found {r['found']} technique(s). Give at least 2 (IDs like T1566.001) to compare.")
    print(f"{r['observed']} techniques compared. Techniques few groups use count for more.")
    for name, attack_id, n, score in r["groups"]:
        print(f"  {attack_id} {name}: matches {n} of {r['observed']} (score {score:.2f})")
    if r["tied"] > 1:
        print(f"{r['tied']} groups tie for the top score, so this order is arbitrary. Add more techniques.")
    print("A lead, not attribution: many groups share techniques.")

def show_detect(text):
    g = detect.guide(DB, text)
    if g["status"] != "ok":
        return print(g["status"])
    for t in g["techniques"]:
        print(t["technique"])
        if not t["rows"]:
            print("  no detection strategy listed by ATT&CK")
        seen = {}
        for det_id, title, platform, source, channel in t["rows"]:
            seen.setdefault((det_id, title), {}).setdefault(platform, []).append(f"{source} ({channel})" if channel else source)
        for (det_id, title), platforms in seen.items():
            print(f"  {det_id} {title}")
            for platform, sources in platforms.items():
                print(f"    {platform}: " + "; ".join(list(dict.fromkeys(sources))[:4]))

args = sys.argv[1:]
if args == ["fetch"]:
    import urllib.request
    os.makedirs("data", exist_ok=True)
    for name, url in SOURCES.items():
        urllib.request.urlretrieve(url, f"data/{name}.json")
    print("Downloaded to data/")
elif args == ["ingest"]:
    build_file("data/attack.json", DB)
    if os.path.exists("data/kev.json"):
        with open("data/kev.json", encoding="utf-8") as f:
            kev = json.load(f)
        cve.load(DB, kev)
        info.put(DB, kev_count=len(kev["vulnerabilities"]), kev_released=kev.get("dateReleased", ""))
    with open("data/attack.json", encoding="utf-8") as f:
        detect.load(DB, json.load(f))
    info.put(DB, loaded_at=datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"))
    print("Loaded into", DB)
elif len(args) >= 3 and args[0] == "grant":
    from contextlib import closing
    from . import accounts, accounts_api
    with closing(accounts.connect(accounts_api.users_db_path())) as users:
        accounts.grant(users, args[1], args[2], int(args[3]) if len(args) > 3 else 30)
    print("Plan set.")
elif args == ["brief"]:
    from contextlib import closing
    from . import accounts, accounts_api
    import logging
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    accounts_api.check_config()
    with closing(accounts.connect(accounts_api.users_db_path())) as users:
        print("emails sent:", accounts.send_briefs(users, DB, accounts_api.mailer(), os.environ["BASE_URL"], os.environ["SECRET_KEY"]))
elif len(args) == 2 and args[0] == "plan":
    show_plan(args[1])
elif len(args) == 2 and args[0] == "match":
    show_match(args[1])
elif len(args) == 2 and args[0] == "detect":
    show_detect(args[1])
elif len(args) == 2 and args[0] == "ask":
    cves = cve.PATTERN.findall(args[1])
    if cves:
        for c in cves:
            show_cve(c)
    else:
        result = ask(DB, args[1])
        print(f"{result['status']}: showing {len(result['facts'])} of {result['total']} facts")
        for f in result["facts"]:
            print(f"  {f['subject']} {f['relation']} {f['object']}")
else:
    print('Usage: python -m intel fetch | ingest | ask "question" | plan "threat" | match "T1.. T1.." | detect "T1.."')
