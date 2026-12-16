import json, os, sys
from . import cve, defend
from .ingest import build_file
from .query import ask

DB = "data/attack.db"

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
    print(f"{', '.join(p['matched'])}: {p['techniques']} directly reported techniques "
          f"(+{p['through_software']} possible through software, not counted)")
    for attack_id, name, n in p["actions"]:
        print(f"  {attack_id} {name}: mapped to {n} of them")
    print(f"  {p['unmitigated']} have no mapped mitigation: plan detection for them.")
    print("Coverage shows MITRE's mappings, not proof that the risk is removed.")

args = sys.argv[1:]
if args == ["ingest"]:
    build_file("data/attack.json", DB)
    if os.path.exists("data/kev.json"):
        with open("data/kev.json", encoding="utf-8") as f:
            cve.load(DB, json.load(f))
    print("Loaded into", DB)
elif len(args) == 2 and args[0] == "plan":
    show_plan(args[1])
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
    print('Usage: python -m intel ingest | ask "question" | plan "threat name"')
