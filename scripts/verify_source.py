"""Check answers against the raw ATT&CK file for every entity with an unambiguous name.
Run after: python -m intel fetch && python -m intel ingest"""
import json, sys
from collections import Counter
sys.path.insert(0, ".")
from intel.query import ask

KINDS = {"intrusion-set", "malware", "tool", "attack-pattern", "course-of-action", "campaign"}
RELS = {"uses", "mitigates", "attributed-to", "subtechnique-of"}
objs = json.load(open("data/attack.json", encoding="utf-8"))["objects"]
live = {o["id"]: o for o in objs if not (o.get("revoked") or o.get("x_mitre_deprecated"))}
ents = {i: o for i, o in live.items() if o["type"] in KINDS}
rels = [o for o in live.values() if o["type"] == "relationship" and o["relationship_type"] in RELS
        and o["source_ref"] in ents and o["target_ref"] in ents]
degree, by_group = Counter(), Counter()
for r in rels:
    degree[r["source_ref"]] += 1
    degree[r["target_ref"]] += 1
    if r["relationship_type"] == "uses" and ents[r["source_ref"]]["type"] == "intrusion-set":
        by_group[r["target_ref"]] += 1
owners = {}
for i, o in ents.items():
    for n in {o["name"].lower(), *(a.lower() for a in o.get("aliases", []) + o.get("x_mitre_aliases", []))}:
        owners.setdefault(n, set()).add(i)
checked = bad = 0
for i, o in ents.items():
    if owners[o["name"].lower()] != {i}:
        continue
    cases = [(f"Tell me about {o['name']}", degree[i])]
    if o["type"] in ("malware", "tool"):
        cases.append((f"Which groups use {o['name']}?", by_group[i]))
    for question, expected in cases:
        got = ask("data/attack.db", question)["total"]
        checked += 1
        if got != expected:
            bad += 1
            if bad <= 5:
                print("MISMATCH", question, "expected", expected, "got", got)
print(f"checked {checked} questions on {len(ents)} entities: {bad} mismatches")
sys.exit(1 if bad else 0)
