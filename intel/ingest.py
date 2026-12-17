"""Load the MITRE ATT&CK STIX bundle into SQLite."""
import json, os, sqlite3

KINDS = {"intrusion-set": "group", "malware": "software", "tool": "software",
         "attack-pattern": "technique", "course-of-action": "mitigation", "campaign": "campaign"}
RELS = {"uses", "mitigates", "attributed-to", "subtechnique-of"}
SCHEMA = """
CREATE TABLE meta(version TEXT);
CREATE TABLE entity(id TEXT PRIMARY KEY, attack_id TEXT, name TEXT, kind TEXT);
CREATE TABLE alias(name TEXT, entity_id TEXT);
CREATE TABLE platform(technique TEXT, platform TEXT);
CREATE INDEX platform_p ON platform(platform);
CREATE TABLE fact(id TEXT PRIMARY KEY, src TEXT, rel TEXT, dst TEXT, note TEXT);
CREATE INDEX fact_src ON fact(src);
CREATE INDEX fact_dst ON fact(dst);
"""

def live(o):
    return not (o.get("revoked") or o.get("x_mitre_deprecated"))

def build(bundle, path):
    """Build into a temp file, then swap, so a failed load keeps the old database."""
    tmp = str(path) + ".tmp"
    if os.path.exists(tmp):
        os.remove(tmp)
    db = sqlite3.connect(tmp)
    db.executescript(SCHEMA)
    objects = bundle["objects"]
    version = next((o.get("x_mitre_version") for o in objects if o["type"] == "x-mitre-collection"), "unknown")
    db.execute("INSERT INTO meta VALUES (?)", (version,))
    ids = set()
    for o in filter(live, objects):
        if o["type"] not in KINDS:
            continue
        attack_id = next((r.get("external_id") for r in o.get("external_references", [])
                          if r.get("source_name") == "mitre-attack"), None)
        ids.add(o["id"])
        if o["type"] == "attack-pattern":
            db.executemany("INSERT INTO platform VALUES (?,?)", [(o["id"], p) for p in o.get("x_mitre_platforms", [])])
        db.execute("INSERT INTO entity VALUES (?,?,?,?)", (o["id"], attack_id, o["name"], KINDS[o["type"]]))
        names = {o["name"], attack_id, *o.get("aliases", []), *o.get("x_mitre_aliases", [])}
        db.executemany("INSERT INTO alias VALUES (?,?)", [(n.lower(), o["id"]) for n in names if n])
    for o in filter(live, objects):
        if (o["type"] == "relationship" and o["relationship_type"] in RELS
                and o["source_ref"] in ids and o["target_ref"] in ids):
            db.execute("INSERT INTO fact VALUES (?,?,?,?,?)",
                       (o["id"], o["source_ref"], o["relationship_type"], o["target_ref"], o.get("description", "")))
    db.commit()
    db.close()
    os.replace(tmp, path)

def build_file(source, path):
    with open(source, encoding="utf-8") as f:
        build(json.load(f), path)
