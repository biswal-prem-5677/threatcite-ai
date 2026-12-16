"""Detection guidance from ATT&CK detection strategies."""
import sqlite3
from .query import find_entities, marks

def load(db_path, bundle):
    objs = {o["id"]: o for o in bundle["objects"] if not (o.get("revoked") or o.get("x_mitre_deprecated"))}
    rows = []
    for r in objs.values():
        s = objs.get(r["source_ref"]) if r["type"] == "relationship" and r["relationship_type"] == "detects" else None
        if not s or s["type"] != "x-mitre-detection-strategy":
            continue
        det_id = next((e["external_id"] for e in s["external_references"] if e.get("source_name") == "mitre-attack"), "")
        for ref in s.get("x_mitre_analytic_refs", []):
            a = objs.get(ref, {})
            for platform in a.get("x_mitre_platforms", []):
                for src in a.get("x_mitre_log_source_references", []):
                    rows.append((r["target_ref"], det_id, s["name"], platform, src.get("name", ""), src.get("channel", "")))
    db = sqlite3.connect(db_path)
    with db:
        db.execute("DROP TABLE IF EXISTS detection")
        db.execute("CREATE TABLE detection(technique, det_id, title, platform, source, channel)")
        db.executemany("INSERT INTO detection VALUES (?,?,?,?,?,?)", rows)
    db.close()
    return len(rows)

def guide(path, text, limit=3):
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        ids = list({i for _, _, found in find_entities(db, text[:500]) for i in found})
        techs = db.execute(f"SELECT id, attack_id, name FROM entity WHERE kind='technique' AND id IN ({marks(ids)}) "
                           "ORDER BY attack_id LIMIT ?", ids + [limit]).fetchall() if ids else []
        if not techs:
            return {"status": "unknown_technique"}
        out = [{"technique": f"{a} {n}", "rows": db.execute(
            "SELECT det_id, title, platform, source, channel FROM detection WHERE technique=? "
            "ORDER BY det_id, platform, source, channel", (t,)).fetchall()} for t, a, n in techs]
    except sqlite3.OperationalError:
        return {"status": "not_loaded"}
    finally:
        db.close()
    return {"status": "ok", "techniques": out}
