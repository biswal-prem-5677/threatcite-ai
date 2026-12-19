"""Match observed techniques to known groups. A lead, not attribution."""
import sqlite3
from .query import find_entities, marks, suggest

def match(path, text, top=5):
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        ids = list({i for _, _, found in find_entities(db, text[:1000]) for i in found})
        seen = [r[0] for r in db.execute(
            f"SELECT id FROM entity WHERE kind='technique' AND id IN ({marks(ids)})", ids)] if ids else []
        if len(seen) < 2:  # one technique cannot separate groups
            return {"status": "need_more", "found": len(seen), "suggestions": suggest(db, text[:1000], kind="technique")}
        rows = db.execute(
            "SELECT g.id, g.name, g.attack_id, f.dst FROM fact f JOIN entity g ON g.id=f.src AND g.kind='group' "
            f"WHERE f.rel='uses' AND f.dst IN ({marks(seen)})", seen).fetchall()
    finally:
        db.close()
    users = {}
    for _, _, _, tech in rows:
        users[tech] = users.get(tech, 0) + 1
    groups = {}
    for gid, name, attack_id, tech in rows:
        g = groups.setdefault(gid, [name, attack_id, 0, 0.0])
        g[2] += 1
        g[3] += 1 / users[tech]  # a technique few groups use says more than a common one
    ranked = sorted(groups.values(), key=lambda g: (-round(g[3], 6), g[0]))[:top]
    best = round(ranked[0][3], 6) if ranked else 0
    tied = sum(1 for g in groups.values() if round(g[3], 6) == best)
    return {"status": "ok" if ranked else "no_groups", "observed": len(seen), "tied": tied, "groups": [tuple(g) for g in ranked]}
