"""Turn a threat (group, software, campaign or technique) into a ranked defence plan."""
import sqlite3
from .query import find_entities, marks, suggest

def plan(path, text, top=5, platforms=None):
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        ids = [i for _, _, found in find_entities(db, text[:500]) for i in found]
        if not ids:
            return {"status": "unknown_entity", "suggestions": suggest(db, text[:500])}
        m = marks(ids)
        direct = {r[0] for r in db.execute(
            f"SELECT id FROM entity WHERE kind='technique' AND (id IN ({m}) OR id IN "
            f"(SELECT dst FROM fact WHERE rel='uses' AND src IN ({m})))", ids * 2)}
        via = {r[0] for r in db.execute(
            "SELECT t.dst FROM fact s JOIN entity e ON e.id=s.dst AND e.kind='software' "
            f"JOIN fact t ON t.src=s.dst AND t.rel='uses' WHERE s.rel='uses' AND s.src IN ({m})", ids)} - direct
        basis = "direct"
        if not direct and via:  # nothing is reported directly: use the techniques of its software, and say so
            direct, via, basis = via, set(), "software"
        had = len(direct)
        platforms = [p for p in (platforms or []) if p][:12]
        if platforms:
            def keep(group):
                g = list(group)
                return {r[0] for r in db.execute(
                    f"SELECT DISTINCT technique FROM platform WHERE platform IN ({marks(platforms)}) "
                    f"AND technique IN ({marks(g)})", platforms + g)} if g else set()
            direct, via = keep(direct), keep(via)
            if had and not direct:
                return {"status": "none_for_platforms"}
        if not direct:
            return {"status": "no_techniques", "through_software": len(via)}
        d = list(direct)
        base = f"FROM fact f JOIN entity e ON e.id=f.src WHERE f.rel='mitigates' AND f.dst IN ({marks(d)})"
        actions = db.execute(f"SELECT COALESCE(e.attack_id, e.name), e.name, COUNT(DISTINCT f.dst) {base} "
                             "GROUP BY e.id ORDER BY 3 DESC, e.name LIMIT ?", d + [top]).fetchall()
        covered = db.execute(f"SELECT COUNT(DISTINCT f.dst) {base}", d).fetchone()[0]
        gone = [r[0] for r in db.execute(f"SELECT COALESCE(attack_id, name) FROM entity WHERE id IN ({marks(d)}) AND id NOT IN "
                                         f"(SELECT f.dst {base}) ORDER BY attack_id", d + d)]
        names = [r[0] for r in db.execute(f"SELECT name FROM entity WHERE id IN ({m}) ORDER BY name", ids)]
    finally:
        db.close()
    return {"status": "ok", "matched": names, "techniques": len(direct), "through_software": len(via),
            "unmitigated": len(direct) - covered, "unmitigated_ids": gone, "filtered_out": had - len(direct), "basis": basis, "actions": actions}
