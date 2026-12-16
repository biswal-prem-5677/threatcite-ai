"""Answer a question with facts only. No AI in this stage."""
import re, sqlite3

# ATT&CK names that are also everyday words
IGNORE = {"tool", "malware", "software", "server", "domains", "exploits", "vulnerabilities", "net"}
WANTED = {"group": r"\b(groups?|actors?|who)\b", "software": r"\b(software|tools?|malware)\b",
          "technique": r"\b(techniques?|ttps?)\b", "campaign": r"\bcampaigns?\b",
          "mitigation": r"\b(mitigat\w*|defen[cs]\w*|prevent\w*|protect\w*|stop\w*)\b"}
MAX_LENGTH = 500

def find_entities(db, question):
    """Return [(start, end, {ids})], longest names first, without overlaps."""
    q, hits = question.lower(), {}
    for name, eid in db.execute("SELECT name, entity_id FROM alias"):
        if len(name) < 3 or name in IGNORE:
            continue
        i = q.find(name)
        while i >= 0:
            j = i + len(name)
            if not (i and q[i - 1].isalnum()) and not (j < len(q) and q[j].isalnum()):
                hits.setdefault((i, j), set()).add(eid)
            i = q.find(name, i + 1)
    chosen = []
    for (i, j), ids in sorted(hits.items(), key=lambda h: h[0][0] - h[0][1]):
        if all(j <= a or i >= b for a, b, _ in chosen):
            chosen.append((i, j, ids))
    return sorted(chosen, key=lambda h: h[0])

def marks(items):
    return ",".join("?" * len(items))

def ask(path, question, limit=25):
    if len(question) > MAX_LENGTH:
        return {"status": "too_long", "total": 0, "facts": []}
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        found = find_entities(db, question)
        if not found:
            return {"status": "unknown_entity", "total": 0, "facts": []}
        rest = question.lower()
        for i, j, _ in reversed(found):  # "Lazarus Group" must not mean "list groups"
            rest = rest[:i] + " " + rest[j:]
        kinds = [k for k, pattern in WANTED.items() if re.search(pattern, rest)]
        if len(found) > 1:  # two named things: how are they connected?
            a, b = list(found[0][2]), list(found[1][2])
            where = (f"(f.src IN ({marks(a)}) AND f.dst IN ({marks(b)})) OR "
                     f"(f.src IN ({marks(b)}) AND f.dst IN ({marks(a)}))")
            args = a + b + b + a
        else:  # one named thing: look both ways, filter by the OTHER end
            ids = list(found[0][2])
            def side(column, other):
                extra = f" AND {other}.kind IN ({marks(kinds)})" if kinds else ""
                return f"(f.{column} IN ({marks(ids)}){extra})"
            where = side("src", "d") + " OR " + side("dst", "s")
            args = (ids + kinds) * 2
        rows = db.execute(
            "SELECT f.id, s.name, f.rel, d.name FROM fact f JOIN entity s ON s.id=f.src "
            f"JOIN entity d ON d.id=f.dst WHERE {where} ORDER BY s.name, d.name", args).fetchall()
    finally:
        db.close()
    facts = [dict(zip(("id", "subject", "relation", "object"), r)) for r in rows[:limit]]
    return {"status": "ok" if rows else "no_facts", "total": len(rows), "facts": facts}
