"""Answer a question with facts only. No AI in this stage."""
import os, re, sqlite3

# ATT&CK names that are also everyday words
IGNORE = {"tool", "malware", "software", "server", "domains", "exploits", "vulnerabilities", "net"}
WANTED = {"group": r"\b(groups?|actors?|who)\b", "software": r"\b(software|tools?|malware)\b",
          "technique": r"\b(techniques?|ttps?)\b", "campaign": r"\bcampaigns?\b",
          "mitigation": r"\b(mitigat\w*|defen[cs]\w*|prevent\w*|protect\w*|stop\w*)\b"}
MAX_LENGTH = 500

_CACHE = {}

def _names(db):
    path = db.execute("PRAGMA database_list").fetchone()[2]
    key = (path, os.stat(path).st_mtime_ns)
    if key not in _CACHE:
        if len(_CACHE) > 4:
            _CACHE.clear()
        names = {}
        for name, eid in db.execute("SELECT name, entity_id FROM alias"):
            if len(name) >= 3 and name not in IGNORE:
                names.setdefault(name, set()).add(eid)
        _CACHE[key] = (names, max((len(n.split()) for n in names), default=1))
    return _CACHE[key]

def _trim(q, i, j):
    while i < j and q[i] in "(\"'[":
        i += 1
    while j > i and q[j - 1] in ".,;:!?)\"']":
        j -= 1
    if q[i:j].endswith(("'s", "\u2019s")):
        j -= 2
    return i, j

def find_entities(db, question):
    """Return [(start, end, {ids})], longest names first, without overlaps."""
    names, longest = _names(db)
    q, hits = question.lower(), {}
    words = [m.span() for m in re.finditer(r"\S+", q)]
    for a in range(len(words)):
        for b in range(a, min(a + longest, len(words))):
            for i, j in {(words[a][0], words[b][1]), _trim(q, words[a][0], words[b][1])}:
                if q[i:j] in names:
                    hits.setdefault((i, j), set()).update(names[q[i:j]])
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
            return {"status": "unknown_entity", "total": 0, "facts": [], "suggestions": suggest(db, question)}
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
            "SELECT f.id, s.name, f.rel, d.name, s.attack_id, d.attack_id FROM fact f JOIN entity s ON s.id=f.src "
            f"JOIN entity d ON d.id=f.dst WHERE {where} ORDER BY s.name, d.name", args).fetchall()
    finally:
        db.close()
    facts = [dict(zip(("id", "subject", "relation", "object", "subject_id", "object_id"), r)) for r in rows[:limit]]
    return {"status": "ok" if rows else "no_facts", "total": len(rows), "facts": facts}

_TRI = {}
STOP = {"what", "does", "which", "groups", "group", "tell", "about", "techniques", "technique", "tools", "software",
        "malware", "mitigate", "mitigation", "mitigations", "defend", "detect", "detection", "exploited", "using",
        "used", "uses", "that", "this", "with", "from", "have", "been", "into", "show", "list", "give", "them", "campaigns"}

def _trigrams(s):
    s = f"  {s} "
    return {s[i:i + 3] for i in range(len(s) - 2)}

def suggest(db, question, limit=3, kind=None):
    """Close names for a question that matched nothing, so a typo still gets help."""
    names, _ = _names(db)
    path = db.execute("PRAGMA database_list").fetchone()[2]
    key = (path, os.stat(path).st_mtime_ns)
    if key not in _TRI:
        index = {}
        for n in names:
            for t in _trigrams(n):
                index.setdefault(t, set()).add(n)
        _TRI.clear()
        _TRI[key] = index
    index, best = _TRI[key], {}
    words = re.findall(r"[a-z0-9][a-z0-9.\-+']*", question.lower())
    for size in (1, 2, 3):
        for i in range(len(words) - size + 1):
            gram = " ".join(words[i:i + size])
            if len(gram) < 4 or gram in STOP or gram in names:  # a name that already matches is not a typo
                continue
            grams, counts = _trigrams(gram), {}
            for t in grams:
                for n in index.get(t, ()):
                    counts[n] = counts.get(n, 0) + 1
            for n, c in counts.items():
                score = c / (len(grams) + len(_trigrams(n)) - c)
                if score >= 0.5 and abs(len(n) - len(gram)) <= 3 and score > best.get(n, (0,))[0]:
                    best[n] = (score, gram)
    out = []
    for n in sorted(best, key=lambda n: (-best[n][0], n)):
        ids = list(names[n])
        rows = [r for r in db.execute(f"SELECT name, kind FROM entity WHERE id IN ({marks(ids)})", ids) if not kind or r[1] == kind]
        if not rows:
            continue
        display = rows[0][0]
        fixed = re.sub(re.escape(best[n][1]), display, question, count=1, flags=re.I)
        out.append({"name": display, "question": fixed if fixed != question else display})
    return list({o["name"]: o for o in out}.values())[:limit]
