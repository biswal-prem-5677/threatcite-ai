"""CISA Known Exploited Vulnerabilities (KEV)."""
import re, sqlite3

PATTERN = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
FIELDS = ("cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded",
          "requiredAction", "knownRansomwareCampaignUse")

def load(db_path, data):
    """Replace the list in one transaction, so readers never see a missing or half-filled table."""
    rows = [tuple(v.get(f, "") for f in FIELDS) for v in data["vulnerabilities"]]
    db = sqlite3.connect(db_path, isolation_level=None, timeout=30)
    try:
        db.execute("BEGIN IMMEDIATE")
        db.execute("DROP TABLE IF EXISTS kev")
        db.execute(f"CREATE TABLE kev({','.join(FIELDS)}, PRIMARY KEY(cveID))")
        db.executemany(f"INSERT INTO kev VALUES ({','.join('?' * len(FIELDS))})", rows)
        db.execute("COMMIT")
    except Exception:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise
    finally:
        db.close()

def lookup(db_path, cve_id):
    db = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        row = db.execute("SELECT * FROM kev WHERE cveID=?", (cve_id.upper(),)).fetchone()
    except sqlite3.OperationalError:
        return "not_loaded"
    finally:
        db.close()
    return dict(zip(FIELDS, row)) if row else None

def recent(db_path, days=30, terms=(), limit=100):
    """Newly listed exploited CVEs, optionally for products you run (substring match, no wildcards)."""
    db = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        where, args = "dateAdded >= date('now', ?)", [f"-{int(days)} day"]
        terms = [t.strip().lower()[:40] for t in terms if t.strip()][:10]
        if terms:
            where += " AND (" + " OR ".join("instr(lower(vendorProject || ' ' || product), ?) > 0" for _ in terms) + ")"
            args += terms
        rows = db.execute(f"SELECT {','.join(FIELDS)} FROM kev WHERE {where} ORDER BY dateAdded DESC, cveID LIMIT ?",
                          args + [limit]).fetchall()
        newest = db.execute("SELECT MAX(dateAdded) FROM kev").fetchone()[0]
    except sqlite3.OperationalError:
        return {"status": "not_loaded"}
    finally:
        db.close()
    return {"status": "ok", "newest": newest, "items": [dict(zip(FIELDS, r)) for r in rows]}
