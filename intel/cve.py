"""CISA Known Exploited Vulnerabilities (KEV)."""
import re, sqlite3

PATTERN = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
FIELDS = ("cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded",
          "requiredAction", "knownRansomwareCampaignUse")

def load(db_path, data):
    db = sqlite3.connect(db_path)
    with db:
        db.execute("DROP TABLE IF EXISTS kev")
        db.execute(f"CREATE TABLE kev({','.join(FIELDS)}, PRIMARY KEY(cveID))")
        db.executemany(f"INSERT INTO kev VALUES ({','.join('?' * len(FIELDS))})",
                       [tuple(v.get(f, "") for f in FIELDS) for v in data["vulnerabilities"]])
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
