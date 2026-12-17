"""Data provenance: what is loaded, and when."""
import sqlite3

def put(db_path, **values):
    db = sqlite3.connect(db_path)
    with db:
        db.execute("CREATE TABLE IF NOT EXISTS info(key TEXT PRIMARY KEY, value TEXT)")
        db.executemany("INSERT OR REPLACE INTO info VALUES (?,?)", [(k, str(v)) for k, v in values.items()])
    db.close()

def get(db_path):
    db = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        out = {"entities": db.execute("SELECT COUNT(*) FROM entity").fetchone()[0],
               "facts": db.execute("SELECT COUNT(*) FROM fact").fetchone()[0],
               "attack_version": db.execute("SELECT version FROM meta").fetchone()[0]}
        try:
            out.update(db.execute("SELECT key, value FROM info").fetchall())
        except sqlite3.OperationalError:
            pass
    finally:
        db.close()
    return out
