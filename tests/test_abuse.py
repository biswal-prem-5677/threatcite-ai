import os, sqlite3, tempfile, unittest
from fastapi.testclient import TestClient
from intel import api, cve
from intel.ingest import build
from tests.test_defend import DATA

PAYLOADS = ["' OR 1=1 --", '"; DROP TABLE entity; --', "Mimikatz'; DELETE FROM fact;--", "<script>alert(1)</script>",
            "{{7*7}}", "%s%s%s%n", "../../etc/passwd", "\x00\x00 Mimikatz", "\u0130\u0130 Mimikatz", "\U0001F4A5 APT29",
            "T9001 " * 80, "A" * 499]

class AbuseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        api.DB = os.path.join(cls.dir.name, "t.db")
        build(DATA, api.DB)
        cve.load(api.DB, {"vulnerabilities": []})
        cls.c = TestClient(api.app)

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()

    def setUp(self):
        api.hits.clear()

    def counts(self):
        db = sqlite3.connect(f"file:{api.DB}?mode=ro", uri=True)
        try:
            return db.execute("SELECT (SELECT COUNT(*) FROM entity), (SELECT COUNT(*) FROM fact)").fetchone()
        finally:
            db.close()

    def test_hostile_input_never_errors_or_changes_data(self):
        before = self.counts()
        for mode in ("ask", "plan", "match", "detect", "new", "report"):
            api.hits.clear()  # this test is about input, not the rate limit
            for payload in PAYLOADS:
                r = self.c.get(f"/api/{mode}", params={"q": payload})
                self.assertIn(r.status_code, (200, 404, 422), (mode, payload, r.status_code))
                self.assertNotIn("<script>", r.text)
        self.assertEqual(self.counts(), before)

    def test_database_is_read_only(self):
        db = sqlite3.connect(f"file:{api.DB}?mode=ro", uri=True)
        with self.assertRaises(sqlite3.OperationalError):
            db.execute("DELETE FROM entity")
        db.close()

    def test_only_reads_are_allowed(self):
        for method in ("post", "put", "patch", "delete"):
            self.assertEqual(getattr(self.c, method)("/api/ask?q=Mimikatz").status_code, 405, method)

    def test_no_hidden_surface(self):
        for path in ("/..%2f..%2fetc/passwd", "/admin", "/docs", "/openapi.json", "/.env"):
            self.assertEqual(self.c.get(path).status_code, 404, path)
