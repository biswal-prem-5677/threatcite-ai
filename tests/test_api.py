import os, tempfile, unittest
from fastapi.testclient import TestClient
from intel import api, cve, info
from intel.ingest import build
from tests.test_defend import DATA

class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        api.DB = os.path.join(cls.dir.name, "t.db")
        build(DATA, api.DB)
        cve.load(api.DB, {"vulnerabilities": [{"cveID": "CVE-2021-44228", "product": "Log4j"}]})
        cls.c = TestClient(api.app)

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()

    def setUp(self):
        api.hits.clear()

    def test_page_and_security_headers(self):
        r = self.c.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn("script-src 'sha256-", r.headers["content-security-policy"])
        self.assertEqual(r.headers["x-content-type-options"], "nosniff")

    def test_reverse_question(self):
        r = self.c.get("/api/ask", params={"q": "Which groups use Mimikatz?"}).json()
        self.assertEqual([f["subject"] for f in r["facts"]], ["Lazarus Group"])

    def test_cve(self):
        r = self.c.get("/api/ask", params={"q": "Is CVE-2021-44228 exploited?"}).json()
        self.assertEqual(r["items"][0]["record"]["product"], "Log4j")

    def test_plan(self):
        self.assertEqual(self.c.get("/api/plan", params={"q": "Lazarus Group"}).json()["techniques"], 1)

    def test_bad_input_rejected(self):
        self.assertEqual(self.c.get("/api/ask", params={"q": "x"}).status_code, 422)
        self.assertEqual(self.c.get("/api/ask", params={"q": "x" * 501}).status_code, 422)

    def test_rate_limit(self):
        old, api.LIMIT = api.LIMIT, 2
        try:
            codes = [self.c.get("/api/ask", params={"q": "Mimikatz"}).status_code for _ in range(3)]
        finally:
            api.LIMIT = old
        self.assertEqual(codes, [200, 200, 429])

    def test_errors_are_generic(self):
        original, api.ask = api.ask, lambda *a, **k: 1 / 0
        try:
            r = TestClient(api.app, raise_server_exceptions=False).get("/api/ask", params={"q": "Mimikatz"})
        finally:
            api.ask = original
        self.assertEqual(r.status_code, 500)
        self.assertNotIn("ZeroDivision", r.text)
        self.assertIn("request_id", r.json())

    def test_ready_reports_data(self):
        info.put(api.DB, loaded_at="2026-01-01T00:00:00+00:00")
        r = self.c.get("/ready").json()
        self.assertTrue(r["ready"] and r["entities"] > 0 and r["loaded_at"])
        self.assertIn("x-request-id", self.c.get("/health").headers)
