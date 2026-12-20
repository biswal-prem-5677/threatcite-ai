import logging, os, tempfile, unittest
from unittest.mock import patch
from fastapi.testclient import TestClient
from intel import api
from intel.ingest import build
from tests.test_defend import DATA

class DeployTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        api.DB = os.path.join(cls.dir.name, "t.db")
        build(DATA, api.DB)
        cls.c = TestClient(api.app)

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()

    def setUp(self):
        api.hits.clear()

    def who(self, header, **env):
        with patch.dict(os.environ, env):
            return self.c.get("/api/whoami", headers={"x-forwarded-for": header}).json()["ip"]

    def test_question_text_cannot_reach_the_access_log(self):
        self.assertTrue(logging.getLogger("uvicorn.access").disabled)

    def test_forwarded_header_ignored_unless_trusted(self):
        self.assertEqual(self.who("6.6.6.6"), "testclient")

    def test_only_the_entries_your_proxies_added_are_trusted(self):
        self.assertEqual(self.who("spoof, 7.7.7.7", TRUST_PROXY="1"), "7.7.7.7")
        self.assertEqual(self.who("spoof, 7.7.7.7, 10.0.0.1", TRUST_PROXY="1", TRUST_PROXY_HOPS="2"), "7.7.7.7")
        self.assertEqual(self.who("8.8.8.8", TRUST_PROXY="1", TRUST_PROXY_HOPS="3"), "8.8.8.8")

    def test_hsts_only_behind_a_tls_proxy(self):
        self.assertNotIn("strict-transport-security", self.c.get("/health").headers)
        with patch.dict(os.environ, {"TRUST_PROXY": "1"}):
            self.assertIn("max-age", self.c.get("/health").headers["strict-transport-security"])

    def test_interest_link_is_https_only_and_escaped(self):
        with patch.dict(os.environ, {"INTEREST_URL": 'https://forms.example/x?a=1&b="2'}):
            page = self.c.get("/").text
        self.assertIn("&amp;b=&quot;2", page)
        for bad in ("javascript:alert(1)", "http://insecure.example", ""):
            with patch.dict(os.environ, {"INTEREST_URL": bad}):
                self.assertNotIn("Tell us", self.c.get("/").text)

    def test_privacy_and_terms_links_are_https_only(self):
        with patch.dict(os.environ, {"PRIVACY_URL": "https://example.com/privacy", "TERMS_URL": "javascript:alert(1)"}):
            cfg = self.c.get("/api/config").json()
        self.assertEqual((cfg["privacy"], cfg["terms"]), ("https://example.com/privacy", None))
