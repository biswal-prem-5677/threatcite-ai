import os, tempfile, unittest
import xml.etree.ElementTree as ET
from fastapi.testclient import TestClient
from intel import api, cve
from intel.ingest import build
from tests.test_env_new import DATA, KEV

NS = {"a": "http://www.w3.org/2005/Atom"}

class FeedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        api.DB = os.path.join(cls.dir.name, "t.db")
        build(DATA, api.DB)
        hostile = {"cveID": "CVE-2026-0009", "vendorProject": "<b>Evil & Co</b>", "product": "X\x01Y", "dateAdded": KEV["vulnerabilities"][0]["dateAdded"],
                   "vulnerabilityName": "<script>alert(1)</script>", "requiredAction": "Patch", "knownRansomwareCampaignUse": "Known"}
        cve.load(api.DB, {"vulnerabilities": KEV["vulnerabilities"] + [hostile]})
        cls.c = TestClient(api.app)

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()

    def setUp(self):
        api.hits.clear()

    def feed(self, **params):
        r = self.c.get("/api/new.atom", params=params)
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.headers["content-type"].startswith("application/atom+xml"))
        return ET.fromstring(r.content)

    def test_valid_feed_with_filter(self):
        root = self.feed(days=365, q="microsoft")
        titles = [e.find("a:title", NS).text for e in root.findall("a:entry", NS)]
        self.assertEqual(len(titles), 2)
        self.assertTrue(titles[0].startswith("CVE-2026-0001"))
        self.assertTrue(root.find("a:entry/a:id", NS).text.startswith("https://nvd.nist.gov/vuln/detail/"))
        self.assertEqual(root.find("a:id", NS).text, self.feed(days=365, q="microsoft").find("a:id", NS).text)

    def test_hostile_text_cannot_break_the_feed(self):
        root = self.feed(days=30, q="evil")
        entry = root.find("a:entry", NS)
        self.assertIn("<b>Evil & Co</b>", entry.find("a:title", NS).text)
        self.assertIn("<script>", entry.find("a:summary", NS).text)
        self.assertIn("ransomware", entry.find("a:summary", NS).text)

    def test_empty_feed_is_still_valid(self):
        root = self.feed(days=30, q="nomatchxyz")
        self.assertEqual(root.findall("a:entry", NS), [])
        self.assertIsNotNone(root.find("a:updated", NS))

    def test_bounds(self):
        self.assertEqual(self.c.get("/api/new.atom", params={"days": 0}).status_code, 422)
