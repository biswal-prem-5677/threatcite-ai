import datetime, os, tempfile, unittest
from intel import cve, defend
from intel.ingest import build
from tests.test_query import node, rel

def tech(i, name, platforms):
    return node("attack-pattern", i, name, x_mitre_platforms=platforms)

def day(offset):
    return (datetime.date.today() - datetime.timedelta(days=offset)).isoformat()

DATA = {"objects": [node("intrusion-set", "g", "Group G"), tech("a", "Tech A", ["Windows", "Linux"]),
        tech("b", "Tech B", ["Windows"]), tech("c", "Tech C", ["macOS"]), node("course-of-action", "m", "Patch It"),
        rel("r1", "g", "uses", "a"), rel("r2", "g", "uses", "b"), rel("r3", "g", "uses", "c"), rel("r4", "m", "mitigates", "a")]}
KEV = {"vulnerabilities": [
    {"cveID": "CVE-2026-0001", "vendorProject": "Microsoft", "product": "Exchange", "dateAdded": day(0)},
    {"cveID": "CVE-2026-0002", "vendorProject": "Fortinet", "product": "FortiOS", "dateAdded": day(10)},
    {"cveID": "CVE-2025-0003", "vendorProject": "Microsoft", "product": "Windows", "dateAdded": day(100)}]}

class EnvTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        cls.db = os.path.join(cls.dir.name, "t.db")
        build(DATA, cls.db)
        cve.load(cls.db, KEV)

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()

    def test_platform_filter(self):
        plan = lambda *p: defend.plan(self.db, "Group G", platforms=list(p))
        self.assertEqual(plan()["techniques"], 3)
        self.assertEqual((plan("Linux")["techniques"], plan("Linux")["filtered_out"]), (1, 2))
        self.assertEqual(plan("Windows")["techniques"], 2)
        self.assertEqual(plan("ESXi")["status"], "none_for_platforms")

    def test_recent_exploited(self):
        self.assertEqual(len(cve.recent(self.db, 30)["items"]), 2)
        self.assertEqual([c["cveID"] for c in cve.recent(self.db, 365, ["microsoft"])["items"]], ["CVE-2026-0001", "CVE-2025-0003"])
        self.assertEqual(cve.recent(self.db, 365, ["%"])["items"], [])
