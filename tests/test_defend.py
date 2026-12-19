import os, tempfile, unittest
from intel import cve, defend
from intel.ingest import build
from tests.test_query import BUNDLE, node, rel

DATA = {"objects": BUNDLE["objects"] + [node("attack-pattern", "u", "Credential Dumping"), rel("r5", "s", "uses", "u")]}

class DefendTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        cls.db = os.path.join(cls.dir.name, "t.db")
        build(DATA, cls.db)
        cve.load(cls.db, {"vulnerabilities": [{"cveID": "CVE-2021-44228", "product": "Log4j"}]})

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()

    def test_group_plan(self):
        p = defend.plan(self.db, "Lazarus Group")
        self.assertEqual((p["techniques"], p["through_software"], p["unmitigated"]), (1, 1, 0))
        self.assertEqual([(n, c) for _, n, c in p["actions"]], [("User Training", 1)])

    def test_unmitigated_software(self):
        p = defend.plan(self.db, "Mimikatz")
        self.assertEqual((p["techniques"], p["unmitigated"], p["actions"]), (1, 1, []))

    def test_unknown_threat(self):
        self.assertEqual(defend.plan(self.db, "nothing here")["status"], "unknown_entity")

    def test_cve(self):
        self.assertEqual(cve.lookup(self.db, "cve-2021-44228")["product"], "Log4j")
        self.assertIsNone(cve.lookup(self.db, "CVE-2000-0001"))

class SoftwareBasisTests(unittest.TestCase):
    def test_a_group_with_only_software_gets_a_labelled_plan(self):
        bundle = {"objects": [node("intrusion-set", "g", "Group S"), node("tool", "s", "Tool X"), node("attack-pattern", "t", "Tech X"),
                              node("course-of-action", "m", "Harden X"), rel("r1", "g", "uses", "s"), rel("r2", "s", "uses", "t"), rel("r3", "m", "mitigates", "t")]}
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "t.db")
            build(bundle, path)
            p = defend.plan(path, "Group S")
            self.assertEqual((p["status"], p["basis"], p["techniques"], p["through_software"]), ("ok", "software", 1, 0))
            self.assertEqual([(n, c) for _, n, c in p["actions"]], [("Harden X", 1)])
            self.assertEqual(defend.plan(path, "Tool X")["basis"], "direct")
            from intel import report
            self.assertIn("none. This brief uses its software's techniques: 1", report.brief(path, "Group S"))
