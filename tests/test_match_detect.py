import os, tempfile, unittest
from intel import detect, match
from intel.ingest import build
from tests.test_query import node, rel

def tech(i, name, aid):
    return node("attack-pattern", i, name, external_references=[{"source_name": "mitre-attack", "external_id": aid}])

DATA = {"objects": [
    tech("t1", "Alpha Technique", "T9001"), tech("t2", "Beta Technique", "T9002"), tech("t3", "Gamma Technique", "T9003"),
    node("intrusion-set", "gA", "Group A"), node("intrusion-set", "gB", "Group B"),
    rel("r1", "gA", "uses", "t1"), rel("r2", "gA", "uses", "t2"), rel("r3", "gB", "uses", "t2"), rel("r4", "gB", "uses", "t3"),
    node("x-mitre-detection-strategy", "ds1", "Detect Alpha", x_mitre_analytic_refs=["an1"],
         external_references=[{"source_name": "mitre-attack", "external_id": "DET0001"}]),
    {"type": "x-mitre-analytic", "id": "an1", "name": "A", "x_mitre_platforms": ["Windows"],
     "x_mitre_log_source_references": [{"name": "WinEventLog:Sysmon", "channel": "EventCode=1"}]},
    rel("r5", "ds1", "detects", "t1"),
]}

class MatchDetectTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        cls.db = os.path.join(cls.dir.name, "t.db")
        build(DATA, cls.db)
        detect.load(cls.db, DATA)

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()

    def test_rare_overlap_ranks_first(self):
        r = match.match(self.db, "We saw T9001 and T9002")
        self.assertEqual([(g[0], g[2], round(g[3], 2)) for g in r["groups"]], [("Group A", 2, 1.5), ("Group B", 1, 0.5)])

    def test_one_technique_is_not_enough(self):
        self.assertEqual(match.match(self.db, "only T9001")["status"], "need_more")

    def test_detection_guidance(self):
        t = detect.guide(self.db, "T9001")["techniques"][0]
        self.assertEqual(t["rows"], [("DET0001", "Detect Alpha", "Windows", "WinEventLog:Sysmon", "EventCode=1")])
        self.assertEqual(detect.guide(self.db, "T9002")["techniques"][0]["rows"], [])

class TieTests(unittest.TestCase):
    def test_ties_are_reported(self):
        with tempfile.TemporaryDirectory() as d:
            db = os.path.join(d, "t.db")
            build(DATA, db)
            self.assertEqual(match.match(db, "T9001 T9003")["tied"], 2)

class MatchTypoTests(unittest.TestCase):
    def test_a_typo_gets_a_suggestion_that_keeps_the_rest_of_the_list(self):
        with tempfile.TemporaryDirectory() as d:
            db = os.path.join(d, "t.db")
            build(DATA, db)
            r = match.match(db, "T9002 Gamma Techniqe")
            self.assertEqual(r["status"], "need_more")
            self.assertEqual(r["suggestions"][0], {"name": "Gamma Technique", "question": "T9002 Gamma Technique"})
