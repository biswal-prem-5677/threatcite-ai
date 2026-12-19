import os, tempfile, unittest
from fastapi.testclient import TestClient
from intel import api, report
from intel import detect
from intel.ingest import build
from tests.test_env_new import DATA
from tests.test_query import node, rel

WITH_DETECTION = {"objects": [
    node("intrusion-set", "g", "Group G"),
    node("attack-pattern", "t", "Tech T", x_mitre_platforms=["Windows", "Linux"], external_references=[{"source_name": "mitre-attack", "external_id": "T9100"}]),
    rel("r1", "g", "uses", "t"),
    node("x-mitre-detection-strategy", "ds", "Detect T", x_mitre_analytic_refs=["an", "an2"], external_references=[{"source_name": "mitre-attack", "external_id": "DET9100"}]),
    {"type": "x-mitre-analytic", "id": "an", "name": "A", "x_mitre_platforms": ["Windows"],
     "x_mitre_log_source_references": [{"name": "WinEventLog:Sysmon", "channel": "EventCode=1"}]},
    {"type": "x-mitre-analytic", "id": "an2", "name": "B", "x_mitre_platforms": ["Linux"],
     "x_mitre_log_source_references": [{"name": "auditd:SYSCALL", "channel": "None"}]},
    rel("r2", "ds", "detects", "t")]}

class ReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        cls.db = api.DB = os.path.join(cls.dir.name, "t.db")
        build(DATA, cls.db)
        cls.c = TestClient(api.app)

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()

    def setUp(self):
        api.hits.clear()

    def test_brief_says_what_to_do_first_and_what_to_detect(self):
        md = report.brief(self.db, "Group G")
        for expected in ("# Threat brief: Group G", "Directly reported techniques: 3", "1. Patch It: covers 1 of 3",
                         "## No mapped mitigation: plan detection", "Tech B", "Tech C", "## Sources and limits", "Not affiliated with or endorsed"):
            self.assertIn(expected, md)

    def test_platform_filter_and_unknown_platforms(self):
        md = report.brief(self.db, "Group G", ["Linux", "<script>"])
        self.assertTrue("Limited to platforms: Linux." in md and "Directly reported techniques: 1 (2 hidden" in md)
        self.assertNotIn("<script>", md)  # only real platform names can reach the document

    def test_nothing_to_report_is_explained_not_faked(self):
        self.assertEqual(report.brief(self.db, "zzzz qqqq")["status"], "unknown_entity")
        self.assertNotIn("Limited to", report.brief(self.db, "Group G", ["ESXi"]))  # a platform that is not in the data is ignored

    def test_download_endpoint(self):
        r = self.c.get("/api/report", params={"q": "Group G", "p": "Windows"})
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.headers["content-type"].startswith("text/markdown"))
        self.assertEqual(r.headers["content-disposition"], 'attachment; filename="threat-brief-group-g.md"')
        self.assertIn("Limited to platforms: Windows.", r.text)
        self.assertEqual(self.c.get("/api/report", params={"q": "zzzz qqqq"}).status_code, 404)

    def test_the_user_s_text_never_reaches_the_document_or_the_filename(self):
        r = self.c.get("/api/report", params={"q": 'Group G <script>alert(1)</script>"; rm -rf'})
        self.assertEqual(r.status_code, 200)
        self.assertNotIn("<script>", r.text)
        self.assertRegex(r.headers["content-disposition"], r'^attachment; filename="[a-z0-9-]+\.md"$')

    def test_log_sources_follow_the_platform_filter_and_placeholders_are_hidden(self):
        path = os.path.join(self.dir.name, "d.db")
        build(WITH_DETECTION, path)
        detect.load(path, WITH_DETECTION)
        everything, linux_only = report.brief(path, "Group G"), report.brief(path, "Group G", ["Linux"])
        self.assertTrue("Windows: WinEventLog:Sysmon (EventCode=1)" in everything and "Linux: auditd:SYSCALL" in everything)
        self.assertTrue("Linux: auditd:SYSCALL" in linux_only and "Windows:" not in linux_only)
        self.assertNotIn("(None)", everything)  # the source data's "None" channel is a placeholder
        self.assertEqual([r[4] for r in detect.guide(path, "T9100")["techniques"][0]["rows"] if r[3] == "auditd:SYSCALL"], [""])

    def test_an_analytic_with_several_platforms_is_flagged(self):
        multi = {"objects": [node("attack-pattern", "t", "Tech T"), node("x-mitre-detection-strategy", "ds", "D", x_mitre_analytic_refs=["an"],
                 external_references=[{"source_name": "mitre-attack", "external_id": "DET1"}]),
                 {"type": "x-mitre-analytic", "id": "an", "name": "Both", "x_mitre_platforms": ["Windows", "Linux"],
                  "x_mitre_log_source_references": [{"name": "x", "channel": "y"}]}, rel("r", "ds", "detects", "t")]}
        path = os.path.join(self.dir.name, "m.db")
        build(multi, path)
        with self.assertLogs("intel", "WARNING") as cm:
            detect.load(path, multi)
        self.assertIn("several platforms", cm.output[0])
