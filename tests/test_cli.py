import contextlib, io, json, os, runpy, sqlite3, sys, tempfile, unittest
from unittest.mock import patch
from intel import info
from tests.test_env_new import DATA, KEV

def cli(*args):
    out = io.StringIO()
    with patch.object(sys, "argv", ["intel", *args]), contextlib.redirect_stdout(out):
        runpy.run_module("intel", run_name="__main__")
    return out.getvalue()

class CliTests(unittest.TestCase):
    def setUp(self):
        self.dir, self.old = tempfile.TemporaryDirectory(), os.getcwd()
        os.chdir(self.dir.name)
        os.makedirs("data")
        for name, payload in (("attack", DATA), ("kev", KEV)):
            with open(f"data/{name}.json", "w") as f:
                json.dump(payload, f)
        cli("ingest")

    def tearDown(self):
        os.chdir(self.old)
        self.dir.cleanup()

    def test_ingest_builds_the_database_and_records_what_was_loaded(self):
        data = info.get("data/attack.db")
        self.assertEqual((data["kev_count"], data["entities"] > 0, "loaded_at" in data), ("3", True, True))

    def test_ask_in_both_directions(self):
        self.assertIn("Group G uses Tech A", cli("ask", "Which groups use Tech A?"))
        self.assertIn("unknown_entity", cli("ask", "zzzz qqqq xxxx"))

    def test_cve_lookup(self):
        self.assertIn("KNOWN EXPLOITED (Microsoft Exchange)", cli("ask", "Is CVE-2026-0001 exploited?"))
        self.assertIn("not in CISA's known-exploited list", cli("ask", "CVE-1999-0001"))

    def test_plan_match_detect(self):
        plan = cli("plan", "Group G")
        self.assertTrue("3 directly reported techniques" in plan and "Patch It" in plan and "2 have no mapped mitigation" in plan)
        self.assertIn("Group G: matches 2 of 2", cli("match", "Tech A Tech B"))
        self.assertIn("Give at least 2", cli("match", "Tech A"))
        self.assertIn("no detection strategy listed", cli("detect", "Tech A"))

    def test_usage_is_shown_for_unknown_commands(self):
        self.assertIn("Usage:", cli())
        self.assertIn("Usage:", cli("frobnicate"))

    def test_grant_and_brief(self):
        env = {"INTEL_USERS_DB": "users.db", "SECRET_KEY": "k" * 40, "BASE_URL": "http://localhost:1"}
        with patch.dict(os.environ, env):
            self.assertIn("Plan set.", cli("grant", "x@example.com", "pro", "5"))
            self.assertEqual(sqlite3.connect("users.db").execute("SELECT plan FROM user").fetchone()[0], "pro")
            self.assertIn("emails sent: 0", cli("brief"))
            with self.assertRaises(ValueError):
                cli("grant", "x@example.com", "gold")
