import os, tempfile, unittest
from intel import defend
from intel.ingest import build
from intel.query import ask
from tests.test_query import BUNDLE

class SuggestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        cls.db = os.path.join(cls.dir.name, "t.db")
        build(BUNDLE, cls.db)

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()

    def test_typo_in_a_name_keeps_the_rest_of_the_question(self):
        r = ask(self.db, "Which groups use Mimikats?")
        self.assertEqual(r["status"], "unknown_entity")
        self.assertEqual(r["suggestions"][0], {"name": "Mimikatz", "question": "Which groups use Mimikatz?"})

    def test_typo_in_a_two_word_name(self):
        self.assertEqual(ask(self.db, "tell me about lazarus grup")["suggestions"][0]["name"], "Lazarus Group")

    def test_nonsense_and_plain_words_get_no_suggestions(self):
        for q in ("zzzz qqqq xxxx", "What does it do?", "Which groups use tools?"):
            self.assertEqual(ask(self.db, q)["suggestions"], [], q)

    def test_plan_suggests_too(self):
        self.assertEqual(defend.plan(self.db, "Phishng")["suggestions"][0]["name"], "Phishing")

    def test_detect_only_suggests_techniques(self):
        from intel import detect
        self.assertEqual(detect.guide(self.db, "Phishng")["suggestions"][0]["name"], "Phishing")
        self.assertEqual(detect.guide(self.db, "Mimikats")["suggestions"], [])  # software, not a technique
