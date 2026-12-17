import os, tempfile, unittest
from intel.ingest import build
from intel.query import ask

def node(t, i, name, **extra):
    return {"type": t, "id": i, "name": name, **extra}

def rel(i, a, kind, b, **extra):
    return {"type": "relationship", "id": i, "source_ref": a, "relationship_type": kind, "target_ref": b, **extra}

BUNDLE = {"objects": [
    node("intrusion-set", "g", "Lazarus Group", aliases=["Hidden Cobra"]),
    node("tool", "s", "Mimikatz"),
    node("attack-pattern", "t", "Phishing"),
    node("course-of-action", "m", "User Training"),
    node("intrusion-set", "old", "Old Group", revoked=True),
    rel("r1", "g", "uses", "s"), rel("r2", "g", "uses", "t"),
    rel("r3", "m", "mitigates", "t"), rel("r4", "old", "uses", "s"),
]}

class QueryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        cls.db = os.path.join(cls.dir.name, "t.db")
        build(BUNDLE, cls.db)

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()

    def ids(self, question):
        return [f["id"] for f in ask(self.db, question)["facts"]]

    def test_reverse_question_and_revoked_data(self):
        self.assertEqual(self.ids("Which groups use Mimikatz?"), ["r1"])

    def test_forward_question(self):
        self.assertEqual(self.ids("What tools does Lazarus Group use?"), ["r1"])

    def test_mitigation(self):
        self.assertEqual(self.ids("How do I mitigate phishing?"), ["r3"])

    def test_alias_and_name_containing_group(self):
        self.assertEqual(len(self.ids("Tell me about Hidden Cobra")), 2)
        self.assertEqual(len(self.ids("What is Lazarus Group?")), 2)

    def test_possessive_and_punctuation(self):
        self.assertEqual(len(self.ids("What is (Lazarus Group's) toolkit?")), 2)

    def test_two_entities(self):
        self.assertEqual(self.ids("Does Lazarus Group use Mimikatz?"), ["r1"])

    def test_refusals(self):
        self.assertEqual(ask(self.db, "Who exploits CVE-2021-44228?")["status"], "unknown_entity")
        self.assertEqual(ask(self.db, "Which campaigns involve Mimikatz?")["status"], "no_facts")
        self.assertEqual(ask(self.db, "x" * 501)["status"], "too_long")

if __name__ == "__main__":
    unittest.main()
