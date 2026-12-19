import glob, os, re, unittest
from intel import accounts_api, api

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def read(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as f:
        return f.read()

class DocsTests(unittest.TestCase):
    def test_every_route_is_in_the_api_reference(self):
        doc = read("docs/API.md")
        routes = [(m, r.path) for r in list(api.app.routes) + list(accounts_api.router.routes) if hasattr(r, "methods")
                  for m in r.methods if m not in ("HEAD", "OPTIONS")]
        missing = [f"{m} {p}" for m, p in routes if not re.search(rf"{m} {re.escape(p)}(?![\w.])", doc)]
        self.assertEqual(missing, [], "routes missing from docs/API.md")

    def test_every_setting_is_in_the_configuration_guide(self):
        doc = read("docs/CONFIGURATION.md")
        used = set()
        for path in glob.glob(os.path.join(ROOT, "intel", "*.py")):
            used |= set(re.findall(r'os\.environ(?:\.get)?[\(\[]\s*"([A-Z_]+)"', open(path, encoding="utf-8").read()))
        used.add("PORT")  # read by the Dockerfile
        missing = sorted(v for v in used if f"`{v}`" not in doc)
        self.assertEqual(missing, [], "settings missing from docs/CONFIGURATION.md")

    def test_relative_links_resolve(self):
        broken = []
        for doc in ["README.md", "SECURITY.md", "CONTRIBUTING.md", "CHANGELOG.md", "NOTICE.md"] + [f"docs/{os.path.basename(p)}" for p in glob.glob(os.path.join(ROOT, "docs", "*.md"))]:
            for target in re.findall(r"\]\(([^)\s]+)\)", read(doc)):
                if target.startswith(("http", "#", "mailto:")):
                    continue
                if not os.path.exists(os.path.normpath(os.path.join(ROOT, os.path.dirname(doc), target.split("#")[0]))):
                    broken.append(f"{doc} -> {target}")
        self.assertEqual(broken, [])

    def test_every_test_file_is_described_in_the_testing_guide(self):
        doc = read("docs/TESTING.md")
        names = sorted(os.path.basename(p) for p in glob.glob(os.path.join(ROOT, "tests", "test_*.py")))
        self.assertEqual([n for n in names if f"`{n}`" not in doc], [], "test files missing from docs/TESTING.md")

    def test_security_doc_matches_reality(self):
        text = read("SECURITY.md")
        self.assertIn("Accounts mode", text)
        self.assertNotIn("build-time snapshot.", text.split("## Known limits")[0])
