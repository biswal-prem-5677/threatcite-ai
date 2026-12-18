import io, json, os, tempfile, threading, unittest
from intel import cve, info, refresh
from intel.ingest import build
from tests.test_env_new import DATA

def feed(n):
    return {"dateReleased": "2026-12-01", "vulnerabilities": [
        {"cveID": f"CVE-2026-{i + 1:04d}", "vendorProject": "V", "product": "P", "dateAdded": "2026-12-01"} for i in range(n)]}

class Reply(io.BytesIO):
    def __enter__(self):
        return self
    def __exit__(self, *args):
        return False

def serve(payload):
    return lambda url, timeout: Reply(json.dumps(payload).encode())

class RefreshTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.dir.name, "t.db")
        build(DATA, self.db)
        cve.load(self.db, feed(100))
        info.put(self.db, kev_count=100)

    def tearDown(self):
        self.dir.cleanup()

    def test_refresh_replaces_the_list(self):
        self.assertEqual(refresh.once(self.db, opener=serve(feed(105))), 105)
        self.assertEqual(info.get(self.db)["kev_count"], "105")
        self.assertIsNotNone(cve.lookup(self.db, "CVE-2026-0105"))
        self.assertIn("kev_refreshed_at", info.get(self.db))

    def test_bad_data_never_replaces_good_data(self):
        for bad in (feed(0), feed(50), {"vulnerabilities": [{"cveID": "not-a-cve"}]}):
            with self.assertRaises(ValueError):
                refresh.once(self.db, opener=serve(bad))
        self.assertIsNotNone(cve.lookup(self.db, "CVE-2026-0100"))

    def test_failed_load_rolls_back(self):
        dup = feed(100)
        dup["vulnerabilities"].append(dict(dup["vulnerabilities"][0]))
        with self.assertRaises(Exception):
            refresh.once(self.db, opener=serve(dup))
        self.assertIsNotNone(cve.lookup(self.db, "CVE-2026-0100"))

    def test_readers_never_see_a_missing_table_during_refresh(self):
        seen, stop = [], threading.Event()
        def reader():
            while not stop.is_set():
                seen.append(cve.lookup(self.db, "CVE-2026-0001"))
        t = threading.Thread(target=reader)
        t.start()
        for _ in range(30):
            cve.load(self.db, feed(100))
        stop.set()
        t.join()
        self.assertTrue(seen)
        self.assertNotIn("not_loaded", seen)
