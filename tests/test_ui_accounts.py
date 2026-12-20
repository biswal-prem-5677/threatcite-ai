import http.client, json, os, re, shutil, socket, subprocess, sys, tempfile, time, unittest
from intel.ingest import build
from tests.test_env_new import DATA

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UI = os.path.join(ROOT, "tests", "ui")
READY = bool(shutil.which("node")) and os.path.isdir(os.path.join(UI, "node_modules", "jsdom"))

def call(port, method, path, body=None):
    c = http.client.HTTPConnection("localhost", port, timeout=10)
    c.request(method, path, json.dumps(body) if body is not None else None, {"Content-Type": "application/json"})
    r = c.getresponse()
    r.read()
    return r

@unittest.skipUnless(READY, "needs Node and `npm ci` in tests/ui")
class SignedInScreensTest(unittest.TestCase):
    def test_signed_in_screens_in_a_simulated_browser(self):
        with tempfile.TemporaryDirectory() as d, socket.socket() as s:
            s.bind(("localhost", 0))
            port = s.getsockname()[1]
            s.close()
            db = os.path.join(d, "t.db")
            build(DATA, db)
            env = {**os.environ, "INTEL_DB": db, "INTEL_USERS_DB": os.path.join(d, "u.db"), "USERS_ENABLED": "1", "SECRET_KEY": "k" * 40,
                   "BASE_URL": f"http://localhost:{port}", "RATE_LIMIT": "100000", "PYTHONPATH": ROOT,
                   "PRIVACY_URL": "https://example.com/privacy", "TERMS_URL": "https://example.com/terms"}
            logpath = os.path.join(d, "server.log")
            with open(logpath, "w") as log:
                server = subprocess.Popen([sys.executable, "-m", "uvicorn", "intel.api:app", "--port", str(port)], env=env, stdout=log, stderr=log, cwd=ROOT)
                try:
                    for _ in range(60):
                        try:
                            if call(port, "GET", "/health").status == 200:
                                break
                        except OSError:
                            time.sleep(0.25)
                    cookies = []
                    for email in ("a@example.com", "b@example.com"):
                        call(port, "POST", "/api/auth/request", {"email": email})
                        time.sleep(0.3)
                        token = re.findall(r"token=([\w-]+)", open(logpath).read())[-1]
                        cookies.append(call(port, "POST", f"/auth/verify?token={token}").getheader("Set-Cookie").split(";")[0])
                    run = subprocess.run(["node", "accounts.js", f"http://localhost:{port}", "|".join(cookies)], cwd=UI, capture_output=True, text=True, timeout=90)
                    self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                finally:
                    server.terminate()
                    server.wait(10)
