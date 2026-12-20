import os, re, tempfile, unittest
from unittest.mock import patch
from fastapi import FastAPI
from fastapi.testclient import TestClient
from intel import accounts as acc, accounts_api, api, cve
from intel.ingest import build
from tests.test_env_new import DATA, KEV

class Outbox:
    def __init__(self):
        self.sent = []
    def send(self, to, subject, body, headers=None):
        self.sent.append((to, subject, body, headers or {}))

class AccountTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.users = os.path.join(self.dir.name, "u.db")
        self.kev = os.path.join(self.dir.name, "k.db")
        build(DATA, self.kev)
        cve.load(self.kev, KEV)
        self.patches = [patch.dict(os.environ, {"SECRET_KEY": "k" * 40, "BASE_URL": "https://app.example.com", "INTEL_USERS_DB": self.users}),
                        patch.object(accounts_api, "mailer", lambda: self.box)]
        self.box = Outbox()
        [p.start() for p in self.patches]
        app = FastAPI()
        app.middleware("http")(api.guard)
        app.include_router(accounts_api.router)
        api.hits.clear()
        self.c = TestClient(app, base_url="https://app.example.com")
        self.db = acc.connect(self.users)

    def tearDown(self):
        self.db.close()
        [p.stop() for p in self.patches]
        self.dir.cleanup()

    def login(self, email="a@example.com"):
        self.c.post("/api/auth/request", json={"email": email})
        token = re.search(r"token=([\w-]+)", self.box.sent[-1][2]).group(1)
        return token, self.c.post(f"/auth/verify?token={token}", follow_redirects=False)

    def user(self, email="a@example.com"):
        return self.db.execute("SELECT * FROM user WHERE email=?", (email,)).fetchone()

    def test_sign_in_is_single_use_and_cookie_is_locked_down(self):
        self.c.post("/api/auth/request", json={"email": "A@Example.com"})
        token = re.search(r"token=([\w-]+)", self.box.sent[0][2]).group(1)
        self.assertIn("Sign in", self.c.get(f"/auth/verify?token={token}").text)
        self.assertEqual(self.c.get("/api/me").status_code, 401)  # opening the link alone logs nobody in
        r = self.c.post(f"/auth/verify?token={token}", follow_redirects=False)
        cookie = r.headers["set-cookie"].lower()
        self.assertEqual(r.status_code, 303)
        self.assertTrue("httponly" in cookie and "samesite=lax" in cookie and "secure" in cookie)
        me = self.c.get("/api/me").json()
        self.assertEqual((me["email"], me["plan"], me["limit"]), ("a@example.com", "free", 3))
        self.assertEqual(self.c.post(f"/auth/verify?token={token}").status_code, 400)

    def test_expired_link_is_refused(self):
        self.c.post("/api/auth/request", json={"email": "a@example.com"})
        token = re.search(r"token=([\w-]+)", self.box.sent[0][2]).group(1)
        self.db.execute("UPDATE link SET expires='2000-01-01T00:00:00+00:00'"); self.db.commit()
        self.assertEqual(self.c.post(f"/auth/verify?token={token}").status_code, 400)

    def test_answers_do_not_reveal_which_addresses_exist_and_requests_are_limited(self):
        good = self.c.post("/api/auth/request", json={"email": "a@example.com"}).json()
        bad = self.c.post("/api/auth/request", json={"email": "not an email"}).json()
        self.assertEqual(good, bad)
        for _ in range(5):
            self.c.post("/api/auth/request", json={"email": "a@example.com"})
        self.assertEqual(len(self.box.sent), 3)

    def test_plan_limits_and_expiry(self):
        self.login()
        put = lambda n: self.c.put("/api/me/watch", json={"terms": [f"product {i}" for i in range(n)]})
        self.assertEqual(put(3).status_code, 200)
        self.assertEqual(put(4).status_code, 422)
        acc.grant(self.db, "a@example.com", "pro", 30)
        self.assertEqual(put(50).status_code, 200)
        acc.grant(self.db, "a@example.com", "pro", -1)  # lapsed
        self.assertEqual(put(4).status_code, 422)
        self.assertEqual(self.c.put("/api/me/watch", json={"terms": ["<script>", "ok term"]}).json()["terms"], ["ok term"])

    def test_cross_site_requests_are_blocked(self):
        self.login()
        evil = {"origin": "https://evil.example"}
        self.assertEqual(self.c.put("/api/me/watch", json={"terms": ["microsoft"]}, headers=evil).status_code, 403)
        self.assertEqual(self.c.post("/api/auth/request", json={"email": "a@example.com"}, headers=evil).status_code, 403)
        self.assertEqual(self.c.delete("/api/me", headers=evil).status_code, 403)
        self.assertEqual(self.c.put("/api/me/watch", json={"terms": ["microsoft"]}, headers={"origin": "https://app.example.com"}).status_code, 200)

    def test_logout_and_delete_remove_access_and_data(self):
        self.login()
        self.c.put("/api/me/watch", json={"terms": ["microsoft"]})
        self.assertEqual(self.c.post("/api/auth/logout").status_code, 200)
        self.assertEqual(self.c.get("/api/me").status_code, 401)
        self.login()
        self.assertEqual(self.c.delete("/api/me").status_code, 200)
        self.assertIsNone(self.user())
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM watch").fetchone()[0], 0)

    def brief_user(self, email, plan="free"):
        acc.grant(self.db, email, plan)
        u = self.user(email)
        acc.set_terms(self.db, u, ["microsoft"])
        self.db.execute("UPDATE user SET created='2000-01-01T00:00:00+00:00' WHERE email=?", (email,)); self.db.commit()
        return u

    def test_brief_sends_new_items_once_with_unsubscribe(self):
        self.brief_user("a@example.com")
        self.assertEqual(acc.send_briefs(self.db, self.kev, self.box, "https://app.example.com", "s" * 40), 1)
        to, subject, body, headers = self.box.sent[0]
        self.assertIn("CVE-2026-0001", body)
        self.assertNotIn("CVE-2025-0003", body)  # listed 100 days ago, outside the 30 day window
        self.assertIn("/auth/unsubscribe?u=", headers["List-Unsubscribe"])
        self.assertEqual(headers["List-Unsubscribe-Post"], "List-Unsubscribe=One-Click")
        self.assertEqual(acc.send_briefs(self.db, self.kev, self.box, "https://app.example.com", "s" * 40), 0)

    def test_unsubscribe_link_works_and_forgeries_do_not(self):
        self.brief_user("a@example.com")
        acc.send_briefs(self.db, self.kev, self.box, "https://app.example.com", "k" * 40)
        u, t = re.search(r"u=(\d+)&t=(\w+)", self.box.sent[0][2]).groups()
        self.assertEqual(self.c.post(f"/auth/unsubscribe?u={u}&t={'0' * 32}").status_code, 400)
        self.assertEqual(self.c.post(f"/auth/unsubscribe?u={u}&t={t}").status_code, 200)
        self.db.execute("DELETE FROM sent"); self.db.execute("UPDATE user SET last_sent='2000-01-01T00:00:00+00:00'"); self.db.commit()
        self.assertEqual(acc.send_briefs(self.db, self.kev, self.box, "https://app.example.com", "k" * 40), 0)

    def test_daily_email_cap(self):
        for e in ("a@example.com", "b@example.com"):
            self.brief_user(e)
        with patch.dict(os.environ, {"MAX_EMAILS_PER_DAY": "1"}):
            self.assertEqual(acc.send_briefs(self.db, self.kev, self.box, "https://app.example.com", "s" * 40), 1)
            self.assertEqual(acc.send_briefs(self.db, self.kev, self.box, "https://app.example.com", "s" * 40), 0)  # the cap covers 24 hours, not each run

class OffByDefaultTests(unittest.TestCase):
    def test_public_app_has_no_account_routes(self):
        c = TestClient(api.app)
        self.assertEqual(c.get("/api/config").json(), {"accounts": False, "privacy": None, "terms": None})
        for method, path in (("get", "/api/me"), ("post", "/api/auth/request"), ("post", "/auth/verify"), ("delete", "/api/me")):
            self.assertEqual(getattr(c, method)(path).status_code, 404, path)

    def test_refuses_to_start_without_real_secrets(self):
        with patch.dict(os.environ, {"SECRET_KEY": "short", "BASE_URL": "https://x.example"}):
            with self.assertRaises(RuntimeError):
                accounts_api.check_config()
        with patch.dict(os.environ, {"SECRET_KEY": "k" * 40, "BASE_URL": "https://x.example"}, clear=False):
            os.environ.pop("SMTP_HOST", None)
            with self.assertRaises(RuntimeError):
                accounts_api.check_config()
