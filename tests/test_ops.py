import os, smtplib, tempfile, unittest
from unittest.mock import patch
from fastapi.testclient import TestClient
from intel import accounts as acc, accounts_api, api, refresh

class FakeSMTP:
    made = []
    def __init__(self, host, port, timeout=None):
        self.host, self.port, self.calls, self.msg = host, port, [], None
        FakeSMTP.made.append(self)
    def __enter__(self):
        return self
    def __exit__(self, *args):
        return False
    def starttls(self):
        self.calls.append("starttls")
    def login(self, user, password):
        self.calls.append(f"login:{user}")
    def send_message(self, msg):
        self.msg = msg

class MailerTests(unittest.TestCase):
    ENV = {"SMTP_HOST": "mail.example.com", "MAIL_FROM": "alerts@example.com", "SMTP_USER": "u", "SMTP_PASSWORD": "p"}

    def send(self, port, to="a@example.com"):
        FakeSMTP.made.clear()
        with patch.dict(os.environ, {**self.ENV, "SMTP_PORT": str(port)}), patch.object(smtplib, "SMTP", FakeSMTP), patch.object(smtplib, "SMTP_SSL", FakeSMTP):
            acc.Mailer().send(to, "Hello", "Body text", {"List-Unsubscribe": "<https://x.example>"})
        return FakeSMTP.made[0]

    def test_port_587_uses_starttls_then_login(self):
        s = self.send(587)
        self.assertEqual((s.calls, s.host, s.port), (["starttls", "login:u"], "mail.example.com", 587))
        m = s.msg
        self.assertEqual((m["To"], m["From"], m["Subject"], m["List-Unsubscribe"]), ("a@example.com", "alerts@example.com", "Hello", "<https://x.example>"))
        self.assertEqual(m.get_content().strip(), "Body text")

    def test_port_465_is_encrypted_from_the_start(self):
        self.assertEqual(self.send(465).calls, ["login:u"])

    def test_a_header_injection_attempt_is_refused(self):
        with self.assertRaises(ValueError):
            self.send(587, to="a@example.com\\nBcc: evil@example.com".replace("\\n", "\n"))

    def test_log_mailer_prints_instead_of_sending(self):
        with self.assertLogs("intel", "INFO") as cm:
            acc.LogMailer().send("a@example.com", "Subject", "body")
        self.assertIn("a@example.com", cm.output[0])

class Inline:
    """Stands in for a thread: runs the loop here and stops it at the first sleep."""
    def __init__(self, target, daemon=None, name=None):
        self.target = target
    def start(self):
        try:
            self.target()
        except StopIteration:
            pass

def stop(_seconds):
    raise StopIteration

class BackgroundJobTests(unittest.TestCase):
    def test_cisa_refresh_loop_logs_success(self):
        with patch.object(refresh.threading, "Thread", Inline), patch.object(refresh.time, "sleep", stop), patch.object(refresh, "once", lambda db: 7):
            with self.assertLogs("intel", "INFO") as cm:
                refresh.start("db", 1)
        self.assertIn('"count": 7', cm.output[0])

    def test_cisa_refresh_loop_survives_a_failure(self):
        def boom(db):
            raise OSError("offline")
        with patch.object(refresh.threading, "Thread", Inline), patch.object(refresh.time, "sleep", stop), patch.object(refresh, "once", boom):
            with self.assertLogs("intel", "ERROR") as cm:
                refresh.start("db", 1)
        self.assertIn("refresh failed", cm.output[0])

    def test_brief_loop_logs_success_and_failure(self):
        with tempfile.TemporaryDirectory() as d, patch.dict(os.environ, {"INTEL_USERS_DB": os.path.join(d, "u.db"), "BASE_URL": "http://localhost:1", "SECRET_KEY": "k" * 40}):
            with patch.object(accounts_api.threading, "Thread", Inline), patch.object(accounts_api.time, "sleep", stop):
                with patch.object(acc, "send_briefs", lambda *a, **k: 2), self.assertLogs("intel", "INFO") as cm:
                    accounts_api.start_briefs("kev.db")
                self.assertIn('"sent": 2', cm.output[0])
                def boom(*a, **k):
                    raise RuntimeError("down")
                with patch.object(acc, "send_briefs", boom), self.assertLogs("intel", "ERROR") as cm:
                    accounts_api.start_briefs("kev.db")
                self.assertIn("brief run failed", cm.output[0])

    def test_startup_begins_the_refresh_only_when_asked(self):
        with patch.object(api.refresh, "start") as start:
            with patch.dict(os.environ, {"KEV_REFRESH_HOURS": "0"}), TestClient(api.app):
                pass
            start.assert_not_called()
            with patch.dict(os.environ, {"KEV_REFRESH_HOURS": "6"}), TestClient(api.app):
                pass
            start.assert_called_once()

    def test_account_settings_check(self):
        good = {"SECRET_KEY": "k" * 40, "BASE_URL": "http://localhost:8000"}
        with patch.dict(os.environ, good):
            os.environ.pop("SMTP_HOST", None)
            accounts_api.check_config()  # a localhost development setup needs no mail server
        with patch.dict(os.environ, {"SECRET_KEY": "k" * 40, "BASE_URL": "ftp://nope"}):
            with self.assertRaises(RuntimeError):
                accounts_api.check_config()
        public = {**good, "BASE_URL": "https://app.example.com", "SMTP_HOST": "mail.example.com", "MAIL_FROM": "a@example.com"}
        with patch.dict(os.environ, public):
            os.environ.pop("PRIVACY_URL", None)
            with self.assertRaises(RuntimeError):  # a public site collecting emails must link a privacy policy
                accounts_api.check_config()
        with patch.dict(os.environ, {**public, "PRIVACY_URL": "https://example.com/privacy"}):
            accounts_api.check_config()
