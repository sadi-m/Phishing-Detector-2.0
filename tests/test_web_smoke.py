import re
import secrets
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch


class WebSmokeTest(unittest.TestCase):
    def test_account_pages_and_scan(self):
        with TemporaryDirectory() as directory:
            with patch.dict("os.environ", {
                "DATABASE_PATH": str(Path(directory) / "smoke.db"),
                "FLASK_SECRET_KEY": secrets.token_hex(32),
                "FLASK_ENV": "development",
                "BOOTSTRAP_ADMIN_USERNAME": "",
                "BOOTSTRAP_ADMIN_PASSWORD": "",
            }):
                from app import app
                from database import get_scans

                with app.test_client() as client:
                    self.assertEqual(client.get("/").status_code, 302)
                    credentials = {
                        "username": "smoke-user",
                        "password": secrets.token_urlsafe(24),
                    }
                    for path in ("/register", "/login"):
                        form = client.get(path)
                        self.assertEqual(form.status_code, 200)
                        response = client.post(path, data={
                            **credentials,
                            "csrf_token": self.csrf_token(form),
                        })
                        self.assertEqual(response.status_code, 302)

                    dashboard = client.get("/")
                    self.assertEqual(dashboard.status_code, 200)
                    with (
                        patch("analyzer.is_public_host", return_value=True),
                        patch("analyzer.check_domain_age", return_value=(0, [], None)),
                        patch("ai_assistant.ollama.chat", side_effect=ConnectionError),
                    ):
                        result = client.post("/", data={
                            "url": "https://example.com",
                            "csrf_token": self.csrf_token(dashboard),
                        })
                    self.assertEqual(result.status_code, 200)
                    self.assertIn(b"example.com", result.data)
                    profile = client.get("/profile")
                    self.assertEqual(profile.status_code, 200)
                    self.assertIn(b'class="stat">1</b>', profile.data)
                    self.assertEqual(get_scans()[0]["url"], "https://example.com")
                    self.assertEqual(client.get("/admin").status_code, 403)

    def csrf_token(self, response):
        match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
        self.assertIsNotNone(match)
        return match.group(1).decode("ascii")
