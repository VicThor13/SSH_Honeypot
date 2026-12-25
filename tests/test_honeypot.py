"""End-to-end test: real SSH clients against the honeypot, fake Discord on localhost.

Usage: python -m unittest discover tests
"""
import http.server
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest

import paramiko

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import honeypot

alerts = []


class FakeDiscord(http.server.BaseHTTPRequestHandler):
    """Refuses messages over 2000 characters, like Discord does."""

    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        accepted = len(data["content"]) <= 2000
        if accepted:
            alerts.append(data)
        self.send_response(204 if accepted else 400)
        self.end_headers()

    def log_message(self, *args):
        pass


class HoneypotTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        discord = http.server.HTTPServer(("127.0.0.1", 0), FakeDiscord)
        threading.Thread(target=discord.serve_forever, daemon=True).start()
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            honeypot.PORT = s.getsockname()[1]
        honeypot.HOST = "127.0.0.1"
        honeypot.HOST_KEY_PATH = os.path.join(tempfile.mkdtemp(), "server.key")
        honeypot.DISCORD_WEBHOOK_URL = f"http://127.0.0.1:{discord.server_port}/"
        threading.Thread(target=honeypot.main, daemon=True).start()
        for _ in range(100):
            try:
                socket.create_connection((honeypot.HOST, honeypot.PORT), timeout=1).close()
                return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("honeypot did not start")

    def attempt(self, username, password):
        alerts.clear()
        transport = paramiko.Transport((honeypot.HOST, honeypot.PORT))
        try:
            with self.assertRaises(paramiko.AuthenticationException):
                transport.connect(username=username, password=password)
        finally:
            transport.close()
        for _ in range(50):
            if alerts:
                return alerts[0]
            time.sleep(0.1)
        self.fail("no alert received")

    def test_login_is_refused_and_reported(self):
        content = self.attempt("root", "hunter2")["content"]
        self.assertIn("`root`", content)
        self.assertIn("`hunter2`", content)

    def test_long_password_still_raises_an_alert(self):
        self.assertIn("2100", self.attempt("root", "A" * 2100)["content"])

    def test_attacker_cannot_ping_or_forge_the_alert(self):
        alert = self.attempt("x` @everyone\n**fake**", "y")
        self.assertEqual(alert["allowed_mentions"], {"parse": []})
        self.assertIn("`x' @everyone?**fake**`", alert["content"])


if __name__ == "__main__":
    unittest.main()
