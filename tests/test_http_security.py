import base64
import http.client
import json
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import monitor


class HttpSecurityTests(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(monitor, "DB", str(directory / "test.sqlite3")))
        monitor.initialize()
        self.server = self.enterContext(monitor.ThreadingHTTPServer(("127.0.0.1", 0), monitor.WebHandler))
        self.server.credentials = b"audit:synthetic-web-password"
        self.server.observer_auth = b"Bearer synthetic-observer-token-for-testing"
        self.server.deployments = monitor.Deployments(True, 15, directory / "targets.json")
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(self.server.shutdown)
        credentials = base64.b64encode(self.server.credentials).decode()
        self.auth = {"Authorization": f"Basic {credentials}"}

    def request(self, method, path, headers=None, data=None):
        with closing(http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=4)) as connection:
            connection.request(method, path, data, headers or {})
            response = connection.getresponse()
            response.read()
            return response.status

    def test_dashboard_and_data_require_web_auth(self):
        for path in ("/", "/api/status", "/api/logs", "/api/events", "/api/deployments",
                     "/api/station-details", "/api/statistics"):
            with self.subTest(path=path):
                self.assertEqual(self.request("GET", path), 401)
        self.assertEqual(self.request("GET", "/", self.auth), 200)

    def test_actions_require_web_auth_and_csrf(self):
        headers = self.auth | {"Content-Type": "application/json"}
        valid = headers | {"X-CSRF-Token": self.server.deployments.csrf}
        for path in ("/api/deployments", "/api/station-details"):
            with self.subTest(path=path):
                self.assertEqual(self.request("POST", path, data="{}"), 401)
                self.assertEqual(self.request("POST", path, headers, "{}"), 403)
                self.assertEqual(self.request("POST", path, valid, "{}"), 400)

    def test_observer_uses_a_separate_token(self):
        data = json.dumps({"remote_info": {}, "get_clients": {}})
        self.assertEqual(self.request("POST", "/api/observer", self.auth, data), 401)
        headers = {"Authorization": self.server.observer_auth.decode()}
        self.assertEqual(self.request("POST", "/api/observer", headers, "{}"), 400)
        self.assertEqual(self.request("POST", "/api/observer", headers, data), 200)
