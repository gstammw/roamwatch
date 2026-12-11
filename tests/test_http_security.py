import base64
import hashlib
import http.client
import json
import ssl
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError, URLError

import monitor


class HttpSecurityTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(monitor, "DB", str(self.directory / "test.sqlite3")))
        monitor.initialize()
        self.server = self.enterContext(monitor.ThreadingHTTPServer(("127.0.0.1", 0), monitor.WebHandler))
        self.server.credentials = b"audit:synthetic-web-password"
        self.server.observer_auth = b"Bearer synthetic-observer-token-for-testing"
        self.server.aliases = {}
        self.server.deployments = monitor.Deployments(True, 15, self.directory / "targets.json")
        self.server.fritz = monitor.FritzInventory(self.directory / "fritzboxes.json", 90)
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(self.server.shutdown)
        credentials = base64.b64encode(self.server.credentials).decode()
        self.auth = {"Authorization": f"Basic {credentials}"}

    def request(self, method, path, headers=None, data=None):
        return self.response(method, path, headers, data)[0]

    def response(self, method, path, headers=None, data=None):
        with closing(http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=4)) as connection:
            connection.request(method, path, data, headers or {})
            response = connection.getresponse()
            return response.status, response.headers, response.read()

    def test_dashboard_and_data_require_web_auth(self):
        for path in ("/", "/api/status", "/api/logs", "/api/events", "/api/deployments",
                     "/api/station-details", "/api/statistics"):
            with self.subTest(path=path):
                self.assertEqual(self.request("GET", path), 401)
        self.assertEqual(self.request("GET", "/", self.auth), 200)

    def test_dashboard_only_allows_its_own_scripts_styles_and_api(self):
        status, headers, document = self.response("GET", "/", self.auth)
        self.assertEqual(status, 200)
        policy = headers["Content-Security-Policy"]
        self.assertIn("default-src 'none'", policy)
        self.assertIn("connect-src 'self'", policy)
        self.assertIn("frame-ancestors 'none'", policy)
        self.assertNotIn("unsafe-inline", policy)
        for tag in (b"script", b"style"):
            block = document.split(b"<" + tag + b">", 1)[1].split(b"</" + tag + b">", 1)[0]
            digest = base64.b64encode(hashlib.sha256(block).digest()).decode()
            self.assertIn(f"{tag.decode()}-src 'sha256-{digest}'", policy)
        self.assertEqual(headers["Referrer-Policy"], "no-referrer")
        self.assertEqual(headers["Cache-Control"], "no-store")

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

    def test_fritz_status_is_authenticated_and_preserves_last_success_on_error(self):
        def integration_status():
            status, _, data = self.response("GET", "/api/deployments", self.auth)
            self.assertEqual(status, 200)
            self.assertNotIn(b"fixture-user", data)
            self.assertNotIn(b"fixture-password-file", data)
            self.assertNotIn(b"diagnostic-only", data)
            return json.loads(data)["fritzbox"]

        self.assertEqual(integration_status(), {"configuration_error": False, "routers": []})
        path = self.directory / "fritzboxes.json"
        path.write_text(json.dumps([{"url": "https://fritz.example:49443", "username": "fixture-user",
                                     "password_file": "/config/fixture-password-file"}, {}]))
        self.server.fritz = monitor.FritzInventory(path, 90)
        router = self.server.fritz.routers[0]
        before = integration_status()
        self.assertTrue(before["configuration_error"])
        self.assertEqual(before["routers"], [{"router": "fritz.example:49443", "state": "pending"}])
        with patch.object(router, "read_hosts", return_value={}):
            self.server.fritz.refresh_router(router)
        healthy = integration_status()["routers"][0]
        self.assertEqual(healthy["state"], "ok")
        self.assertEqual(healthy["checked_at"], healthy["last_success"])
        for error, state, code in (
            (HTTPError(router.url, 401, "diagnostic-only", None, None), "access_denied", 401),
            (HTTPError(router.url, 403, "diagnostic-only", None, None), "access_denied", 403),
            (URLError(TimeoutError("diagnostic-only")), "timeout", None),
            (URLError(ConnectionRefusedError("diagnostic-only")), "unreachable", None),
            (URLError(ssl.SSLError("diagnostic-only")), "tls_error", None),
        ):
            with self.subTest(state=state, code=code), patch.object(router, "read_hosts", side_effect=error):
                self.server.fritz.refresh_router(router)
                result = integration_status()["routers"][0]
                self.assertEqual(result["state"], state)
                self.assertEqual(result["http_status"], code)
                self.assertEqual(result["last_success"], healthy["last_success"])
        self.server.fritz.refresh_router(router)
        self.assertEqual(integration_status()["routers"][0]["state"], "configuration_error")
