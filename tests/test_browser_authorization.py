import base64
import hashlib
import http.client
import io
import json
import os
import secrets
import sqlite3
import tempfile
import threading
import time
from contextlib import closing, redirect_stderr, redirect_stdout
from email.message import Message
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch
from urllib.parse import urlencode

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import monitor
from browser_security import ACTIONS, ASSERTION, SIGNING_CONTEXT, BrowserPolicy, Principal
from clients import FritzBox
from command_audit import APActionBusy, AuditUnavailable, CommandAudit, record_disconnect_test


def b64(value):
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


class BrowserAuthorizationTests(TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.node = "192.0.2.10#hostapd.wlan0"
        self.foreign_node = "192.0.2.11#hostapd.wlan0"
        self.snapshot = {"remote_info": {self.node: {"ssid": "Wi-Fi", "bssid": "02:00:00:00:00:10"},
                                         self.foreign_node: {"ssid": "Wi-Fi", "bssid": "02:00:00:00:00:11"}}}
        self.config = {
            "mode": "proxy", "origin": "https://monitor.example", "issuer": "fixture",
            "audience": "monitor", "proxy_peers": ["192.0.2.1"],
            "keys": {"fixture": b64(self.key.public_key().public_bytes_raw())},
            "aps": {"192.0.2.10": "one", "192.0.2.11": "two"},
            "radios": {self.node: {"ssid": "Wi-Fi", "bssid": "02:00:00:00:00:10", "ess": "one-private"},
                       self.foreign_node: {"ssid": "Wi-Fi", "bssid": "02:00:00:00:00:11", "ess": "two-private"}},
            "grants": {"alice": [{"action": "station.read", "site": "one", "ess": "one-private"},
                                 {"action": "disconnect", "site": "one", "ess": "one-private"}]},
        }
        self.policy = BrowserPolicy(self.config)
        self.alice = Principal("alice", "fixture-session", "proxy")
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.audit = CommandAudit(self.directory / "audit.db", 1)
        self.audit.initialize()

    def assertion(self, **overrides):
        now = int(time.time())
        claims = {"iss": "fixture", "aud": "monitor", "sub": "alice", "sid": secrets.token_urlsafe(24),
                  "jti": secrets.token_urlsafe(24), "iat": now, "exp": now + 20, "session_exp": now + 40,
                  "mfa": True, "method": "GET", "target": "/api/session", "origin": "https://monitor.example",
                  "sha256": hashlib.sha256(b"").hexdigest()} | overrides
        payload = b64(json.dumps(claims).encode())
        signature = self.key.sign(SIGNING_CONTEXT + f"fixture.{payload}".encode())
        return f"fixture.{payload}.{b64(signature)}"

    def verify(self, assertion, peer="192.0.2.1", extra=None, target="/api/session"):
        headers = Message()
        if assertion:
            headers[ASSERTION] = assertion
        for key, value in (extra or {}).items():
            headers[key] = value
        return self.policy.verify(headers, peer, "GET", target, b"admin:unused")[0]

    def start_http(self):
        self.config["proxy_peers"] = ["127.0.0.1"]
        self.config["grants"]["bob"] = self.config["grants"]["alice"]
        self.config["grants"]["viewer"] = [{"action": "view", "site": "*", "ess": "*"}]
        self.enterContext(patch.object(monitor, "DB", str(self.directory / "monitor.db")))
        monitor.initialize()
        self.server = self.enterContext(monitor.ThreadingHTTPServer(("127.0.0.1", 0), monitor.WebHandler))
        self.server.browser_policy = BrowserPolicy(self.config)
        self.server.command_audit = self.audit
        self.server.credentials = b"fixture:unused"
        self.server.observer_enabled = True
        self.server.aliases = {}
        self.server.deployments = monitor.Deployments(True, 15, self.directory / "targets.json")
        self.server.vendors = monitor.VendorLookup()
        self.server.fritz = monitor.FritzInventory(self.directory / "fritz.json", 90)
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(self.server.shutdown)

    def http(self, method, target, *, body=None, signed_body=None, subject="alice", session="fixture-session-signed-ok",
             headers=None):
        digest = hashlib.sha256((signed_body if signed_body is not None else body or "").encode()).hexdigest()
        token = self.assertion(sub=subject, sid=session, method=method, target=target, sha256=digest)
        with closing(http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=4)) as conn:
            conn.request(method, target, body, {ASSERTION: token} | (headers or {}))
            response = conn.getresponse()
            raw = response.read()
            return response.status, json.loads(raw) if raw else None

    def test_explicit_reboot_preview_dispatch_and_authenticated_effect(self):
        ap, foreign = "192.0.2.10", "192.0.2.11"
        host = {"generation": "fixture-generation", "pin": "SHA256:" + "A" * 43}
        enrollment = self.directory / "reboot.json"
        enrollment.write_text(json.dumps({ap: host}), encoding="utf-8")
        self.enterContext(patch.dict(os.environ, {"AP_REBOOT": "1", "AP_REBOOT_TARGETS": str(enrollment)}))
        self.config["reboot_grants"] = {"alice": [{"ap": ap, "site": "one"}]}
        self.start_http()
        policy = self.server.browser_policy
        self.server.maintenance = monitor.RebootRequests(True, "fixture-observer", self.audit, policy)
        principal = Principal("alice", "fixture-session-signed-ok", "proxy")
        deploy = self.server.deployments
        first_boot = "4ea1fe43-cc2c-4cce-b9f0-d01382c9a860"
        next_boot = "28324a83-7f6a-4a14-9df5-cbb10d85540c"
        legacy = {**self.snapshot, "get_clients": {"02:11:22:33:44:55": {self.node: {"connected": 1}}},
                  "action_capabilities": []}
        snapshot = {**legacy, "maintenance_v1": True, "maintenance_targets": {ap: host}, "maintenance_idle": True}
        endpoint = "/api/ap-reboots"

        def exchange(sample, **kwargs):
            return monitor.observer_exchange(deploy, sample, time.monotonic_ns(), audit=self.audit, policy=policy,
                                             maintenance=kwargs.get("maintenance", self.server.maintenance))

        def submit(payload, actor=principal, signed_body=None):
            return self.http("POST", endpoint, body=json.dumps(payload), signed_body=signed_body,
                             subject=actor.actor, session=actor.session,
                             headers={"Origin": policy.origin, "Content-Type": "application/json",
                                      "X-CSRF-Token": policy.csrf(actor)})

        def result(job, outcome, dispatched, boot):
            return {**snapshot, "maintenance_result": {"job": job, "outcome": outcome, "dispatch": dispatched,
                                                      "boot_id": boot, "sampled_ns": time.monotonic_ns()}}

        self.assertNotIn("maintenance", exchange(legacy))
        self.assertEqual(submit({"ap": ap})[0], 409)
        self.assertIsNone(exchange(snapshot)["maintenance"])
        self.assertEqual(self.http("GET", endpoint), (200, {"targets": [ap]}))
        self.assertEqual(submit({"ap": foreign})[0], 403)
        self.assertEqual(submit({"ap": ap}, Principal("bob", principal.session, "proxy"))[0], 403)
        self.assertEqual(submit({"ap": ap}, signed_body="{}")[0], 403)
        status, preview = submit({"ap": ap})
        self.assertEqual(status, 202)
        request_id = preview["id"]
        details = f"{endpoint}?ap={ap}&id={request_id}"
        confirmation = {"ap": ap, "confirm": request_id}
        self.assertEqual(submit(confirmation)[0], 409)
        self.assertIsNone(self.audit.get(request_id))
        probe = exchange(snapshot)["maintenance"]
        self.assertEqual((probe["op"], probe["id"]), ("probe", request_id))
        self.assertIsNone(exchange(result(probe, "probe", "none", first_boot))["maintenance"])
        status, prepared = self.http("GET", details)
        self.assertEqual((status, prepared["state"], prepared["active_clients"]), (200, "ready", 1))
        self.assertEqual(self.http("GET", details, session="other-fixture-session-signed")[0], 404)
        self.assertEqual(submit(confirmation, Principal("alice", "other-fixture-session-signed", "proxy"))[0], 409)

        deploy_scope = policy.deploy_scope(ap)
        self.audit.approve(principal, "deploy", [("deploy-one", deploy_scope, "fixture")], None)
        self.assertEqual(submit(confirmation)[0], 409)
        self.audit.transition("deploy-one", "approved", "blocked", "fixture")
        self.assertEqual(submit(confirmation)[0], 202)
        self.assertEqual(submit(confirmation)[0], 409)
        with self.assertRaises(APActionBusy):
            self.audit.approve(principal, "deploy", [("deploy-two", deploy_scope, "fixture")], None)
        job = exchange(snapshot)["maintenance"]
        self.assertEqual((job["op"], job["boot_id"], job["generation"]), ("reboot", first_boot, host["generation"]))
        self.assertEqual(self.audit.get(request_id)["state"], "handed_off")
        self.server.maintenance = monitor.RebootRequests(True, "fixture-observer", self.audit, policy)
        self.assertIsNone(exchange(snapshot)["maintenance"])

        wrong = {**job, "generation": "another-generation"}
        self.assertIsNone(exchange(result(wrong, "observed", "accepted", next_boot))["maintenance"])
        self.assertIsNone(exchange(result(job, "observed", "accepted", first_boot))["maintenance"])
        self.assertEqual(self.audit.get(request_id)["state"], "handed_off")
        self.assertIsNone(exchange(result(job, "unknown", "uncertain", None))["maintenance"])
        self.assertEqual(self.http("GET", details)[1]["state"], "unknown")
        with self.assertRaises(APActionBusy):
            self.audit.approve(principal, "deploy", [("deploy-three", deploy_scope, "fixture")], None)
        final = result(job, "observed", "uncertain", next_boot)
        with patch.object(self.audit, "transition", side_effect=AuditUnavailable):
            with self.assertRaises(OSError):
                exchange(final)
        self.assertIsNone(exchange(final)["maintenance"])
        self.assertIsNone(exchange(final)["maintenance"])
        self.assertEqual(self.http("GET", details)[1]["effect"], "boot_changed")
        with monitor.database() as conn:
            retained = json.loads(conn.execute("SELECT snapshot FROM observer").fetchone()["snapshot"])
        self.assertNotIn("maintenance_result", retained)
        self.audit.approve(principal, "deploy", [("deploy-four", deploy_scope, "fixture")], None)
        events = [json.loads(row) for row in self.audit.export()]
        self.assertEqual(sum(event["reason"] == "reboot_uncertain_boot_changed" for event in events), 1)

    def test_http_result_owner_and_view_data_boundary(self):
        self.start_http()
        scope = self.policy.station_scope(self.snapshot, self.node)
        binding = {"scopes": [scope], "station": "02:00:00:00:01:01"}
        self.audit.approve(self.alice, "station.read", [("fixture-id", binding, "browser_request")], "signed-id")
        with monitor.database() as conn:
            conn.execute("INSERT INTO station_queries (id, ap, iface, mac, created, result) VALUES (?, ?, ?, ?, ?, ?)",
                         ("fixture-id", "192.0.2.10", "wlan0", binding["station"], time.time(), '{"fixture":true}'))
        path = "/api/station-details?id=fixture-id"
        self.assertEqual(self.http("GET", path), (200, {"fixture": True}))
        self.assertEqual(self.http("GET", path, subject="bob")[0], 404)
        status, overview = self.http("GET", "/api/status?clients=1", subject="viewer")
        self.assertEqual(status, 200)
        self.assertIsNone(overview["live"])
        self.assertNotIn("client_macs", overview)
        self.assertEqual(self.http("GET", "/api/logs", subject="viewer")[0], 403)
        for path in ("/api/btm-dialogs", "/api/roam-diagnostics"):
            self.assertEqual(self.http("GET", path, subject="viewer")[0], 403)

    def test_available_targets_match_proxy_scope_and_action_rights(self):
        mac = "02:00:00:00:ab:21"
        seen = {self.node: {"connected": 1}}
        cases = [("one", "one-private"), ("one", "guest"), ("two", "one-private"), ("two", "guest")]
        nodes = []
        for i, (site, ess) in enumerate(cases, 20):
            ap, bssid = f"192.0.2.{i}", f"02:00:00:00:00:{i}"
            node = ap + "#hostapd.wlan0"
            nodes.append(node)
            self.config["aps"][ap] = site
            self.config["radios"][node] = dict(ssid="Wi-Fi", bssid=bssid, ess=ess)
            nr = [bssid, "Wi-Fi", bssid.replace(":", "") + "00000000510107"]
            self.snapshot["remote_info"][node] = dict(ssid="Wi-Fi", bssid=bssid, rrm_nr=nr)
            seen[node] = {"signal": -54, "seen_ms": 50, "connected": 0}
        self.snapshot.update(get_clients={mac: seen}, action_capabilities=["steer", "station.read"])
        for user, rights in (("operator", ("station.read", "steer", "view")), ("reader", ("station.read", "view"))):
            self.config["grants"][user] = [dict(action=a, site="*", ess="*") for a in rights]
        self.start_http()
        self.server.deployments.config.write_text(json.dumps({ip: "lab" for ip in self.config["aps"]}))
        detail = "/api/station-details?" + urlencode(dict(mac=mac, node=self.node))

        def check(subject, expected):
            code, data = self.http("GET", detail, subject=subject)
            self.assertEqual(code, 200)
            self.assertEqual({r["node"] for r in data["candidates"] if r["eligible"]}, expected)
            code, status = self.http("GET", "/api/status?clients=1", subject=subject)
            self.assertEqual(code, 200)
            self.assertEqual(status["live"]["clients"][0].get("roam_targets", 0), len(expected))
            return data

        monitor.observer_exchange(self.server.deployments, self.snapshot, time.monotonic_ns())
        data = check("operator", {nodes[0]})
        self.assertEqual(len(data["candidates"]), 4)
        check("reader", set())
        headers = {"Origin": self.config["origin"], "Content-Type": "application/json", "X-CSRF-Token": data["csrf"]}
        with patch.object(self.server.deployments, "enqueue_station_query", return_value=(202, {"id": "test"})) as q:
            for node in nodes[1:]:
                body = json.dumps(dict(mac=mac, node=self.node, target=node))
                self.assertEqual(self.http("POST", "/api/station-details", subject="operator",
                                           headers=headers, body=body)[0], 403)
            q.assert_not_called()
        self.snapshot["remote_info"][nodes[0]]["bssid"] = "02:00:00:00:00:ff"
        self.snapshot["remote_info"][nodes[0]]["rrm_nr"] = ["02:00:00:00:00:ff", "Wi-Fi", "0200000000ff00000000510107"]
        monitor.observer_exchange(self.server.deployments, self.snapshot, time.monotonic_ns())
        check("operator", set())

        # Basic profiles have no per-radio enrollment. Only the explicit legacy profile permits actions.
        headers = {"Authorization": "Basic " + base64.b64encode(self.server.credentials).decode()}
        for mode, expected in (("basic-read", 0), ("legacy-actions", 4)):
            self.server.browser_policy = BrowserPolicy({"mode": mode, "origin": self.config["origin"]})
            for path in (detail, "/api/status?clients=1"):
                with closing(http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=4)) as conn:
                    conn.request("GET", path, headers=headers)
                    response = conn.getresponse()
                    self.assertEqual(response.status, 200)
                    data = json.loads(response.read())
                    count = (sum(r["eligible"] for r in data["candidates"]) if path == detail
                             else data["live"]["clients"][0].get("roam_targets", 0))
                    self.assertEqual(count, expected)

    def test_scoped_station_freshness_uses_sample_age(self):
        self.start_http()
        mac = "02:00:00:00:01:01"
        self.snapshot.update(get_clients={mac: {self.node: {"connected": 1}}},
                             action_capabilities=["station.read"])
        path = "/api/station-details?" + urlencode({"mac": mac, "node": self.node})
        wall, sampled = int(time.time()), 100_000_000_000
        with patch.object(time, "time", return_value=wall), patch.object(time, "monotonic_ns", return_value=sampled):
            monitor.observer_exchange(self.server.deployments, self.snapshot, sampled)
        for seconds, elapsed_ns, expected in (
            (0, 0, 200), (15, 15_000_000_000, 200), (15, 15_000_000_001, 403),
            (-80, 1_000_000_000, 403), (14, 16_000_000_000, 403),
            (1, -1, 403), (80, 1_000_000_000, 403),
        ):
            with self.subTest(wall=seconds, monotonic_ns=elapsed_ns), \
                    patch.object(time, "time", return_value=wall + seconds), \
                    patch.object(time, "monotonic_ns", return_value=sampled + elapsed_ns):
                self.assertEqual(self.http("GET", path)[0], expected)

    def test_station_identity_requires_global_read(self):
        mac = "02:00:00:00:01:01"
        local = "192.0.2.10#hostapd.wlan1"
        self.snapshot["action_capabilities"] = []
        self.config["radios"][local] = dict(self.config["radios"][self.node], bssid="02:00:00:00:00:12")
        self.snapshot["remote_info"][local] = {"ssid": "Wi-Fi", "bssid": "02:00:00:00:00:12"}
        self.snapshot["get_clients"] = {mac: {
            self.node: {"connected": 1}, local: {"signal": -62, "seen_ms": 100},
            self.foreign_node: {"signal": -50, "seen_ms": 100}}}
        for actor, site, ess in (("site", "one", "*"), ("ess", "*", "one-private"), ("global", "*", "*")):
            self.config["grants"][actor] = [{"action": "station.read", "site": site, "ess": ess}]
        self.start_http()
        monitor.observer_exchange(self.server.deployments, self.snapshot, time.monotonic_ns())
        path = "/api/station-details?" + urlencode({"mac": mac, "node": self.node})
        foreign = "/api/station-details?" + urlencode({"mac": mac, "node": self.foreign_node})
        router = FritzBox({"url": "https://two.example", "username": "fixture",
                           "password_file": str(self.directory / "unused")})
        identity = {"hostname": "fixture-site-two", "addresses": ["192.0.2.222"]}
        for active in (True, False):
            for filtered in (True, False):
                router.allowed_ssids = {"Wi-Fi"} if filtered else set()
                self.server.fritz.snapshots = {router: (time.monotonic(), {mac: dict(identity, active=active)})}
                with self.subTest(active=active, filtered=filtered):
                    code, data = self.http("GET", path, subject="global")
                    self.assertEqual(code, 200)
                    self.assertEqual(data["identity"], dict(identity, last_known=not active))
                for actor in ("alice", "site", "ess"):
                    with self.subTest(active=active, filtered=filtered, actor=actor):
                        with patch.object(self.server.fritz, "lookup", wraps=self.server.fritz.lookup) as lookup:
                            code, data = self.http("GET", path, subject=actor)
                            self.assertEqual(code, 200)
                            self.assertEqual(data["identity"], {})
                            self.assertEqual([(r["node"], r["signal"]) for r in data["candidates"]], [(local, -62)])
                            self.assertEqual(self.http("GET", foreign, subject=actor)[0], 403)
                            lookup.assert_not_called()

    def test_http_body_csrf_and_audit_lock_before_queue_commit(self):
        self.start_http()
        mac = "02:00:00:00:01:01"
        self.snapshot["get_clients"] = {mac: {self.node: {"connected": 1}}}
        self.snapshot["action_capabilities"] = ["station.read"]
        self.server.deployments.config.write_text('{"192.0.2.10":"Fixture"}')
        monitor.observer_exchange(self.server.deployments, self.snapshot, time.monotonic_ns())
        _, session = self.http("GET", "/api/session")
        valid = {"Origin": "https://monitor.example", "X-CSRF-Token": session["csrf"], "Content-Type": "application/json"}
        path = "/api/station-details"
        body = json.dumps({"node": self.node, "mac": mac})
        self.assertEqual(self.http("POST", path, body=body, headers=valid | {"Origin": "https://foreign.example"})[0], 403)
        self.assertEqual(self.http("POST", path, body=body, headers=valid, session="different-fixture-session")[0], 403)
        self.assertEqual(self.http("POST", path, body=body, signed_body="{}", headers=valid)[0], 403)
        with closing(sqlite3.connect(self.audit.path)) as lock, lock:
            lock.execute("BEGIN EXCLUSIVE")
            self.assertEqual(self.http("POST", path, body=body, headers=valid)[0], 503)
        with monitor.database() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM station_queries").fetchone()[0], 0)
        code, result = self.http("POST", path, body=body, headers=valid)
        self.assertEqual(code, 202)
        self.assertEqual(self.audit.get(result["id"])["state"], "approved")

    def test_scoped_rights_independent_and_same_ssid_different_ess(self):
        scope = self.policy.station_scope(self.snapshot, self.node)
        foreign = self.policy.station_scope(self.snapshot, self.foreign_node)
        for action in ("view", "station.read", "steer", "deploy", "disconnect"):
            self.assertEqual(self.policy.allows_scope(self.alice, action, scope, write=True),
                             action in {"station.read", "disconnect"})
            self.assertFalse(self.policy.allows_scope(self.alice, action, foreign, write=True))
            self.assertFalse(self.policy.allowed(self.alice, action))
        self.snapshot["remote_info"][self.node]["bssid"] = "02:00:00:00:00:11"
        self.assertIsNone(self.policy.station_scope(self.snapshot, self.node))

    def test_proxy_checks_signature_origin_context_session_mfa_and_replay(self):
        token = self.assertion()
        self.assertEqual(self.verify(token).actor, "alice")
        self.assertIsNone(self.verify(token))
        now = int(time.time())
        cases = (self.assertion(mfa=False), self.assertion(sid=""), self.assertion(session_exp=now),
                 self.assertion(exp=now), self.assertion(aud="foreign"), self.assertion(iss="wrong"),
                 self.assertion(origin="https://other.example"), self.assertion(method="POST"),
                 self.assertion(sha256=hashlib.sha256(b"{}").hexdigest()),
                 self.assertion().rsplit(".", 1)[0] + "." + b64(b"0" * 64))
        for bad in cases:
            self.assertIsNone(self.verify(bad))
        self.assertIsNone(self.verify(self.assertion(), target="/api/session?different=1"))
        self.assertIsNone(self.verify(self.assertion(), peer="192.0.2.2"))
        self.assertIsNone(self.verify(self.assertion(), extra={"X-Forwarded-User": "admin"}))
        self.assertIsNone(self.verify(self.assertion(), extra={ASSERTION: self.assertion()}))
        self.assertIsNone(self.verify(None, extra={"Authorization": "Basic " + b64(b"admin:unused")}))

    def test_basic_migration_cannot_disconnect_or_claim_proxy_identity(self):
        for mode, write in (("basic-read", False), ("legacy-actions", True)):
            policy = BrowserPolicy({"mode": mode, "origin": "https://monitor.example"})
            basic = Principal("shared-basic", "shared-basic", mode)
            self.assertTrue(policy.allowed(basic, "view"))
            for action in ("station.read", "steer", "deploy"):
                self.assertEqual(policy.allowed(basic, action, write=True), write)
            self.assertFalse(policy.allowed(basic, "disconnect", write=True))
            with patch("browser_security.ACTIONS", ACTIONS | {"ap.reboot"}):
                self.assertFalse(policy.allowed(basic, "ap.reboot", write=True))
            self.assertFalse(policy.allowed(self.alice, "station.read"))

    def test_durable_handoff_scoped_to_target_and_no_repeat_after_restart(self):
        scope = self.policy.station_scope(self.snapshot, self.node)
        mac = "02:00:00:00:01:01"
        self.snapshot["get_clients"] = {mac: {self.node: {"connected": 1}}}
        binding = {"scopes": [scope], "station": mac}
        self.audit.approve(self.alice, "station.read", [("allowed", binding, "browser_request")], "signed-request")
        self.assertEqual(self.audit.open_commands()[0]["state"], "approved")
        job = {"id": "allowed", "ap": "192.0.2.10", "iface": "wlan0", "mac": mac}
        with closing(sqlite3.connect(self.audit.path)) as lock, lock:
            lock.execute("BEGIN EXCLUSIVE")
            self.assertFalse(monitor.authorize_handoff(self.audit, self.policy, self.snapshot, job, "station.read"))
        self.assertTrue(monitor.authorize_handoff(self.audit, self.policy, self.snapshot, job, "station.read"))
        reopened = CommandAudit(self.audit.path, 1)
        self.assertEqual(reopened.open_commands()[0]["state"], "handed_off")
        self.assertFalse(monitor.authorize_handoff(reopened, self.policy, self.snapshot, job, "station.read"))
        self.audit.approve(self.alice, "station.read", [("other", binding, "browser_request")], "other-request")
        self.assertFalse(monitor.authorize_handoff(
            reopened, self.policy, self.snapshot, job | {"id": "other", "ap": "192.0.2.11"}, "station.read"))
        self.assertEqual(reopened.get("other")["state"], "blocked")
        self.check_deploy_reservation_through_observer_exchange()

    def check_deploy_reservation_through_observer_exchange(self):
        self.config["grants"]["alice"].append({"action": "deploy", "site": "*", "ess": "*"})
        self.start_http()
        policy = self.server.browser_policy
        deployments = self.server.deployments
        ap, other = "192.0.2.10", "192.0.2.11"
        deployments.config.write_text(json.dumps({ap: "First fixture", other: "Second fixture"}))
        self.snapshot.update(get_clients={}, action_capabilities=["deploy"], deploy_status="ready", deploy_idle=True,
                             deploy_version="a" * 64)
        monitor.reset_observer("fixture-observer")

        def exchange(**fields):
            return monitor.observer_exchange(deployments, self.snapshot | fields, time.monotonic_ns(),
                                             audit=self.audit, policy=policy)

        exchange()
        _, session = self.http("GET", "/api/session")
        headers = {"Origin": "https://monitor.example", "X-CSRF-Token": session["csrf"],
                   "Content-Type": "application/json"}
        with patch("command_audit.AP_EXCLUSIVE_ACTIONS", frozenset({"deploy", "ap.reboot"})):
            self.audit.approve(self.alice, "ap.reboot",
                               [("maintenance", policy.deploy_scope(other), "fixture")], "maintenance-first")
            self.assertEqual(self.http("POST", "/api/deployments", body='{"ap":"all"}', headers=headers)[0], 409)
            with monitor.database() as conn:
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM telemetry_deployments").fetchone()[0], 0)
            self.assertTrue(self.audit.transition("maintenance", "approved", "blocked", "fixture"))

            self.assertEqual(self.http("POST", "/api/deployments",
                                       body=json.dumps({"ap": ap}), headers=headers)[0], 202)
            with monitor.database() as conn:
                command_id = conn.execute("SELECT id FROM telemetry_deployments WHERE ap = ?", (ap,)).fetchone()[0]
            for selection in ("all", ap):
                with self.subTest(selection=selection):
                    self.assertEqual(self.http("POST", "/api/deployments",
                                               body=json.dumps({"ap": selection}), headers=headers)[0], 409)
            with monitor.database() as conn:
                self.assertIsNone(conn.execute("SELECT id FROM telemetry_deployments WHERE ap = ?",
                                               (other,)).fetchone())
            job = [(command_id + "-maintenance", policy.deploy_scope(ap), "fixture")]
            with self.assertRaises(APActionBusy):
                self.audit.approve(self.alice, "ap.reboot", job, "deploy-first")

            with patch.object(deployments, "exchange_station_query", side_effect=sqlite3.OperationalError("fixture")):
                with self.assertRaises(sqlite3.OperationalError):
                    exchange()
            self.assertEqual(self.audit.get(command_id)["state"], "handed_off")
            with monitor.database() as conn:
                self.assertEqual(conn.execute("SELECT state FROM telemetry_deployments WHERE id = ?",
                                              (command_id,)).fetchone()[0], "queued")
            monitor.reset_observer("fixture-observer")
            self.assertIsNone(exchange()["deployment"])
            with self.assertRaises(APActionBusy):
                self.audit.approve(self.alice, "ap.reboot", job, "lost-reply")

            self.assertEqual(self.http("POST", "/api/deployments",
                                       body=json.dumps({"ap": other}), headers=headers)[0], 202)
            completed = exchange()["deployment"]
            with monitor.database() as conn:
                deployments.expire(conn, time.time() + 91)
            terminal = {"id": completed["id"], "ok": False, "detail": "Installer finished", "confirmed_finished": True}
            with closing(sqlite3.connect(self.audit.path)) as lock, lock:
                lock.execute("BEGIN EXCLUSIVE")
                with self.assertRaises(OSError):
                    exchange(deploy_result=terminal, remote_info={})
            with monitor.database() as conn:
                snapshot = json.loads(conn.execute("SELECT snapshot FROM observer").fetchone()[0])
                self.assertEqual(snapshot["remote_info"], {})
                self.assertNotIn("deploy_result", snapshot)
            self.assertEqual(self.audit.get(completed["id"])["state"], "handed_off")
            exchange(deploy_result=terminal)
            exchange(deploy_result=terminal)
            self.assertEqual(self.audit.get(completed["id"])["state"], "error")
            self.audit.approve(self.alice, "ap.reboot",
                               [("other-maintenance", policy.deploy_scope(other), "fixture")], "late-result")
            self.assertEqual(self.audit.get(command_id)["state"], "handed_off")

    def test_audit_limit_atomicity_and_effectless_test(self):
        scope = self.policy.station_scope(self.snapshot, self.node)
        self.assertTrue(record_disconnect_test(self.audit, self.policy, self.alice, "fixture", scope, "request-one"))
        self.assertEqual(self.audit.get("fixture")["effect"], "no_effect")
        records = [json.loads(row) for row in self.audit.export()]
        self.assertEqual([row["state"] for row in records], ["approved", "test_complete"])
        self.assertNotIn("fixture-session", "\n".join(self.audit.export()))
        with self.assertRaises(AuditUnavailable):
            self.audit.approve(self.alice, "steer", [("first", scope, "fixture"),
                                                  ("too-large", {"scope": "x" * 1024 * 1024}, "fixture")], "request-two")
        self.assertIsNone(self.audit.get("first"))
        self.assertIsNone(self.audit.get("too-large"))
        with self.assertRaises(AuditUnavailable):
            self.audit.approve(self.alice, "disconnect", [("replay", scope, "fixture")], "request-one")
        self.assertIsNone(self.audit.get("replay"))
        self.check_legacy_deployment_results_and_expired_reservations()
        self.check_offline_deployment_reconciliation()

    def check_offline_deployment_reconciliation(self):
        audit = CommandAudit(self.directory / "reconcile.db", 1)
        audit.initialize()
        ap, other = "192.0.2.10", "192.0.2.11"
        scope, other_scope = self.policy.deploy_scope(ap), self.policy.deploy_scope(other)
        audit.approve(self.alice, "deploy", [("finished", scope, "fixture")], None)
        self.assertTrue(audit.transition("finished", "approved", "handed_off", "fixture"))
        self.assertTrue(audit.transition("finished", "handed_off", "error", "fixture", "confirmed_finished"))
        audit.approve(self.alice, "deploy", [("handed-off", scope, "fixture"),
                                             ("other-reservation", other_scope, "fixture")], None)
        self.assertTrue(audit.transition("handed-off", "approved", "handed_off", "fixture"))
        with patch("command_audit.AP_EXCLUSIVE_ACTIONS", frozenset()):
            audit.approve(self.alice, "deploy", [("legacy-error", other_scope, "fixture")], None)
            self.assertTrue(audit.transition("legacy-error", "approved", "handed_off", "fixture"))
            self.assertTrue(audit.transition("legacy-error", "handed_off", "error", "fixture"))
        audit.approve(self.alice, "station.read", [("station-job", scope, "fixture")], None)
        self.assertTrue(audit.transition("station-job", "approved", "handed_off", "fixture"))

        channel = self.directory / "channel"
        channel.mkdir()
        channel.chmod(0o750)
        self.enterContext(patch.multiple(monitor.observer_channel, SOCKET=channel / "exchange.sock",
                                         MONITOR=(os.geteuid(), os.getegid())))
        self.enterContext(patch.dict(os.environ, COMMAND_AUDIT_DB=str(audit.path), COMMAND_AUDIT_MAX_MIB="1"))
        self.enterContext(patch.object(monitor, "initialize", side_effect=AssertionError("Monitor DB opened")))
        self.enterContext(patch.object(monitor, "serve", side_effect=AssertionError("Monitor started")))

        def cli(*args, error=None):
            out, err = io.StringIO(), io.StringIO()
            with patch("sys.argv", ["monitor.py", *args]), redirect_stdout(out), redirect_stderr(err):
                if error is None:
                    monitor.main()
                else:
                    with self.assertRaises(SystemExit) as failure:
                        monitor.main()
                    self.assertEqual(failure.exception.code, 2)
                    self.assertIn(error, err.getvalue())
            return out.getvalue()

        def reconcile(target, job, *confirmations, error=None):
            return cli("reconcile-deployment", "--ap", target, "--job-id", job, *confirmations, error=error)

        before = audit.export()
        candidates = [json.loads(row) for row in cli("list-unresolved-deployments").splitlines()]
        self.assertEqual([(row["ap"], row["job_id"], row["state"], row["reserved"]) for row in candidates],
                         [(ap, "handed-off", "handed_off", True), (other, "legacy-error", "error", False)])
        offline, idle = "--confirm-offline", "--confirm-ap-idle"
        reconcile(ap, "handed-off", offline, error=idle)
        reconcile(ap, "handed-off", idle, error=offline)
        for target, job in ((other, "handed-off"), (ap, "finished"), (other, "other-reservation"), (ap, "station-job")):
            reconcile(target, job, offline, idle, error="No unresolved deployment matches")
        with monitor.observer_channel.lock_listener_directory():
            reconcile(ap, "handed-off", offline, idle, error="channel is in use")

        with audit.transaction() as conn:
            conn.execute("""
                CREATE TRIGGER reject_resolution BEFORE INSERT ON audit_event WHEN NEW.state = 'reconciled'
                BEGIN SELECT RAISE(ABORT, 'fixture'); END
            """)
        reconcile(ap, "handed-off", offline, idle, error="Audit storage unavailable")
        self.assertEqual(audit.get("handed-off")["state"], "handed_off")
        with self.assertRaises(APActionBusy):
            audit.approve(self.alice, "deploy", [("replacement", scope, "fixture")], None)
        self.assertEqual(audit.export(), before)
        with audit.transaction() as conn:
            conn.execute("DROP TRIGGER reject_resolution")

        for target, job in ((ap, "handed-off"), (other, "legacy-error")):
            self.assertIn(job, reconcile(target, job, offline, idle))
            reconcile(target, job, offline, idle, error="No unresolved deployment matches")
            monitor.record_deployment_audit(audit, {"id": job, "ok": True})
            self.assertEqual((audit.get(job)["state"], audit.get(job)["effect"]), ("reconciled", "unknown"))
        self.assertFalse(cli("list-unresolved-deployments"))
        records = [json.loads(row) for row in cli("export-command-audit").splitlines()[len(before):]]
        self.assertEqual([(row["command_id"], row["actor"], row["decision"], row["reason"]) for row in records],
                         [(job, f"local-uid:{os.geteuid()}", "reconciled", "operator_confirmed_ap_idle_offline")
                          for job in ("handed-off", "legacy-error")])
        with audit.transaction() as conn:
            self.assertEqual([tuple(row) for row in conn.execute("SELECT ap, command_id FROM ap_reservation")],
                             [(other, "other-reservation")])
        audit.approve(self.alice, "deploy", [("replacement", scope, "fixture")], None)

        missing = self.directory / "missing.db"
        with patch.dict(os.environ, COMMAND_AUDIT_DB=str(missing)):
            cli("list-unresolved-deployments", error="Unresolved deployment status unavailable")
            reconcile(ap, "handed-off", offline, idle, error="Audit storage unavailable")
        self.assertFalse(missing.exists())

    def check_legacy_deployment_results_and_expired_reservations(self):
        scope = self.policy.deploy_scope("192.0.2.10")
        fixture = [("replacement", scope, "fixture")]
        with patch("command_audit.AP_EXCLUSIVE_ACTIONS", frozenset()):
            self.audit.approve(self.alice, "deploy", [("legacy", scope, "fixture")], "legacy-request")
            self.assertTrue(self.audit.transition("legacy", "approved", "handed_off", "fixture"))
        with self.assertRaises(APActionBusy):
            self.audit.approve(self.alice, "deploy", fixture, "replacement-request")
        unknown = {"id": "legacy", "ok": False, "detail": "Transport dropped"}
        monitor.record_deployment_audit(self.audit, unknown)
        monitor.record_deployment_audit(self.audit, unknown)
        self.assertEqual(self.audit.get("legacy")["effect"], "unknown")
        entries = [json.loads(row) for row in self.audit.export()]
        self.assertEqual(sum(row["reason"] == "observer_result_uncertain" for row in entries), 1)
        with self.assertRaises(APActionBusy):
            self.audit.approve(self.alice, "deploy", fixture, "replacement-request")
        monitor.record_deployment_audit(self.audit, {"id": "legacy", "ok": True})
        with patch("command_audit.AP_EXCLUSIVE_ACTIONS", frozenset()):
            self.audit.approve(self.alice, "deploy", [("legacy-error", scope, "fixture")], "legacy-error-request")
            self.assertTrue(self.audit.transition("legacy-error", "approved", "handed_off", "fixture"))
            self.assertTrue(self.audit.transition("legacy-error", "handed_off", "error", "observer_result"))
        with self.assertRaises(APActionBusy):
            self.audit.approve(self.alice, "deploy", fixture, "replacement-request")
        monitor.record_deployment_audit(self.audit, {"id": "legacy-error", "ok": True})
        now = int(time.time())
        with patch("command_audit.time.time", return_value=now):
            self.audit.approve(self.alice, "deploy", fixture, "replacement-request")
        with patch("command_audit.time.time", return_value=now + 1801):
            self.audit.approve(self.alice, "deploy", [("after-expiry", scope, "fixture")], "after-expiry-request")
        self.assertEqual(self.audit.get("replacement")["state"], "blocked")
