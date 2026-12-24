"""No device or production secrets. All lab identities expire with this process."""
import concurrent.futures
import json
import secrets
import socket
import threading
import time
import unittest
from contextlib import contextmanager
from dataclasses import replace
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import observer_channel
import test_browser_authorization as auth
from browser_security import BrowserPolicy
from command_audit import AuditUnavailable, CommandAudit
from lab import disconnect as lab
from lab.web import LabHandler, BASE
import monitor


class SimulationTests(unittest.TestCase):
    assertion = auth.BrowserAuthorizationTests.assertion
    http = auth.BrowserAuthorizationTests.http
    start_http = auth.BrowserAuthorizationTests.start_http

    def setUp(self):
        auth.BrowserAuthorizationTests.setUp(self)
        self.seconds = time.time()
        self.tick = lambda: self.seconds
        self.skey = Ed25519PrivateKey.generate()
        self.seq = 0
        self.config["grants"]["alice"] = [
            {"action": action, "site": "*", "ess": "*"} for action in ("view", "disconnect")]
        self.policy = BrowserPolicy(self.config)
        self.start_sim()
        self.observe()

    def start_sim(self):
        self.sim = lab.Simulation(self.audit, self.policy, dict.fromkeys(self.policy.aps, self.skey.public_key()),
                                  enabled=True, clock=self.tick, mono=self.tick)

    def proof(self, n=1, **change):
        self.seq += 1
        node = change.pop("node", self.node)
        payload = self.policy.radios[node] | dict(
            at=self.seconds, seq=self.seq, challenge=self.sim.process, client=f"02:00:00:00:01:{n:02x}",
            association=f"a{n}", generation="g1", boot="b1", epoch="e1", band="5", capable=True,
            authorized=True, associated=True, continuous=True, protected=False, mesh=False, infra=False,
            iot=False, admin=False, mlo=False) | change
        return payload, self.skey.sign(lab.DOMAIN + lab.encode(payload))

    def observe(self, n=1, **change):
        self.sim.observe(*self.proof(n, **change))

    def preview(self, n=1, principal=None):
        p = self.sim.preview(principal or self.alice, f"a{n}", "lab_support")
        return p["intent"], p["digest"], secrets.token_hex(16)

    def test_denied_unsafe_unverified_unknown_stale(self):
        payload, signature = self.proof()
        with self.assertRaisesRegex(lab.Refusal, "invalid_ap_proof"):
            self.sim.observe(payload | {"band": "6"}, signature)
        for field in ("protected", "admin", "infra", "mesh", "iot", "mlo",
                      "capable", "authorized", "associated", "continuous", "generation"):
            self.seconds += .1
            self.observe(**({"generation": "unsafe" + field} | {field: None}))
            with self.assertRaisesRegex(lab.Refusal, "unsafe_or_stale", msg=field):
                self.preview()
        self.seconds += 1
        self.observe(generation="fresh")
        self.seconds += 6.01
        with self.assertRaisesRegex(lab.Refusal, "unsafe_or_stale"):
            self.preview()

    def test_actor_session_permission_and_aba(self):
        args = self.preview()
        for other in (replace(self.alice, actor="someone"), replace(self.alice, session="other")):
            with self.assertRaisesRegex(lab.Refusal, "not_found"):
                self.sim.confirm(other, *args)
        grants = self.policy.grants.pop("alice")
        with self.assertRaisesRegex(lab.Refusal, "permission_required"):
            self.sim.confirm(self.alice, *args)
        self.policy.grants["alice"] = grants
        self.seconds += 1
        self.observe(node=self.foreign_node, generation="g2")
        self.seconds += 1
        self.observe(generation="g3")
        with self.assertRaisesRegex(lab.Refusal, "target_changed"):
            self.sim.confirm(self.alice, *args)

    def test_20_parallel_confirmations_lost_reply_and_authenticated_poll(self):
        args = self.preview()
        barrier = threading.Barrier(20)

        def send(_):
            barrier.wait(timeout=5)
            return self.sim.confirm(self.alice, *args)

        with concurrent.futures.ThreadPoolExecutor(20) as pool:
            result = list(pool.map(send, range(20)))
        self.assertEqual(len({entry["id"] for entry in result}), 1)
        self.assertEqual(self.sim.confirm(self.alice, *args), result[0])
        with self.assertRaisesRegex(lab.Refusal, "changed_confirmation"):
            self.sim.confirm(self.alice, args[0], "other", args[2])
        client, server = socket.socketpair()
        self.addCleanup(client.close)
        self.addCleanup(server.close)
        key = secrets.token_bytes(32)
        receiver = observer_channel.Session(server, key, b"sim")
        observer = lab.MockObserver(observer_channel.Session(client, key, b"sim"))
        ap = lab.MockAP(self.sim)
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            pair = pool.submit(lambda: [self.sim.exchange(receiver) for _ in range(2)])
            self.assertTrue(observer.tick(ap)["recorded"])
            pair.result(timeout=3)
        self.assertEqual(ap.executions, {args[0]})
        self.assertIsNone(self.sim.poll(0))
        self.sim.result(args[0], "simulated")
        self.assertEqual(self.sim.status(self.alice, args[0])["effect"], "no_effect")
        with self.assertRaisesRegex(lab.Refusal, "unexpected_result"):
            self.sim.result(args[0], "aborted")

    def test_ap_restart_without_result_cannot_consume_same_claim(self):
        args = self.preview()
        self.sim.confirm(self.alice, *args)
        job = self.sim.poll(0)
        self.assertEqual(lab.MockAP(self.sim).consume(job), "simulated")
        self.assertIsNone(self.sim.poll(0))
        self.assertEqual(self.sim.status(self.alice, job["id"])["state"], "claimed")
        self.sim.confirm(self.alice, *args)  # Lost HTTP response must not reissue the permit.
        restarted = lab.MockAP(self.sim)
        with self.assertRaisesRegex(lab.Refusal, "no_retry"):
            restarted.consume(job)
        self.assertFalse(restarted.executions)
        self.sim.result(job["id"], "simulated")
        self.sim.result(job["id"], "simulated")
        self.assertEqual(self.sim.status(self.alice, job["id"])["state"], "simulated")

    def test_lost_permit_blocks_even_first_use_after_repeat_confirmation(self):
        args = self.preview()
        self.sim.confirm(self.alice, *args)
        job = self.sim.poll(0)
        with self.audit.transaction() as conn:
            self.assertEqual(conn.execute("DELETE FROM simulation_permit").rowcount, 1)
        self.sim.confirm(self.alice, *args)
        restarted = lab.MockAP(self.sim)
        with self.assertRaisesRegex(lab.Refusal, "no_retry"):
            restarted.consume(job)
        self.assertFalse(restarted.executions)

    def test_permit_is_bound_to_ap_boot_and_epoch(self):
        self.sim.confirm(self.alice, *self.preview())
        job = self.sim.poll(0)
        ap = lab.MockAP(self.sim)
        for field in ("ap", "boot", "epoch"):
            with self.subTest(field=field):
                with self.audit.transaction() as conn:
                    conn.execute(f"UPDATE simulation_permit SET {field}='different' WHERE id=?", (job["id"],))
                with self.assertRaisesRegex(lab.Refusal, "no_retry"):
                    ap.consume(job)
                self.assertFalse(ap.executions)
                with self.audit.transaction() as conn:
                    value = self.node.partition("#")[0] if field == "ap" else job["target"][field]
                    conn.execute(f"UPDATE simulation_permit SET {field}=? WHERE id=?", (value, job["id"]))
        self.seconds += 1
        self.observe(epoch="e2")
        self.assertEqual(ap.consume(job), "aborted")
        self.assertFalse(ap.executions)

    def test_no_effect_before_commit(self):
        self.sim.confirm(self.alice, *self.preview())
        job = self.sim.poll(0)
        ap = lab.MockAP(self.sim)
        transaction = self.audit.transaction

        @contextmanager
        def fail_commit():
            with transaction() as conn:
                yield conn
                self.assertIsNone(conn.execute("SELECT id FROM simulation_permit").fetchone())
                raise AuditUnavailable("simulated commit failure")

        with patch.object(self.audit, "transaction", fail_commit), self.assertRaises(AuditUnavailable):
            ap.consume(job)
        self.assertFalse(ap.executions)
        with transaction() as conn:
            self.assertEqual(conn.execute("SELECT id FROM simulation_permit").fetchone()[0], job["id"])
            self.assertIsNone(conn.execute("SELECT 1 FROM audit_event WHERE reason='permit_consumed'").fetchone())

    def test_two_ap_instances_share_one_permit(self):
        self.sim.confirm(self.alice, *self.preview())
        job = self.sim.poll(0)
        barrier = threading.Barrier(2)
        aps = [lab.MockAP(self.sim), lab.MockAP(self.sim)]

        def use(ap):
            barrier.wait(timeout=5)
            try:
                return ap.consume(job)
            except lab.Refusal as error:
                return error.code

        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            self.assertCountEqual(pool.map(use, aps), ["simulated", "no_retry"])
        self.assertEqual(sum(len(ap.executions) for ap in aps), 1)
        with self.audit.transaction() as conn:
            count = conn.execute("SELECT count(*) FROM audit_event WHERE command_id=? AND reason='permit_consumed'",
                                 (job["id"],)).fetchone()[0]
            self.assertEqual(count, 1)

    def test_crash_between_commit_and_effect_forfeits_attempt(self):
        self.sim.confirm(self.alice, *self.preview())
        job = self.sim.poll(0)
        ap = lab.MockAP(self.sim)
        with patch.object(ap, "executions") as effects:
            effects.add.side_effect = RuntimeError("simulated crash")
            with self.assertRaisesRegex(RuntimeError, "simulated crash"):
                ap.consume(job)
        with self.assertRaisesRegex(lab.Refusal, "no_retry"):
            lab.MockAP(self.sim).consume(job)
        self.seconds += 10
        self.assertEqual(self.sim.status(self.alice, job["id"])["state"], "unknown")

    def test_crash_after_handoff_and_persistent_rate(self):
        args = self.preview()
        self.sim.confirm(self.alice, *args)
        self.assertEqual(self.sim.poll(0)["id"], args[0])
        self.audit = CommandAudit(self.audit.path)
        self.start_sim()
        self.observe()
        self.assertIsNone(self.sim.poll(0))
        self.assertEqual(self.sim.status(self.alice, args[0])["state"], "unknown")
        with self.assertRaises(lab.Refusal) as limited:
            self.sim.confirm(self.alice, *self.preview())
        self.assertEqual((limited.exception.status, limited.exception.retry), (429, 60))
        self.assertEqual(self.sim.confirm(self.alice, *args)["id"], args[0])
        self.seconds += 60
        self.observe()
        self.sim.confirm(self.alice, *self.preview())

    def test_ap_actor_and_global_quotas(self):
        for i in range(1, 7):
            node = f"192.0.2.{20+i}#hostapd.wlan0"
            self.policy.radios[node] = self.policy.radios[self.node] | {"node": node, "bssid": f"02:00:00:00:02:{i:02x}"}
            self.sim.keys[node.partition("#")[0]] = self.skey.public_key()
            self.seconds += .01
            self.observe(i, node=self.node if i <= 3 else node)
            if i == 3:
                with self.assertRaisesRegex(lab.Refusal, "rate_limit"):
                    self.sim.confirm(self.alice, *self.preview(i))
                self.seconds += .01
                self.observe(i, node=node)
            user = self.alice
            if i > 3:
                if i == 4:
                    with self.assertRaisesRegex(lab.Refusal, "rate_limit"):
                        self.sim.confirm(user, *self.preview(i))
                user = replace(self.alice, actor="operator2")
                self.policy.grants[user.actor] = self.policy.grants[self.alice.actor]
            if i == 6:
                with self.assertRaisesRegex(lab.Refusal, "rate_limit"):
                    self.sim.confirm(user, *self.preview(i, user))
            else:
                self.sim.confirm(user, *self.preview(i, user))

    def test_concurrent_deploy_steer_and_kill_switch(self):
        args = self.preview()
        deployment = [("one", {"ap": "192.0.2.10"}, "fixture")]
        self.audit.approve(self.alice, "deploy", deployment, "jti")
        with self.assertRaisesRegex(lab.Refusal, "busy"):
            self.sim.confirm(self.alice, *args)
        self.audit.transition("one", "approved", "blocked", "cancelled")
        self.sim.confirm(self.alice, *args)
        with self.assertRaises(AuditUnavailable):
            self.audit.approve(self.alice, "steer", [("two", {"station":"02:00:00:00:01:01"}, "fixture")], "jti2")
        self.sim.stop(self.alice)
        self.assertIsNone(self.sim.poll(0))
        self.assertEqual(self.sim.status(self.alice, args[0])["state"], "cancelled")

    def test_session_expires_after_confirmation_and_stop_after_claim(self):
        expiring = replace(self.alice, expires=self.seconds + 1)
        args = self.preview(principal=expiring)
        self.sim.confirm(expiring, *args)
        self.seconds += 1
        self.assertIsNone(self.sim.poll(0))
        self.assertEqual(self.sim.status(self.alice, args[0])["state"], "cancelled")
        self.seconds += 60
        self.observe()
        self.sim.confirm(self.alice, *self.preview())
        job = self.sim.poll(0)
        self.sim.stop(self.alice)
        self.assertEqual(lab.MockAP(self.sim).consume(job), "aborted")

    def test_duplicate_after_aba_invalidates_even_reused_binding(self):
        args = self.preview()
        self.seconds += 1
        self.observe(node=self.foreign_node, generation="g2")
        self.seconds += 1
        with self.assertRaisesRegex(lab.Refusal, "retired_generation"):
            self.observe()
        with self.assertRaisesRegex(lab.Refusal, "association_unknown"):
            self.sim.confirm(self.alice, *args)

    def test_deadlines(self):
        args = self.preview()
        self.seconds += 20
        self.observe()
        with self.assertRaisesRegex(lab.Refusal, "expired"):
            self.sim.confirm(self.alice, *args)
        request = self.preview()
        self.sim.confirm(self.alice, *request)
        self.seconds += 3
        self.assertIsNone(self.sim.poll(0))
        self.assertEqual(self.sim.status(self.alice, request[0])["state"], "expired")
        self.seconds += 60
        self.observe()
        self.sim.confirm(self.alice, *self.preview())
        job = self.sim.poll(0)
        self.seconds += 10
        self.observe()
        self.assertEqual(lab.MockAP(self.sim).consume(job), "aborted")

    def test_http_signed_confirmation_and_status(self):
        with patch.object(monitor, "WebHandler", LabHandler):
            self.start_http()
        self.policy = self.server.browser_policy
        self.start_sim()
        self.server.simulation = self.sim
        self.observe()
        _, session = self.http("GET", "/api/session")
        hdr = {"X-CSRF-Token": session["csrf"], "Origin": self.config["origin"], "Content-Type": "application/json"}
        payload = {"association": "a1", "reason": "lab_roaming"}
        self.assertEqual(self.http("POST", BASE, headers=hdr, body=json.dumps(payload | {"ip":"192.0.2.4"}))[0], 400)
        self.assertEqual(self.http("GET", BASE)[1]["choices"][0]["id"], "a1")
        self.assertEqual(self.http("POST", BASE, body=json.dumps(payload))[0], 403)
        code, p = self.http("POST", BASE, headers=hdr, body=json.dumps(payload))
        self.assertEqual(code, 201)
        def confirm(p):
            return self.http("POST", BASE + "/" + p["intent"] + "/confirm",
                             headers=hdr | {"Idempotency-Key": secrets.token_hex(16)}, body=json.dumps({"digest":p["digest"]}))
        code, result = confirm(p)
        self.assertEqual(code, 202)
        self.assertEqual(self.http("GET", result["status"])[1]["state"], "queued")
        self.assertEqual(self.http("GET", result["status"], session="different-session-test-123")[0], 404)
        self.assertEqual(confirm(self.http("POST", BASE, headers=hdr, body=json.dumps(payload))[1])[0], 429)
